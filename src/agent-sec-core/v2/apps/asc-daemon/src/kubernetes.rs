//! Trusted observation of one named container in the daemon's own Pod.
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use asc_policy_types::Validate;
use asc_policy_types::binding::{CgroupHierarchy, ContainerIdentity};
use asc_policy_types::scope::{ScopeSelector, valid_container_name, valid_uuid};
use reqwest::blocking::Client;
use serde::Deserialize;

const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const MAX_POD_BYTES: u64 = 2 * 1024 * 1024;
const SNAPSHOT_HELPER: &str = "/usr/libexec/agent-sec/kubernetes-memory-cgroup";
static SOURCE: OnceLock<Source> = OnceLock::new();

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn required(key: &str) -> io::Result<String> {
    std::env::var(key).map_err(|_| invalid("Kubernetes discovery configuration missing"))
}

pub(super) struct Source {
    namespace: String,
    pod_name: String,
    uid: String,
    name: String,
    observer: String,
    api: String,
    token_file: PathBuf,
    http: Client,
    directory: Option<PathBuf>,
    probe: Mutex<Option<Probe>>,
}

impl Source {
    pub(super) fn selector(&self) -> ScopeSelector {
        ScopeSelector::KubernetesContainerCgroup {
            pod_uid: self.uid.clone(),
            container_name: self.name.clone(),
        }
    }

    fn new() -> io::Result<Self> {
        if required("AGENT_SEC_SCOPE_KIND")? != "kubernetes_container_cgroup" {
            return Err(invalid("Kubernetes container discovery is disabled"));
        }
        let namespace = required("POD_NAMESPACE")?;
        let pod_name = required("POD_NAME")?;
        let uid = required("POD_UID")?;
        let name = required("AGENT_CONTAINER_NAME")?;
        let observer =
            std::env::var("OSHARNESS_CONTAINER_NAME").unwrap_or_else(|_| "osharness".into());
        if !valid_container_name(&namespace)
            || pod_name.len() > 253
            || !pod_name.split('.').all(valid_container_name)
            || !valid_uuid(&uid)
            || !valid_container_name(&name)
            || !valid_container_name(&observer)
            || name == observer
        {
            return Err(invalid("invalid Pod or target identity"));
        }
        let pem = fs::read(Path::new(SERVICE_ACCOUNT).join("ca.crt"))?;
        let cert =
            reqwest::Certificate::from_pem(&pem).map_err(|_| invalid("invalid Kubernetes CA"))?;
        let http = Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .add_root_certificate(cert)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| invalid("cannot initialize Kubernetes client"))?;
        let directory = std::env::var_os("AGENT_SEC_POD_CGROUP_DIR").map(PathBuf::from);
        if directory.as_ref().is_some_and(|p| !p.is_absolute()) {
            return Err(invalid("Pod cgroup directory must be absolute"));
        }
        Ok(Self {
            namespace,
            pod_name,
            uid,
            name,
            observer,
            api: "https://kubernetes.default.svc".into(),
            token_file: Path::new(SERVICE_ACCOUNT).join("token"),
            http,
            directory,
            probe: Mutex::new(None),
        })
    }

    fn request(&self, path: &str) -> io::Result<reqwest::blocking::RequestBuilder> {
        let token = fs::read_to_string(&self.token_file)?;
        Ok(self
            .http
            .get(format!(
                "{}/api/v1/namespaces/{}/pods{}",
                self.api, self.namespace, path
            ))
            .bearer_auth(token.trim()))
    }

    fn pod(&self) -> io::Result<Option<Pod>> {
        let response = self
            .request(&format!("/{}", self.pod_name))?
            .send()
            .map_err(|_| invalid("Pod GET unavailable"))?;
        let status = response.status();
        let mut bytes = Vec::new();
        response.take(MAX_POD_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_POD_BYTES {
            return Err(invalid("oversized Pod response"));
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|_| invalid("invalid Pod status"))?;
            if value["reason"] == "NotFound"
                && value["details"]["kind"] == "pods"
                && value["details"]["name"] == self.pod_name
            {
                return Ok(None);
            }
        }
        if !status.is_success() {
            return Err(io::Error::other(format!("Pod GET returned {status}")));
        }
        let pod: Pod =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid Pod response"))?;
        if pod.metadata.name != self.pod_name
            || pod.metadata.namespace != self.namespace
            || !valid_uuid(&pod.metadata.uid)
            || pod.metadata.resource_version.is_empty()
        {
            return Err(invalid("unexpected Pod metadata"));
        }
        Ok(Some(pod))
    }

    pub(super) fn watch(&self, version: &str) -> io::Result<()> {
        // A short watch bounds shutdown and also retries a kernel observation when no event arrives.
        if version.is_empty() {
            std::thread::park_timeout(Duration::from_secs(2));
            return Ok(());
        }
        let selector = format!("metadata.name={}", self.pod_name);
        let response = self
            .request("")?
            .query(&[
                ("watch", "true"),
                ("fieldSelector", selector.as_str()),
                ("resourceVersion", version),
                ("timeoutSeconds", "2"),
            ])
            .send()
            .map_err(|_| invalid("Pod watch unavailable"))?;
        if response.status() == reqwest::StatusCode::GONE {
            return Ok(());
        }
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "Pod watch returned {}",
                response.status()
            )));
        }
        // Events are wakeups. A fresh named GET after any event (including ERROR/410)
        // establishes the latest state without applying out-of-order watch payloads.
        let mut first = [0u8; 1];
        let _event_or_timeout = response.take(1).read(&mut first)?;
        Ok(())
    }

    pub(super) fn run(
        &self,
        scope: &asc_policy_types::identifiers::ResourceId,
        sink: &dyn asc_pap::ScopeBindingSink,
        stop: &AtomicBool,
        interval: Duration,
    ) {
        while !stop.load(Ordering::Acquire) {
            let generation = match sink.automatic_scope_generation(scope) {
                Ok(generation) => generation,
                Err(asc_pap::PapError::NotFound | asc_pap::PapError::OperationInProgress) => break,
                Err(error) => {
                    tracing::warn!(scope_id=%scope,%error,"cannot read container scope");
                    std::thread::park_timeout(interval);
                    continue;
                }
            };
            let pod = match self.pod() {
                Ok(pod) => pod,
                Err(error) => {
                    tracing::warn!(scope_id=%scope,%error,"Pod observation unavailable");
                    std::thread::park_timeout(interval);
                    continue;
                }
            };
            let version = pod
                .as_ref()
                .map_or("", |p| p.metadata.resource_version.as_str());
            let mut cursor = version.to_owned();
            match self.observe(pod.as_ref()) {
                Ok((instance, latest)) => {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    cursor = latest;
                    match sink.sync_container_instance(scope, instance.as_ref(), generation) {
                        Ok(()) => {}
                        Err(
                            asc_pap::PapError::NotFound | asc_pap::PapError::OperationInProgress,
                        ) => break,
                        Err(error) => {
                            tracing::warn!(scope_id=%scope,%error,"container admission failed");
                        }
                    }
                }
                Err(error) => {
                    tracing::debug!(scope_id=%scope,%error,"container observation pending");
                }
            }
            if !stop.load(Ordering::Acquire)
                && let Err(error) = self.watch(&cursor)
            {
                tracing::warn!(scope_id=%scope,%error,"Pod watch unavailable");
                std::thread::park_timeout(interval);
            }
        }
    }

    fn observe(&self, first: Option<&Pod>) -> io::Result<(Option<ContainerIdentity>, String)> {
        let Some(first) = first else {
            return Ok((None, String::new()));
        };
        let version = first.metadata.resource_version.clone();
        if first.metadata.uid != self.uid {
            return Ok((None, version));
        }
        let Some(target) = first.status.target(&self.name)? else {
            return Ok((None, version));
        };
        let observer = first.status.observer(&self.observer)?;
        if target == observer {
            return Err(invalid("observer and target container IDs are identical"));
        }
        let (hierarchy, cgroup_id) = if let Some(directory) = &self.directory {
            (
                CgroupHierarchy::UnifiedV2,
                unified_id(directory, &self.uid, observer, target)?,
            )
        } else {
            let mut probe = self
                .probe
                .lock()
                .map_err(|_| invalid("cgroup snapshot unavailable"))?;
            if probe.as_ref().is_none_or(|p| p.observer != observer) {
                *probe = Some(Probe::start(&self.uid, observer)?);
            }
            let result = probe
                .as_mut()
                .ok_or_else(|| invalid("cgroup snapshot unavailable"))?
                .query(target);
            // Topology and capacity errors leave the reader healthy for the next scan.
            if result.as_ref().is_err_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
                )
            }) {
                *probe = None;
            }
            (CgroupHierarchy::MemoryV1, result?)
        };
        let identity = ContainerIdentity {
            pod_uid: self.uid.clone(),
            container_name: self.name.clone(),
            container_id: format!("containerd://{target}"),
            boot_id: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .into(),
            hierarchy,
            cgroup_id,
        };
        identity
            .validate()
            .map_err(|_| invalid("invalid observed kernel identity"))?;
        let Some(latest) = self.pod()? else {
            return Ok((None, String::new()));
        };
        if latest.metadata.uid != self.uid
            || latest.status.target(&self.name)? != Some(target)
            || latest.status.observer(&self.observer)? != observer
        {
            return Err(invalid("container changed during cgroup discovery"));
        }
        Ok((Some(identity), latest.metadata.resource_version))
    }
}

pub(super) fn configured_source() -> io::Result<&'static Source> {
    if SOURCE.get().is_none() {
        let source = Source::new()?;
        let _ = SOURCE.set(source);
    }
    SOURCE
        .get()
        .ok_or_else(|| invalid("Kubernetes discovery unavailable"))
}

pub(super) fn source(selector: &ScopeSelector) -> io::Result<&'static Source> {
    let source = configured_source()?;
    if &source.selector() != selector {
        return Err(invalid(
            "scope differs from the configured Kubernetes container",
        ));
    }
    Ok(source)
}

pub(super) fn verify(expected: &ContainerIdentity) -> io::Result<bool> {
    let cfg = source(&ScopeSelector::KubernetesContainerCgroup {
        pod_uid: expected.pod_uid.clone(),
        container_name: expected.container_name.clone(),
    })?;
    Ok(cfg.observe(cfg.pod()?.as_ref())?.0.as_ref() == Some(expected))
}

#[derive(Deserialize)]
struct Pod {
    metadata: Metadata,
    #[serde(default)]
    status: Status,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    name: String,
    namespace: String,
    uid: String,
    resource_version: String,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default)]
    container_statuses: Vec<Entry>,
    #[serde(default)]
    init_container_statuses: Vec<Entry>,
}
#[derive(Deserialize)]
struct Entry {
    name: String,
    #[serde(rename = "containerID")]
    id: Option<String>,
    state: State,
}
#[derive(Deserialize)]
struct State {
    running: Option<serde_json::Value>,
    terminated: Option<serde_json::Value>,
}
fn full_id(entry: &Entry) -> io::Result<&str> {
    entry
        .id
        .as_deref()
        .and_then(|s| s.strip_prefix("containerd://"))
        .filter(|id| {
            id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| invalid("missing full running containerd ID"))
}
impl Status {
    fn target(&self, name: &str) -> io::Result<Option<&str>> {
        let mut entries = self.container_statuses.iter().filter(|e| e.name == name);
        let entry = entries
            .next()
            .ok_or_else(|| invalid("target status pending"))?;
        if entries.next().is_some() {
            return Err(invalid("ambiguous target status"));
        }
        match (
            entry.state.running.is_some(),
            entry.state.terminated.is_some(),
        ) {
            (true, false) => Ok(Some(full_id(entry)?)),
            (false, true) => Ok(None),
            _ => Err(invalid("target status pending")),
        }
    }
    fn observer(&self, name: &str) -> io::Result<&str> {
        let mut matches = self
            .init_container_statuses
            .iter()
            .chain(&self.container_statuses)
            .filter(|e| e.name == name);
        let entry = matches
            .next()
            .ok_or_else(|| invalid("observer status pending"))?;
        if matches.next().is_some()
            || entry.state.running.is_none()
            || entry.state.terminated.is_some()
        {
            return Err(invalid("observer is not uniquely running"));
        }
        full_id(entry)
    }
}

fn unified_id(directory: &Path, uid: &str, observer: &str, target: &str) -> io::Result<u64> {
    use rustix::fs::{Mode, OFlags, fstatfs, open, openat};
    let pod = format!("pod{uid}");
    let slice = format!("pod{}.slice", uid.replace('-', "_"));
    let name = directory
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mount = open(directory, flags, Mode::empty())?;
    if fstatfs(&mount)?.f_type != 0x6367_7270 {
        return Err(invalid("not a cgroup v2 filesystem"));
    }
    let (parent, systemd) = match name {
        "kubepods.slice" | "kubepods-besteffort.slice" | "kubepods-burstable.slice" => {
            let prefix = name.trim_end_matches(".slice");
            (
                openat(&mount, format!("{prefix}-{slice}"), flags, Mode::empty())?,
                true,
            )
        }
        "kubepods" | "besteffort" | "burstable" => {
            (openat(&mount, &pod, flags, Mode::empty())?, false)
        }
        _ if name == pod => (mount, false),
        _ if ["kubepods-", "kubepods-besteffort-", "kubepods-burstable-"]
            .iter()
            .any(|p| name == format!("{p}{slice}")) =>
        {
            (mount, true)
        }
        _ => {
            return Err(invalid(
                "mount must retain the Pod or QoS cgroup directory name",
            ));
        }
    };
    let leaf = |id: &str| {
        if systemd {
            format!("cri-containerd-{id}.scope")
        } else {
            id.to_owned()
        }
    };
    let own = File::from(openat(&parent, leaf(observer), flags, Mode::empty())?)
        .metadata()?
        .ino();
    let id = File::from(openat(&parent, leaf(target), flags, Mode::empty())?)
        .metadata()?
        .ino();
    if id <= 1 || id == own {
        return Err(invalid("ambiguous container cgroup"));
    }
    Ok(id)
}

struct Probe {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    observer: String,
}
impl Probe {
    fn start(uid: &str, observer: &str) -> io::Result<Self> {
        let mut child = Command::new(SNAPSHOT_HELPER)
            .args([uid, observer])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child
            .stdin
            .take()
            .ok_or_else(|| invalid("missing snapshot input"))?;
        let output = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| invalid("missing snapshot output"))?,
        );
        Ok(Self {
            child,
            input,
            output,
            observer: observer.into(),
        })
    }
    fn query(&mut self, target: &str) -> io::Result<u64> {
        use std::io::Write;
        writeln!(self.input, "{target}")?;
        let mut line = String::new();
        if self.output.by_ref().take(96).read_line(&mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "cgroup snapshot reader exited",
            ));
        }
        match line.strip_suffix('\n') {
            Some("capacity exceeded") => {
                Err(invalid("v1 memory Pod snapshot exceeds 64 direct children"))
            }
            Some("target unavailable") => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "container cgroup not visible yet",
            )),
            Some("unsupported layout") => {
                Err(invalid("unsupported or incomplete v1 memory Pod topology"))
            }
            Some(id) => id
                .parse()
                .map_err(|_| invalid("invalid cgroup snapshot response")),
            None => Err(invalid("truncated cgroup snapshot response")),
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Import one image-supplied policy per logical Pod target before recovering Scope workers.
/// The authoritative Policy head and Scope commit together. Its tombstone survives revocation.
/// # Errors
/// Rejects an incomplete trusted deployment or an ineligible bootstrap policy.
pub fn bootstrap<R: asc_pap::PapRepository>(
    pap: &asc_pap::PapService<R>,
    backend: crate::FilePolicyBackend,
) -> Result<(), asc_pap::PapError> {
    use asc_pap::PapError;
    let Some(mode) = std::env::var_os("AGENT_SEC_SCOPE_KIND") else {
        return Ok(());
    };
    if mode != "kubernetes_container_cgroup" || backend != crate::FilePolicyBackend::AgentSight {
        return Err(PapError::InvalidScope(
            asc_policy_types::ValidationError::new(
                "selector",
                "unsupported configured scope kind or file backend",
            ),
        ));
    }
    let map = |e: io::Error| {
        PapError::InvalidScope(asc_policy_types::ValidationError::new(
            "selector",
            e.to_string(),
        ))
    };
    let selector = ScopeSelector::KubernetesContainerCgroup {
        pod_uid: required("POD_UID").map_err(map)?,
        container_name: required("AGENT_CONTAINER_NAME").map_err(map)?,
    };
    source(&selector).map_err(map)?;
    let path = std::env::var_os("AGENT_SEC_CONTAINER_POLICY_FILE").map_or_else(
        || "/etc/agent-sec/container-file-policy.json".into(),
        PathBuf::from,
    );
    if !path.is_absolute() {
        return Err(map(invalid(
            "bootstrap policy must have an absolute image path",
        )));
    }
    let file = File::open(path).map_err(map)?;
    let mut bytes = Vec::new();
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(map)?;
    if bytes.len() > 1024 * 1024 {
        return Err(map(invalid("oversized bootstrap policy")));
    }
    let intent: asc_daemon_protocol::CreatePolicyParams =
        serde_json::from_slice(&bytes).map_err(|_| map(invalid("invalid bootstrap policy")))?;
    pap.bootstrap_container_policy(&selector, &intent.policy_name, &intent.template)
}

#[cfg(test)]
mod tests;
