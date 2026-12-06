//! Whole-container deployment. Only registrations confirmed against the selected
//! Kubernetes instance may enter the enforcer's generation space.

mod wire;

use std::path::PathBuf;

use asc_agentsight_protocol::{FileProtectionPolicy, FileProtectionTargetKind};
use asc_policy_target_contracts::TargetDeploymentClient;
use asc_policy_types::Validate;
use asc_policy_types::binding::ContainerIdentity;
use asc_policy_types::target::{
    DeploymentReport, Failure, FailureKind, Observation, PreparedApply, Presence,
    TargetBindingPlan, TargetRef,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    AgentSightScopePlan, AgentSightSourceBinding, FILE_PROTECTION_POLICY_MEDIA_TYPE, file_policy,
    parse_plan,
    reconciliation::{digest, failure},
    target_binding_id,
};
use wire::{CoverageMode, Operation, Reply, State, Status, Target};

/// Private enforcer route. Never use the server's PID endpoint for these references.
pub const CGROUP_ROUTE: &str = "agentsight-cgroup";
/// Default private socket shared only with the enforcer.
pub const DEFAULT_ENFORCER_SOCKET: &str = "/run/agentsight/enforcer.sock";
const PREPARED: &str = "agentsight.cgroup.apply.v2";

/// A Kubernetes verifier re-reads the Pod and its kernel identity before application.
pub struct CgroupClient {
    socket: PathBuf,
    verify: fn(&ContainerIdentity) -> std::io::Result<bool>,
}

/// Persist a stable lookup key before registration. Registration and generation
/// belong to Sight and must be recovered from its records after a lost response.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Cleanup {
    schema_version: u16,
    endpoint: PathBuf,
    source: AgentSightSourceBinding,
    instance: ContainerIdentity,
    // Keep old target references byte-identical, including on daemon recovery.
    #[serde(default, skip_serializing_if = "CoverageMode::is_full")]
    coverage_mode: CoverageMode,
    digest: String,
}

impl Cleanup {
    fn id(&self) -> Uuid {
        target_binding_id(&self.source.binding_id, self.source.binding_revision)
    }

    fn validate_target(&self, target: &Target) -> Result<(), Failure> {
        let instance = &self.instance;
        if target.registration_id.is_nil()
            || target.kernel_boot_id.to_string() != instance.boot_id
            || target.pod_uid.to_string() != instance.pod_uid
            || target.container_id != instance.container_id
            || target.hierarchy != instance.hierarchy.into()
            || target.cgroup_id != instance.cgroup_id.to_string()
            || !target.include_descendants
            || !(1..4096).contains(&target.root_level)
            || target.file_view_generation == 0
        {
            return Err(reject("AGENTSIGHT_CGROUP_TARGET_MISMATCH"));
        }
        Ok(())
    }

    fn validate_status(&self, status: &Status) -> Result<(), Failure> {
        self.validate_target(&status.target)?;
        if status.binding_id != self.id()
            || status.policy_id != self.source.policy_id.as_str()
            || status.policy_revision != self.source.policy_revision.get().to_string()
            || status.coverage_mode != self.coverage_mode
            || status.generation == 0
        {
            return Err(mismatch());
        }
        Ok(())
    }
}

impl CgroupClient {
    /// Use the deployment's private socket and its trusted instance observer.
    pub fn new(
        socket: impl Into<PathBuf>,
        verify: fn(&ContainerIdentity) -> std::io::Result<bool>,
    ) -> Self {
        Self {
            socket: socket.into(),
            verify,
        }
    }

    fn current(&self, instance: &ContainerIdentity) -> Result<bool, Failure> {
        (self.verify)(instance).map_err(|_| retry("AGENTSIGHT_CGROUP_IDENTITY_UNAVAILABLE"))
    }

    fn fence(&self, instance: &ContainerIdentity) -> Result<(), Failure> {
        if !self.current(instance)? {
            return Err(reject("AGENTSIGHT_CGROUP_IDENTITY_CHANGED"));
        }
        Ok(())
    }

    fn key(&self, target: &TargetRef) -> Result<Cleanup, Failure> {
        let invalid = || reject("AGENTSIGHT_INVALID_TARGET_REFERENCE");
        if target.route != CGROUP_ROUTE || target.cleanup.len() > 4096 {
            return Err(invalid());
        }
        let key: Cleanup = serde_json::from_slice(&target.cleanup).map_err(|_| invalid())?;
        if key.schema_version != 1
            || key.instance.validate().is_err()
            || key.id().to_string() != target.id
            || !self.socket.is_absolute()
        {
            return Err(invalid());
        }
        if key.endpoint != self.socket {
            return Err(reject("AGENTSIGHT_ENDPOINT_MISMATCH"));
        }
        Ok(key)
    }

    fn coverage_mode(
        &self,
        instance: &ContainerIdentity,
        policy: &FileProtectionPolicy,
    ) -> Result<CoverageMode, Failure> {
        let Reply::Capabilities(caps) = wire::call(&self.socket, &Operation::GetCapabilities)?
        else {
            return Err(mismatch());
        };
        if !caps.hierarchies.contains(&instance.hierarchy.into())
            || !caps.target_registration
            || !caps.file_resolution
            || !caps.kernel_enforcement
            || !caps.include_descendants
            || !caps.enforcer_restart_recovery
        {
            return Err(reject("AGENTSIGHT_CGROUP_UNSUPPORTED_ENVIRONMENT"));
        }
        // A single mode covers the whole revision. Delete-only policies
        // retain the default even when no read/write modes are advertised.
        let mut mode = CoverageMode::Full;
        for target in &policy.targets {
            let requested = target.protections;
            if requested.read && !caps.cgroup.read {
                return Err(reject("AGENTSIGHT_FILE_READ_PROTECTION_UNAVAILABLE"));
            }
            if requested.ordinary_write && !caps.cgroup.write {
                return Err(reject("AGENTSIGHT_ORDINARY_WRITE_PROTECTION_UNAVAILABLE"));
            }
            if requested.read || requested.ordinary_write {
                mode = CoverageMode::FileSyscalls;
            }
            let delete = match target.kind {
                FileProtectionTargetKind::ExactFile => caps.exact_file_delete_protection,
                FileProtectionTargetKind::DirectoryTree => caps.directory_tree_delete_protection,
            };
            if requested.delete && !(caps.cgroup.delete && delete) {
                return Err(reject("AGENTSIGHT_DELETE_PROTECTION_UNAVAILABLE"));
            }
        }
        if mode == CoverageMode::FileSyscalls && !caps.cgroup.coverage_modes.contains(&mode) {
            return Err(reject("AGENTSIGHT_FILE_SYSCALLS_UNAVAILABLE"));
        }
        Ok(mode)
    }

    fn register(&self, key: &Cleanup) -> Result<Target, Failure> {
        let instance = &key.instance;
        self.fence(instance)?;
        let Reply::Registered(target) = wire::call(
            &self.socket,
            &Operation::RegisterCgroupTarget {
                kernel_boot_id: &instance.boot_id,
                hierarchy: instance.hierarchy.into(),
                cgroup_id: instance.cgroup_id.to_string(),
            },
        )?
        else {
            return Err(mismatch());
        };
        key.validate_target(&target)?;
        Ok(target)
    }

    fn get(&self, key: &Cleanup) -> Result<Status, Failure> {
        let Reply::Binding(status) = wire::call(
            &self.socket,
            &Operation::GetBinding {
                binding_id: key.id(),
            },
        )?
        else {
            return Err(mismatch());
        };
        key.validate_status(&status)?;
        Ok(status)
    }

    fn deploy(
        &self,
        previous: &[TargetRef],
        prepared: &PreparedApply,
        mut presence: Presence,
    ) -> DeploymentReport {
        let result = self.install(previous, prepared, &mut presence);
        let mut observations = vec![Observation {
            target: prepared.target.clone(),
            presence: if result.is_ok() {
                Presence::Present
            } else {
                presence
            },
        }];
        if result.is_ok() {
            observations.extend(previous.iter().map(|target| Observation {
                target: target.clone(),
                presence: Presence::Absent,
            }));
        }
        DeploymentReport {
            observations,
            error: result.err(),
        }
    }

    fn install(
        &self,
        previous: &[TargetRef],
        prepared: &PreparedApply,
        presence: &mut Presence,
    ) -> Result<(), Failure> {
        let key = self.key(&prepared.target)?;
        if prepared.format != PREPARED
            || prepared.content.len() > super::MAX_PLAN_BYTES
            || key.digest != policy_digest(key.coverage_mode, &prepared.content)
        {
            return Err(reject("AGENTSIGHT_INVALID_PREPARED"));
        }
        let policy: FileProtectionPolicy = serde_json::from_slice(&prepared.content)
            .map_err(|_| reject("AGENTSIGHT_INVALID_PREPARED"))?;
        let old = self.keys(previous)?;
        if old.iter().any(|prior| {
            prior.instance != key.instance
                || prior.source.binding_id != key.source.binding_id
                || prior.source.binding_revision >= key.source.binding_revision
                || prior.source.scope_id != key.source.scope_id
                || prior.source.policy_id != key.source.policy_id
                || prior.source.policy_revision >= key.source.policy_revision
        }) {
            return Err(reject("AGENTSIGHT_INVALID_PREVIOUS_TARGETS"));
        }
        let target = self.register(&key)?;
        let Reply::Bindings(records) = wire::call(&self.socket, &Operation::ListBindings)? else {
            return Err(mismatch());
        };
        // Registration alone creates no Binding. A different active Binding
        // must not leave a cleanup obligation for a never-sent first Apply.
        let requested = key.id();
        if records.iter().any(|status| status.binding_id == requested) {
            *presence = Presence::Unknown;
        }
        let (generation, installed) = history(&records, &target, &key, &old)?;
        let current_generation = if installed {
            generation
        } else {
            let next = generation
                .checked_add(1)
                .ok_or_else(|| reject("AGENTSIGHT_GENERATION_EXHAUSTED"))?;
            self.fence(&key.instance)?;
            *presence = Presence::Unknown;
            let Reply::Binding(status) = wire::call(
                &self.socket,
                &Operation::ApplyCgroupFilePolicy {
                    registration_id: target.registration_id,
                    binding_id: requested,
                    policy_id: key.source.policy_id.as_str(),
                    policy_revision: key.source.policy_revision.get().to_string(),
                    expected_generation: generation,
                    policy_mode: "enforce",
                    coverage_mode: key.coverage_mode,
                    file_view_generation: target.file_view_generation,
                    file_protection_policy: &policy,
                },
            )
            .inspect_err(|error| {
                // The list established that this revision was absent. Do not
                // invent a cleanup obligation for a rejected replacement.
                if wire::refused(error) {
                    *presence = Presence::Absent;
                }
            })?
            else {
                return Err(mismatch());
            };
            ready(&key, &status, &target, next)?;
            next
        };
        // A replacement commits atomically at Sight. Confirm each earlier
        // installation has really retired; never detach the current generation.
        for prior in &old {
            let status = self.get(prior)?;
            let successor = status.superseded_by_binding_id;
            if status.target != target
                || status.generation >= current_generation
                || status.policy_committed
                || status.coverage_ready
                || !(status.state == State::Detached
                    || (status.state == State::Superseded
                        && (successor == Some(key.id())
                            || old.iter().any(|other| {
                                other.source.binding_revision > prior.source.binding_revision
                                    && Some(other.id()) == successor
                            }))))
            {
                return Err(retry("AGENTSIGHT_PRIOR_BINDING_UNCONFIRMED"));
            }
        }
        self.fence(&key.instance)
    }

    fn keys(&self, targets: &[TargetRef]) -> Result<Vec<Cleanup>, Failure> {
        let mut seen = std::collections::BTreeSet::new();
        targets
            .iter()
            .map(|target| {
                if !seen.insert(&target.id) {
                    return Err(reject("AGENTSIGHT_DUPLICATE_TARGET_REFERENCE"));
                }
                self.key(target)
            })
            .collect()
    }

    fn withdraw(&self, key: &Cleanup) -> Result<(), Failure> {
        let status = self.get(key)?;
        let registration_id = status.target.registration_id;
        let Reply::Detached(done) = wire::call(
            &self.socket,
            &Operation::DetachCgroupFilePolicy {
                registration_id,
                binding_id: status.binding_id,
                expected_generation: status.generation,
            },
        )?
        else {
            return Err(mismatch());
        };
        key.validate_status(&done)?;
        if done.target != status.target
            || done.generation != status.generation
            || done.state != State::Detached
            || done.policy_committed
            || done.coverage_ready
        {
            return Err(mismatch());
        }
        // A policy withdrawal does not end a live container registration.
        if !self.current(&key.instance)? {
            let Reply::Released {
                registration_id: released,
            } = wire::call(
                &self.socket,
                &Operation::ReleaseCgroupTarget { registration_id },
            )?
            else {
                return Err(mismatch());
            };
            if registration_id != released {
                return Err(mismatch());
            }
        }
        Ok(())
    }
}

/// Generations are per registration, including detached records. Never adopt
/// another Binding's generation as permission to replace its policy.
fn history(
    records: &[Status],
    target: &Target,
    key: &Cleanup,
    old: &[Cleanup],
) -> Result<(u32, bool), Failure> {
    let mut generation = 0;
    let mut active = None;
    let mut seen = std::collections::BTreeSet::new();
    let requested = key.id();
    for status in records {
        if status.target.registration_id != target.registration_id {
            if status.binding_id == requested {
                return Err(mismatch());
            }
            continue;
        }
        if status.target != *target || status.generation == 0 || !seen.insert(status.generation) {
            return Err(mismatch());
        }
        generation = generation.max(status.generation);
        if (status.policy_committed || status.binding_id == requested)
            && active.replace(status).is_some()
        {
            return Err(mismatch());
        }
    }
    if let Some(status) = active {
        if status.binding_id == requested {
            ready(key, status, target, generation)?;
            return Ok((generation, true));
        }
        let prior = old
            .iter()
            .find(|prior| prior.id() == status.binding_id)
            .ok_or_else(|| reject("AGENTSIGHT_CGROUP_BINDING_CONFLICT"))?;
        prior.validate_status(status)?;
        if status.generation != generation
            || status.superseded_by_binding_id.is_some()
            || matches!(
                status.state,
                State::Detached | State::Superseded | State::Registered
            )
        {
            return Err(mismatch());
        }
    }
    Ok((generation, false))
}

// A replay must use exactly the coverage selected before registration.
fn policy_digest(mode: CoverageMode, content: &[u8]) -> String {
    match mode {
        CoverageMode::Full => digest(content),
        CoverageMode::FileSyscalls => digest(&[b"file_syscalls\0".as_slice(), content].concat()),
    }
}

fn ready(key: &Cleanup, status: &Status, target: &Target, generation: u32) -> Result<(), Failure> {
    key.validate_status(status)?;
    if status.target != *target
        || status.generation != generation
        || status.superseded_by_binding_id.is_some()
        || (!status.audit_ready && !status.gaps.iter().any(|gap| gap == "audit_unavailable"))
    {
        return Err(mismatch());
    }
    if status.state != State::Enforced || !status.policy_committed || !status.coverage_ready {
        return Err(retry("AGENTSIGHT_DEPLOYMENT_NOT_READY"));
    }
    Ok(())
}

impl TargetDeploymentClient for CgroupClient {
    fn prepare_apply(&self, plan: &TargetBindingPlan) -> Result<PreparedApply, Failure> {
        let plan = parse_plan(plan).map_err(|e| failure(&e))?;
        let AgentSightScopePlan::Cgroup { instance } = plan.scope else {
            return Err(reject("AGENTSIGHT_INVALID_SCOPE"));
        };
        if plan.schema_version != 3 || instance.validate().is_err() || !self.socket.is_absolute() {
            return Err(reject("AGENTSIGHT_INVALID_CGROUP_PLAN"));
        }
        if plan.policy.media_type != FILE_PROTECTION_POLICY_MEDIA_TYPE {
            return Err(reject("AGENTSIGHT_UNSUPPORTED_POLICY_ARTIFACT"));
        }
        let policy = file_policy(&plan.policy.content).map_err(|e| failure(&e))?;
        self.fence(&instance)?;
        let coverage_mode = self.coverage_mode(&instance, &policy)?;
        let content = plan.policy.content.into_bytes();
        let key = Cleanup {
            schema_version: 1,
            endpoint: self.socket.clone(),
            source: plan.source,
            instance,
            coverage_mode,
            digest: policy_digest(coverage_mode, &content),
        };
        Ok(PreparedApply {
            target: TargetRef {
                route: CGROUP_ROUTE.into(),
                id: key.id().to_string(),
                cleanup: serde_json::to_vec(&key)
                    .map_err(|_| reject("AGENTSIGHT_INVALID_CGROUP_PLAN"))?,
            },
            format: PREPARED.into(),
            content,
        })
    }

    fn create(&self, prepared: &PreparedApply) -> DeploymentReport {
        // PCP calls create only when it has no saved deployment. A refusal
        // before the first Apply cannot leave a Binding to detach.
        self.deploy(&[], prepared, Presence::Absent)
    }

    fn update(&self, previous: &[TargetRef], prepared: &PreparedApply) -> DeploymentReport {
        self.deploy(previous, prepared, Presence::Unknown)
    }

    fn delete(&self, targets: &[TargetRef]) -> DeploymentReport {
        let mut report = DeploymentReport {
            observations: Vec::new(),
            error: None,
        };
        let keys = match self.keys(targets) {
            Ok(keys) => keys,
            Err(error) => {
                report.error = Some(error);
                return report;
            }
        };
        for (key, target) in keys.iter().zip(targets) {
            let presence = match self.withdraw(key) {
                Ok(()) => Presence::Absent,
                Err(error) => {
                    report.error = Some(error);
                    Presence::Unknown
                }
            };
            report.observations.push(Observation {
                target: target.clone(),
                presence,
            });
        }
        report
    }
}

fn mismatch() -> Failure {
    retry("AGENTSIGHT_APPLY_RESPONSE_MISMATCH")
}
fn retry(code: &str) -> Failure {
    Failure::new(FailureKind::Retryable, code)
}
fn reject(code: &str) -> Failure {
    Failure::new(FailureKind::Rejected, code)
}
