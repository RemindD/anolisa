//! Optional hints about recent process-tree denials. Only the daemon
//! can correlate the managed PID with live policy bindings.

use crate::{admitted, config::ViolationDiagnostic, effect_fields};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    fs::{self, File},
    os::unix::fs::{FileExt, FileTypeExt, MetadataExt},
    path::Path,
    time::{Duration, Instant},
};

#[cfg(test)]
mod tests;

const QUERY_LIMIT: Duration = Duration::from_millis(250);
const MAX_REASONS: usize = 3;
const MAX_REASON_BYTES: usize = 160;

pub(super) fn invoke(
    request: &Value,
    diagnostic: &ViolationDiagnostic,
    uid: u32,
    remaining: Duration,
) -> Result<Map<String, Value>, &'static str> {
    if request["method"] != "invoke" || request["event"]["name"] != "tool.after" {
        return Err("unsupported_operation_event");
    }
    if !admitted(request, "observe") || !admitted(request, "replace_result") {
        return Err("effect_not_admitted");
    }
    let deadline = Instant::now()
        .checked_add(remaining)
        .ok_or("invalid_budget")?;
    let tool = &request["event"]["tool"];
    // Only the normalized projection carries an execution status in v1alpha2.
    // Native payloads, tool names and text cannot establish a failed call.
    let observe = || effect_fields(request, "observe", "no_diagnostic");
    if tool["result_projection"]["status"] != "error" {
        return Ok(observe());
    }
    let Some(text) =
        query(request, diagnostic, uid, deadline).and_then(|hint| replacement(tool, &hint))
    else {
        return Ok(observe());
    };
    let mut fields = effect_fields(request, "replace_result", "recent_denial");
    fields["effects"][0]["text"] = Value::String(text);
    Ok(fields)
}

// The Adapter owns the actual write. Paired projections authorize two
// aliases of one text, never two independent blocks with different content.
fn replacement(tool: &Value, hint: &str) -> Option<String> {
    let projection = &tool["result_projection"];
    let text = projection["text"].as_str()?;
    let result = &tool["result"];
    if text.trim().is_empty() || text.len() > 16 * 1024 {
        return None;
    }
    if let Some(paths) = projection.get("text_paths") {
        let [first, second] = paths.as_array()?.as_slice() else {
            return None;
        };
        if first == second
            || result.pointer(first.as_str()?)?.as_str()? != text
            || result.pointer(second.as_str()?)?.as_str()? != text
        {
            return None;
        }
    } else if !contains_text(result, text) {
        return None;
    }
    Some(format!("{text}\n\n{hint}"))
}

fn contains_text(result: &Value, text: &str) -> bool {
    match result {
        Value::String(value) => value == text,
        Value::Array(values) => values.iter().any(|v| contains_text(v, text)),
        Value::Object(values) => values.values().any(|v| contains_text(v, text)),
        _ => false,
    }
}

fn query(
    request: &Value,
    diagnostic: &ViolationDiagnostic,
    uid: u32,
    deadline: Instant,
) -> Option<String> {
    let agent = Agent::pin(&request["identity"]["instance"]["managed_target"])?;
    let directory = diagnostic.socket.parent()?;
    let owner = directory.metadata().ok()?;
    let socket = diagnostic.socket.symlink_metadata().ok()?;
    if directory.canonicalize().ok()? != directory
        || owner.uid() != uid
        || !matches!(owner.mode() & 0o777, 0o700 | 0o750)
        || !socket.file_type().is_socket()
        || socket.uid() != uid
    {
        return None;
    }
    // Reserve time for reply framing and the outer stdio deadline.
    let budget = deadline
        .checked_duration_since(Instant::now())?
        .checked_sub(Duration::from_millis(50))?
        .min(QUERY_LIMIT);
    let frame = json!({"method":"violations.query","pid":agent.pid}).to_string();
    let bytes = aw_exec::uds::exchange_with_peer_pid(
        &diagnostic.socket,
        frame.as_bytes(),
        budget,
        uid,
        32 * 1024,
        |server| same_view(server) && agent.current(),
    )
    .ok()?;
    let response: Page = serde_json::from_slice(&bytes).ok()?;
    if response.truncated || response.violations.is_empty() || !agent.current() {
        return None;
    }
    policy_hint(response)
}

fn policy_hint(page: Page) -> Option<String> {
    let mut reasons = Vec::new();
    for hit in page.violations {
        if !matches!(hit.operation.as_str(), "read" | "write" | "delete")
            || hit.policy_revision == 0
            || !uuid(&hit.binding_id)
            || hit.policy_id.as_ref().is_some_and(|id| !uuid(id))
            || hit.resource.is_some_and(|resource| !resource.valid())
        {
            return None;
        }
        // Validate the entire page even after the display limit is reached.
        if reasons.len() == MAX_REASONS {
            continue;
        }
        let Some(raw) = hit.reason else {
            continue;
        };
        let reason = display_reason(&raw);
        if !reason.is_empty() && !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    let noun = if reasons.len() > 1 { "causes" } else { "cause" };
    let detail = if reasons.is_empty() {
        "\n- An operation was recently denied in this process tree.".to_owned()
    } else {
        format!(
            " (recent denials in this process tree)\n- {}",
            reasons.join("\n- ")
        )
    };
    Some(format!(
        "[AgentSecCore] Possible policy-related {noun} of this failure{detail}"
    ))
}

// Keep each reason on one line. Paths and other details in the reason
// are visible to the model and user even when resource is null.
fn display_reason(raw: &str) -> String {
    let line = raw.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
        " ",
    );
    let text = line.trim();
    if text.len() <= MAX_REASON_BYTES {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(MAX_REASON_BYTES - '…'.len_utf8());
    format!("{}…", &text[..end])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    #[serde(default)]
    truncated: bool,
    violations: Vec<Denial>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Denial {
    binding_id: String,
    policy_id: Option<String>,
    policy_revision: u32,
    operation: String,
    resource: Option<Resource>,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resource {
    name: String,
    path_sha256: String,
}

impl Resource {
    fn valid(&self) -> bool {
        !matches!(self.name.as_str(), "" | "." | "..")
            && self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            && self.path_sha256.len() == 64
            && self.path_sha256.bytes().all(|c| c.is_ascii_hexdigit())
    }
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

// A socket in an ancestor namespace has no visible peer PID. A peer in
// a child namespace has an additional NSpid entry in our procfs view.
fn same_view(pid: u32) -> bool {
    let Ok(status) = fs::read(format!("/proc/{pid}/status")) else {
        return false;
    };
    status.split(|&b| b == b'\n').any(|line| {
        line.strip_prefix(b"NSpid:")
            .is_some_and(|ids| ids.trim_ascii() == pid.to_string().as_bytes())
    })
}

struct Agent<'a> {
    pid: u32,
    ticks: u64,
    namespace: &'a str,
    stat: File,
}

impl<'a> Agent<'a> {
    fn pin(target: &'a Value) -> Option<Self> {
        let process = &target["reference"];
        if target["kind"] != "linux_process"
            || !matches!(
                target["provenance"].as_str()?,
                "platform_confirmed" | "peer_verified"
            )
            || process["boot_id"]
                != fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .ok()?
                    .trim()
            || !same_view(std::process::id())
        {
            return None;
        }
        let pid = u32::try_from(process["pid"].as_u64()?).ok()?;
        let agent = Self {
            pid,
            ticks: process["start_ticks"].as_u64()?,
            namespace: process["pid_namespace"].as_str()?,
            stat: File::open(format!("/proc/{pid}/stat")).ok()?,
        };
        agent.current().then_some(agent)
    }

    fn current(&self) -> bool {
        self.check().is_some()
    }

    fn check(&self) -> Option<()> {
        let dir = format!("/proc/{}", self.pid);
        let ns = Path::new(self.namespace);
        let root = fs::metadata(format!("{dir}/root")).ok()?;
        let ours = fs::metadata("/").ok()?;
        if fs::read_link("/proc/self/ns/pid").ok()? != ns
            || fs::read_link(format!("{dir}/ns/pid")).ok()? != ns
            || fs::read_link(format!("{dir}/ns/mnt")).ok()?
                != fs::read_link("/proc/self/ns/mnt").ok()?
            || (root.dev(), root.ino()) != (ours.dev(), ours.ino())
        {
            return None;
        }
        // A held procfs handle cannot retarget a recycled PID. The comm
        // field can contain ')' and non-UTF-8 bytes.
        let mut buf = [0; 4096];
        let size = self.stat.read_at(&mut buf, 0).ok()?;
        let fields = buf[..size].rsplit(|&b| b == b')').next()?;
        let mut fields = std::str::from_utf8(fields).ok()?.split_ascii_whitespace();
        if matches!(fields.next()?, "Z" | "X" | "x") {
            return None;
        }
        (fields.nth(18)?.parse::<u64>().ok()? == self.ticks).then_some(())
    }
}
