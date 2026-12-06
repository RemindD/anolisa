//! Exercise the private enforcer transport with scripted, bounded responses.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use asc_agentsight_client::{AgentSightClient, CGROUP_ROUTE, CgroupClient};
use asc_agentsight_protocol::FILE_PROTECTION_POLICY_MEDIA_TYPE;
use asc_policy_target_contracts::TargetDeploymentClient;
use asc_policy_types::target::{FailureKind, Presence, TargetBindingPlan};
use common::{BOOT_ID, ID7, ID8, Identity, Wire, plan};
use serde_json::{Value, json};
use uuid::Uuid;

const REG: &str = "90000000-0000-4000-8000-000000000001";
const POLICY: &str = "00000000-0000-4000-8000-000000000002";
const POD: &str = "a0000000-0000-4000-8000-000000000003";

fn target() -> Value {
    json!({"registration_id":REG,"kernel_boot_id":BOOT_ID,"pod_uid":POD,
        "container_id":format!("containerd://{}","e".repeat(64)),
        "hierarchy":"v1_memory","cgroup_id":u64::MAX.to_string(),
        "root_level":4,"include_descendants":true,"file_view_generation":17})
}

fn deletion() -> Value {
    json!({"version":1,"topology_mode":"static_at_apply","targets":[{
        "kind":"exact_file","path":"/private","protections":{"delete":true,"ordinary_write":false},"exclusions":[]}]})
}

fn file_plan(revision: u32, policy: &Value, hierarchy: Option<&str>) -> TargetBindingPlan {
    let mut plan = plan(revision);
    let mut doc: Value = serde_json::from_slice(&plan.content).unwrap();
    doc["source"]["policyRevision"] = json!(revision - 6);
    if let Some(hierarchy) = hierarchy {
        doc["schemaVersion"] = json!(3);
        doc["scope"] = json!({"kind":"cgroup","instance":{
            "containerId":target()["container_id"], "containerName":"agent",
            "podUid":POD,"bootId":BOOT_ID,"hierarchy":hierarchy,"cgroupId":u64::MAX}});
    }
    doc["policy"] =
        json!({"mediaType":FILE_PROTECTION_POLICY_MEDIA_TYPE,"content":policy.to_string()});
    plan.content = serde_json::to_vec(&doc).unwrap();
    plan
}

fn container_plan(revision: u32) -> TargetBindingPlan {
    file_plan(revision, &deletion(), Some("memory_v1"))
}

fn caps() -> Value {
    json!({"cgroup":{"delete":true},"hierarchies":["v1_memory","v2_unified"],
        "target_registration":true,"file_resolution":true,"kernel_enforcement":true,
        "include_descendants":true,"enforcer_restart_recovery":true,
        "exact_file_delete_protection":true,"directory_tree_delete_protection":true,
        "directory_tree":false})
}

fn syscall_caps(read: bool, write: bool) -> Value {
    let mut options = caps();
    options["cgroup"] = json!({"read":read,"write":write,"delete":true,
        "coverage_modes":["file_syscalls"]});
    options
}

fn status(id: &str, generation: u32) -> Value {
    json!({"target":target(),"binding_id":id,"policy_id":POLICY,
        "policy_revision":if id==ID7 {"1"} else {"2"},"generation":generation,
        "state":"enforced","policy_committed":true,"coverage_ready":true,
        "audit_ready":false,"gaps":["audit_unavailable"]})
}

fn terminal(state: &str) -> Value {
    let mut s = status(ID7, 1);
    s["state"] = json!(state);
    s["policy_committed"] = json!(false);
    s["coverage_ready"] = json!(false);
    if state == "superseded" {
        s["superseded_by_binding_id"] = json!(ID8);
    }
    s
}

fn ok(response: &str, data: Value) -> Value {
    let mut result = json!({"Ok":{"response":"cgroup","data":{"response":response}}});
    result["Ok"]["data"]["data"] = data;
    result
}

fn error(code: &str) -> Value {
    json!({"Err":{"code":code,"message":"not for status projection"}})
}

fn server(replies: Vec<Value>, run: impl FnOnce(&CgroupClient, &Path)) -> Vec<Value> {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("enforcer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let thread = std::thread::spawn(move || {
        let mut requests = vec![];
        for result in replies {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["protocol_version"], 5);
            let id = Uuid::parse_str(req["request_id"].as_str().unwrap()).unwrap();
            assert!(!id.is_nil());
            assert_eq!(req["command"]["command"], "cgroup");
            let params = req["command"]["params"].as_object().unwrap();
            assert_eq!(params.len(), 1);
            assert!(params.contains_key("operation"));
            requests.push(req["command"]["params"]["operation"].clone());
            if !result.is_null() {
                let id = if result == json!("wrong_id") {
                    Uuid::nil()
                } else {
                    id
                };
                let result = if id.is_nil() {
                    ok("capabilities", caps())
                } else {
                    result
                };
                writeln!(
                    stream,
                    "{}",
                    json!({"protocol_version":5,"request_id":id,"result":result})
                )
                .unwrap();
            }
        }
        requests
    });
    run(&CgroupClient::new(&socket, |_| Ok(true)), &socket);
    // An unused scripted reply must fail this test instead of blocking accept().
    drop(UnixStream::connect(&socket));
    thread.join().unwrap()
}

#[test]
fn cgroup_registers_only_the_kernel_identity_and_preserves_the_pid_policy_body() {
    let mut policy: Value = serde_json::from_str(include_str!(
        "../../../fixtures/clients/agentsight/file-protection-v1.json"
    ))
    .unwrap();
    policy["targets"][0]["protections"]["read"] = json!(true);
    let pid = AgentSightClient::with_dependencies(Wire::new([]), Identity::default());
    let prepared = pid.prepare_apply(&file_plan(7, &policy, None)).unwrap();
    let envelope: Value = serde_json::from_slice(&prepared.content).unwrap();
    let bytes: Vec<u8> = serde_json::from_value(envelope["request"].clone()).unwrap();
    let request: Value = serde_json::from_slice(&bytes).unwrap();
    for (local, wire) in [("memory_v1", "v1_memory"), ("unified_v2", "v2_unified")] {
        let mut signed = target();
        signed["hierarchy"] = json!(wire);
        let mut receipt = status(ID7, 1);
        receipt["target"] = signed.clone();
        receipt["coverage_mode"] = json!("file_syscalls");
        let calls = server(
            vec![
                ok("capabilities", syscall_caps(true, true)),
                ok("registered", signed),
                ok("bindings", json!([])),
                ok("binding", receipt),
            ],
            |c, _| {
                let plan = file_plan(7, &policy, Some(local));
                assert!(pid.prepare_apply(&plan).is_err());
                let data = c.prepare_apply(&plan).unwrap();
                assert_eq!(data.target.route, CGROUP_ROUTE);
                assert_eq!(data.target.id, ID7);
                assert!(!String::from_utf8_lossy(&data.target.cleanup).contains("/workspace"));
                let report = c.create(&data);
                assert_eq!(report.error, None);
                assert_eq!(report.observations[0].presence, Presence::Present);
            },
        );
        assert_eq!(calls[0], json!({"command":"get_capabilities"}));
        assert_eq!(
            calls[1],
            json!({"command":"register_cgroup_target","params":{
            "kernel_boot_id":BOOT_ID,"hierarchy":wire,"cgroup_id":u64::MAX.to_string()}})
        );
        assert_eq!(calls[2], json!({"command":"list_bindings"}));
        assert_eq!(
            calls[3],
            json!({"command":"apply_cgroup_file_policy","params":{
            "registration_id":REG,"binding_id":ID7,"policy_id":POLICY,"policy_revision":"1",
            "expected_generation":0,"policy_mode":"enforce","file_view_generation":17,
            "coverage_mode":"file_syscalls",
            "file_protection_policy":request["file_protection_policy"]}})
        );
        assert_eq!(calls[3]["params"]["file_protection_policy"], policy);
    }
}

#[test]
fn ordinary_file_rules_use_one_explicit_mode_for_the_whole_revision() {
    for kind in ["exact_file", "directory_tree"] {
        for mask in 1_u8..8 {
            let (read, write, delete) = (mask & 1 != 0, mask & 2 != 0, mask & 4 != 0);
            let mut policy = deletion();
            policy["targets"][0]["kind"] = json!(kind);
            policy["targets"][0]["protections"] =
                json!({"read":read,"ordinary_write":write,"delete":delete});
            let mut receipt = status(ID7, 1);
            if read || write {
                receipt["coverage_mode"] = json!("file_syscalls");
                receipt["audit_ready"] = json!(true);
                receipt["gaps"] = json!(["existing_memory_mappings_outside_scope"]);
            }
            let calls = server(
                vec![
                    ok("capabilities", syscall_caps(read, write)),
                    ok("registered", target()),
                    ok("bindings", json!([])),
                    ok("binding", receipt.clone()),
                    ok("registered", target()),
                    ok("bindings", json!([receipt])),
                ],
                |c, _| {
                    let plan = file_plan(7, &policy, Some("memory_v1"));
                    let prepared = c.prepare_apply(&plan).unwrap();
                    assert_eq!(c.create(&prepared).error, None);
                    assert_eq!(c.create(&prepared).error, None);
                },
            );
            let apply = &calls[3]["params"];
            assert_eq!(
                apply["coverage_mode"].as_str(),
                (read || write).then_some("file_syscalls")
            );
            let rule = &apply["file_protection_policy"]["targets"][0];
            assert_eq!(rule["kind"], kind);
            assert_eq!(rule["protections"]["read"].as_bool().unwrap_or(false), read);
            assert_eq!(rule["protections"]["ordinary_write"], write);
            assert_eq!(rule["protections"]["delete"], delete);
            assert_eq!(calls.last().unwrap()["command"], "list_bindings");
        }
    }
}

#[test]
fn syscall_receipts_must_match_on_apply_recovery_and_withdrawal() {
    let mut policy = deletion();
    policy["targets"][0]["protections"]["read"] = json!(true);
    let mut full = status(ID7, 1);
    full["target"]["hierarchy"] = json!("v2_unified");
    let calls = server(
        vec![
            ok("capabilities", syscall_caps(true, false)),
            ok("registered", full["target"].clone()),
            ok("bindings", json!([])),
            ok("binding", full.clone()),
            ok("registered", full["target"].clone()),
            ok("bindings", json!([full])),
            ok("binding", full),
        ],
        |c, _| {
            let data = c
                .prepare_apply(&file_plan(7, &policy, Some("unified_v2")))
                .unwrap();
            for report in [c.create(&data), c.create(&data), c.delete(&[data.target])] {
                assert_eq!(
                    report.error.unwrap().code,
                    "AGENTSIGHT_APPLY_RESPONSE_MISMATCH"
                );
                assert_eq!(report.observations[0].presence, Presence::Unknown);
            }
        },
    );
    assert_eq!(calls.last().unwrap()["command"], "get_binding");
}

#[test]
fn refuses_a_mixed_or_unsupported_policy_before_any_registration() {
    let mut mixed = deletion();
    mixed["targets"][0]["protections"]["read"] = json!(true);
    mixed["targets"][0]["protections"]["ordinary_write"] = json!(true);
    let mut legacy = caps();
    legacy["file_syscall_read_protection"] = json!(true);
    legacy["file_syscall_write_protection"] = json!(true);
    let mut wrong_mode = syscall_caps(true, true);
    wrong_mode["cgroup"]["coverage_modes"] = json!(["full"]);
    let mut missing_mode = syscall_caps(true, true);
    missing_mode["cgroup"]
        .as_object_mut()
        .unwrap()
        .remove("coverage_modes");
    let mut disabled_delete = syscall_caps(true, true);
    disabled_delete["cgroup"]["delete"] = json!(false);
    let mut missing_delete = syscall_caps(true, true);
    missing_delete["exact_file_delete_protection"] = json!(false);
    for (options, code) in [
        (legacy, "AGENTSIGHT_FILE_READ_PROTECTION_UNAVAILABLE"),
        (wrong_mode, "AGENTSIGHT_FILE_SYSCALLS_UNAVAILABLE"),
        (missing_mode, "AGENTSIGHT_FILE_SYSCALLS_UNAVAILABLE"),
        (disabled_delete, "AGENTSIGHT_DELETE_PROTECTION_UNAVAILABLE"),
        (missing_delete, "AGENTSIGHT_DELETE_PROTECTION_UNAVAILABLE"),
    ] {
        server(vec![ok("capabilities", options)], |c, _| {
            let plan = file_plan(7, &mixed, Some("memory_v1"));
            assert_eq!(c.prepare_apply(&plan).unwrap_err().code, code);
        });
    }
    for (op, code) in [
        ("read", "AGENTSIGHT_FILE_READ_PROTECTION_UNAVAILABLE"),
        (
            "ordinary_write",
            "AGENTSIGHT_ORDINARY_WRITE_PROTECTION_UNAVAILABLE",
        ),
    ] {
        let mut mixed = deletion();
        mixed["targets"][0]["protections"][op] = json!(true);
        server(vec![ok("capabilities", caps())], |c, _| {
            let error = c
                .prepare_apply(&file_plan(7, &mixed, Some("memory_v1")))
                .unwrap_err();
            assert_eq!(error.code, code);
            assert_eq!(error.kind, FailureKind::Rejected);
        });
    }
    for flag in [
        "kernel_enforcement",
        "file_resolution",
        "enforcer_restart_recovery",
        "target_registration",
        "include_descendants",
        "exact_file_delete_protection",
    ] {
        let mut limited = caps();
        limited[flag] = json!(false);
        server(vec![ok("capabilities", limited)], |c, _| {
            assert_eq!(
                c.prepare_apply(&container_plan(7)).unwrap_err().kind,
                FailureKind::Rejected
            );
        });
    }
}

#[test]
fn replay_fences_endpoint_instance_and_payload_before_mutations() {
    server(vec![ok("capabilities", caps())], |c, path| {
        let mut data = c.prepare_apply(&container_plan(7)).unwrap();
        assert_eq!(
            CgroupClient::new(path, |_| Ok(false))
                .create(&data)
                .error
                .unwrap()
                .code,
            "AGENTSIGHT_CGROUP_IDENTITY_CHANGED"
        );
        assert_eq!(
            CgroupClient::new(path.with_extension("other"), |_| Ok(true))
                .delete(&[data.target.clone()])
                .error
                .unwrap()
                .code,
            "AGENTSIGHT_ENDPOINT_MISMATCH"
        );
        let mut changed = data.clone();
        let mut key: Value = serde_json::from_slice(&changed.target.cleanup).unwrap();
        assert!(key.get("coverageMode").is_none());
        key["coverageMode"] = json!("file_syscalls");
        changed.target.cleanup = serde_json::to_vec(&key).unwrap();
        assert_eq!(
            c.create(&changed).error.unwrap().code,
            "AGENTSIGHT_INVALID_PREPARED"
        );
        data.content.push(b' ');
        assert_eq!(
            c.create(&data).error.unwrap().code,
            "AGENTSIGHT_INVALID_PREPARED"
        );
    });
    let mut wrong = target();
    wrong["container_id"] = json!(format!("containerd://{}", "f".repeat(64)));
    server(
        vec![ok("capabilities", caps()), ok("registered", wrong)],
        |c, _| {
            let p = c.prepare_apply(&container_plan(7)).unwrap();
            assert_eq!(
                c.create(&p).error.unwrap().code,
                "AGENTSIGHT_CGROUP_TARGET_MISMATCH"
            );
        },
    );
}

#[test]
fn only_a_correlated_complete_enforcement_receipt_can_mark_a_binding_ready() {
    server(vec![json!("wrong_id")], |c, _| {
        assert_eq!(
            c.prepare_apply(&container_plan(7)).unwrap_err().code,
            "AGENTSIGHT_CGROUP_REQUEST_MISMATCH"
        );
    });
    for (field, value) in [
        ("state", json!("committed_partial")),
        ("state", json!("degraded")),
        ("policy_committed", json!(false)),
        ("coverage_ready", json!(false)),
        ("generation", json!(9)),
        ("policy_revision", json!("23")),
        ("coverage_mode", json!("file_syscalls")),
        ("binding_id", json!(ID8)),
    ] {
        let mut receipt = status(ID7, 1);
        receipt[field] = value;
        server(
            vec![
                ok("capabilities", caps()),
                ok("registered", target()),
                ok("bindings", json!([])),
                ok("binding", receipt),
            ],
            |c, _| {
                let p = c.prepare_apply(&container_plan(7)).unwrap();
                let report = c.create(&p);
                assert!(report.error.is_some());
                assert_eq!(report.observations[0].presence, Presence::Unknown);
            },
        );
    }
}

#[test]
fn replacement_uses_the_active_generation_and_checks_precise_retirement() {
    for valid in [true, false] {
        let mut prior = terminal("superseded");
        if !valid {
            prior["superseded_by_binding_id"] = json!(POD);
        }
        let calls = server(
            vec![
                ok("capabilities", caps()),
                ok("capabilities", caps()),
                ok("registered", target()),
                ok("bindings", json!([status(ID7, 1)])),
                ok("binding", status(ID8, 2)),
                ok("binding", prior),
            ],
            |c, _| {
                let a = c.prepare_apply(&container_plan(7)).unwrap();
                let b = c.prepare_apply(&container_plan(8)).unwrap();
                let report = c.update(&[a.target], &b);
                if valid {
                    assert!(report.error.is_none());
                    assert!(
                        report
                            .observations
                            .iter()
                            .any(|o| o.target.id == ID7 && o.presence == Presence::Absent)
                    );
                    assert!(
                        report
                            .observations
                            .iter()
                            .any(|o| o.target.id == ID8 && o.presence == Presence::Present)
                    );
                } else {
                    assert_eq!(
                        report.error.unwrap().code,
                        "AGENTSIGHT_PRIOR_BINDING_UNCONFIRMED"
                    );
                }
            },
        );
        assert_eq!(calls[4]["command"], "apply_cgroup_file_policy");
        assert_eq!(calls[4]["params"]["binding_id"], ID8);
        assert_eq!(calls[4]["params"]["expected_generation"], 1);
        assert_eq!(
            calls[5],
            json!({"command":"get_binding","params":{"binding_id":ID7}})
        );
    }
}

#[test]
fn a_refused_replacement_keeps_the_prior_binding_and_an_uncertain_one_is_reconciled() {
    for (response, presence) in [
        (error("file_view_unavailable"), Presence::Absent),
        (error("commit_indeterminate"), Presence::Unknown),
        (Value::Null, Presence::Unknown),
    ] {
        let mut script = vec![
            ok("capabilities", caps()),
            ok("capabilities", caps()),
            ok("registered", target()),
            ok("bindings", json!([status(ID7, 1)])),
            response,
        ];
        if presence == Presence::Unknown {
            script.extend([
                ok("registered", target()),
                ok("bindings", json!([terminal("superseded"), status(ID8, 2)])),
                ok("binding", terminal("superseded")),
            ]);
        }
        let calls = server(script, |c, _| {
            let a = c.prepare_apply(&container_plan(7)).unwrap();
            let b = c.prepare_apply(&container_plan(8)).unwrap();
            let report = c.update(std::slice::from_ref(&a.target), &b);
            let err = report.error.unwrap();
            assert!(!err.code.contains("not for status"));
            assert_eq!(report.observations.len(), 1);
            assert_eq!(report.observations[0].target, b.target);
            assert_eq!(report.observations[0].presence, presence);
            if presence == Presence::Unknown {
                assert_eq!(err.kind, FailureKind::Retryable);
                assert!(c.update(&[a.target], &b).error.is_none());
            }
        });
        assert_eq!(
            calls
                .iter()
                .filter(|r| r["command"] == "apply_cgroup_file_policy")
                .count(),
            1
        );
        assert!(
            calls
                .iter()
                .all(|r| r["command"] != "detach_cgroup_file_policy")
        );
    }
}

#[test]
fn does_not_take_over_another_binding_or_replay_a_terminal_version() {
    for item in [status(ID7, 1), terminal("detached")] {
        let terminal = item["state"] == "detached";
        let calls = server(
            vec![
                ok("capabilities", caps()),
                ok("registered", target()),
                ok("bindings", json!([item])),
            ],
            |c, _| {
                let data = c
                    .prepare_apply(&container_plan(if terminal { 7 } else { 8 }))
                    .unwrap();
                let report = c.create(&data);
                assert!(report.error.is_some());
                if !terminal {
                    assert_eq!(
                        report.error.unwrap().code,
                        "AGENTSIGHT_CGROUP_BINDING_CONFLICT"
                    );
                    assert_eq!(report.observations[0].presence, Presence::Absent);
                }
            },
        );
        assert_eq!(calls.last().unwrap()["command"], "list_bindings");
    }
}

#[test]
fn detach_is_versioned_release_requires_a_retired_container_and_not_found_is_unknown() {
    for retired in [false, true] {
        let mut script = vec![
            ok("capabilities", caps()),
            ok("binding", status(ID7, 1)),
            ok("detached", terminal("detached")),
        ];
        if retired {
            script.push(ok("released", json!({"registration_id":REG})));
        } else {
            script.extend([
                ok("capabilities", caps()),
                ok("registered", target()),
                ok("bindings", json!([terminal("detached")])),
                ok("binding", status(ID8, 2)),
            ]);
        }
        let calls = server(script, |c, path| {
            let p = c.prepare_apply(&container_plan(7)).unwrap();
            let ended = CgroupClient::new(path, |_| Ok(false));
            let cleanup = if retired { &ended } else { c };
            let report = cleanup.delete(&[p.target]);
            assert!(report.error.is_none());
            assert_eq!(report.observations[0].presence, Presence::Absent);
            if !retired {
                let p = c.prepare_apply(&container_plan(8)).unwrap();
                assert!(c.create(&p).error.is_none());
            }
        });
        assert_eq!(
            calls[2],
            json!({"command":"detach_cgroup_file_policy","params":{"registration_id":REG,"binding_id":ID7,"expected_generation":1}})
        );
        if retired {
            assert_eq!(
                calls[3],
                json!({"command":"release_cgroup_target","params":{"registration_id":REG}})
            );
        } else {
            assert_eq!(calls[6]["params"]["expected_generation"], 1);
        }
    }
    server(
        vec![ok("capabilities", caps()), error("not_found")],
        |c, _| {
            let p = c.prepare_apply(&container_plan(7)).unwrap();
            let report = c.delete(&[p.target]);
            assert_eq!(report.error.unwrap().code, "AGENTSIGHT_NOT_FOUND");
            assert_eq!(report.observations[0].presence, Presence::Unknown);
        },
    );
}

#[test]
fn a_registration_refusal_does_not_invent_a_binding_or_clear_a_previous_attempt() {
    server(
        vec![
            ok("capabilities", caps()),
            error("target_identity_unavailable"),
            error("target_identity_unavailable"),
            error("target_stale"),
            ok("registered", target()),
            ok("bindings", json!([])),
            error("target_identity_unavailable"),
        ],
        |c, _| {
            let p = c.prepare_apply(&container_plan(7)).unwrap();
            let rejected = c.create(&p);
            let err = rejected.error.unwrap();
            assert_eq!(err.code, "AGENTSIGHT_TARGET_IDENTITY_UNAVAILABLE");
            assert_eq!(err.kind, FailureKind::Retryable);
            assert_eq!(rejected.observations[0].presence, Presence::Absent);
            let uncertain = c.update(&[], &p);
            assert_eq!(uncertain.observations[0].presence, Presence::Unknown);
            let stale = c.create(&p).error.unwrap();
            assert_eq!(stale.code, "AGENTSIGHT_TARGET_STALE");
            assert_eq!(stale.kind, FailureKind::Rejected);
            let apply = c.create(&p).error.unwrap();
            assert_eq!(apply.code, "AGENTSIGHT_TARGET_IDENTITY_UNAVAILABLE");
            assert_eq!(apply.kind, FailureKind::Rejected);
        },
    );
}
