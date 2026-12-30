//! The diagnostic operation is available with no scanner or management channel.

use super::*;

fn example() -> Value {
    serde_yaml_ng::from_str(include_str!("../../examples/aw.violations.yaml")).unwrap()
}

fn offline(request: Value) -> Value {
    protocol::run(
        request,
        Path::new(""),
        Path::new(""),
        Duration::from_secs(2),
    )
}

#[test]
fn diagnostic_only_example_needs_no_cli_or_management_socket() {
    let example = example();
    let spec = &example["spec"];
    let [step] = spec["events"]["tool.after"]["steps"]
        .as_array()
        .unwrap()
        .as_slice()
    else {
        panic!("expected only the diagnostic step");
    };
    let provider = &spec["providers"]["security"];
    assert_eq!(step["provider"], "security");
    assert_eq!(step["operation"], "inject_violation_reason");
    assert_eq!(
        provider["transport"]["argv"],
        json!(["/absolute/path/to/aw-provider-sec-core"])
    );
    assert_eq!(provider["include_process_identity"], true);
    assert!(step.get("match").is_none());
    assert!(spec["events"]["tool.after"].get("match").is_none());
    assert!(provider["config"].get("pii").is_none());
    let response =
        offline(json!({"api_version":VERSION,"method":"describe","request_id":"describe"}));
    assert_eq!(
        response["operations"],
        json!([
            {"name":"check_session_dir","events":["tool.before"],"effects":["observe","block"]},
            {"name": step["operation"], "events": ["tool.after"], "effects": step["effects"]}
        ])
    );

    let mut req = protocol::invocation(
        "lookup",
        "inject_violation_reason",
        provider["config"].clone(),
        json!({
            "name":"tool.after","agent":{"adapter":"qwenpaw","binding_id":"target","instance_id":"instance"},
            "session_id":"session","tool":{"name":"lookup","native_name":"lookup","call_id":"call",
                "input":{},"result":{"content":[{"type":"text","text":"error"}]},
                "result_projection":{"text":"error","status":"error","content_origin":"api_response"}},"native":{}
        }),
    );
    req["allowed_effects"] = step["effects"].clone();
    assert_eq!(offline(req.clone())["effects"][0]["type"], "observe");
    for (field, value, code) in [
        (
            "operation",
            json!("scan_tool_output"),
            "socket_path_required",
        ),
        ("config", config(), "violation_diagnostic_not_configured"),
        ("allowed_effects", json!(["observe"]), "effect_not_admitted"),
        (
            "allowed_effects",
            json!(["replace_result"]),
            "effect_not_admitted",
        ),
    ] {
        let mut invalid = req.clone();
        invalid[field] = value;
        assert_eq!(offline(invalid)["error_code"], code);
    }
    let mut before = invocation();
    before["config"] = provider["config"].clone();
    before["operation"] = step["operation"].clone();
    assert_eq!(
        offline(before.clone())["error_code"],
        "unsupported_operation_event"
    );
    before["operation"] = json!("check_session_dir");
    assert_eq!(offline(before)["error_code"], "session_dir_not_configured");
}

#[test]
fn diagnostic_config_requires_a_dedicated_socket() {
    let req = json!({"api_version":VERSION,"method":"validate_config","request_id":"v",
        "config":example()["spec"]["providers"]["security"]["config"]});
    let validate = |req: &Value| offline(req.clone());
    assert_eq!(validate(&req)["status"], "ok");
    let socket = Path::new(
        req["config"]["violation_diagnostic"]["socket"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(
        protocol::run(req.clone(), Path::new(""), socket, Duration::from_secs(2))["error_code"],
        "invalid_config"
    );
    for (field, value) in [
        ("socket", json!("file-denial.sock")),
        ("socket", json!("/run/daemon.sock")),
        ("tool", json!("native:qwenpaw:read_file")),
        ("pii", json!({})),
        ("path_pointer", json!("/file_path")),
    ] {
        let mut invalid = req.clone();
        invalid["config"]["violation_diagnostic"][field] = value;
        assert_eq!(validate(&invalid)["error_code"], "invalid_config");
    }
}
