use super::*;
use serde_json::json;
use std::io::Write;
use std::net::TcpListener;
use std::thread;

const UID: &str = "8745b87b-ecac-4c19-a698-010eb39642a8";

#[test]
fn only_the_named_running_container_and_native_observer_supply_ids() {
    let agent = "a".repeat(64);
    let own = "b".repeat(64);
    let entry = |name: &str, id: &str| json!({"name":name,"containerID":format!("containerd://{id}"),"state":{"running":{}},"ready":false});
    let mut pod = json!({"containerStatuses":[entry("sibling",&own),entry("agent",&agent)],"initContainerStatuses":[entry("osharness",&own)]});
    let statuses: Status = serde_json::from_value(pod.clone()).unwrap();
    assert_eq!(statuses.target("agent").unwrap(), Some(agent.as_str()));
    assert_eq!(statuses.observer("osharness").unwrap(), own);
    pod["containerStatuses"][1]["containerID"] = json!("containerd://a");
    let statuses: Status = serde_json::from_value(pod.clone()).unwrap();
    assert!(statuses.target("agent").is_err());
    pod["containerStatuses"][1]["state"] = json!({"waiting":{}});
    assert!(
        serde_json::from_value::<Status>(pod.clone())
            .unwrap()
            .target("agent")
            .is_err()
    );
    pod["containerStatuses"][1]["state"] = json!({"terminated":{}});
    assert!(
        serde_json::from_value::<Status>(pod)
            .unwrap()
            .target("agent")
            .unwrap()
            .is_none()
    );
}

#[test]
fn named_watch_relist_distinguishes_forbidden_absence_and_uid_replacement() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut token = tempfile::NamedTempFile::new().unwrap();
    write!(token, "fixture").unwrap();
    let source = Source {
        namespace: "default".into(),
        pod_name: "pod-a".into(),
        uid: UID.into(),
        name: "agent".into(),
        observer: "osharness".into(),
        api: format!("http://{addr}"),
        token_file: token.path().into(),
        http: Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap(),
        directory: None,
        probe: Mutex::new(None),
    };
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for (code, body) in [
            (410, json!({})),
            (403, json!({})),
            (
                404,
                json!({"reason":"NotFound","details":{"kind":"pods","name":"another-pod"}}),
            ),
            (
                404,
                json!({"reason":"NotFound","details":{"kind":"pods","name":"pod-a"}}),
            ),
            (
                200,
                json!({"metadata":{"namespace":"default","name":"pod-a","uid":"a168fab6-f93d-4e62-b3ef-809658be4a40","resourceVersion":"12"}}),
            ),
        ] {
            let (mut conn, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            requests.push(line.clone());
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            let body = body.to_string();
            write!(
                conn,
                "HTTP/1.1 {code} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        requests
    });
    source.watch("11").unwrap();
    assert!(source.pod().is_err());
    assert!(source.pod().is_err());
    assert!(source.pod().unwrap().is_none());
    let pod = source.pod().unwrap();
    assert_eq!(source.observe(pod.as_ref()).unwrap(), (None, "12".into()));
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains("fieldSelector=metadata.name%3Dpod-a")
            && requests[0].contains("resourceVersion=11")
    );
    assert!(
        requests[1..]
            .iter()
            .all(|r| r.starts_with("GET /api/v1/namespaces/default/pods/pod-a "))
    );
}
