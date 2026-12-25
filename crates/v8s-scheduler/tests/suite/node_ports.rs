use serde_json::{Value, json};
use v8s_scheduler::plugins::node_ports::{REASON, filter};

use crate::support::{plain_node, pod, with_pods};

// Each port is PROTOCOL/IP/PORT.
fn ports(list: &[&str]) -> Value {
    let ports: Vec<Value> = list
        .iter()
        .map(|port| {
            let parts: Vec<&str> = port.split('/').collect();
            json!({"protocol": parts[0], "hostIP": parts[1], "hostPort": parts[2].parse::<i32>().unwrap()})
        })
        .collect();
    json!({"containers": [{"name": "c", "ports": ports}]})
}

#[test]
fn host_port_conflicts() {
    let cases: &[(&str, &[&str], &[&str], bool)] = &[
        ("nothing wanted", &[], &["TCP/0.0.0.0/8001"], true),
        (
            "other port",
            &["UDP/127.0.0.1/8080"],
            &["UDP/127.0.0.1/9090"],
            true,
        ),
        (
            "same udp port",
            &["UDP/127.0.0.1/8080"],
            &["UDP/127.0.0.1/8080"],
            false,
        ),
        (
            "same tcp port",
            &["TCP/127.0.0.1/8080"],
            &["TCP/127.0.0.1/8080"],
            false,
        ),
        (
            "different host ip",
            &["TCP/127.0.0.1/8080"],
            &["TCP/127.0.0.2/8080"],
            true,
        ),
        (
            "different protocol",
            &["UDP/127.0.0.1/8080"],
            &["TCP/127.0.0.1/8080"],
            true,
        ),
        (
            "second udp port conflict",
            &["UDP/127.0.0.1/8000", "UDP/127.0.0.1/8080"],
            &["UDP/127.0.0.1/8080"],
            false,
        ),
        (
            "first tcp port conflict",
            &["TCP/127.0.0.1/8001", "UDP/127.0.0.1/8080"],
            &["TCP/127.0.0.1/8001", "UDP/127.0.0.1/8081"],
            false,
        ),
        (
            "wildcard wanted",
            &["TCP/0.0.0.0/8001"],
            &["TCP/127.0.0.1/8001"],
            false,
        ),
        (
            "wildcard among wanted",
            &["TCP/10.0.10.10/8001", "TCP/0.0.0.0/8001"],
            &["TCP/127.0.0.1/8001"],
            false,
        ),
        (
            "wildcard in use",
            &["TCP/127.0.0.1/8001"],
            &["TCP/0.0.0.0/8001"],
            false,
        ),
        (
            "wildcard in use, other protocol",
            &["UDP/127.0.0.1/8001"],
            &["TCP/0.0.0.0/8001"],
            true,
        ),
        (
            "wildcard in use, both protocols",
            &["UDP/127.0.0.1/8001"],
            &["TCP/0.0.0.0/8001", "UDP/0.0.0.0/8001"],
            false,
        ),
    ];
    for (name, wanted, used, fits) in cases {
        let existing = pod("existing", json!({}), ports(used));
        let node = with_pods(plain_node("n", json!({})), &[&existing]);
        let result = filter(&pod("p", json!({}), ports(wanted)), &node);
        assert_eq!(result.is_ok(), *fits, "{name}");
        if let Err(rejection) = result {
            assert!(!rejection.unresolvable, "{name}");
            assert_eq!(rejection.reasons, [REASON], "{name}");
        }
    }
}

#[test]
fn unset_ip_and_protocol_mean_wildcard_and_tcp() {
    let existing = pod("existing", json!({}), ports(&["TCP/0.0.0.0/80"]));
    let node = with_pods(plain_node("n", json!({})), &[&existing]);
    let wanted = pod(
        "p",
        json!({}),
        json!({"containers": [{"name": "c", "ports": [{"hostPort": 80, "containerPort": 80}]}]}),
    );
    assert!(filter(&wanted, &node).is_err());
}

#[test]
fn only_restartable_init_containers_hold_host_ports() {
    let existing = pod("existing", json!({}), ports(&["TCP/0.0.0.0/8001"]));
    let node = with_pods(plain_node("n", json!({})), &[&existing]);
    let init = |restart_policy: Value| {
        pod(
            "p",
            json!({}),
            json!({"initContainers": [{
                "name": "i",
                "restartPolicy": restart_policy,
                "ports": [{"hostPort": 8001, "containerPort": 8001, "protocol": "TCP"}],
            }]}),
        )
    };
    assert!(filter(&init(Value::Null), &node).is_ok());
    assert!(filter(&init(json!("Always")), &node).is_err());
}
