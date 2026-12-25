use serde_json::json;

use super::super::ruleset::Change;
use super::*;

fn small_world() -> World {
    let mut world = World {
        nodes: 1,
        ..World::default()
    };
    world.namespace("shop", &[("team", "a")]);
    world.namespace("ops", &[("team", "b")]);
    let http = || {
        vec![NamedPort {
            name: "http".into(),
            protocol: Protocol::Tcp,
            port: 8080,
        }]
    };
    world.pod(
        "shop",
        "web",
        &[("app", "web")],
        &["10.42.0.2", "fd00:42::2"],
        http(),
        0,
    );
    world.pod("shop", "db", &[("app", "db")], &["10.42.0.3"], vec![], 0);
    world.pod(
        "ops",
        "probe",
        &[("app", "probe")],
        &["10.42.1.2", "fd00:42:1::2"],
        vec![],
        0,
    );
    world.policy(
        "shop",
        "web",
        &json!({
            "podSelector": {"matchLabels": {"app": "web"}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {"from": [{"namespaceSelector": {"matchLabels": {"team": "b"}}},
                    {"ipBlock": {"cidr": "192.168.0.0/16", "except": ["192.168.1.0/24"]}},
                    {"ipBlock": {"cidr": "fd00:1::/64"}}],
                 "ports": [{"port": "http"}, {"port": 443}, {"port": 8000, "endPort": 8010},
                    {"protocol": "UDP"}]},
            ],
            "egress": [{"to": [{"podSelector": {"matchLabels": {"app": "db"}}}]}, {"ports": [{"port": 53, "protocol": "UDP"}]}],
        }),
    );
    world.policy("shop", "deny", &json!({"podSelector": {}}));
    world
}

/// Compares with `tests/small-world.nft`; `V8S_NODE_BLESS=1` rewrites the file.
#[test]
fn the_whole_table_in_one_transaction() {
    let script = compile(&small_world().seen_from(0), &FAMILIES).script();
    let path = format!(
        "{}/src/network/policy/tests/small-world.nft",
        env!("CARGO_MANIFEST_DIR")
    );
    if std::env::var_os("V8S_NODE_BLESS").is_some() {
        std::fs::write(&path, &script).unwrap();
    }
    assert_eq!(script, std::fs::read_to_string(&path).unwrap());
}

#[test]
fn one_family_has_no_trace_of_the_other() {
    let script = compile(&small_world().seen_from(0), &[Family::V4]).script();
    // The one rule every node has: a pod's link-local address is no way around its rules.
    let script: String = script
        .lines()
        .filter(|line| !line.contains("ip6 saddr fe80::"))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert!(!script.contains("ip6") && !script.contains("v6") && !script.contains("fd00"));
    assert!(script.contains("add element inet v8s-policy set-5-v4 { 10.42.1.2 }\n"));
    assert!(script.contains("ingress-1 ip saddr @set-5-v4 meta l4proto udp goto ingress-passed\n"));
}

#[test]
fn pods_and_namespaces_only_move_elements() {
    let mut world = small_world();
    let loaded = compile(&world.seen_from(0), &FAMILIES);
    assert_eq!(loaded.change_from(Some(&loaded)), Change::Nothing);
    assert_eq!(loaded.change_from(None), Change::Structure);

    world.pod(
        "ops",
        "probe",
        &[("app", "probe")],
        &["10.42.1.9"],
        vec![],
        0,
    );
    world.pod("shop", "web2", &[("app", "web")], &["10.42.0.4"], vec![], 0);
    world.namespace("shop", &[("team", "b")]);
    let next = compile(&world.seen_from(0), &FAMILIES);
    let change = next.change_from(Some(&loaded));
    assert_eq!(
        next.update_script(&change).unwrap(),
        "add element inet v8s-policy set-0-v4 { 10.42.0.4 }
add element inet v8s-policy set-1-v4 { 10.42.0.4 }
add element inet v8s-policy set-2-v4 { 10.42.0.4 }
add element inet v8s-policy set-3-v4 { 10.42.0.4 }
delete element inet v8s-policy set-5-v4 { 10.42.1.2 }
delete element inet v8s-policy set-5-v6 { fd00:42:1::2 }
add element inet v8s-policy set-5-v4 { 10.42.0.2, 10.42.0.3, 10.42.0.4, 10.42.1.9 }
add element inet v8s-policy set-5-v6 { fd00:42::2 }
"
    );

    world.policy("ops", "deny", &json!({"podSelector": {}}));
    let with_policy = compile(&world.seen_from(0), &FAMILIES);
    assert_eq!(with_policy.change_from(Some(&next)), Change::Structure);
    assert_eq!(with_policy.update_script(&Change::Structure), None);
}

#[test]
fn nothing_from_the_api_reaches_the_script_as_text() {
    let hostile = [
        "x\"; flush ruleset; #",
        "a\nadd rule inet v8s-policy forward-egress drop",
        "} ; delete table inet v8s-node ; {",
        "@set-0-v4",
        "$(reboot)",
    ];
    let mut world = World {
        nodes: 1,
        ..World::default()
    };
    // Label keys and values the API would not store select nothing; the names of
    // namespaces, pods, policies and ports arrive as they are.
    for (i, text) in hostile.iter().enumerate() {
        let app = format!("v{i}");
        world.namespace(text, &[("ns", app.as_str())]);
        world.pod(
            text,
            text,
            &[("app", app.as_str())],
            &[&format!("10.42.0.{}", i + 2)],
            vec![NamedPort {
                name: (*text).into(),
                protocol: Protocol::Tcp,
                port: 80,
            }],
            0,
        );
        let unread = world.policy_in_part(
            text,
            text,
            &json!({
                "podSelector": {"matchLabels": {"app": app}},
                "ingress": [{
                    "from": [
                        {"namespaceSelector": {"matchLabels": {"ns": app}},
                         "podSelector": {"matchExpressions": [{"key": "app", "operator": "In", "values": [app]}]}},
                        {"podSelector": {"matchLabels": {*text: text}}},
                    ],
                    "ports": [{"port": text, "protocol": text}, {"port": text}],
                }],
            }),
        );
        let parts: Vec<_> = unread
            .iter()
            .map(|t| t.split_once(": ").unwrap().0)
            .collect();
        assert_eq!(
            parts,
            ["spec.ingress[0].from[1]", "spec.ingress[0].ports[0]"]
        );
    }
    let loaded = compile(&world.seen_from(0), &FAMILIES);
    world.pod(
        hostile[0],
        "other",
        &[("app", "v0")],
        &["10.42.0.77"],
        vec![],
        0,
    );
    let next = compile(&world.seen_from(0), &FAMILIES);
    let change = next.change_from(Some(&loaded));
    let update = next
        .update_script(&change)
        .unwrap_or_else(|| panic!("{change:?}"));
    assert!(update.contains("10.42.0.77"));
    let script = format!("{}{update}", loaded.script());
    assert!(
        script.contains("ip daddr . th dport @set-"),
        "named ports are in use"
    );
    let allowed = |c: char| c.is_ascii_alphanumeric() || " \n{}.,:;@-_*".contains(c);
    // What the agent's own rules have beyond that.
    let rest = script
        .replace("(syn | ack) != syn", "")
        .replace(" == 0", "");
    assert!(rest.chars().all(allowed), "{script}");
    for line in script.lines() {
        let words = [
            "add table ",
            "delete table ",
            "add set ",
            "add element ",
            "delete element ",
            "add chain ",
            "add rule ",
        ];
        assert!(
            words.iter().any(|word| line
                .strip_prefix(word)
                .is_some_and(|rest| rest.starts_with("inet v8s-policy"))),
            "{line}"
        );
        assert!(!line.contains("flush") && !line.contains("reboot") && !line.contains("v8s-node"));
    }
}
