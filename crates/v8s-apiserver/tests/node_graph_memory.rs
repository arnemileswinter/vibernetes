#![allow(clippy::unwrap_used, reason = "test code")]

//! What the node authorizer keeps in memory about the pods of a cluster.

use bytes::Bytes;
use peak_alloc::PeakAlloc;
use serde_json::json;
use v8s_apiserver::authn::UserInfo;
use v8s_apiserver::authz::{Attributes, Authorizer};
use v8s_apiserver::registry::Registry;
use v8s_store::{Config, Expect, Memory, Op, Store};

#[global_allocator]
static ALLOCATOR: PeakAlloc = PeakAlloc;

const PODS: usize = 1000;
const LARGEST: usize = 2 << 20;
/// The names that fit into the largest request, and what the index may keep of them.
const NAMES: usize = 95_000;
const LARGEST_OF_ONE_POD: usize = 8 << 20;

#[tokio::test]
async fn the_index_is_small_for_many_pods_and_for_one_that_names_very_much() {
    let config = Registry::store_config(Config::default());
    let store = Store::open(Box::new(Memory::new()), config).unwrap();
    let registry = Registry::new(store.clone());
    let pods = registry.catalog().served("", "pods").unwrap();
    for i in 0..PODS {
        let name = format!("web-7c5ddbdf54-{i:05}");
        let pod = json!({
            "metadata": {"name": name, "namespace": "apps"},
            "spec": {
                "nodeName": format!("node-{}", i % 10),
                "serviceAccountName": "default",
                "volumes": [
                    {"name": "s", "secret": {"secretName": name}},
                    {"name": "c", "configMap": {"name": name}},
                    {"name": "t", "projected": {"sources": [
                        {"configMap": {"name": "kube-root-ca.crt"}},
                    ]}},
                ],
            },
        });
        let put = Op::Put {
            key: pods.key(Some("apps"), &name),
            value: pod.to_string().into(),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        store.commit(vec![put]).await.unwrap();
    }
    let user = UserInfo {
        name: "system:node:node-1".to_owned(),
        groups: vec!["system:nodes".to_owned()],
        ..UserInfo::default()
    };
    let authorizer = registry.authorizer();
    let may_read = |name: &str| {
        let attributes = Attributes {
            user: &user,
            verb: "get",
            is_resource_request: true,
            path: "",
            namespace: "apps",
            api_group: "",
            api_version: "v1",
            resource: "secrets",
            subresource: "",
            name,
            field_selector: "",
            label_selector: "",
        };
        authorizer.authorize(&attributes).is_allowed()
    };
    let before = ALLOCATOR.current_usage();
    assert!(may_read("web-7c5ddbdf54-00001"));
    let kept = ALLOCATOR.current_usage().saturating_sub(before);
    assert!(!may_read("web-7c5ddbdf54-00002"));
    eprintln!("memory: {} KiB for {PODS} pods", kept / 1024);
    assert!(kept < LARGEST, "{kept} bytes");

    let names: Vec<_> = (0..NAMES)
        .map(|i| json!({"secretRef": {"name": format!("{i:05x}")}}))
        .collect();
    let greedy = json!({
        "metadata": {"name": "greedy", "namespace": "apps"},
        "spec": {"nodeName": "node-1", "containers": [{"envFrom": names}]},
    });
    let text = Bytes::from(greedy.to_string());
    drop((greedy, names));
    assert!(text.len() < 3 << 20);
    let key = pods.key(Some("apps"), "greedy");
    let put = Op::Put {
        key: key.clone(),
        value: text,
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    store.commit(vec![put]).await.unwrap();
    let before = ALLOCATOR.current_usage();
    assert!(may_read("00abc"));
    let kept = ALLOCATOR.current_usage().saturating_sub(before);
    eprintln!("memory: {} KiB for one pod with {NAMES} names", kept / 1024);
    assert!(kept < LARGEST_OF_ONE_POD, "{kept} bytes");

    let delete = Op::Delete {
        key,
        last: None,
        revision_at: None,
        expect: Expect::Any,
    };
    store.commit(vec![delete]).await.unwrap();
    assert!(!may_read("00abc"));
    assert!(may_read("web-7c5ddbdf54-00001"));
    let left = ALLOCATOR.current_usage().saturating_sub(before);
    eprintln!("memory: {} KiB left of it", left / 1024);
    assert!(left < LARGEST, "{left} bytes");
}
