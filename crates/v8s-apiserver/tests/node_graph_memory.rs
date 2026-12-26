#![allow(clippy::unwrap_used, reason = "test code")]

//! What the node authorizer keeps in memory about the pods of a cluster.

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

#[tokio::test]
async fn the_index_of_a_thousand_pods_is_small() {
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
}
