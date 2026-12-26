use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{Event, Pod};
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, DeleteOptions, ListOptions, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::selector::Selector;
use v8s_proxy::{Stage, Tables};

use super::super::super::nft::fake::Recorded;
use super::super::ruleset::Element;
use super::super::{NAMESPACES, NETWORK_POLICIES, Policies, PolicyError, REPAIR_PERIOD};
use super::*;
use crate::api::PODS;

struct Fixture {
    client: Arc<FakeClient>,
    nft: Arc<Recorded>,
    policies: Arc<Policies>,
}

fn pod_object(namespace: &str, name: &str, app: &str, node: &str, ip: Option<&str>) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"namespace": namespace, "name": name, "labels": {"app": app}},
        "spec": {"nodeName": node, "containers": [{"name": "c", "image": "i"}]},
        "status": ip.map_or(json!({}), |ip| json!({"podIPs": [{"ip": ip}]})),
    })
}

impl Fixture {
    fn new() -> Self {
        Self::with(Steps::default())
    }

    fn with(steps: Steps) -> Self {
        let owner = Arc::new(Tables::default()).owner(Stage::Policy);
        let mut policies = Policies::new("n1", vec![Family::V4], owner);
        policies.steps = steps;
        Self {
            client: Arc::new(FakeClient::new()),
            nft: Arc::new(Recorded::default()),
            policies: Arc::new(policies),
        }
    }

    /// Starts an agent that finds a sandbox for every pod of the node, with the address in
    /// the pod's status.
    fn start(&self) -> tokio::task::JoinHandle<()> {
        self.start_with(true)
    }

    fn start_with(&self, sandboxes: bool) -> tokio::task::JoinHandle<()> {
        let (client, nft, policies) =
            (self.client.clone(), self.nft.clone(), self.policies.clone());
        tokio::spawn(async move {
            let running = if sandboxes {
                Self::sandboxes(&client).await
            } else {
                Vec::new()
            };
            policies.adopt(running).await;
            policies.run(client, &*nft).await;
        })
    }

    async fn sandboxes(client: &FakeClient) -> Vec<(String, Sandbox)> {
        let (every, options) = (ResourceScope::all(PODS), ListOptions::default());
        let pods = client.list(&every, &options).await.unwrap();
        let mut running = Vec::new();
        for object in pods.items {
            let pod: Pod = object.decode().unwrap();
            let ips: Vec<IpAddr> = pod
                .status
                .iter()
                .flat_map(|status| status.pod_ips.iter().flatten())
                .map(|entry| entry.ip.parse().unwrap())
                .collect();
            if pod.spec.unwrap().node_name.as_deref() == Some("n1") && !ips.is_empty() {
                let sandbox = Sandbox {
                    pod: (object.meta.namespace.clone(), object.meta.name.clone()),
                    uid: Some(object.meta.uid.clone()),
                    labels: object.meta.labels.clone(),
                    ports: Box::default(),
                    ips,
                };
                running.push((format!("sandbox-of-{}", object.meta.uid), sandbox));
            }
        }
        running
    }

    /// The pod as the API has it.
    async fn pod(&self, namespace: &str, name: &str) -> Pod {
        let target = ResourceRef::namespaced(PODS, namespace.to_owned(), name.to_owned());
        self.client.get(&target).await.unwrap().decode().unwrap()
    }

    async fn announce(&self, sandbox: &str, pod: &Pod, ip: &str) {
        let ips = [ip.parse().unwrap()];
        let announced = self.policies.announce(&*self.nft, sandbox, pod, &ips);
        announced.await.unwrap();
    }

    /// The sets of the kernel that an address is in.
    async fn sets_of(&self, ip: &str) -> Vec<usize> {
        let ip = Element::Address(ip.parse().unwrap());
        let state = self.policies.state.lock().await;
        let sets = state.loaded.as_ref().unwrap().elements.iter().enumerate();
        sets.filter(|(_, elements)| elements.contains(&ip))
            .map(|(set, _)| set)
            .collect()
    }

    async fn create(&self, resource: &v8s_api::ident::GroupVersionResource, object: &Value) {
        let namespace = object["metadata"]["namespace"].as_str();
        let scope = match namespace {
            Some(namespace) => ResourceScope::namespaced(resource.clone(), namespace),
            None => ResourceScope::all(resource.clone()),
        };
        self.client
            .create(
                &scope,
                Bytes::from(object.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn namespace(&self, name: &str) {
        let object = json!({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": name, "labels": {"kubernetes.io/metadata.name": name}}});
        self.create(&NAMESPACES, &object).await;
    }

    async fn policy(&self, namespace: &str, name: &str, spec: &Value) {
        let object = json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"namespace": namespace, "name": name}, "spec": spec});
        self.create(&NETWORK_POLICIES, &object).await;
    }

    async fn events(&self, namespace: &str) -> Vec<Event> {
        let scope = ResourceScope::namespaced(crate::api::EVENTS, namespace);
        let list = self.client.list(&scope, &ListOptions::default()).await;
        let items = list.unwrap().items;
        items.iter().map(|event| event.decode().unwrap()).collect()
    }

    async fn settle(&self) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn allow_from(app: &str) -> Value {
    json!({"podSelector": {"matchLabels": {"app": "web"}},
        "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": app}}}]}]})
}

#[tokio::test(start_paused = true)]
async fn loads_everything_once_and_then_only_what_changes() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    fixture
        .create(
            &PODS,
            &pod_object("shop", "web", "web", "n1", Some("10.42.0.2")),
        )
        .await;
    fixture
        .create(&PODS, &pod_object("shop", "pending", "client", "n2", None))
        .await;
    let running = fixture.start();
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    assert!(scripts[0].starts_with("add table inet v8s-policy\ndelete table inet v8s-policy\n"));
    assert!(scripts[0].contains("add element inet v8s-policy set-0-v4 { 10.42.0.2 }\n"));
    assert!(
        scripts[0].contains(
            "add rule inet v8s-policy ingress-0 ip saddr @set-3-v4 goto ingress-passed\n"
        )
    );

    // A pod of another node that the policy lets in.
    fixture
        .create(
            &PODS,
            &pod_object("shop", "client", "client", "n2", Some("10.42.1.5")),
        )
        .await;
    fixture.settle().await;
    assert_eq!(
        fixture.nft.take(),
        ["add element inet v8s-policy set-3-v4 { 10.42.1.5 }\n"]
    );

    // An event that changes nothing policies look at.
    fixture
        .client
        .patch(
            &ResourceRef::namespaced(PODS, "shop".to_owned(), "client".to_owned()),
            v8s_api::client::Patch::merge(r#"{"metadata":{"annotations":{"a":"b"}}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    fixture.settle().await;
    assert!(fixture.nft.take().is_empty());

    fixture
        .client
        .delete(
            &ResourceRef::namespaced(PODS, "shop".to_owned(), "client".to_owned()),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    fixture.settle().await;
    assert_eq!(
        fixture.nft.take(),
        ["delete element inet v8s-policy set-3-v4 { 10.42.1.5 }\n"]
    );

    fixture
        .policy("shop", "deny", &json!({"podSelector": {}}))
        .await;
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].starts_with("add table inet v8s-policy\ndelete table"));
    assert!(scripts[0].contains("add chain inet v8s-policy ingress-1\n"));

    // The table is loaded anew from time to time, whatever became of it.
    tokio::time::sleep(REPAIR).await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].starts_with("add table inet v8s-policy\ndelete table"));
    running.abort();
}

const REPAIR: Duration = Duration::from_secs(61);

fn typed(object: &Value) -> Pod {
    serde_json::from_value(object.clone()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_new_pod_is_under_its_policies_before_it_is_announced_as_ready() {
    let fixture = Fixture::new();
    let web = typed(&pod_object("shop", "web", "web", "n1", None));
    let ip: IpAddr = "10.42.0.7".parse().unwrap();

    // Before the policies are known nothing is loaded, and no pod is let through.
    let early = fixture
        .policies
        .announce(&*fixture.nft, "sandbox-0", &web, &[ip])
        .await;
    assert!(matches!(early, Err(PolicyError::NotSynced)));
    assert!(fixture.nft.take().is_empty());

    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    let running = fixture.start();
    fixture.settle().await;
    assert_eq!(fixture.nft.take().len(), 1);

    // The API does not know the pod's address; the sandbox's is enough.
    fixture
        .policies
        .announce(&*fixture.nft, "sandbox-1", &web, &[ip])
        .await
        .unwrap();
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1);
    for set in [0, 2] {
        assert!(
            scripts[0].contains(&format!(
                "add element inet v8s-policy set-{set}-v4 {{ 10.42.0.7 }}\n"
            )),
            "{scripts:?}"
        );
    }

    // The same address arriving through the API changes nothing.
    fixture
        .create(
            &PODS,
            &pod_object("shop", "web", "web", "n1", Some("10.42.0.7")),
        )
        .await;
    fixture.settle().await;
    assert!(fixture.nft.take().is_empty());

    // A kernel that refuses means the pod is not covered: it must not start.
    fixture.nft.fail.store(true, Ordering::Relaxed);
    let other = typed(&pod_object("shop", "web2", "web", "n1", None));
    let refused = fixture
        .policies
        .announce(
            &*fixture.nft,
            "sandbox-2",
            &other,
            &["10.42.0.8".parse().unwrap()],
        )
        .await;
    assert!(matches!(refused, Err(PolicyError::Nft(_))));
    fixture.nft.fail.store(false, Ordering::Relaxed);

    // A pod in the host network is the node.
    let mut host = pod_object("shop", "host", "web", "n1", None);
    host["spec"]["hostNetwork"] = json!(true);
    fixture
        .policies
        .announce(
            &*fixture.nft,
            "sandbox-3",
            &typed(&host),
            &["192.168.1.1".parse().unwrap()],
        )
        .await
        .unwrap();
    assert!(fixture.nft.take().is_empty());

    // The pod is deleted in the API while its sandbox still runs: it stays covered until
    // the sandbox is gone.
    fixture
        .client
        .delete(
            &ResourceRef::namespaced(PODS, "shop".to_owned(), "web".to_owned()),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    fixture.settle().await;
    assert!(fixture.nft.take().is_empty());
    fixture.policies.withdraw("sandbox-1").await;
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].contains("delete element inet v8s-policy set-0-v4 { 10.42.0.7 }\n"));
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_pod_whose_start_was_given_up_leaves_nothing_in_the_kernel() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    let running = fixture.start();
    fixture.settle().await;
    fixture.nft.take();

    // The kernel took the address, but nobody was left to hear it.
    fixture.nft.hang.store(true, Ordering::Relaxed);
    let web = typed(&pod_object("shop", "web", "web", "n1", None));
    let ips: [IpAddr; 1] = ["10.42.0.7".parse().unwrap()];
    let announced = fixture
        .policies
        .announce(&*fixture.nft, "sandbox-1", &web, &ips);
    let patience = Duration::from_millis(10);
    tokio::time::timeout(patience, announced).await.unwrap_err();
    assert!(fixture.nft.take()[0].contains("10.42.0.7"));
    fixture.nft.hang.store(false, Ordering::Relaxed);

    fixture.policies.withdraw("sandbox-1").await;
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    assert!(scripts[0].starts_with("add table inet v8s-policy\ndelete table"));
    assert!(!scripts[0].contains("10.42.0.7"));
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_pod_is_not_let_through_on_the_strength_of_a_table_that_is_gone() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    let running = fixture.start();
    fixture.settle().await;
    let web = typed(&pod_object("shop", "web", "web", "n1", None));
    let ips: [IpAddr; 1] = ["10.42.0.7".parse().unwrap()];
    let announce = || {
        fixture
            .policies
            .announce(&*fixture.nft, "sandbox-1", &web, &ips)
    };
    announce().await.unwrap();
    fixture.nft.take();
    // Nothing about the pod is new, but the kernel no longer knows it.
    announce().await.unwrap();
    assert!(fixture.nft.take().is_empty());
    fixture.nft.flush();
    announce().await.unwrap();
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].starts_with("add table inet v8s-policy\ndelete table"));
    assert!(scripts[0].contains("add element inet v8s-policy set-0-v4 { 10.42.0.7 }\n"));
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_policy_isolates_its_pods_and_is_reported_once() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    for (name, app, ip) in [("web", "web", "10.42.0.7"), ("db", "db", "10.42.0.8")] {
        fixture
            .create(&PODS, &pod_object("shop", name, app, "n1", Some(ip)))
            .await;
    }
    let mut later = allow_from("client");
    later["ingress"][0]["schedule"] = json!("nightly");
    fixture.policy("shop", "web", &later).await;
    let running = fixture.start();
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1);
    assert!(scripts[0].contains("add element inet v8s-policy set-0-v4 { 10.42.0.7 }\n"));
    assert!(!scripts[0].contains("add rule inet v8s-policy ingress-0 "));

    let policy = ResourceRef::namespaced(NETWORK_POLICIES, "shop".to_owned(), "web".to_owned());
    // A change elsewhere in the policy is no news.
    fixture
        .client
        .patch(
            &policy,
            v8s_api::client::Patch::merge(r#"{"metadata":{"labels":{"a":"b"}}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    fixture.settle().await;
    let told = fixture.events("shop").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].reason.as_deref(), Some("UnreadableNetworkPolicy"));
    assert_eq!(told[0].count, Some(1));
    let about = &told[0].involved_object;
    assert_eq!(
        (about.kind.as_deref(), about.name.as_deref()),
        (Some("NetworkPolicy"), Some("web"))
    );
    assert!(
        told[0]
            .message
            .as_deref()
            .unwrap()
            .ends_with("spec.ingress[0].schedule: unknown field"),
        "{told:?}"
    );
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_policy_that_panics_is_closed_and_the_others_are_enforced() {
    fn read(bytes: &[u8]) -> (Policy, Vec<String>) {
        let panics = String::from_utf8_lossy(bytes).contains("broken");
        assert!(!panics, "boom");
        Policy::read(bytes)
    }
    let fixture = Fixture::with(Steps {
        read,
        ..Steps::default()
    });
    for namespace in ["ops", "shop"] {
        fixture.namespace(namespace).await;
    }
    for (namespace, app, ip) in [
        ("shop", "web", "10.42.0.7"),
        ("shop", "db", "10.42.0.8"),
        ("shop", "late", "10.42.0.9"),
        ("ops", "probe", "10.42.0.10"),
    ] {
        let pod = pod_object(namespace, app, app, "n1", Some(ip));
        fixture.create(&PODS, &pod).await;
    }
    let of_db = json!({"podSelector": {"matchLabels": {"app": "db"}},
        "policyTypes": ["Ingress"], "ingress": [{}]});
    fixture.policy("shop", "broken", &of_db).await;
    let of_unknown = json!({"podSelector": ["probe"], "ingress": [{}]});
    fixture.policy("ops", "broken", &of_unknown).await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    let running = fixture.start();
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    for line in [
        "add element inet v8s-policy set-0-v4 { 10.42.0.7, 10.42.0.8, 10.42.0.10 }\n",
        "add element inet v8s-policy set-1-v4 { 10.42.0.8, 10.42.0.10 }\n",
        "add rule inet v8s-policy ingress-2 ip saddr @set-5-v4 goto ingress-passed\n",
    ] {
        assert!(scripts[0].contains(line), "{line}: {scripts:?}");
    }
    for chain in ["ingress-0", "ingress-1", "egress-0", "egress-1"] {
        let rule = format!("add rule inet v8s-policy {chain} ");
        assert!(!scripts[0].contains(&rule), "{rule}: {scripts:?}");
    }
    for namespace in ["ops", "shop"] {
        let told = fixture.events(namespace).await;
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0].reason.as_deref(), Some("UnreadableNetworkPolicy"));
        assert_eq!(told[0].involved_object.name.as_deref(), Some("broken"));
        let message = told[0].message.as_deref().unwrap();
        assert!(message.ends_with("reading it panicked"), "{message}");
    }

    let of_late = json!({"podSelector": {"matchLabels": {"app": "late"}}});
    fixture.policy("shop", "late", &of_late).await;
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    assert!(scripts[0].contains("10.42.0.9"), "{scripts:?}");
    assert!(!running.is_finished());
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_policy_that_panics_when_applied_closes_its_namespace_and_is_reported_once() {
    fn selects(selector: &Selector, labels: &StringMap) -> bool {
        assert!(selector.to_string() != "app=db", "boom");
        selector.matches(labels)
    }
    let fixture = Fixture::with(Steps {
        selects,
        ..Steps::default()
    });
    for (namespace, app, ip) in [
        ("shop", "web", "10.42.0.7"),
        ("shop", "db", "10.42.0.8"),
        ("ops", "web", "10.42.0.10"),
        ("ops", "probe", "10.42.0.11"),
    ] {
        let pod = pod_object(namespace, app, app, "n1", Some(ip));
        fixture.create(&PODS, &pod).await;
    }
    for namespace in ["ops", "shop"] {
        fixture.namespace(namespace).await;
        let web = allow_from("client");
        fixture.policy(namespace, "web", &web).await;
    }
    let of_db = json!({"podSelector": {"matchLabels": {"app": "db"}}, "ingress": [{}]});
    fixture.policy("shop", "broken", &of_db).await;
    let running = fixture.start();
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    for line in [
        "add element inet v8s-policy set-0-v4 { 10.42.0.7, 10.42.0.8, 10.42.0.10 }\n",
        "add element inet v8s-policy set-1-v4 { 10.42.0.7, 10.42.0.8 }\n",
    ] {
        assert!(scripts[0].contains(line), "{line}: {scripts:?}");
    }

    // A new pod of the namespace is closed as well before it starts.
    let late = typed(&pod_object("shop", "late", "late", "n1", None));
    let ips: [IpAddr; 1] = ["10.42.0.9".parse().unwrap()];
    fixture
        .policies
        .announce(&*fixture.nft, "sandbox-1", &late, &ips)
        .await
        .unwrap();
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    for set in [0, 1] {
        let line = format!("add element inet v8s-policy set-{set}-v4 {{ 10.42.0.9 }}\n");
        assert!(scripts[0].contains(&line), "{line}: {scripts:?}");
    }

    tokio::time::sleep(REPAIR).await;
    let told = fixture.events("shop").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].count, Some(1));
    assert_eq!(told[0].reason.as_deref(), Some("UnreadableNetworkPolicy"));
    let about = &told[0].involved_object;
    assert_eq!(about.name.as_deref(), Some("broken"));
    assert!(about.uid.as_deref().is_some_and(|uid| !uid.is_empty()));
    assert!(fixture.events("ops").await.is_empty());
    assert!(!running.is_finished());
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_panics_stays_under_its_policies() {
    fn pod(labels: &StringMap, pod: &[u8], node: &str) -> Option<PodInfo> {
        assert!(labels.get("app") != Some("db"), "boom");
        PodInfo::of(labels, pod, node)
    }
    let fixture = Fixture::with(Steps {
        pod,
        ..Steps::default()
    });
    fixture.namespace("shop").await;
    fixture
        .policy("shop", "deny", &json!({"podSelector": {}}))
        .await;
    for (app, ip) in [("web", "10.42.0.7"), ("db", "10.42.0.8")] {
        let pod = pod_object("shop", app, app, "n1", Some(ip));
        fixture.create(&PODS, &pod).await;
    }
    let running = fixture.start();
    fixture.settle().await;
    let scripts = fixture.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    let isolated = "add element inet v8s-policy set-0-v4 { 10.42.0.7, 10.42.0.8 }\n";
    assert!(scripts[0].contains(isolated), "{scripts:?}");
    assert!(!running.is_finished());
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_restarted_agent_leaves_the_table_alone_until_it_knows_everything() {
    struct NoPolicies(Arc<FakeClient>);
    impl Client for NoPolicies {
        fn get<'a>(
            &'a self,
            target: &'a ResourceRef,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<v8s_api::client::Object>>
        {
            self.0.get(target)
        }
        fn list<'a>(
            &'a self,
            scope: &'a ResourceScope,
            options: &'a v8s_api::client::ListOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<v8s_api::client::ObjectList>>
        {
            if scope.gvr == NETWORK_POLICIES {
                return Box::pin(std::future::ready(Err(
                    v8s_api::status::Status::bad_request("down"),
                )));
            }
            self.0.list(scope, options)
        }
        fn watch<'a>(
            &'a self,
            scope: &'a ResourceScope,
            options: &'a v8s_api::client::WatchOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<v8s_api::client::WatchStream>>
        {
            self.0.watch(scope, options)
        }
        fn create<'a>(
            &'a self,
            scope: &'a ResourceScope,
            body: Bytes,
            options: &'a WriteOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<v8s_api::client::Object>>
        {
            self.0.create(scope, body, options)
        }
        fn create_subresource<'a>(
            &'a self,
            target: &'a ResourceRef,
            body: Bytes,
            options: &'a WriteOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<Bytes>> {
            self.0.create_subresource(target, body, options)
        }
        fn update<'a>(
            &'a self,
            target: &'a ResourceRef,
            body: Bytes,
            options: &'a WriteOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<v8s_api::client::Object>>
        {
            self.0.update(target, body, options)
        }
        fn patch<'a>(
            &'a self,
            target: &'a ResourceRef,
            patch: v8s_api::client::Patch,
            options: &'a WriteOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<v8s_api::client::Object>>
        {
            self.0.patch(target, patch, options)
        }
        fn delete<'a>(
            &'a self,
            target: &'a ResourceRef,
            options: &'a DeleteOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<Option<v8s_api::client::Object>>>
        {
            self.0.delete(target, options)
        }
        fn delete_collection<'a>(
            &'a self,
            scope: &'a ResourceScope,
            selection: &'a v8s_api::client::ListOptions,
            options: &'a DeleteOptions,
        ) -> v8s_api::client::BoxFuture<'a, v8s_api::client::Result<()>> {
            self.0.delete_collection(scope, selection, options)
        }
    }

    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture
        .create(
            &PODS,
            &pod_object("shop", "web", "web", "n1", Some("10.42.0.2")),
        )
        .await;
    let (nft, policies) = (fixture.nft.clone(), fixture.policies.clone());
    let client: Arc<dyn Client> = Arc::new(NoPolicies(fixture.client.clone()));
    policies.adopt(Vec::new()).await;
    let running = tokio::spawn(async move { policies.run(client, &*nft).await });
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(
        fixture.nft.take().is_empty(),
        "pods and namespaces alone load nothing"
    );
    running.abort();
}

/// In the sets of [`allow_from`] for `client`: the isolated pods, who they are, and who
/// may reach them.
const ISOLATED: [usize; 2] = [0, 2];
const ALLOWED: [usize; 1] = [3];

#[tokio::test(start_paused = true)]
async fn an_agent_that_does_not_know_the_running_sandboxes_leaves_the_table_alone() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    let web = pod_object("shop", "web", "web", "n1", Some("10.42.0.2"));
    fixture.create(&PODS, &web).await;
    let (client, nft, policies) = (
        fixture.client.clone(),
        fixture.nft.clone(),
        fixture.policies.clone(),
    );
    let running = tokio::spawn(async move { policies.run(client, &*nft).await });
    // Not at a multiple of the time between two repairs, which would load it twice.
    tokio::time::sleep(REPAIR_PERIOD * 5 / 2).await;
    assert!(fixture.nft.take().is_empty());

    // One that stopped since the runtime was asked is not taken in.
    let mut found = Fixture::sandboxes(&fixture.client).await;
    let mut stopped = found[0].1.clone();
    stopped.ips = vec!["10.42.0.3".parse().unwrap()];
    found.push(("stopped".to_owned(), stopped));
    fixture.policies.withdraw("stopped").await;
    fixture.policies.adopt(found).await;
    fixture.settle().await;
    assert_eq!(fixture.nft.take().len(), 1);
    assert_eq!(fixture.sets_of("10.42.0.2").await, ISOLATED);
    assert!(fixture.sets_of("10.42.0.3").await.is_empty());
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn the_address_in_the_status_of_a_pod_of_this_node_is_not_the_pods() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    for (name, ip) in [("client", "10.42.0.2"), ("web", "10.42.0.3")] {
        let pod = pod_object("shop", name, name, "n1", Some(ip));
        fixture.create(&PODS, &pod).await;
    }
    let running = fixture.start_with(false);
    fixture.settle().await;
    for ip in ["10.42.0.2", "10.42.0.3"] {
        assert!(fixture.sets_of(ip).await.is_empty(), "{ip} is nobody's");
    }

    let client = fixture.pod("shop", "client").await;
    fixture.announce("s1", &client, "10.42.0.9").await;
    assert_eq!(fixture.sets_of("10.42.0.9").await, ALLOWED);
    assert!(fixture.sets_of("10.42.0.2").await.is_empty());

    let other = typed(&pod_object("shop", "other", "other", "n1", None));
    fixture.announce("s2", &other, "10.42.0.2").await;
    tokio::time::sleep(REPAIR).await;
    assert!(fixture.sets_of("10.42.0.2").await.is_empty());
    assert_eq!(fixture.sets_of("10.42.0.9").await, ALLOWED);
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn after_a_reboot_every_pod_is_judged_by_its_new_address() {
    let fixture = Fixture::new();
    for namespace in ["shop", "ops"] {
        fixture.namespace(namespace).await;
    }
    fixture.policy("shop", "web", &allow_from("client")).await;
    let pods = [
        ("shop", "client"),
        ("shop", "web"),
        ("ops", "client"),
        ("shop", "other"),
        ("ops", "web"),
    ];
    let address = |n: usize| format!("10.42.0.{}", n + 2);
    for (n, (namespace, app)) in pods.iter().enumerate() {
        let pod = pod_object(namespace, app, app, "n1", Some(&address(n)));
        fixture.create(&PODS, &pod).await;
    }
    let running = fixture.start_with(false);
    fixture.settle().await;

    for shift in 1..pods.len() {
        let mut made = Vec::new();
        for n in 0..pods.len() {
            // Whose sandbox comes n-th, and gets the n-th address.
            let (namespace, app) = pods[(n + shift) % pods.len()];
            let pod = fixture.pod(namespace, app).await;
            let id = format!("{shift}-{namespace}-{app}");
            fixture.announce(&id, &pod, &address(n)).await;
            made.push(match (namespace, app) {
                ("shop", "client") => &ALLOWED[..],
                ("shop", "web") => &ISOLATED[..],
                _ => &[],
            });
            for (n, sets) in made.iter().enumerate() {
                assert_eq!(fixture.sets_of(&address(n)).await, *sets, "{shift} {n}");
            }
        }
        tokio::time::sleep(REPAIR).await;
        for (n, sets) in made.iter().enumerate() {
            assert_eq!(fixture.sets_of(&address(n)).await, *sets, "{shift} {n}");
        }
    }
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn an_address_two_pods_of_other_nodes_claim_is_let_in_when_both_may() {
    let fixture = Fixture::new();
    fixture.namespace("shop").await;
    fixture.policy("shop", "web", &allow_from("client")).await;
    for (name, app, ip) in [
        ("stale", "client", "10.42.1.2"),
        ("holder", "other", "10.42.1.2"),
        ("one", "client", "10.42.1.3"),
        ("two", "client", "10.42.1.3"),
        // What the status of a pod of this node says is no claim.
        ("alone", "client", "10.42.1.4"),
    ] {
        let pod = pod_object("shop", name, app, "n2", Some(ip));
        fixture.create(&PODS, &pod).await;
    }
    let local = pod_object("shop", "local", "other", "n1", Some("10.42.1.4"));
    fixture.create(&PODS, &local).await;
    let running = fixture.start_with(false);
    fixture.settle().await;
    assert!(fixture.sets_of("10.42.1.2").await.is_empty());
    assert_eq!(fixture.sets_of("10.42.1.3").await, ALLOWED);
    assert_eq!(fixture.sets_of("10.42.1.4").await, ALLOWED);

    // Its node says that the other pod has the address no more.
    let holder = ResourceRef::namespaced(PODS, "shop".to_owned(), "holder".to_owned());
    let patch = v8s_api::client::Patch::merge(r#"{"status":{"podIPs":null}}"#);
    let options = WriteOptions::default();
    fixture
        .client
        .patch(&holder, patch, &options)
        .await
        .unwrap();
    fixture.settle().await;
    assert_eq!(fixture.sets_of("10.42.1.2").await, ALLOWED);
    running.abort();
}
