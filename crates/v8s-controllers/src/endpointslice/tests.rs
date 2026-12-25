use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{ListOptions, ListWatchEvent};
use v8s_api::ident::GroupVersionResource;
use v8s_metrics::{Format, parse, render};

use super::pod::project;
use super::*;
use crate::framework::testing::{FakeClock, Harness};

/// The fake API and informers of it that tests bring up to date by hand; their handlers run
/// as they would under a reflector.
pub(crate) struct Cluster {
    pub(crate) client: Arc<FakeClient>,
    pub(crate) ctx: Context,
    pub(crate) selectors: Arc<ServiceSelectors>,
}

impl Cluster {
    pub(crate) fn new() -> Self {
        let client = Arc::new(FakeClient::new());
        let ctx = Context::new(client.clone(), Arc::new(FakeClock::new()));
        let selectors = ServiceSelectors::new(&ctx);
        Self {
            client,
            ctx,
            selectors,
        }
    }

    pub(crate) async fn create(&self, gvr: GroupVersionResource, body: Value) -> Object {
        let namespace = body["metadata"]["namespace"].as_str().map(Into::into);
        self.client
            .create(
                &ResourceScope { gvr, namespace },
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
    }

    pub(crate) async fn patch(
        &self,
        gvr: GroupVersionResource,
        namespace: &str,
        name: &str,
        patch: Value,
    ) {
        let scope = if namespace.is_empty() {
            ResourceScope::all(gvr)
        } else {
            ResourceScope::namespaced(gvr, namespace)
        };
        self.client
            .patch(
                &scope.object(name),
                v8s_api::client::Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// The object as the API has it.
    pub(crate) async fn raw(
        &self,
        gvr: GroupVersionResource,
        namespace: &str,
        name: &str,
    ) -> Value {
        let target = ResourceScope::namespaced(gvr, namespace).object(name);
        self.client.get(&target).await.unwrap().decode().unwrap()
    }

    pub(crate) async fn delete(&self, gvr: GroupVersionResource, namespace: &str, name: &str) {
        self.client
            .delete(
                &ResourceScope::namespaced(gvr, namespace).object(name),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// Brings one informer up to date.
    pub(crate) async fn refresh(&self, gvr: GroupVersionResource) {
        let list = self
            .client
            .list(&ResourceScope::all(gvr.clone()), &ListOptions::default())
            .await
            .unwrap();
        self.ctx
            .informers
            .informer(&gvr)
            .apply(ListWatchEvent::Replace(list.items));
    }

    /// Brings every informer up to date.
    pub(crate) async fn refresh_all(&self) {
        for gvr in [
            SERVICES.clone(),
            NODES.clone(),
            crate::endpoints::ENDPOINTS,
            PODS.clone(),
            ENDPOINT_SLICES,
        ] {
            self.refresh(gvr).await;
        }
    }

    pub(crate) async fn slices_of(&self, service: &str) -> Vec<EndpointSlice> {
        self.refresh(ENDPOINT_SLICES).await;
        self.ctx
            .informers
            .informer(&ENDPOINT_SLICES)
            .list()
            .iter()
            .filter(|s| s.meta.labels.get(LABEL_SERVICE_NAME) == Some(service))
            .map(|s| s.decode().unwrap())
            .collect()
    }
}

/// The keys due in a queue, in order.
pub(crate) async fn drain(queue: &WorkQueue<ObjectKey>) -> Vec<String> {
    let mut keys = Vec::new();
    while let Ok(Some(key)) = tokio::time::timeout(Duration::from_millis(1), queue.get()).await {
        queue.done(&key);
        keys.push(key.to_string());
    }
    keys
}

pub(crate) fn service(name: &str, spec: Value) -> Value {
    let mut spec = spec;
    if spec.get("clusterIP").is_none() {
        spec["clusterIP"] = json!("10.96.0.10");
    }
    if spec.get("ipFamilies").is_none() {
        spec["ipFamilies"] = json!(["IPv4"]);
    }
    json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": name, "namespace": "ns", "labels": {"tier": "web"}},
        "spec": spec,
    })
}

pub(crate) fn pod(name: &str, ip: &str, ready: bool) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "ns", "labels": {"app": "web"}},
        "spec": {
            "nodeName": "node-1",
            "containers": [{"name": "c", "ports": [
                {"name": "http", "containerPort": 8080, "protocol": "TCP"},
                {"name": "dns", "containerPort": 5353, "protocol": "UDP"},
            ]}],
        },
        "status": {
            "phase": "Running",
            "podIP": ip,
            "podIPs": [{"ip": ip}],
            "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}],
        },
    })
}

fn object(body: &Value) -> Object {
    let mut body = body.clone();
    if body["metadata"].get("uid").is_none() {
        body["metadata"]["uid"] = json!(format!(
            "uid-{}",
            body["metadata"]["name"].as_str().unwrap()
        ));
    }
    Object::from_bytes(Bytes::from(body.to_string())).unwrap()
}

pub(crate) fn endpoint_pod(body: &Value) -> EndpointPod {
    EndpointPod::decode(&object(body)).unwrap()
}

pub(crate) fn view(body: &Value) -> ServiceView {
    let mut body = body.clone();
    body["metadata"]["uid"] = json!("svc-uid");
    ServiceView::new(serde_json::from_value(body).unwrap())
}

fn web_service() -> ServiceView {
    view(&service(
        "web",
        json!({"selector": {"app": "web"}, "ports": [{"name": "http", "port": 80, "targetPort": "http"}]}),
    ))
}

fn zone(_: &str) -> Option<String> {
    Some("zone-a".to_owned())
}

fn plan(service: &ServiceView, pods: &[EndpointPod], existing: &[EndpointSlice]) -> Plan {
    reconcile(
        service,
        pods,
        &zone,
        &TopologyCache::default(),
        existing,
        &[AddressType::IPv4],
        100,
    )
}

/// A plan with nothing to write for slices that hold this many endpoints.
pub(crate) fn nothing_to_do(endpoints: usize, slices: usize) -> Plan {
    let mut measured = Measured {
        slices,
        ..Measured::default()
    };
    measured.want(endpoints, 100);
    measured.desired_slices = measured.desired_slices.max(1);
    Plan {
        measured: vec![measured],
        ..Plan::default()
    }
}

/// Gives the planned slices the names and the shape the server would.
fn applied(plan: Plan, existing: &[EndpointSlice]) -> Vec<EndpointSlice> {
    let mut slices: BTreeMap<String, EndpointSlice> = existing
        .iter()
        .map(|s| (name_of(s).to_owned(), s.clone()))
        .collect();
    for slice in plan.delete {
        slices.remove(name_of(&slice));
    }
    for slice in plan.update {
        slices.insert(name_of(&slice).to_owned(), slice);
    }
    for (index, mut slice) in plan.create.into_iter().enumerate() {
        let name = format!(
            "{}new{}{index}",
            slice.metadata.generate_name.clone().unwrap(),
            slices.len()
        );
        slice.metadata.name = Some(name.clone());
        slices.insert(name, slice);
    }
    slices.into_values().collect()
}

fn sizes(slices: &[EndpointSlice]) -> Vec<usize> {
    let mut sizes: Vec<usize> = slices.iter().map(|s| endpoints_of(s).len()).collect();
    sizes.sort_unstable();
    sizes
}

fn many_pods(range: std::ops::Range<u32>) -> Vec<EndpointPod> {
    range
        .map(|i| {
            endpoint_pod(&pod(
                &format!("p{i:04}"),
                &format!("10.1.{}.{}", i / 250, i % 250 + 1),
                true,
            ))
        })
        .collect()
}

#[test]
fn pods_become_endpoints_with_conditions_topology_and_resolved_ports() {
    let service = web_service();
    let mut terminating = pod("leaving", "10.1.0.3", true);
    terminating["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
    let mut finished = pod("done", "10.1.0.4", false);
    finished["status"]["phase"] = json!("Succeeded");
    let mut no_ip = pod("pending", "", false);
    no_ip["status"] = json!({"phase": "Pending"});
    let pods: Vec<EndpointPod> = [
        pod("ready", "10.1.0.1", true),
        pod("starting", "10.1.0.2", false),
        terminating,
        finished,
        no_ip,
    ]
    .iter()
    .map(endpoint_pod)
    .collect();

    let plan = plan(&service, &pods, &[]);
    assert!(plan.update.is_empty() && plan.delete.is_empty() && plan.errors.is_empty());
    let [slice] = &plan.create[..] else {
        panic!("{plan:?}");
    };
    assert_eq!(slice.address_type, "IPv4");
    assert_eq!(slice.metadata.generate_name.as_deref(), Some("web-"));
    let labels = slice.metadata.labels.as_ref().unwrap();
    assert_eq!(labels[LABEL_SERVICE_NAME], "web");
    assert_eq!(labels[LABEL_MANAGED_BY], "endpointslice-controller.k8s.io");
    assert_eq!(labels["tier"], "web");
    assert!(!labels.contains_key(LABEL_HEADLESS));
    let owner = &slice.metadata.owner_references.as_ref().unwrap()[0];
    assert_eq!(
        (owner.kind.as_str(), owner.uid.as_str(), owner.controller),
        ("Service", "svc-uid", Some(true))
    );
    assert_eq!(
        serde_json::to_value(&slice.ports).unwrap(),
        json!([{"name": "http", "port": 8080, "protocol": "TCP"}])
    );
    let by_name: BTreeMap<String, &Endpoint> = endpoints_of(slice)
        .iter()
        .map(|e| (e.target_ref.as_ref().unwrap().name.clone().unwrap(), e))
        .collect();
    assert_eq!(
        by_name.keys().collect::<Vec<_>>(),
        ["leaving", "ready", "starting"]
    );
    let conditions = |name: &str| {
        let c = by_name[name].conditions.clone().unwrap();
        (c.ready.unwrap(), c.serving.unwrap(), c.terminating.unwrap())
    };
    assert_eq!(conditions("ready"), (true, true, false));
    assert_eq!(conditions("starting"), (false, false, false));
    assert_eq!(conditions("leaving"), (false, true, true));
    let ready = by_name["ready"];
    assert_eq!(ready.addresses, ["10.1.0.1"]);
    assert_eq!(ready.node_name.as_deref(), Some("node-1"));
    assert_eq!(ready.zone.as_deref(), Some("zone-a"));
    assert_eq!(ready.hostname, None);
    let target = ready.target_ref.as_ref().unwrap();
    assert_eq!(
        (target.kind.as_deref(), target.uid.as_deref()),
        (Some("Pod"), Some("uid-ready"))
    );
}

#[test]
fn publish_not_ready_addresses_makes_every_endpoint_ready() {
    let service = view(&service(
        "web",
        json!({"selector": {"app": "web"}, "publishNotReadyAddresses": true,
               "ports": [{"port": 80, "targetPort": 8080}]}),
    ));
    let mut terminating = pod("leaving", "10.1.0.3", false);
    terminating["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
    let plan = plan(&service, &[endpoint_pod(&terminating)], &[]);
    let conditions = endpoints_of(&plan.create[0])[0].conditions.clone().unwrap();
    assert_eq!(
        (conditions.ready, conditions.serving, conditions.terminating),
        (Some(true), Some(false), Some(true))
    );
}

#[test]
fn a_pod_naming_the_service_as_subdomain_gets_its_hostname() {
    let service = view(&service(
        "web",
        json!({"selector": {"app": "web"}, "clusterIP": "None"}),
    ));
    let mut named = pod("web-0", "10.1.0.1", true);
    named["spec"]["hostname"] = json!("web-0");
    named["spec"]["subdomain"] = json!("web");
    let mut other = pod("other", "10.1.0.2", true);
    other["spec"]["hostname"] = json!("other");
    other["spec"]["subdomain"] = json!("elsewhere");
    let plan = plan(&service, &[endpoint_pod(&named), endpoint_pod(&other)], &[]);
    let slice = &plan.create[0];
    assert!(
        slice
            .metadata
            .labels
            .as_ref()
            .unwrap()
            .contains_key(LABEL_HEADLESS)
    );
    // A headless Service without ports has slices without ports.
    assert_eq!(slice.ports, Some(vec![]));
    let hostnames: Vec<_> = endpoints_of(slice)
        .iter()
        .map(|e| e.hostname.clone())
        .collect();
    assert_eq!(hostnames, [Some("web-0".to_owned()), None]);
}

#[test]
fn pods_resolving_ports_differently_get_slices_of_their_own() {
    let service = view(&service(
        "web",
        json!({"selector": {"app": "web"}, "ports": [
            {"name": "http", "port": 80, "targetPort": "http"},
            {"name": "dns", "port": 53, "protocol": "UDP", "targetPort": "dns"},
            {"name": "fixed", "port": 9, "targetPort": 9000},
        ]}),
    ));
    let mut other = pod("b", "10.1.0.2", true);
    other["spec"]["containers"][0]["ports"] = json!([{"name": "http", "containerPort": 9090}]);
    let plan = plan(
        &service,
        &[
            endpoint_pod(&pod("a", "10.1.0.1", true)),
            endpoint_pod(&other),
        ],
        &[],
    );
    let mut ports: Vec<Vec<i32>> = plan
        .create
        .iter()
        .map(|s| s.ports.iter().flatten().map(|p| p.port.unwrap()).collect())
        .collect();
    ports.sort();
    // The second pod has no UDP port called dns, and its http is another number.
    assert_eq!(ports, [vec![8080, 5353, 9000], vec![9090, 9000]]);
}

#[test]
fn a_named_port_of_a_restartable_init_container_resolves() {
    let mut sidecar = pod("a", "10.1.0.1", true);
    sidecar["spec"]["containers"][0]["ports"] = json!([]);
    sidecar["spec"]["initContainers"] = json!([
        {"name": "once", "ports": [{"name": "http", "containerPort": 1}]},
        {"name": "sidecar", "restartPolicy": "Always", "ports": [{"name": "http", "containerPort": 7070}]},
    ]);
    let plan = plan(&web_service(), &[endpoint_pod(&sidecar)], &[]);
    assert_eq!(plan.create[0].ports.as_ref().unwrap()[0].port, Some(7070));
}

#[test]
fn slices_hold_at_most_the_maximum_and_a_second_pass_changes_nothing() {
    let service = web_service();
    let pods = many_pods(0..250);
    let first = plan(&service, &pods, &[]);
    assert_eq!(first.create.len(), 3);
    let slices = applied(first, &[]);
    assert_eq!(sizes(&slices), [50, 100, 100]);
    assert_eq!(plan(&service, &pods, &slices), nothing_to_do(250, 3));
}

#[test]
fn removed_endpoints_leave_and_new_ones_fill_changed_slices_first() {
    let service = web_service();
    let slices = applied(plan(&service, &many_pods(0..250), &[]), &[]);
    // Ten leave one full slice; five new ones arrive.
    let full = slices
        .iter()
        .find(|s| endpoints_of(s).len() == 100)
        .unwrap();
    let leaving: Vec<String> = endpoints_of(full)[..10]
        .iter()
        .map(|e| e.target_ref.as_ref().unwrap().name.clone().unwrap())
        .collect();
    let mut pods = many_pods(0..255);
    pods.retain(|p| !leaving.contains(&p.name.to_string()));
    let next = plan(&service, &pods, &slices);
    assert!(next.create.is_empty() && next.delete.is_empty());
    let [updated] = &next.update[..] else {
        panic!("{:?}", next.update.len());
    };
    assert_eq!(name_of(updated), name_of(full));
    assert_eq!(endpoints_of(updated).len(), 95);
    assert_eq!(
        next.measured,
        [Measured {
            added: 5,
            removed: 10,
            endpoints: 245,
            slices: 3,
            desired_slices: 3,
            changed: 1,
        }]
    );
}

#[test]
fn new_endpoints_go_to_the_slice_they_fill_best_or_to_a_new_one() {
    let service = web_service();
    let slices = applied(plan(&service, &many_pods(0..250), &[]), &[]);
    // Twenty more fit the slice of 50.
    let next = plan(&service, &many_pods(0..270), &slices);
    assert!(next.create.is_empty() && next.delete.is_empty());
    assert_eq!(sizes(&next.update), [70]);
    // Sixty more do not fit into what is left of any slice together.
    let slices = applied(next, &slices);
    let next = plan(&service, &many_pods(0..330), &slices);
    assert!(next.update.is_empty() && next.delete.is_empty());
    assert_eq!(sizes(&next.create), [60]);
}

#[test]
fn a_changed_endpoint_is_updated_in_place() {
    let service = web_service();
    let slices = applied(
        plan(&service, &[endpoint_pod(&pod("a", "10.1.0.1", false))], &[]),
        &[],
    );
    let next = plan(
        &service,
        &[endpoint_pod(&pod("a", "10.1.0.1", true))],
        &slices,
    );
    assert!(next.create.is_empty() && next.delete.is_empty());
    let conditions = endpoints_of(&next.update[0])[0].conditions.clone().unwrap();
    assert_eq!(conditions.ready, Some(true));
}

#[test]
fn a_service_without_endpoints_keeps_one_empty_slice() {
    let service = web_service();
    let first = plan(&service, &[], &[]);
    let [placeholder] = &first.create[..] else {
        panic!("{first:?}");
    };
    assert_eq!(
        (placeholder.endpoints.clone(), placeholder.ports.clone()),
        (Some(vec![]), Some(vec![]))
    );
    assert_eq!(first.measured[0].slices, 1);
    assert_eq!(first.measured[0].desired_slices, 1);
    let slices = applied(first, &[]);
    assert_eq!(plan(&service, &[], &slices), nothing_to_do(0, 1));

    // The last endpoint leaving turns its slice into the placeholder instead of replacing it.
    let slices = applied(plan(&service, &many_pods(0..1), &slices), &slices);
    assert_eq!(slices.len(), 1);
    let last = plan(&service, &[], &slices);
    assert!(last.create.is_empty() && last.delete.is_empty());
    assert_eq!(name_of(&last.update[0]), name_of(&slices[0]));
    assert!(endpoints_of(&last.update[0]).is_empty());
}

#[test]
fn changed_service_labels_are_copied_to_the_slices() {
    let slices = applied(plan(&web_service(), &many_pods(0..1), &[]), &[]);
    let mut relabelled = web_service();
    relabelled.labels = BTreeMap::from([("tier".to_owned(), "api".to_owned())]);
    let next = plan(&relabelled, &many_pods(0..1), &slices);
    assert_eq!(
        next.update[0].metadata.labels.as_ref().unwrap()["tier"],
        "api"
    );
    assert!(next.create.is_empty() && next.delete.is_empty());
}

#[test]
fn slices_of_a_previous_service_of_the_same_name_are_replaced() {
    let slices = applied(plan(&web_service(), &many_pods(0..1), &[]), &[]);
    let mut recreated = web_service();
    recreated.uid = "another-uid".to_owned();
    let next = plan(&recreated, &many_pods(0..1), &slices);
    assert_eq!(next.delete.len(), 1);
    assert_eq!(next.create.len(), 1);
    assert_eq!(
        next.create[0].metadata.owner_references.as_ref().unwrap()[0].uid,
        "another-uid"
    );
}

#[test]
fn slices_of_an_address_type_the_service_lost_are_deleted() {
    let dual = view(&service(
        "web",
        json!({"selector": {"app": "web"}, "ipFamilies": ["IPv4", "IPv6"], "ports": [{"port": 80}]}),
    ));
    let mut both = pod("a", "10.1.0.1", true);
    both["status"]["podIPs"] = json!([{"ip": "10.1.0.1"}, {"ip": "fd00::1"}]);
    let pods = [endpoint_pod(&both)];
    let cluster = [AddressType::IPv4, AddressType::IPv6];
    let first = reconcile(
        &dual,
        &pods,
        &zone,
        &TopologyCache::default(),
        &[],
        &cluster,
        100,
    );
    let mut families: Vec<(String, Vec<String>)> = first
        .create
        .iter()
        .map(|s| (s.address_type.clone(), endpoints_of(s)[0].addresses.clone()))
        .collect();
    families.sort();
    assert_eq!(
        families,
        [
            ("IPv4".to_owned(), vec!["10.1.0.1".to_owned()]),
            ("IPv6".to_owned(), vec!["fd00::1".to_owned()])
        ]
    );
    let slices = applied(first, &[]);
    // A cluster that runs IPv4 only has no use for the IPv6 slice.
    let next = reconcile(
        &dual,
        &pods,
        &zone,
        &TopologyCache::default(),
        &slices,
        &[AddressType::IPv4],
        100,
    );
    assert!(next.create.is_empty() && next.update.is_empty());
    assert_eq!(next.delete.len(), 1);
    assert_eq!(next.delete[0].address_type, "IPv6");
}

#[test]
fn a_pod_on_an_unknown_node_is_left_out_and_reported() {
    let no_node = |_: &str| None;
    let pods = [endpoint_pod(&pod("a", "10.1.0.1", true))];
    let plan = reconcile(
        &web_service(),
        &pods,
        &no_node,
        &TopologyCache::default(),
        &[],
        &[AddressType::IPv4],
        100,
    );
    assert_eq!(
        plan.errors,
        ["skipping Pod a for Service ns/web: Node node-1 Not Found"]
    );
    assert!(plan.create.iter().all(|s| endpoints_of(s).is_empty()));
}

#[test]
fn a_service_being_deleted_gets_no_new_slices() {
    let mut service = web_service();
    service.deleting = true;
    assert!(plan(&service, &many_pods(0..3), &[]).create.is_empty());
}

#[test]
fn only_pod_changes_that_alter_an_endpoint_are_projected() {
    let before = endpoint_pod(&pod("a", "10.1.0.1", false));
    let ready = endpoint_pod(&pod("a", "10.1.0.1", true));
    assert_eq!(project(Some(&before), Some(&before)), None);
    let change = project(Some(&before), Some(&ready)).unwrap();
    assert!(change.pod_changed && change.old_labels.is_none());

    let mut relabelled = pod("a", "10.1.0.1", false);
    relabelled["metadata"]["labels"] = json!({"app": "api"});
    let change = project(Some(&before), Some(&endpoint_pod(&relabelled))).unwrap();
    assert!(!change.pod_changed);
    assert_eq!(change.old_labels.unwrap().get("app"), Some("web"));

    // A pod that never had an address matters to nobody.
    let mut pending = pod("a", "", false);
    pending["status"] = json!({"phase": "Pending"});
    let pending = endpoint_pod(&pending);
    assert_eq!(project(None, Some(&pending)), None);
    assert_eq!(project(Some(&pending), None), None);
    assert!(project(Some(&pending), Some(&ready)).is_some());
    assert!(project(Some(&ready), None).is_some());
}

fn change_of(old: Option<&Value>, new: Option<&Value>) -> Change<ObjectKey> {
    let key = |body: &Value| ObjectKey::of(&object(body));
    match (old, new) {
        (None, Some(new)) => Change::Added {
            key: key(new),
            new: object(new),
        },
        (Some(old), Some(new)) => Change::Updated {
            key: key(new),
            old: object(old),
            new: object(new),
        },
        (Some(old), None) => Change::Deleted {
            key: key(old),
            old: object(old),
        },
        (None, None) => unreachable!(),
    }
}

#[test]
fn the_selector_index_finds_the_services_a_pod_change_touches() {
    let index = ServiceSelectors::default();
    let services = [
        service("web", json!({"selector": {"app": "web"}})),
        service(
            "web-blue",
            json!({"selector": {"app": "web", "colour": "blue"}}),
        ),
        service("api", json!({"selector": {"app": "api"}})),
        service("manual", json!({})),
        service(
            "external",
            json!({"selector": {"app": "web"}, "type": "ExternalName"}),
        ),
    ];
    for body in &services {
        index.on_service_change(&change_of(None, Some(body)));
    }
    let names =
        |keys: Vec<ObjectKey>| -> Vec<String> { keys.iter().map(|k| k.name.to_string()).collect() };

    let web = pod("a", "10.1.0.1", true);
    assert_eq!(
        names(index.affected_by(&change_of(None, Some(&web)))),
        ["web"]
    );
    let mut blue = web.clone();
    blue["metadata"]["labels"]["colour"] = json!("blue");
    assert_eq!(
        names(index.affected_by(&change_of(None, Some(&blue)))),
        ["web", "web-blue"]
    );
    // Gaining a label only concerns the Service that starts selecting the pod.
    assert_eq!(
        names(index.affected_by(&change_of(Some(&web), Some(&blue)))),
        ["web-blue"]
    );
    // Moving and changing at once concerns the Services on both sides.
    let mut moved = pod("a", "10.1.0.1", false);
    moved["metadata"]["labels"] = json!({"app": "api"});
    assert_eq!(
        names(index.affected_by(&change_of(Some(&web), Some(&moved)))),
        ["api", "web"]
    );
    // Another namespace has other Services.
    let mut elsewhere = web.clone();
    elsewhere["metadata"]["namespace"] = json!("other");
    assert!(
        index
            .affected_by(&change_of(None, Some(&elsewhere)))
            .is_empty()
    );

    // Changed and deleted Services stop matching.
    let narrowed = service(
        "web",
        json!({"selector": {"app": "web", "colour": "green"}}),
    );
    index.on_service_change(&change_of(Some(&services[0]), Some(&narrowed)));
    index.on_service_change(&change_of(Some(&services[1]), None));
    assert!(index.affected_by(&change_of(None, Some(&blue))).is_empty());
}

fn controller(cluster: &Cluster) -> Arc<EndpointSliceController> {
    EndpointSliceController::new(
        &cluster.ctx,
        cluster.selectors.clone(),
        vec![AddressType::IPv4],
    )
}

async fn web_cluster() -> Cluster {
    let cluster = Cluster::new();
    cluster
        .create(
            NODES.clone(),
            json!({"metadata": {"name": "node-1", "labels": {LABEL_ZONE: "zone-a"}}}),
        )
        .await;
    cluster
        .create(
            SERVICES.clone(),
            service("web", json!({"selector": {"app": "web"}, "ports": [{"name": "http", "port": 80, "targetPort": "http"}]})),
        )
        .await;
    cluster
        .create(PODS.clone(), pod("a", "10.1.0.1", true))
        .await;
    cluster
        .create(PODS.clone(), pod("b", "10.1.0.2", false))
        .await;
    cluster
}

#[tokio::test(start_paused = true)]
async fn the_controller_writes_slices_and_recognises_its_own_writes() {
    let cluster = web_cluster().await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);

    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    // Until the cache shows the new slice the controller refuses to decide again.
    let error = controller.sync_service(&key).await.unwrap_err();
    assert!(matches!(error, SyncError::Stale));

    cluster.refresh_all().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        drain(controller.queue()).await.is_empty(),
        "its own write asks for no sync"
    );

    let revision = cluster.client.revision();
    controller.sync_service(&key).await.unwrap();
    assert_eq!(cluster.client.revision(), revision);

    let slices = cluster.slices_of("web").await;
    let endpoints = endpoints_of(&slices[0]);
    assert_eq!(endpoints.len(), 2);
    assert_eq!(endpoints[0].zone.as_deref(), Some("zone-a"));
}

#[tokio::test(start_paused = true)]
async fn syncs_and_their_changes_are_measured() {
    const DISTRIBUTION: &str = "PreferSameNode";
    let value = |name: &str, label: &str, wanted: &str| -> f64 {
        let name = format!("endpoint_slice_controller_{name}");
        parse(&render(Format::Text, &[&metrics::METRICS]))
            .map(Result::unwrap)
            .filter(|sample| sample.name == name && sample.label(label) == Some(wanted))
            .map(|sample| sample.value)
            .sum()
    };
    let cluster = web_cluster().await;
    let spec = json!({"spec": {"trafficDistribution": DISTRIBUTION}});
    cluster.patch(SERVICES.clone(), "ns", "web", spec).await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "web");
    controller.sync(&key).await.unwrap();
    assert!(controller.sync(&key).await.is_err());
    cluster.refresh_all().await;
    controller.sync(&key).await.unwrap();

    let label = "traffic_distribution";
    let changed = |part: &str| {
        let name = format!("endpointslices_changed_per_sync_{part}");
        value(&name, label, DISTRIBUTION)
    };
    assert_eq!((changed("count"), changed("sum")), (2.0, 1.0));
    let services = "services_count_by_traffic_distribution";
    assert_eq!(value(services, label, DISTRIBUTION), 1.0);
    assert!(value("syncs", "result", "success") >= 2.0);
    assert!(value("syncs", "result", "stale") >= 1.0);
    assert!(value("changes_total", "operation", "create") >= 1.0);

    drop(controller);
    assert_eq!(value(services, label, DISTRIBUTION), 0.0);
}

#[tokio::test(start_paused = true)]
async fn foreign_changes_to_a_slice_are_put_right() {
    let cluster = web_cluster().await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    drain(controller.queue()).await;
    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    cluster.refresh_all().await;
    let name = name_of(&cluster.slices_of("web").await[0]).to_owned();

    cluster
        .patch(ENDPOINT_SLICES, "ns", &name, json!({"endpoints": []}))
        .await;
    cluster.refresh_all().await;
    assert!(
        drain(controller.queue()).await.is_empty(),
        "foreign changes are batched for a second"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);
    controller.sync_service(&key).await.unwrap();
    assert_eq!(endpoints_of(&cluster.slices_of("web").await[0]).len(), 2);

    // A deleted slice comes back.
    cluster.refresh_all().await;
    cluster.delete(ENDPOINT_SLICES, "ns", &name).await;
    cluster.refresh_all().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);
    controller.sync_service(&key).await.unwrap();
    assert_eq!(cluster.slices_of("web").await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn topology_hints_follow_the_nodes() {
    let cluster = Cluster::new();
    let mut web = service(
        "web",
        json!({"selector": {"app": "web"}, "ports": [{"port": 80}]}),
    );
    web["metadata"]["annotations"] = json!({"service.kubernetes.io/topology-mode": "Auto"});
    cluster.create(SERVICES.clone(), web).await;
    for (name, zone, ip) in [("a", "zone-a", "10.1.0.1"), ("b", "zone-b", "10.1.0.2")] {
        let node = json!({
            "metadata": {"name": name, "labels": {LABEL_ZONE: zone}},
            "status": {
                "allocatable": {"cpu": "1"},
                "conditions": [{"type": "Ready", "status": "True"}],
            },
        });
        cluster.create(NODES.clone(), node).await;
        let mut pod = pod(name, ip, true);
        pod["spec"]["nodeName"] = json!(name);
        cluster.create(PODS.clone(), pod).await;
    }
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "web");
    let hints = |slices: Vec<EndpointSlice>| -> Vec<Option<String>> {
        let zone = |e: &Endpoint| Some(e.hints.as_ref()?.for_zones.as_ref()?[0].name.clone());
        let mut hints: Vec<_> = endpoints_of(&slices[0]).iter().map(zone).collect();
        hints.sort();
        hints
    };

    controller.sync_service(&key).await.unwrap();
    assert_eq!(
        hints(cluster.slices_of("web").await),
        [Some("zone-a".to_owned()), Some("zone-b".to_owned())]
    );
    cluster.refresh_all().await;
    drain(controller.queue()).await;

    // Without this node there is a single zone to share the endpoints out to.
    let label = json!({"metadata": {"labels": {"node-role.kubernetes.io/control-plane": ""}}});
    cluster.patch(NODES.clone(), "", "b", label).await;
    cluster.refresh(NODES.clone()).await;
    assert_eq!(drain(controller.queue()).await, ["ns/web"]);
    controller.sync_service(&key).await.unwrap();
    assert_eq!(hints(cluster.slices_of("web").await), [None, None]);
}

#[tokio::test(start_paused = true)]
async fn updating_a_slice_keeps_what_the_type_does_not_know() {
    let cluster = web_cluster().await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    cluster.refresh_all().await;
    let name = name_of(&cluster.slices_of("web").await[0]).to_owned();
    let future = json!({"future": {"a": 1}, "endpoints": []});
    cluster.patch(ENDPOINT_SLICES, "ns", &name, future).await;
    cluster.refresh_all().await;

    controller.sync_service(&key).await.unwrap();
    let slice = cluster.raw(ENDPOINT_SLICES, "ns", &name).await;
    assert_eq!(slice["endpoints"].as_array().unwrap().len(), 2);
    assert_eq!(slice["future"], json!({"a": 1}));
}

#[tokio::test(start_paused = true)]
async fn a_cache_that_never_shows_a_write_is_trusted_again_after_a_while() {
    let cluster = web_cluster().await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let key = ObjectKey::new("ns", "web");
    controller.sync_service(&key).await.unwrap();
    assert!(controller.sync_service(&key).await.is_err());
    tokio::time::sleep(Duration::from_secs(11)).await;
    controller.sync_service(&key).await.unwrap();
}

#[tokio::test]
async fn services_without_selector_or_of_type_external_name_get_no_slices() {
    let cluster = Cluster::new();
    cluster
        .create(
            SERVICES.clone(),
            service("manual", json!({"ports": [{"port": 80}]})),
        )
        .await;
    cluster
        .create(
            SERVICES.clone(),
            service(
                "external",
                json!({"type": "ExternalName", "selector": {"app": "web"}}),
            ),
        )
        .await;
    cluster
        .create(PODS.clone(), pod("a", "10.1.0.1", true))
        .await;
    let controller = controller(&cluster);
    cluster.refresh_all().await;
    let revision = cluster.client.revision();
    for name in ["manual", "external", "missing"] {
        controller
            .sync_service(&ObjectKey::new("ns", name))
            .await
            .unwrap();
    }
    assert_eq!(cluster.client.revision(), revision);
}

#[tokio::test(start_paused = true)]
async fn the_running_controller_follows_pods_and_reports_what_it_cannot_do() {
    let mut h = Harness::new();
    let selectors = ServiceSelectors::new(&h.ctx);
    h.start(EndpointSliceController::new(
        &h.ctx,
        selectors,
        vec![AddressType::IPv4],
    ));
    let web = service(
        "web",
        json!({"selector": {"app": "web"}, "ports": [{"port": 80, "targetPort": 8080}]}),
    );
    h.create(&SERVICES, "ns", &web).await;
    h.create(&NODES, "", &json!({"metadata": {"name": "node-1"}}))
        .await;
    h.settle().await;
    h.create(&PODS, "ns", &pod("a", "10.1.0.1", true)).await;
    h.advance(Duration::from_secs(2)).await;
    let addresses = |slices: Vec<EndpointSlice>| -> Vec<String> {
        slices
            .iter()
            .flat_map(|s| endpoints_of(s).iter().map(|e| e.addresses[0].clone()))
            .collect()
    };
    assert_eq!(
        addresses(h.list_as(&ENDPOINT_SLICES, "ns").await),
        ["10.1.0.1"]
    );
    assert!(h.events().await.is_empty());

    let mut stranded = pod("b", "10.1.0.2", true);
    stranded["spec"]["nodeName"] = json!("node-2");
    h.create(&PODS, "ns", &stranded).await;
    h.advance(Duration::from_secs(2)).await;
    assert_eq!(
        addresses(h.list_as(&ENDPOINT_SLICES, "ns").await),
        ["10.1.0.1"]
    );
    let events = h.events().await;
    assert_eq!(
        events[0],
        (
            "FailedToUpdateEndpointSlices".to_owned(),
            "Error updating Endpoint Slices for Service ns/web: Internal error occurred: \
             skipping Pod b for Service ns/web: Node node-2 Not Found"
                .to_owned()
        )
    );
    h.stop().await;
}
