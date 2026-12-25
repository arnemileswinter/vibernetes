//! Extenders in the decisions of a running scheduler, answered by a function.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{BoxFuture, Client, WriteOptions};
use v8s_api::ident::ResourceRef;
use v8s_metrics::{Format, parse, render};
use v8s_scheduler::metrics::METRICS;
use v8s_scheduler::model::DEFAULT_SCHEDULER_NAME;
use v8s_scheduler::{Configuration, Connection, Endpoint};

use crate::end_to_end::{Cluster, NS, PODS, cpu, with};

/// Status and body of the answer to a verb with these arguments.
type Answer = fn(&str, &Value) -> (u16, Value);
type Calls = Arc<Mutex<Vec<(String, Value)>>>;

struct Extender {
    url: String,
    answer: Answer,
    calls: Calls,
    client: Arc<dyn Client>,
}

impl Endpoint for Extender {
    fn call<'a>(
        &'a self,
        verb: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Result<(u16, Bytes), String>> {
        Box::pin(async move {
            let question: Value = serde_json::from_slice(&body).unwrap();
            if verb.starts_with("slow") {
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
            let (status, answer) = (self.answer)(verb, &question);
            let called = format!("{}/{verb}", self.url);
            self.calls.lock().unwrap().push((called, question.clone()));
            if verb.ends_with("bind") && answer["Error"].is_null() {
                let name = question["PodName"].as_str().unwrap();
                let target = ResourceRef::namespaced(PODS, NS, name).subresource("binding");
                let binding = json!({
                    "apiVersion": "v1", "kind": "Binding",
                    "metadata": {"name": name, "uid": question["PodUID"]},
                    "target": {"kind": "Node", "name": question["Node"]},
                });
                let binding = Bytes::from(binding.to_string());
                let options = WriteOptions::default();
                let bound = self.client.create_subresource(&target, binding, &options);
                bound.await.unwrap();
            }
            Ok((status, Bytes::from(answer.to_string())))
        })
    }
}

/// A cluster whose scheduler has these extenders, all of which answer with `answer`.
fn cluster(extenders: Value, answer: Answer) -> (Cluster, Calls) {
    cluster_of(DEFAULT_SCHEDULER_NAME, extenders, answer)
}

/// As [`cluster`], with a scheduler of another name.
fn cluster_of(scheduler: &str, extenders: Value, answer: Answer) -> (Cluster, Calls) {
    let client: Arc<dyn Client> = Arc::new(FakeClient::new());
    let calls = Calls::default();
    let connect = |connection: Connection| -> Result<Arc<dyn Endpoint>, String> {
        Ok(Arc::new(Extender {
            url: connection.url,
            answer,
            calls: Arc::clone(&calls),
            client: Arc::clone(&client),
        }))
    };
    let file = json!({
        "apiVersion": "kubescheduler.config.k8s.io/v1",
        "kind": "KubeSchedulerConfiguration",
        "profiles": [{"schedulerName": scheduler}],
        "extenders": extenders,
    });
    let configuration = Configuration::parse(file.to_string().as_bytes(), &connect).unwrap();
    (Cluster::configured(client, configuration), calls)
}

/// Gives the scheduler time to read what was written.
async fn settle() {
    tokio::time::sleep(Duration::from_secs(1)).await;
}

fn called(calls: &Calls) -> Vec<String> {
    let calls = calls.lock().unwrap();
    calls.iter().map(|(verb, _)| verb.clone()).collect()
}

/// A pod that asks for a resource no node has.
fn gpu(amount: &str) -> Value {
    json!({"containers": [{
        "name": "c", "image": "img", "resources": {"limits": {"example.com/gpu": amount}, "requests": {"example.com/gpu": amount}},
    }]})
}

#[tokio::test(start_paused = true)]
async fn an_extender_filters_and_scores_the_nodes_it_is_sent() {
    let extenders = json!([{
        "urlPrefix": "https://one", "filterVerb": "filter", "prioritizeVerb": "score",
        "weight": 100,
    }]);
    let (cluster, calls) = cluster(extenders, |verb, question| {
        let nodes = question["Nodes"]["items"].as_array().unwrap();
        let kept: Vec<&Value> = nodes
            .iter()
            .filter(|node| node["metadata"]["name"] != "n1")
            .collect();
        match verb {
            // Names of members are read in any case.
            "filter" => (
                200,
                json!({"nodes": {"items": kept}, "FailedNodes": {"n1": "no"}}),
            ),
            _ => (
                200,
                json!([{"Host": "n2", "Score": 1}, {"host": "n3", "score": 9}]),
            ),
        }
    });
    for name in ["n1", "n2", "n3"] {
        cluster.node(name, "4").await;
    }
    settle().await;
    cluster.pod("p", cpu("1")).await;
    assert_eq!(cluster.bound("p").await, "n3");
    assert_eq!(called(&calls), ["https://one/filter", "https://one/score"]);
    let calls = calls.lock().unwrap();
    let (_, question) = &calls[0];
    assert_eq!(question["Pod"]["metadata"]["name"], "p");
    assert_eq!(question["NodeNames"], Value::Null);
    let sent = question["Nodes"]["items"].as_array().unwrap();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0]["status"]["allocatable"]["cpu"], "4");
    let (_, question) = &calls[1];
    assert_eq!(question["Nodes"]["items"].as_array().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn why_an_extender_turned_nodes_down_is_reported() {
    let extenders = json!([{
        "urlPrefix": "https://one", "filterVerb": "filter", "nodeCacheCapable": true,
    }]);
    let (cluster, calls) = cluster(extenders, |_, _| {
        let failed = json!({"n1": "out of licences", "n2": "both"});
        let unresolvable = json!({"n2": "wrong rack"});
        let answer = json!({
            "NodeNames": [], "FailedNodes": failed, "FailedAndUnresolvableNodes": unresolvable,
        });
        (200, answer)
    });
    cluster.node("n1", "4").await;
    cluster.node("n2", "4").await;
    settle().await;
    cluster.pod("p", cpu("1")).await;
    let why = cluster.unschedulable("p").await;
    assert!(
        why.starts_with("Unschedulable: 0/2 nodes are available: 1 out of licences, 1 wrong rack."),
        "{why}"
    );
    let calls = calls.lock().unwrap();
    assert_eq!(calls[0].1["Nodes"], Value::Null);
    let names = calls[0].1["NodeNames"].as_array().unwrap();
    assert_eq!(names.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn only_an_ignorable_extender_may_fail() {
    let broken = |ignorable: bool| json!([{"urlPrefix": "https://one/", "filterVerb": "filter", "ignorable": ignorable}]);
    let answer: Answer = |_, _| (500, Value::Null);
    let (strict, _) = cluster(broken(false), answer);
    strict.node("n1", "4").await;
    settle().await;
    strict.pod("p", cpu("1")).await;
    assert_eq!(
        strict.unschedulable("p").await,
        "SchedulerError: failed filter with extender at URL https://one/filter, code 500"
    );
    assert_eq!(strict.node_of("p").await, "");

    let (lenient, calls) = cluster(broken(true), answer);
    lenient.node("n1", "4").await;
    lenient.pod("p", cpu("1")).await;
    assert_eq!(lenient.bound("p").await, "n1");
    assert_eq!(called(&calls), ["https://one//filter"]);
}

#[tokio::test(start_paused = true)]
async fn nodes_an_extender_makes_up_fail_the_attempt() {
    let extenders = json!([{
        "urlPrefix": "https://one", "filterVerb": "filter", "nodeCacheCapable": true,
    }]);
    let (cluster, _) = cluster(extenders, |_, _| (200, json!({"NodeNames": ["n9"]})));
    cluster.node("n1", "4").await;
    settle().await;
    cluster.pod("p", cpu("1")).await;
    let why = cluster.unschedulable("p").await;
    assert_eq!(
        why,
        "SchedulerError: extender \"https://one\" claims a filtered node \"n9\" which is not \
         found in the input node list"
    );
}

#[tokio::test(start_paused = true)]
async fn pods_with_managed_resources_are_bound_by_their_extender() {
    let extenders = json!([{
        "urlPrefix": "https://gpus", "bindVerb": "bind",
        "managedResources": [{"name": "example.com/gpu", "ignoredByScheduler": true}],
    }]);
    let (cluster, calls) = cluster(extenders, |_, _| (200, json!({})));
    cluster.node("n1", "4").await;
    settle().await;
    cluster.pod("plain", cpu("1")).await;
    assert_eq!(cluster.bound("plain").await, "n1");
    assert!(called(&calls).is_empty());
    // No node has the resource, and the scheduler does not ask for it.
    cluster.pod("managed", gpu("1")).await;
    assert_eq!(cluster.bound("managed").await, "n1");
    let uid = cluster_uid(&cluster, "managed").await;
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].1,
        json!({"PodName": "managed", "PodNamespace": NS, "PodUID": uid, "Node": "n1"})
    );
}

async fn cluster_uid(cluster: &Cluster, name: &str) -> Value {
    cluster.get(name).await.unwrap()["metadata"]["uid"].clone()
}

#[tokio::test(start_paused = true)]
async fn a_binding_that_an_extender_refuses_is_reported() {
    let extenders = json!([{"urlPrefix": "https://one", "bindVerb": "bind"}]);
    let answer: Answer = |_, _| (200, json!({"Error": "not today"}));
    let (cluster, _) = cluster_of("refused", extenders, answer);
    cluster.node("n1", "4").await;
    settle().await;
    let spec = with(cpu("1"), json!({"schedulerName": "refused"}));
    cluster.pod("p", spec).await;
    let why = cluster.unschedulable("p").await;
    assert_eq!(why, "SchedulerError: binding rejected: not today");
    assert_eq!(cluster.node_of("p").await, "");

    let text = render(Format::Text, &[&METRICS]);
    let results: Vec<String> = parse(&text)
        .map(Result::unwrap)
        .filter(|sample| sample.name == "scheduler_schedule_attempts_total")
        .filter(|sample| sample.label("profile") == Some("refused"))
        .map(|sample| sample.label("result").unwrap().to_owned())
        .collect();
    assert_eq!(results, ["error"]);
}

#[tokio::test(start_paused = true)]
async fn a_slow_binding_holds_up_no_other_pod() {
    let extenders = json!([{
        "urlPrefix": "https://gpus", "bindVerb": "slow-bind",
        "managedResources": [{"name": "example.com/gpu", "ignoredByScheduler": true}],
    }]);
    let (cluster, calls) = cluster(extenders, |_, _| (200, json!({})));
    cluster.node("n1", "1").await;
    settle().await;
    cluster.pod("slow", gpu("1")).await;
    settle().await;
    cluster.pod("quick", cpu("1")).await;
    assert_eq!(cluster.bound("quick").await, "n1");
    assert!(called(&calls).is_empty());
    assert_eq!(cluster.bound("slow").await, "n1");
    assert_eq!(called(&calls), ["https://gpus/slow-bind"]);
}

#[tokio::test(start_paused = true)]
async fn extenders_share_the_time_they_may_take() {
    let slow = |url: &str| json!({"urlPrefix": url, "filterVerb": "slow-filter", "nodeCacheCapable": true});
    let extenders = json!([
        slow("https://one"),
        slow("https://two"),
        slow("https://three")
    ]);
    let (cluster, calls) = cluster(extenders, |_, question| {
        (200, json!({"NodeNames": question["NodeNames"]}))
    });
    cluster.node("n1", "4").await;
    settle().await;
    cluster.pod("p", cpu("1")).await;
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(
        cluster.unschedulable("p").await,
        "SchedulerError: the extenders took too long together"
    );
    assert_eq!(called(&calls), ["https://one/slow-filter"]);
}

#[tokio::test(start_paused = true)]
async fn an_extender_names_the_pods_to_evict_for_what_it_manages() {
    let extenders = json!([{
        "urlPrefix": "https://gpus", "filterVerb": "filter", "preemptVerb": "preempt",
        "nodeCacheCapable": true,
        "managedResources": [{"name": "example.com/gpu", "ignoredByScheduler": true}],
    }]);
    static HOLDER: Mutex<Option<String>> = Mutex::new(None);
    let (cluster, calls) = cluster(extenders, |verb, question| {
        let holder = HOLDER.lock().unwrap().clone();
        let Some(holder) = holder else {
            return (200, json!({"NodeNames": question["NodeNames"]}));
        };
        match verb {
            "filter" => (
                200,
                json!({"NodeNames": [], "FailedNodes": {"n1": "no gpu left"}}),
            ),
            _ => {
                let victims = json!({"Pods": [{"UID": holder}], "NumPDBViolations": 0});
                (200, json!({"NodeNameToMetaVictims": {"n1": victims}}))
            }
        }
    });
    cluster.node("n1", "4").await;
    settle().await;
    cluster.pod("low", gpu("1")).await;
    assert_eq!(cluster.bound("low").await, "n1");
    let uid = cluster_uid(&cluster, "low").await;
    *HOLDER.lock().unwrap() = Some(uid.as_str().unwrap().to_owned());
    settle().await;

    cluster
        .pod("high", with(gpu("1"), json!({"priority": 100})))
        .await;
    cluster.unschedulable("high").await;
    settle().await;
    // The end of the victim has the pod tried again, which replaces its condition.
    let events = cluster.events().await;
    let told = |(_, _, pod, note, _): &(String, String, String, String, u64)| {
        pod == "high" && note.contains("1 no gpu left") && note.contains("preempting 1 victims")
    };
    assert!(events.iter().any(told), "{events:#?}");
    assert!(cluster.get("low").await.is_none());
    let calls = calls.lock().unwrap();
    let (_, question) = calls
        .iter()
        .find(|(verb, _)| verb == "https://gpus/preempt")
        .unwrap();
    // The filters let the pod in as things are, so the scheduler has nobody to propose.
    assert_eq!(
        question["NodeNameToMetaVictims"],
        json!({"n1": {"Pods": [], "NumPDBViolations": 0}})
    );
    assert_eq!(question["NodeNameToVictims"], Value::Null);
}
