//! Programs outside the cluster's API that take part in decisions: they turn down nodes the
//! filters let through, score the rest, choose pods to evict and bind. They are asked with
//! JSON over a connection that the caller of the scheduler provides.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use tokio::time::{Instant, timeout_at};
use v8s_api::client::cache::{ObjectKey, Store};
use v8s_api::client::{BoxFuture, Object};
use v8s_api::meta::ObjectMeta;

use crate::framework::{
    Decision, NoFit, Rng, begin, best, infeasible, nominated_node, scores, search,
};
use crate::model::{NodeInfo, Pod, PodInfo, Snapshot};
use crate::plugins::{MAX_NODE_SCORE, Plugin, Rejection};
use crate::preemption::{self, Candidate, Outcome};

/// How long the extenders together may hold up one attempt, unless a single call may take
/// longer than that.
const PATIENCE: Duration = Duration::from_secs(30);

/// The highest score an extender gives.
const MAX_SCORE: i64 = 10;

/// Where an extender is called.
pub trait Endpoint: Send + Sync {
    /// Posts a JSON body to `verb` below the extender's URL. Returns the status and the
    /// body of the answer, or why there is none within the extender's timeout.
    fn call<'a>(
        &'a self,
        verb: &'a str,
        body: Bytes,
    ) -> BoxFuture<'a, Result<(u16, Bytes), String>>;
}

/// One extender of a configuration. A verb it does not have is empty.
pub(crate) struct Extender {
    pub url: String,
    pub endpoint: Arc<dyn Endpoint>,
    /// The time one call may take.
    pub timeout: Duration,
    pub filter_verb: String,
    pub prioritize_verb: String,
    pub preempt_verb: String,
    pub bind_verb: String,
    pub weight: i64,
    /// It knows the nodes and is sent their names only.
    pub node_cache_capable: bool,
    /// The resources whose pods it is asked about; none for every pod.
    pub managed: BTreeSet<String>,
    /// Decisions go on without it when it fails.
    pub ignorable: bool,
}

impl fmt::Debug for Extender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extender")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct NodeList<'a> {
    metadata: BTreeMap<&'a str, &'a str>,
    items: Vec<&'a RawValue>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct NodesQuestion<'a> {
    pod: &'a RawValue,
    nodes: Option<NodeList<'a>>,
    node_names: Option<Vec<&'a str>>,
}

#[derive(Serialize)]
struct Binding<'a> {
    #[serde(rename = "PodName")]
    name: &'a str,
    #[serde(rename = "PodNamespace")]
    namespace: &'a str,
    #[serde(rename = "PodUID")]
    uid: &'a str,
    #[serde(rename = "Node")]
    node: &'a str,
}

#[derive(Serialize)]
struct Victims<T> {
    #[serde(rename = "Pods")]
    pods: Vec<T>,
    #[serde(rename = "NumPDBViolations")]
    budget_violations: usize,
}

#[derive(Serialize)]
struct Victim<'a> {
    #[serde(rename = "UID")]
    uid: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct PreemptionQuestion<'a> {
    pod: &'a RawValue,
    node_name_to_victims: Option<BTreeMap<&'a str, Victims<&'a RawValue>>>,
    node_name_to_meta_victims: Option<BTreeMap<&'a str, Victims<Victim<'a>>>>,
}

fn raw(object: &Object) -> Result<&RawValue, String> {
    serde_json::from_slice(&object.bytes).map_err(|error| error.to_string())
}

fn json(question: &impl Serialize) -> Result<Bytes, String> {
    serde_json::to_vec(question)
        .map(Bytes::from)
        .map_err(|error| error.to_string())
}

/// Takes a member out of an answer. Its name may be written in any case.
fn take<T: DeserializeOwned + Default>(answer: &mut Value, name: &str) -> Result<T, String> {
    let members = match answer {
        Value::Null => return Ok(T::default()),
        Value::Object(members) => members,
        _ => return Err(format!("the answer has no {name}: it is not a JSON object")),
    };
    let written = if members.contains_key(name) {
        Some(name.to_owned())
    } else {
        members
            .keys()
            .find(|key| key.eq_ignore_ascii_case(name))
            .cloned()
    };
    let member = written.and_then(|key| members.remove(&key));
    serde_json::from_value::<Option<T>>(member.unwrap_or_default())
        .map(Option::unwrap_or_default)
        .map_err(|error| format!("{name} of the answer: {error}"))
}

/// Waits for all of the calls, which run at the same time.
async fn join<T>(calls: Vec<BoxFuture<'_, T>>) -> Vec<T> {
    let mut calls: Vec<(BoxFuture<'_, T>, Option<T>)> =
        calls.into_iter().map(|call| (call, None)).collect();
    poll_fn(|cx| {
        let mut pending = false;
        for (call, result) in &mut calls {
            if result.is_none() {
                match call.as_mut().poll(cx) {
                    Poll::Ready(value) => *result = Some(value),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    calls.into_iter().filter_map(|(_, result)| result).collect()
}

/// What an extender makes of the nodes it was asked about.
struct Filtered {
    fit: BTreeSet<String>,
    failed: BTreeMap<String, String>,
    unresolvable: BTreeMap<String, String>,
}

impl Extender {
    async fn call(&self, verb: &str, question: Bytes) -> Result<Value, String> {
        let (status, answer) = self.endpoint.call(verb, question).await?;
        if status != 200 {
            let url = self.url.trim_end_matches('/');
            return Err(format!(
                "failed {verb} with extender at URL {url}/{verb}, code {status}"
            ));
        }
        let mut answers = serde_json::Deserializer::from_slice(&answer).into_iter::<Value>();
        match answers.next() {
            Some(answer) => answer.map_err(|error| error.to_string()),
            None => Err("the answer is empty".to_owned()),
        }
    }

    /// Goes on without the extender if it may be ignored.
    fn excused(&self, error: String) -> Result<(), String> {
        if self.ignorable {
            tracing::info!(extender = %self.url, %error, "skipping ignorable extender");
            return Ok(());
        }
        Err(error)
    }

    async fn filter(&self, nodes: &[&NodeInfo], question: Bytes) -> Result<Filtered, String> {
        let mut answer = self.call(&self.filter_verb, question).await?;
        let error: String = take(&mut answer, "Error")?;
        if !error.is_empty() {
            return Err(error);
        }
        let names: Option<Vec<String>> = take(&mut answer, "NodeNames")?;
        let fit: BTreeSet<String> = match names.filter(|_| self.node_cache_capable) {
            Some(names) => names.into_iter().collect(),
            None => {
                let mut list: Value = take(&mut answer, "Nodes")?;
                let mut names = BTreeSet::new();
                for mut node in take::<Vec<Value>>(&mut list, "items")? {
                    let mut meta: Value = take(&mut node, "metadata")?;
                    names.insert(take(&mut meta, "name")?);
                }
                names
            }
        };
        let asked = |name: &String| nodes.iter().any(|node| node.name() == name);
        if let Some(unknown) = fit.iter().find(|name| !asked(name)) {
            return Err(format!(
                "extender {:?} claims a filtered node {unknown:?} which is not found in the \
                 input node list",
                self.url
            ));
        }
        Ok(Filtered {
            fit,
            failed: take(&mut answer, "FailedNodes")?,
            unresolvable: take(&mut answer, "FailedAndUnresolvableNodes")?,
        })
    }

    /// Scores by node name.
    async fn prioritize(&self, question: Bytes) -> Result<Vec<(String, i64)>, String> {
        let answer = self.call(&self.prioritize_verb, question).await?;
        let priorities: Option<Vec<Value>> =
            serde_json::from_value(answer).map_err(|error| error.to_string())?;
        let mut scores = Vec::new();
        for mut priority in priorities.unwrap_or_default() {
            let host = take(&mut priority, "Host")?;
            scores.push((host, take(&mut priority, "Score")?));
        }
        Ok(scores)
    }

    async fn ask_bind(&self, pod: &ObjectMeta, node: &str) -> Result<(), String> {
        let question = json(&Binding {
            name: &pod.name,
            namespace: &pod.namespace,
            uid: &pod.uid,
            node,
        })?;
        let mut answer = self.call(&self.bind_verb, question).await?;
        let error: String = take(&mut answer, "Error")?;
        if error.is_empty() { Ok(()) } else { Err(error) }
    }

    /// Has the extender bind the pod; `None` if it failed and may be ignored.
    pub(crate) async fn bind(&self, pod: &ObjectMeta, node: &str) -> Option<Result<(), String>> {
        match self.ask_bind(pod, node).await {
            Ok(()) => Some(Ok(())),
            Err(error) => self.excused(error).err().map(Err),
        }
    }

    fn is_asked_about(&self, resources: &BTreeSet<String>) -> bool {
        self.managed.is_empty() || !self.managed.is_disjoint(resources)
    }

    /// The nodes to evict pods from, and which, after the extender had its say.
    async fn preempt(
        &self,
        snapshot: &Snapshot,
        question: Bytes,
    ) -> Result<Vec<Candidate>, String> {
        let mut answer = self.call(&self.preempt_verb, question).await?;
        let nodes: BTreeMap<String, Value> = take(&mut answer, "NodeNameToMetaVictims")?;
        let mut candidates = Vec::with_capacity(nodes.len());
        for (name, mut meta_victims) in nodes {
            let node = snapshot
                .node(&name)
                .ok_or_else(|| format!("nodeinfo not found for node name {name:?}"))?;
            let pods: Vec<Value> = take(&mut meta_victims, "Pods")?;
            let violations: i64 = take(&mut meta_victims, "NumPDBViolations")?;
            let mut victims: Vec<Arc<PodInfo>> = Vec::with_capacity(pods.len());
            for mut pod in pods {
                let uid: String = take(&mut pod, "UID")?;
                let victim = node.pods.iter().find(|pod| *pod.meta.uid == *uid);
                victims.push(Arc::clone(victim.ok_or_else(|| {
                    format!(
                        "extender: {} claims to preempt pod (UID: {uid}) on node: {name}, but the \
                         pod is not found on that node",
                        self.url
                    )
                })?));
            }
            victims.sort_by(preemption::by_importance);
            candidates.push(Candidate {
                node: name.into(),
                victims,
                budget_violations: usize::try_from(violations).unwrap_or(0),
            });
        }
        Ok(candidates)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AskingPod {
    spec: AskingSpec,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct AskingSpec {
    containers: Option<Vec<AskingContainer>>,
    init_containers: Option<Vec<AskingContainer>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AskingContainer {
    resources: Option<Asked>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Asked {
    requests: Option<BTreeMap<String, IgnoredAny>>,
    limits: Option<BTreeMap<String, IgnoredAny>>,
}

/// The names of the resources the pod's containers request or are limited in.
fn resources(pod: &Object) -> BTreeSet<String> {
    let spec = pod.decode::<AskingPod>().unwrap_or_default().spec;
    let containers = spec.containers.into_iter().chain(spec.init_containers);
    containers
        .flatten()
        .filter_map(|container| container.resources)
        .flat_map(|asked| asked.requests.into_iter().chain(asked.limits))
        .flat_map(BTreeMap::into_keys)
        .collect()
}

/// The extender that is to bind the pod, if one is.
pub(crate) fn binder(extenders: &[Arc<Extender>], pod: &Object) -> Option<Arc<Extender>> {
    let binder = extenders.iter().find(|e| !e.bind_verb.is_empty())?;
    binder
        .is_asked_about(&resources(pod))
        .then(|| Arc::clone(binder))
}

/// The extenders that have a say about one pod, for one attempt to place it.
pub(crate) struct Interested<'a> {
    extenders: Vec<Arc<Extender>>,
    pod: Object,
    nodes: &'a Store<ObjectKey>,
    pods: &'a Store<ObjectKey>,
    /// When they must have answered all that they are asked.
    deadline: Instant,
}

impl<'a> Interested<'a> {
    /// `None` if there is no extender for the pod.
    pub(crate) fn of(
        extenders: &[Arc<Extender>],
        pod: &Object,
        nodes: &'a Store<ObjectKey>,
        pods: &'a Store<ObjectKey>,
    ) -> Option<Self> {
        if extenders.is_empty() {
            return None;
        }
        let asked = resources(pod);
        let extenders: Vec<Arc<Extender>> = extenders
            .iter()
            .filter(|extender| extender.is_asked_about(&asked))
            .cloned()
            .collect();
        let longest = extenders.iter().map(|extender| extender.timeout).max()?;
        Some(Self {
            extenders,
            pod: pod.clone(),
            nodes,
            pods,
            deadline: Instant::now() + longest.max(PATIENCE),
        })
    }

    async fn in_time<T>(&self, call: impl Future<Output = Result<T, String>>) -> Result<T, String> {
        timeout_at(self.deadline, call)
            .await
            .unwrap_or_else(|_| Err("the extenders took too long together".to_owned()))
    }

    fn nodes_question(&self, extender: &Extender, nodes: &[&NodeInfo]) -> Result<Bytes, String> {
        let names = nodes.iter().map(|node| node.name());
        let pod = raw(&self.pod)?;
        if extender.node_cache_capable {
            return json(&NodesQuestion {
                pod,
                nodes: None,
                node_names: Some(names.collect()),
            });
        }
        let objects: Vec<Object> = names
            .filter_map(|name| self.nodes.get(&ObjectKey::new("", name)))
            .collect();
        json(&NodesQuestion {
            pod,
            nodes: Some(NodeList {
                metadata: BTreeMap::new(),
                items: objects.iter().map(raw).collect::<Result<_, _>>()?,
            }),
            node_names: None,
        })
    }

    async fn ask_filter(
        &self,
        extender: &Extender,
        nodes: &[&NodeInfo],
    ) -> Result<Filtered, String> {
        let question = self.nodes_question(extender, nodes)?;
        self.in_time(extender.filter(nodes, question)).await
    }

    /// Those of the nodes that all extenders let through; why they did not is added to
    /// `rejections`.
    async fn filter<'n>(
        &self,
        mut nodes: Vec<&'n NodeInfo>,
        rejections: &mut BTreeMap<Box<str>, Rejection>,
    ) -> Result<Vec<&'n NodeInfo>, String> {
        for extender in &self.extenders {
            if extender.filter_verb.is_empty() || nodes.is_empty() {
                continue;
            }
            let mut answer = match self.ask_filter(extender, &nodes).await {
                Ok(answer) => answer,
                Err(error) => {
                    extender.excused(error)?;
                    continue;
                }
            };
            nodes.retain(|node| {
                let name = node.name();
                if answer.fit.contains(name) {
                    return true;
                }
                let rejection = if let Some(reason) = answer.unresolvable.remove(name) {
                    Rejection::unresolvable(Plugin::Extender, reason)
                } else if let Some(reason) = answer.failed.remove(name) {
                    Rejection::unschedulable(Plugin::Extender, reason)
                } else {
                    Rejection {
                        plugin: Plugin::Extender,
                        unresolvable: true,
                        failed: false,
                        reasons: Vec::new(),
                    }
                };
                rejections.insert(name.into(), rejection);
                false
            });
        }
        Ok(nodes)
    }

    async fn ask_priorities(
        &self,
        extender: &Extender,
        nodes: &[&NodeInfo],
    ) -> Result<Vec<(String, i64)>, String> {
        let question = self.nodes_question(extender, nodes)?;
        self.in_time(extender.prioritize(question)).await
    }

    /// Adds the extenders' scores to those of the plugins. One that fails gives none.
    async fn prioritize(&self, nodes: &[&NodeInfo], totals: &mut [i64]) {
        let prioritizers: Vec<&Extender> = self
            .extenders
            .iter()
            .map(|extender| &**extender)
            .filter(|extender| !extender.prioritize_verb.is_empty())
            .collect();
        let mut calls: Vec<BoxFuture<'_, _>> = Vec::with_capacity(prioritizers.len());
        for extender in &prioritizers {
            calls.push(Box::pin(self.ask_priorities(extender, nodes)));
        }
        for (extender, priorities) in prioritizers.iter().zip(join(calls).await) {
            let priorities = priorities.unwrap_or_else(|error| {
                tracing::debug!(extender = %extender.url, %error, "no score by this extender");
                Vec::new()
            });
            for (host, score) in priorities {
                let index = nodes.iter().position(|node| node.name() == host);
                if let Some(total) = index.and_then(|index| totals.get_mut(index)) {
                    let score = score
                        .saturating_mul(extender.weight)
                        .saturating_mul(MAX_NODE_SCORE / MAX_SCORE);
                    *total = total.saturating_add(score);
                }
            }
        }
    }

    /// One whole attempt, as [`crate::framework::place`] with the extenders' part in it.
    ///
    /// # Errors
    /// When an extender that may not be ignored fails.
    pub(crate) async fn place<'p>(
        &self,
        pod: &'p Pod,
        snapshot: &'p Snapshot,
        rng: &mut Rng,
    ) -> Result<Decision<'p>, String> {
        let cycle = match begin(pod, snapshot) {
            Ok(cycle) => cycle,
            Err(error) => {
                return Ok(Decision::Unschedulable(Box::new(NoFit {
                    error,
                    cycle: None,
                })));
            }
        };
        if let Some(node) = nominated_node(&cycle) {
            match self.filter(vec![node], &mut BTreeMap::new()).await {
                Ok(nodes) if nodes.is_empty() => {}
                Ok(_) => return Ok(Decision::Node(node)),
                Err(error) => {
                    tracing::warn!(node = node.name(), %error, "judging the nominated node");
                }
            }
        }
        let (feasible, mut error) = search(&cycle);
        let feasible = self.filter(feasible, &mut error.rejections).await?;
        if feasible.is_empty() {
            return Ok(Decision::Unschedulable(Box::new(NoFit {
                error: infeasible(&cycle, error),
                cycle: Some(cycle),
            })));
        }
        if let [only] = feasible[..] {
            return Ok(Decision::Node(only));
        }
        let mut totals = scores(&cycle, &feasible);
        self.prioritize(&feasible, &mut totals).await;
        Ok(Decision::Node(best(&feasible, &totals, rng)))
    }

    /// Whether one of the extenders chooses pods to evict.
    pub(crate) fn preempts(&self) -> bool {
        self.extenders.iter().any(|e| !e.preempt_verb.is_empty())
    }

    fn preemption_question(
        &self,
        extender: &Extender,
        candidates: &[Candidate],
    ) -> Result<Bytes, String> {
        let pod = raw(&self.pod)?;
        if extender.node_cache_capable {
            let of_node = candidates.iter().map(|candidate| {
                let pods = candidate.victims.iter();
                let victims = Victims {
                    pods: pods.map(|pod| Victim { uid: &pod.meta.uid }).collect(),
                    budget_violations: candidate.budget_violations,
                };
                (&*candidate.node, victims)
            });
            return json(&PreemptionQuestion {
                pod,
                node_name_to_victims: None,
                node_name_to_meta_victims: Some(of_node.collect()),
            });
        }
        let object = |pod: &Arc<PodInfo>| {
            let key = ObjectKey::new(&pod.meta.namespace, &pod.meta.name);
            let object = self.pods.get(&key);
            object.filter(|object| object.meta.uid == pod.meta.uid)
        };
        let objects: Vec<Vec<Object>> = candidates
            .iter()
            .map(|candidate| candidate.victims.iter().filter_map(object).collect())
            .collect();
        let mut of_node = BTreeMap::new();
        for (candidate, objects) in candidates.iter().zip(&objects) {
            let victims = Victims {
                pods: objects.iter().map(raw).collect::<Result<_, _>>()?,
                budget_violations: candidate.budget_violations,
            };
            of_node.insert(&*candidate.node, victims);
        }
        json(&PreemptionQuestion {
            pod,
            node_name_to_victims: Some(of_node),
            node_name_to_meta_victims: None,
        })
    }

    /// Has the extenders go over the nodes that evictions would make room on.
    async fn choose_victims(
        &self,
        mut candidates: Vec<Candidate>,
        snapshot: &Snapshot,
    ) -> Result<Vec<Candidate>, String> {
        for extender in &self.extenders {
            if extender.preempt_verb.is_empty() || candidates.is_empty() {
                continue;
            }
            let question = self.preemption_question(extender, &candidates)?;
            let answer = self.in_time(extender.preempt(snapshot, question)).await;
            let mut chosen = match answer {
                Ok(chosen) => chosen,
                Err(error) => {
                    extender.excused(error)?;
                    continue;
                }
            };
            // A node that had no victims before may be left to the next extender.
            let had_none = |node: &str| {
                let mut before = candidates.iter();
                before.any(|c| *c.node == *node && c.victims.is_empty())
            };
            let missing = |c: &Candidate| c.victims.is_empty() && !had_none(&c.node);
            if extender.ignorable {
                chosen.retain(|candidate| !missing(candidate));
            } else if let Some(candidate) = chosen.iter().find(|candidate| missing(candidate)) {
                return Err(format!(
                    "expected at least one victim pod on node {:?}",
                    candidate.node
                ));
            }
            candidates = chosen;
        }
        candidates.retain(|candidate| !candidate.victims.is_empty());
        Ok(candidates)
    }

    /// Picks among [`preemption::candidates`] after the extenders went over them.
    pub(crate) async fn preempt(&self, candidates: Vec<Candidate>, snapshot: &Snapshot) -> Outcome {
        match self.choose_victims(candidates, snapshot).await {
            Ok(candidates) => match preemption::pick(candidates) {
                Some(candidate) => Outcome::Preempt(candidate),
                None => Outcome::NotEligible(preemption::NO_CANDIDATE_NODE),
            },
            Err(error) => Outcome::Failed(error),
        }
    }
}
