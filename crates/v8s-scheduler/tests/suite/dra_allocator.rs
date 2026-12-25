//! The allocator against the upstream allocator's test table: every case with what the
//! upstream allocator answers when it runs with the features that are on by default.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use v8s_scheduler::dra::allocator::{AllocateError, Allocator, Node, OPTIONAL_NODE_OPERATIONS};
use v8s_scheduler::dra::slice::Slice;
use v8s_scheduler::dra::{AllocatedState, ClaimSpec, Class, Selectors, api};
use v8s_scheduler::model::NodeInfo;

use crate::support::object;

const SHARE_ID: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

#[derive(Deserialize)]
struct Named<T> {
    metadata: Metadata,
    spec: T,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    name: String,
    node: Value,
    #[serde(default)]
    claims: Option<Vec<Named<api::ResourceClaimSpec>>>,
    #[serde(default)]
    classes: Option<Vec<Named<api::DeviceClassSpec>>>,
    #[serde(default)]
    slices: Option<Vec<Named<api::ResourceSliceSpec>>>,
    #[serde(default)]
    allocations: Option<Vec<api::AllocationResult>>,
    results: Option<Vec<Value>>,
    #[serde(default)]
    error: String,
    #[serde(default)]
    failed_on_node: bool,
    invocations: u64,
}

// Messages that end in the words of the CEL implementation or the class store, or in two
// names in the order upstream's map iteration happened to give them.
fn comparable(message: &str) -> &str {
    for marker in [
        "CEL compile error",
        "could not retrieve device class",
        "requested both as",
    ] {
        if let Some(at) = message.find(marker) {
            return &message[..at + marker.len()];
        }
    }
    message
}

fn run(case: &Case) -> Result<(), String> {
    let mut node = case.node.clone();
    node["apiVersion"] = "v1".into();
    node["kind"] = "Node".into();
    let optional_node_operations = node["status"]["declaredFeatures"]
        .as_array()
        .is_some_and(|features| features.iter().any(|f| f == OPTIONAL_NODE_OPERATIONS));
    let info = NodeInfo::decode(&object(&node)).map_err(|e| e.to_string())?;
    let classes: BTreeMap<Box<str>, Arc<Class>> = case
        .classes
        .iter()
        .flatten()
        .map(|class| {
            let name = class.metadata.name.as_str();
            (name.into(), Arc::new(Class::new(name, class.spec.clone())))
        })
        .collect();
    let slices: Vec<Arc<Slice>> = case
        .slices
        .iter()
        .flatten()
        .map(|slice| Arc::new(Slice::new(&slice.metadata.name, slice.spec.clone())))
        .collect();
    let mut state = AllocatedState::default();
    for allocation in case.allocations.iter().flatten() {
        state.add(allocation);
    }
    let claims: Vec<ClaimSpec> = case
        .claims
        .iter()
        .flatten()
        .map(|claim| ClaimSpec {
            name: claim.metadata.name.as_str().into(),
            spec: claim.spec.devices.clone(),
        })
        .collect();
    let claims: Vec<&ClaimSpec> = claims.iter().collect();
    let selectors = Selectors::default();
    let allocator = Allocator::new(&state, &classes, &slices, &selectors, 1);
    let outcome = allocator.allocate(
        Node {
            info: &info,
            optional_node_operations,
        },
        &claims,
    );
    match outcome {
        Err(error) => {
            if case.error.is_empty() {
                return Err(format!("unexpected error: {error}"));
            }
            let on_node = matches!(error, AllocateError::FailedOnNode(_));
            if on_node != case.failed_on_node {
                return Err(format!("failed on node: {on_node}, error: {error}"));
            }
            let message = error.to_string();
            if comparable(&message) != comparable(&case.error) {
                return Err(format!("error {message:?}, want {:?}", case.error));
            }
        }
        Ok(allocations) => {
            if !case.error.is_empty() {
                return Err(format!("no error, want {:?}", case.error));
            }
            let mut got = serde_json::to_value(&allocations).map_err(|e| e.to_string())?;
            for allocation in got.as_array_mut().into_iter().flatten() {
                for result in allocation["devices"]["results"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                {
                    if result.get("shareID").is_some() {
                        result["shareID"] = SHARE_ID.into();
                    }
                }
            }
            let want = case.results.clone().map_or(Value::Null, Value::Array);
            if got != want {
                return Err(format!("allocations\n got {got}\nwant {want}"));
            }
        }
    }
    if allocator.steps() != case.invocations {
        return Err(format!(
            "{} search steps, want {}",
            allocator.steps(),
            case.invocations
        ));
    }
    Ok(())
}

#[test]
fn upstream_table() {
    let table = include_str!("../fixtures/dra_allocator.jsonl");
    let only = std::env::var("DRA_CASE").ok();
    let mut failures = Vec::new();
    let mut count = 0;
    for line in table.lines() {
        let case: Case = serde_json::from_str(line).unwrap();
        if only
            .as_ref()
            .is_some_and(|only| !case.name.contains(only.as_str()))
        {
            continue;
        }
        count += 1;
        if let Err(problem) = run(&case) {
            failures.push(format!("{}: {problem}", case.name));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {count} cases fail:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(only.is_some() || count == 428, "{count} cases");
}
