//! The parts of `resource.k8s.io/v1` objects the scheduler reads and writes, as they are
//! on the wire.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use v8s_api::quantity::Quantity;
use v8s_api::time::Time;

fn nullable<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeSelector {
    #[serde(deserialize_with = "nullable")]
    pub node_selector_terms: Vec<NodeSelectorTerm>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeSelectorTerm {
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub match_expressions: Vec<NodeSelectorRequirement>,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub match_fields: Vec<NodeSelectorRequirement>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeSelectorRequirement {
    #[serde(deserialize_with = "nullable")]
    pub key: String,
    #[serde(deserialize_with = "nullable")]
    pub operator: String,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CelSelector {
    #[serde(deserialize_with = "nullable")]
    pub expression: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DeviceSelector {
    pub cel: Option<CelSelector>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceToleration {
    #[serde(
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub key: String,
    #[serde(
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub operator: String,
    #[serde(
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub value: String,
    #[serde(
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub effect: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toleration_seconds: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct CapacityRequirements {
    pub requests: Option<BTreeMap<String, Quantity>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ExactDeviceRequest {
    #[serde(deserialize_with = "nullable")]
    pub device_class_name: String,
    #[serde(deserialize_with = "nullable")]
    pub selectors: Vec<DeviceSelector>,
    #[serde(deserialize_with = "nullable")]
    pub allocation_mode: String,
    #[serde(deserialize_with = "nullable")]
    pub count: i64,
    pub admin_access: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    pub tolerations: Vec<DeviceToleration>,
    pub capacity: Option<CapacityRequirements>,
    #[serde(deserialize_with = "nullable")]
    pub derived_attributes: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceSubRequest {
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    #[serde(flatten)]
    pub request: ExactDeviceRequest,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceRequest {
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    pub exactly: Option<ExactDeviceRequest>,
    #[serde(deserialize_with = "nullable")]
    pub first_available: Vec<DeviceSubRequest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceConstraint {
    #[serde(deserialize_with = "nullable")]
    pub requests: Vec<String>,
    pub match_attribute: Option<String>,
    pub distinct_attribute: Option<String>,
}

/// A configuration entry of a claim or a class; its content is the driver's business.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DeviceConfiguration {
    #[serde(deserialize_with = "nullable")]
    pub requests: Vec<String>,
    pub opaque: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DeviceClaim {
    #[serde(deserialize_with = "nullable")]
    pub requests: Vec<DeviceRequest>,
    #[serde(deserialize_with = "nullable")]
    pub constraints: Vec<DeviceConstraint>,
    #[serde(deserialize_with = "nullable")]
    pub config: Vec<DeviceConfiguration>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ResourceClaimSpec {
    #[serde(deserialize_with = "nullable")]
    pub devices: DeviceClaim,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceRequestAllocationResult {
    #[serde(deserialize_with = "nullable")]
    pub request: String,
    #[serde(deserialize_with = "nullable")]
    pub driver: String,
    #[serde(deserialize_with = "nullable")]
    pub pool: String,
    #[serde(deserialize_with = "nullable")]
    pub device: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_access: Option<bool>,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<DeviceToleration>,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub binding_conditions: Vec<String>,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub binding_failure_conditions: Vec<String>,
    #[serde(rename = "shareID", skip_serializing_if = "Option::is_none")]
    pub share_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumed_capacity: Option<BTreeMap<String, Quantity>>,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub skip_node_operations: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceAllocationConfiguration {
    #[serde(deserialize_with = "nullable")]
    pub source: String,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub requests: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opaque: Option<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceAllocationResult {
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<DeviceRequestAllocationResult>,
    #[serde(deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<DeviceAllocationConfiguration>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AllocationResult {
    #[serde(deserialize_with = "nullable")]
    pub devices: DeviceAllocationResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_selector: Option<NodeSelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocation_timestamp: Option<Time>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ConsumerReference {
    #[serde(
        deserialize_with = "nullable",
        skip_serializing_if = "String::is_empty"
    )]
    pub api_group: String,
    #[serde(deserialize_with = "nullable")]
    pub resource: String,
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub uid: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Condition {
    #[serde(rename = "type", deserialize_with = "nullable")]
    pub kind: String,
    #[serde(deserialize_with = "nullable")]
    pub status: String,
    #[serde(deserialize_with = "nullable")]
    pub reason: String,
    #[serde(deserialize_with = "nullable")]
    pub message: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AllocatedDeviceStatus {
    #[serde(deserialize_with = "nullable")]
    pub driver: String,
    #[serde(deserialize_with = "nullable")]
    pub pool: String,
    #[serde(deserialize_with = "nullable")]
    pub device: String,
    #[serde(rename = "shareID")]
    pub share_id: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ResourceClaimStatus {
    pub allocation: Option<AllocationResult>,
    #[serde(deserialize_with = "nullable")]
    pub reserved_for: Vec<ConsumerReference>,
    #[serde(deserialize_with = "nullable")]
    pub devices: Vec<AllocatedDeviceStatus>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ResourceClaim {
    #[serde(deserialize_with = "nullable")]
    pub spec: ResourceClaimSpec,
    #[serde(deserialize_with = "nullable")]
    pub status: ResourceClaimStatus,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceClassSpec {
    #[serde(deserialize_with = "nullable")]
    pub selectors: Vec<DeviceSelector>,
    #[serde(deserialize_with = "nullable")]
    pub config: Vec<DeviceConfiguration>,
    pub extended_resource_name: Option<String>,
    pub extended_resource_request: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DeviceClass {
    #[serde(deserialize_with = "nullable")]
    pub spec: DeviceClassSpec,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DeviceAttribute {
    pub int: Option<i64>,
    pub bool: Option<bool>,
    pub string: Option<String>,
    pub version: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub ints: Vec<i64>,
    #[serde(deserialize_with = "nullable")]
    pub bools: Vec<bool>,
    #[serde(deserialize_with = "nullable")]
    pub strings: Vec<String>,
    #[serde(deserialize_with = "nullable")]
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct RequestPolicyRange {
    pub min: Option<Quantity>,
    pub max: Option<Quantity>,
    pub step: Option<Quantity>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RequestPolicy {
    pub default: Option<Quantity>,
    #[serde(deserialize_with = "nullable")]
    pub valid_values: Vec<Quantity>,
    pub valid_range: Option<RequestPolicyRange>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceCapacity {
    #[serde(deserialize_with = "nullable")]
    pub value: Quantity,
    pub request_policy: Option<RequestPolicy>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Counter {
    #[serde(deserialize_with = "nullable")]
    pub value: Quantity,
    pub consumption_policy: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CounterRequirement {
    pub value: Option<Quantity>,
    pub value_from: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CounterSet {
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub counters: BTreeMap<String, Counter>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceCounterConsumption {
    #[serde(deserialize_with = "nullable")]
    pub counter_set: String,
    #[serde(deserialize_with = "nullable")]
    pub counters: BTreeMap<String, CounterRequirement>,
    #[serde(deserialize_with = "nullable")]
    pub compatibility_groups: Vec<serde::de::IgnoredAny>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct DeviceTaint {
    #[serde(deserialize_with = "nullable")]
    pub key: String,
    #[serde(deserialize_with = "nullable")]
    pub value: String,
    #[serde(deserialize_with = "nullable")]
    pub effect: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Device {
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub attributes: BTreeMap<String, DeviceAttribute>,
    #[serde(deserialize_with = "nullable")]
    pub capacity: BTreeMap<String, DeviceCapacity>,
    #[serde(deserialize_with = "nullable")]
    pub consumes_counters: Vec<DeviceCounterConsumption>,
    pub node_name: Option<String>,
    pub node_selector: Option<NodeSelector>,
    pub all_nodes: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    pub taints: Vec<DeviceTaint>,
    #[serde(deserialize_with = "nullable")]
    pub binds_to_node: bool,
    pub binding_conditions: Option<Vec<String>>,
    #[serde(deserialize_with = "nullable")]
    pub binding_failure_conditions: Vec<String>,
    pub allow_multiple_allocations: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    pub node_allocatable_resources: BTreeMap<String, NodeAllocatableResource>,
}

/// What using a device takes of a resource of its node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct NodeAllocatableResource {
    pub mapping: Option<NodeAllocatableMapping>,
    pub overhead: Option<NodeAllocatableOverhead>,
}

/// The device stands for the resource itself: each allocation takes the multiplier,
/// or what it consumes of the named capacity times the multiplier for that.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeAllocatableMapping {
    pub capacity_key: Option<String>,
    pub capacity_multiplier: Option<Quantity>,
    pub device_multiplier: Option<Quantity>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeAllocatableOverhead {
    pub per_pod: Option<Quantity>,
    pub per_container: Option<Quantity>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ResourcePool {
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    #[serde(deserialize_with = "nullable")]
    pub generation: i64,
    #[serde(deserialize_with = "nullable")]
    pub resource_slice_count: i64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ResourceSliceSpec {
    #[serde(deserialize_with = "nullable")]
    pub driver: String,
    #[serde(deserialize_with = "nullable")]
    pub pool: ResourcePool,
    pub node_name: Option<String>,
    pub node_selector: Option<NodeSelector>,
    #[serde(deserialize_with = "nullable")]
    pub all_nodes: bool,
    #[serde(deserialize_with = "nullable")]
    pub devices: Vec<Device>,
    pub per_device_node_selection: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    pub shared_counters: Vec<CounterSet>,
    #[serde(deserialize_with = "nullable")]
    pub skip_node_operations: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ResourceSlice {
    #[serde(deserialize_with = "nullable")]
    pub spec: ResourceSliceSpec,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DeviceTaintSelector {
    pub driver: Option<String>,
    pub pool: Option<String>,
    pub device: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeviceTaintRuleSpec {
    pub device_selector: Option<DeviceTaintSelector>,
    #[serde(deserialize_with = "nullable")]
    pub taint: DeviceTaint,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DeviceTaintRule {
    #[serde(deserialize_with = "nullable")]
    pub spec: DeviceTaintRuleSpec,
}
