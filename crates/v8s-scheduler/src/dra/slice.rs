//! ResourceSlices as the allocator reads them: decoded once per object version into a
//! compact form in which the names repeated across devices are shared.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use v8s_api::client::Object;
use v8s_api::quantity::Quantity;
use v8s_cel::device::{self, Attribute as CelAttribute};

use super::api;
use crate::model::{ModelError, NodeInfo, NodeSelectorTerm};
use crate::view;

/// A string many devices, slices and claims name: a driver, a pool, a domain.
pub type Name = Arc<str>;

/// Shares equal strings while one slice is decoded.
#[derive(Default)]
struct Interner(BTreeSet<Name>);

impl Interner {
    fn get(&mut self, text: &str) -> Name {
        if let Some(known) = self.0.get(text) {
            return Arc::clone(known);
        }
        let name: Name = Arc::from(text);
        self.0.insert(Arc::clone(&name));
        name
    }
}

/// An attribute or capacity name with its domain; a name without one is in its driver's.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QualifiedName {
    pub domain: Name,
    pub id: Name,
}

impl QualifiedName {
    #[must_use]
    pub fn parse(name: &str, driver: &str) -> Self {
        match name.split_once('/') {
            Some((domain, id)) => Self {
                domain: Arc::from(domain),
                id: Arc::from(id),
            },
            None => Self {
                domain: Arc::from(driver),
                id: Arc::from(name),
            },
        }
    }
}

impl std::fmt::Display for QualifiedName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.domain, self.id)
    }
}

/// An attribute value. Versions are valid semantic versions without build metadata,
/// which has no part in comparing them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribute {
    Int(i64),
    Bool(bool),
    String(Box<str>),
    Version(Box<str>),
    Ints(Box<[i64]>),
    Bools(Box<[bool]>),
    Strings(Box<[Box<str>]>),
    Versions(Box<[Box<str>]>),
    /// A value this scheduler cannot represent.
    Unsupported,
}

fn version(text: &str) -> Option<Box<str>> {
    device::is_version(text).then(|| text.split_once('+').map_or(text, |(v, _)| v).into())
}

impl Attribute {
    fn new(attribute: &api::DeviceAttribute) -> Self {
        if let Some(i) = attribute.int {
            Self::Int(i)
        } else if let Some(b) = attribute.bool {
            Self::Bool(b)
        } else if let Some(s) = &attribute.string {
            Self::String(s.as_str().into())
        } else if let Some(v) = &attribute.version {
            version(v).map_or(Self::Unsupported, Self::Version)
        } else if !attribute.ints.is_empty() {
            Self::Ints(attribute.ints.as_slice().into())
        } else if !attribute.bools.is_empty() {
            Self::Bools(attribute.bools.as_slice().into())
        } else if !attribute.strings.is_empty() {
            Self::Strings(
                attribute
                    .strings
                    .iter()
                    .map(|s| s.as_str().into())
                    .collect(),
            )
        } else if !attribute.versions.is_empty() {
            attribute
                .versions
                .iter()
                .map(|v| version(v))
                .collect::<Option<_>>()
                .map_or(Self::Unsupported, Self::Versions)
        } else {
            Self::Unsupported
        }
    }

    fn cel(&self) -> Option<CelAttribute<'_>> {
        Some(match self {
            Self::Int(i) => CelAttribute::Int(*i),
            Self::Bool(b) => CelAttribute::Bool(*b),
            Self::String(s) => CelAttribute::String(s),
            Self::Version(v) => CelAttribute::Version(v),
            Self::Ints(items) => CelAttribute::Ints(items),
            Self::Bools(items) => CelAttribute::Bools(items),
            Self::Strings(items) => CelAttribute::Strings(items),
            Self::Versions(items) => CelAttribute::Versions(items),
            Self::Unsupported => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capacity {
    pub value: Quantity,
    pub policy: Option<Box<api::RequestPolicy>>,
    /// The slice spelled the name with the driver as its domain.
    pub driver_qualified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterConsumption {
    pub counter_set: Name,
    pub counters: Box<[(Name, Quantity)]>,
}

/// Where a slice or one of its devices can be used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeSelection {
    pub node_name: Option<Box<str>>,
    pub all_nodes: bool,
    pub selector: Option<Box<api::NodeSelector>>,
}

impl NodeSelection {
    fn new(
        node_name: Option<&String>,
        all_nodes: bool,
        selector: Option<&api::NodeSelector>,
    ) -> Self {
        Self {
            node_name: node_name.map(|n| n.as_str().into()),
            all_nodes,
            selector: selector.cloned().map(Box::new),
        }
    }

    fn is_set(&self) -> bool {
        self.node_name.as_deref().is_some_and(|n| !n.is_empty())
            || self.all_nodes
            || self.selector.is_some()
    }

    #[must_use]
    pub fn matches(&self, node: &NodeInfo) -> bool {
        match (&self.node_name, self.all_nodes, &self.selector) {
            (Some(name), _, _) if !name.is_empty() => &**name == node.name(),
            (_, true, _) => true,
            (_, _, Some(selector)) => selector_matches(selector, node),
            _ => false,
        }
    }
}

/// Whether any term of the selector matches the node.
#[must_use]
pub fn selector_matches(selector: &api::NodeSelector, node: &NodeInfo) -> bool {
    selector.node_selector_terms.iter().any(|term| {
        let requirements = |list: &[api::NodeSelectorRequirement]| {
            list.iter()
                .map(|r| view::NodeSelectorRequirement {
                    key: r.key.clone(),
                    operator: r.operator.clone(),
                    values: r.values.clone(),
                })
                .collect()
        };
        NodeSelectorTerm::new(&view::NodeSelectorTerm {
            match_expressions: requirements(&term.match_expressions),
            match_fields: requirements(&term.match_fields),
        })
        .matches(node)
    })
}

/// What only some devices have.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceExtra {
    pub consumes_counters: Box<[CounterConsumption]>,
    pub node: NodeSelection,
    pub taints: Box<[api::DeviceTaint]>,
    pub binds_to_node: bool,
    pub binding_conditions: Option<Box<[Box<str>]>>,
    pub binding_failure_conditions: Box<[Box<str>]>,
    /// What using the device takes of its node, by resource and sorted by it.
    pub node_allocatable: Box<[(Box<str>, api::NodeAllocatableResource)]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub name: Name,
    /// Sorted by name.
    pub attributes: Box<[(QualifiedName, Attribute)]>,
    /// Sorted by name.
    pub capacity: Box<[(QualifiedName, Capacity)]>,
    pub allow_multiple_allocations: bool,
    extra: Option<Box<DeviceExtra>>,
}

static NO_EXTRA: std::sync::LazyLock<DeviceExtra> = std::sync::LazyLock::new(DeviceExtra::default);

impl Device {
    #[must_use]
    pub fn extra(&self) -> &DeviceExtra {
        self.extra.as_deref().unwrap_or(&NO_EXTRA)
    }

    #[must_use]
    pub fn attribute(&self, name: &QualifiedName) -> Option<&Attribute> {
        self.attributes
            .binary_search_by(|(known, _)| known.cmp(name))
            .ok()
            .map(|index| &self.attributes[index].1)
    }

    #[must_use]
    pub fn capacity(&self, name: &QualifiedName) -> Option<&Capacity> {
        self.capacity
            .binary_search_by(|(known, _)| known.cmp(name))
            .ok()
            .map(|index| &self.capacity[index].1)
    }

    /// The device as selectors see it.
    #[must_use]
    pub fn cel(&self, driver: &str) -> device::Device {
        let mut device = device::Device::new(driver, self.allow_multiple_allocations);
        for (name, attribute) in &self.attributes {
            if let Some(attribute) = attribute.cel() {
                device.attribute(&name.domain, &name.id, attribute);
            }
        }
        for (name, capacity) in &self.capacity {
            device.capacity(&name.domain, &name.id, &capacity.value);
        }
        device
    }

    /// Adds the taints of rules that select this device.
    pub(super) fn add_taints(&mut self, taints: impl Iterator<Item = api::DeviceTaint>) {
        let mut all: Vec<_> = self.extra().taints.to_vec();
        all.extend(taints);
        self.extra.get_or_insert_default().taints = all.into();
    }
}

// A name with the driver's domain spelled out wins over the same name without.
fn qualified<T>(
    entries: impl Iterator<Item = (String, T)>,
    driver: &Name,
    names: &mut Interner,
) -> Vec<(QualifiedName, T, bool)> {
    let mut plain = BTreeMap::new();
    let mut full = BTreeMap::new();
    for (name, value) in entries {
        match name.split_once('/') {
            Some((domain, id)) => {
                let key = QualifiedName {
                    domain: names.get(domain),
                    id: names.get(id),
                };
                let driver_qualified = key.domain == *driver;
                full.insert(key, (value, driver_qualified));
            }
            None => {
                let key = QualifiedName {
                    domain: Arc::clone(driver),
                    id: names.get(&name),
                };
                plain.insert(key, (value, false));
            }
        }
    }
    plain.extend(full);
    plain
        .into_iter()
        .map(|(name, (value, driver_qualified))| (name, value, driver_qualified))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterSet {
    pub name: Name,
    pub counters: Box<[(Name, Quantity)]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice {
    pub name: Box<str>,
    pub driver: Name,
    pub pool: Name,
    pub generation: i64,
    pub slice_count: i64,
    pub node: NodeSelection,
    pub per_device_node_selection: Option<bool>,
    pub devices: Box<[Device]>,
    pub shared_counters: Box<[CounterSet]>,
    pub skip_node_operations: Box<[Box<str>]>,
    /// Counters with consumption policies or computed values, or compatibility groups:
    /// what this allocator does not account for, so that it must leave the pool alone.
    pub unsupported_consumption: bool,
    /// An object that cannot be read may hold devices of the pool.
    pub withheld: bool,
}

fn boxed(items: &[String]) -> Box<[Box<str>]> {
    items.iter().map(|s| s.as_str().into()).collect()
}

impl Slice {
    /// # Errors
    /// When the bytes are not a ResourceSlice.
    pub fn decode(object: &Object) -> Result<Self, ModelError> {
        let slice: api::ResourceSlice = object.decode()?;
        Ok(Self::new(&object.meta.name, slice.spec))
    }

    #[must_use]
    pub fn new(name: &str, spec: api::ResourceSliceSpec) -> Self {
        let mut names = Interner::default();
        let driver = names.get(&spec.driver);
        let mut unsupported = spec.shared_counters.iter().any(|set| {
            set.counters
                .values()
                .any(|c| c.consumption_policy.is_some())
        });
        let devices = spec
            .devices
            .into_iter()
            .map(|device| {
                unsupported |= device.consumes_counters.iter().any(|c| {
                    !c.compatibility_groups.is_empty()
                        || c.counters.values().any(|r| r.value_from.is_some())
                });
                let extra = DeviceExtra {
                    consumes_counters: device
                        .consumes_counters
                        .iter()
                        .map(|c| CounterConsumption {
                            counter_set: names.get(&c.counter_set),
                            counters: c
                                .counters
                                .iter()
                                .map(|(name, r)| {
                                    (names.get(name), r.value.clone().unwrap_or_default())
                                })
                                .collect(),
                        })
                        .collect(),
                    node: NodeSelection::new(
                        device.node_name.as_ref(),
                        device.all_nodes.unwrap_or(false),
                        device.node_selector.as_ref(),
                    ),
                    taints: device.taints.into(),
                    binds_to_node: device.binds_to_node,
                    binding_conditions: device.binding_conditions.as_deref().map(boxed),
                    binding_failure_conditions: boxed(&device.binding_failure_conditions),
                    node_allocatable: device
                        .node_allocatable_resources
                        .into_iter()
                        .map(|(resource, taken)| (resource.into(), taken))
                        .collect(),
                };
                Device {
                    name: names.get(&device.name),
                    attributes: qualified(device.attributes.into_iter(), &driver, &mut names)
                        .into_iter()
                        .map(|(name, attribute, _)| (name, Attribute::new(&attribute)))
                        .collect(),
                    capacity: qualified(device.capacity.into_iter(), &driver, &mut names)
                        .into_iter()
                        .map(|(name, capacity, driver_qualified)| {
                            (
                                name,
                                Capacity {
                                    value: capacity.value,
                                    policy: capacity.request_policy.map(Box::new),
                                    driver_qualified,
                                },
                            )
                        })
                        .collect(),
                    allow_multiple_allocations: device.allow_multiple_allocations.unwrap_or(false),
                    extra: (extra != DeviceExtra::default()).then(|| Box::new(extra)),
                }
            })
            .collect();
        Self {
            name: name.into(),
            pool: names.get(&spec.pool.name),
            generation: spec.pool.generation,
            slice_count: spec.pool.resource_slice_count,
            node: NodeSelection::new(
                spec.node_name.as_ref(),
                spec.all_nodes,
                spec.node_selector.as_ref(),
            ),
            per_device_node_selection: spec.per_device_node_selection,
            devices,
            shared_counters: spec
                .shared_counters
                .into_iter()
                .map(|set| CounterSet {
                    name: names.get(&set.name),
                    counters: set
                        .counters
                        .into_iter()
                        .map(|(name, counter)| (names.get(&name), counter.value))
                        .collect(),
                })
                .collect(),
            skip_node_operations: boxed(&spec.skip_node_operations),
            unsupported_consumption: unsupported,
            withheld: false,
            driver,
        }
    }

    /// Whether the slice says where it can be used, as opposed to its devices saying so.
    #[must_use]
    pub fn selects_nodes(&self) -> bool {
        self.node.is_set()
    }
}
