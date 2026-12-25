//! Dynamic resource allocation: what the scheduler knows about ResourceSlices,
//! DeviceClasses and ResourceClaims, and the allocator that picks devices for claims.

pub mod allocator;
pub mod api;
mod capacity;
pub(crate) mod class_devices;
pub mod extra_resources;
pub mod pools;
mod selector;
pub mod slice;
mod store;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use v8s_api::time::Time;

pub use self::capacity::ConsumedCapacity;
pub use self::selector::Selectors;
use self::slice::{Name, QualifiedName};
pub use self::store::{
    BindingFailed, Claim, DEVICE_CLASS_RESOURCE_PREFIX, Resource, Resources, has_binding_conditions,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId {
    pub driver: Name,
    pub pool: Name,
    pub device: Name,
}

impl DeviceId {
    #[must_use]
    pub fn new(driver: &str, pool: &str, device: &str) -> Self {
        Self {
            driver: Arc::from(driver),
            pool: Arc::from(pool),
            device: Arc::from(device),
        }
    }
}

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}/{}", self.driver, self.pool, self.device)
    }
}

/// What a DeviceClass contributes to the requests that name it.
#[derive(Debug, Clone, Default)]
pub struct Class {
    pub name: Box<str>,
    pub selectors: Vec<api::DeviceSelector>,
    pub config: Vec<api::DeviceConfiguration>,
    pub extended_resource_name: Option<Box<str>>,
    /// The class says what one unit of its extended resource takes of a device, which
    /// this scheduler does not act on.
    pub extended_resource_request: bool,
    pub created: Option<Time>,
}

impl Class {
    #[must_use]
    pub fn new(name: &str, spec: api::DeviceClassSpec) -> Self {
        Self {
            name: name.into(),
            selectors: spec.selectors,
            config: spec.config,
            extended_resource_name: spec.extended_resource_name.map(String::into_boxed_str),
            extended_resource_request: spec.extended_resource_request.is_some(),
            created: None,
        }
    }
}

/// What a claim asks for.
#[derive(Debug, Clone, Default)]
pub struct ClaimSpec {
    /// `namespace/name`, for messages.
    pub name: Box<str>,
    pub spec: api::DeviceClaim,
}

/// The devices existing allocations hold.
#[derive(Debug, Clone, Default)]
pub struct AllocatedState {
    /// Devices allocated as a whole.
    pub devices: BTreeSet<DeviceId>,
    /// Devices with at least one share allocated.
    pub shared: BTreeSet<DeviceId>,
    /// What the shares of a device consume together.
    pub capacity: BTreeMap<DeviceId, ConsumedCapacity>,
}

impl AllocatedState {
    /// Counts an allocation in. Results with admin access hold nothing.
    pub fn add(&mut self, allocation: &api::AllocationResult) {
        for result in &allocation.devices.results {
            if result.admin_access == Some(true) {
                continue;
            }
            let id = DeviceId::new(&result.driver, &result.pool, &result.device);
            if result.share_id.is_none() {
                self.devices.insert(id);
                continue;
            }
            if let Some(consumed) = &result.consumed_capacity {
                let total = self.capacity.entry(id.clone()).or_default();
                // The driver's own domain spelled out and left out are one name.
                let mut seen = BTreeSet::new();
                for (name, value) in consumed {
                    let key = QualifiedName::parse(name, &result.driver);
                    if seen.insert(key.clone()) {
                        total.entry(key).or_default().add(value);
                    }
                }
            }
            self.shared.insert(id);
        }
    }

    #[must_use]
    pub fn is_allocated(&self, id: &DeviceId) -> bool {
        self.devices.contains(id) || self.shared.contains(id) || self.capacity.contains_key(id)
    }
}
