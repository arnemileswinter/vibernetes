//! Structured allocation: which devices satisfy a pod's claims on one node.
//!
//! The search is exhaustive and takes the first solution: one claim after the other,
//! for each its requests, for each device wanted every candidate in pool order, with
//! the constraints checked as devices are picked and undone when the search backs up.
//! Devices of one request are tried as combinations, not permutations.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use v8s_api::quantity::Quantity;

use super::api::{
    AllocationResult, DeviceAllocationConfiguration, DeviceConstraint,
    DeviceRequestAllocationResult, DeviceSelector, ExactDeviceRequest, NodeSelector,
    NodeSelectorRequirement, NodeSelectorTerm,
};
use super::capacity::{self, ConsumedCapacity};
use super::pools::{self, Pool, PoolId};
use super::selector::Selectors;
use super::slice::{Attribute, Device, Name, QualifiedName, Slice};
use super::{AllocatedState, ClaimSpec, Class, DeviceId};
use crate::framework::Rng;
use crate::model::NodeInfo;

/// Devices one claim may be allocated, and requests it may have.
pub const MAX_DEVICES_PER_CLAIM: usize = 32;
/// Steps of the search one node may take for one pod. The search is exponential in the
/// worst case; a pod that needs more is treated as one whose allocation timed out.
pub const MAX_STEPS: u64 = 2_000_000;

/// Time the allocation of one pod's claims on one node has, selectors included, unless
/// something else is set.
pub const FILTER_TIMEOUT: Duration = Duration::from_secs(10);
/// Stands for no limit; the steps of a search are bounded anyway.
const UNLIMITED: Duration = Duration::from_secs(24 * 60 * 60);
/// The feature a node declares when it can skip driver calls for a device.
pub const OPTIONAL_NODE_OPERATIONS: &str = "DRAOptionalNodeOperations";

const ALL: &str = "All";
const EXACT_COUNT: &str = "ExactCount";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AllocateError {
    /// Something is wrong with the claims, classes or slices.
    #[error("{0}")]
    Failed(String),
    /// A pool this node would need is invalid or being updated; other nodes may do.
    #[error("{0}")]
    FailedOnNode(String),
    #[error("timed out trying to allocate devices")]
    TimedOut,
}

type Result<T> = std::result::Result<T, AllocateError>;

fn failed<T>(message: String) -> Result<T> {
    Err(AllocateError::Failed(message))
}

/// The node an allocation is tried on.
#[derive(Debug, Clone, Copy)]
pub struct Node<'a> {
    pub info: &'a NodeInfo,
    /// The node declares [`OPTIONAL_NODE_OPERATIONS`].
    pub optional_node_operations: bool,
}

type CounterSets = BTreeMap<Name, BTreeMap<Name, Quantity>>;

/// Allocates against one set of slices, classes and existing allocations, for any
/// number of nodes.
pub struct Allocator<'a> {
    state: &'a AllocatedState,
    classes: &'a BTreeMap<Box<str>, Arc<Class>>,
    slices: &'a [Arc<Slice>],
    selectors: &'a Selectors,
    /// What allocated devices leave of each pool's counters; the same for every node.
    available_counters: RefCell<BTreeMap<PoolId, Arc<CounterSets>>>,
    share_ids: RefCell<Rng>,
    steps: Cell<u64>,
    timeout: Duration,
}

#[derive(Clone, Copy)]
struct Request<'a> {
    name: &'a str,
    parent: Option<&'a str>,
    spec: &'a ExactDeviceRequest,
}

impl Request<'_> {
    fn admin_access(&self) -> bool {
        self.parent.is_none() && self.spec.admin_access == Some(true)
    }

    fn full_name(&self) -> String {
        match self.parent {
            Some(parent) => format!("{parent}/{}", self.name),
            None => self.name.to_owned(),
        }
    }

    fn mode(&self) -> &str {
        match self.spec.allocation_mode.as_str() {
            "" => EXACT_COUNT,
            mode => mode,
        }
    }

    fn tolerates(&self, taint: &super::api::DeviceTaint) -> bool {
        self.spec.tolerations.iter().any(|toleration| {
            (toleration.effect.is_empty() || toleration.effect == taint.effect)
                && (toleration.key.is_empty() || toleration.key == taint.key)
                && match toleration.operator.as_str() {
                    "" | "Equal" => toleration.value == taint.value,
                    "Exists" => true,
                    _ => false,
                }
        })
    }
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    pool: usize,
    slice: &'a Slice,
    device: &'a Device,
}

impl Candidate<'_> {
    fn id(&self) -> DeviceId {
        DeviceId {
            driver: Arc::clone(&self.slice.driver),
            pool: Arc::clone(&self.slice.pool),
            device: Arc::clone(&self.device.name),
        }
    }
}

struct RequestData<'a> {
    request: Request<'a>,
    class: Arc<Class>,
    count: usize,
    /// For a request for all devices: those devices.
    all: Vec<Candidate<'a>>,
}

enum Constraint {
    Match {
        requests: BTreeSet<String>,
        attribute: QualifiedName,
        /// What the devices picked so far have in common, one entry per device.
        common: Vec<Attribute>,
    },
    Distinct {
        requests: BTreeSet<String>,
        attribute: QualifiedName,
        picked: Vec<Attribute>,
    },
}

fn scalar_in_list(scalar: &Attribute, list: &Attribute) -> bool {
    match (scalar, list) {
        (Attribute::String(s), Attribute::Strings(l)) => l.contains(s),
        (Attribute::Int(i), Attribute::Ints(l)) => l.contains(i),
        (Attribute::Bool(b), Attribute::Bools(l)) => l.contains(b),
        (Attribute::Version(v), Attribute::Versions(l)) => l.contains(v),
        _ => false,
    }
}

fn common_items<T: PartialEq + Clone>(a: &[T], b: &[T]) -> Option<Box<[T]>> {
    let common: Box<[T]> = a.iter().filter(|item| b.contains(item)).cloned().collect();
    (!common.is_empty()).then_some(common)
}

/// What two attribute values have in common, a scalar counting as a list of one.
fn intersect(a: &Attribute, b: &Attribute) -> Option<Attribute> {
    use Attribute::{Bools, Ints, Strings, Versions};
    match (a, b) {
        (Strings(x), Strings(y)) => common_items(x, y).map(Strings),
        (Ints(x), Ints(y)) => common_items(x, y).map(Ints),
        (Bools(x), Bools(y)) => common_items(x, y).map(Bools),
        (Versions(x), Versions(y)) => common_items(x, y).map(Versions),
        (Strings(_) | Ints(_) | Bools(_) | Versions(_), scalar) => {
            scalar_in_list(scalar, a).then(|| scalar.clone())
        }
        (scalar, Strings(_) | Ints(_) | Bools(_) | Versions(_)) => {
            scalar_in_list(scalar, b).then(|| scalar.clone())
        }
        _ => (a == b && *a != Attribute::Unsupported).then(|| a.clone()),
    }
}

impl Constraint {
    fn new(index: usize, constraint: &DeviceConstraint, claim: &ClaimSpec) -> Result<Self> {
        let requests: BTreeSet<String> = constraint.requests.iter().cloned().collect();
        // The name is taken as written: no domain means no attribute.
        let attribute = |name: &str| {
            let (domain, id) = name.split_once('/').unwrap_or((name, ""));
            QualifiedName {
                domain: Arc::from(domain),
                id: Arc::from(id),
            }
        };
        match (&constraint.match_attribute, &constraint.distinct_attribute) {
            (Some(name), _) => Ok(Self::Match {
                requests,
                attribute: attribute(name),
                common: Vec::new(),
            }),
            (None, Some(name)) => Ok(Self::Distinct {
                requests,
                attribute: attribute(name),
                picked: Vec::new(),
            }),
            (None, None) => failed(format!(
                "claim {}, constraint #{index}: empty constraint (unsupported constraint type?)",
                claim.name
            )),
        }
    }

    fn applies(&self, request: &Request<'_>) -> bool {
        let (Self::Match { requests, .. } | Self::Distinct { requests, .. }) = self;
        requests.is_empty()
            || match request.parent {
                Some(parent) => {
                    requests.contains(parent) || requests.contains(&request.full_name())
                }
                None => requests.contains(request.name),
            }
    }

    /// Whether the device may join those picked; if so it is counted in.
    fn add(&mut self, request: &Request<'_>, candidate: &Candidate<'_>) -> Result<bool> {
        if !self.applies(request) {
            return Ok(true);
        }
        let (Self::Match { attribute, .. } | Self::Distinct { attribute, .. }) = &*self;
        let Some(value) = candidate.device.attribute(attribute) else {
            return Ok(false);
        };
        if *value == Attribute::Unsupported {
            return failed(format!(
                "device {}: unsupported attribute value for {attribute}",
                candidate.id()
            ));
        }
        match self {
            Self::Match { common, .. } => {
                let next = match common.last() {
                    None => value.clone(),
                    Some(current) => match intersect(current, value) {
                        Some(next) => next,
                        None => return Ok(false),
                    },
                };
                common.push(next);
            }
            Self::Distinct { picked, .. } => {
                if picked.iter().any(|other| intersect(other, value).is_some()) {
                    return Ok(false);
                }
                picked.push(value.clone());
            }
        }
        Ok(true)
    }

    fn remove(&mut self, request: &Request<'_>) {
        if self.applies(request) {
            let (Self::Match { common: stack, .. } | Self::Distinct { picked: stack, .. }) = self;
            stack.pop();
        }
    }
}

struct Picked<'a> {
    request: Request<'a>,
    candidate: Candidate<'a>,
    share_id: Option<String>,
    consumed: Option<ConsumedCapacity>,
}

/// What one accepted candidate changed, so that the search can take it back.
#[derive(Default)]
struct Undo {
    counters: bool,
    constraints: usize,
    marked: bool,
    admin_marked: bool,
    capacity: Option<ConsumedCapacity>,
    capacity_entry_existed: bool,
    results: Option<usize>,
}

#[derive(Clone, Copy, Default)]
struct Position {
    claim: usize,
    request: usize,
    sub: usize,
    device: usize,
}

#[derive(Clone, Copy, Default)]
struct Location {
    pool: usize,
    slice: usize,
    device: usize,
}

enum Step {
    Done,
    NoSolution,
    /// No solution because a claim would get more devices than it may have.
    TooManyDevices,
}

/// Where the search is.
#[derive(Clone, Copy, Default)]
struct Place {
    at: Position,
    /// `at.sub` is what the search is at, not all subrequests.
    in_sub: bool,
    /// The first device to look at.
    start: Location,
}

impl From<Position> for Place {
    fn from(at: Position) -> Self {
        Self {
            at,
            ..Self::default()
        }
    }
}

enum Turn {
    /// One step further.
    Enter(Place),
    /// The same step again, with the devices from another one on.
    Resume(Place),
    /// Back to the last choice, with what has come out.
    Back(Step),
}

impl Turn {
    fn to(at: Position) -> Self {
        Self::Enter(Place::from(at))
    }
}

/// What the search has chosen and may have to take back.
enum Choice<'a> {
    /// To go on to the next claim.
    Claim,
    /// One of the subrequests; the first that works is enough.
    Alternative { at: Position, all_too_many: bool },
    Device {
        /// With where to look for `others`, if they would do as well.
        place: Place,
        candidate: Candidate<'a>,
        undo: Undo,
        others: bool,
    },
}

struct Attempt<'a, 'b> {
    allocator: &'b Allocator<'a>,
    deadline: Instant,
    node: Node<'b>,
    claims: &'b [&'a ClaimSpec],
    pools: Vec<Pool<'a>>,
    /// Per claim and request: one entry, or one per subrequest.
    requests: Vec<Vec<Vec<RequestData<'a>>>>,
    selected_sub: Vec<Vec<usize>>,
    constraints: Vec<Vec<Constraint>>,
    matches: RefCell<HashMap<(usize, usize, usize, usize), bool>>,
    consumed_counters: BTreeMap<PoolId, CounterSets>,
    /// Devices picked without admin access, with the claims they are picked for.
    allocating: BTreeMap<DeviceId, BTreeSet<usize>>,
    allocating_admin: BTreeMap<DeviceId, BTreeSet<usize>>,
    allocating_capacity: BTreeMap<DeviceId, ConsumedCapacity>,
    results: Vec<Vec<Picked<'a>>>,
}

impl<'a> Allocator<'a> {
    #[must_use]
    pub fn new(
        state: &'a AllocatedState,
        classes: &'a BTreeMap<Box<str>, Arc<Class>>,
        slices: &'a [Arc<Slice>],
        selectors: &'a Selectors,
        seed: u64,
    ) -> Self {
        Self {
            state,
            classes,
            slices,
            selectors,
            available_counters: RefCell::default(),
            share_ids: RefCell::new(Rng::new(seed)),
            steps: Cell::new(0),
            timeout: FILTER_TIMEOUT,
        }
    }

    /// Gives the allocation on one node this much time; none at all sets no limit.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = if timeout.is_zero() {
            UNLIMITED
        } else {
            timeout.min(UNLIMITED)
        };
        self
    }

    /// Steps the searches so far took.
    #[must_use]
    pub fn steps(&self) -> u64 {
        self.steps.get()
    }

    fn share_id(&self) -> String {
        let mut rng = self.share_ids.borrow_mut();
        let (a, b) = (rng.next_u64(), rng.next_u64());
        format!(
            "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
            a >> 32,
            (a >> 16) & 0xffff,
            a & 0xfff,
            0x8000 | (b >> 48) & 0x3fff,
            b & 0xffff_ffff_ffff
        )
    }

    /// One allocation per claim, or `None` when the node cannot provide all of them.
    ///
    /// # Errors
    /// When the claims cannot be allocated anywhere as they are, when a pool the node
    /// needs is unusable, and when the search takes too long.
    pub fn allocate(
        &self,
        node: Node<'_>,
        claims: &[&'a ClaimSpec],
    ) -> Result<Option<Vec<AllocationResult>>> {
        let budget = self.steps.get().saturating_add(MAX_STEPS);
        let mut attempt = Attempt {
            allocator: self,
            deadline: Instant::now() + self.timeout,
            node,
            claims,
            pools: pools::gather(self.slices, node.info),
            requests: Vec::with_capacity(claims.len()),
            selected_sub: Vec::with_capacity(claims.len()),
            constraints: Vec::with_capacity(claims.len()),
            matches: RefCell::default(),
            consumed_counters: BTreeMap::new(),
            allocating: BTreeMap::new(),
            allocating_admin: BTreeMap::new(),
            allocating_capacity: BTreeMap::new(),
            results: claims.iter().map(|_| Vec::new()).collect(),
        };
        attempt.prepare()?;
        match attempt.search(budget)? {
            Step::Done => attempt.finish().map(Some),
            Step::NoSolution | Step::TooManyDevices => {
                if attempt.pools.iter().any(|pool| pool.invalid.is_some()) {
                    return Err(AllocateError::FailedOnNode(
                        "invalid resource pools were encountered".to_owned(),
                    ));
                }
                Ok(None)
            }
        }
    }

    fn available_counters(&self, pool: &Pool<'_>) -> Arc<CounterSets> {
        if let Some(known) = self.available_counters.borrow().get(&pool.id) {
            return Arc::clone(known);
        }
        let mut available: CounterSets = pool
            .counter_sets
            .iter()
            .map(|(name, set)| (Arc::clone(name), set.counters.iter().cloned().collect()))
            .collect();
        for slice in pool.slices.iter().chain(&pool.others) {
            for device in &slice.devices {
                let id = DeviceId {
                    driver: Arc::clone(&slice.driver),
                    pool: Arc::clone(&slice.pool),
                    device: Arc::clone(&device.name),
                };
                if !self.state.is_allocated(&id) {
                    continue;
                }
                for consumption in &device.extra().consumes_counters {
                    let Some(set) = available.get_mut(&consumption.counter_set) else {
                        continue;
                    };
                    for (name, value) in &consumption.counters {
                        if let Some(left) = set.get_mut(name) {
                            left.sub(value);
                        }
                    }
                }
            }
        }
        let available = Arc::new(available);
        self.available_counters
            .borrow_mut()
            .insert(pool.id.clone(), Arc::clone(&available));
        available
    }
}

impl<'a> Attempt<'a, '_> {
    fn prepare(&mut self) -> Result<()> {
        let claims = self.claims;
        for (claim_index, claim) in claims.iter().copied().enumerate() {
            let mut min_devices = 0usize;
            let mut per_request = Vec::with_capacity(claim.spec.requests.len());
            for request in &claim.spec.requests {
                let mut entries = Vec::new();
                let min_for_request = if request.first_available.is_empty() {
                    let Some(exactly) = &request.exactly else {
                        return failed(format!(
                            "claim {}, request {}: missing device class name (unsupported \
                             request type?)",
                            claim.name, request.name
                        ));
                    };
                    let data = self.validate(
                        claim,
                        Request {
                            name: &request.name,
                            parent: None,
                            spec: exactly,
                        },
                    )?;
                    let count = data.count;
                    entries.push(data);
                    count
                } else {
                    let mut least = usize::MAX;
                    for sub in &request.first_available {
                        let data = self.validate(
                            claim,
                            Request {
                                name: &sub.name,
                                parent: Some(&request.name),
                                spec: &sub.request,
                            },
                        )?;
                        least = least.min(data.count);
                        entries.push(data);
                    }
                    least
                };
                if min_for_request > MAX_DEVICES_PER_CLAIM - min_devices {
                    return failed(format!(
                        "claim {}, request {}: adding {min_for_request} devices exceeds the \
                         claim limit of {MAX_DEVICES_PER_CLAIM}, with {min_devices} already \
                         accounted for",
                        claim.name, request.name
                    ));
                }
                min_devices += min_for_request;
                per_request.push(entries);
            }
            self.selected_sub.push(vec![0; per_request.len()]);
            self.requests.push(per_request);
            let constraints = claim
                .spec
                .constraints
                .iter()
                .enumerate()
                .map(|(index, constraint)| Constraint::new(index, constraint, claim))
                .collect::<Result<_>>()?;
            self.constraints.push(constraints);
            debug_assert_eq!(self.requests.len(), claim_index + 1);
        }
        Ok(())
    }

    fn validate(&self, claim: &ClaimSpec, request: Request<'a>) -> Result<RequestData<'a>> {
        let (claim_name, name) = (&claim.name, request.name);
        if !request.spec.derived_attributes.is_empty() {
            return failed(format!(
                "claim {claim_name}, request {name}: cannot handle request with derived \
                 attributes, the feature is disabled"
            ));
        }
        for (index, selector) in request.spec.selectors.iter().enumerate() {
            if selector.cel.is_none() {
                return failed(format!(
                    "claim {claim_name}, request {name}, selector #{index}: CEL expression \
                     empty (unsupported selector type?)"
                ));
            }
        }
        let class_name = &request.spec.device_class_name;
        if class_name.is_empty() {
            return failed(format!(
                "claim {claim_name}, request {name}: missing device class name (unsupported \
                 request type?)"
            ));
        }
        let Some(class) = self.allocator.classes.get(class_name.as_str()) else {
            return failed(format!(
                "claim {claim_name}, request {name}: could not retrieve device class \
                 {class_name}: not found"
            ));
        };
        let mut data = RequestData {
            request,
            class: Arc::clone(class),
            count: 0,
            all: Vec::new(),
        };
        match request.mode() {
            EXACT_COUNT => {
                // The count is 1 where the API server has not said so.
                let count = request.spec.count.max(1);
                data.count = usize::try_from(count).unwrap_or(usize::MAX);
            }
            ALL => {
                for pool_index in 0..self.pools.len() {
                    let pool = &self.pools[pool_index];
                    if pool.incomplete {
                        return Err(AllocateError::FailedOnNode(format!(
                            "claim {claim_name}, request {name}: asks for all devices, but \
                             resource pool {} is currently being updated",
                            pool.id
                        )));
                    }
                    if pool.invalid.is_some() {
                        return Err(AllocateError::FailedOnNode(format!(
                            "claim {claim_name}, request {name}: asks for all devices, but \
                             resource pool {} is currently invalid",
                            pool.id
                        )));
                    }
                    for slice_index in 0..pool.slices.len() {
                        let slice = self.pools[pool_index].slices[slice_index];
                        for device in &slice.devices {
                            let candidate = Candidate {
                                pool: pool_index,
                                slice,
                                device,
                            };
                            // Not cached: the request has no place in the tables yet.
                            if !self.selectable(None, claim, &data, &candidate)? {
                                continue;
                            }
                            // Only what the device has in total: what is left of it is
                            // checked when it is taken, so that a matching device
                            // without room makes "all" fail.
                            let fits = capacity::fits(
                                None,
                                None,
                                request.spec.capacity.as_ref(),
                                device,
                                &slice.driver,
                                request.admin_access(),
                            )
                            .map_err(|error| {
                                AllocateError::Failed(format!(
                                    "claim {claim_name}, request {name}: checking capacity \
                                     for device {}: {error}",
                                    device.name
                                ))
                            })?;
                            if fits.is_some() {
                                data.all.push(candidate);
                            }
                        }
                    }
                }
                data.count = data.all.len();
            }
            mode => {
                return failed(format!(
                    "claim {claim_name}, request {name}: unsupported count mode {mode}"
                ));
            }
        }
        Ok(data)
    }

    fn selectors_match(
        &self,
        claim: &ClaimSpec,
        class: Option<&Class>,
        selectors: &[DeviceSelector],
        candidate: &Candidate<'_>,
    ) -> Result<bool> {
        for (index, selector) in selectors.iter().enumerate() {
            let expression = selector.cel.as_ref().map_or("", |cel| &cel.expression);
            let origin = || match class {
                Some(class) => format!("class {}", class.name),
                None => format!("claim {}", claim.name),
            };
            let program = self.allocator.selectors.get(expression);
            let program = match &*program {
                Ok(program) => program,
                Err(error) => {
                    return failed(format!(
                        "{}: selector #{index}: CEL compile error: compilation failed: {error}",
                        origin()
                    ));
                }
            };
            match candidate
                .device
                .cel(&candidate.slice.driver)
                .matches(program, self.deadline)
            {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(error) => {
                    let mut error = error.to_string();
                    if error.contains("no such key:") {
                        error.push_str(
                            ". consider using CEL optional chaining (.? followed by \
                             orValue()) or guarding the check with has() for optional fields",
                        );
                    }
                    return failed(format!(
                        "{}: selector #{index} on device {}: CEL runtime error: {error}",
                        origin(),
                        candidate.id()
                    ));
                }
            }
        }
        Ok(true)
    }

    /// Whether the device satisfies the selectors of the request and its class and can
    /// be used on the node. `cached` places the request in the result cache.
    fn selectable(
        &self,
        cached: Option<(usize, usize, usize)>,
        claim: &ClaimSpec,
        data: &RequestData<'_>,
        candidate: &Candidate<'_>,
    ) -> Result<bool> {
        let key = cached.map(|(claim, request, sub)| {
            (
                std::ptr::from_ref(candidate.device) as usize,
                claim,
                request,
                sub,
            )
        });
        if let Some(known) = key.and_then(|key| self.matches.borrow().get(&key).copied()) {
            return Ok(known);
        }
        let class = &data.class;
        let matches = self.selectors_match(claim, Some(class), &class.selectors, candidate)?
            && self.selectors_match(claim, None, &data.request.spec.selectors, candidate)?
            && (candidate.slice.per_device_node_selection != Some(true)
                || candidate.device.extra().node.matches(self.node.info));
        if let Some(key) = key {
            self.matches.borrow_mut().insert(key, matches);
        }
        Ok(matches)
    }

    fn in_use(&self, id: &DeviceId) -> bool {
        self.allocator.state.devices.contains(id)
            || self
                .allocating
                .get(id)
                .is_some_and(|claims| !claims.is_empty())
    }

    fn capacity_in_use(&self, id: &DeviceId) -> bool {
        self.allocator.state.capacity.contains_key(id)
            || self.allocator.state.shared.contains(id)
            || self.allocating_capacity.contains_key(id)
    }

    fn picked_for_claim(&self, id: &DeviceId, claim: usize) -> bool {
        self.allocating.get(id).is_some_and(|c| c.contains(&claim))
            || self
                .allocating_admin
                .get(id)
                .is_some_and(|c| c.contains(&claim))
    }

    fn fits(
        &self,
        request: &Request<'_>,
        candidate: &Candidate<'_>,
        id: &DeviceId,
    ) -> std::result::Result<Option<ConsumedCapacity>, String> {
        capacity::fits(
            self.allocator.state.capacity.get(id),
            self.allocating_capacity.get(id),
            request.spec.capacity.as_ref(),
            candidate.device,
            &candidate.slice.driver,
            request.admin_access(),
        )
    }

    /// Looks for devices for everything the claims ask. What is chosen but not settled
    /// stands on `open`: how much there is of that is up to the user.
    fn search(&mut self, budget: u64) -> Result<Step> {
        let mut open: Vec<Choice<'a>> = Vec::new();
        let mut turn = Turn::Enter(Place::default());
        loop {
            turn = match turn {
                Turn::Enter(place) => {
                    let steps = self.allocator.steps.get() + 1;
                    self.allocator.steps.set(steps);
                    if steps > budget || Instant::now() >= self.deadline {
                        return Err(AllocateError::TimedOut);
                    }
                    self.enter(place, &mut open)?
                }
                Turn::Resume(place) => self.pick(place, &mut open)?,
                Turn::Back(step) => match open.pop() {
                    None => return Ok(step),
                    Some(choice) => self.settle(choice, step, &mut open),
                },
            }
        }
    }

    fn enter(&mut self, place: Place, open: &mut Vec<Choice<'a>>) -> Result<Turn> {
        let at = place.at;
        let Some(claim) = self.claims.get(at.claim) else {
            return Ok(Turn::Back(Step::Done));
        };
        if at.request >= claim.spec.requests.len() {
            open.push(Choice::Claim);
            return Ok(Turn::to(Position {
                claim: at.claim + 1,
                ..Position::default()
            }));
        }
        let first = &self.requests[at.claim][at.request][0];
        if !place.in_sub && first.request.parent.is_some() {
            open.push(Choice::Alternative {
                at,
                all_too_many: true,
            });
            return Ok(Turn::Enter(Place {
                in_sub: true,
                ..Place::from(at)
            }));
        }
        self.pick(place, open)
    }

    /// Takes the next device for the request, from `place.start` on.
    fn pick(&mut self, place: Place, open: &mut Vec<Choice<'a>>) -> Result<Turn> {
        let Place { at, start, .. } = place;
        let claim = self.claims[at.claim];
        let data = &self.requests[at.claim][at.request][at.sub];
        let request = data.request;
        let all = request.mode() == ALL;
        if all && data.all.is_empty() {
            return Ok(Turn::Back(Step::NoSolution));
        }
        if at.device >= data.count {
            return Ok(Turn::to(Position {
                claim: at.claim,
                request: at.request + 1,
                ..Position::default()
            }));
        }
        let remaining = data.count - at.device;
        if remaining > MAX_DEVICES_PER_CLAIM.saturating_sub(self.results[at.claim].len()) {
            return Ok(Turn::Back(Step::TooManyDevices));
        }
        let next_device = Position {
            device: at.device + 1,
            ..at
        };

        if all {
            // Which devices is known; all that is open is whether they can be had.
            let candidate = data.all[at.device];
            let Some(undo) = self.allocate_device(at, candidate, true)? else {
                return Ok(Turn::Back(Step::NoSolution));
            };
            open.push(Choice::Device {
                place,
                candidate,
                undo,
                others: false,
            });
            return Ok(Turn::Enter(Place {
                at: next_device,
                start: Location::default(),
                ..place
            }));
        }

        for pool_index in start.pool..self.pools.len() {
            let pool = &self.pools[pool_index];
            if pool.incomplete || pool.invalid.is_some() {
                continue;
            }
            let first_slice = if pool_index == start.pool {
                start.slice
            } else {
                0
            };
            for slice_index in first_slice..self.pools[pool_index].slices.len() {
                let slice = self.pools[pool_index].slices[slice_index];
                let first_device = if pool_index == start.pool && slice_index == start.slice {
                    start.device
                } else {
                    0
                };
                for device_index in first_device..slice.devices.len() {
                    let candidate = Candidate {
                        pool: pool_index,
                        slice,
                        device: &slice.devices[device_index],
                    };
                    let id = candidate.id();
                    if self.picked_for_claim(&id, at.claim)
                        || (!request.admin_access() && self.in_use(&id))
                    {
                        continue;
                    }
                    let data = &self.requests[at.claim][at.request][at.sub];
                    let cache = Some((at.claim, at.request, at.sub));
                    if !self.selectable(cache, claim, data, &candidate)? {
                        continue;
                    }
                    let fits = self.fits(&request, &candidate, &id).map_err(|error| {
                        AllocateError::Failed(format!(
                            "claim {}, request {}: checking capacity for device {id}: {error}",
                            claim.name, request.name
                        ))
                    })?;
                    if fits.is_none() {
                        continue;
                    }
                    let Some(undo) = self.allocate_device(at, candidate, false)? else {
                        continue;
                    };
                    let after = Location {
                        pool: pool_index,
                        slice: slice_index,
                        device: device_index + 1,
                    };
                    let place = Place {
                        start: after,
                        ..place
                    };
                    open.push(Choice::Device {
                        place,
                        candidate,
                        undo,
                        others: true,
                    });
                    return Ok(Turn::Enter(Place {
                        at: next_device,
                        ..place
                    }));
                }
            }
        }
        Ok(Turn::Back(Step::NoSolution))
    }

    /// Goes on from a choice once the rest of the search has come out as `step`.
    fn settle(&mut self, choice: Choice<'a>, step: Step, open: &mut Vec<Choice<'a>>) -> Turn {
        match choice {
            // Too many devices for a later claim is no reason to give up on this one:
            // another choice here may let a later subrequest with fewer devices in.
            Choice::Claim => Turn::Back(match step {
                Step::TooManyDevices => Step::NoSolution,
                step => step,
            }),
            Choice::Alternative { at, all_too_many } => {
                let all_too_many = match step {
                    Step::Done => {
                        self.selected_sub[at.claim][at.request] = at.sub;
                        return Turn::Back(Step::Done);
                    }
                    Step::TooManyDevices => all_too_many,
                    Step::NoSolution => false,
                };
                let next = Position {
                    sub: at.sub + 1,
                    ..at
                };
                if next.sub < self.requests[at.claim][at.request].len() {
                    open.push(Choice::Alternative {
                        at: next,
                        all_too_many,
                    });
                    return Turn::Enter(Place {
                        in_sub: true,
                        ..Place::from(next)
                    });
                }
                Turn::Back(if all_too_many {
                    Step::TooManyDevices
                } else {
                    Step::NoSolution
                })
            }
            Choice::Device {
                place,
                candidate,
                undo,
                others,
            } => {
                if matches!(step, Step::Done) {
                    return Turn::Back(Step::Done);
                }
                self.rollback(place.at, &candidate, undo);
                match step {
                    Step::NoSolution if others => Turn::Resume(place),
                    step => Turn::Back(step),
                }
            }
        }
    }

    /// Takes the candidate for the request if it is free and the constraints allow it.
    /// With `must`, a constraint in the way is an error: the caller wants this device.
    #[expect(
        clippy::too_many_lines,
        reason = "the checks in the order they must be made"
    )]
    fn allocate_device(
        &mut self,
        at: Position,
        candidate: Candidate<'a>,
        must: bool,
    ) -> Result<Option<Undo>> {
        let claim = self.claims[at.claim];
        let request = self.requests[at.claim][at.request][at.sub].request;
        let device = candidate.device;
        let extra = device.extra();
        let id = candidate.id();
        let shared = device.allow_multiple_allocations;
        let admin = request.admin_access();

        if !shared && self.picked_for_claim(&id, at.claim) {
            return Ok(None);
        }
        if !admin && self.in_use(&id) {
            return Ok(None);
        }
        // A device that no longer allows several allocations may still have shares.
        if !admin && !shared && self.capacity_in_use(&id) {
            return Ok(None);
        }
        if !candidate.slice.skip_node_operations.is_empty() && !self.node.optional_node_operations {
            return Ok(None);
        }

        let mut undo = Undo::default();
        // Admin access reserves no counters, nor does a further share of a device.
        let skip_counters = admin || (shared && self.capacity_in_use(&id));
        if !skip_counters && !extra.consumes_counters.is_empty() {
            if !self.reserve_counters(&candidate) {
                return Ok(None);
            }
            undo.counters = true;
        }
        let tainted = extra.taints.iter().any(|taint| {
            matches!(taint.effect.as_str(), "NoExecute" | "NoSchedule") && !request.tolerates(taint)
        });
        if tainted {
            self.rollback(at, &candidate, undo);
            return Ok(None);
        }
        for index in 0..self.constraints[at.claim].len() {
            let added = self.constraints[at.claim][index].add(&request, &candidate);
            if !matches!(added, Ok(true)) {
                self.rollback(at, &candidate, undo);
                return match added {
                    Err(error) => Err(error),
                    Ok(_) if must => failed(format!(
                        "claim {}, request {}: cannot add device {id} because a claim \
                         constraint would not be satisfied",
                        claim.name, request.name
                    )),
                    Ok(_) => Ok(None),
                };
            }
            undo.constraints += 1;
        }
        if !shared {
            if admin {
                self.allocating_admin
                    .entry(id.clone())
                    .or_default()
                    .insert(at.claim);
                undo.admin_marked = true;
            } else {
                self.allocating
                    .entry(id.clone())
                    .or_default()
                    .insert(at.claim);
                undo.marked = true;
            }
        }
        let resolved = match self.fits(&request, &candidate, &id) {
            Ok(Some(resolved)) => resolved,
            Ok(None) => {
                self.rollback(at, &candidate, undo);
                return Ok(None);
            }
            Err(error) => {
                self.rollback(at, &candidate, undo);
                return failed(format!(
                    "claim {}, request {}: rechecking capacity for device {id}: {error}",
                    claim.name, request.name
                ));
            }
        };
        let mut share_id = None;
        let mut consumed = None;
        // Admin access consumes no capacity.
        if shared && !admin {
            let taken = match capacity::consumption(&resolved, device) {
                Ok(taken) => taken,
                Err(error) => {
                    self.rollback(at, &candidate, undo);
                    return failed(format!(
                        "claim {}, request {}: computing consumed capacity for device {id}: \
                         {error}",
                        claim.name, request.name
                    ));
                }
            };
            share_id = Some(self.allocator.share_id());
            // The entry also marks the device as shared, which lets a later share skip
            // the counters.
            undo.capacity_entry_existed = self.allocating_capacity.contains_key(&id);
            let entry = self.allocating_capacity.entry(id.clone()).or_default();
            for (name, value) in &taken {
                entry.entry(name.clone()).or_default().add(value);
            }
            undo.capacity = Some(taken.clone());
            if !taken.is_empty() {
                consumed = Some(taken);
            }
        }
        undo.results = Some(self.results[at.claim].len());
        self.results[at.claim].push(Picked {
            request,
            candidate,
            share_id,
            consumed,
        });
        Ok(Some(undo))
    }

    fn rollback(&mut self, at: Position, candidate: &Candidate<'_>, undo: Undo) {
        let id = candidate.id();
        if let Some(length) = undo.results {
            self.results[at.claim].truncate(length);
        }
        if let Some(taken) = undo.capacity
            && let Some(entry) = self.allocating_capacity.get_mut(&id)
        {
            for (name, value) in &taken {
                if let Some(total) = entry.get_mut(name) {
                    total.sub(value);
                }
            }
            if entry.values().all(Quantity::is_zero) {
                if undo.capacity_entry_existed {
                    entry.clear();
                } else {
                    self.allocating_capacity.remove(&id);
                }
            }
        }
        if undo.marked
            && let Some(claims) = self.allocating.get_mut(&id)
        {
            claims.remove(&at.claim);
        }
        if undo.admin_marked
            && let Some(claims) = self.allocating_admin.get_mut(&id)
        {
            claims.remove(&at.claim);
        }
        let request = self.requests[at.claim][at.request][at.sub].request;
        for constraint in self.constraints[at.claim][..undo.constraints]
            .iter_mut()
            .rev()
        {
            constraint.remove(&request);
        }
        if undo.counters {
            self.release_counters(candidate);
        }
    }

    /// Counts the device's counters as consumed if the pool has that much left.
    fn reserve_counters(&mut self, candidate: &Candidate<'_>) -> bool {
        let pool = &self.pools[candidate.pool];
        let available = self.allocator.available_counters(pool);
        let consumed = self.consumed_counters.entry(pool.id.clone()).or_default();
        for consumption in &candidate.device.extra().consumes_counters {
            let set = consumed
                .entry(Arc::clone(&consumption.counter_set))
                .or_default();
            for (name, value) in &consumption.counters {
                set.entry(Arc::clone(name)).or_default().add(value);
            }
        }
        let enough = available.iter().all(|(set_name, counters)| {
            let consumed = consumed.get(set_name);
            counters.iter().all(
                |(name, left)| match consumed.and_then(|set| set.get(name)) {
                    Some(taken) => left >= taken,
                    None => left.sign() >= 0,
                },
            )
        });
        if !enough {
            self.release_counters(candidate);
        }
        enough
    }

    fn release_counters(&mut self, candidate: &Candidate<'_>) {
        let Some(consumed) = self
            .consumed_counters
            .get_mut(&self.pools[candidate.pool].id)
        else {
            return;
        };
        for consumption in &candidate.device.extra().consumes_counters {
            let Some(set) = consumed.get_mut(&consumption.counter_set) else {
                continue;
            };
            for (name, value) in &consumption.counters {
                if let Some(taken) = set.get_mut(name) {
                    taken.sub(value);
                }
            }
        }
    }

    fn finish(&self) -> Result<Vec<AllocationResult>> {
        let mut allocations = Vec::with_capacity(self.claims.len());
        for (claim_index, claim) in self.claims.iter().enumerate() {
            let picked = &self.results[claim_index];
            let mut allocation = AllocationResult::default();
            allocation.devices.results = picked
                .iter()
                .map(|picked| {
                    let (slice, device) = (picked.candidate.slice, picked.candidate.device);
                    let extra = device.extra();
                    let strings =
                        |items: &[Box<str>]| items.iter().map(ToString::to_string).collect();
                    DeviceRequestAllocationResult {
                        request: picked.request.full_name(),
                        driver: slice.driver.to_string(),
                        pool: slice.pool.to_string(),
                        device: device.name.to_string(),
                        admin_access: picked.request.admin_access().then_some(true),
                        tolerations: picked.request.spec.tolerations.clone(),
                        binding_conditions: extra
                            .binding_conditions
                            .as_deref()
                            .map(strings)
                            .unwrap_or_default(),
                        binding_failure_conditions: strings(&extra.binding_failure_conditions),
                        share_id: picked.share_id.clone(),
                        consumed_capacity: picked.consumed.as_ref().map(|consumed| {
                            consumed
                                .iter()
                                .filter_map(|(name, value)| {
                                    let capacity = device.capacity(name)?;
                                    Some((
                                        capacity::status_name(name, &slice.driver, capacity),
                                        value.clone(),
                                    ))
                                })
                                .collect()
                        }),
                        skip_node_operations: strings(&slice.skip_node_operations),
                    }
                })
                .collect();
            allocation.devices.config = self.config(claim_index, claim);
            allocation.node_selector = self.node_selector(picked).map_err(|error| {
                AllocateError::Failed(format!(
                    "create NodeSelector for claim {}: {error}",
                    claim.name
                ))
            })?;
            allocations.push(allocation);
        }
        Ok(allocations)
    }

    /// The request the claim's result names for request `index`: the request itself or
    /// the subrequest that was chosen.
    fn chosen(&self, claim: usize, index: usize) -> &RequestData<'a> {
        &self.requests[claim][index][self.selected_sub[claim][index]]
    }

    fn config(&self, claim_index: usize, claim: &ClaimSpec) -> Vec<DeviceAllocationConfiguration> {
        let mut config: Vec<DeviceAllocationConfiguration> = Vec::new();
        // Each class's configuration once, for all requests of that class.
        let mut by_class: BTreeMap<&str, std::ops::Range<usize>> = BTreeMap::new();
        for index in 0..claim.spec.requests.len() {
            let data = self.chosen(claim_index, index);
            let name = data.request.full_name();
            if let Some(range) = by_class.get(&*data.class.name) {
                for entry in &mut config[range.clone()] {
                    entry.requests.push(name.clone());
                }
                continue;
            }
            let start = config.len();
            config.extend(
                data.class
                    .config
                    .iter()
                    .map(|entry| DeviceAllocationConfiguration {
                        source: "FromClass".to_owned(),
                        requests: vec![name.clone()],
                        opaque: entry.opaque.clone(),
                    }),
            );
            by_class.insert(&*data.class.name, start..config.len());
        }
        let names = |index: usize| {
            let request = &claim.spec.requests[index];
            let data = self.chosen(claim_index, index);
            let sub = data.request.parent.map(|_| data.request.full_name());
            (request.name.as_str(), sub)
        };
        for entry in &claim.spec.config {
            let applies = entry.requests.is_empty()
                || (0..claim.spec.requests.len()).any(|index| {
                    let (name, sub) = names(index);
                    entry
                        .requests
                        .iter()
                        .any(|r| r == name || Some(r) == sub.as_ref())
                });
            if applies {
                config.push(DeviceAllocationConfiguration {
                    source: "FromClaim".to_owned(),
                    requests: entry.requests.clone(),
                    opaque: entry.opaque.clone(),
                });
            }
        }
        // Naming every request says the same as naming none.
        for entry in &mut config {
            if entry.requests.is_empty() {
                continue;
            }
            let all = (0..claim.spec.requests.len()).all(|index| {
                let (name, sub) = names(index);
                entry
                    .requests
                    .iter()
                    .any(|r| r == name || Some(r) == sub.as_ref())
            });
            if all {
                entry.requests.clear();
            }
        }
        config
    }

    /// Where the claim can be used once it has these devices.
    fn node_selector(
        &self,
        picked: &[Picked<'_>],
    ) -> std::result::Result<Option<NodeSelector>, String> {
        let mut term = NodeSelectorTerm::default();
        let add = |from: &[NodeSelectorRequirement], to: &mut Vec<NodeSelectorRequirement>| {
            for requirement in from {
                let values: BTreeSet<&String> = requirement.values.iter().collect();
                let known = to.iter().any(|existing| {
                    existing.key == requirement.key
                        && existing.operator == requirement.operator
                        && existing.values.iter().collect::<BTreeSet<_>>() == values
                });
                if !known {
                    to.push(requirement.clone());
                }
            }
        };
        for picked in picked {
            let (slice, extra) = (picked.candidate.slice, picked.candidate.device.extra());
            let selection = if slice.per_device_node_selection == Some(true) {
                &extra.node
            } else {
                &slice.node
            };
            if selection.node_name.is_some() || extra.binds_to_node {
                // A device of one node, or one that becomes such: only this node.
                return Ok(Some(NodeSelector {
                    node_selector_terms: vec![NodeSelectorTerm {
                        match_expressions: Vec::new(),
                        match_fields: vec![NodeSelectorRequirement {
                            key: "metadata.name".to_owned(),
                            operator: "In".to_owned(),
                            values: vec![self.node.info.name().to_owned()],
                        }],
                    }],
                }));
            }
            if let Some(selector) = &selection.selector {
                match selector.node_selector_terms.as_slice() {
                    [] => {}
                    [only] => {
                        add(&only.match_fields, &mut term.match_fields);
                        add(&only.match_expressions, &mut term.match_expressions);
                    }
                    terms => {
                        return Err(format!(
                            "unsupported ResourceSlice.NodeSelector with {} terms",
                            terms.len()
                        ));
                    }
                }
            }
        }
        Ok(
            (!term.match_fields.is_empty() || !term.match_expressions.is_empty()).then(|| {
                NodeSelector {
                    node_selector_terms: vec![term],
                }
            }),
        )
    }
}
