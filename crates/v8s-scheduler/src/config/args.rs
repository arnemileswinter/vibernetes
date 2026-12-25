//! The arguments of the plugins, in the form of the file and checked as upstream does.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use v8s_api::meta::StringMap;
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::status::field::{Error, ErrorList, Path};

use super::API_VERSION;
use super::profile::plugin;
use crate::model::{NodeAffinity, NodeSelectorTerm, SpreadConstraint};
use crate::plugins::node_resources::{FitArgs, Strategy};
use crate::plugins::topology_spread::Defaults;
use crate::plugins::volume_binding::Scoring;
use crate::plugins::{MAX_CUSTOM_SCORE, Plugin, dynamic_resources, inter_pod_affinity};
use crate::preemption;
use crate::view::{self, nullable};

/// What a profile sets for its plugins.
#[derive(Debug, Clone)]
pub struct Args {
    pub preemption: preemption::Args,
    pub inter_pod_affinity: inter_pod_affinity::Args,
    /// Node affinity every pod of the profile has besides its own.
    pub added_affinity: NodeAffinity,
    pub fit: FitArgs,
    /// The resources whose use is to be balanced.
    pub balanced: Vec<Box<str>>,
    pub spread: Defaults,
    pub volume_scoring: Scoring,
    /// How long a placed pod may wait for its volumes to be bound before it is placed anew.
    pub volume_bind_timeout: Duration,
    pub devices: dynamic_resources::Args,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            preemption: preemption::Args::default(),
            inter_pod_affinity: inter_pod_affinity::Args::default(),
            added_affinity: NodeAffinity::default(),
            fit: FitArgs::default(),
            balanced: vec!["cpu".into(), "memory".into()],
            spread: Defaults::default(),
            volume_scoring: Scoring::default(),
            volume_bind_timeout: Duration::from_secs(600),
            devices: dynamic_resources::Args::default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DefaultPreemptionArgs {
    min_candidate_nodes_percentage: Option<i32>,
    min_candidate_nodes_absolute: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InterPodAffinityArgs {
    hard_pod_affinity_weight: Option<i32>,
    ignore_preferred_terms_of_existing_pods: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeAffinityArgs {
    added_affinity: Option<AddedAffinity>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AddedAffinity {
    required_during_scheduling_ignored_during_execution: Option<NodeSelector>,
    #[serde(default, deserialize_with = "nullable")]
    preferred_during_scheduling_ignored_during_execution: Vec<PreferredTerm>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeSelector {
    #[serde(default, deserialize_with = "nullable")]
    node_selector_terms: Vec<Term>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreferredTerm {
    #[serde(default, deserialize_with = "nullable")]
    weight: i32,
    #[serde(default, deserialize_with = "nullable")]
    preference: Term,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Term {
    #[serde(deserialize_with = "nullable")]
    match_expressions: Vec<Requirement>,
    #[serde(deserialize_with = "nullable")]
    match_fields: Vec<Requirement>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Requirement {
    key: String,
    operator: String,
    #[serde(deserialize_with = "nullable")]
    values: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeResourcesFitArgs {
    #[serde(default, deserialize_with = "nullable")]
    ignored_resources: Vec<String>,
    #[serde(default, deserialize_with = "nullable")]
    ignored_resource_groups: Vec<String>,
    scoring_strategy: Option<ScoringStrategy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ScoringStrategy {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    resources: Vec<ResourceSpec>,
    requested_to_capacity_ratio: Option<RequestedToCapacityRatio>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestedToCapacityRatio {
    #[serde(default, deserialize_with = "nullable")]
    shape: Vec<ShapePoint>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceSpec {
    name: String,
    #[serde(default, deserialize_with = "nullable")]
    weight: i64,
}

impl ResourceSpec {
    // A weight that is not set counts as one.
    const fn weight(&self) -> i64 {
        if self.weight == 0 { 1 } else { self.weight }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShapePoint {
    #[serde(default)]
    utilization: i32,
    #[serde(default)]
    score: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BalancedAllocationArgs {
    #[serde(default, deserialize_with = "nullable")]
    resources: Vec<ResourceSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PodTopologySpreadArgs {
    #[serde(default, deserialize_with = "nullable")]
    default_constraints: Vec<Constraint>,
    defaulting_type: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Constraint {
    max_skew: i32,
    topology_key: String,
    when_unsatisfiable: String,
    label_selector: Option<Value>,
    min_domains: Option<i32>,
    node_affinity_policy: Option<String>,
    node_taints_policy: Option<String>,
    #[serde(deserialize_with = "nullable")]
    match_label_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VolumeBindingArgs {
    bind_timeout_seconds: Option<i64>,
    #[serde(default, deserialize_with = "nullable")]
    shape: Vec<ShapePoint>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DynamicResourcesArgs {
    filter_timeout: Option<v8s_api::time::Duration>,
    binding_timeout: Option<v8s_api::time::Duration>,
}

/// The arguments without the lines that name their type, which has to be `name`'s.
fn decode<T: DeserializeOwned>(name: &str, args: &Value) -> Result<T, String> {
    let mut args = match args {
        Value::Null => serde_json::Map::new(),
        Value::Object(args) => args.clone(),
        _ => return Err("not an object".to_owned()),
    };
    let kind = format!("{name}Args");
    for (key, expected) in [("apiVersion", API_VERSION), ("kind", kind.as_str())] {
        if let Some(value) = args.remove(key)
            && value != expected
        {
            return Err(format!("were not of {key} {expected}, got {value}"));
        }
    }
    serde_json::from_value(Value::Object(args)).map_err(|error| error.to_string())
}

fn out_of_range(path: &Path, value: impl Into<i64>, min: i64, max: i64) -> Option<Error> {
    let value = value.into();
    (!(min..=max).contains(&value))
        .then(|| Error::invalid(path, value, format!("not in valid range [{min}, {max}]")))
}

fn label_name(path: &Path, name: &str) -> ErrorList {
    is_qualified_name(name)
        .into_iter()
        .map(|message| Error::invalid(path, name, message))
        .collect()
}

fn check_shape(path: &Path, shape: &[ShapePoint]) -> ErrorList {
    let mut errors = ErrorList::new();
    if shape.is_empty() {
        errors.push(Error::required(
            path,
            "at least one point must be specified",
        ));
    }
    let unsorted = shape
        .iter()
        .zip(shape.iter().skip(1))
        .position(|(point, next)| point.utilization >= next.utilization);
    if let Some(index) = unsorted {
        errors.push(Error::invalid(
            &path.index(index + 1).child("utilization"),
            shape[index + 1].utilization,
            "values must be sorted in increasing order",
        ));
    }
    for (index, point) in shape.iter().enumerate() {
        let path = path.index(index);
        errors.0.extend(out_of_range(
            &path.child("utilization"),
            point.utilization,
            0,
            100,
        ));
        errors.0.extend(out_of_range(
            &path.child("score"),
            point.score,
            0,
            MAX_CUSTOM_SCORE,
        ));
    }
    errors
}

fn points(shape: &[ShapePoint]) -> Vec<(i64, i64)> {
    shape
        .iter()
        .map(|point| (point.utilization.into(), point.score.into()))
        .collect()
}

fn term(term: &Term) -> NodeSelectorTerm {
    let requirements = |list: &[Requirement]| {
        list.iter()
            .map(|requirement| view::NodeSelectorRequirement {
                key: requirement.key.clone(),
                operator: requirement.operator.clone(),
                values: requirement.values.clone(),
            })
            .collect()
    };
    NodeSelectorTerm::new(&view::NodeSelectorTerm {
        match_expressions: requirements(&term.match_expressions),
        match_fields: requirements(&term.match_fields),
    })
}

impl Args {
    /// What holds for the profile of a file that sets no arguments. It differs from the
    /// default in that a search for pods to evict may end before every node was tried.
    pub(super) fn of_a_file() -> Self {
        Self {
            preemption: preemption::Args {
                min_candidate_nodes_percentage: 10,
                min_candidate_nodes_absolute: 100,
            },
            ..Self::default()
        }
    }

    /// Takes in the arguments of the plugin called `name`. What they set wrongly is
    /// returned.
    ///
    /// # Errors
    /// When there is no such plugin, or they are not arguments of it.
    pub(super) fn read(
        &mut self,
        name: &str,
        args: &Value,
        path: &Path,
    ) -> Result<ErrorList, String> {
        let plugin = plugin(name).ok_or("the plugin does not exist")?;
        Ok(match plugin {
            Plugin::DefaultPreemption => self.preemption(&decode(name, args)?, path),
            Plugin::InterPodAffinity => self.inter_pod_affinity(&decode(name, args)?, path),
            Plugin::NodeAffinity => self.node_affinity(&decode(name, args)?, path),
            Plugin::NodeResourcesFit => self.fit(&decode(name, args)?, path),
            Plugin::NodeResourcesBalancedAllocation => self.balanced(&decode(name, args)?, path),
            Plugin::PodTopologySpread => self.spread(&decode(name, args)?, path),
            Plugin::VolumeBinding => self.volume_binding(&decode(name, args)?, path),
            Plugin::DynamicResources => self.devices(&decode(name, args)?, path),
            _ => return Err("the plugin takes none".to_owned()),
        })
    }

    fn preemption(&mut self, args: &DefaultPreemptionArgs, path: &Path) -> ErrorList {
        let set = &mut self.preemption;
        if let Some(percentage) = args.min_candidate_nodes_percentage {
            set.min_candidate_nodes_percentage = percentage.into();
        }
        if let Some(absolute) = args.min_candidate_nodes_absolute {
            set.min_candidate_nodes_absolute = absolute.into();
        }
        let percentage_path = path.child("minCandidateNodesPercentage");
        let absolute_path = path.child("minCandidateNodesAbsolute");
        let (percentage, absolute) = (
            set.min_candidate_nodes_percentage,
            set.min_candidate_nodes_absolute,
        );
        let mut errors: ErrorList = out_of_range(&percentage_path, percentage, 0, 100)
            .into_iter()
            .collect();
        if absolute < 0 {
            let detail = "not in valid range [0, inf)";
            errors.push(Error::invalid(&absolute_path, absolute, detail));
        }
        if percentage == 0 && absolute == 0 {
            errors.push(Error::invalid(
                &percentage_path,
                percentage,
                "cannot be zero at the same time as minCandidateNodesAbsolute",
            ));
            errors.push(Error::invalid(
                &absolute_path,
                absolute,
                "cannot be zero at the same time as minCandidateNodesPercentage",
            ));
        }
        errors
    }

    fn inter_pod_affinity(&mut self, args: &InterPodAffinityArgs, path: &Path) -> ErrorList {
        let set = &mut self.inter_pod_affinity;
        if let Some(weight) = args.hard_pod_affinity_weight {
            set.hard_pod_affinity_weight = weight.into();
        }
        if let Some(ignore) = args.ignore_preferred_terms_of_existing_pods {
            set.ignore_preferred_terms_of_existing_pods = ignore;
        }
        let path = path.child("hardPodAffinityWeight");
        out_of_range(&path, set.hard_pod_affinity_weight, 0, 100)
            .into_iter()
            .collect()
    }

    fn node_affinity(&mut self, args: &NodeAffinityArgs, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        let Some(added) = &args.added_affinity else {
            return errors;
        };
        let path = path.child("addedAffinity");
        let mut read = |source: &Term, path: Path| {
            let term = term(source);
            if !term.is_valid() {
                errors.push(Error::invalid(
                    &path,
                    "",
                    "the requirements of the term cannot be met by any node",
                ));
            }
            term
        };
        self.added_affinity.required = added
            .required_during_scheduling_ignored_during_execution
            .as_ref()
            .map(|selector| {
                let path = path
                    .child("requiredDuringSchedulingIgnoredDuringExecution")
                    .child("nodeSelectorTerms");
                let terms = selector.node_selector_terms.iter().enumerate();
                terms
                    .map(|(index, term)| read(term, path.index(index)))
                    .collect()
            });
        let path = path.child("preferredDuringSchedulingIgnoredDuringExecution");
        self.added_affinity.preferred = added
            .preferred_during_scheduling_ignored_during_execution
            .iter()
            .enumerate()
            .map(|(index, term)| (term.weight, read(&term.preference, path.index(index))))
            .collect();
        errors
    }

    fn fit(&mut self, args: &NodeResourcesFitArgs, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        for (index, name) in args.ignored_resources.iter().enumerate() {
            let path = path.child("ignoredResources").index(index);
            errors.append(label_name(&path, name));
        }
        for (index, group) in args.ignored_resource_groups.iter().enumerate() {
            let path = path.child("ignoredResourceGroups").index(index);
            if group.contains('/') {
                let detail = "resource group name can't contain '/'";
                errors.push(Error::invalid(&path, group.as_str(), detail));
            }
            errors.append(label_name(&path, group));
        }
        let boxed = |names: &[String]| names.iter().map(|name| name.as_str().into()).collect();
        self.fit.ignored = boxed(&args.ignored_resources);
        self.fit.ignored_groups = boxed(&args.ignored_resource_groups);
        let Some(strategy) = &args.scoring_strategy else {
            return errors;
        };
        let path = path.child("scoringStrategy");
        for (index, resource) in strategy.resources.iter().enumerate() {
            if !(1..=100).contains(&resource.weight()) {
                errors.push(Error::invalid(
                    &path.child("resources").index(index).child("weight"),
                    resource.weight(),
                    format!(
                        "resource weight of {} not in valid range (0, 100]",
                        resource.name
                    ),
                ));
            }
        }
        if !strategy.resources.is_empty() {
            let resources = strategy.resources.iter();
            self.fit.resources = resources
                .map(|resource| (resource.name.as_str().into(), resource.weight()))
                .collect();
        }
        let ratio = strategy.requested_to_capacity_ratio.as_ref();
        let ratio_path = path.child("requestedToCapacityRatio");
        self.fit.strategy = match strategy.kind.as_deref().unwrap_or("LeastAllocated") {
            "LeastAllocated" => Strategy::LeastAllocated,
            "MostAllocated" => Strategy::MostAllocated,
            "RequestedToCapacityRatio" => {
                let shape = ratio.map(|ratio| &ratio.shape[..]);
                match shape {
                    Some(shape) => errors.append(check_shape(&ratio_path.child("shape"), shape)),
                    None => errors.push(Error::required(
                        &ratio_path,
                        "must be specified when type is RequestedToCapacityRatio",
                    )),
                }
                Strategy::RequestedToCapacityRatio(points(shape.unwrap_or_default()))
            }
            other => {
                let known = [
                    "LeastAllocated",
                    "MostAllocated",
                    "RequestedToCapacityRatio",
                ];
                errors.push(Error::not_supported(&path.child("type"), other, &known));
                return errors;
            }
        };
        if ratio.is_some() && !matches!(self.fit.strategy, Strategy::RequestedToCapacityRatio(_)) {
            errors.push(Error::forbidden(
                &ratio_path,
                "must be nil when type is not RequestedToCapacityRatio",
            ));
        }
        errors
    }

    fn balanced(&mut self, args: &BalancedAllocationArgs, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        let mut names = BTreeSet::new();
        for (index, resource) in args.resources.iter().enumerate() {
            let path = path.child("resources").index(index);
            if !names.insert(resource.name.as_str()) {
                errors.push(Error::duplicate(
                    &path.child("name"),
                    resource.name.as_str(),
                ));
            }
            if resource.weight() != 1 {
                errors.push(Error::invalid(
                    &path.child("weight"),
                    resource.weight(),
                    "must be 1",
                ));
            }
        }
        if !args.resources.is_empty() {
            let resources = args.resources.iter();
            self.balanced = resources
                .map(|resource| resource.name.as_str().into())
                .collect();
        }
        errors
    }

    fn spread(&mut self, args: &PodTopologySpreadArgs, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        let kind_path = path.child("defaultingType");
        let system = match args.defaulting_type.as_deref().unwrap_or("System") {
            "System" => true,
            "List" => false,
            other => {
                errors.push(Error::not_supported(&kind_path, other, &["System", "List"]));
                return errors;
            }
        };
        if system {
            if !args.default_constraints.is_empty() {
                let detail = "when .defaultConstraints are not empty";
                errors.push(Error::invalid(&kind_path, "System", detail));
            }
            self.spread = Defaults::default();
            return errors;
        }
        let path = path.child("defaultConstraints");
        let mut seen = BTreeSet::new();
        for (index, constraint) in args.default_constraints.iter().enumerate() {
            let path = path.index(index);
            errors.append(constraint.check(&path));
            if !seen.insert((&constraint.topology_key, &constraint.when_unsatisfiable)) {
                let repeated = format!(
                    "{{{}, {}}}",
                    constraint.topology_key, constraint.when_unsatisfiable
                );
                errors.push(Error::duplicate(&path, repeated));
            }
        }
        let constraints = args.default_constraints.iter();
        let constraints = constraints.filter_map(Constraint::read).collect();
        self.spread = Defaults {
            constraints,
            system: false,
        };
        errors
    }

    fn volume_binding(&mut self, args: &VolumeBindingArgs, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        if let Some(seconds) = args.bind_timeout_seconds {
            if seconds < 0 {
                errors.push(Error::invalid(
                    &path.child("bindTimeoutSeconds"),
                    seconds,
                    "invalid BindTimeoutSeconds, should not be a negative value",
                ));
            }
            self.volume_bind_timeout = Duration::from_secs(seconds.unsigned_abs());
        }
        if !args.shape.is_empty() {
            errors.append(check_shape(&path.child("shape"), &args.shape));
            self.volume_scoring.shape = Some(points(&args.shape));
        }
        errors
    }

    fn devices(&mut self, args: &DynamicResourcesArgs, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        if let Some(timeout) = args.filter_timeout {
            match timeout.to_std() {
                Some(timeout) => self.devices.filter_timeout = timeout,
                None => errors.push(Error::invalid(
                    &path.child("filterTimeout"),
                    timeout.to_string(),
                    "must be zero or positive",
                )),
            }
        }
        if let Some(timeout) = args.binding_timeout {
            match timeout.to_std() {
                Some(timeout) if timeout >= Duration::from_secs(1) => {
                    self.devices.binding_timeout = timeout;
                }
                _ => errors.push(Error::invalid(
                    &path.child("bindingTimeout"),
                    timeout.to_string(),
                    "must be at least 1 second",
                )),
            }
        }
        errors
    }
}

impl Constraint {
    // The selector is not known before the pod is.
    fn read(&self) -> Option<SpreadConstraint> {
        let constraint = view::TopologySpreadConstraint {
            max_skew: self.max_skew,
            topology_key: self.topology_key.clone(),
            when_unsatisfiable: self.when_unsatisfiable.clone(),
            label_selector: None,
            min_domains: self.min_domains,
            node_affinity_policy: self.node_affinity_policy.clone(),
            node_taints_policy: self.node_taints_policy.clone(),
            match_label_keys: self.match_label_keys.clone(),
        };
        SpreadConstraint::new(&constraint, &StringMap::default()).ok()
    }

    fn check(&self, path: &Path) -> ErrorList {
        let mut errors = ErrorList::new();
        if self.max_skew <= 0 {
            errors.push(Error::invalid(
                &path.child("maxSkew"),
                self.max_skew,
                "not in valid range (0, inf)",
            ));
        }
        let key_path = path.child("topologyKey");
        if self.topology_key.is_empty() {
            errors.push(Error::required(&key_path, "can not be empty"));
        } else {
            errors.append(label_name(&key_path, &self.topology_key));
        }
        let action_path = path.child("whenUnsatisfiable");
        match self.when_unsatisfiable.as_str() {
            "DoNotSchedule" | "ScheduleAnyway" => {}
            "" => errors.push(Error::required(&action_path, "can not be empty")),
            other => errors.push(Error::not_supported(
                &action_path,
                other,
                &["DoNotSchedule", "ScheduleAnyway"],
            )),
        }
        if self.label_selector.is_some() {
            errors.push(Error::forbidden(
                &path.child("labelSelector"),
                "constraint must not define a selector, as they deduced for each pod",
            ));
        }
        errors
    }
}
