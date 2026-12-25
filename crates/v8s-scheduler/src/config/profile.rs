//! Which plugins a profile uses where: upstream's default set, changed by what a file
//! enables and disables for all extension points together and for single ones.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::Args;
use crate::model::DEFAULT_SCHEDULER_NAME;
use crate::plugins::Plugin;
use crate::view::nullable;

/// Clusters smaller than this always have every node looked at.
const MIN_NODES_TO_FIND: usize = 100;
/// The least share of a cluster's nodes, in percent, that is looked at when no share is set.
const MIN_PERCENTAGE: usize = 5;

/// Where in the placement of a pod a plugin may act.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase")]
#[expect(clippy::enum_variant_names, reason = "upstream's names")]
pub(super) enum Point {
    PreEnqueue,
    QueueSort,
    PreFilter,
    Filter,
    PostFilter,
    PreScore,
    Score,
    Reserve,
    Permit,
    PreBind,
    Bind,
    PostBind,
    PlacementGenerate,
    PlacementScore,
    PlacementFeasible,
    PodGroupPostFilter,
    /// Every point the plugin has.
    MultiPoint,
}

impl Point {
    const ALL: [Self; 16] = [
        Self::PreEnqueue,
        Self::QueueSort,
        Self::PreFilter,
        Self::Filter,
        Self::PostFilter,
        Self::PreScore,
        Self::Score,
        Self::Reserve,
        Self::Permit,
        Self::PreBind,
        Self::Bind,
        Self::PostBind,
        Self::PlacementGenerate,
        Self::PlacementScore,
        Self::PlacementFeasible,
        Self::PodGroupPostFilter,
    ];
}

const FILTER: &[Point] = &[Point::PreFilter, Point::Filter];
const FILTER_AND_SCORE: &[Point] = &[
    Point::PreFilter,
    Point::Filter,
    Point::PreScore,
    Point::Score,
];

/// The plugins in the order they run in, with the weight of their scores and where they act.
static REGISTRY: [(Plugin, i64, &[Point]); 21] = [
    (Plugin::SchedulingGates, 0, &[Point::PreEnqueue]),
    (Plugin::PrioritySort, 0, &[Point::QueueSort]),
    (Plugin::NodeName, 0, FILTER),
    (Plugin::NodeUnschedulable, 0, &[Point::Filter]),
    (
        Plugin::TaintToleration,
        3,
        &[Point::Filter, Point::PreScore, Point::Score],
    ),
    (Plugin::NodeAffinity, 2, FILTER_AND_SCORE),
    (Plugin::NodePorts, 0, FILTER),
    (
        Plugin::DeferredPodScheduling,
        0,
        &[Point::PreFilter, Point::Filter, Point::Bind],
    ),
    (Plugin::NodeResourcesFit, 1, FILTER_AND_SCORE),
    (Plugin::VolumeRestrictions, 0, FILTER),
    (Plugin::NodeVolumeLimits, 0, FILTER),
    (
        Plugin::VolumeBinding,
        0,
        &[
            Point::PreFilter,
            Point::Filter,
            Point::Reserve,
            Point::PreBind,
            Point::PreScore,
            Point::Score,
        ],
    ),
    (Plugin::VolumeZone, 0, FILTER),
    (Plugin::PodTopologySpread, 2, FILTER_AND_SCORE),
    (Plugin::InterPodAffinity, 2, FILTER_AND_SCORE),
    (
        Plugin::DynamicResources,
        2,
        &[
            Point::PreEnqueue,
            Point::PreFilter,
            Point::Filter,
            Point::PostFilter,
            Point::PodGroupPostFilter,
            Point::Score,
            Point::Reserve,
            Point::PreBind,
        ],
    ),
    (
        Plugin::DefaultPreemption,
        0,
        &[
            Point::PreEnqueue,
            Point::PostFilter,
            Point::PodGroupPostFilter,
            Point::Reserve,
        ],
    ),
    (
        Plugin::NodeResourcesBalancedAllocation,
        1,
        &[Point::PreScore, Point::Score],
    ),
    (Plugin::ImageLocality, 1, &[Point::Score]),
    (Plugin::DefaultBinder, 0, &[Point::Bind]),
    (Plugin::NodeDeclaredFeatures, 0, FILTER),
];

pub(super) fn plugin(name: &str) -> Option<Plugin> {
    let mut plugins = REGISTRY.iter().map(|(plugin, _, _)| *plugin);
    plugins.find(|plugin| plugin.to_string() == name)
}

fn acts_at(plugin: Plugin, point: Point) -> bool {
    REGISTRY
        .iter()
        .any(|(known, _, points)| *known == plugin && points.contains(&point))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    name: String,
    #[serde(default, deserialize_with = "nullable")]
    weight: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct PluginSet {
    #[serde(deserialize_with = "nullable")]
    enabled: Vec<Named>,
    #[serde(deserialize_with = "nullable")]
    disabled: Vec<Named>,
}

impl PluginSet {
    fn disables(&self, name: &str) -> bool {
        self.disabled.iter().any(|named| named.name == name)
    }

    /// The enabled plugins with their weights. `place` names the point in errors.
    fn enabled(&self, place: &str) -> Result<Vec<(Plugin, i64)>, String> {
        let mut enabled: Vec<(Plugin, i64)> = Vec::with_capacity(self.enabled.len());
        for Named { name, weight } in &self.enabled {
            let plugin =
                plugin(name).ok_or_else(|| format!("{place}Plugin {name:?} does not exist"))?;
            if enabled.iter().any(|(known, _)| *known == plugin) {
                return Err(format!(
                    "plugin {name:?} already registered as \"{place}Plugin\""
                ));
            }
            if *weight < 0 {
                return Err(format!("plugin {name:?} has a negative weight"));
            }
            enabled.push((plugin, i64::from(*weight)));
        }
        Ok(enabled)
    }
}

pub(super) type Plugins = BTreeMap<Point, PluginSet>;

/// The default plugins as the file changes them for all points at once: one that is enabled
/// again keeps its place, a new one goes to the end.
fn multi_point(custom: &PluginSet) -> Result<Vec<(Plugin, i64)>, String> {
    let mut enabled = custom.enabled("MultiPoint")?;
    let mut plugins = Vec::with_capacity(REGISTRY.len());
    if !custom.disables("*") {
        for &(plugin, weight, _) in &REGISTRY {
            if custom.disables(&plugin.to_string()) {
                continue;
            }
            let own = enabled.iter().position(|(own, _)| *own == plugin);
            plugins.push(own.map_or((plugin, weight), |index| enabled.remove(index)));
        }
    }
    plugins.append(&mut enabled);
    Ok(plugins)
}

/// The plugins that act at `point`, in order: those the point itself sets of the ones it
/// would have anyway, the rest of those, then what only the point itself enables.
fn at(
    point: Point,
    custom: &PluginSet,
    multi_point: &[(Plugin, i64)],
) -> Result<Vec<(Plugin, i64)>, String> {
    let own = custom.enabled(&format!("{point:?}"))?;
    if let Some((plugin, _)) = own.iter().find(|(plugin, _)| !acts_at(*plugin, point)) {
        let plugin = plugin.to_string();
        return Err(format!(
            "plugin {plugin:?} does not extend {point:?}Plugin plugin"
        ));
    }
    if custom.disables("*") {
        return Ok(own);
    }
    let inherited: Vec<(Plugin, i64)> = multi_point
        .iter()
        .filter(|(plugin, _)| acts_at(*plugin, point) && !custom.disables(&plugin.to_string()))
        .copied()
        .collect();
    let holds = |list: &[(Plugin, i64)], plugin: Plugin| list.iter().any(|(p, _)| *p == plugin);
    let (first, last): (Vec<_>, Vec<_>) = own
        .iter()
        .copied()
        .partition(|(plugin, _)| holds(&inherited, *plugin));
    let rest = inherited
        .into_iter()
        .filter(|(plugin, _)| !holds(&own, *plugin));
    Ok(first.into_iter().chain(rest).chain(last).collect())
}

/// The rules by which the pods of one `spec.schedulerName` are placed.
#[derive(Debug, Clone)]
pub struct Profile {
    pub name: Box<str>,
    /// In the order nodes are held against them.
    pub filters: Vec<Plugin>,
    /// With the weight of each score in the sum.
    pub scores: Vec<(Plugin, i64)>,
    /// How much of a large cluster is searched for nodes that fit, in percent; 0 makes the
    /// share smaller as the cluster grows. `None` looks at every node.
    pub percentage_of_nodes_to_score: Option<i32>,
    pub args: Args,
    pre_filters: Vec<Plugin>,
    post_filters: Vec<Plugin>,
    reserves: Vec<Plugin>,
    pre_binds: Vec<Plugin>,
    /// Whether an extender may turn down or score the nodes that fit.
    pub(super) extenders_choose: bool,
    pub(crate) holds_gated_pods: bool,
    /// Whether resizes that nodes have put off are looked after.
    pub(crate) evaluates_resizes: bool,
}

impl Default for Profile {
    fn default() -> Self {
        let at = |point| {
            let plugins = REGISTRY.iter();
            plugins
                .filter(move |(_, _, points)| points.contains(&point))
                .map(|(plugin, weight, _)| (*plugin, *weight))
        };
        let of = |point| at(point).map(|(plugin, _)| plugin).collect();
        Self {
            name: DEFAULT_SCHEDULER_NAME.into(),
            filters: of(Point::Filter),
            scores: weighted(at(Point::Score)),
            percentage_of_nodes_to_score: None,
            args: Args::default(),
            pre_filters: of(Point::PreFilter),
            post_filters: of(Point::PostFilter),
            reserves: of(Point::Reserve),
            pre_binds: of(Point::PreBind),
            extenders_choose: false,
            holds_gated_pods: true,
            evaluates_resizes: true,
        }
    }
}

// A weight that is not set counts as one.
fn weighted(plugins: impl IntoIterator<Item = (Plugin, i64)>) -> Vec<(Plugin, i64)> {
    plugins
        .into_iter()
        .map(|(plugin, weight)| (plugin, weight.max(1)))
        .collect()
}

impl Profile {
    /// The default profile with the changes of `plugins`.
    pub(super) fn new(name: &str, plugins: &Plugins) -> Result<Self, String> {
        let none = PluginSet::default();
        let custom = |point| plugins.get(&point).unwrap_or(&none);
        let everywhere = multi_point(custom(Point::MultiPoint))?;
        let mut points: BTreeMap<Point, Vec<(Plugin, i64)>> = BTreeMap::new();
        for point in Point::ALL {
            points.insert(point, at(point, custom(point), &everywhere)?);
        }
        let mut take = |point| points.remove(&point).unwrap_or_default();
        let scores = weighted(take(Point::Score));
        let mut of = |point| -> Vec<Plugin> {
            let plugins = take(point).into_iter();
            plugins.map(|(plugin, _)| plugin).collect()
        };
        if of(Point::QueueSort).is_empty() {
            return Err("one queue sort plugin is required".to_owned());
        }
        let binds = of(Point::Bind);
        if !binds.contains(&Plugin::DefaultBinder) {
            return Err("DefaultBinder is required at bind: no other plugin binds pods".to_owned());
        }
        let (pre_filters, filters) = (of(Point::PreFilter), of(Point::Filter));
        let (reserves, pre_binds) = (of(Point::Reserve), of(Point::PreBind));
        // Every attempt would fail on a plugin that lacks what it was to find earlier.
        for plugin in [Plugin::VolumeBinding, Plugin::DynamicResources] {
            let later = [&filters, &reserves, &pre_binds];
            if !pre_filters.contains(&plugin) && later.iter().any(|on| on.contains(&plugin)) {
                return Err(format!(
                    "{plugin} must be enabled at preFilter to be so at filter, reserve or preBind"
                ));
            }
        }
        if pre_binds.contains(&Plugin::VolumeBinding) && !reserves.contains(&Plugin::VolumeBinding)
        {
            return Err("VolumeBinding must be enabled at reserve to be so at preBind".to_owned());
        }
        Ok(Self {
            name: name.into(),
            scores,
            percentage_of_nodes_to_score: None,
            args: Args::default(),
            holds_gated_pods: of(Point::PreEnqueue).contains(&Plugin::SchedulingGates),
            evaluates_resizes: filters.contains(&Plugin::DeferredPodScheduling)
                && binds.contains(&Plugin::DeferredPodScheduling),
            post_filters: of(Point::PostFilter),
            extenders_choose: false,
            pre_filters,
            filters,
            reserves,
            pre_binds,
        })
    }

    /// Whether the plugin may keep a pod off nodes.
    pub(crate) fn judges(&self, plugin: Plugin) -> bool {
        self.pre_filters.contains(&plugin) || self.filters.contains(&plugin)
    }

    /// Whether the plugin holds what a placed pod takes until it is bound.
    pub(crate) fn reserves(&self, plugin: Plugin) -> bool {
        self.reserves.contains(&plugin)
    }

    /// Whether the plugin writes what a placed pod takes before it is bound.
    pub(crate) fn prepares(&self, plugin: Plugin) -> bool {
        self.pre_binds.contains(&plugin)
    }

    /// Whether the plugin may help a pod that fits nowhere.
    pub(crate) fn makes_room_by(&self, plugin: Plugin) -> bool {
        self.post_filters.contains(&plugin)
    }

    /// How many of `nodes` nodes have to be found fit before the search for more ends.
    #[must_use]
    pub fn nodes_to_find(&self, nodes: usize) -> usize {
        if self.takes_the_first() {
            return nodes.min(1);
        }
        let Some(percentage) = self.percentage_of_nodes_to_score else {
            return nodes;
        };
        if nodes < MIN_NODES_TO_FIND {
            return nodes;
        }
        let percentage = match usize::try_from(percentage) {
            Ok(set) if set > 0 => set,
            _ => 50_usize.saturating_sub(nodes / 125).max(MIN_PERCENTAGE),
        };
        (nodes * percentage / 100).max(MIN_NODES_TO_FIND)
    }

    /// Whether what is found may depend on which node the search begins with.
    pub(crate) fn may_stop_early(&self) -> bool {
        self.takes_the_first() || self.percentage_of_nodes_to_score.is_some()
    }

    // Nobody would choose among several nodes that fit.
    fn takes_the_first(&self) -> bool {
        self.scores.is_empty() && !self.extenders_choose
    }
}
