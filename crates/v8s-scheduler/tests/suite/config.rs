//! Reading a `KubeSchedulerConfiguration`, and what its settings change in a decision.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::json;
use v8s_api::client::BoxFuture;
use v8s_scheduler::config::Profile;
use v8s_scheduler::framework::{Cycle, feasible_nodes, scores};
use v8s_scheduler::model::Snapshot;
use v8s_scheduler::plugins::Plugin;
use v8s_scheduler::plugins::node_resources::Strategy;
use v8s_scheduler::{ConfigError, Configuration, Connection, Endpoint};

use crate::support::{node, plain_node, pod, requests, snapshot, with_pods};

const HEAD: &str = "apiVersion: kubescheduler.config.k8s.io/v1\nkind: KubeSchedulerConfiguration\n";

fn parse(text: &str) -> Result<Configuration, ConfigError> {
    Configuration::parse(format!("{HEAD}{text}").as_bytes(), &no_endpoint)
}

fn no_endpoint(_: Connection) -> Result<Arc<dyn Endpoint>, String> {
    Err("no endpoint".to_owned())
}

/// The profile of a file with one, whose settings are `text`, indented for a list item.
fn profile(text: &str) -> Arc<Profile> {
    let configuration = parse(&format!("profiles:\n- schedulerName: mine\n{text}")).unwrap();
    Arc::clone(configuration.profile("mine").unwrap())
}

fn refusal(text: &str) -> String {
    parse(text).unwrap_err().to_string()
}

fn placed_by(mut cluster: Snapshot, profile: Arc<Profile>) -> Snapshot {
    cluster.profile = profile;
    cluster
}

#[test]
fn a_file_without_settings_gives_the_default_plugins() {
    let configuration = parse("").unwrap();
    let read = configuration.profile("default-scheduler").unwrap();
    let default = Profile::default();
    assert_eq!(read.filters, default.filters);
    assert_eq!(read.scores, default.scores);
    assert_eq!(
        default.scores,
        [
            (Plugin::TaintToleration, 3),
            (Plugin::NodeAffinity, 2),
            (Plugin::NodeResourcesFit, 1),
            (Plugin::VolumeBinding, 1),
            (Plugin::PodTopologySpread, 2),
            (Plugin::InterPodAffinity, 2),
            (Plugin::DynamicResources, 2),
            (Plugin::NodeResourcesBalancedAllocation, 1),
            (Plugin::ImageLocality, 1),
        ]
    );
    assert!(configuration.profile("other").is_none());
}

#[test]
fn plugins_are_changed_everywhere_or_at_one_point() {
    let changed = profile(
        r#"
  plugins:
    multiPoint:
      disabled: [{name: ImageLocality}]
      enabled: [{name: TaintToleration, weight: 7}]
    score:
      disabled: [{name: NodeAffinity}]
      enabled: [{name: InterPodAffinity, weight: 5}]
"#,
    );
    assert_eq!(
        changed.scores,
        [
            // What the point sets itself goes first.
            (Plugin::InterPodAffinity, 5),
            (Plugin::TaintToleration, 7),
            (Plugin::NodeResourcesFit, 1),
            (Plugin::VolumeBinding, 1),
            (Plugin::PodTopologySpread, 2),
            (Plugin::DynamicResources, 2),
            (Plugin::NodeResourcesBalancedAllocation, 1),
        ]
    );
    assert_eq!(changed.filters, Profile::default().filters);

    let only = profile(
        r#"
  plugins:
    score:
      disabled: [{name: "*"}]
      enabled: [{name: NodeResourcesFit}]
    filter:
      disabled: [{name: NodePorts}]
"#,
    );
    assert_eq!(only.scores, [(Plugin::NodeResourcesFit, 1)]);
    assert!(!only.filters.contains(&Plugin::NodePorts));
    assert!(only.filters.contains(&Plugin::NodeName));
}

#[test]
fn what_cannot_be_is_refused() {
    let of_profile = |text: &str| format!("profiles:\n- schedulerName: mine\n{text}");
    let cases: &[(&str, &str)] = &[
        ("nonsense: 1", "unknown field `nonsense`"),
        ("parallelism: 1\nparallelism: 2", "already set in map"),
        (
            "parallelism: 0",
            "should be an integer value greater than zero",
        ),
        (
            "percentageOfNodesToScore: 101",
            "percentageOfNodesToScore: Invalid value: 101: not in valid range [0-100]",
        ),
        (
            "podInitialBackoffSeconds: 20",
            "podMaxBackoffSeconds: Invalid value: 10: must be greater than or equal to \
             PodInitialBackoffSeconds",
        ),
        (
            "profiles: [{schedulerName: a}, {schedulerName: a}]",
            "profiles[1].schedulerName: Duplicate value: \"a\"",
        ),
        (
            "profiles: [{schedulerName: a}, {}]",
            "profiles[1].schedulerName: Required value",
        ),
        (
            &of_profile("  plugins: {filter: {enabled: [{name: Missing}]}}"),
            "FilterPlugin \"Missing\" does not exist",
        ),
        (
            &of_profile("  plugins: {filter: {enabled: [{name: ImageLocality}]}}"),
            "plugin \"ImageLocality\" does not extend FilterPlugin plugin",
        ),
        (
            &of_profile("  plugins: {multiPoint: {disabled: [{name: PrioritySort}]}}"),
            "queue sort plugin is required",
        ),
        (
            &of_profile("  plugins: {bind: {disabled: [{name: DefaultBinder}]}}"),
            "DefaultBinder is required",
        ),
        (
            &of_profile("  plugins: {reserve: {disabled: [{name: VolumeBinding}]}}"),
            "VolumeBinding must be enabled at reserve to be so at preBind",
        ),
        (
            &of_profile("  plugins: {preFilter: {disabled: [{name: DynamicResources}]}}"),
            "DynamicResources must be enabled at preFilter to be so at filter",
        ),
        (
            &of_profile("  plugins: {nowhere: {}}"),
            "unknown variant `nowhere`",
        ),
        (
            &of_profile("  pluginConfig: [{name: NodeName, args: {}}]"),
            "args for plugin NodeName: the plugin takes none",
        ),
        (
            &of_profile("  pluginConfig: [{name: NodeAffinity, args: {kind: OtherArgs}}]"),
            "were not of kind NodeAffinityArgs",
        ),
        (
            &of_profile(
                "  pluginConfig: [{name: InterPodAffinity, args: {hardPodAffinityWeight: 101}}]",
            ),
            "profiles[0].pluginConfig[0].args.hardPodAffinityWeight: Invalid value: 101: not in \
             valid range [0, 100]",
        ),
        (
            &of_profile(
                "  pluginConfig: [{name: NodeResourcesFit, args: {scoringStrategy: {type: \
                 RequestedToCapacityRatio}}}]",
            ),
            "must be specified when type is RequestedToCapacityRatio",
        ),
        (
            &of_profile(
                "  pluginConfig: [{name: PodTopologySpread, args: {defaultConstraints: \
                 [{maxSkew: 1, topologyKey: zone, whenUnsatisfiable: ScheduleAnyway}]}}]",
            ),
            "when .defaultConstraints are not empty",
        ),
        (
            "extenders: [{urlPrefix: 'https://e', prioritizeVerb: score}]",
            "extenders[0].weight: Invalid value: 0: must have a positive weight applied to it",
        ),
        (
            "extenders: [{bindVerb: bind}, {bindVerb: bind}]",
            "extenders: Invalid value: \"found 2 extenders implementing bind\": only one extender \
             can implement bind",
        ),
        (
            "extenders: [{managedResources: [{name: cpu}]}]",
            "extenders[0].managedResources[0].name: Invalid value: \"cpu\": is an invalid \
             extended resource name",
        ),
        (
            "extenders: [{managedResources: [{name: a.b/c}, {name: a.b/c}]}]",
            "duplicate extender managed resource name",
        ),
        ("extenders: [{httpTimeout: -1s}]", "must not be negative"),
        (
            "extenders: [{urlPrefix: 'http://e'}]",
            "extenders[0]: no endpoint",
        ),
    ];
    for (text, want) in cases {
        let refusal = refusal(text);
        assert!(refusal.contains(want), "{text}: {refusal}");
    }
    let other = Configuration::parse(b"kind: Pod\napiVersion: v1", &no_endpoint).unwrap_err();
    assert!(matches!(other, ConfigError::Kind { .. }));
}

#[test]
fn volumes_and_devices_may_be_left_alone_at_some_points() {
    for off in [
        "{filter: {disabled: [{name: VolumeBinding}]}}",
        "{preBind: {disabled: [{name: VolumeBinding}]}}",
        "{reserve: {disabled: [{name: DynamicResources}]}}",
        "{filter: {disabled: [{name: DynamicResources}]}}",
        "{multiPoint: {disabled: [{name: VolumeBinding}, {name: DynamicResources}]}}",
    ] {
        profile(&format!("  plugins: {off}\n"));
    }
}

#[test]
fn arguments_are_read_over_their_defaults() {
    let read = profile(
        r#"
  pluginConfig:
  - name: NodeResourcesFit
    args:
      apiVersion: kubescheduler.config.k8s.io/v1
      kind: NodeResourcesFitArgs
      scoringStrategy:
        type: RequestedToCapacityRatio
        resources: [{name: cpu, weight: 3}, {name: example.com/gpu}]
        requestedToCapacityRatio:
          shape: [{utilization: 0, score: 0}, {utilization: 100, score: 10}]
  - name: VolumeBinding
    args: {bindTimeoutSeconds: 30}
  - name: DynamicResources
    args: {filterTimeout: 0s, bindingTimeout: 1m}
"#,
    );
    let args = &read.args;
    assert_eq!(
        args.fit.strategy,
        Strategy::RequestedToCapacityRatio(vec![(0, 0), (100, 10)])
    );
    let resources = args.fit.resources.iter();
    let resources: Vec<(&str, i64)> = resources.map(|(name, weight)| (&**name, *weight)).collect();
    assert_eq!(resources, [("cpu", 3), ("example.com/gpu", 1)]);
    assert_eq!(args.volume_bind_timeout, Duration::from_secs(30));
    assert_eq!(args.devices.filter_timeout, Duration::ZERO);
    assert_eq!(args.devices.binding_timeout, Duration::from_secs(60));
    assert_eq!(args.balanced.join(","), "cpu,memory");
}

#[test]
fn a_filter_that_is_off_turns_nobody_down() {
    let full = node(
        "n1",
        json!({}),
        json!({"unschedulable": true}),
        json!({"cpu": "1", "memory": "1Gi", "pods": "10"}),
    );
    let the_pod = pod("p", json!({}), requests(json!({"cpu": "1"})));
    let cluster = snapshot(vec![full]);
    assert!(feasible_nodes(&Cycle::new(&the_pod, &cluster).unwrap()).is_err());
    let lenient = profile("  plugins: {filter: {disabled: [{name: NodeUnschedulable}]}}");
    let cluster = placed_by(cluster, lenient);
    assert!(feasible_nodes(&Cycle::new(&the_pod, &cluster).unwrap()).is_ok());
}

#[test]
fn a_profile_may_prefer_full_nodes() {
    let used = pod(
        "u",
        json!({}),
        requests(json!({"cpu": "4", "memory": "8Gi"})),
    );
    let nodes = vec![
        plain_node("empty", json!({})),
        with_pods(plain_node("used", json!({})), &[&used]),
    ];
    let the_pod = pod(
        "p",
        json!({}),
        requests(json!({"cpu": "1", "memory": "2Gi"})),
    );
    let packing = profile(
        r#"
  plugins:
    score: {disabled: [{name: "*"}], enabled: [{name: NodeResourcesFit}]}
  pluginConfig:
  - name: NodeResourcesFit
    args: {scoringStrategy: {type: MostAllocated}}
"#,
    );
    let cluster = placed_by(snapshot(nodes), packing);
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let feasible = feasible_nodes(&cycle).unwrap();
    // One of eight CPUs and 2 of 16 GiB, then five of eight and 10 of 16.
    assert_eq!(scores(&cycle, &feasible), [12, 62]);
}

#[test]
fn added_affinity_holds_for_every_pod_of_the_profile() {
    let nodes = vec![
        plain_node("a", json!({"pool": "batch"})),
        plain_node("b", json!({"pool": "web"})),
    ];
    let the_pod = pod("p", json!({}), requests(json!({})));
    let batch = profile(
        r#"
  pluginConfig:
  - name: NodeAffinity
    args:
      addedAffinity:
        requiredDuringSchedulingIgnoredDuringExecution:
          nodeSelectorTerms:
          - matchExpressions: [{key: pool, operator: In, values: [batch]}]
"#,
    );
    let cluster = placed_by(snapshot(nodes), batch);
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let feasible = feasible_nodes(&cycle).unwrap();
    assert_eq!(
        feasible.iter().map(|node| node.name()).collect::<Vec<_>>(),
        ["a"]
    );
    let rejection = cycle.filter(cluster.node("b").unwrap()).unwrap_err();
    assert_eq!(
        rejection.message(),
        "node(s) didn't match scheduler-enforced node affinity"
    );
}

struct Nowhere;

impl Endpoint for Nowhere {
    fn call<'a>(&'a self, _: &'a str, _: Bytes) -> BoxFuture<'a, Result<(u16, Bytes), String>> {
        Box::pin(async { Err("nobody there".to_owned()) })
    }
}

#[test]
fn one_node_is_enough_where_nobody_compares() {
    let first = "profiles: [{plugins: {score: {disabled: [{name: '*'}]}}}]";
    let found = |extenders: &str| {
        let text = format!("{HEAD}{first}\n{extenders}");
        let connect =
            |_: Connection| -> Result<Arc<dyn Endpoint>, String> { Ok(Arc::new(Nowhere)) };
        let configuration = Configuration::parse(text.as_bytes(), &connect).unwrap();
        let profile = configuration.profile("default-scheduler").unwrap();
        (profile.nodes_to_find(0), profile.nodes_to_find(5))
    };
    assert_eq!(found(""), (0, 1));
    assert_eq!(
        found("extenders: [{urlPrefix: 'https://e', bindVerb: bind}]"),
        (0, 1)
    );
    assert_eq!(
        found("extenders: [{urlPrefix: 'https://e', filterVerb: filter}]"),
        (0, 5)
    );
    assert_eq!(
        found("extenders: [{urlPrefix: 'https://e', prioritizeVerb: score, weight: 1}]"),
        (0, 5)
    );
}

#[test]
fn large_clusters_are_searched_in_part() {
    let unlimited = Profile::default();
    assert_eq!(unlimited.nodes_to_find(5000), 5000);
    let adaptive = profile("");
    for (nodes, want) in [(99, 99), (100, 100), (1000, 420), (5000, 500), (6000, 300)] {
        assert_eq!(adaptive.nodes_to_find(nodes), want, "{nodes}");
    }
    let set = profile("  percentageOfNodesToScore: 30");
    assert_eq!(set.nodes_to_find(1000), 300);
    assert_eq!(set.nodes_to_find(200), 100);

    let nodes = (0..200).map(|n| plain_node(&format!("n{n:03}"), json!({})));
    let mut cluster = placed_by(snapshot(nodes.collect()), set);
    cluster.start = 150;
    let the_pod = pod("p", json!({}), requests(json!({})));
    let feasible = feasible_nodes(&Cycle::new(&the_pod, &cluster).unwrap()).unwrap();
    assert_eq!(feasible.len(), 100);
    assert_eq!(feasible[0].name(), "n150");
    assert_eq!(feasible[99].name(), "n049");
}
