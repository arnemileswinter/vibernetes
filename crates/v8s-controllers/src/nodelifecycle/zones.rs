//! The failure zones the nodes are in. Each zone has its own rate at which its nodes get
//! their `NoExecute` taint: a zone that loses many nodes at once slows down on its own
//! while the others go on, and only when no zone has a ready node left does tainting stop
//! altogether.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use tokio::time::Instant;
use v8s_api::meta::StringMap;

use super::{NodeLifecycleConfig, metrics};

const ZONE_LABELS: [&str; 2] = [
    "failure-domain.beta.kubernetes.io/zone",
    "topology.kubernetes.io/zone",
];
const REGION_LABELS: [&str; 2] = [
    "failure-domain.beta.kubernetes.io/region",
    "topology.kubernetes.io/region",
];

/// What identifies a node's zone: its region and zone, or nothing for a node that names
/// neither. The older labels count before the stable ones.
pub(super) fn zone_key(labels: &StringMap) -> Box<str> {
    let first = |keys: [&str; 2]| {
        keys.into_iter()
            .find_map(|key| labels.get(key))
            .unwrap_or_default()
    };
    let (region, zone) = (first(REGION_LABELS), first(ZONE_LABELS));
    if region.is_empty() && zone.is_empty() {
        return Box::default();
    }
    // Neither part can hold a null character.
    format!("{region}:\0:{zone}").into()
}

/// How the share of not ready nodes limits tainting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disruption {
    Initial,
    Normal,
    Partial,
    Full,
}

/// The state of a zone. `ready` holds, per node, whether its `Ready` condition is true.
fn disruption(ready: &[bool], unhealthy_threshold: f32) -> Disruption {
    let ready_nodes = ready.iter().filter(|r| **r).count();
    let not_ready = ready.len() - ready_nodes;
    #[expect(
        clippy::cast_precision_loss,
        reason = "node counts are far below the precision of f32"
    )]
    let share = not_ready as f32 / ready.len().max(1) as f32;
    if ready_nodes == 0 && not_ready > 0 {
        Disruption::Full
    } else if not_ready > 2 && share >= unhealthy_threshold {
        Disruption::Partial
    } else {
        Disruption::Normal
    }
}

/// One token at a time, refilled at a fixed rate; a rate of zero never grants any.
#[derive(Debug)]
struct Limiter {
    qps: f32,
    /// When the next token is there.
    ready_at: Instant,
}

impl Limiter {
    fn new(qps: f32, now: Instant) -> Self {
        Self { qps, ready_at: now }
    }

    fn ready_at(&self) -> Option<Instant> {
        (self.qps > 0.0).then_some(self.ready_at)
    }

    fn try_accept(&mut self, now: Instant) -> bool {
        if self.qps <= 0.0 || now < self.ready_at {
            return false;
        }
        self.ready_at = now + Duration::from_secs_f32(1.0 / self.qps);
        true
    }

    /// Changes the rate. A limiter that had no token to give does not gain one by this.
    fn swap(&mut self, qps: f32, now: Instant) {
        #[expect(
            clippy::float_cmp,
            reason = "rates are configured values, compared for identity"
        )]
        if self.qps == qps {
            return;
        }
        let exhausted = self.qps <= 0.0 || now < self.ready_at;
        *self = Self::new(qps, now);
        if exhausted {
            self.try_accept(now);
        }
    }
}

/// The nodes of a zone waiting for their `NoExecute` taint, served at the limiter's rate. A
/// node that was served stays known until it is removed, so that it is not queued twice.
#[derive(Debug)]
pub(super) struct Tainter {
    limiter: Limiter,
    known: HashSet<Box<str>>,
    waiting: Vec<(Instant, Box<str>)>,
}

impl Tainter {
    fn new(qps: f32, now: Instant) -> Self {
        Self {
            limiter: Limiter::new(qps, now),
            known: HashSet::new(),
            waiting: Vec::new(),
        }
    }

    pub(super) fn add(&mut self, node: &str, now: Instant) -> bool {
        if !self.known.insert(node.into()) {
            return false;
        }
        self.waiting.push((now, node.into()));
        true
    }

    pub(super) fn remove(&mut self, node: &str) -> bool {
        self.waiting.retain(|(_, waiting)| &**waiting != node);
        self.known.remove(node)
    }

    fn head(&self) -> Option<usize> {
        (0..self.waiting.len()).min_by_key(|i| self.waiting[*i].0)
    }

    /// When the next node can be served, if any is waiting and the limiter ever grants.
    fn due(&self) -> Option<Instant> {
        let (process_at, _) = &self.waiting[self.head()?];
        Some((*process_at).max(self.limiter.ready_at()?))
    }

    /// The next node to serve now, if one is due and the limiter grants it.
    fn next(&mut self, now: Instant) -> Option<Box<str>> {
        let head = self.head()?;
        if self.waiting[head].0 > now || !self.limiter.try_accept(now) {
            return None;
        }
        Some(self.waiting.remove(head).1)
    }

    fn retry(&mut self, node: Box<str>, at: Instant) {
        self.waiting.push((at, node));
    }
}

/// What the zones as a whole ask of the controller after a look at all nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The rates are set; nothing else is to do.
    Steady,
    /// No node is ready in any zone, and tainting has stopped.
    Stopped,
    /// Some node is ready again, and tainting goes on.
    Resumed,
}

#[derive(Debug)]
struct Zone {
    state: Disruption,
    tainter: Tainter,
}

/// The zones with nodes in them.
#[derive(Debug, Default)]
pub(super) struct Zones {
    by_key: BTreeMap<Box<str>, Zone>,
    /// The zone of each node.
    of_node: HashMap<Box<str>, Box<str>>,
    /// The zones the metrics were last told of.
    reported: Vec<Box<str>>,
    stopped: bool,
}

impl Zones {
    /// Notes the zone a node is in. Returns whether the node is a new one.
    pub(super) fn place(&mut self, node: &str, key: Box<str>, rate: f32, now: Instant) -> bool {
        let before = self.of_node.get(node);
        if before == Some(&key) {
            return false;
        }
        let new = before.is_none();
        self.remove(node);
        self.by_key.entry(key.clone()).or_insert_with(|| {
            metrics::zone_added(&key);
            Zone {
                state: Disruption::Initial,
                tainter: Tainter::new(rate, now),
            }
        });
        self.of_node.insert(node.into(), key);
        new
    }

    /// Forgets a node, and its zone if that was the last node in it.
    pub(super) fn remove(&mut self, node: &str) {
        let Some(key) = self.of_node.remove(node) else {
            return;
        };
        if !self.of_node.values().any(|other| *other == key) {
            self.by_key.remove(&key);
        } else if let Some(zone) = self.by_key.get_mut(&key) {
            zone.tainter.remove(node);
        }
    }

    pub(super) fn nodes(&self) -> impl Iterator<Item = &str> {
        self.of_node.keys().map(|node| &**node)
    }

    /// The queue of the zone the node is in.
    pub(super) fn tainter(&mut self, node: &str) -> Option<&mut Tainter> {
        let key = self.of_node.get(node)?;
        Some(&mut self.by_key.get_mut(key)?.tainter)
    }

    /// When the next node of any zone can be served.
    pub(super) fn due(&self) -> Option<Instant> {
        let zones = self.by_key.values();
        zones.filter_map(|zone| zone.tainter.due()).min()
    }

    /// The next node to serve now, of the zone that has waited longest.
    pub(super) fn next(&mut self, now: Instant) -> Option<Box<str>> {
        let zones = self.by_key.values_mut();
        let waiting = zones.filter_map(|zone| Some((zone.tainter.due()?, &mut zone.tainter)));
        let (_, tainter) = waiting.min_by_key(|(due, _)| *due)?;
        tainter.next(now)
    }

    pub(super) fn retry(&mut self, node: Box<str>, at: Instant) {
        if let Some(tainter) = self.tainter(&node) {
            tainter.retry(node, at);
        }
    }

    /// Puts the size and the health of every zone into the metrics; one that is gone has
    /// neither nodes nor trouble. `ready` is as for [`Self::judge`].
    pub(super) fn report(&mut self, ready: &HashMap<Box<str>, Vec<bool>>) {
        for (key, nodes) in ready {
            let unhealthy = nodes.iter().filter(|ready| !**ready).count();
            metrics::zone_seen(key, nodes.len(), unhealthy);
        }
        for key in self.reported.iter().chain(self.by_key.keys()) {
            if !ready.contains_key(key) {
                metrics::zone_seen(key, 0, 0);
            }
        }
        self.reported = self.by_key.keys().cloned().collect();
    }

    /// Sets the rate of every zone by how many of its nodes are ready. `ready` holds the
    /// nodes that count, by zone; a zone without any keeps its rate.
    pub(super) fn judge(
        &mut self,
        ready: &HashMap<Box<str>, Vec<bool>>,
        config: &NodeLifecycleConfig,
        now: Instant,
    ) -> Verdict {
        if ready.is_empty() {
            return Verdict::Steady;
        }
        let judged = |key: &str| {
            let nodes = ready.get(key)?;
            Some((disruption(nodes, config.unhealthy_threshold), nodes.len()))
        };
        let nothing_answers = ready
            .keys()
            .all(|key| judged(key).is_some_and(|(state, _)| state == Disruption::Full));
        if nothing_answers {
            let mut zones = self.by_key.values();
            if self.stopped && zones.all(|zone| zone.state == Disruption::Full) {
                return Verdict::Steady;
            }
            for zone in self.by_key.values_mut() {
                zone.tainter.limiter.swap(0.0, now);
                zone.state = Disruption::Full;
            }
            self.stopped = true;
            return Verdict::Stopped;
        }
        let resumed = std::mem::take(&mut self.stopped);
        for (key, zone) in &mut self.by_key {
            let (state, size) = match judged(key) {
                Some(judged) => judged,
                None if resumed => (Disruption::Initial, 0),
                None => continue,
            };
            if zone.state == state && !resumed {
                continue;
            }
            let rate = match state {
                Disruption::Partial if size <= config.large_cluster_threshold => 0.0,
                Disruption::Partial => config.secondary_eviction_rate,
                _ => config.eviction_rate,
            };
            zone.tainter.limiter.swap(rate, now);
            zone.state = state;
        }
        if resumed {
            Verdict::Resumed
        } else {
            Verdict::Steady
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disruption_table() {
        let cases: [(&[bool], Disruption); 7] = [
            (&[true], Disruption::Normal),
            (&[false], Disruption::Full),
            (&[false, false, false], Disruption::Full),
            (&[true, false, false], Disruption::Normal),
            (&[true, true, false, false, false], Disruption::Partial),
            (&[true, true, true, false, false, false], Disruption::Normal),
            (&[true, true, true, true, false, false], Disruption::Normal),
        ];
        for (ready, expected) in cases {
            assert_eq!(disruption(ready, 0.55), expected, "{ready:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_tainter_serves_one_node_per_token() {
        let start = Instant::now();
        let mut tainter = Tainter::new(0.1, start);
        assert_eq!(tainter.due(), None);
        assert!(tainter.add("a", start));
        assert!(!tainter.add("a", start));
        assert!(tainter.add("b", start));
        assert_eq!(tainter.due(), Some(start));
        assert_eq!(tainter.next(start).as_deref(), Some("a"));
        assert_eq!(tainter.next(start), None);
        let later = start + Duration::from_secs(10);
        assert_eq!(tainter.due(), Some(later));
        assert_eq!(tainter.next(later - Duration::from_millis(1)), None);
        assert_eq!(tainter.next(later).as_deref(), Some("b"));

        // A served node is not queued again until it has been removed.
        assert!(!tainter.add("a", later));
        assert!(tainter.remove("a"));
        assert!(!tainter.remove("a"));
        assert!(tainter.add("a", later));

        // No rate, no service, and the pause leaves no token behind.
        tainter.limiter.swap(0.0, later);
        assert_eq!(tainter.due(), None);
        assert_eq!(tainter.next(later + Duration::from_secs(100)), None);
        let resumed = later + Duration::from_secs(100);
        tainter.limiter.swap(0.1, resumed);
        assert_eq!(tainter.due(), Some(resumed + Duration::from_secs(10)));
    }

    #[tokio::test(start_paused = true)]
    async fn swapping_a_limiter_with_a_token_keeps_the_token() {
        let now = Instant::now();
        let mut limiter = Limiter::new(0.1, now);
        limiter.swap(0.01, now);
        assert!(limiter.try_accept(now));
        assert!(!limiter.try_accept(now + Duration::from_secs(99)));
        assert!(limiter.try_accept(now + Duration::from_secs(100)));
    }

    #[test]
    fn a_zone_is_its_region_and_its_name() {
        let key = |labels: &[(&str, &str)]| {
            let labels: StringMap = labels.iter().copied().collect();
            zone_key(&labels).into_string()
        };
        let (region, zone) = (
            "topology.kubernetes.io/region",
            "topology.kubernetes.io/zone",
        );
        let (old_region, old_zone) = (
            "failure-domain.beta.kubernetes.io/region",
            "failure-domain.beta.kubernetes.io/zone",
        );
        assert_eq!(key(&[]), "");
        assert_eq!(key(&[(region, ""), (zone, "")]), "");
        assert_eq!(key(&[(zone, "z")]), ":\0:z");
        assert_eq!(key(&[(region, "r")]), "r:\0:");
        assert_eq!(key(&[(region, "r"), (zone, "z")]), "r:\0:z");
        assert_eq!(key(&[(old_region, "r"), (old_zone, "z")]), "r:\0:z");
        assert_eq!(key(&[(zone, "new"), (old_zone, "old")]), ":\0:old");
    }

    /// Zones of the given sizes whose nodes are named after the zone and a number.
    fn zones_of(sizes: &[(&str, usize)], config: &NodeLifecycleConfig, now: Instant) -> Zones {
        let mut zones = Zones::default();
        for (zone, size) in sizes {
            for i in 0..*size {
                let node = format!("{zone}{i}");
                assert!(zones.place(&node, (*zone).into(), config.eviction_rate, now));
            }
        }
        zones
    }

    /// The nodes that count in each zone: how many are ready and how many are not.
    fn seen(zones: &[(&str, usize, usize)]) -> HashMap<Box<str>, Vec<bool>> {
        let seen = zones.iter().map(|(zone, ready, not_ready)| {
            let mut nodes = vec![true; *ready];
            nodes.resize(ready + not_ready, false);
            ((*zone).into(), nodes)
        });
        seen.collect()
    }

    /// The time between two taints at a rate.
    fn pause(rate: f32) -> Option<Duration> {
        (rate > 0.0).then(|| Duration::from_secs_f32(1.0 / rate))
    }

    fn pause_in(zones: &Zones, zone: &str) -> Option<Duration> {
        pause(zones.by_key[zone].tainter.limiter.qps)
    }

    #[tokio::test(start_paused = true)]
    async fn a_zone_slows_down_by_its_size_and_leaves_the_others_alone() {
        let config = NodeLifecycleConfig::default();
        let now = Instant::now();
        let mut zones = zones_of(&[("big", 51), ("small", 50), ("well", 2)], &config, now);
        let judged = zones.judge(
            &seen(&[("big", 20, 31), ("small", 20, 30), ("well", 2, 0)]),
            &config,
            now,
        );
        assert_eq!(judged, Verdict::Steady);
        assert_eq!(
            pause_in(&zones, "big"),
            pause(config.secondary_eviction_rate)
        );
        assert_eq!(pause_in(&zones, "small"), None);
        assert_eq!(pause_in(&zones, "well"), pause(config.eviction_rate));

        // A zone without any ready node is evicted from at the full rate.
        let judged = zones.judge(
            &seen(&[("big", 51, 0), ("small", 0, 50), ("well", 2, 0)]),
            &config,
            now,
        );
        assert_eq!(judged, Verdict::Steady);
        for zone in ["big", "small", "well"] {
            assert_eq!(
                pause_in(&zones, zone),
                pause(config.eviction_rate),
                "{zone}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_tainted_while_no_zone_answers() {
        let config = NodeLifecycleConfig::default();
        let now = Instant::now();
        let mut zones = zones_of(&[("a", 1), ("b", 1)], &config, now);
        let down = seen(&[("a", 0, 1), ("b", 0, 1)]);
        assert_eq!(zones.judge(&down, &config, now), Verdict::Stopped);
        assert_eq!(zones.judge(&down, &config, now), Verdict::Steady);
        assert_eq!((pause_in(&zones, "a"), pause_in(&zones, "b")), (None, None));

        // A zone that joins without a ready node changes nothing about that,
        assert!(zones.place("c0", "c".into(), config.eviction_rate, now));
        let down = seen(&[("a", 0, 1), ("b", 0, 1), ("c", 0, 1)]);
        assert_eq!(zones.judge(&down, &config, now), Verdict::Stopped);
        assert_eq!(pause_in(&zones, "c"), None);
        assert_eq!(zones.judge(&HashMap::new(), &config, now), Verdict::Steady);
        assert_eq!(pause_in(&zones, "c"), None);

        // one that joins with a ready node does, for all of them.
        assert!(zones.place("d0", "d".into(), config.eviction_rate, now));
        let answering = seen(&[("a", 0, 1), ("b", 0, 1), ("c", 0, 1), ("d", 1, 0)]);
        assert_eq!(zones.judge(&answering, &config, now), Verdict::Resumed);
        for zone in ["a", "b", "c", "d"] {
            assert_eq!(
                pause_in(&zones, zone),
                pause(config.eviction_rate),
                "{zone}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_waits_in_the_queue_of_the_zone_it_is_in() {
        let now = Instant::now();
        let mut zones = Zones::default();
        assert!(zones.place("n1", "a".into(), 0.1, now));
        assert!(zones.place("n2", "a".into(), 0.1, now));
        assert!(!zones.place("n1", "a".into(), 0.1, now));
        for node in ["n1", "n2"] {
            assert!(zones.tainter(node).unwrap().add(node, now));
        }
        assert!(!zones.place("n1", "b".into(), 0.1, now), "a known node");
        assert_eq!(zones.next(now).as_deref(), Some("n2"));
        assert_eq!(zones.next(now), None, "moving took it out of the queue");
        assert!(zones.tainter("n1").unwrap().add("n1", now));
        assert_eq!(zones.next(now).as_deref(), Some("n1"));

        zones.remove("n1");
        assert!(zones.tainter("n1").is_none());
        let left: Vec<&str> = zones.by_key.keys().map(|key| &**key).collect();
        assert_eq!(left, ["a"]);
    }
}
