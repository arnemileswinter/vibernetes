//! How the server's seats are divided among the priority levels: each level's demand
//! observed over a period, and the fair allocation within each level's bounds.

use tokio::time::Instant;

/// The weight of the past in the smoothed demand of a level.
const SMOOTHING: f64 = 0.977;
const MIN_TARGET: f64 = 0.001;
const EPSILON: f64 = 0.000_000_1;

/// The seats a level asked for (in use plus waiting), integrated over a period.
#[derive(Debug)]
pub(super) struct Demand {
    last: Instant,
    value: f64,
    duration: f64,
    sum: f64,
    sum_of_squares: f64,
    max: f64,
    pub(super) average: f64,
    pub(super) deviation: f64,
    pub(super) high_watermark: usize,
    pub(super) smoothed: f64,
}

impl Demand {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            last: now,
            value: 0.0,
            duration: 0.0,
            sum: 0.0,
            sum_of_squares: 0.0,
            max: 0.0,
            average: 0.0,
            deviation: 0.0,
            high_watermark: 0,
            smoothed: 0.0,
        }
    }

    fn advance(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.duration += elapsed;
        self.sum += self.value * elapsed;
        self.sum_of_squares += self.value * self.value * elapsed;
    }

    pub(super) fn set(&mut self, now: Instant, seats: usize) {
        self.advance(now);
        self.value = seats as f64;
        self.max = self.max.max(self.value);
    }

    /// Ends the period: folds what was observed into the statistics and starts anew
    /// from the current demand.
    pub(super) fn close_period(&mut self, now: Instant) {
        self.advance(now);
        self.high_watermark = self.max.round() as usize;
        if self.duration > 0.0 {
            self.average = self.sum / self.duration;
            let variance = self.sum_of_squares / self.duration - self.average * self.average;
            self.deviation = variance.max(0.0).sqrt();
            let envelope = self.average + self.deviation;
            self.smoothed = envelope.max(SMOOTHING * self.smoothed + (1.0 - SMOOTHING) * envelope);
        }
        self.duration = 0.0;
        self.sum = 0.0;
        self.sum_of_squares = 0.0;
        self.max = self.value;
    }
}

/// One level in the allocation: what it would like and the bounds it must stay within.
#[derive(Debug, Clone, Copy)]
pub(super) struct Class {
    pub(super) target: f64,
    pub(super) lower: f64,
    pub(super) upper: f64,
}

/// Divides `required` seats so that every class gets the same proportion of its target
/// unless a bound holds it back. Returns the allocations and that proportion, or `None`
/// when the bounds cannot hold `required`.
pub(super) fn allocate(required: usize, classes: &[Class]) -> Option<(Vec<f64>, f64)> {
    let nothing = required == 0;
    let required = required as f64;
    let (mut low_sum, mut high_sum, mut target_sum) = (0.0, 0.0, 0.0);
    let (mut least_upper, mut greatest_upper) = (f64::MAX, 0.0_f64);
    let (mut least_lower, mut greatest_lower) = (f64::MAX, 0.0_f64);
    // Per class: its target, and its bounds as proportions of the target.
    let mut relative = Vec::with_capacity(classes.len());
    for class in classes {
        if class.lower < 0.0 || class.target < class.lower || class.upper < class.lower {
            return None;
        }
        let target = class.target.max(MIN_TARGET);
        low_sum += class.lower;
        high_sum += class.upper;
        target_sum += target;
        let (lower, upper) = (class.lower / target, class.upper / target);
        least_upper = least_upper.min(upper);
        greatest_upper = greatest_upper.max(upper);
        least_lower = least_lower.min(lower);
        greatest_lower = greatest_lower.max(lower);
        relative.push((target, lower, upper));
    }
    if low_sum - required > EPSILON || required - high_sum > EPSILON {
        return None;
    }
    if nothing {
        return Some((vec![0.0; classes.len()], 0.0));
    }
    if low_sum - required > -EPSILON {
        return Some((
            classes.iter().map(|class| class.lower).collect(),
            least_lower,
        ));
    }
    if required - high_sum > -EPSILON {
        let upper = classes.iter().map(|class| class.upper).collect();
        return Some((upper, greatest_upper));
    }
    let mut proportion = required / target_sum;
    if greatest_lower <= proportion && proportion <= least_upper {
        let fair = relative.iter().map(|(target, ..)| target * proportion);
        return Some((fair.collect(), proportion));
    }
    // Raise the proportion from the least lower bound. A class follows it between its
    // own bounds; each bound passed changes how many classes still follow.
    let mut bounds: Vec<(f64, f64)> = relative
        .iter()
        .flat_map(|(target, lower, upper)| [(*lower, *target), (*upper, -*target)])
        .collect();
    bounds.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut bounds = bounds.into_iter();
    let mut sum = low_sum;
    proportion = least_lower;
    let mut following = 0.0;
    let mut pending = 0.0;
    while sum < required {
        let next = loop {
            following += pending;
            let (bound, change) = bounds.next()?;
            pending = change;
            if bound > proportion {
                break bound;
            }
        };
        if following <= EPSILON {
            proportion = next;
            continue;
        }
        let reached = proportion + (required - sum) / following;
        if reached <= next {
            proportion = reached;
            break;
        }
        sum += (next - proportion) * following;
        proportion = next;
    }
    let allocations = classes
        .iter()
        .zip(&relative)
        .map(|(class, (target, ..))| class.lower.max(class.upper.min(proportion * target)))
        .collect();
    Some((allocations, proportion))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn class(target: f64, lower: f64, upper: f64) -> Class {
        Class {
            target,
            lower,
            upper,
        }
    }

    fn rounded(allocations: &[f64]) -> Vec<i64> {
        allocations.iter().map(|a| a.round() as i64).collect()
    }

    #[test]
    fn without_binding_bounds_every_class_gets_the_same_share_of_its_target() {
        let classes = [class(10.0, 0.0, 100.0), class(30.0, 0.0, 100.0)];
        let (allocations, proportion) = allocate(80, &classes).unwrap();
        assert_eq!(rounded(&allocations), [20, 60]);
        assert!((proportion - 2.0).abs() < 1e-9);
    }

    #[test]
    fn a_class_held_by_a_bound_leaves_the_rest_to_the_others() {
        // The second may not go above 20; what it leaves is shared by the targets of the rest.
        let classes = [
            class(30.0, 30.0, 100.0),
            class(40.0, 5.0, 20.0),
            class(10.0, 0.0, 100.0),
            class(10.0, 0.0, 100.0),
        ];
        let (allocations, _) = allocate(90, &classes).unwrap();
        assert_eq!(rounded(&allocations), [42, 20, 14, 14]);
        let total: f64 = allocations.iter().sum();
        assert!((total - 90.0).abs() < 1e-6, "{total}");
    }

    #[test]
    fn at_the_edges_the_bounds_are_the_answer() {
        let classes = [class(5.0, 5.0, 10.0), class(7.0, 7.0, 20.0)];
        assert_eq!(rounded(&allocate(12, &classes).unwrap().0), [5, 7]);
        assert_eq!(rounded(&allocate(30, &classes).unwrap().0), [10, 20]);
        assert!(allocate(11, &classes).is_none());
        assert!(allocate(31, &classes).is_none());
        assert_eq!(
            rounded(&allocate(0, &[class(0.0, 0.0, 0.0)]).unwrap().0),
            [0]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn demand_is_averaged_over_time_and_smoothed_downwards_only() {
        let mut demand = Demand::new(Instant::now());
        demand.set(Instant::now(), 10);
        tokio::time::advance(Duration::from_secs(5)).await;
        demand.set(Instant::now(), 0);
        tokio::time::advance(Duration::from_secs(5)).await;
        demand.close_period(Instant::now());
        assert_eq!(demand.high_watermark, 10);
        assert!((demand.average - 5.0).abs() < 1e-9);
        assert!((demand.deviation - 5.0).abs() < 1e-9);
        assert!((demand.smoothed - 10.0).abs() < 1e-9);

        // A quiet period lowers the smoothed demand only a little.
        tokio::time::advance(Duration::from_secs(10)).await;
        demand.close_period(Instant::now());
        assert_eq!(demand.high_watermark, 0);
        assert!((demand.smoothed - 9.77).abs() < 1e-9);
    }
}
