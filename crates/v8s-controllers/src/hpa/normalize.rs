//! From what the metrics ask for to what the target is scaled to: stabilization over
//! recent recommendations, the limits on the rate of change, and the bounds of the spec.

use k8s_openapi::api::autoscaling::v2::HPAScalingRules;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use v8s_api::quantity::Quantity;

use super::calculator::ceil_to_i32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Recommendation {
    pub replicas: i32,
    pub at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ScaleEvent {
    /// Never negative.
    pub change: i32,
    pub at: Timestamp,
    /// Older than every policy looks back: the slot is reused.
    pub outdated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SelectPolicy {
    Max,
    Min,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyType {
    Pods,
    Percent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Policy {
    pub policy_type: PolicyType,
    pub value: i32,
    pub period_seconds: i32,
}

/// The scaling rules of one direction with the API's defaults filled in.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Rules {
    pub stabilization_window_seconds: Option<i32>,
    pub select_policy: SelectPolicy,
    pub policies: Vec<Policy>,
    pub tolerance: Option<f64>,
}

const DEFAULT_PERIOD: i32 = 15;

impl Rules {
    pub(super) fn scale_up(rules: Option<&HPAScalingRules>) -> Self {
        let pods = Policy {
            policy_type: PolicyType::Pods,
            value: 4,
            period_seconds: DEFAULT_PERIOD,
        };
        let percent = Policy {
            policy_type: PolicyType::Percent,
            value: 100,
            period_seconds: DEFAULT_PERIOD,
        };
        Self::with_defaults(rules, Some(0), vec![pods, percent])
    }

    pub(super) fn scale_down(rules: Option<&HPAScalingRules>) -> Self {
        let percent = Policy {
            policy_type: PolicyType::Percent,
            value: 100,
            period_seconds: DEFAULT_PERIOD,
        };
        Self::with_defaults(rules, None, vec![percent])
    }

    fn with_defaults(
        rules: Option<&HPAScalingRules>,
        window: Option<i32>,
        policies: Vec<Policy>,
    ) -> Self {
        let mut defaulted = Self {
            stabilization_window_seconds: window,
            select_policy: SelectPolicy::Max,
            policies,
            tolerance: None,
        };
        let Some(rules) = rules else { return defaulted };
        match rules.select_policy.as_deref() {
            Some("Min") => defaulted.select_policy = SelectPolicy::Min,
            Some("Disabled") => defaulted.select_policy = SelectPolicy::Disabled,
            _ => {}
        }
        if let Some(window) = rules.stabilization_window_seconds {
            defaulted.stabilization_window_seconds = Some(window);
        }
        if let Some(policies) = &rules.policies {
            defaulted.policies = policies
                .iter()
                .map(|policy| Policy {
                    policy_type: if policy.type_ == "Percent" {
                        PolicyType::Percent
                    } else {
                        PolicyType::Pods
                    },
                    value: policy.value,
                    period_seconds: policy.period_seconds,
                })
                .collect();
        }
        defaulted.tolerance = rules
            .tolerance
            .as_ref()
            .and_then(|tolerance| tolerance.0.parse::<Quantity>().ok())
            .map(|tolerance| tolerance.as_approximate_f64());
        defaulted
    }

    fn longest_period(&self) -> i32 {
        self.policies
            .iter()
            .map(|policy| policy.period_seconds)
            .max()
            .unwrap_or(0)
            .max(0)
    }
}

/// A replica count with the reason it is what it is, for the `ScalingLimited` condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Normalized {
    pub replicas: i32,
    pub reason: &'static str,
    pub message: &'static str,
}

const WITHIN_RANGE: (&str, &str) = (
    "DesiredWithinRange",
    "the desired count is within the acceptable range",
);
const TOO_FEW: (&str, &str) = (
    "TooFewReplicas",
    "the desired replica count is less than the minimum replica count",
);
const TOO_MANY: (&str, &str) = (
    "TooManyReplicas",
    "the desired replica count is more than the maximum replica count",
);
const SCALE_UP_LIMIT: (&str, &str) = (
    "ScaleUpLimit",
    "the desired replica count is increasing faster than the maximum scale rate",
);
const SCALE_DOWN_LIMIT: (&str, &str) = (
    "ScaleDownLimit",
    "the desired replica count is decreasing faster than the maximum scale rate",
);

fn normalized(replicas: i32, (reason, message): (&'static str, &'static str)) -> Normalized {
    Normalized {
        replicas,
        reason,
        message,
    }
}

/// Twice the current count, and at least four: how far one step goes up without a
/// behavior in the spec.
pub(super) fn scale_up_limit(current_replicas: i32) -> i32 {
    ceil_to_i32((2.0 * f64::from(current_replicas)).max(4.0))
}

/// The bounds of a spec without a behavior.
pub(super) fn convert_desired_replicas(
    current_replicas: i32,
    desired_replicas: i32,
    min_replicas: i32,
    max_replicas: i32,
) -> Normalized {
    let limit = scale_up_limit(current_replicas);
    let (maximum, limiting) = if max_replicas > limit {
        (limit, SCALE_UP_LIMIT)
    } else {
        (max_replicas, TOO_MANY)
    };
    if desired_replicas < min_replicas {
        normalized(min_replicas, TOO_FEW)
    } else if desired_replicas > maximum {
        normalized(maximum, limiting)
    } else {
        normalized(desired_replicas, WITHIN_RANGE)
    }
}

fn seconds_before(now: Timestamp, seconds: i32) -> Timestamp {
    now.checked_sub(SignedDuration::from_secs(i64::from(seconds)))
        .unwrap_or(Timestamp::MIN)
}

pub(super) fn replicas_change_per_period(
    period_seconds: i32,
    events: &[ScaleEvent],
    now: Timestamp,
) -> i32 {
    let cutoff = seconds_before(now, period_seconds);
    events
        .iter()
        .filter(|event| event.at > cutoff)
        .map(|event| event.change)
        .sum()
}

/// What a behavior's rules are applied to.
pub(super) struct Proposal<'a> {
    pub scale_up: &'a Rules,
    pub scale_down: &'a Rules,
    pub min_replicas: i32,
    pub max_replicas: i32,
    pub current_replicas: i32,
    pub desired_replicas: i32,
}

/// What the controller remembers of one autoscaler between syncs.
#[derive(Debug, Default)]
pub(super) struct History {
    pub recommendations: Vec<Recommendation>,
    pub scale_up_events: Vec<ScaleEvent>,
    pub scale_down_events: Vec<ScaleEvent>,
}

impl History {
    pub(super) fn record_initial(&mut self, current_replicas: i32, now: Timestamp) {
        if self.recommendations.is_empty() {
            self.recommendations.push(Recommendation {
                replicas: current_replicas,
                at: now,
            });
        }
    }

    fn record(&mut self, replace: Option<usize>, replicas: i32, now: Timestamp) {
        let recommendation = Recommendation { replicas, at: now };
        match replace.and_then(|index| self.recommendations.get_mut(index)) {
            Some(old) => *old = recommendation,
            None => self.recommendations.push(recommendation),
        }
    }

    /// The highest recommendation of the last `window_seconds`, this one included.
    pub(super) fn stabilize(
        &mut self,
        desired_replicas: i32,
        now: Timestamp,
        window_seconds: i32,
    ) -> i32 {
        let cutoff = seconds_before(now, window_seconds);
        let mut highest = desired_replicas;
        let mut old = None;
        for (index, recommendation) in self.recommendations.iter().enumerate() {
            if recommendation.at < cutoff {
                old = Some(index);
            } else if recommendation.replicas > highest {
                highest = recommendation.replicas;
            }
        }
        self.record(old, desired_replicas, now);
        highest
    }

    /// The current count moved no further than the lowest recommendation of the scale-up
    /// window and the highest of the scale-down window allow.
    pub(super) fn stabilize_with_behaviors(
        &mut self,
        proposal: &Proposal<'_>,
        now: Timestamp,
    ) -> Normalized {
        let window = |rules: &Rules| rules.stabilization_window_seconds.unwrap_or(0);
        let up_cutoff = seconds_before(now, window(proposal.scale_up));
        let down_cutoff = seconds_before(now, window(proposal.scale_down));
        let mut up = proposal.desired_replicas;
        let mut down = proposal.desired_replicas;
        let mut old = None;
        for (index, recommendation) in self.recommendations.iter().enumerate() {
            if recommendation.at > up_cutoff {
                up = up.min(recommendation.replicas);
            }
            if recommendation.at > down_cutoff {
                down = down.max(recommendation.replicas);
            }
            if recommendation.at < up_cutoff && recommendation.at < down_cutoff {
                old = Some(index);
            }
        }
        let mut replicas = proposal.current_replicas;
        if replicas < up {
            replicas = up;
        }
        if replicas > down {
            replicas = down;
        }
        self.record(old, proposal.desired_replicas, now);
        if proposal.desired_replicas >= proposal.current_replicas {
            Normalized {
                replicas,
                reason: "ScaleUpStabilized",
                message: "recent recommendations were lower than current one, applying the lowest recent recommendation",
            }
        } else {
            Normalized {
                replicas,
                reason: "ScaleDownStabilized",
                message: "recent recommendations were higher than current one, applying the highest recent recommendation",
            }
        }
    }

    /// The bounds of the spec and of the rate its behavior allows.
    pub(super) fn convert_with_behavior_rate(
        &self,
        proposal: &Proposal<'_>,
        now: Timestamp,
    ) -> Normalized {
        let current = proposal.current_replicas;
        let desired = proposal.desired_replicas;
        if desired > current {
            let limit = self.limit_up(current, proposal.scale_up, now).max(current);
            let (maximum, limiting) = if proposal.max_replicas > limit {
                (limit, SCALE_UP_LIMIT)
            } else {
                (proposal.max_replicas, TOO_MANY)
            };
            if desired > maximum {
                return normalized(maximum, limiting);
            }
        } else if desired < current {
            let limit = self
                .limit_down(current, proposal.scale_down, now)
                .min(current);
            let (minimum, limiting) = if proposal.min_replicas < limit {
                (limit, SCALE_DOWN_LIMIT)
            } else {
                (proposal.min_replicas, TOO_FEW)
            };
            if desired < minimum {
                return normalized(minimum, limiting);
            }
        }
        normalized(desired, WITHIN_RANGE)
    }

    fn period_start(&self, current_replicas: i32, period_seconds: i32, now: Timestamp) -> i32 {
        let added = replicas_change_per_period(period_seconds, &self.scale_up_events, now);
        let removed = replicas_change_per_period(period_seconds, &self.scale_down_events, now);
        current_replicas.wrapping_sub(added).wrapping_add(removed)
    }

    /// The most replicas the scale-up rules allow now.
    pub(super) fn limit_up(&self, current_replicas: i32, rules: &Rules, now: Timestamp) -> i32 {
        let (mut result, lowest) = match rules.select_policy {
            SelectPolicy::Disabled => return current_replicas,
            SelectPolicy::Min => (i32::MAX, true),
            SelectPolicy::Max => (i32::MIN, false),
        };
        for policy in &rules.policies {
            let start = self.period_start(current_replicas, policy.period_seconds, now);
            let proposed = match policy.policy_type {
                PolicyType::Pods => start.wrapping_add(policy.value),
                // Rounded up, or a small target would never grow.
                PolicyType::Percent => {
                    ceil_to_i32(f64::from(start) * (1.0 + f64::from(policy.value) / 100.0))
                }
            };
            result = if lowest {
                result.min(proposed)
            } else {
                result.max(proposed)
            };
        }
        result
    }

    /// The fewest replicas the scale-down rules allow now.
    pub(super) fn limit_down(&self, current_replicas: i32, rules: &Rules, now: Timestamp) -> i32 {
        let (mut result, highest) = match rules.select_policy {
            SelectPolicy::Disabled => return current_replicas,
            SelectPolicy::Min => (i32::MIN, true),
            SelectPolicy::Max => (i32::MAX, false),
        };
        for policy in &rules.policies {
            let start = self.period_start(current_replicas, policy.period_seconds, now);
            let proposed = match policy.policy_type {
                PolicyType::Pods => start.wrapping_sub(policy.value),
                PolicyType::Percent => {
                    (f64::from(start) * (1.0 - f64::from(policy.value) / 100.0)) as i32
                }
            };
            result = if highest {
                result.max(proposed)
            } else {
                result.min(proposed)
            };
        }
        result
    }

    /// Remembers a change of scale for the rate limits, in the slot of an event no policy
    /// looks back to any more if there is one.
    pub(super) fn store_scale_event(
        &mut self,
        scale_up: &Rules,
        scale_down: &Rules,
        previous_replicas: i32,
        new_replicas: i32,
        now: Timestamp,
    ) {
        let (events, rules, change) = if new_replicas > previous_replicas {
            (
                &mut self.scale_up_events,
                scale_up,
                new_replicas - previous_replicas,
            )
        } else {
            (
                &mut self.scale_down_events,
                scale_down,
                previous_replicas - new_replicas,
            )
        };
        let cutoff = seconds_before(now, rules.longest_period());
        let mut old = None;
        for (index, event) in events.iter_mut().enumerate() {
            if event.at < cutoff {
                event.outdated = true;
            }
            if event.outdated {
                old = Some(index);
            }
        }
        let event = ScaleEvent {
            change,
            at: now,
            outdated: false,
        };
        match old.and_then(|index| events.get_mut(index)) {
            Some(slot) => *slot = event,
            None => events.push(event),
        }
    }
}
