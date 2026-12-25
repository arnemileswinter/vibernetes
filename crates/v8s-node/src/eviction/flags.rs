//! The kubelet's `--eviction-*` flags.

use std::collections::BTreeMap;
use std::time::Duration;

use v8s_api::quantity::Quantity;

use super::threshold::{Amount, EvictionConfig, Signal, Threshold};
use crate::pod::credential_provider::parse_duration;

/// A threshold per signal; `None` for one that was switched off with `0%` or `100%`.
type Thresholds = BTreeMap<Signal, Option<Amount>>;

/// What the flags say; what they do not say is as in [`EvictionConfig::default`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EvictionFlags {
    /// Given at all, it replaces every default threshold.
    hard: Option<Thresholds>,
    soft: Thresholds,
    soft_grace_periods: BTreeMap<Signal, Duration>,
    /// Given at all, it replaces every default reclaim.
    minimum_reclaim: Option<BTreeMap<Signal, Amount>>,
    pressure_transition_period: Option<Duration>,
    max_pod_grace_period_seconds: Option<i64>,
}

fn pairs(text: &str, separator: char) -> impl Iterator<Item = Result<(Signal, &str), String>> {
    text.split(',')
        .filter(|pair| !pair.is_empty())
        .map(move |pair| {
            let (signal, value) = pair.split_once(separator).ok_or_else(|| {
                format!("malformed pair, expect string{separator}string, got {pair:?}")
            })?;
            let signal = signal.trim();
            let signal = Signal::named(signal)
                .ok_or_else(|| format!("unsupported eviction signal {signal}"))?;
            Ok((signal, value.trim()))
        })
}

fn percentage(signal: Signal, text: &str, digits: &str) -> Result<Amount, String> {
    let share = digits
        .chars()
        .all(|c| c.is_ascii_digit() || c == '.')
        .then(|| digits.parse::<Quantity>().ok())
        .flatten()
        .and_then(|percent| u32::try_from(percent.milli_value() / 10).ok())
        .ok_or_else(|| {
            format!(
                "invalid eviction percentage for {}: {text}",
                signal.as_str()
            )
        })?;
    Ok(Amount::BasisPoints(share))
}

fn threshold(signal: Signal, text: &str) -> Result<Option<Amount>, String> {
    if let Some(digits) = text.strip_suffix('%') {
        if matches!(digits, "0" | "100") {
            return Ok(None);
        }
        let share = percentage(signal, text, digits)?;
        if share.of(10_000) > 10_000 {
            return Err(format!(
                "eviction percentage threshold {} must be <= 100%: {text}",
                signal.as_str()
            ));
        }
        return Ok(Some(share));
    }
    let quantity: Quantity = text.parse().map_err(|error| format!("{text:?}: {error}"))?;
    match u64::try_from(quantity.value()) {
        Ok(value) if value > 0 => Ok(Some(Amount::Absolute(value))),
        _ => Err(format!(
            "eviction threshold {} must be positive: {text}",
            signal.as_str()
        )),
    }
}

fn reclaim(signal: Signal, text: &str) -> Result<Amount, String> {
    if let Some(digits) = text.strip_suffix('%') {
        return match percentage(signal, text, digits)? {
            Amount::BasisPoints(0) => Err(format!(
                "eviction percentage minimum reclaim {} must be positive: {text}",
                signal.as_str()
            )),
            share => Ok(share),
        };
    }
    let quantity: Quantity = text.parse().map_err(|error| format!("{text:?}: {error}"))?;
    u64::try_from(quantity.value())
        .map(Amount::Absolute)
        .map_err(|_| {
            format!(
                "negative eviction minimum reclaim specified for {}",
                signal.as_str()
            )
        })
}

fn duration(text: &str) -> Result<Duration, String> {
    parse_duration(text).ok_or_else(|| format!("invalid duration {text:?}"))
}

impl EvictionFlags {
    /// Takes one of the flags named `eviction-*`, without its dashes.
    pub(crate) fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        match name {
            "eviction-hard" => {
                let hard = self.hard.get_or_insert_default();
                for pair in pairs(value, '<') {
                    let (signal, value) = pair?;
                    hard.insert(signal, threshold(signal, value)?);
                }
            }
            "eviction-soft" => {
                for pair in pairs(value, '<') {
                    let (signal, value) = pair?;
                    self.soft.insert(signal, threshold(signal, value)?);
                }
            }
            "eviction-soft-grace-period" => {
                for pair in pairs(value, '=') {
                    let (signal, value) = pair?;
                    self.soft_grace_periods.insert(signal, duration(value)?);
                }
            }
            "eviction-minimum-reclaim" => {
                let minimum = self.minimum_reclaim.get_or_insert_default();
                for pair in pairs(value, '=') {
                    let (signal, value) = pair?;
                    minimum.insert(signal, reclaim(signal, value)?);
                }
            }
            "eviction-pressure-transition-period" => {
                self.pressure_transition_period = Some(duration(value)?);
            }
            "eviction-max-pod-grace-period" => {
                let seconds: i32 = value
                    .parse()
                    .map_err(|error| format!("{value:?}: {error}"))?;
                self.max_pod_grace_period_seconds = Some(seconds.into());
            }
            _ => return Err(format!("{name} is no eviction flag")),
        }
        Ok(())
    }

    /// # Errors
    /// For a soft threshold without a grace period.
    pub(crate) fn config(&self) -> Result<EvictionConfig, String> {
        let defaults = EvictionConfig::default();
        let minimum_reclaim = match &self.minimum_reclaim {
            Some(given) => given.clone(),
            None => defaults
                .thresholds
                .iter()
                .filter_map(|t| Some((t.signal, t.min_reclaim?)))
                .collect(),
        };
        let mut thresholds = match &self.hard {
            Some(given) => given
                .iter()
                .filter_map(|(signal, value)| Some(Threshold::hard(*signal, (*value)?)))
                .collect(),
            None => defaults.thresholds,
        };
        for (signal, value) in &self.soft {
            let Some(value) = *value else { continue };
            let grace_period = *self.soft_grace_periods.get(signal).ok_or_else(|| {
                format!(
                    "grace period must be specified for the soft eviction threshold {}: give \
                     --eviction-soft-grace-period",
                    signal.as_str()
                )
            })?;
            thresholds.push(Threshold {
                grace_period,
                ..Threshold::hard(*signal, value)
            });
        }
        for threshold in &mut thresholds {
            threshold.min_reclaim = minimum_reclaim.get(&threshold.signal).copied();
        }
        Ok(EvictionConfig {
            thresholds,
            pressure_transition_period: self
                .pressure_transition_period
                .unwrap_or(defaults.pressure_transition_period),
            max_pod_grace_period_seconds: self
                .max_pod_grace_period_seconds
                .unwrap_or(defaults.max_pod_grace_period_seconds),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(flags: &[(&str, &str)]) -> Result<EvictionConfig, String> {
        let mut read = EvictionFlags::default();
        for (name, value) in flags {
            read.set(name, value)?;
        }
        read.config()
    }

    #[test]
    fn without_flags_the_defaults_hold() {
        assert_eq!(read(&[]), Ok(EvictionConfig::default()));
    }

    #[test]
    fn hard_thresholds_replace_the_defaults() {
        let config = read(&[
            (
                "eviction-hard",
                "memory.available<1Gi,nodefs.available<7.5%",
            ),
            ("eviction-hard", "imagefs.inodesFree<0%"),
        ])
        .unwrap();
        assert_eq!(
            config.thresholds,
            [
                Threshold::hard(Signal::MemoryAvailable, Amount::Absolute(1 << 30)),
                Threshold {
                    min_reclaim: Some(Amount::percent(10)),
                    ..Threshold::hard(Signal::NodeFsAvailable, Amount::BasisPoints(750))
                },
            ]
        );
        let none = read(&[("eviction-hard", "")]).unwrap();
        assert!(none.thresholds.is_empty());
    }

    #[test]
    fn a_soft_threshold_needs_its_grace_period() {
        let soft = ("eviction-soft", "memory.available<1.5Gi");
        let error = read(&[soft]).unwrap_err();
        assert!(error.starts_with(
            "grace period must be specified for the soft eviction threshold memory.available"
        ));
        let config = read(&[
            soft,
            ("eviction-soft-grace-period", "memory.available=1m30s"),
            (
                "eviction-minimum-reclaim",
                "memory.available=0,nodefs.available=2Gi",
            ),
            ("eviction-max-pod-grace-period", "-1"),
            ("eviction-pressure-transition-period", "30s"),
        ])
        .unwrap();
        let soft = config.thresholds.last().unwrap();
        assert_eq!(soft.grace_period, Duration::from_secs(90));
        assert_eq!(soft.value, Amount::Absolute(3 << 29));
        assert_eq!(soft.min_reclaim, Some(Amount::Absolute(0)));
        let nodefs = config.thresholds.iter();
        let nodefs = nodefs
            .filter(|t| t.signal == Signal::NodeFsAvailable)
            .map(|t| t.min_reclaim);
        assert_eq!(
            nodefs.collect::<Vec<_>>(),
            [Some(Amount::Absolute(2 << 30))]
        );
        assert_eq!(config.max_pod_grace_period_seconds, -1);
        assert_eq!(config.pressure_transition_period, Duration::from_secs(30));
    }

    #[test]
    fn mistakes_are_refused() {
        for (name, value) in [
            ("eviction-hard", "memory.free<1Gi"),
            ("eviction-hard", "memory.available=1Gi"),
            ("eviction-hard", "memory.available<0"),
            ("eviction-hard", "memory.available<-1Gi"),
            ("eviction-hard", "memory.available<101%"),
            ("eviction-hard", "memory.available<x%"),
            ("eviction-soft-grace-period", "memory.available=soon"),
            ("eviction-minimum-reclaim", "memory.available=0%"),
            ("eviction-minimum-reclaim", "memory.available=-1"),
            ("eviction-max-pod-grace-period", "1m"),
        ] {
            assert!(read(&[(name, value)]).is_err(), "--{name}={value}");
        }
    }
}
