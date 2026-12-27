//! The health drivers report for their devices. A report is believed for as long as the
//! driver said it holds; after that the device's health is unknown again.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use crate::{Clock, sys};

/// The agent's own file, in its root, in a format the kubelet does not know.
pub(super) const FILE: &str = "dra-health.json";
const DEFAULT_TIMEOUT_SECONDS: i64 = 30;
/// Devices kept per driver; reports of further new devices are ignored.
const MAX_DEVICES_PER_DRIVER: usize = 16384;
/// Bytes of a health message that are kept.
const MAX_MESSAGE: usize = 1024;

pub(super) const HEALTHY: &str = "Healthy";
pub(super) const UNHEALTHY: &str = "Unhealthy";
pub(super) const UNKNOWN: &str = "Unknown";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DeviceHealth {
    pub pool: String,
    pub device: String,
    pub health: String,
    pub last_updated_nanos: i64,
    /// Seconds the report holds; zero stands for the default.
    pub timeout_seconds: i64,
    pub message: String,
}

impl DeviceHealth {
    fn unknown(pool: &str, device: &str) -> Self {
        Self {
            pool: pool.to_owned(),
            device: device.to_owned(),
            health: UNKNOWN.to_owned(),
            last_updated_nanos: 0,
            timeout_seconds: 0,
            message: String::new(),
        }
    }

    fn expired(&self, now_nanos: i64) -> bool {
        let timeout = if self.timeout_seconds > 0 {
            self.timeout_seconds
        } else {
            DEFAULT_TIMEOUT_SECONDS
        };
        now_nanos.saturating_sub(self.last_updated_nanos) > timeout.saturating_mul(1_000_000_000)
    }
}

pub(super) fn truncate_message(message: &str) -> String {
    if message.len() <= MAX_MESSAGE {
        return message.to_owned();
    }
    let mut end = MAX_MESSAGE - 3;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &message[..end])
}

type Drivers = HashMap<String, HashMap<String, DeviceHealth>>;

pub(super) struct HealthCache {
    file: PathBuf,
    clock: Clock,
    drivers: Mutex<Drivers>,
}

fn key(pool: &str, device: &str) -> String {
    format!("{pool}/{device}")
}

impl HealthCache {
    /// The cache as its file left it; empty when the file is missing or unreadable.
    pub(super) fn load(file: PathBuf, clock: Clock) -> Self {
        let drivers = match std::fs::read(&file) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                tracing::warn!(%error, "unreadable device health state, starting empty");
                Drivers::new()
            }),
            Err(_) => Drivers::new(),
        };
        Self {
            file,
            clock,
            drivers: Mutex::new(drivers),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Drivers> {
        self.drivers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, drivers: &Drivers) {
        let saved = serde_json::to_vec(drivers)
            .map_err(std::io::Error::from)
            .and_then(|bytes| sys::replace_file(&self.file, &bytes));
        if let Err(error) = saved {
            tracing::warn!(%error, "saving device health failed; a restart may lose it");
        }
    }

    pub(super) fn get(&self, driver: &str, pool: &str, device: &str) -> DeviceHealth {
        let now = self.clock.unix_nanos();
        self.lock()
            .get(driver)
            .and_then(|devices| devices.get(&key(pool, device)))
            .filter(|health| !health.expired(now))
            .cloned()
            .unwrap_or_else(|| DeviceHealth::unknown(pool, device))
    }

    /// Takes a driver's report and returns the devices whose health changed with it,
    /// including those the driver stopped reporting for longer than they hold.
    pub(super) fn update(&self, driver: &str, reported: Vec<DeviceHealth>) -> Vec<DeviceHealth> {
        let now = self.clock.unix_nanos();
        let mut drivers = self.lock();
        let devices = drivers.entry(driver.to_owned()).or_default();
        let mut changed = Vec::new();
        let mut seen = HashSet::new();
        let mut ignored = 0_usize;
        for mut device in reported {
            device.last_updated_nanos = now;
            let key = key(&device.pool, &device.device);
            seen.insert(key.clone());
            let existing = devices.get(&key);
            if existing.is_none() && devices.len() >= MAX_DEVICES_PER_DRIVER {
                ignored += 1;
                continue;
            }
            let same = existing.is_some_and(|old| {
                old.health == device.health
                    && old.message == device.message
                    && old.timeout_seconds == device.timeout_seconds
            });
            if !same {
                changed.push(device.clone());
            }
            devices.insert(key, device);
        }
        if ignored > 0 {
            tracing::warn!(
                driver,
                ignored,
                limit = MAX_DEVICES_PER_DRIVER,
                "health report names more devices than are kept per driver"
            );
        }
        let before = devices.len();
        devices.retain(|key, device| {
            if seen.contains(key) || !device.expired(now) {
                return true;
            }
            if device.health != UNKNOWN {
                let mut lost = DeviceHealth::unknown(&device.pool, &device.device);
                lost.last_updated_nanos = now;
                changed.push(lost);
            }
            false
        });
        if !changed.is_empty() || devices.len() != before {
            self.save(&drivers);
        }
        changed
    }

    pub(super) fn clear_driver(&self, driver: &str) {
        let mut drivers = self.lock();
        if drivers.remove(driver).is_some() {
            self.save(&drivers);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn cache(name: &str) -> (HealthCache, PathBuf) {
        let file =
            std::env::temp_dir().join(format!("v8s-dra-health-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        (
            HealthCache::load(file.clone(), Clock::starting_at(1_700_000_000)),
            file,
        )
    }

    fn report(device: &str, health: &str, timeout_seconds: i64, message: &str) -> DeviceHealth {
        DeviceHealth {
            pool: "pool".to_owned(),
            device: device.to_owned(),
            health: health.to_owned(),
            last_updated_nanos: 0,
            timeout_seconds,
            message: message.to_owned(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_report_holds_until_its_timeout() {
        let (cache, file) = cache("timeout");
        assert_eq!(cache.get("driver", "pool", "dev-1").health, UNKNOWN);
        cache.update(
            "driver",
            vec![
                report("dev-1", HEALTHY, 0, ""),
                report("dev-2", UNHEALTHY, 60, "broken"),
            ],
        );
        assert_eq!(cache.get("driver", "pool", "dev-1").health, HEALTHY);
        assert_eq!(cache.get("other", "pool", "dev-1").health, UNKNOWN);
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(cache.get("driver", "pool", "dev-1").health, UNKNOWN);
        let slow = cache.get("driver", "pool", "dev-2");
        assert_eq!(
            (slow.health.as_str(), slow.message.as_str()),
            (UNHEALTHY, "broken")
        );
        tokio::time::advance(Duration::from_secs(30)).await;
        let slow = cache.get("driver", "pool", "dev-2");
        assert_eq!((slow.health.as_str(), slow.message.as_str()), (UNKNOWN, ""));
        let _ = std::fs::remove_file(file);
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_names_what_changed() {
        let (cache, file) = cache("changed");
        let names = |changed: Vec<DeviceHealth>| -> Vec<(String, String)> {
            let mut names: Vec<_> = changed.into_iter().map(|d| (d.device, d.health)).collect();
            names.sort();
            names
        };
        let own = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(d, h)| ((*d).to_owned(), (*h).to_owned()))
                .collect()
        };
        let first = cache.update(
            "driver",
            vec![
                report("dev-1", HEALTHY, 30, ""),
                report("dev-2", HEALTHY, 30, ""),
            ],
        );
        assert_eq!(names(first), own(&[("dev-1", HEALTHY), ("dev-2", HEALTHY)]));
        let same = cache.update(
            "driver",
            vec![
                report("dev-1", HEALTHY, 30, ""),
                report("dev-2", HEALTHY, 30, ""),
            ],
        );
        assert!(same.is_empty());
        let worse = cache.update(
            "driver",
            vec![
                report("dev-1", UNHEALTHY, 30, ""),
                report("dev-2", HEALTHY, 30, "warm"),
            ],
        );
        assert_eq!(
            names(worse),
            own(&[("dev-1", UNHEALTHY), ("dev-2", HEALTHY)])
        );

        // A device the driver stops naming stays as it was until its report expires.
        let silent = cache.update("driver", vec![report("dev-1", UNHEALTHY, 30, "")]);
        assert!(silent.is_empty());
        tokio::time::advance(Duration::from_secs(31)).await;
        let stale = cache.update("driver", vec![report("dev-1", UNHEALTHY, 30, "")]);
        assert_eq!(names(stale), own(&[("dev-2", UNKNOWN)]));
        assert_eq!(cache.lock()["driver"].len(), 1);
        let _ = std::fs::remove_file(file);
    }

    #[tokio::test(start_paused = true)]
    async fn the_cache_survives_a_restart_and_forgets_a_cleared_driver() {
        let (cache, file) = cache("restart");
        cache.update("driver", vec![report("dev-1", HEALTHY, 30, "")]);
        let restarted = HealthCache::load(file.clone(), Clock::starting_at(1_700_000_010));
        assert_eq!(restarted.get("driver", "pool", "dev-1").health, HEALTHY);
        restarted.clear_driver("driver");
        assert_eq!(restarted.get("driver", "pool", "dev-1").health, UNKNOWN);
        let again = HealthCache::load(file.clone(), Clock::starting_at(1_700_000_010));
        assert!(again.lock().is_empty());

        std::fs::write(&file, b"{not json").unwrap();
        let corrupt = HealthCache::load(file.clone(), Clock::starting_at(1_700_000_010));
        assert!(corrupt.lock().is_empty());
        let _ = std::fs::remove_file(file);
    }

    #[tokio::test(start_paused = true)]
    async fn new_devices_beyond_the_bound_are_ignored() {
        let (cache, file) = cache("bound");
        let many: Vec<_> = (0..MAX_DEVICES_PER_DRIVER + 10)
            .map(|index| report(&format!("dev-{index}"), HEALTHY, 30, ""))
            .collect();
        let changed = cache.update("driver", many);
        assert_eq!(changed.len(), MAX_DEVICES_PER_DRIVER);
        assert_eq!(cache.lock()["driver"].len(), MAX_DEVICES_PER_DRIVER);
        let _ = std::fs::remove_file(file);
    }

    #[test]
    fn long_messages_are_cut() {
        assert_eq!(truncate_message(""), "");
        assert_eq!(truncate_message("short"), "short");
        let exact = "a".repeat(MAX_MESSAGE);
        assert_eq!(truncate_message(&exact), exact);
        let cut = truncate_message(&"a".repeat(MAX_MESSAGE + 1));
        assert_eq!(cut.len(), MAX_MESSAGE);
        assert!(cut.ends_with("..."));
        let wide = truncate_message(&"é".repeat(MAX_MESSAGE));
        assert!(wide.len() <= MAX_MESSAGE && wide.ends_with("..."));
    }
}
