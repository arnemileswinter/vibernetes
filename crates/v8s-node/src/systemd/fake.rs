//! A systemd in memory that keeps the cgroup directories of slices below a root the way
//! the real one does.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use v8s_api::client::BoxFuture;

use super::{Property, ServiceManager, SystemdError, Value};

#[derive(Default)]
struct State {
    /// The numbers set on each unit, by property.
    units: BTreeMap<String, BTreeMap<String, u64>>,
    refusing: bool,
    silent: bool,
    calls: Vec<String>,
}

pub(crate) struct FakeSystemd {
    root: PathBuf,
    state: Mutex<State>,
}

/// Where systemd puts the slice `name`: below one slice per dash-separated prefix.
fn slice_path(root: &Path, name: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    for (end, _) in name.match_indices('-') {
        path.push(format!("{}.slice", &name[..end]));
    }
    path.join(name)
}

impl State {
    fn failure(&self) -> Option<SystemdError> {
        if self.silent {
            return Some(SystemdError::NoAnswer);
        }
        self.refusing.then(|| refused("ShuttingDown"))
    }
}

fn refused(name: &str) -> SystemdError {
    SystemdError::Refused {
        name: format!("org.freedesktop.systemd1.{name}"),
        message: name.to_owned(),
    }
}

impl FakeSystemd {
    pub(crate) fn new(root: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            root,
            state: Mutex::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on every call is refused, or none.
    pub(crate) fn refuse(&self, refusing: bool) {
        self.state().refusing = refusing;
    }

    /// From now on no call is answered, or every one.
    pub(crate) fn silence(&self, silent: bool) {
        self.state().silent = silent;
    }

    /// `<method> <unit>` of every call so far.
    pub(crate) fn calls(&self) -> Vec<String> {
        self.state().calls.clone()
    }

    /// Writes every value of every slice anew, as systemd does when it reloads: what it
    /// was not told of is reset.
    pub(crate) fn reload(&self) {
        for (unit, numbers) in &self.state().units {
            self.realize(unit, numbers);
        }
    }

    fn realize(&self, unit: &str, numbers: &BTreeMap<String, u64>) {
        let dir = slice_path(&self.root, unit);
        std::fs::create_dir_all(&dir).unwrap();
        let limit = |name: &str| match numbers.get(name) {
            None | Some(&u64::MAX) => "max".to_owned(),
            Some(number) => number.to_string(),
        };
        let period = numbers.get("CPUQuotaPeriodUSec").copied();
        let period = period.unwrap_or(100_000);
        let quota = match numbers.get("CPUQuotaPerSecUSec") {
            None | Some(&u64::MAX) => "max".to_owned(),
            Some(per_second) => (per_second * period / 1_000_000).to_string(),
        };
        let weight = numbers.get("CPUWeight").copied().unwrap_or(100);
        for (file, value) in [
            ("memory.max", limit("MemoryMax")),
            ("memory.swap.max", limit("MemorySwapMax")),
            ("pids.max", limit("TasksMax")),
            ("cpu.max", format!("{quota} {period}")),
            ("cpu.weight", weight.to_string()),
        ] {
            std::fs::write(dir.join(file), value).unwrap();
        }
    }

    fn set(
        &self,
        method: &str,
        unit: &str,
        properties: &[Property<'_>],
    ) -> Result<(), SystemdError> {
        let mut state = self.state();
        state.calls.push(format!("{method} {unit}"));
        if let Some(failure) = state.failure() {
            return Err(failure);
        }
        let start = method == "StartTransientUnit";
        if start && state.units.contains_key(unit) {
            return Err(refused("UnitExists"));
        }
        assert!(start || state.units.contains_key(unit), "no unit {unit}");
        let numbers = state.units.entry(unit.to_owned()).or_default();
        for (name, value) in properties {
            if let Value::Number(number) = value {
                numbers.insert((*name).to_owned(), *number);
            }
        }
        self.realize(unit, numbers);
        Ok(())
    }
}

impl ServiceManager for FakeSystemd {
    fn start_transient_unit<'a>(
        &'a self,
        unit: &'a str,
        properties: &'a [Property<'a>],
    ) -> BoxFuture<'a, Result<(), SystemdError>> {
        Box::pin(async move { self.set("StartTransientUnit", unit, properties) })
    }

    fn set_unit_properties<'a>(
        &'a self,
        unit: &'a str,
        properties: &'a [Property<'a>],
    ) -> BoxFuture<'a, Result<(), SystemdError>> {
        Box::pin(async move { self.set("SetUnitProperties", unit, properties) })
    }

    fn stop_unit<'a>(&'a self, unit: &'a str) -> BoxFuture<'a, Result<(), SystemdError>> {
        Box::pin(async move {
            let mut state = self.state();
            state.calls.push(format!("StopUnit {unit}"));
            if let Some(failure) = state.failure() {
                return Err(failure);
            }
            let dir = slice_path(&self.root, unit);
            // A slice the runtime made on its own is a unit as well.
            if state.units.remove(unit).is_none() && !dir.exists() {
                return Err(refused("NoSuchUnit"));
            }
            let _ = std::fs::remove_dir_all(dir);
            Ok(())
        })
    }
}
