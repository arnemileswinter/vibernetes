//! The systemd slices the pods run in, one per pod below one per QoS class below
//! `kubepods.slice`: made with their limits, kept at them, and stopped when the pod is
//! gone. The limits are properties of the units, because systemd writes the cgroup files
//! of its units anew whenever it reloads, and enables only the controllers its units use.
//! Huge pages are the exception: systemd knows neither the limits nor the controller and
//! never touches either, so both are written to the cgroup files.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::pod::resources::hugepage_size_name;
use crate::stats::PODS_CGROUP;
use crate::sys;
use crate::systemd::{Property, ServiceManager, Systemd, SystemdError, Value};

pub(crate) const BURSTABLE: &str = "kubepods.slice/kubepods-burstable.slice";
pub(crate) const BEST_EFFORT: &str = "kubepods.slice/kubepods-besteffort.slice";
const POD: &str = "pod";
const SLICE: &str = ".slice";
const ROOT_SLICE: &str = "-.slice";
const HUGETLB: &str = "hugetlb";

/// The value of a limit that is none, to systemd.
pub(crate) const UNLIMITED: u64 = u64::MAX;
/// systemd keeps CPU quotas in whole percents of a CPU: in µs per second, multiples of
/// this.
const QUOTA_STEP: u64 = 10_000;
const MICROS_PER_SECOND: u64 = 1_000_000;
/// The largest base page of a kernel, which rounds memory limits down to whole pages.
const LARGEST_PAGE: u64 = 64 << 10;

/// systemd answers before the cgroup files are written.
const IN_FORCE_WITHIN: Duration = Duration::from_secs(10);
const GONE_WITHIN: Duration = Duration::from_secs(10);
const LONGEST_POLL: Duration = Duration::from_millis(100);

/// What a slice is limited to. What is `None` stays as it is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Limits {
    pub cpu_weight: Option<u64>,
    pub cpu_max: Option<CpuMax>,
    pub memory_max: Option<u64>,
    /// Without effect on a kernel that does not account for swap.
    pub swap_max: Option<u64>,
    pub pids_max: Option<u64>,
    /// Bytes by page size in bytes.
    pub huge_pages: BTreeMap<u64, u64>,
}

/// CPU time in µs per period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CpuMax {
    quota: u64,
    period: u64,
}

impl Limits {
    /// Allows `quota` µs of CPU time in every `period`, rounded up to what systemd keeps.
    pub(crate) fn with_cpu_max(self, quota: u64, period: u64) -> Self {
        let mut cpu_max = CpuMax {
            quota,
            period: period.max(1),
        };
        if quota != UNLIMITED {
            let step = QUOTA_STEP.saturating_mul(cpu_max.period) / MICROS_PER_SECOND;
            cpu_max.quota = quota.div_ceil(step.max(1)).saturating_mul(step.max(1));
        }
        Self {
            cpu_max: Some(cpu_max),
            ..self
        }
    }

    fn properties(&self) -> Vec<Property<'static>> {
        let mut numbers = Vec::new();
        numbers.extend(self.cpu_weight.map(|weight| ("CPUWeight", weight)));
        if let Some(CpuMax { quota, period }) = self.cpu_max {
            let per_second = if quota == UNLIMITED {
                UNLIMITED
            } else {
                quota.saturating_mul(MICROS_PER_SECOND) / period
            };
            numbers.push(("CPUQuotaPeriodUSec", period));
            numbers.push(("CPUQuotaPerSecUSec", per_second));
        }
        numbers.extend(self.memory_max.map(|bytes| ("MemoryMax", bytes)));
        numbers.extend(self.swap_max.map(|bytes| ("MemorySwapMax", bytes)));
        // systemd takes no zero here.
        numbers.extend(self.pids_max.map(|pids| ("TasksMax", pids.max(1))));
        numbers
            .into_iter()
            .map(|(name, number)| (name, Value::Number(number)))
            .collect()
    }

    /// What is wrong with the first limit of systemd's the cgroup at `dir` does not have.
    fn missing_in(&self, dir: &Path) -> Option<String> {
        if !dir.is_dir() {
            return Some("there is no such cgroup".to_owned());
        }
        let read = |file: &str| std::fs::read_to_string(dir.join(file)).ok();
        // Without its file a resource is not limited.
        let number = |found: Option<&str>| found.map_or(Some(UNLIMITED), as_limit);
        let wrong = |file: &str, wanted: u64, found: Option<&str>| {
            let wanted = if wanted == UNLIMITED {
                "max".to_owned()
            } else {
                wanted.to_string()
            };
            Some(match found {
                Some(found) => format!("{file} is {:?} and not {wanted}", found.trim()),
                None => format!("there is no {file} to set to {wanted}"),
            })
        };
        if let Some(weight) = self.cpu_weight {
            let found = read("cpu.weight");
            if number(found.as_deref()) != Some(weight) {
                return wrong("cpu.weight", weight, found.as_deref());
            }
        }
        if let Some(CpuMax { quota, period }) = self.cpu_max {
            let found = read("cpu.max");
            let mut words = found.as_deref().unwrap_or_default().split_whitespace();
            let (found_quota, found_period) = (number(words.next()), words.next());
            let same_period = found_period.and_then(|p| p.parse().ok()) == Some(period);
            if found_quota != Some(quota) || (quota != UNLIMITED && !same_period) {
                return wrong("cpu.max", quota, found.as_deref());
            }
        }
        if let Some(bytes) = self.memory_max {
            let found = read("memory.max");
            if !number(found.as_deref()).is_some_and(|found| is_limit(found, bytes, LARGEST_PAGE)) {
                return wrong("memory.max", bytes, found.as_deref());
            }
        }
        if let Some(bytes) = self.swap_max {
            let found = read("memory.swap.max");
            let accounted = found.is_some() || !dir.join("memory.max").exists();
            if accounted
                && !number(found.as_deref())
                    .is_some_and(|found| is_limit(found, bytes, LARGEST_PAGE))
            {
                return wrong("memory.swap.max", bytes, found.as_deref());
            }
        }
        if let Some(pids) = self.pids_max.map(|pids| pids.max(1)) {
            let found = read("pids.max");
            if number(found.as_deref()) != Some(pids) {
                return wrong("pids.max", pids, found.as_deref());
            }
        }
        None
    }

    /// The files that limit huge pages, each with the size of the pages and the bytes
    /// allowed: for the pages in use, and for those reserved, which old kernels lack.
    fn huge_page_files(&self) -> impl Iterator<Item = ([String; 2], u64, u64)> {
        self.huge_pages.iter().filter_map(|(size, bytes)| {
            let name = hugepage_size_name(*size)?;
            let files = ["max", "rsvd.max"].map(|limit| format!("{HUGETLB}.{name}.{limit}"));
            Some((files, *size, *bytes))
        })
    }
}

/// The number in a cgroup file that holds a limit.
fn as_limit(text: &str) -> Option<u64> {
    match text.trim() {
        "max" => Some(UNLIMITED),
        number => number.parse().ok(),
    }
}

/// Whether the kernel shows `found` for a limit of `wanted` bytes in pages of at most
/// `page` bytes. It takes a limit beyond what it can count for none.
fn is_limit(found: u64, wanted: u64, page: u64) -> bool {
    let countable = i64::MAX.unsigned_abs() - LARGEST_PAGE;
    found == wanted
        || (found < wanted && wanted - found < page)
        || (found == UNLIMITED && wanted > countable)
}

/// Whether a list of controllers names the one for huge pages.
fn lists_hugetlb(controllers: &Path) -> bool {
    std::fs::read_to_string(controllers)
        .is_ok_and(|list| list.split_whitespace().any(|name| name == HUGETLB))
}

/// Writes into a cgroup file. Creating one is refused in other words than its absence.
fn write(file: &Path, value: &str) -> io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(file)?
        .write_all(value.as_bytes())
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SliceError {
    #[error("{} is not the path of a slice of pods", .0.display())]
    NotOfPods(PathBuf),
    #[error(transparent)]
    Systemd(#[from] SystemdError),
    #[error("the limits did not take effect: {0}")]
    NotInForce(String),
    #[error("limiting huge pages with {}: {error}", .file.display())]
    HugePages { file: PathBuf, error: io::Error },
    #[error("killing what still runs in it: {0}")]
    Kill(io::Error),
    #[error("processes still run in it although they were killed")]
    Populated,
    #[error("the cgroup outlasts its slice: {0}")]
    NotRemoved(io::Error),
}

/// The slice of a pod found on the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PodSlice {
    /// The pod's uid as [`spelled`].
    pub uid: String,
    /// Below the root of the cgroup hierarchy.
    pub path: PathBuf,
}

/// A part of a slice's name: `-` separates the parts and becomes `_` within one.
pub(crate) fn spelled(part: &str) -> String {
    part.replace('-', "_")
}

fn is_slice_part(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The unit of the slice at `path`: `kubepods.slice`, or one below it whose name continues
/// the name of the one above. Nothing else is limited or removed here.
fn unit_of(path: &Path) -> Result<&str, SliceError> {
    let mut unit = None;
    let mut above: Option<&str> = None;
    for component in path.components() {
        let name = match component {
            Component::Normal(name) => name.to_str(),
            _ => None,
        };
        let stem = name.and_then(|name| name.strip_suffix(SLICE));
        let continues = stem.is_some_and(|stem| match above {
            None => stem == PODS_CGROUP.trim_end_matches(SLICE),
            Some(above) => stem
                .strip_prefix(above)
                .and_then(|rest| rest.strip_prefix('-'))
                .is_some_and(is_slice_part),
        });
        if !continues {
            return Err(SliceError::NotOfPods(path.to_path_buf()));
        }
        (unit, above) = (name, stem);
    }
    unit.ok_or_else(|| SliceError::NotOfPods(path.to_path_buf()))
}

/// Polls ever more slowly until `done` returns something or the time is up.
async fn poll<T>(within: Duration, mut done: impl FnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + within;
    let mut pause = Duration::from_millis(1);
    loop {
        let result = done();
        if result.is_some() || Instant::now() >= deadline {
            return result;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_POLL);
    }
}

fn is_populated(cgroup: &Path) -> bool {
    std::fs::read_to_string(cgroup.join("cgroup.events"))
        .is_ok_and(|events| events.lines().any(|line| line == "populated 1"))
}

/// Removes the cgroup at `dir` with those below it. The processes in them may take a
/// moment to be gone.
async fn remove_cgroups(dir: &Path) -> Result<(), SliceError> {
    let deadline = Instant::now() + GONE_WITHIN;
    let mut pause = Duration::from_millis(1);
    loop {
        let all = dir.to_path_buf();
        let removed = tokio::task::spawn_blocking(move || sys::remove_directories(&all)).await;
        let removed = removed.unwrap_or_else(|error| Err(io::Error::other(error)));
        match removed {
            _ if !dir.exists() => return Ok(()),
            Err(error) if Instant::now() >= deadline => {
                return Err(SliceError::NotRemoved(error));
            }
            _ => {}
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_POLL);
    }
}

/// Where systemd looks for units made at run time.
const RUNTIME_UNITS: &str = "/run/systemd/system";
/// The drop-in directories for `kubepods.slice` and for every slice below it.
const DROP_INS: [&str; 2] = ["kubepods.slice.d", "kubepods-.slice.d"];
const DROP_IN: &str = "10-vibernetes.conf";
/// systemd gives a slice its default dependencies when it first hears the name, before it
/// is told that it shall have none, and one of them ends the slice, and all that runs in
/// it, at the start of a shutdown. A drop-in is read in time.
const OUTLASTS_SHUTDOWN: &str = "[Unit]\nDefaultDependencies=no\n";

fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    if std::fs::metadata(path)?.permissions().mode() & 0o7777 != mode {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode))?;
    }
    Ok(())
}

/// The slices below the cgroup hierarchy at `root`. Paths are relative to it.
pub(crate) struct Slices {
    root: PathBuf,
    /// The directory of units that the drop-ins go to.
    units: PathBuf,
    systemd: Arc<dyn ServiceManager>,
    /// Since when systemd has answered no call, and why.
    unanswered: Mutex<Option<(Instant, String)>>,
    fell_silent: Notify,
}

impl Slices {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self::managed_by(root, PathBuf::from(RUNTIME_UNITS), Arc::new(Systemd::new()))
    }

    pub(crate) fn managed_by(
        root: PathBuf,
        units: PathBuf,
        systemd: Arc<dyn ServiceManager>,
    ) -> Self {
        Self {
            root,
            units,
            systemd,
            unanswered: Mutex::default(),
            fell_silent: Notify::new(),
        }
    }

    /// For how long systemd has answered no call, and why it did not answer the last one;
    /// `None` when it did.
    pub(crate) fn unanswered(&self) -> Option<(Duration, String)> {
        let unanswered = self.unanswered.lock();
        let unanswered = unanswered.unwrap_or_else(PoisonError::into_inner);
        let (since, why) = unanswered.as_ref()?;
        Some((since.elapsed(), why.clone()))
    }

    /// Waits until systemd does not answer a call. For one waiter alone.
    pub(crate) async fn fell_silent(&self) {
        self.fell_silent.notified().await;
    }

    /// Takes note of whether systemd answered; a refusal is an answer.
    fn noted(&self, called: Result<(), SystemdError>) -> Result<(), SystemdError> {
        let unanswered = self.unanswered.lock();
        let mut unanswered = unanswered.unwrap_or_else(PoisonError::into_inner);
        match &called {
            Err(error) if !error.is_answer() => {
                let since = unanswered.as_ref().map(|(since, _)| *since);
                let since = since.unwrap_or_else(Instant::now);
                *unanswered = Some((since, error.to_string()));
                self.fell_silent.notify_one();
            }
            _ => *unanswered = None,
        }
        called
    }

    /// Has the slices made from now on outlast the start of a shutdown, so that it is the
    /// agent that stops the pods in them.
    fn outlast_shutdown(&self) -> io::Result<()> {
        for dir in DROP_INS {
            let dir = self.units.join(dir);
            let file = dir.join(DROP_IN);
            if std::fs::read_to_string(&file).ok().as_deref() != Some(OUTLASTS_SHUTDOWN) {
                std::fs::create_dir_all(&dir)?;
                // systemd reads no file of this name.
                let new = file.with_extension("new");
                std::fs::write(&new, OUTLASTS_SHUTDOWN)?;
                std::fs::rename(&new, &file)?;
            }
            // systemd warns of units that not everybody can read.
            set_mode(&dir, 0o755)?;
            set_mode(&file, 0o644)?;
        }
        Ok(())
    }

    /// Takes back what [`Self::outlast_shutdown`] wrote, and nothing of anybody else's.
    fn forget_drop_ins(&self) -> io::Result<()> {
        for dir in DROP_INS {
            let dir = self.units.join(dir);
            match std::fs::remove_file(dir.join(DROP_IN)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            match std::fs::remove_dir(&dir) {
                Err(error)
                    if !matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                    ) =>
                {
                    return Err(error);
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn has(&self, path: &Path, limits: &Limits) -> bool {
        let dir = self.root.join(path);
        unit_of(path).is_ok()
            && limits.missing_in(&dir).is_none()
            && self.has_huge_pages(&dir, limits)
    }

    /// Whether the kernel can limit huge pages by cgroup.
    fn counts_huge_pages(&self) -> bool {
        lists_hugetlb(&self.root.join("cgroup.controllers"))
    }

    fn has_huge_pages(&self, dir: &Path, limits: &Limits) -> bool {
        let read = |file: &String| std::fs::read_to_string(dir.join(file)).ok();
        limits.huge_pages.is_empty()
            || !self.counts_huge_pages()
            || limits
                .huge_page_files()
                .all(|([used, reserved], size, bytes)| {
                    let as_wanted = |text: String| {
                        as_limit(&text).is_some_and(|found| is_limit(found, bytes, size))
                    };
                    read(&used).is_some_and(as_wanted) && read(&reserved).is_none_or(as_wanted)
                })
    }

    fn limit_huge_pages(&self, path: &Path, limits: &Limits) -> Result<(), SliceError> {
        if limits.huge_pages.is_empty() || !self.counts_huge_pages() {
            return Ok(());
        }
        // A cgroup has the files of the controllers its parent passes on.
        let mut dir = self.root.clone();
        for slice in path {
            let passed_on = dir.join("cgroup.subtree_control");
            if !lists_hugetlb(&passed_on)
                && let Err(error) = write(&passed_on, "+hugetlb")
            {
                return Err(SliceError::HugePages {
                    file: passed_on,
                    error,
                });
            }
            dir.push(slice);
        }
        for ([used, reserved], _, bytes) in limits.huge_page_files() {
            let (used, reserved) = (dir.join(used), dir.join(reserved));
            let bytes = bytes.to_string();
            if let Err(error) = write(&used, &bytes) {
                return Err(SliceError::HugePages { file: used, error });
            }
            match write(&reserved, &bytes) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(SliceError::HugePages {
                        file: reserved,
                        error,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Makes sure the slice exists with these limits. Returns once they are in force.
    pub(crate) async fn apply(&self, path: &Path, limits: &Limits) -> Result<(), SliceError> {
        let unit = unit_of(path)?;
        let parent = match path.parent() {
            Some(parent) if parent != Path::new("") => unit_of(parent)?,
            _ => ROOT_SLICE,
        };
        if let Err(error) = self.outlast_shutdown() {
            tracing::warn!(
                %error,
                units = %self.units.display(),
                "a shutdown of the machine will not wait for pods: systemd cannot be told to \
                 keep their slices"
            );
        }
        let limiting = limits.properties();
        let parents = [parent];
        let mut properties = vec![
            ("Description", Value::Text("Kubernetes pods")),
            ("Wants", Value::List(&parents)),
            ("DefaultDependencies", Value::Flag(false)),
            // For the statistics of what is not limited.
            ("MemoryAccounting", Value::Flag(true)),
            ("IOAccounting", Value::Flag(true)),
            ("TasksAccounting", Value::Flag(true)),
        ];
        properties.extend(limiting.iter().copied());
        // This takes over a slice the runtime had systemd make on the fly, too.
        match self.noted(self.systemd.start_transient_unit(unit, &properties).await) {
            Err(error) if error.is_unit_exists() => {
                self.noted(self.systemd.set_unit_properties(unit, &limiting).await)?;
            }
            started => started?,
        }
        let dir = self.root.join(path);
        let in_force = || limits.missing_in(&dir).is_none().then_some(());
        if poll(IN_FORCE_WITHIN, in_force).await.is_none()
            && let Some(missing) = limits.missing_in(&dir)
        {
            return Err(SliceError::NotInForce(missing));
        }
        self.limit_huge_pages(path, limits)
    }

    /// Kills what is left in the slice, stops it and returns once its cgroup is gone.
    pub(crate) async fn remove(&self, path: &Path) -> Result<(), SliceError> {
        let unit = unit_of(path)?;
        let dir = self.root.join(path);
        if !dir.is_dir() {
            return Ok(());
        }
        // A kernel without this file leaves the killing to systemd.
        let kill = dir.join("cgroup.kill");
        if is_populated(&dir) && kill.exists() {
            write(&kill, "1").map_err(SliceError::Kill)?;
            poll(GONE_WITHIN, || (!is_populated(&dir)).then_some(()))
                .await
                .ok_or(SliceError::Populated)?;
        }
        match self.noted(self.systemd.stop_unit(unit).await) {
            Err(error) if !error.is_no_such_unit() => return Err(error.into()),
            _ => {}
        }
        remove_cgroups(&dir).await
    }

    /// The slices of pods there are, whether or not anybody knows the pods.
    pub(crate) fn of_pods(&self) -> Vec<PodSlice> {
        let mut slices = Vec::new();
        for class in [PODS_CGROUP, BURSTABLE, BEST_EFFORT] {
            let class = Path::new(class);
            let of_class = class.file_stem().and_then(|stem| stem.to_str());
            let entries = std::fs::read_dir(self.root.join(class));
            for entry in entries.into_iter().flatten().flatten() {
                let name = entry.file_name();
                let uid = name.to_str().and_then(|name| {
                    name.strip_prefix(of_class?)?
                        .strip_prefix('-')?
                        .strip_prefix(POD)?
                        .strip_suffix(SLICE)
                });
                if let Some(uid) = uid.filter(|uid| is_slice_part(uid)) {
                    slices.push(PodSlice {
                        uid: uid.to_owned(),
                        path: class.join(&name),
                    });
                }
            }
        }
        slices
    }

    /// Removes the slice of the pod with this uid, whatever its QoS class.
    pub(crate) async fn remove_pod(&self, pod_uid: &str) -> Result<(), SliceError> {
        let uid = spelled(pod_uid);
        for slice in self.of_pods() {
            if slice.uid == uid {
                let removed = self.remove(&slice.path);
                crate::metrics::cgroup_operation("destroy", removed).await?;
            }
        }
        Ok(())
    }

    /// Removes the slices of all pods and those above them, and what systemd was told of
    /// them; returns what went wrong.
    pub(crate) async fn remove_all(&self) -> Vec<String> {
        let mut failures = Vec::new();
        let pods = self.of_pods().into_iter().map(|slice| slice.path);
        let classes = [BURSTABLE, BEST_EFFORT, PODS_CGROUP].map(PathBuf::from);
        for path in pods.chain(classes) {
            if let Err(error) = self.remove(&path).await {
                failures.push(format!("removing the slice {}: {error}", path.display()));
            }
        }
        if let Err(error) = self.forget_drop_ins() {
            let units = self.units.display();
            failures.push(format!(
                "removing the drop-ins of slices in {units}: {error}"
            ));
        }
        failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::systemd::fake::FakeSystemd;

    fn slices(name: &str) -> (PathBuf, Arc<FakeSystemd>, Slices) {
        let root = std::env::temp_dir().join(format!("v8s-slices-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let systemd = FakeSystemd::new(root.clone());
        let slices = Slices::managed_by(root.clone(), root.join("units"), systemd.clone());
        (root, systemd, slices)
    }

    fn pod_path(uid: &str) -> PathBuf {
        PathBuf::from(format!("{BURSTABLE}/kubepods-burstable-pod{uid}.slice"))
    }

    fn some_limits() -> Limits {
        Limits {
            cpu_weight: Some(4),
            memory_max: Some(178_257_920),
            pids_max: Some(1024),
            ..Limits::default()
        }
        .with_cpu_max(20_000, 100_000)
    }

    #[test]
    fn quotas_are_whole_percents() {
        for (quota, rounded) in [
            (1_000, 1_000),
            (1_001, 2_000),
            (1_500, 2_000),
            (20_000, 20_000),
            (250_000, 250_000),
        ] {
            let limits = Limits::default().with_cpu_max(quota, 100_000);
            assert_eq!(limits.cpu_max.unwrap().quota, rounded);
            let properties = [
                ("CPUQuotaPeriodUSec", Value::Number(100_000)),
                ("CPUQuotaPerSecUSec", Value::Number(rounded * 10)),
            ];
            assert_eq!(limits.properties(), properties);
        }
        let unlimited = Limits::default().with_cpu_max(UNLIMITED, 100_000);
        assert_eq!(unlimited.properties()[1].1, Value::Number(UNLIMITED));
    }

    #[test]
    fn a_memory_limit_is_whole_pages() {
        let is_limit = |found: u64, wanted: u64| is_limit(found, wanted, LARGEST_PAGE);
        assert!(is_limit(134_217_728, 134_217_728));
        assert!(is_limit(12_345_344, 12_345_678));
        assert!(!is_limit(12_345_678, 12_345_344), "more than allowed");
        assert!(!is_limit(UNLIMITED, 12_345_678));
        assert!(!is_limit(134_217_728, 268_435_456));
        assert!(is_limit(UNLIMITED, i64::MAX.unsigned_abs()));
    }

    #[tokio::test(start_paused = true)]
    async fn limits_survive_a_reload_of_systemd() {
        let (root, systemd, slices) = slices("reload");
        let (path, limits) = (pod_path("a_b"), some_limits());
        slices.apply(&path, &limits).await.unwrap();
        let read = |file: &str| std::fs::read_to_string(root.join(&path).join(file)).unwrap();
        assert_eq!(read("cpu.weight"), "4");
        assert_eq!(read("cpu.max"), "20000 100000");
        assert_eq!(read("memory.max"), "178257920");
        assert_eq!(read("pids.max"), "1024");
        systemd.reload();
        assert!(slices.has(&path, &limits));

        // What is not named stays, what is lifted is lifted.
        let lifted = Limits {
            memory_max: Some(UNLIMITED),
            ..Limits::default()
        };
        slices.apply(&path, &lifted).await.unwrap();
        systemd.reload();
        assert_eq!(read("memory.max"), "max");
        assert_eq!(read("pids.max"), "1024");
        assert!(!slices.has(&path, &limits));
        let unit = "kubepods-burstable-poda_b.slice";
        assert_eq!(
            systemd.calls(),
            [
                format!("StartTransientUnit {unit}"),
                format!("StartTransientUnit {unit}"),
                format!("SetUnitProperties {unit}"),
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn only_slices_of_pods_are_touched() {
        let (root, systemd, slices) = slices("others");
        for path in [
            "",
            "system.slice",
            "kubepods.slice/system.slice",
            "kubepods.slice/kubepods-podx/system.slice",
            "kubepods.slice/kubepods-pod...slice",
            "kubepods.slice/kubepods-pod.slice/../../system.slice",
            "kubepods.slice/kubepods--a.slice",
            "/kubepods.slice",
        ] {
            let path = Path::new(path);
            std::fs::create_dir_all(root.join("system.slice")).unwrap();
            let applied = slices.apply(path, &some_limits()).await;
            assert!(matches!(applied, Err(SliceError::NotOfPods(_))), "{path:?}");
            let removed = slices.remove(path).await;
            assert!(matches!(removed, Err(SliceError::NotOfPods(_))), "{path:?}");
            assert!(!slices.has(path, &Limits::default()));
        }
        assert!(systemd.calls().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn swap_is_limited_where_the_kernel_accounts_for_it() {
        let (root, systemd, slices) = slices("swap");
        let path = pod_path("a");
        let limits = Limits {
            swap_max: Some(0),
            ..some_limits()
        };
        slices.apply(&path, &limits).await.unwrap();
        systemd.reload();
        assert!(slices.has(&path, &limits));
        let file = root.join(&path).join("memory.swap.max");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "0");
        std::fs::write(&file, "max").unwrap();
        assert!(!slices.has(&path, &limits));
        assert!(slices.has(&path, &some_limits()));

        std::fs::remove_file(&file).unwrap();
        assert!(slices.has(&path, &limits));
        // Without any memory limits the controller is what is missing.
        std::fs::remove_file(root.join(&path).join("memory.max")).unwrap();
        let swap_only = Limits {
            swap_max: Some(0),
            ..Limits::default()
        };
        assert!(!slices.has(&path, &swap_only));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn huge_pages_are_limited_where_the_kernel_can() {
        const MIB: u64 = 1 << 20;
        let (root, systemd, slices) = slices("hugetlb");
        let path = pod_path("a");
        let limits = Limits {
            huge_pages: BTreeMap::from([(2 * MIB, 4 * MIB), (1024 * MIB, 0)]),
            ..some_limits()
        };
        let controllers = root.join("cgroup.controllers");
        std::fs::write(&controllers, "cpu memory pids\n").unwrap();
        slices.apply(&path, &limits).await.unwrap();
        assert!(slices.has(&path, &limits));

        std::fs::write(&controllers, "cpu memory hugetlb pids\n").unwrap();
        assert!(!slices.has(&path, &limits));
        let parents = [root.clone(), root.join(PODS_CGROUP), root.join(BURSTABLE)]
            .map(|dir| dir.join("cgroup.subtree_control"));
        for parent in &parents {
            std::fs::write(parent, "").unwrap();
        }
        let dir = root.join(&path);
        let error = slices.apply(&path, &limits).await.unwrap_err();
        assert!(matches!(error, SliceError::HugePages { .. }), "{error}");
        for parent in &parents {
            assert_eq!(std::fs::read_to_string(parent).unwrap(), "+hugetlb");
        }
        // The larger pages are of a kernel that does not limit reservations.
        for file in ["2MB.max", "2MB.rsvd.max", "1GB.max"] {
            std::fs::write(dir.join(format!("hugetlb.{file}")), "").unwrap();
        }
        slices.apply(&path, &limits).await.unwrap();
        systemd.reload();
        assert!(slices.has(&path, &limits));
        let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap();
        assert_eq!(read("hugetlb.2MB.max"), "4194304");
        assert_eq!(read("hugetlb.2MB.rsvd.max"), "4194304");
        assert_eq!(read("hugetlb.1GB.max"), "0");
        assert!(!dir.join("hugetlb.1GB.rsvd.max").exists());
        std::fs::write(dir.join("hugetlb.1GB.max"), "max").unwrap();
        assert!(!slices.has(&path, &limits));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn systemd_is_silent_until_it_answers_a_call() {
        let (root, systemd, slices) = slices("silence");
        let path = pod_path("a");
        systemd.refuse(true);
        slices.apply(&path, &some_limits()).await.unwrap_err();
        assert_eq!(slices.unanswered(), None);
        systemd.silence(true);
        slices.apply(&path, &some_limits()).await.unwrap_err();
        slices.fell_silent().await;
        tokio::time::advance(Duration::from_secs(20)).await;
        std::fs::create_dir_all(root.join(&path)).unwrap();
        slices.remove(&path).await.unwrap_err();
        let (silent_for, why) = slices.unanswered().unwrap();
        assert!(silent_for >= Duration::from_secs(20), "{silent_for:?}");
        assert!(why.contains("did not answer"), "{why}");
        systemd.silence(false);
        slices.apply(&path, &some_limits()).await.unwrap_err();
        assert_eq!(slices.unanswered(), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A systemd that answers and does nothing.
    struct Idle;

    impl ServiceManager for Idle {
        fn start_transient_unit<'a>(
            &'a self,
            _: &'a str,
            _: &'a [Property<'a>],
        ) -> v8s_api::client::BoxFuture<'a, Result<(), SystemdError>> {
            Box::pin(async { Ok(()) })
        }
        fn set_unit_properties<'a>(
            &'a self,
            _: &'a str,
            _: &'a [Property<'a>],
        ) -> v8s_api::client::BoxFuture<'a, Result<(), SystemdError>> {
            Box::pin(async { Ok(()) })
        }
        fn stop_unit<'a>(
            &'a self,
            _: &'a str,
        ) -> v8s_api::client::BoxFuture<'a, Result<(), SystemdError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_controller_may_come_late_but_not_never() {
        let (root, _, _) = slices("late");
        let slices = Slices::managed_by(root.clone(), root.join("units"), Arc::new(Idle));
        let path = pod_path("a");
        let dir = root.join(&path);
        let limits = Limits {
            cpu_weight: Some(4),
            memory_max: Some(UNLIMITED),
            ..Limits::default()
        };
        let error = slices.apply(&path, &limits).await.unwrap_err();
        assert!(error.to_string().contains("no such cgroup"), "{error}");
        // A resource without its controller is not limited, but has no weight either.
        std::fs::create_dir_all(&dir).unwrap();
        let error = slices.apply(&path, &limits).await.unwrap_err();
        assert!(error.to_string().contains("no cpu.weight to set to 4"));
        let (applied, ()) = tokio::join!(slices.apply(&path, &limits), async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            std::fs::write(dir.join("cpu.weight"), "4\n").unwrap();
        });
        applied.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_slice_goes_with_what_runs_in_it() {
        let (root, systemd, slices) = slices("remove");
        let path = pod_path("a");
        slices.apply(&path, &some_limits()).await.unwrap();
        let dir = root.join(&path);
        std::fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        std::fs::write(dir.join("cgroup.kill"), "").unwrap();
        // Nothing dies: the slice stays for a later attempt.
        let error = slices.remove(&path).await.unwrap_err();
        assert!(matches!(error, SliceError::Populated));
        assert!(dir.exists());
        assert!(!systemd.calls().iter().any(|call| call.starts_with("Stop")));

        let (removed, ()) = tokio::join!(slices.remove(&path), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(
                std::fs::read_to_string(dir.join("cgroup.kill")).unwrap(),
                "1"
            );
            std::fs::write(dir.join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        });
        removed.unwrap();
        assert!(!dir.exists());
        slices.remove(&path).await.unwrap();

        // A cgroup systemd knows nothing of goes as well.
        let slices = Slices::managed_by(root.clone(), root.join("units"), Arc::new(Idle));
        std::fs::create_dir_all(dir.join("cri-containerd-1.scope")).unwrap();
        slices.remove(&path).await.unwrap();
        assert!(!dir.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn slices_are_told_to_outlast_the_start_of_a_shutdown_before_they_are_made() {
        let (root, systemd, slices) = slices("shutdown");
        let units = root.join("units");
        let files = || {
            let mut found: Vec<String> = Vec::new();
            for dir in std::fs::read_dir(&units).unwrap() {
                let dir = dir.unwrap();
                for file in std::fs::read_dir(dir.path()).unwrap() {
                    let (dir, file) = (dir.file_name(), file.unwrap().file_name());
                    found.push(format!("{}/{}", dir.display(), file.display()));
                }
            }
            found.sort();
            found
        };
        let ours = [
            "kubepods-.slice.d/10-vibernetes.conf",
            "kubepods.slice.d/10-vibernetes.conf",
        ];
        systemd.refuse(true);
        slices
            .apply(&pod_path("a"), &some_limits())
            .await
            .unwrap_err();
        assert_eq!(files(), ours);
        for file in ours {
            let text = std::fs::read_to_string(units.join(file)).unwrap();
            assert_eq!(text, "[Unit]\nDefaultDependencies=no\n");
        }
        let modes = || {
            ours.map(|file| {
                let file = units.join(file);
                [file.parent().unwrap(), file.as_path()]
                    .map(|path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777)
            })
        };
        assert_eq!(modes(), [[0o755, 0o644]; 2]);

        // One that is not as it should be is put right with the next slice.
        std::fs::write(units.join(ours[0]), "").unwrap();
        for (path, mode) in [(ours[1], 0o600), ("kubepods.slice.d", 0o700)] {
            std::fs::set_permissions(units.join(path), PermissionsExt::from_mode(mode)).unwrap();
        }
        systemd.refuse(false);
        slices.apply(&pod_path("a"), &some_limits()).await.unwrap();
        assert_eq!(files(), ours);
        assert_ne!(std::fs::read_to_string(units.join(ours[0])).unwrap(), "");
        assert_eq!(modes(), [[0o755, 0o644]; 2]);

        std::fs::write(units.join("kubepods.slice.d/50-other.conf"), "").unwrap();
        assert_eq!(slices.remove_all().await, Vec::<String>::new());
        assert_eq!(files(), ["kubepods.slice.d/50-other.conf"]);
        assert!(!units.join("kubepods-.slice.d").exists());

        // Pods run where the drop-ins cannot be written, too.
        std::fs::remove_dir_all(&units).unwrap();
        std::fs::write(&units, "").unwrap();
        slices.apply(&pod_path("b"), &some_limits()).await.unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn pods_are_found_by_their_slices() {
        let (root, _, slices) = slices("list");
        let uid = "6c1a4e95-6bb6-11e6-bc26-28d2444e470d";
        for path in [
            format!("{PODS_CGROUP}/kubepods-pod{}.slice", spelled(uid)),
            format!("{BEST_EFFORT}/kubepods-besteffort-podb.slice"),
            format!("{BURSTABLE}/kubepods-burstable-podc.slice"),
            format!("{BURSTABLE}/kubepods-burstable-pod.slice"),
            format!("{BURSTABLE}/kubepods-burstable-other.slice"),
            format!("{BURSTABLE}/cri-containerd-podd.scope"),
        ] {
            std::fs::create_dir_all(root.join(path)).unwrap();
        }
        let uids = || -> Vec<String> { slices.of_pods().into_iter().map(|s| s.uid).collect() };
        assert_eq!(uids(), [spelled(uid).as_str(), "c", "b"]);
        slices.remove_pod(uid).await.unwrap();
        slices.remove_pod("unknown").await.unwrap();
        assert_eq!(uids(), ["c", "b"]);
        assert_eq!(slices.remove_all().await, Vec::<String>::new());
        assert!(!root.join(PODS_CGROUP).exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
