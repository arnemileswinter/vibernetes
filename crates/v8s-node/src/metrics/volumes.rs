//! The volumes of the node's pods by plugin, and how long mounting them takes.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use k8s_openapi::api::core::v1::{PersistentVolumeSpec, Pod, Volume};
use v8s_metrics::{Encoder, HistogramVec, Kind};

use crate::pod::runtime_pod::uid;

const UNKNOWN_PLUGIN: &str = "N/A";
/// Plugins are the built-in ones and the CSI drivers of the cluster, times two
/// operations, times two outcomes.
const OPERATIONS: usize = 128;

static OPERATION_DURATION: HistogramVec<4> = HistogramVec::new(
    "storage_operation_duration_seconds",
    "Storage operation duration",
    ["migrated", "operation_name", "status", "volume_plugin"],
    OPERATIONS,
    &[
        0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 25.0, 50.0, 120.0, 300.0, 600.0,
    ],
);

/// A volume a pod asks for.
struct Known {
    name: String,
    claim: Option<String>,
    plugin: String,
    mounted: bool,
}

/// By pod uid, from the first attempt to mount until the pod's volumes are unmounted.
static VOLUMES: Mutex<BTreeMap<String, Vec<Known>>> = Mutex::new(BTreeMap::new());

fn volumes() -> MutexGuard<'static, BTreeMap<String, Vec<Known>>> {
    VOLUMES.lock().unwrap_or_else(PoisonError::into_inner)
}

fn observe(plugin: &str, operation: &str, succeeded: bool, since: Instant) {
    let status = if succeeded { "success" } else { "fail-unknown" };
    OPERATION_DURATION
        .with(&["false", operation, status, plugin])
        .observe(since.elapsed().as_secs_f64());
}

fn plugin_of(volume: &Volume) -> String {
    if let Some(csi) = &volume.csi {
        return csi_plugin(&csi.driver);
    }
    built_in(&[
        (volume.config_map.is_some(), "configmap"),
        (volume.secret.is_some(), "secret"),
        (volume.projected.is_some(), "projected"),
        (volume.empty_dir.is_some(), "empty-dir"),
        (volume.downward_api.is_some(), "downward-api"),
        (volume.host_path.is_some(), "host-path"),
        (volume.nfs.is_some(), "nfs"),
        (volume.iscsi.is_some(), "iscsi"),
        (volume.fc.is_some(), "fc"),
        (volume.image.is_some(), "image"),
    ])
}

fn plugin_of_persistent(spec: &PersistentVolumeSpec) -> String {
    if let Some(csi) = &spec.csi {
        return csi_plugin(&csi.driver);
    }
    built_in(&[
        (spec.local.is_some(), "local-volume"),
        (spec.host_path.is_some(), "host-path"),
        (spec.nfs.is_some(), "nfs"),
        (spec.iscsi.is_some(), "iscsi"),
        (spec.fc.is_some(), "fc"),
    ])
}

fn built_in(named: &[(bool, &str)]) -> String {
    named
        .iter()
        .find(|(is_it, _)| *is_it)
        .map_or(UNKNOWN_PLUGIN.to_owned(), |(_, name)| {
            format!("kubernetes.io/{name}")
        })
}

/// The name of the CSI plugin with a volume of `driver`.
fn csi_plugin(driver: &str) -> String {
    format!("kubernetes.io/csi:{driver}")
}

/// One volume of a pod being mounted.
pub(crate) struct Mount<'a> {
    pod_uid: &'a str,
    volume: &'a Volume,
    started: Instant,
}

impl<'a> Mount<'a> {
    pub(crate) fn start(pod: &'a Pod, volume: &'a Volume) -> Self {
        let mut volumes = volumes();
        let known = volumes.entry(uid(pod).to_owned()).or_default();
        if !known.iter().any(|known| known.name == volume.name) {
            let claim = volume.persistent_volume_claim.as_ref();
            let of_pod = || {
                volume.ephemeral.as_ref()?;
                let pod_name = pod.metadata.name.as_deref().unwrap_or_default();
                Some(format!("{pod_name}-{}", volume.name))
            };
            known.push(Known {
                name: volume.name.clone(),
                claim: claim.map(|claim| claim.claim_name.clone()).or_else(of_pod),
                plugin: plugin_of(volume),
                mounted: false,
            });
        }
        Self {
            pod_uid: uid(pod),
            volume,
            started: Instant::now(),
        }
    }

    /// Volumes are looked at with every sync of the pod; that counts as mounting only
    /// for those that are not mounted yet or whose content is written anew.
    pub(crate) fn end(self, succeeded: bool) {
        let mut volumes = volumes();
        let known = volumes.get_mut(self.pod_uid);
        let Some(known) = known
            .into_iter()
            .flatten()
            .find(|known| known.name == self.volume.name)
        else {
            return;
        };
        let refreshed = self.volume.config_map.is_some()
            || self.volume.secret.is_some()
            || self.volume.downward_api.is_some()
            || self.volume.projected.is_some();
        if refreshed || !known.mounted || !succeeded {
            observe(&known.plugin, "volume_mount", succeeded, self.started);
        }
        known.mounted |= succeeded;
    }
}

/// The claim turned out to be bound to the volume `spec` describes.
pub(crate) fn claim_bound(pod: &Pod, claim: &str, spec: &PersistentVolumeSpec) {
    let plugin = plugin_of_persistent(spec);
    let mut volumes = volumes();
    let known = volumes.get_mut(uid(pod));
    for known in known.into_iter().flatten() {
        if known.claim.as_deref() == Some(claim) {
            known.plugin.clone_from(&plugin);
        }
    }
}

/// Measures unmounting all volumes of a pod.
pub(crate) async fn unmount<T, E>(
    pod_uid: &str,
    unmount: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let started = Instant::now();
    let result = unmount.await;
    let mut volumes = volumes();
    for known in volumes.get(pod_uid).into_iter().flatten() {
        if known.mounted {
            observe(&known.plugin, "volume_unmount", result.is_ok(), started);
        }
    }
    if result.is_ok() {
        volumes.remove(pod_uid);
    }
    drop(volumes);
    result
}

pub(super) fn write(out: &mut Encoder) {
    out.collect(&OPERATION_DURATION);
    let mut counts: BTreeMap<(String, &str), u32> = BTreeMap::new();
    for known in volumes().values().flatten() {
        let mut count = |state| *counts.entry((known.plugin.clone(), state)).or_default() += 1;
        count("desired_state_of_world");
        if known.mounted {
            count("actual_state_of_world");
        }
    }
    if counts.is_empty() {
        return;
    }
    out.family(
        "volume_manager_total_volumes",
        "Number of volumes in Volume Manager",
        Kind::Gauge,
    );
    for ((plugin, state), count) in counts {
        out.sample(
            &[("plugin_name", &*plugin), ("state", state)],
            f64::from(count),
        );
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_metrics::Format;

    use super::*;

    fn count(state: &str) -> Option<f64> {
        let mut out = Encoder::new(Format::Text);
        write(&mut out);
        let text = out.finish();
        v8s_metrics::parse(&text)
            .map(Result::unwrap)
            .find(|sample| {
                sample.name == "volume_manager_total_volumes"
                    && sample.label("plugin_name") == Some("kubernetes.io/csi:count.test")
                    && sample.label("state") == Some(state)
            })
            .map(|sample| sample.value)
    }

    #[tokio::test]
    async fn volumes_are_counted_until_they_are_unmounted() {
        let pod: Pod = serde_json::from_value(json!({
            "metadata": {"name": "db", "uid": "volumes-1"},
            "spec": {"containers": [], "volumes": [
                {"name": "data", "persistentVolumeClaim": {"claimName": "data-db"}},
                {"name": "own", "ephemeral": {}},
            ]},
        }))
        .unwrap();
        let spec: PersistentVolumeSpec = serde_json::from_value(json!({
            "csi": {"driver": "count.test", "volumeHandle": "1"},
        }))
        .unwrap();
        let volumes = pod.spec.as_ref().unwrap().volumes.as_ref().unwrap();
        let mounts: Vec<Mount<'_>> = volumes.iter().map(|v| Mount::start(&pod, v)).collect();
        assert_eq!(count("desired_state_of_world"), None);
        claim_bound(&pod, "data-db", &spec);
        claim_bound(&pod, "db-own", &spec);
        assert_eq!(count("desired_state_of_world"), Some(2.0));
        assert_eq!(count("actual_state_of_world"), None);
        for mount in mounts {
            mount.end(true);
        }
        assert_eq!(count("actual_state_of_world"), Some(2.0));

        assert!(
            unmount("volumes-1", async { Err::<(), _>("busy") })
                .await
                .is_err()
        );
        assert_eq!(count("actual_state_of_world"), Some(2.0));
        assert!(
            unmount("volumes-1", async { Ok::<_, &str>(()) })
                .await
                .is_ok()
        );
        assert_eq!(count("desired_state_of_world"), None);
    }
}
