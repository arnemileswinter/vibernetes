//! emptyDir volumes in huge pages: which size of page a volume gets.

use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::Pod;
use v8s_api::quantity::Quantity;

use super::VolumeError;

const MEDIUM: &str = "HugePages";
const RESOURCE_PREFIX: &str = "hugepages-";

/// The bytes of the pages the volume of `medium` is made of; `None` when it is not one
/// of huge pages. The pod has to ask for pages of that size: `HugePages` stands for the
/// only size it asks for, `HugePages-2Mi` names one of them.
pub(super) fn page_size(medium: &str, pod: &Pod) -> Result<Option<u64>, VolumeError> {
    let wanted = match medium.strip_prefix(MEDIUM) {
        None if matches!(medium, "" | "Memory") => return Ok(None),
        Some("") => None,
        Some(size) => match size.strip_prefix('-').and_then(bytes) {
            Some(size) => Some(size),
            None => return Err(unknown(medium)),
        },
        None => return Err(unknown(medium)),
    };
    let requested = requested_sizes(pod);
    let found = match wanted {
        Some(size) => requested.contains(&size).then_some(size),
        None if requested.len() > 1 => {
            return Err(VolumeError::Medium(format!(
                "medium: {medium} can't be used if container requests multiple huge page sizes"
            )));
        }
        None => requested.first().copied(),
    };
    found.map(Some).ok_or_else(|| {
        VolumeError::Medium(format!(
            "medium {medium}: hugePages storage requested, but there is no resource request for \
             huge pages"
        ))
    })
}

fn unknown(medium: &str) -> VolumeError {
    VolumeError::Medium(format!("unknown storage medium {medium:?}"))
}

fn bytes(size: &str) -> Option<u64> {
    let size = size.parse::<Quantity>().ok()?.value();
    u64::try_from(size).ok().filter(|size| *size > 0)
}

/// The sizes of the huge pages the pod or one of its containers asks for.
fn requested_sizes(pod: &Pod) -> BTreeSet<u64> {
    let Some(spec) = pod.spec.as_ref() else {
        return BTreeSet::new();
    };
    spec.containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
        .filter_map(|container| container.resources.as_ref())
        .chain(spec.resources.as_ref())
        .filter_map(|resources| resources.requests.as_ref())
        .flat_map(|requests| requests.keys())
        .filter_map(|name| bytes(name.strip_prefix(RESOURCE_PREFIX)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const MI: u64 = 1 << 20;

    fn pod(containers: &[&[&str]]) -> Pod {
        let containers: Vec<_> = containers
            .iter()
            .enumerate()
            .map(|(index, sizes)| {
                let requests: serde_json::Map<_, _> = sizes
                    .iter()
                    .map(|size| (format!("hugepages-{size}"), json!("1Gi")))
                    .chain([("memory".to_owned(), json!("1Gi"))])
                    .collect();
                json!({"name": format!("c{index}"), "resources": {"requests": requests}})
            })
            .collect();
        serde_json::from_value(json!({"spec": {"containers": containers}})).unwrap()
    }

    #[test]
    fn the_page_size_is_one_the_pod_asks_for() {
        let two = pod(&[&["2Mi"], &["2Mi"]]);
        let mixed = pod(&[&["2Mi"], &["1Gi"]]);
        let none = pod(&[&[]]);
        for (medium, pod, expected) in [
            ("", &none, None),
            ("Memory", &two, None),
            ("HugePages", &two, Some(2 * MI)),
            ("HugePages-2Mi", &two, Some(2 * MI)),
            ("HugePages-2Mi", &mixed, Some(2 * MI)),
            ("HugePages-1Gi", &mixed, Some(1024 * MI)),
        ] {
            assert_eq!(page_size(medium, pod).unwrap(), expected, "{medium}");
        }
        for (medium, pod, reason) in [
            ("HugePages", &mixed, "multiple huge page sizes"),
            ("HugePages", &none, "no resource request for huge pages"),
            ("HugePages-1Gi", &two, "no resource request for huge pages"),
            ("HugePages-many", &two, "unknown storage medium"),
            ("Disk", &two, "unknown storage medium"),
        ] {
            let error = page_size(medium, pod).unwrap_err().to_string();
            assert!(error.contains(reason), "{medium}: {error}");
        }
    }

    #[test]
    fn the_request_may_be_the_pods_own() {
        let pod: Pod = serde_json::from_value(json!({"spec": {
            "containers": [{"name": "a"}],
            "resources": {"requests": {"hugepages-2Mi": "4Mi"}},
        }}))
        .unwrap();
        assert_eq!(page_size("HugePages", &pod).unwrap(), Some(2 * MI));
    }
}
