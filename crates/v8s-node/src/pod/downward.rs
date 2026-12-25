//! Values a pod can read about itself: object fields and container resources.

use std::collections::BTreeMap;
use std::net::IpAddr;

use k8s_openapi::api::core::v1::{Container, Pod, ResourceFieldSelector};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as ApiQuantity;
use v8s_api::quantity::Quantity;

use crate::node::Allocatable;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum DownwardError {
    #[error("unsupported fieldPath: {0}")]
    UnsupportedField(String),
    #[error("unsupported container resource : {0}")]
    UnsupportedResource(String),
    #[error("invalid quantity {0:?}")]
    InvalidQuantity(String),
    #[error("container {0} not found")]
    ContainerNotFound(String),
}

/// The container of the pod a resource selector names.
pub(crate) fn container_named<'a>(
    pod: &'a Pod,
    name: &str,
) -> Result<&'a Container, DownwardError> {
    let spec = pod.spec.as_ref();
    spec.into_iter()
        .flat_map(|s| {
            s.containers
                .iter()
                .chain(s.init_containers.iter().flatten())
        })
        .find(|c| c.name == name)
        .ok_or_else(|| DownwardError::ContainerNotFound(name.to_owned()))
}

pub(crate) struct FieldContext<'a> {
    pub pod: &'a Pod,
    pub pod_ips: &'a [String],
    pub host_ips: &'a [IpAddr],
}

fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_map(map: Option<&BTreeMap<String, String>>) -> String {
    map.into_iter()
        .flatten()
        .map(|(key, value)| format!("{key}={}", quote(value)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `metadata.labels['key']` splits into `metadata.labels` and `key`.
fn split_subscript(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_suffix("']")?;
    rest.split_once("['")
}

/// The value of a `fieldRef`.
pub(crate) fn field_value(path: &str, context: &FieldContext<'_>) -> Result<String, DownwardError> {
    let pod = context.pod;
    let meta = &pod.metadata;
    let join = |ips: &mut dyn Iterator<Item = String>| ips.collect::<Vec<_>>().join(",");
    if let Some((map, key)) = split_subscript(path) {
        let map = match map {
            "metadata.annotations" => meta.annotations.as_ref(),
            "metadata.labels" => meta.labels.as_ref(),
            _ => return Err(DownwardError::UnsupportedField(path.to_owned())),
        };
        return Ok(map.and_then(|m| m.get(key)).cloned().unwrap_or_default());
    }
    Ok(match path {
        "metadata.annotations" => format_map(meta.annotations.as_ref()),
        "metadata.labels" => format_map(meta.labels.as_ref()),
        "metadata.name" => meta.name.clone().unwrap_or_default(),
        "metadata.namespace" => meta.namespace.clone().unwrap_or_default(),
        "metadata.uid" => meta.uid.clone().unwrap_or_default(),
        "spec.nodeName" => pod
            .spec
            .as_ref()
            .and_then(|s| s.node_name.clone())
            .unwrap_or_default(),
        "spec.serviceAccountName" => pod
            .spec
            .as_ref()
            .and_then(|s| s.service_account_name.clone())
            .unwrap_or_default(),
        "status.hostIP" => context
            .host_ips
            .first()
            .map(ToString::to_string)
            .unwrap_or_default(),
        "status.hostIPs" => join(&mut context.host_ips.iter().map(ToString::to_string)),
        "status.podIP" => context.pod_ips.first().cloned().unwrap_or_default(),
        "status.podIPs" => join(&mut context.pod_ips.iter().cloned()),
        _ => return Err(DownwardError::UnsupportedField(path.to_owned())),
    })
}

fn parse(quantity: &ApiQuantity) -> Result<Quantity, DownwardError> {
    quantity
        .0
        .parse()
        .map_err(|_| DownwardError::InvalidQuantity(quantity.0.clone()))
}

#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "the division is defined on floats; quantities of interest are far below 2^53"
)]
fn divide(value: i64, divisor: i64) -> String {
    ((value as f64 / divisor as f64).ceil() as i64).to_string()
}

/// What stands for the limits a container of the pod does not set in its environment:
/// the pod's own, else what the node offers.
pub(crate) fn default_limits(
    pod: &Pod,
    allocatable: &Allocatable,
) -> Result<Allocatable, DownwardError> {
    let own = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.resources.as_ref()?.limits.as_ref());
    let limit = |name: &str, amount: fn(&Quantity) -> i64, offered: u64| {
        let set = own.and_then(|own| own.get(name)).map(parse).transpose()?;
        let set = set.filter(|limit| !limit.is_zero());
        Ok::<_, DownwardError>(set.map_or(offered, |limit| amount(&limit).unsigned_abs()))
    };
    Ok(Allocatable {
        cpu_millis: limit("cpu", Quantity::milli_value, allocatable.cpu_millis)?,
        memory_bytes: limit("memory", Quantity::value, allocatable.memory_bytes)?,
        ephemeral_storage_bytes: limit(
            "ephemeral-storage",
            Quantity::value,
            allocatable.ephemeral_storage_bytes,
        )?,
        pods: allocatable.pods,
    })
}

/// The value of a `resourceFieldRef` for `container`. `defaults` stand for limits the
/// container does not set or sets to zero.
pub(crate) fn resource_value(
    selector: &ResourceFieldSelector,
    container: &Container,
    defaults: &Allocatable,
) -> Result<String, DownwardError> {
    let unsupported = || DownwardError::UnsupportedResource(selector.resource.clone());
    let (kind, name) = selector.resource.split_once('.').ok_or_else(unsupported)?;
    let resources = container.resources.as_ref();
    let list = match kind {
        "limits" => resources.and_then(|r| r.limits.as_ref()),
        "requests" => resources.and_then(|r| r.requests.as_ref()),
        _ => return Err(unsupported()),
    };
    if !matches!(name, "cpu" | "memory" | "ephemeral-storage") && !name.starts_with("hugepages-") {
        return Err(unsupported());
    }
    let divisor = match &selector.divisor {
        Some(divisor) => parse(divisor)?,
        None => Quantity::default(),
    };
    let set = list.and_then(|l| l.get(name)).map(parse).transpose()?;
    let set = set.filter(|amount| !amount.is_zero());
    let signed = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let (value, milli) = match (set, kind, name) {
        (Some(q), _, _) => (q.value(), q.milli_value()),
        (None, "limits", "cpu") => {
            let millis = signed(defaults.cpu_millis);
            (millis / 1000, millis)
        }
        (None, "limits", "memory") => (signed(defaults.memory_bytes), 0),
        (None, "limits", "ephemeral-storage") => (signed(defaults.ephemeral_storage_bytes), 0),
        (None, _, _) => (0, 0),
    };
    Ok(if name == "cpu" {
        let divisor = if divisor.is_zero() {
            1000
        } else {
            divisor.milli_value()
        };
        divide(milli, divisor)
    } else {
        let divisor = if divisor.is_zero() {
            1
        } else {
            divisor.value()
        };
        divide(value, divisor)
    })
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::ResourceRequirements;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    fn pod() -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some("p".to_owned()),
                namespace: Some("ns".to_owned()),
                uid: Some("u-1".to_owned()),
                labels: Some(BTreeMap::from([
                    ("zone".to_owned(), "a".to_owned()),
                    ("app".to_owned(), "we\"b\n".to_owned()),
                ])),
                annotations: Some(BTreeMap::from([("k/x".to_owned(), "v".to_owned())])),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        }
    }

    #[test]
    fn field_paths() {
        let pod = pod();
        let host: IpAddr = "192.168.0.2".parse().unwrap();
        let context = FieldContext {
            pod: &pod,
            pod_ips: &["10.0.0.1".to_owned(), "fd00::1".to_owned()],
            host_ips: &[host],
        };
        let cases = [
            ("metadata.name", "p"),
            ("metadata.namespace", "ns"),
            ("metadata.uid", "u-1"),
            ("metadata.labels['zone']", "a"),
            ("metadata.labels['missing']", ""),
            ("metadata.annotations['k/x']", "v"),
            ("metadata.labels", "app=\"we\\\"b\\n\"\nzone=\"a\""),
            ("metadata.annotations", "k/x=\"v\""),
            ("status.podIP", "10.0.0.1"),
            ("status.podIPs", "10.0.0.1,fd00::1"),
            ("status.hostIP", "192.168.0.2"),
            ("status.hostIPs", "192.168.0.2"),
            ("spec.nodeName", ""),
        ];
        for (path, want) in cases {
            assert_eq!(field_value(path, &context).unwrap(), want, "{path}");
        }
        assert_eq!(
            field_value("spec.containers", &context),
            Err(DownwardError::UnsupportedField(
                "spec.containers".to_owned()
            ))
        );
        assert!(field_value("spec.x['a']", &context).is_err());
    }

    #[test]
    fn resource_fields() {
        let allocatable = Allocatable {
            cpu_millis: 3500,
            memory_bytes: 1 << 30,
            ephemeral_storage_bytes: 10 << 30,
            pods: 110,
        };
        let list = |pairs: &[(&str, &str)]| {
            Some(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), ApiQuantity((*v).to_owned())))
                    .collect(),
            )
        };
        let container = Container {
            resources: Some(ResourceRequirements {
                limits: list(&[("cpu", "1250m"), ("memory", "64Mi")]),
                requests: list(&[("cpu", "250m"), ("memory", "32Mi")]),
                ..ResourceRequirements::default()
            }),
            ..Container::default()
        };
        // (resource, divisor, value)
        let cases = [
            ("limits.cpu", None, "2"),
            ("limits.cpu", Some("1m"), "1250"),
            ("requests.cpu", None, "1"),
            ("requests.cpu", Some("1m"), "250"),
            ("limits.memory", None, "67108864"),
            ("limits.memory", Some("1Mi"), "64"),
            ("requests.memory", Some("1Mi"), "32"),
            ("limits.ephemeral-storage", Some("1Gi"), "10"),
            ("requests.ephemeral-storage", None, "0"),
        ];
        for (resource, divisor, want) in cases {
            let selector = ResourceFieldSelector {
                resource: resource.to_owned(),
                divisor: divisor.map(|d| ApiQuantity(d.to_owned())),
                container_name: None,
            };
            assert_eq!(
                resource_value(&selector, &container, &allocatable).unwrap(),
                want,
                "{resource} {divisor:?}"
            );
        }
        let bare = Container::default();
        let selector = |resource: &str| ResourceFieldSelector {
            resource: resource.to_owned(),
            ..ResourceFieldSelector::default()
        };
        assert_eq!(
            resource_value(&selector("limits.cpu"), &bare, &allocatable).unwrap(),
            "4"
        );
        assert_eq!(
            resource_value(&selector("limits.memory"), &bare, &allocatable).unwrap(),
            "1073741824"
        );
        assert!(resource_value(&selector("limits.gpu"), &bare, &allocatable).is_err());

        // Zero is no limit, and no request.
        let zeros = Container {
            resources: Some(ResourceRequirements {
                limits: list(&[("cpu", "0"), ("hugepages-2Mi", "0")]),
                requests: list(&[("cpu", "0")]),
                ..ResourceRequirements::default()
            }),
            ..Container::default()
        };
        for (resource, want) in [
            ("limits.cpu", "4"),
            ("limits.memory", "1073741824"),
            ("requests.cpu", "0"),
            ("limits.hugepages-2Mi", "0"),
        ] {
            let value = resource_value(&selector(resource), &zeros, &allocatable);
            assert_eq!(value.unwrap(), want, "{resource}");
        }
    }

    #[test]
    fn limits_of_the_pod_go_before_what_the_node_offers() {
        let node = Allocatable {
            cpu_millis: 3500,
            memory_bytes: 1 << 30,
            ephemeral_storage_bytes: 10 << 30,
            pods: 110,
        };
        assert_eq!(default_limits(&pod(), &node), Ok(node));
        let limited: Pod = serde_json::from_value(serde_json::json!({"spec": {
            "containers": [],
            "resources": {"limits": {"cpu": "1500m", "memory": "0"}},
        }}))
        .unwrap();
        let expected = Allocatable {
            cpu_millis: 1500,
            ..node
        };
        assert_eq!(default_limits(&limited, &node), Ok(expected));
    }
}
