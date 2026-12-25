use std::net::IpAddr;

use v8s_api::meta::validation::{ValidateNameFn, is_dns1123_subdomain, is_path_segment_name};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access;
use super::apimachinery::{IMMUTABLE, parse_ip_sloppy};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct IpAddress;

/// The name of an IPAddress is the address in canonical form.
fn name_is_ip(name: &str, _prefix: bool) -> Vec<String> {
    let Some(ip) = parse_ip_sloppy(name) else {
        return vec!["must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)".to_owned()];
    };
    match name.parse::<IpAddr>() {
        Err(_) => vec!["must not have leading 0s".to_owned()],
        Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some() => {
            vec!["must not be an IPv4-mapped IPv6 address".to_owned()]
        }
        Ok(_) if ip.to_string() != name => {
            vec![format!("must be in canonical form ({:?})", ip.to_string())]
        }
        Ok(_) => Vec::new(),
    }
}

fn parent(object: &Value) -> Option<&Value> {
    access::field(object.get("spec")?, "parentRef")
}

fn validate_parent(object: &Value) -> ErrorList {
    let path = Path::new("spec").child("parentRef");
    let Some(parent) = parent(object) else {
        return Error::required(&path, "").into();
    };
    let mut errors = ErrorList::new();
    let group = access::string(parent, "group");
    for message in is_dns1123_subdomain(group)
        .into_iter()
        .filter(|_| !group.is_empty())
    {
        errors.push(Error::invalid(&path.child("group"), group, message));
    }
    for key in ["resource", "name"] {
        let value = access::string(parent, key);
        if value.is_empty() {
            errors.push(Error::required(&path.child(key), ""));
            continue;
        }
        for message in is_path_segment_name(value) {
            errors.push(Error::invalid(&path.child(key), value, message));
        }
    }
    let namespace = access::string(parent, "namespace");
    if !namespace.is_empty() {
        for message in is_path_segment_name(namespace) {
            errors.push(Error::invalid(&path.child("namespace"), namespace, message));
        }
    }
    errors
}

impl Strategy for IpAddress {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_ip
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "ParentRef",
                "string",
                "parentRef references the resource that an IPAddress is attached to. An \
                 IPAddress must reference a parent object.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let Some(parent) = parent(object) else {
            return vec!["<none>".into()];
        };
        let (group, resource) = (
            access::string(parent, "group"),
            access::string(parent, "resource"),
        );
        let mut cell = if group.is_empty() {
            resource.to_lowercase()
        } else {
            format!("{resource}.{group}").to_lowercase()
        };
        let namespace = access::string(parent, "namespace");
        if !namespace.is_empty() {
            cell.push('/');
            cell.push_str(namespace);
        }
        cell.push('/');
        cell.push_str(access::string(parent, "name"));
        vec![cell.into()]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_parent(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if parent(object) == parent(old) {
            return ErrorList::new();
        }
        Error::invalid(
            &Path::new("spec").child("parentRef"),
            BadValue::Json(parent(object).cloned().unwrap_or(Value::Null)),
            IMMUTABLE,
        )
        .into()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn address(parent: Value) -> Value {
        let mut object = json!({"metadata": {"name": "192.168.1.1"}, "spec": {}});
        object["spec"]["parentRef"] = parent;
        object
    }

    #[test]
    fn names_as_upstream() {
        for name in ["192.168.1.1", "2001:4860:4860::8888"] {
            assert!(name_is_ip(name, false).is_empty(), "{name}");
        }
        for name in [
            "test-name",
            "192.168.001.001",
            "2001:4860:4860:0::8888",
            "2001:4860:4860::AAAA",
            "::ffff:1.2.3.4",
        ] {
            assert_eq!(name_is_ip(name, false).len(), 1, "{name}");
        }
    }

    #[test]
    fn parent_references_as_upstream() {
        let cases = [
            (json!(null), 1),
            (json!({}), 2),
            (
                json!({"group": "", "resource": "services", "name": "foo", "namespace": "bar"}),
                0,
            ),
            (json!({"group": "", "name": "foo", "namespace": "bar"}), 1),
            (
                json!({"group": "", "resource": "services", "namespace": "bar"}),
                1,
            ),
            (
                json!({"group": "bad/group", "resource": "services", "name": "foo"}),
                1,
            ),
            (
                json!({"group": "", "resource": "serv/ices", "name": "foo"}),
                1,
            ),
            (
                json!({"group": "", "resource": "services", "name": "f/oo"}),
                1,
            ),
            (
                json!({"group": "", "resource": "services", "name": "foo", "namespace": "b/ar"}),
                1,
            ),
            (
                json!({"group": "apps.k8s.io", "resource": "gateways", "name": "foo"}),
                0,
            ),
        ];
        for (parent, expected) in cases {
            let errors = validate_parent(&address(parent.clone()));
            assert_eq!(errors.len(), expected, "{parent}");
        }
    }

    #[test]
    fn the_parent_is_shown_as_group_resource_namespace_name() {
        let cell = |parent: Value| IpAddress.cells(&address(parent))[0].clone();
        assert_eq!(
            cell(json!({"resource": "services", "namespace": "default", "name": "kubernetes"})),
            "services/default/kubernetes"
        );
        assert_eq!(
            cell(json!({"group": "example.com", "resource": "Gateways", "name": "g"})),
            "gateways.example.com/g"
        );
    }
}
