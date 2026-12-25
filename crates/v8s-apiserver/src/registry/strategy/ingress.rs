use std::collections::BTreeSet;

use v8s_api::meta::validation::{
    is_dns1123_subdomain, is_path_segment_name, is_wildcard_dns1123_subdomain, name_is_dns_label,
    name_is_dns_subdomain,
};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, field, list, opt_string, remove, string, strings};
use super::apimachinery::{is_valid_port_name, is_valid_port_num, legacy_ip, parse_ip_sloppy};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const CLASS_ANNOTATION: &str = "kubernetes.io/ingress.class";
const PATH_TYPES: [&str; 3] = ["Exact", "ImplementationSpecific", "Prefix"];
const INVALID_PATH_SEQUENCES: [&str; 5] = ["//", "/./", "/../", "%2f", "%2F"];
const INVALID_PATH_SUFFIXES: [&str; 2] = ["/..", "/."];

pub struct Ingress;

/// What an update keeps accepting because the stored object already has it.
#[derive(Clone, Copy, Default)]
struct Options {
    allow_invalid_secret_name: bool,
    allow_invalid_wildcard_host_rule: bool,
}

fn invalid_each(path: &Path, value: &str, messages: Vec<String>) -> ErrorList {
    messages
        .into_iter()
        .map(|message| Error::invalid(path, value, message))
        .collect()
}

fn tls_secret_name_errors(name: &str) -> Vec<String> {
    if name.is_empty() {
        return Vec::new();
    }
    name_is_dns_subdomain(name, false)
}

/// A reference to an object in the namespace of the referrer, or in none.
pub(super) fn validate_typed_local_reference(reference: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(group) = opt_string(reference, "apiGroup") {
        errors.append(invalid_each(
            &path.child("apiGroup"),
            group,
            is_dns1123_subdomain(group),
        ));
    }
    for key in ["kind", "name"] {
        let value = string(reference, key);
        if value.is_empty() {
            errors.push(Error::required(&path.child(key), ""));
        } else {
            errors.append(invalid_each(
                &path.child(key),
                value,
                is_path_segment_name(value),
            ));
        }
    }
    errors
}

fn validate_backend(backend: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    match (field(backend, "resource"), field(backend, "service")) {
        (Some(_), Some(_)) => errors.push(Error::invalid(
            path,
            "",
            "cannot set both resource and service backends",
        )),
        (Some(resource), None) => {
            errors.append(validate_typed_local_reference(
                resource,
                &path.child("resource"),
            ));
        }
        (None, Some(service)) => {
            let service_path = path.child("service");
            let name = string(service, "name");
            if name.is_empty() {
                errors.push(Error::required(&service_path.child("name"), ""));
            } else {
                errors.append(invalid_each(
                    &service_path.child("name"),
                    name,
                    name_is_dns_label(name, false),
                ));
            }
            let port_name = at(service, "port/name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let port_number = at(service, "port/number")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let port_path = service_path.child("port");
            match (!port_name.is_empty(), port_number != 0) {
                (true, true) => errors.push(Error::invalid(
                    path,
                    "",
                    "cannot set both port name & port number",
                )),
                (true, false) => errors.append(invalid_each(
                    &port_path.child("name"),
                    port_name,
                    is_valid_port_name(port_name),
                )),
                (false, true) => {
                    for message in is_valid_port_num(port_number) {
                        errors.push(Error::invalid(
                            &port_path.child("number"),
                            port_number,
                            message,
                        ));
                    }
                }
                (false, false) => {
                    errors.push(Error::required(path, "port name or number is required"));
                }
            }
        }
        (None, None) => errors.push(Error::invalid(
            path,
            "",
            "resource or service backend is required",
        )),
    }
    errors
}

fn validate_http_path(http_path: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(path_type) = opt_string(http_path, "pathType") else {
        return Error::required(&path.child("pathType"), "pathType must be specified").into();
    };
    let value = string(http_path, "path");
    let value_path = path.child("path");
    match path_type {
        "Exact" | "Prefix" => {
            if !value.starts_with('/') {
                errors.push(Error::invalid(
                    &value_path,
                    value,
                    "must be an absolute path",
                ));
            }
            for sequence in INVALID_PATH_SEQUENCES {
                if value.contains(sequence) {
                    errors.push(Error::invalid(
                        &value_path,
                        value,
                        format!("must not contain '{sequence}'"),
                    ));
                }
            }
            for suffix in INVALID_PATH_SUFFIXES {
                if value.ends_with(suffix) {
                    errors.push(Error::invalid(
                        &value_path,
                        value,
                        format!("cannot end with '{suffix}'"),
                    ));
                }
            }
        }
        "ImplementationSpecific" => {
            if !value.is_empty() && !value.starts_with('/') {
                errors.push(Error::invalid(
                    &value_path,
                    value,
                    "must be an absolute path",
                ));
            }
        }
        other => errors.push(Error::not_supported(
            &path.child("pathType"),
            other,
            &PATH_TYPES,
        )),
    }
    let empty = Value::Object(Default::default());
    errors.append(validate_backend(
        field(http_path, "backend").unwrap_or(&empty),
        &path.child("backend"),
    ));
    errors
}

fn validate_rule_value(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(http) = field(rule, "http") {
        let paths_path = path.child("http").child("paths");
        let paths = list(http, "paths");
        if paths.is_empty() {
            errors.push(Error::required(&paths_path, ""));
        }
        for (i, http_path) in paths.iter().enumerate() {
            errors.append(validate_http_path(http_path, &paths_path.index(i)));
        }
    }
    errors
}

fn validate_rules(rules: &[Value], path: &Path, options: Options) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, rule) in rules.iter().enumerate() {
        let host = string(rule, "host");
        let host_path = path.index(i).child("host");
        let wildcard = host.contains('*');
        if !host.is_empty() {
            if parse_ip_sloppy(host).is_some() {
                errors.push(Error::invalid(
                    &host_path,
                    host,
                    "must be a DNS name, not an IP address",
                ));
            }
            let messages = if wildcard {
                is_wildcard_dns1123_subdomain(host)
            } else {
                is_dns1123_subdomain(host)
            };
            errors.append(invalid_each(&host_path, host, messages));
        }
        if !wildcard || !options.allow_invalid_wildcard_host_rule {
            errors.append(validate_rule_value(rule, &path.index(i)));
        }
    }
    errors
}

fn validate_tls(tls: &[Value], path: &Path, options: Options) -> ErrorList {
    let mut errors = ErrorList::new();
    for (i, entry) in tls.iter().enumerate() {
        for (j, host) in strings(entry, "hosts").enumerate() {
            let messages = if host.contains('*') {
                is_wildcard_dns1123_subdomain(host)
            } else {
                is_dns1123_subdomain(host)
            };
            errors.append(invalid_each(
                &path.index(i).child("hosts").index(j),
                host,
                messages,
            ));
        }
        if !options.allow_invalid_secret_name {
            let name = string(entry, "secretName");
            errors.append(invalid_each(
                &path.index(i).child("secretName"),
                name,
                tls_secret_name_errors(name),
            ));
        }
    }
    errors
}

fn validate_spec(object: &Value, options: Options) -> ErrorList {
    let empty = Value::Object(Default::default());
    let spec = field(object, "spec").unwrap_or(&empty);
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let rules = list(spec, "rules");
    let backend = field(spec, "defaultBackend");
    if rules.is_empty() && backend.is_none() {
        errors.push(Error::invalid(
            &path,
            BadValue::Json(field(spec, "rules").cloned().unwrap_or_default()),
            "either `defaultBackend` or `rules` must be specified",
        ));
    }
    if let Some(backend) = backend {
        errors.append(validate_backend(backend, &path.child("defaultBackend")));
    }
    errors.append(validate_rules(rules, &path.child("rules"), options));
    errors.append(validate_tls(list(spec, "tls"), &path.child("tls"), options));
    if let Some(class) = opt_string(spec, "ingressClassName") {
        errors.append(invalid_each(
            &path.child("ingressClassName"),
            class,
            name_is_dns_subdomain(class, false),
        ));
    }
    errors
}

fn validate_create(object: &Value) -> ErrorList {
    let mut errors = validate_spec(object, Options::default());
    let annotation =
        at(object, "metadata/annotations").and_then(|a| opt_string(a, CLASS_ANNOTATION));
    let class = at(object, "spec/ingressClassName").and_then(Value::as_str);
    if let (Some(annotation), Some(class)) = (annotation, class)
        && annotation != class
    {
        errors.push(Error::invalid(
            &Path::new("annotations").child(CLASS_ANNOTATION),
            annotation,
            "must match `ingressClassName` when both are specified",
        ));
    }
    errors
}

fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let old_spec = field(old, "spec");
    let old_list = |key| old_spec.map(|spec| list(spec, key)).unwrap_or_default();
    let options = Options {
        allow_invalid_secret_name: old_list("tls")
            .iter()
            .any(|tls| !tls_secret_name_errors(string(tls, "secretName")).is_empty()),
        allow_invalid_wildcard_host_rule: old_list("rules").iter().any(|rule| {
            string(rule, "host").contains('*')
                && !validate_rule_value(rule, &Path::new("")).is_empty()
        }),
    };
    validate_spec(object, options)
}

fn ingress_points(object: &Value) -> &[Value] {
    at(object, "status/loadBalancer")
        .map(|lb| list(lb, "ingress"))
        .unwrap_or_default()
}

fn validate_status_update(object: &Value, old: &Value) -> ErrorList {
    let existing: Vec<&str> = ingress_points(old)
        .iter()
        .map(|point| string(point, "ip"))
        .filter(|ip| !ip.is_empty())
        .collect();
    let path = Path::new("status").child("loadBalancer").child("ingress");
    let mut errors = ErrorList::new();
    for (i, point) in ingress_points(object).iter().enumerate() {
        let ip = string(point, "ip");
        if !ip.is_empty() {
            errors.append(legacy_ip(&path.index(i).child("ip"), ip, true, &existing));
        }
        let hostname = string(point, "hostname");
        if !hostname.is_empty() {
            let hostname_path = path.index(i).child("hostname");
            errors.append(invalid_each(
                &hostname_path,
                hostname,
                is_dns1123_subdomain(hostname),
            ));
            if parse_ip_sloppy(hostname).is_some() {
                errors.push(Error::invalid(
                    &hostname_path,
                    hostname,
                    "must be a DNS name, not an IP address",
                ));
            }
        }
    }
    errors
}

fn hosts(rules: &[Value]) -> String {
    const MAX: usize = 3;
    let named: Vec<&str> = rules
        .iter()
        .take(MAX)
        .map(|rule| string(rule, "host"))
        .filter(|host| !host.is_empty())
        .collect();
    if named.is_empty() {
        return "*".to_owned();
    }
    let joined = named.join(",");
    if rules.len() > MAX {
        return format!("{joined} + {} more...", rules.len() - MAX);
    }
    joined
}

impl Strategy for Ingress {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 6] = [
            NAME_COLUMN,
            Column::new(
                "Class",
                "string",
                "The name of the IngressClass resource that should be used for additional \
                 configuration",
            ),
            Column::new(
                "Hosts",
                "string",
                "Hosts that incoming requests are matched against before the ingress rule",
            ),
            Column::new(
                "Address",
                "string",
                "Address is a list containing ingress points for the load-balancer",
            ),
            Column::new("Ports", "string", "Ports of TLS configurations that open"),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let empty = Value::Object(Default::default());
        let spec = field(object, "spec").unwrap_or(&empty);
        let addresses: BTreeSet<&str> = ingress_points(object)
            .iter()
            .map(|point| match string(point, "ip") {
                "" => string(point, "hostname"),
                ip => ip,
            })
            .filter(|address| !address.is_empty())
            .collect();
        let ports = if list(spec, "tls").is_empty() {
            "80"
        } else {
            "80, 443"
        };
        vec![
            opt_string(spec, "ingressClassName")
                .unwrap_or("<none>")
                .into(),
            hosts(list(spec, "rules")).into(),
            addresses.into_iter().collect::<Vec<_>>().join(",").into(),
            ports.into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_create(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            validate_status_update(object, old)
        } else {
            validate_update(object, old)
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    fn backend() -> Value {
        json!({"service": {"name": "defaultbackend", "port": {"number": 80}}})
    }

    fn base() -> Value {
        json!({
            "metadata": {"name": "foo", "namespace": "default"},
            "spec": {
                "defaultBackend": backend(),
                "rules": [{"host": "foo.bar.com", "http": {"paths": [{
                    "path": "/foo",
                    "pathType": "ImplementationSpecific",
                    "backend": backend(),
                }]}}],
            },
            "status": {"loadBalancer": {"ingress": [{"ip": "127.0.0.1"}]}},
        })
    }

    fn tweaked(pointer: &str, value: Value) -> Value {
        let mut object = base();
        set(&mut object, pointer, value);
        object
    }

    fn set(object: &mut Value, pointer: &str, value: Value) {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let parent = object.pointer_mut(parent).unwrap();
        if value.is_null() {
            parent.as_object_mut().unwrap().remove(key);
        } else {
            parent[key] = value;
        }
    }

    fn fields(errors: &ErrorList) -> Vec<&str> {
        errors.iter().map(|e| e.field.as_str()).collect()
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    const PATH: &str = "/spec/rules/0/http/paths/0";

    #[test]
    fn spec_table() {
        let both = json!({
            "service": {"name": "defaultbackend", "port": {"name": "http"}},
            "resource": {"apiGroup": "example.com", "kind": "foo", "name": "bar"},
        });
        let cases: Vec<(&str, Value, Vec<&str>)> = vec![
            (
                "empty path (implementation specific)",
                tweaked(&format!("{PATH}/path"), json!("")),
                vec![],
            ),
            (
                "valid path",
                tweaked(&format!("{PATH}/path"), json!("/valid")),
                vec![],
            ),
            (
                "backend with no service",
                tweaked("/spec/defaultBackend/service/name", json!("")),
                vec!["spec.defaultBackend.service.name"],
            ),
            (
                "invalid path type",
                tweaked(&format!("{PATH}/pathType"), json!("foo")),
                vec!["spec.rules[0].http.paths[0].pathType"],
            ),
            (
                "empty path (prefix)",
                {
                    let mut o = tweaked(&format!("{PATH}/path"), json!(""));
                    set(&mut o, &format!("{PATH}/pathType"), json!("Prefix"));
                    o
                },
                vec!["spec.rules[0].http.paths[0].path"],
            ),
            (
                "no paths",
                tweaked("/spec/rules/0/http/paths", json!([])),
                vec!["spec.rules[0].http.paths"],
            ),
            ("no rules", tweaked("/spec/rules", Value::Null), vec![]),
            (
                "no defaultBackend",
                tweaked("/spec/defaultBackend", Value::Null),
                vec![],
            ),
            (
                "no defaultBackend or rules specified",
                {
                    let mut o = tweaked("/spec/defaultBackend", Value::Null);
                    set(&mut o, "/spec/rules", json!([]));
                    o
                },
                vec!["spec"],
            ),
            (
                "invalid host (foobar:80)",
                tweaked("/spec/rules/0/host", json!("foobar:80")),
                vec!["spec.rules[0].host"],
            ),
            (
                "invalid host (127.0.0.1)",
                tweaked("/spec/rules/0/host", json!("127.0.0.1")),
                vec!["spec.rules[0].host"],
            ),
            (
                "valid wildcard host",
                tweaked("/spec/rules/0/host", json!("*.bar.com")),
                vec![],
            ),
            (
                "invalid wildcard host (foo.*.bar.com)",
                tweaked("/spec/rules/0/host", json!("foo.*.bar.com")),
                vec!["spec.rules[0].host"],
            ),
            (
                "invalid wildcard host (*)",
                tweaked("/spec/rules/0/host", json!("*")),
                vec!["spec.rules[0].host"],
            ),
            (
                "path resource backend and service are not allowed together",
                tweaked(&format!("{PATH}/backend"), both.clone()),
                vec!["spec.rules[0].http.paths[0].backend"],
            ),
            (
                "spec.backend resource and service are not allowed together",
                tweaked("/spec/defaultBackend", both),
                vec!["spec.defaultBackend"],
            ),
            (
                "port name and number",
                tweaked("/spec/defaultBackend/service/port/name", json!("http")),
                vec!["spec.defaultBackend"],
            ),
            (
                "no port",
                tweaked("/spec/defaultBackend/service/port", json!({})),
                vec!["spec.defaultBackend"],
            ),
            (
                "no backend kind",
                tweaked("/spec/defaultBackend", json!({})),
                vec!["spec.defaultBackend"],
            ),
            (
                "resource backend without kind and with a bad name",
                tweaked("/spec/defaultBackend", json!({"resource": {"name": "a/b"}})),
                vec![
                    "spec.defaultBackend.resource.kind",
                    "spec.defaultBackend.resource.name",
                ],
            ),
            (
                "missing path type",
                tweaked(&format!("{PATH}/pathType"), Value::Null),
                vec!["spec.rules[0].http.paths[0].pathType"],
            ),
            (
                "bad class name",
                tweaked("/spec/ingressClassName", json!("Foo")),
                vec!["spec.ingressClassName"],
            ),
        ];
        for (name, object, expected) in cases {
            let errors = validate_spec(&object, Options::default());
            assert_eq!(fields(&errors), expected, "{name}: {errors:?}");
        }
    }

    #[test]
    fn path_table() {
        let field = "testing.http.paths[0].path";
        let cases = [
            (
                "ImplementationSpecific",
                "foo",
                Some("must be an absolute path"),
            ),
            ("ImplementationSpecific", "/foo", None),
            ("ImplementationSpecific", "/foo/bar/foo", None),
            ("ImplementationSpecific", "/foo//bar/foo", None),
            ("Prefix", "foo", Some("must be an absolute path")),
            ("Prefix", "/foo", None),
            ("Prefix", "/foo/bar/foo", None),
            ("Prefix", "/foo//bar/foo", Some("must not contain '//'")),
            ("Exact", "foo", Some("must be an absolute path")),
            ("Exact", "/foo", None),
            ("Exact", "/foo/bar/foo", None),
            ("Exact", "/foo//bar/foo", Some("must not contain '//'")),
            ("Prefix", "/foo/./foo", Some("must not contain '/./'")),
            ("Exact", "/foo/../foo", Some("must not contain '/../'")),
            ("Prefix", "/foo/%2f/foo", Some("must not contain '%2f'")),
            ("Exact", "/foo/%2F/foo", Some("must not contain '%2F'")),
            ("Exact", "/foo/..", Some("cannot end with '/..'")),
            ("Prefix", "/foo/.", Some("cannot end with '/.'")),
        ];
        for (path_type, path, detail) in cases {
            let rule = json!({"http": {"paths": [{
                "path": path, "pathType": path_type, "backend": backend(),
            }]}});
            let expected: Vec<String> = detail
                .iter()
                .map(|d| format!("{field}: Invalid value: {path:?}: {d}"))
                .collect();
            let errors = validate_rule_value(&rule, &Path::new("testing"));
            assert_eq!(texts(&errors), expected, "{path_type} {path}");
        }
    }

    #[test]
    fn create_checks_the_class_annotation() {
        let annotated = |class: &str| {
            tweaked(
                "/metadata/annotations",
                json!({"kubernetes.io/ingress.class": class}),
            )
        };
        assert!(validate_create(&annotated("foo")).is_empty());
        let mut same = annotated("bar");
        set(&mut same, "/spec/ingressClassName", json!("bar"));
        assert!(validate_create(&same).is_empty());
        let mut different = annotated("foo");
        set(&mut different, "/spec/ingressClassName", json!("bar"));
        assert_eq!(
            texts(&validate_create(&different)),
            [
                "annotations.kubernetes.io/ingress.class: Invalid value: \"foo\": must match \
              `ingressClassName` when both are specified"
            ]
        );
        let no_spec = json!({"metadata": {"name": "a"}});
        assert_eq!(
            texts(&validate_create(&no_spec)),
            ["spec: Invalid value: null: either `defaultBackend` or `rules` must be specified"]
        );
    }

    #[test]
    fn tls_hosts_and_secret_names() {
        let with_tls = |tls: Value| tweaked("/spec/tls", tls);
        let bad_wildcard = with_tls(json!([{"hosts": ["foo.*.bar.com"]}]));
        let errors = validate_create(&bad_wildcard);
        assert_eq!(fields(&errors), ["spec.tls[0].hosts[0]"]);
        assert!(validate_create(&with_tls(json!([{"hosts": ["*.bar.com"]}]))).is_empty());
        assert!(validate_create(&with_tls(json!([{"hosts": []}]))).is_empty());
        assert!(validate_create(&with_tls(json!([{"secretName": "name"}]))).is_empty());

        let bad_secret = with_tls(json!([{"secretName": "invalid name"}]));
        assert_eq!(
            fields(&validate_create(&bad_secret)),
            ["spec.tls[0].secretName"]
        );
        assert_eq!(
            fields(&validate_update(&bad_secret, &base())),
            ["spec.tls[0].secretName"]
        );
        let other_bad = with_tls(json!([{"secretName": "other invalid name"}]));
        assert!(validate_update(&other_bad, &bad_secret).is_empty());
    }

    #[test]
    fn update_keeps_accepting_invalid_wildcard_rules() {
        let mut bad = tweaked("/spec/rules/0/host", json!("*.foo.com"));
        set(&mut bad, &format!("{PATH}/path"), json!("/foo//bar"));
        set(&mut bad, &format!("{PATH}/pathType"), json!("Exact"));
        assert_eq!(
            fields(&validate_update(&bad, &base())),
            ["spec.rules[0].http.paths[0].path"]
        );
        assert!(validate_update(&bad, &bad).is_empty());
        let mut plain_host = bad.clone();
        set(&mut plain_host, "/spec/rules/0/host", json!("foo.com"));
        assert_eq!(validate_update(&plain_host, &bad).len(), 1);
    }

    #[test]
    fn status_update_table() {
        let status = |points: Value| tweaked("/status/loadBalancer/ingress", points);
        let old = status(json!([{"ip": "127.0.0.1", "hostname": "foo.bar.com"}]));
        let new = status(json!([{"ip": "127.0.0.2", "hostname": "foo.com"}]));
        assert!(validate_status_update(&new, &old).is_empty());
        let legacy = status(json!([{"ip": "001.002.003.004", "hostname": "foo.com"}]));
        assert!(validate_status_update(&legacy, &legacy).is_empty());
        assert_eq!(
            texts(&validate_status_update(&legacy, &old)),
            [
                "status.loadBalancer.ingress[0].ip: Invalid value: \"001.002.003.004\": must not \
              have leading 0s"
            ]
        );
        let invalid_ip = status(json!([{"ip": "abcd", "hostname": "foo.com"}]));
        assert_eq!(
            texts(&validate_status_update(&invalid_ip, &old)),
            [
                "status.loadBalancer.ingress[0].ip: Invalid value: \"abcd\": must be a valid IP \
              address, (e.g. 10.9.8.7 or 2001:db8::ffff)"
            ]
        );
        let invalid_hostname = status(json!([{"ip": "127.0.0.1", "hostname": "127.0.0.1"}]));
        assert_eq!(
            texts(&validate_status_update(&invalid_hostname, &old)),
            [
                "status.loadBalancer.ingress[0].hostname: Invalid value: \"127.0.0.1\": must be a \
              DNS name, not an IP address"
            ]
        );
    }

    #[test]
    fn cells_summarise_hosts_addresses_and_ports() {
        let mut object = base();
        assert_eq!(
            Ingress.cells(&object),
            [
                json!("<none>"),
                json!("foo.bar.com"),
                json!("127.0.0.1"),
                json!("80")
            ]
        );
        set(&mut object, "/spec/tls", json!([{}]));
        set(&mut object, "/spec/ingressClassName", json!("nginx"));
        set(
            &mut object,
            "/spec/rules",
            json!([{"host": "a"}, {}, {"host": "c"}, {"host": "d"}, {"host": "e"}]),
        );
        assert_eq!(
            Ingress.cells(&object)[..2],
            [json!("nginx"), json!("a,c + 2 more...")]
        );
        assert_eq!(Ingress.cells(&object)[3], "80, 443");
        assert_eq!(hosts(&[]), "*");
    }

    #[tokio::test]
    async fn status_is_written_only_through_the_subresource() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        let user = system_user("test");
        let gvr = GroupVersionResource::from_static("networking.k8s.io", "v1", "ingresses");
        let scope = ResourceScope::namespaced(gvr, "default");
        let options = WriteOptions::default();
        let parse = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();

        let created = registry
            .create(&user, &scope, base().to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object = parse(&created.object);
        assert!(object.get("status").is_none());
        assert_eq!(object["metadata"]["generation"], 1);

        object["status"] = json!({"loadBalancer": {"ingress": [{"hostname": "1.2.3.4"}]}});
        let refused = registry
            .update(
                &user,
                &scope.object("foo").subresource("status"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("must be a DNS name, not an IP address")
        );

        object["status"] = json!({"loadBalancer": {"ingress": [{"ip": "1.2.3.4"}]}});
        object["spec"]["ingressClassName"] = json!("ignored");
        let written = registry
            .update(
                &user,
                &scope.object("foo").subresource("status"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
        let stored = parse(&written.object);
        assert_eq!(
            stored["status"]["loadBalancer"]["ingress"][0]["ip"],
            "1.2.3.4"
        );
        assert!(stored["spec"].get("ingressClassName").is_none());
        assert_eq!(stored["metadata"]["generation"], 1);

        let invalid = registry
            .create(
                &user,
                &scope,
                br#"{"metadata":{"name":"bar"},"spec":{}}"#,
                &options,
            )
            .await
            .unwrap_err();
        assert_eq!(invalid.code, 422);
    }
}
