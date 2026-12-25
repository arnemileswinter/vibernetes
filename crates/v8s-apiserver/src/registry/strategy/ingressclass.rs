use v8s_api::meta::validation::{is_dns1123_subdomain, is_path_segment_name, name_is_dns_label};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, default_to, existing_mut, field, opt_string, string};
use super::apimachinery::{immutable, regex_error};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const MAX_CONTROLLER_LENGTH: usize = 250;
const SCOPES: [&str; 2] = ["Cluster", "Namespace"];
const HTTP_PATH_FORMAT: &str = r"[A-Za-z0-9/\-._~%!$&'()*+,;=:]+";

pub struct IngressClass;

fn invalid_each(path: &Path, value: &str, messages: Vec<String>) -> ErrorList {
    messages
        .into_iter()
        .map(|message| Error::invalid(path, value, message))
        .collect()
}

fn is_http_path(path: &str) -> bool {
    !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~%!$&'()*+,;=:".contains(&b))
}

/// A DNS subdomain, a slash and an HTTP path, such as `acme.io/foo`.
fn domain_prefixed_path(path: &Path, value: &str) -> ErrorList {
    if value.is_empty() {
        return Error::required(path, "").into();
    }
    let Some((host, rest)) = value
        .split_once('/')
        .filter(|(host, rest)| !host.is_empty() && !rest.is_empty())
    else {
        return Error::invalid(
            path,
            value,
            "must be a domain-prefixed path (such as \"acme.io/foo\")",
        )
        .into();
    };
    let mut errors = invalid_each(path, host, is_dns1123_subdomain(host));
    if !is_http_path(rest) {
        errors.push(Error::invalid(
            path,
            rest,
            regex_error("Invalid path", HTTP_PATH_FORMAT, &[]),
        ));
    }
    errors
}

fn validate_parameters(parameters: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(group) = opt_string(parameters, "apiGroup") {
        errors.append(invalid_each(
            &path.child("apiGroup"),
            group,
            is_dns1123_subdomain(group),
        ));
    }
    for key in ["kind", "name"] {
        let value = string(parameters, key);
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
    let namespace = opt_string(parameters, "namespace");
    let namespace_path = path.child("namespace");
    match opt_string(parameters, "scope") {
        None => errors.push(Error::required(&path.child("scope"), "")),
        Some("Namespace") => match namespace {
            None => errors.push(Error::required(
                &namespace_path,
                "`parameters.scope` is set to 'Namespace'",
            )),
            Some(namespace) => errors.append(invalid_each(
                &namespace_path,
                namespace,
                name_is_dns_label(namespace, false),
            )),
        },
        Some("Cluster") => {
            if namespace.is_some() {
                errors.push(Error::forbidden(
                    &namespace_path,
                    "`parameters.scope` is set to 'Cluster'",
                ));
            }
        }
        Some(other) => errors.push(Error::not_supported(&path.child("scope"), other, &SCOPES)),
    }
    errors
}

fn controller(object: &Value) -> &str {
    at(object, "spec/controller")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn validate(object: &Value) -> ErrorList {
    let path = Path::new("spec");
    let controller_path = path.child("controller");
    let controller = controller(object);
    let mut errors = ErrorList::new();
    if controller.is_empty() {
        errors.push(Error::required(&controller_path, ""));
    } else {
        if controller.len() > MAX_CONTROLLER_LENGTH {
            errors.push(Error::too_long(&controller_path, MAX_CONTROLLER_LENGTH));
        }
        errors.append(domain_prefixed_path(&controller_path, controller));
    }
    if let Some(parameters) = at(object, "spec/parameters") {
        errors.append(validate_parameters(parameters, &path.child("parameters")));
    }
    errors
}

fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let controller_of = |o: &Value| Value::from(controller(o));
    let mut errors = immutable(
        Some(&controller_of(object)),
        Some(&controller_of(old)),
        &Path::new("spec").child("controller"),
    );
    errors.append(validate(object));
    errors
}

fn set_defaults(object: &mut Value) {
    if let Some(parameters) =
        existing_mut(object, "spec").and_then(|spec| existing_mut(spec, "parameters"))
    {
        default_to(parameters, "scope", "Cluster");
    }
}

impl Strategy for IngressClass {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 4] = [
            NAME_COLUMN,
            Column::new(
                "Controller",
                "string",
                "Controller that is responsible for handling this class",
            ),
            Column::new(
                "Parameters",
                "string",
                "A reference to a resource with additional parameters",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let parameters = at(object, "spec/parameters").map_or_else(
            || "<none>".to_owned(),
            |parameters| {
                let mut text = string(parameters, "kind").to_owned();
                if let Some(group) = field(parameters, "apiGroup").and_then(Value::as_str) {
                    text.push('.');
                    text.push_str(group);
                }
                text.push('/');
                text.push_str(string(parameters, "name"));
                text
            },
        );
        vec![controller(object).into(), parameters.into()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate_update(object, old)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    fn class(controller: &str, parameters: Value) -> Value {
        let mut object =
            json!({"metadata": {"name": "test123"}, "spec": {"controller": controller}});
        if !parameters.is_null() {
            object["spec"]["parameters"] = parameters;
        }
        object
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn validation_table() {
        let params = |fields: Value| class("foo.co/bar", fields);
        let cases: Vec<(&str, Value, Vec<&str>)> = vec![
            ("valid controller", class("foo.co/bar", Value::Null), vec![]),
            (
                "empty controller",
                class("", Value::Null),
                vec!["spec.controller: Required value"],
            ),
            (
                "controller max length",
                class(&format!("foo.co/{}", "a".repeat(243)), Value::Null),
                vec![],
            ),
            (
                "controller too long",
                class(&format!("foo.co/{}", "a".repeat(244)), Value::Null),
                vec!["spec.controller: Too long: may not be more than 250 bytes"],
            ),
            (
                "controller without a domain",
                class("foo", Value::Null),
                vec![
                    "spec.controller: Invalid value: \"foo\": must be a domain-prefixed path \
                     (such as \"acme.io/foo\")",
                ],
            ),
            (
                "controller with a bad path",
                class("foo.co/a b", Value::Null),
                vec![
                    "spec.controller: Invalid value: \"a b\": Invalid path (regex used for \
                     validation is '[A-Za-z0-9/\\-._~%!$&'()*+,;=:]+')",
                ],
            ),
            (
                "valid params",
                params(
                    json!({"apiGroup": "example.com", "kind": "foo", "name": "bar", "scope": "Cluster"}),
                ),
                vec![],
            ),
            (
                "no kind",
                params(
                    json!({"apiGroup": "example.com", "kind": "", "name": "bar", "scope": "Cluster"}),
                ),
                vec!["spec.parameters.kind: Required value"],
            ),
            (
                "no name",
                params(
                    json!({"apiGroup": "example.com", "kind": "foo", "name": "", "scope": "Cluster"}),
                ),
                vec!["spec.parameters.name: Required value"],
            ),
            (
                "bad kind",
                params(json!({"kind": "foo/", "name": "bar", "scope": "Cluster"})),
                vec!["spec.parameters.kind: Invalid value: \"foo/\": may not contain '/'"],
            ),
            (
                "bad scope",
                params(json!({"kind": "foo", "name": "bar", "scope": "bad-scope"})),
                vec![
                    "spec.parameters.scope: Unsupported value: \"bad-scope\": supported values: \
                     \"Cluster\", \"Namespace\"",
                ],
            ),
            (
                "valid Namespace scope",
                params(
                    json!({"kind": "foo", "name": "bar", "scope": "Namespace", "namespace": "foo-ns"}),
                ),
                vec![],
            ),
            (
                "invalid namespace",
                params(
                    json!({"kind": "foo", "name": "bar", "scope": "Namespace", "namespace": "foo_ns"}),
                ),
                vec![
                    "spec.parameters.namespace: Invalid value: \"foo_ns\": a lowercase RFC 1123 \
                     label must consist of lower case alphanumeric characters or '-', and must \
                     start and end with an alphanumeric character (e.g. 'my-name',  or \
                     '123-abc', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')",
                ],
            ),
            (
                "valid Cluster scope",
                params(json!({"kind": "foo", "name": "bar", "scope": "Cluster"})),
                vec![],
            ),
            (
                "no scope",
                params(json!({"kind": "foo", "name": "bar", "namespace": "foo_ns"})),
                vec!["spec.parameters.scope: Required value"],
            ),
            (
                "namespace not set when scope is Namespace",
                params(json!({"kind": "foo", "name": "bar", "scope": "Namespace"})),
                vec![
                    "spec.parameters.namespace: Required value: `parameters.scope` is set to \
                     'Namespace'",
                ],
            ),
            (
                "namespace is forbidden when scope is Cluster",
                params(
                    json!({"kind": "foo", "name": "bar", "scope": "Cluster", "namespace": "foo-ns"}),
                ),
                vec![
                    "spec.parameters.namespace: Forbidden: `parameters.scope` is set to 'Cluster'",
                ],
            ),
            (
                "empty namespace is forbidden when scope is Cluster",
                params(json!({"kind": "foo", "name": "bar", "scope": "Cluster", "namespace": ""})),
                vec![
                    "spec.parameters.namespace: Forbidden: `parameters.scope` is set to 'Cluster'",
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&validate(&object)), expected, "{name}");
        }
    }

    #[test]
    fn update_table() {
        let old = class("foo.co/different", Value::Null);
        assert_eq!(
            texts(&validate_update(&class("foo.co/bar", Value::Null), &old)),
            ["spec.controller: Invalid value: \"foo.co/bar\": field is immutable"]
        );
        let with_parameters = class(
            "foo.co/bar",
            json!({"apiGroup": "v1", "kind": "ConfigMap", "name": "foo", "scope": "Namespace", "namespace": "bar"}),
        );
        let errors = validate_update(&with_parameters, &class("foo.co/bar", Value::Null));
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn cells_name_the_parameters() {
        let plain = class("foo.co/bar", Value::Null);
        assert_eq!(
            IngressClass.cells(&plain),
            [json!("foo.co/bar"), json!("<none>")]
        );
        let with = class(
            "c",
            json!({"apiGroup": "k8s.example.com", "kind": "Params", "name": "p"}),
        );
        assert_eq!(IngressClass.cells(&with)[1], "Params.k8s.example.com/p");
    }

    #[tokio::test]
    async fn parameters_scope_defaults_to_cluster_and_controller_is_immutable() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let user = system_user("test");
        let gvr = GroupVersionResource::from_static("networking.k8s.io", "v1", "ingressclasses");
        let scope = ResourceScope::all(gvr);
        let options = WriteOptions::default();
        let body = class("foo.co/bar", json!({"kind": "foo", "name": "bar"}));
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(object["spec"]["parameters"]["scope"], "Cluster");
        assert_eq!(object["metadata"]["generation"], 1);

        object["spec"]["controller"] = json!("foo.co/other");
        let refused = registry
            .update(
                &user,
                &scope.object("test123"),
                object.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);
        assert!(refused.message.contains("field is immutable"));
    }
}
