//! The APIService resource: defaults, validation and the shape the aggregator reads.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use v8s_api::meta::validation::{
    ValidateNameFn, is_dns1035_label, is_dns1123_subdomain, name_is_path_segment,
};
use v8s_api::status::field::{Error, ErrorList, Path};

use crate::registry::strategy::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

pub const GROUP: &str = "apiregistration.k8s.io";
pub const AUTOMANAGED_LABEL: &str = "kube-aggregator.kubernetes.io/automanaged";

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ApiService {
    pub metadata: Metadata,
    pub spec: Spec,
    pub status: Status,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Metadata {
    pub name: String,
    pub uid: String,
    pub resource_version: String,
    pub labels: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Spec {
    pub service: Option<ServiceReference>,
    pub group: String,
    pub version: String,
    #[serde(rename = "insecureSkipTLSVerify")]
    pub insecure_skip_tls_verify: bool,
    /// Base64 of PEM, as on the wire.
    pub ca_bundle: Option<String>,
    pub group_priority_minimum: i64,
    pub version_priority: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ServiceReference {
    pub namespace: String,
    pub name: String,
    pub port: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Status {
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Condition {
    #[serde(rename = "type")]
    pub kind: String,
    pub status: String,
    pub reason: String,
    pub message: String,
}

impl ApiService {
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.status
            .conditions
            .iter()
            .any(|c| c.kind == "Available" && c.status == "True")
    }
}

/// The `Available` condition of an APIService served by this server itself.
#[must_use]
pub fn local_condition(now: &str) -> Value {
    json!({
        "type": "Available",
        "status": "True",
        "lastTransitionTime": now,
        "reason": "Local",
        "message": "Local APIServices are always available",
    })
}

/// Sets the `Available` condition, keeping the transition time while the status holds.
/// Returns whether the status of the object changed.
pub fn set_available(
    object: &mut Value,
    status: &str,
    reason: &str,
    message: &str,
    now: &str,
) -> bool {
    let Some(top) = object.as_object_mut() else {
        return false;
    };
    let conditions = top
        .entry("status")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .map(|s| s.entry("conditions").or_insert_with(|| json!([])));
    let Some(Value::Array(conditions)) = conditions else {
        return false;
    };
    let text = |c: &Value, key: &str| {
        c.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut new = json!({
        "type": "Available",
        "status": status,
        "lastTransitionTime": now,
        "reason": reason,
        "message": message,
    });
    match conditions
        .iter_mut()
        .find(|c| text(c, "type") == "Available")
    {
        Some(existing) => {
            let same_status = text(existing, "status") == status;
            if same_status
                && text(existing, "reason") == reason
                && text(existing, "message") == message
            {
                return false;
            }
            let time = text(existing, "lastTransitionTime");
            if same_status && !time.is_empty() {
                new["lastTransitionTime"] = time.into();
            }
            *existing = new;
        }
        None => conditions.push(new),
    }
    true
}

fn parse(object: &Value) -> ApiService {
    serde_json::from_value(object.clone()).unwrap_or_default()
}

fn validate(service: &ApiService) -> ErrorList {
    let spec = &service.spec;
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let required = format!("{}.{}", spec.version, spec.group);
    if service.metadata.name != required {
        errors.push(Error::invalid(
            &Path::new("metadata").child("name"),
            service.metadata.name.as_str(),
            format!("must be `spec.version+\".\"+spec.group`: {required:?}"),
        ));
    }
    if spec.group.is_empty() && spec.version != "v1" {
        errors.push(Error::required(
            &path.child("group"),
            "only v1 may have an empty group and it better be legacy kube",
        ));
    }
    if !spec.group.is_empty() {
        for problem in is_dns1123_subdomain(&spec.group) {
            errors.push(Error::invalid(
                &path.child("group"),
                spec.group.as_str(),
                problem,
            ));
        }
    }
    for problem in is_dns1035_label(&spec.version) {
        errors.push(Error::invalid(
            &path.child("version"),
            spec.version.as_str(),
            problem,
        ));
    }
    if spec.group_priority_minimum <= 0 || spec.group_priority_minimum > 20000 {
        errors.push(Error::invalid(
            &path.child("groupPriorityMinimum"),
            spec.group_priority_minimum,
            "must be positive and less than 20000",
        ));
    }
    if spec.version_priority <= 0 || spec.version_priority > 1000 {
        errors.push(Error::invalid(
            &path.child("versionPriority"),
            spec.version_priority,
            "must be positive and less than 1000",
        ));
    }
    let bundle_len = spec.ca_bundle.as_deref().map_or(0, |bundle| {
        let padding = bundle.bytes().rev().take_while(|b| *b == b'=').count();
        (bundle.len() / 4 * 3).saturating_sub(padding)
    });
    let insecure = path.child("insecureSkipTLSVerify");
    let Some(reference) = &spec.service else {
        if bundle_len != 0 {
            errors.push(Error::invalid(
                &path.child("caBundle"),
                format!("{bundle_len} bytes"),
                "local APIServices may not have a caBundle",
            ));
        }
        if spec.insecure_skip_tls_verify {
            errors.push(Error::invalid(
                &insecure,
                true,
                "local APIServices may not have insecureSkipTLSVerify",
            ));
        }
        return errors;
    };
    let service_path = path.child("service");
    if reference.namespace.is_empty() {
        errors.push(Error::required(&service_path.child("namespace"), ""));
    }
    if reference.name.is_empty() {
        errors.push(Error::required(&service_path.child("name"), ""));
    }
    let port = reference.port.unwrap_or(443);
    if !(1..=65535).contains(&port) {
        errors.push(Error::invalid(
            &service_path.child("port"),
            port,
            "port is not valid: must be between 1 and 65535, inclusive",
        ));
    }
    if spec.insecure_skip_tls_verify && bundle_len > 0 {
        errors.push(Error::invalid(
            &insecure,
            true,
            "may not be true if caBundle is present",
        ));
    }
    errors
}

fn validate_status(service: &ApiService, object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("status").child("conditions");
    for (i, condition) in service.status.conditions.iter().enumerate() {
        if !["True", "False", "Unknown"].contains(&condition.status.as_str()) {
            let value = object
                .pointer(&format!("/status/conditions/{i}/status"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            errors.push(Error::not_supported(
                &path.index(i).child("status"),
                value,
                &["True", "False", "Unknown"],
            ));
        }
    }
    errors
}

fn default_port(object: &mut Value) {
    if let Some(service) = object
        .pointer_mut("/spec/service")
        .and_then(Value::as_object_mut)
        && service.get("port").is_none_or(Value::is_null)
    {
        service.insert("port".to_owned(), 443.into());
    }
}

pub struct ApiServiceStrategy;

impl Strategy for ApiServiceStrategy {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_path_segment
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 4] = [
            NAME_COLUMN,
            Column::new(
                "Service",
                "string",
                "The reference to the service that hosts this API endpoint.",
            ),
            Column::new("Available", "string", "Whether this service is available."),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let service = parse(object);
        let hosted = service.spec.service.as_ref().map_or_else(
            || "Local".to_owned(),
            |reference| format!("{}/{}", reference.namespace, reference.name),
        );
        let condition = service
            .status
            .conditions
            .iter()
            .find(|c| c.kind == "Available");
        let available = match condition {
            None => "Unknown".to_owned(),
            Some(c) if c.status == "True" || c.reason.is_empty() => c.status.clone(),
            Some(c) => format!("{} ({})", c.status, c.reason),
        };
        vec![hosted.into(), available.into()]
    }

    fn prepare_for_create(&self, ctx: &Context<'_>, object: &mut Value) {
        default_port(object);
        let local = object.pointer("/spec/service").is_none_or(Value::is_null);
        if let Some(top) = object.as_object_mut() {
            let mut status = Map::new();
            if local {
                let condition = local_condition(&ctx.now.to_string());
                status.insert("conditions".to_owned(), Value::Array(vec![condition]));
            }
            top.insert("status".to_owned(), Value::Object(status));
        }
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        default_port(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(&parse(object))
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, _old: &Value) -> ErrorList {
        let service = parse(object);
        if ctx.subresource == Some("status") {
            validate_status(&service, object)
        } else {
            validate(&service)
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::status::field::ErrorType::{self, Invalid, NotSupported, Required};

    use super::*;

    fn check(object: &Value, expected: &[(ErrorType, &str)]) {
        let service = parse(object);
        let found: Vec<(ErrorType, String)> = validate(&service)
            .iter()
            .map(|e| (e.error_type, e.field.clone()))
            .collect();
        let expected: Vec<(ErrorType, String)> = expected
            .iter()
            .map(|(t, f)| (*t, (*f).to_owned()))
            .collect();
        assert_eq!(found, expected, "{object}");
    }

    fn service(spec: &Value) -> Value {
        let name = format!(
            "{}.{}",
            spec["version"].as_str().unwrap_or_default(),
            spec["group"].as_str().unwrap_or_default()
        );
        json!({"metadata": {"name": name}, "spec": spec})
    }

    #[test]
    fn validation_table() {
        let good = json!({
            "group": "wardle.example.com", "version": "v1alpha1",
            "groupPriorityMinimum": 2000, "versionPriority": 200,
            "service": {"namespace": "ns", "name": "api", "port": 443},
            "caBundle": "Y2E=",
        });
        let with = |change: &dyn Fn(&mut Value)| {
            let mut spec = good.clone();
            change(&mut spec);
            service(&spec)
        };
        check(&with(&|_| {}), &[]);
        check(
            &service(
                &json!({"group": "", "version": "v1", "groupPriorityMinimum": 18000, "versionPriority": 1}),
            ),
            &[],
        );
        check(
            &service(
                &json!({"group": "", "version": "v2", "groupPriorityMinimum": 1, "versionPriority": 1}),
            ),
            &[(Required, "spec.group")],
        );
        check(
            &with(&|s| {
                s["group"] = "Bad_Group".into();
                s["version"] = "1v".into();
            }),
            &[(Invalid, "spec.group"), (Invalid, "spec.version")],
        );
        check(
            &with(&|s| {
                s["groupPriorityMinimum"] = 0.into();
                s["versionPriority"] = 1001.into();
            }),
            &[
                (Invalid, "spec.groupPriorityMinimum"),
                (Invalid, "spec.versionPriority"),
            ],
        );
        check(
            &with(&|s| {
                s["groupPriorityMinimum"] = 20001.into();
                s["versionPriority"] = 0.into();
            }),
            &[
                (Invalid, "spec.groupPriorityMinimum"),
                (Invalid, "spec.versionPriority"),
            ],
        );
        check(
            &with(&|s| {
                s.as_object_mut().unwrap().remove("service");
                s["insecureSkipTLSVerify"] = true.into();
            }),
            &[
                (Invalid, "spec.caBundle"),
                (Invalid, "spec.insecureSkipTLSVerify"),
            ],
        );
        check(
            &with(&|s| s["service"] = json!({"port": 0})),
            &[
                (Required, "spec.service.namespace"),
                (Required, "spec.service.name"),
                (Invalid, "spec.service.port"),
            ],
        );
        check(
            &with(&|s| s["insecureSkipTLSVerify"] = true.into()),
            &[(Invalid, "spec.insecureSkipTLSVerify")],
        );
        let mut misnamed = with(&|_| {});
        misnamed["metadata"]["name"] = "other".into();
        check(&misnamed, &[(Invalid, "metadata.name")]);
    }

    #[test]
    fn the_name_error_names_the_required_name() {
        let object = json!({"metadata": {"name": "x"}, "spec": {
            "group": "g.example.com", "version": "v1",
            "groupPriorityMinimum": 1, "versionPriority": 1}});
        let errors = validate(&parse(&object));
        assert_eq!(
            errors.iter().next().unwrap().to_string(),
            "metadata.name: Invalid value: \"x\": must be `spec.version+\".\"+spec.group`: \
             \"v1.g.example.com\""
        );
    }

    #[test]
    fn condition_statuses_are_an_enumeration() {
        let object = json!({"status": {"conditions": [
            {"type": "Available", "status": "True"},
            {"type": "Other", "status": "Maybe"},
        ]}});
        let errors = validate_status(&parse(&object), &object);
        let found: Vec<_> = errors
            .iter()
            .map(|e| (e.error_type, e.field.as_str()))
            .collect();
        assert_eq!(found, [(NotSupported, "status.conditions[1].status")]);
    }

    #[test]
    fn table_cells_name_the_service_and_the_availability() {
        let local = json!({"status": {"conditions": [{"type": "Available", "status": "True",
            "reason": "Local"}]}});
        assert_eq!(
            ApiServiceStrategy.cells(&local),
            [json!("Local"), json!("True")]
        );
        let remote = json!({"spec": {"service": {"namespace": "wardle", "name": "api"}},
            "status": {"conditions": [{"type": "Available", "status": "False",
                "reason": "MissingEndpoints"}]}});
        assert_eq!(
            ApiServiceStrategy.cells(&remote),
            [json!("wardle/api"), json!("False (MissingEndpoints)")]
        );
        let unchecked = json!({"spec": {"service": {"namespace": "wardle", "name": "api"}}});
        assert_eq!(ApiServiceStrategy.cells(&unchecked)[1], "Unknown");
    }

    #[test]
    fn the_available_condition_keeps_its_transition_time_while_the_status_holds() {
        let mut object = json!({});
        assert!(set_available(
            &mut object,
            "False",
            "ServiceNotFound",
            "m",
            "t1"
        ));
        assert!(!set_available(
            &mut object,
            "False",
            "ServiceNotFound",
            "m",
            "t2"
        ));
        assert!(set_available(
            &mut object,
            "False",
            "MissingEndpoints",
            "m",
            "t3"
        ));
        assert_eq!(
            object["status"]["conditions"][0]["lastTransitionTime"],
            "t1"
        );
        assert!(set_available(
            &mut object,
            "True",
            "Passed",
            "all checks passed",
            "t4"
        ));
        assert_eq!(
            object["status"]["conditions"][0]["lastTransitionTime"],
            "t4"
        );
    }
}
