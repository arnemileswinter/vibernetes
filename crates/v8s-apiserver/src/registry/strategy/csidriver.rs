use std::collections::BTreeSet;

use serde_json::json;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    boolean, child_mut, default_to, field, int, list, opt_string, remove, string, strings,
};
use super::apimachinery::immutable;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

const FS_GROUP_POLICIES: [&str; 3] = ["File", "None", "ReadWriteOnceWithFSType"];
const LIFECYCLE_MODES: [&str; 2] = ["Persistent", "Ephemeral"];
const MIN_TOKEN_SECONDS: i64 = 600;
const MAX_TOKEN_SECONDS: i64 = 1 << 32;
const MIN_ALLOCATABLE_UPDATE_PERIOD: i64 = 10;

pub struct CsiDriver;

fn spec(object: &Value) -> &Value {
    field(object, "spec").unwrap_or(&Value::Null)
}

fn validate_spec(spec: &Value) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    for key in ["attachRequired", "podInfoOnMount", "storageCapacity"] {
        if field(spec, key).is_none_or(Value::is_null) {
            errors.push(Error::required(&path.child(key), ""));
        }
    }
    if let Some(policy) = opt_string(spec, "fsGroupPolicy")
        && !FS_GROUP_POLICIES.contains(&policy)
    {
        errors.push(Error::not_supported(
            &path.child("fsGroupPolicy"),
            policy,
            &FS_GROUP_POLICIES,
        ));
    }
    let mut audiences = BTreeSet::new();
    for (i, request) in list(spec, "tokenRequests").iter().enumerate() {
        let at = path.child("tokenRequests").index(i);
        let audience = string(request, "audience");
        if !audiences.insert(audience) {
            errors.push(Error::duplicate(&at.child("audience"), audience));
            continue;
        }
        let Some(seconds) = int(request, "expirationSeconds") else {
            continue;
        };
        if seconds < MIN_TOKEN_SECONDS {
            errors.push(Error::invalid(
                &at.child("expirationSeconds"),
                seconds,
                "may not specify a duration less than 10 minutes",
            ));
        }
        if seconds > MAX_TOKEN_SECONDS {
            errors.push(Error::invalid(
                &at.child("expirationSeconds"),
                seconds,
                "may not specify a duration larger than 2^32 seconds",
            ));
        }
    }
    for mode in strings(spec, "volumeLifecycleModes") {
        if !LIFECYCLE_MODES.contains(&mode) {
            errors.push(Error::not_supported(
                &path.child("volumeLifecycleModes"),
                mode,
                &LIFECYCLE_MODES,
            ));
        }
    }
    if field(spec, "seLinuxMount").is_none_or(Value::is_null) {
        errors.push(Error::required(&path.child("seLinuxMount"), ""));
    }
    if let Some(period) = int(spec, "nodeAllocatableUpdatePeriodSeconds")
        && period < MIN_ALLOCATABLE_UPDATE_PERIOD
    {
        errors.push(Error::invalid(
            &path.child("nodeAllocatableUpdatePeriodSeconds"),
            period,
            "must be greater than or equal to 10 seconds",
        ));
    }
    if field(spec, "preventPodSchedulingIfMissing").is_none_or(Value::is_null) {
        errors.push(Error::required(
            &path.child("preventPodSchedulingIfMissing"),
            "",
        ));
    }
    errors
}

fn set_defaults(object: &mut Value) {
    let Some(spec) = child_mut(object, "spec") else {
        return;
    };
    default_to(spec, "attachRequired", true);
    default_to(spec, "podInfoOnMount", false);
    default_to(spec, "storageCapacity", false);
    default_to(spec, "fsGroupPolicy", "ReadWriteOnceWithFSType");
    if list(spec, "volumeLifecycleModes").is_empty() {
        super::access::set(spec, "volumeLifecycleModes", json!(["Persistent"]));
    }
    default_to(spec, "requiresRepublish", false);
    default_to(spec, "seLinuxMount", false);
    default_to(spec, "preventPodSchedulingIfMissing", false);
}

impl Strategy for CsiDriver {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 8] = [
            NAME_COLUMN,
            Column::new(
                "AttachRequired",
                "boolean",
                "attachRequired indicates this CSI volume driver requires an attach operation \
                 (because it implements the CSI ControllerPublishVolume() method), and that the \
                 Kubernetes attach detach controller should call the attach volume interface \
                 which checks the volumeattachment status and waits until the volume is attached \
                 before proceeding to mounting.",
            ),
            Column::new(
                "PodInfoOnMount",
                "boolean",
                "podInfoOnMount indicates this CSI volume driver requires additional pod \
                 information (like podName, podUID, etc.) during mount operations, if set to \
                 true. If set to false, pod information will not be passed on mount. Default is \
                 false.",
            ),
            Column::new(
                "StorageCapacity",
                "boolean",
                "storageCapacity indicates that the CSI volume driver wants pod scheduling to \
                 consider the storage capacity that the driver deployment will report by creating \
                 CSIStorageCapacity objects with capacity information, if set to true.",
            ),
            Column::new(
                "TokenRequests",
                "string",
                "tokenRequests indicates the CSI driver needs pods' service account tokens it is \
                 mounting volume for to do necessary authentication.",
            ),
            Column::new(
                "RequiresRepublish",
                "boolean",
                "requiresRepublish indicates the CSI driver wants `NodePublishVolume` being \
                 periodically called to reflect any possible change in the mounted volume. This \
                 field defaults to false.",
            ),
            Column::new(
                "Modes",
                "string",
                "volumeLifecycleModes defines what kind of volumes this CSI volume driver \
                 supports. The default if the list is empty is \"Persistent\", which is the usage \
                 defined by the CSI specification and implemented in Kubernetes via the usual \
                 PV/PVC mechanism.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = object.get("spec").unwrap_or(&Value::Null);
        let flag = |key, default| Value::from(boolean(spec, key).unwrap_or(default));
        let audiences: Vec<_> = list(spec, "tokenRequests")
            .iter()
            .map(|request| string(request, "audience"))
            .collect();
        let modes: Vec<_> = strings(spec, "volumeLifecycleModes").collect();
        let joined = |all: &[&str], none: &str| match all {
            [] => Value::from(none),
            all => all.join(",").into(),
        };
        vec![
            flag("attachRequired", true),
            flag("podInfoOnMount", false),
            flag("storageCapacity", false),
            joined(&audiences, "<unset>"),
            flag("requiresRepublish", false),
            joined(&modes, "<none>"),
        ]
    }

    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(spec) = child_mut(object, "spec") {
            remove(spec, "serviceAccountTokenInSecrets");
        }
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if field(spec(old), "serviceAccountTokenInSecrets").is_none()
            && let Some(spec) = child_mut(object, "spec")
        {
            remove(spec, "serviceAccountTokenInSecrets");
        }
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(spec(object))
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate_spec(spec(object));
        for key in ["attachRequired", "volumeLifecycleModes"] {
            errors.append(immutable(
                field(spec(object), key),
                field(spec(old), key),
                &Path::new("spec").child(key),
            ));
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn driver(spec: Value) -> Value {
        let mut object = json!({"metadata": {"name": "io.kubernetes.storage.csi.driver"}});
        object["spec"] = spec;
        set_defaults(&mut object);
        object
    }

    fn texts(object: &Value) -> Vec<String> {
        validate_spec(spec(object))
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn defaults_are_upstreams() {
        assert_eq!(
            driver(json!({}))["spec"],
            json!({
                "attachRequired": true,
                "podInfoOnMount": false,
                "storageCapacity": false,
                "fsGroupPolicy": "ReadWriteOnceWithFSType",
                "volumeLifecycleModes": ["Persistent"],
                "requiresRepublish": false,
                "seLinuxMount": false,
                "preventPodSchedulingIfMissing": false,
            })
        );
        assert_eq!(texts(&driver(json!({}))), [""; 0]);
    }

    #[test]
    fn reports_what_upstream_reports() {
        let cases: [(Value, &str); 6] = [
            (
                json!({"fsGroupPolicy": "invalid-fsGroupPolicy"}),
                "spec.fsGroupPolicy: Unsupported value: \"invalid-fsGroupPolicy\": supported \
                 values: \"File\", \"None\", \"ReadWriteOnceWithFSType\"",
            ),
            (
                json!({"volumeLifecycleModes": ["no-such-mode"]}),
                "spec.volumeLifecycleModes: Unsupported value: \"no-such-mode\": supported \
                 values: \"Persistent\", \"Ephemeral\"",
            ),
            (
                json!({"tokenRequests": [{"audience": "a"}, {"audience": "a"}]}),
                "spec.tokenRequests[1].audience: Duplicate value: \"a\"",
            ),
            (
                json!({"tokenRequests": [{"audience": "a", "expirationSeconds": 10}]}),
                "spec.tokenRequests[0].expirationSeconds: Invalid value: 10: may not specify a \
                 duration less than 10 minutes",
            ),
            (
                json!({"tokenRequests": [{"audience": "a", "expirationSeconds": 4_294_967_297_i64}]}),
                "spec.tokenRequests[0].expirationSeconds: Invalid value: 4294967297: may not \
                 specify a duration larger than 2^32 seconds",
            ),
            (
                json!({"nodeAllocatableUpdatePeriodSeconds": 9}),
                "spec.nodeAllocatableUpdatePeriodSeconds: Invalid value: 9: must be greater \
                 than or equal to 10 seconds",
            ),
        ];
        for (spec, expected) in cases {
            assert_eq!(texts(&driver(spec)), [expected]);
        }
    }

    #[test]
    fn attach_required_and_modes_stay() {
        let old = driver(json!({}));
        let mut new = old.clone();
        new["spec"]["attachRequired"] = false.into();
        new["spec"]["volumeLifecycleModes"] = json!(["Ephemeral"]);
        let registry = crate::registry::Registry::new(
            v8s_store::Store::open(
                Box::new(v8s_store::Memory::new()),
                crate::registry::Registry::store_config(v8s_store::Config::default()),
            )
            .unwrap(),
        );
        let gvr =
            v8s_api::ident::GroupVersionResource::from_static("storage.k8s.io", "v1", "csidrivers");
        let user = crate::registry::system_user("test");
        let info = registry.resource(&gvr).unwrap();
        let ctx = Context {
            registry: &registry,
            info: &info,
            user: &user,
            verb: "update",
            alias: None,
            subresource: None,
            now: v8s_api::time::Time::from_unix(0),
        };
        let found: Vec<String> = CsiDriver
            .validate_update(&ctx, &new, &old)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            found,
            [
                "spec.attachRequired: Invalid value: false: field is immutable",
                "spec.volumeLifecycleModes: Invalid value: [\"Ephemeral\"]: field is immutable",
            ]
        );
    }
}
