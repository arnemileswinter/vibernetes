use v8s_api::meta::validation::is_qualified_name;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;
use v8s_store::Limit;

use super::access::{at, existing_mut, int, opt_string, remove, string};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, field_at};
use crate::registry::resource::StorageClass;

const STRATEGIES: [&str; 1] = ["OldestEmulationVersion"];

pub struct Lease;

fn validate_spec(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("spec");
    let Some(spec) = object.get("spec").filter(|s| s.is_object()) else {
        return errors;
    };
    if let Some(seconds) = int(spec, "leaseDurationSeconds").filter(|s| *s <= 0) {
        errors.push(Error::invalid(
            &path.child("leaseDurationSeconds"),
            seconds,
            "must be greater than 0",
        ));
    }
    if let Some(transitions) = int(spec, "leaseTransitions").filter(|t| *t < 0) {
        errors.push(Error::invalid(
            &path.child("leaseTransitions"),
            transitions,
            "must be greater than or equal to 0",
        ));
    }
    let strategy = opt_string(spec, "strategy");
    if let Some(strategy) = strategy {
        let at = path.child("strategy").child("strategy");
        if !strategy.contains('/') {
            if !STRATEGIES.contains(&strategy) {
                errors.push(Error::not_supported(&at, strategy, &STRATEGIES));
            }
        } else {
            for message in is_qualified_name(strategy) {
                errors.push(Error::invalid(&at, strategy, message));
            }
        }
    }
    if !string(spec, "preferredHolder").is_empty() && strategy.is_none_or(str::is_empty) {
        errors.push(Error::forbidden(
            &path.child("preferredHolder"),
            "may only be specified if `strategy` is defined",
        ));
    }
    errors
}

/// `CoordinatedLeaderElection` is off: its fields stay only where the stored lease has them.
fn drop_coordinated_fields(object: &mut Value, old: Option<&Value>) {
    let Some(spec) = existing_mut(object, "spec") else {
        return;
    };
    for key in ["strategy", "preferredHolder"] {
        if old
            .and_then(|old| at(old, &format!("spec/{key}")))
            .is_none()
        {
            remove(spec, key);
        }
    }
}

impl Strategy for Lease {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    /// On disk with every renewal: who waits for a lease to expire may compare its
    /// `renewTime` with the clock, and would take an old one for expired after a restart.
    fn storage_class(&self) -> StorageClass {
        StorageClass::Bounded(Limit::Group(4 << 20))
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Holder",
                "string",
                "holderIdentity contains the identity of the holder of a current lease. If \
                 Coordinated Leader Election is used, the holder identity must be equal to the \
                 elected LeaseCandidate.metadata.name field.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![field_at(object, "spec.holderIdentity").into()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        drop_coordinated_fields(object, None);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        drop_coordinated_fields(object, Some(old));
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::fixture::{Fixture, causes};
    use super::validate_spec;

    fn errors(spec: Value) -> Vec<String> {
        let mut lease = json!({"metadata": {"name": "l"}});
        lease["spec"] = spec;
        validate_spec(&lease)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn spec_rules() {
        let valid = [
            json!({}),
            json!({"leaseDurationSeconds": 10, "leaseTransitions": 0}),
            json!({"leaseDurationSeconds": 10, "leaseTransitions": 3, "holderIdentity": "h"}),
            json!({"strategy": "OldestEmulationVersion", "preferredHolder": "h"}),
            json!({"strategy": "example.com/custom"}),
        ];
        for spec in valid {
            assert_eq!(errors(spec.clone()), Vec::<String>::new(), "{spec}");
        }
        assert_eq!(
            errors(json!({"leaseDurationSeconds": 0, "leaseTransitions": -1})),
            [
                "spec.leaseDurationSeconds: Invalid value: 0: must be greater than 0",
                "spec.leaseTransitions: Invalid value: -1: must be greater than or equal to 0",
            ]
        );
        assert_eq!(
            errors(json!({"leaseDurationSeconds": -1})),
            ["spec.leaseDurationSeconds: Invalid value: -1: must be greater than 0"]
        );
        assert_eq!(
            errors(json!({"strategy": "foo"})),
            [
                "spec.strategy.strategy: Unsupported value: \"foo\": supported values: \
              \"OldestEmulationVersion\""
            ]
        );
        assert_eq!(errors(json!({"strategy": "bad/-name"})).len(), 1);
        assert_eq!(
            errors(json!({"preferredHolder": "h"})),
            ["spec.preferredHolder: Forbidden: may only be specified if `strategy` is defined"]
        );
    }

    #[tokio::test]
    async fn coordinated_fields_are_dropped_and_updates_create() {
        let f = Fixture::new("coordination.k8s.io", "leases").await;
        let lease = json!({
            "metadata": {"name": "node-1"},
            "spec": {"holderIdentity": "node-1", "leaseDurationSeconds": 40,
                     "strategy": "nope", "preferredHolder": "x"},
        });
        let created = f.update(None, &lease).await.unwrap();
        assert_eq!(
            created["spec"],
            json!({"holderIdentity": "node-1", "leaseDurationSeconds": 40})
        );
        let mut renewed = created.clone();
        renewed["spec"]["leaseDurationSeconds"] = 0.into();
        let refused = f.update(None, &renewed).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            ["spec.leaseDurationSeconds: Invalid value: 0: must be greater than 0"]
        );
    }
}
