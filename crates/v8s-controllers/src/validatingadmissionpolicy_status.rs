//! ValidatingAdmissionPolicy status: every generation of a policy has its expressions
//! type checked once, and what that finds is written to `status.typeChecking`.

use std::sync::{Arc, Weak};

use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use crate::framework::{Context, Error, Informer, Reconciler};

pub static POLICIES: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingadmissionpolicies",
);

/// An expression of a policy that does not fit a kind the policy applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressionWarning {
    /// The path of the expression in the policy.
    pub field_ref: String,
    pub warning: String,
}

/// Checks the expressions of a policy against the kinds it names. The schemas of
/// those kinds are the API server's to know.
pub trait TypeChecker: Send + Sync {
    fn check(&self, policy: &Value) -> Vec<ExpressionWarning>;
}

pub struct ValidatingAdmissionPolicyStatusController {
    client: Arc<dyn Client>,
    policies: Arc<Informer>,
    checker: Arc<dyn TypeChecker>,
    queue: WorkQueue<ObjectKey>,
}

impl ValidatingAdmissionPolicyStatusController {
    #[must_use]
    pub fn new(ctx: &Context, checker: Arc<dyn TypeChecker>) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("validatingadmissionpolicy-status-controller"),
            policies: ctx.informers.informer(&POLICIES),
            checker,
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.policies.on_change(move |change| {
            if let Some(controller) = weak.upgrade()
                && let Change::Added { key, .. } | Change::Updated { key, .. } = change
            {
                controller.queue.add(key.clone());
            }
        });
        controller
    }

    async fn sync_policy(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.policies.get_key(key) else {
            return Ok(());
        };
        let policy: Value = object.decode()?;
        let number = |pointer: &str| policy.pointer(pointer).and_then(Value::as_i64).unwrap_or(0);
        let generation = number("/metadata/generation");
        if generation <= number("/status/observedGeneration") {
            return Ok(());
        }
        let warnings: Vec<Value> = self
            .checker
            .check(&policy)
            .into_iter()
            .map(|warning| json!({"fieldRef": warning.field_ref, "warning": warning.warning}))
            .collect();
        let status = json!({"status": {
            "observedGeneration": generation,
            "typeChecking": {"expressionWarnings": warnings},
        }});
        let target = ResourceRef::cluster(POLICIES.clone(), &*key.name).subresource("status");
        match self
            .client
            .patch(
                &target,
                Patch::merge(status.to_string()),
                &WriteOptions::default(),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_not_found() => Ok(()),
            Err(status) => Err(status.into()),
        }
    }
}

impl Reconciler for ValidatingAdmissionPolicyStatusController {
    fn name(&self) -> &'static str {
        "validatingadmissionpolicy-status"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.policies]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_policy(key))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::framework::testing::Harness;

    /// Warns about every validation whose expression mentions `nonsense`.
    #[derive(Default)]
    struct Nonsense {
        checks: AtomicUsize,
    }

    impl TypeChecker for Nonsense {
        fn check(&self, policy: &Value) -> Vec<ExpressionWarning> {
            self.checks.fetch_add(1, Ordering::Relaxed);
            let validations = policy["spec"]["validations"].as_array();
            validations
                .into_iter()
                .flatten()
                .enumerate()
                .filter(|(_, validation)| {
                    validation["expression"]
                        .as_str()
                        .is_some_and(|expression| expression.contains("nonsense"))
                })
                .map(|(index, _)| ExpressionWarning {
                    field_ref: format!("spec.validations[{index}].expression"),
                    warning: "no such field".to_owned(),
                })
                .collect()
        }
    }

    fn policy(expression: &str) -> Value {
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "p"},
            "spec": {"validations": [{"expression": expression}]},
        })
    }

    async fn status(h: &Harness) -> Value {
        let policy: Value = h.get(&POLICIES, "", "p").await;
        policy["status"].clone()
    }

    #[tokio::test(start_paused = true)]
    async fn each_generation_is_checked_once_and_its_warnings_written() {
        let mut h = Harness::new();
        let checker = Arc::new(Nonsense::default());
        h.start(ValidatingAdmissionPolicyStatusController::new(
            &h.ctx,
            checker.clone(),
        ));
        h.create(&POLICIES, "", &policy("object.spec.nonsense == 1"))
            .await;
        h.settle().await;
        assert_eq!(
            status(&h).await,
            json!({
                "observedGeneration": 1,
                "typeChecking": {"expressionWarnings": [{
                    "fieldRef": "spec.validations[0].expression",
                    "warning": "no such field",
                }]},
            })
        );
        assert_eq!(checker.checks.load(Ordering::Relaxed), 1);

        // A change of labels is no new generation.
        h.patch(
            &POLICIES,
            "",
            "p",
            &json!({"metadata": {"labels": {"a": "b"}}}),
        )
        .await;
        h.settle().await;
        assert_eq!(checker.checks.load(Ordering::Relaxed), 1);

        // A corrected expression takes the warning away.
        h.patch(
            &POLICIES,
            "",
            "p",
            &json!({"spec": {"validations": [{"expression": "object.spec.replicas == 1"}]}}),
        )
        .await;
        h.settle().await;
        assert_eq!(
            status(&h).await,
            json!({
                "observedGeneration": 2,
                "typeChecking": {"expressionWarnings": []},
            })
        );
        assert_eq!(checker.checks.load(Ordering::Relaxed), 2);
        h.stop().await;
    }
}
