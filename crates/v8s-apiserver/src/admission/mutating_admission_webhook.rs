use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::patch::json as json_patch;
use v8s_api::schema::Floats;
use v8s_api::status::Status;
use v8s_api::value::{MAX_REQUEST_BODY, Value};

use super::equivalent::View;
use super::matching::Matched;
use super::webhook::{Configurations, Failure, Hook, SharedClient};
use super::{AsyncPlugin, BoxFuture, Outcome, Request};
use crate::audit::PATCH_PREFIX;
use crate::authz::Authorizer;
use crate::limits;
use crate::metrics::Step;
use crate::settle::settled;

pub(super) const CONFIGURATIONS: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "mutatingwebhookconfigurations",
);
const MAX_COPY_BYTES: usize = MAX_REQUEST_BODY;
const FAILED_OPEN_PREFIX: &str = "failed-open.mutation.webhook.admission.k8s.io/";
const MUTATION_PREFIX: &str = "mutation.webhook.admission.k8s.io/";

/// Which webhooks run again when the object changed after they saw it.
#[derive(Debug, Default, Clone)]
pub struct Reinvocation {
    last_output: Option<Value>,
    previously_invoked: BTreeSet<String>,
    reinvoke: BTreeSet<String>,
}

impl Reinvocation {
    fn require_previously_invoked(&mut self) {
        self.reinvoke.append(&mut self.previously_invoked);
    }
}

/// Calls the webhooks of every MutatingWebhookConfiguration, in the order of the
/// configurations' names and then of the webhooks within one, and applies their patches.
pub struct MutatingAdmissionWebhook {
    client: SharedClient,
    authorizer: Arc<dyn Authorizer>,
    configurations: Configurations,
}

impl MutatingAdmissionWebhook {
    pub(super) fn new(
        client: SharedClient,
        authorizer: Arc<dyn Authorizer>,
        configurations: Configurations,
    ) -> Self {
        Self {
            client,
            authorizer,
            configurations,
        }
    }

    async fn dispatch(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let configurations = self.configurations.load(request)?;
        let round = usize::from(outcome.reinvocation);
        if outcome.reinvocation && outcome.webhooks.last_output.as_ref() != Some(&*object) {
            outcome.webhooks.require_previously_invoked();
        }
        let result = self
            .run(request, object, outcome, &configurations, round)
            .await;
        outcome.webhooks.last_output = Some(object.clone());
        result
    }

    async fn run(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
        configurations: &[Arc<Vec<Hook>>],
        round: usize,
    ) -> Result<(), Status> {
        for (index, hook) in configurations.iter().flat_map(|c| c.iter()).enumerate() {
            let applies = settled(|| hook.applies(request, object, &*self.authorizer)).await?;
            let Some(matched) = applies? else {
                continue;
            };
            if outcome.reinvocation && !outcome.webhooks.reinvoke.contains(&hook.uid) {
                continue;
            }
            let place = format!("round_{round}_index_{index}");
            let started = Instant::now();
            let called = self
                .call(hook, request, &matched, object, outcome, &place)
                .await;
            let verdict = called.as_ref().map(|_| None);
            hook.count(Step::Admit, request.operation, started, verdict);
            let changed = matches!(called, Ok(true));
            outcome.audit_annotations.push((
                format!("{MUTATION_PREFIX}{place}"),
                json!({
                    "configuration": hook.configuration,
                    "webhook": hook.name,
                    "mutated": changed,
                })
                .to_string(),
            ));
            if changed {
                outcome.webhooks.require_previously_invoked();
                outcome.mutated_externally = true;
            }
            if hook.reinvoke_if_needed {
                outcome.webhooks.previously_invoked.insert(hook.uid.clone());
            }
            match called {
                Ok(_) => {}
                Err(Failure::Calling(_)) if hook.fail_open => {
                    outcome
                        .audit_annotations
                        .push((format!("{FAILED_OPEN_PREFIX}{place}"), hook.name.clone()));
                    limits::in_time()?;
                }
                Err(Failure::Calling(reason)) => return Err(Status::internal_error(reason)),
                Err(Failure::Rejected(status)) => return Err(status),
            }
        }
        Ok(())
    }

    /// Calls one webhook and applies its patch. Says whether the object changed.
    async fn call(
        &self,
        hook: &Hook,
        request: &Request<'_>,
        matched: &Matched,
        object: &mut Value,
        outcome: &mut Outcome,
        place: &str,
    ) -> Result<bool, Failure> {
        // A webhook that named another form of the resource sees the object in that
        // form, and its patch applies to it.
        let view = match matched {
            Matched::Requested => None,
            Matched::Equivalent(version) => Some(
                View::of(request, object, version)
                    .await
                    .map_err(Failure::Rejected)?,
            ),
        };
        let verdict = match &view {
            None => hook.call(&self.client, request, object, true).await?,
            Some(view) => {
                let asked = view.request(request);
                hook.call(&self.client, &asked, &view.object, true).await?
            }
        };
        for (key, value) in verdict.audit_annotations {
            outcome
                .audit_annotations
                .push((format!("{}/{key}", hook.name), value));
        }
        outcome.warnings.extend(verdict.warnings);
        if let Some(status) = verdict.refusal {
            return Err(Failure::Rejected(status));
        }
        let Some(patch) = verdict.patch else {
            return Ok(false);
        };
        let operations: Vec<Value> = serde_json::from_slice(&patch).map_err(|e| {
            Failure::Calling(format!(
                "failed calling webhook {:?}: received undecodable patch in webhook response: {e}",
                hook.name
            ))
        })?;
        if operations.is_empty() {
            return Ok(false);
        }
        if object.is_null() {
            return Err(Failure::Rejected(Status::internal_error(format_args!(
                "admission webhook {:?} attempted to modify the object, which is not supported \
                 for this operation",
                hook.name
            ))));
        }
        let base = view.as_ref().map_or(&*object, |view| &view.object);
        let mut patched = json_patch::apply(base, &patch, MAX_COPY_BYTES)
            .map_err(|e| Failure::Rejected(Status::internal_error(e)))?;
        if let Some(view) = &view {
            patched = view.back(patched).await.map_err(Failure::Rejected)?;
        }
        request
            .reshape(&mut patched, Floats::Refused)
            .map_err(|wrong| {
                Failure::Rejected(Status::internal_error(format_args!(
                    "admission webhook {:?} made an object that cannot be decoded: {wrong}",
                    hook.name
                )))
            })?;
        outcome.audit_annotations.push((
            format!("{PATCH_PREFIX}{place}"),
            json!({
                "configuration": hook.configuration,
                "webhook": hook.name,
                "patch": operations,
                "patchType": "JSONPatch",
            })
            .to_string(),
        ));
        let changed = patched != *object;
        *object = patched;
        Ok(changed)
    }
}

impl AsyncPlugin for MutatingAdmissionWebhook {
    fn name(&self) -> &'static str {
        "MutatingAdmissionWebhook"
    }

    fn admit<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a mut Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        if self.configurations.skip(request) {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(self.dispatch(request, object, outcome))
    }
}
