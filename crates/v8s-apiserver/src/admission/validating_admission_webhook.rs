use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::equivalent::View;
use super::matching::Matched;
use super::webhook::{Configurations, Failure, Hook, SharedClient, Verdict};
use super::{AsyncPlugin, BoxFuture, Outcome, Request};
use crate::authz::Authorizer;
use crate::metrics::Step;
use crate::settle::settled;

pub(super) const CONFIGURATIONS: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingwebhookconfigurations",
);
const FAILED_OPEN_PREFIX: &str = "failed-open.validating.webhook.admission.k8s.io/";

/// Calls the webhooks of every ValidatingWebhookConfiguration that apply, all at once,
/// on the object as it will be stored.
pub struct ValidatingAdmissionWebhook {
    client: SharedClient,
    authorizer: Arc<dyn Authorizer>,
    configurations: Configurations,
}

/// Drives every future to its end, concurrently on the calling task.
async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut pending: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut results: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
    poll_fn(|context| {
        let mut done = true;
        for (future, result) in pending.iter_mut().zip(&mut results) {
            if result.is_none() {
                match future.as_mut().poll(context) {
                    Poll::Ready(output) => *result = Some(output),
                    Poll::Pending => done = false,
                }
            }
        }
        if done { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    results.into_iter().flatten().collect()
}

impl ValidatingAdmissionWebhook {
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
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let configurations = self.configurations.load(request)?;
        // A webhook that named another form of the resource sees the object in that
        // form.
        let mut relevant: Vec<(&Hook, Option<View>)> = Vec::new();
        for hook in configurations.iter().flat_map(|c| c.iter()) {
            match settled(|| hook.applies(request, object, &*self.authorizer)).await?? {
                None => {}
                Some(Matched::Requested) => relevant.push((hook, None)),
                Some(Matched::Equivalent(version)) => {
                    relevant.push((hook, Some(View::of(request, object, &version).await?)));
                }
            }
        }
        let client = &*self.client;
        let calls = relevant
            .iter()
            .map(|(hook, view)| async move {
                let started = Instant::now();
                let answer = match view {
                    None => hook.call(client, request, object, false).await,
                    Some(view) => {
                        let asked = view.request(request);
                        hook.call(client, &asked, &view.object, false).await
                    }
                };
                let verdict = answer.as_ref().map(|verdict| verdict.refusal.as_ref());
                hook.count(Step::Validate, request.operation, started, verdict);
                answer
            })
            .collect();
        let answers: Vec<Result<Verdict, Failure>> = join_all(calls).await;
        let mut refusal = None;
        for (index, ((hook, _), answer)) in relevant.iter().zip(answers).enumerate() {
            match answer {
                Ok(verdict) => {
                    for (key, value) in verdict.audit_annotations {
                        outcome
                            .audit_annotations
                            .push((format!("{}/{key}", hook.name), value));
                    }
                    outcome.warnings.extend(verdict.warnings);
                    if let Some(status) = verdict.refusal {
                        refusal.get_or_insert(status);
                    }
                }
                Err(Failure::Calling(_)) if hook.fail_open => {
                    outcome.audit_annotations.push((
                        format!("{FAILED_OPEN_PREFIX}round_0_index_{index}"),
                        hook.name.clone(),
                    ));
                }
                Err(Failure::Calling(reason)) => {
                    refusal.get_or_insert_with(|| Status::internal_error(reason));
                }
                Err(Failure::Rejected(status)) => {
                    refusal.get_or_insert(status);
                }
            }
        }
        refusal.map_or(Ok(()), Err)
    }
}

impl AsyncPlugin for ValidatingAdmissionWebhook {
    fn name(&self) -> &'static str {
        "ValidatingAdmissionWebhook"
    }

    fn validate<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        if self.configurations.skip(request) {
            return Box::pin(std::future::ready(Ok(())));
        }
        Box::pin(self.dispatch(request, object, outcome))
    }
}
