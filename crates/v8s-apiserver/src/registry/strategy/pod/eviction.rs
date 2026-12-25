//! `pods/eviction`: deletes a pod unless a PodDisruptionBudget stands against it.

use serde_json::json;
use v8s_api::client::{DeleteOptions, Preconditions, PropagationPolicy};
use v8s_api::ident::{GroupKind, GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::status::{Status, StatusCause};
use v8s_api::value::{Map, Value};

use super::super::Context;
use super::super::access::{boolean, child_mut, field, int, list, string, string_map, strings};
use super::super::apimachinery::parse_label_selector;
use super::{has_condition, metadata, status, update_condition};
use crate::registry::write::Transformed;
use crate::registry::{ListOptions, WriteOptions};

static BUDGETS: GroupVersionResource =
    GroupVersionResource::from_static("policy", "v1", "poddisruptionbudgets");
const CAUSE: &str = "DisruptionBudget";
/// Evictions a budget can hold that its controller has not confirmed yet.
const MAX_DISRUPTED_PODS: usize = 2000;
const ATTEMPTS: usize = 20;

fn budget_error(mut error: Status, message: String) -> Status {
    let mut details = error.details.take().unwrap_or_default();
    details.causes.push(StatusCause {
        cause_type: CAUSE.to_owned(),
        message,
        field: String::new(),
    });
    error.details = Some(details);
    error
}

fn too_many_requests(budget: &str) -> Status {
    budget_error(
        Status::too_many_requests(
            "Cannot evict pod as it would violate the pod's disruption budget.",
            10,
        ),
        format!("The disruption budget {budget} is still being processed by the server."),
    )
}

fn delete_options(eviction: &Value, dry_run: bool) -> DeleteOptions {
    let given = eviction.get("deleteOptions").unwrap_or(&Value::Null);
    let preconditions = given.get("preconditions").unwrap_or(&Value::Null);
    let text = |key: &str| Some(string(preconditions, key).to_owned()).filter(|s| !s.is_empty());
    DeleteOptions {
        grace_period_seconds: int(given, "gracePeriodSeconds"),
        preconditions: Preconditions {
            uid: text("uid"),
            resource_version: text("resourceVersion"),
        },
        propagation_policy: match string(given, "propagationPolicy") {
            "Orphan" => Some(PropagationPolicy::Orphan),
            "Background" => Some(PropagationPolicy::Background),
            "Foreground" => Some(PropagationPolicy::Foreground),
            _ => None,
        },
        dry_run: dry_run || strings(given, "dryRun").any(|mode| mode == "All"),
    }
}

/// Marks the pod as a disruption target and deletes it. Returns the resource version of
/// the pod's last state.
async fn mark_and_delete(
    ctx: &Context<'_>,
    pod: &ResourceRef,
    mut options: DeleteOptions,
) -> Result<String, Status> {
    let resource = GroupResource::new("", "Pod");
    let name = pod.name.as_str();
    if !options.dry_run {
        let preconditions = options.preconditions.clone();
        let now = ctx.now;
        let mark = |stored: Option<&Value>| -> Result<Transformed, Status> {
            let stored = stored.ok_or_else(|| Status::not_found(&resource, name))?;
            let meta = metadata(stored);
            if let Some(uid) = preconditions
                .uid
                .as_deref()
                .filter(|u| *u != string(meta, "uid"))
            {
                return Err(Status::conflict(
                    &resource,
                    name,
                    format!(
                        "the UID in the precondition ({uid}) does not match the UID in record \
                         ({}). The object might have been deleted and then recreated",
                        string(meta, "uid")
                    ),
                ));
            }
            if let Some(version) = preconditions
                .resource_version
                .as_deref()
                .filter(|v| *v != string(meta, "resourceVersion"))
            {
                return Err(Status::conflict(
                    &resource,
                    name,
                    format!(
                        "the ResourceVersion in the precondition ({version}) does not match the \
                         ResourceVersion in record ({}). The object might have been modified",
                        string(meta, "resourceVersion")
                    ),
                ));
            }
            let mut marked = stored.clone();
            update_condition(
                &mut marked,
                json!({
                    "type": "DisruptionTarget",
                    "status": "True",
                    "reason": "EvictionByEvictionAPI",
                    "message": "Eviction API: evicting",
                }),
                now,
            );
            Ok(Transformed {
                object: marked,
                managed: false,
            })
        };
        let written = ctx
            .registry
            .transform(
                ctx.user,
                &pod.clone().subresource("status"),
                &mark,
                &WriteOptions::default(),
            )
            .await?;
        if options.preconditions.resource_version.is_some() {
            let marked: Value =
                serde_json::from_slice(&written.object).map_err(Status::internal_error)?;
            options.preconditions.resource_version =
                Some(string(metadata(&marked), "resourceVersion").to_owned());
        }
    }
    let deleted = ctx.registry.delete(ctx.user, pod, &options).await?;
    let last: Value = serde_json::from_slice(&deleted.object).map_err(Status::internal_error)?;
    Ok(string(metadata(&last), "resourceVersion").to_owned())
}

fn budgets_for(ctx: &Context<'_>, pod: &Value) -> Result<Vec<Value>, Status> {
    let namespace = string(metadata(pod), "namespace");
    let scope = ResourceScope::namespaced(BUDGETS.clone(), namespace);
    let listed = ctx.registry.list(&scope, &ListOptions::default())?;
    let labels = string_map(metadata(pod), "labels")
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    Ok(listed
        .items
        .iter()
        .filter_map(|bytes| serde_json::from_slice::<Value>(bytes).ok())
        .filter(|budget| {
            let selector = budget.get("spec").and_then(|spec| spec.get("selector"));
            v8s_api::selector::labels::label_selector_as_selector(
                parse_label_selector(selector).as_ref(),
            )
            .is_ok_and(|selector| selector.matches(&labels))
        })
        .collect())
}

/// Takes one allowed disruption from the budget and records the pod as disrupted, or
/// says why the budget does not allow it.
fn check_and_decrement(budget: &Value, pod_name: &str, ctx: &Context<'_>) -> Result<Value, Status> {
    let name = string(metadata(budget), "name");
    let resource = GroupResource::new("policy", "poddisruptionbudget");
    let state = status(budget);
    let number = |key: &str| int(state, key).unwrap_or(0);
    if number("observedGeneration") < int(metadata(budget), "generation").unwrap_or(0) {
        return Err(too_many_requests(name));
    }
    let allowed = number("disruptionsAllowed");
    let refuse = |cause: &str, detail: &str| {
        budget_error(
            Status::forbidden(&resource, name, cause),
            format!(
                "The disruption budget {name} does not allow evicting pods currently: {detail}"
            ),
        )
    };
    if allowed < 0 {
        let cause = "pdb disruptions allowed is negative";
        return Err(refuse(cause, cause));
    }
    if state
        .get("disruptedPods")
        .and_then(Value::as_object)
        .is_some_and(|pods| pods.len() > MAX_DISRUPTED_PODS)
    {
        return Err(refuse(
            "DisruptedPods map too big - too many evictions not confirmed by PDB controller",
            "too many pending evictions not confirmed by PDB controller",
        ));
    }
    if allowed == 0 {
        let condition = list(state, "conditions")
            .iter()
            .find(|c| string(c, "type") == "DisruptionAllowed")
            .filter(|c| string(c, "status") == "False" && !string(c, "message").is_empty());
        let (healthy, desired) = (number("currentHealthy"), number("desiredHealthy"));
        let message = match condition {
            Some(c) if string(c, "reason") == "SyncFailed" => format!(
                "The disruption budget {name} does not allow evicting pods currently because it \
                 failed sync: {}",
                string(c, "message")
            ),
            _ if healthy <= desired => format!(
                "The disruption budget {name} needs {desired} healthy pods and has {healthy} \
                 currently"
            ),
            Some(c) => format!(
                "The disruption budget {name} does not allow evicting pods currently ({}): {}",
                string(c, "reason"),
                string(c, "message")
            ),
            None => format!("The disruption budget {name} does not allow evicting pods currently"),
        };
        return Err(budget_error(
            Status::too_many_requests(
                "Cannot evict pod as it would violate the pod's disruption budget.",
                0,
            ),
            message,
        ));
    }

    let mut updated = budget.clone();
    if allowed == 1 {
        update_condition(
            &mut updated,
            json!({
                "type": "DisruptionAllowed",
                "status": "False",
                "reason": "InsufficientPods",
                "message": "",
                "observedGeneration": int(metadata(budget), "generation").unwrap_or(0),
            }),
            ctx.now,
        );
    }
    if let Some(Value::Object(state)) = child_mut(&mut updated, "status") {
        state.insert("disruptionsAllowed".to_owned(), (allowed - 1).into());
        let disrupted = state
            .entry("disruptedPods")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(disrupted) = disrupted.as_object_mut() {
            disrupted.insert(pod_name.to_owned(), ctx.now.to_string().into());
        }
    }
    Ok(updated)
}

fn success(resource_version: &str) -> Value {
    json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {"resourceVersion": resource_version},
        "status": "Success",
    })
}

pub(super) async fn evict(
    ctx: &Context<'_>,
    target: &ResourceRef,
    eviction: Value,
    options: &WriteOptions,
) -> Result<Value, Status> {
    let name = target.name.as_str();
    if string(metadata(&eviction), "name") != name {
        return Err(Status::bad_request(
            "name in URL does not match name in Eviction object",
        ));
    }
    let given = eviction.get("deleteOptions").unwrap_or(&Value::Null);
    if boolean(given, "ignoreStoreReadErrorWithClusterBreakingPotential") == Some(true) {
        let errors = ErrorList::from(Error::invalid(
            &Path::new("deleteOptions").child("ignoreStoreReadErrorWithClusterBreakingPotential"),
            true,
            "can not be set for pod eviction, try after removing the option",
        ));
        return Err(Status::invalid(
            &GroupKind::new("policy", "Eviction"),
            name,
            &errors,
        ));
    }
    let original = delete_options(&eviction, options.dry_run);
    let version_given = original.preconditions.resource_version.is_some();
    let pod_ref = ResourceRef {
        subresource: None,
        ..target.clone()
    };
    let read = || -> Result<Value, Status> {
        serde_json::from_slice(&ctx.registry.get(&pod_ref)?).map_err(Status::internal_error)
    };

    let mut pod = read()?;
    for attempt in 1..=ATTEMPTS {
        let phase = string(status(&pod), "phase");
        let finished = phase == "Succeeded" || phase == "Failed";
        let deleting = field(metadata(&pod), "deletionTimestamp").is_some();
        if !(finished || deleting || phase == "Pending") {
            break;
        }
        // No budget protects a pod that is not running, but one that could still start
        // must be the pod that was looked at.
        let mut delete = original.clone();
        if !finished && !deleting && !version_given {
            delete.preconditions.resource_version =
                Some(string(metadata(&pod), "resourceVersion").to_owned());
        }
        match mark_and_delete(ctx, &pod_ref, delete).await {
            Ok(version) => return Ok(success(&version)),
            Err(error) if error.is_conflict() && !version_given && attempt < ATTEMPTS => {
                pod = read()?;
            }
            Err(error) => return Err(error),
        }
    }

    let budgets = budgets_for(ctx, &pod)?;
    if budgets.len() > 1 {
        return Err(Status::internal_error(
            "This pod has more than one PodDisruptionBudget, which the eviction subresource does \
             not support.",
        ));
    }
    let mut pin_version = false;
    let mut budget_name = "";
    if let Some(budget) = budgets.first() {
        budget_name = string(metadata(budget), "name");
        let state = status(budget);
        let policy = string(
            budget.get("spec").unwrap_or(&Value::Null),
            "unhealthyPodEvictionPolicy",
        );
        let (healthy, desired) = (
            int(state, "currentHealthy").unwrap_or(0),
            int(state, "desiredHealthy").unwrap_or(0),
        );
        // An unready pod does not count towards the budget, so removing it costs nothing
        // as long as it is still unready when it goes.
        pin_version = !has_condition(&pod, "Ready", "True")
            && (policy == "AlwaysAllow" || (healthy >= desired && desired > 0));
        if !pin_version {
            let budget_ref = ResourceRef::namespaced(
                BUDGETS.clone(),
                string(metadata(budget), "namespace"),
                budget_name,
            )
            .subresource("status");
            let budgets = BUDGETS.group_resource();
            let decrement = |stored: Option<&Value>| {
                let stored = stored.ok_or_else(|| Status::not_found(&budgets, budget_name))?;
                Ok(Transformed {
                    object: check_and_decrement(stored, name, ctx)?,
                    managed: false,
                })
            };
            let write = WriteOptions {
                dry_run: original.dry_run,
                ..WriteOptions::default()
            };
            ctx.registry
                .transform(ctx.user, &budget_ref, &decrement, &write)
                .await?;
        }
    }

    let mut delete = original.clone();
    if pin_version {
        delete.preconditions.resource_version =
            Some(string(metadata(&pod), "resourceVersion").to_owned());
    }
    match mark_and_delete(ctx, &pod_ref, delete).await {
        Ok(version) => Ok(success(&version)),
        Err(error) if error.is_conflict() && pin_version && !version_given => {
            Err(too_many_requests(budget_name))
        }
        Err(error) => Err(error),
    }
}
