//! Puts the granted resources of a running pod in force without restarting it: the pod's
//! cgroup and its containers are widened before and narrowed after one another, so that
//! at no point a container is allowed more than the pod.

pub(crate) mod feasibility;

use std::path::{Path, PathBuf};

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec, ResourceRequirements};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as QuantityText;
use v8s_api::quantity::Quantity;

use super::allocation::{Allocations, Amounts};
use super::resources::{
    PodCgroup, container_resources, pod_cgroup, pod_cgroup_path, sandbox_resources,
};
use super::runtime_pod::{RuntimePod, State, describe, uid};
use super::sync::Syncer;
use crate::cri::{ErrorKind, Runtime};
use crate::volume::MemoryVolumeResize;

const CPU: &str = "cpu";
const MEMORY: &str = "memory";

#[derive(Debug, Clone, PartialEq)]
struct ContainerUpdate {
    container: Container,
    id: String,
    desired: Amounts,
    current: Amounts,
}

/// What a sync has to do for the pod's granted resources to be in force.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Plan {
    /// Ids of the running containers that take their new resources only by a restart.
    pub restarts: Vec<String>,
    memory: Vec<ContainerUpdate>,
    cpu: Vec<ContainerUpdate>,
    /// What the pod's cgroup is set to and what it should be set to, when they differ.
    cgroup: Option<(PodCgroup, PodCgroup)>,
    /// The memory-backed volumes that do not have their granted size.
    pub volumes: Vec<MemoryVolumeResize>,
}

impl Plan {
    pub(crate) fn is_empty(&self) -> bool {
        self.restarts.is_empty() && !self.has_updates()
    }

    pub(crate) fn has_updates(&self) -> bool {
        !self.memory.is_empty()
            || !self.cpu.is_empty()
            || self.cgroup.is_some()
            || !self.volumes.is_empty()
    }
}

fn amount(resources: Option<&ResourceRequirements>, limits: bool, name: &str) -> Option<Quantity> {
    let resources = resources?;
    let list = if limits {
        resources.limits.as_ref()
    } else {
        resources.requests.as_ref()
    };
    list?.get(name)?.0.parse().ok()
}

/// What the container should run with; a limit it does not name is the pod's.
pub(crate) fn desired_amounts(pod: &Pod, container: &Container) -> Amounts {
    let container = &*super::extra_resources::applied(pod, container);
    let own = container.resources.as_ref();
    let pod_level = pod.spec.as_ref().and_then(|s| s.resources.as_ref());
    let limit = |name: &str, value: fn(&Quantity) -> i64| match amount(own, true, name)
        .map_or(0, |q| value(&q))
    {
        0 => amount(pod_level, true, name).map_or(0, |q| value(&q)),
        own => own,
    };
    Amounts {
        memory_limit: limit(MEMORY, Quantity::value),
        memory_request: amount(own, false, MEMORY).map_or(0, |q| q.value()),
        cpu_limit: limit(CPU, Quantity::milli_value),
        cpu_request: amount(own, false, CPU).map_or(0, |q| q.milli_value()),
    }
}

/// Whether the two ask for the same, however the quantities are written.
fn same_resources(a: Option<&ResourceRequirements>, b: Option<&ResourceRequirements>) -> bool {
    let none = ResourceRequirements::default();
    let (a, b) = (a.unwrap_or(&none), b.unwrap_or(&none));
    let list = |list: &Option<std::collections::BTreeMap<String, QuantityText>>| {
        let list = list.iter().flatten();
        list.map(|(name, text)| (name.clone(), text.0.parse::<Quantity>().ok()))
            .collect::<Vec<_>>()
    };
    list(&a.requests) == list(&b.requests)
        && list(&a.limits) == list(&b.limits)
        && a.claims.iter().flatten().eq(b.claims.iter().flatten())
}

/// Whether the change from `granted` to `pod` is one of the containers' resources, and
/// whether it is one of the pod's as a whole.
fn resized_parts(pod: &Pod, granted: &Pod) -> (bool, bool) {
    let spec = |pod: &Pod| pod.spec.clone().unwrap_or_default();
    let (wanted, held) = (spec(pod), spec(granted));
    let containers = |spec: &PodSpec| -> Vec<Container> {
        let init = spec.init_containers.iter().flatten();
        init.chain(&spec.containers).cloned().collect()
    };
    let of_containers = containers(&wanted)
        .iter()
        .zip(&containers(&held))
        .any(|(wanted, held)| !same_resources(wanted.resources.as_ref(), held.resources.as_ref()));
    let of_pod = !same_resources(wanted.resources.as_ref(), held.resources.as_ref());
    (of_containers, of_pod)
}

/// Counts a change that the node can never carry out.
pub(crate) fn record_infeasible(detail: &str, pod: &Pod, granted: &Pod) {
    let (of_containers, of_pod) = resized_parts(pod, granted);
    crate::metrics::infeasible_resizes(detail, of_containers, of_pod).inc();
}

/// Counts the changes the new spec of a pod asks of its memory-backed volumes.
pub(crate) fn record_volume_requests(old: &Pod, new: &Pod) {
    let memory_limits = |pod: &Pod| -> Vec<(String, Option<Quantity>)> {
        pod.spec
            .iter()
            .flat_map(|spec| spec.volumes.iter().flatten())
            .filter_map(|volume| {
                let empty_dir = volume.empty_dir.as_ref()?;
                (empty_dir.medium.as_deref() == Some("Memory")).then(|| {
                    let limit = empty_dir.size_limit.as_ref();
                    (volume.name.clone(), limit.and_then(|q| q.0.parse().ok()))
                })
            })
            .collect()
    };
    let before = memory_limits(old);
    for (name, new) in memory_limits(new) {
        let Some((_, old)) = before.iter().find(|(before, _)| *before == name) else {
            continue;
        };
        let set = |limit: &Option<Quantity>| limit.clone().filter(|limit| !limit.is_zero());
        let operation = match (set(old), set(&new)) {
            (None, None) => continue,
            (Some(_), None) => "remove",
            (None, Some(_)) => "add",
            (Some(old), Some(new)) => match new.cmp(&old) {
                std::cmp::Ordering::Less => "decrease",
                std::cmp::Ordering::Greater => "increase",
                std::cmp::Ordering::Equal => continue,
            },
        };
        crate::metrics::volume_resize_requested("memory", operation);
    }
}

fn restarts_for(container: &Container, resource: &str) -> bool {
    container
        .resize_policy
        .iter()
        .flatten()
        .find(|policy| policy.resource_name == resource)
        .is_some_and(|policy| policy.restart_policy == "RestartContainer")
}

/// Queues an update so that containers that grow come after those that shrink.
fn queue(updates: &mut Vec<ContainerUpdate>, update: &ContainerUpdate, desired: i64, current: i64) {
    if desired > current {
        updates.push(update.clone());
    } else if desired < current {
        updates.insert(0, update.clone());
    }
}

/// Compares what the pod's running containers and its cgroup were last set to with what
/// the pod is granted. A running container nothing is known about counts as set to its
/// grant.
pub(crate) fn plan(
    pod: &Pod,
    status: &RuntimePod,
    allocations: &Allocations,
    pod_pids_limit: Option<i64>,
) -> Plan {
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let pod_uid = uid(pod);
    let mut plan = Plan::default();
    let mut running = false;
    // An init container that is still running is resized like any other.
    let resizable = spec
        .init_containers
        .iter()
        .flatten()
        .chain(&spec.containers);
    for container in resizable {
        let Some(record) = status
            .find(&container.name)
            .filter(|r| r.state == State::Running)
        else {
            continue;
        };
        running = true;
        let desired = desired_amounts(pod, container);
        let Some(current) = allocations.actuated(pod_uid, &container.name) else {
            if let Err(error) = allocations.set_actuated(pod_uid, &container.name, desired) {
                tracing::warn!(pod = %describe(pod), %error, "container resources not recorded");
            }
            continue;
        };
        if current == desired {
            continue;
        }
        let memory_changed = desired.memory_limit != current.memory_limit
            || desired.memory_request != current.memory_request;
        let cpu_changed =
            desired.cpu_limit != current.cpu_limit || desired.cpu_request != current.cpu_request;
        if (memory_changed && restarts_for(container, MEMORY))
            || (cpu_changed && restarts_for(container, CPU))
        {
            plan.restarts.push(record.id.clone());
            continue;
        }
        let update = ContainerUpdate {
            container: container.clone(),
            id: record.id.clone(),
            desired,
            current,
        };
        if desired.memory_limit != current.memory_limit {
            queue(
                &mut plan.memory,
                &update,
                desired.memory_limit,
                current.memory_limit,
            );
        } else if memory_changed {
            queue(
                &mut plan.memory,
                &update,
                desired.memory_request,
                current.memory_request,
            );
        }
        if desired.cpu_limit != current.cpu_limit {
            queue(&mut plan.cpu, &update, desired.cpu_limit, current.cpu_limit);
        } else if cpu_changed {
            queue(
                &mut plan.cpu,
                &update,
                desired.cpu_request,
                current.cpu_request,
            );
        }
    }
    let running = running
        || status
            .containers
            .iter()
            .any(|record| record.state == State::Running);
    let desired = pod_cgroup(pod, pod_pids_limit);
    if running
        && let Some(current) = allocations.cgroup(pod_uid)
        && !current.has_the_size_of(&desired)
    {
        plan.cgroup = Some((current, desired));
    }
    plan
}

fn quantities(cpu_milli: i64, memory: i64) -> std::collections::BTreeMap<String, QuantityText> {
    [
        (CPU.to_owned(), QuantityText(format!("{cpu_milli}m"))),
        (MEMORY.to_owned(), QuantityText(memory.to_string())),
    ]
    .into()
}

/// The container with these amounts of CPU and memory. What else it asks for stays: an
/// update carries all limits, and without its huge pages the container would lose them.
fn with_amounts(container: &Container, amounts: Amounts) -> Container {
    let mut container = container.clone();
    let resources = container.resources.get_or_insert_default();
    let limits = quantities(amounts.cpu_limit, amounts.memory_limit);
    resources.limits.get_or_insert_default().extend(limits);
    let requests = quantities(amounts.cpu_request, amounts.memory_request);
    resources.requests.get_or_insert_default().extend(requests);
    container
}

fn read_usage(cgroup: &Path) -> Option<i64> {
    std::fs::read_to_string(cgroup.join("memory.current"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The cgroup of a container inside the pod's: the runtime names it after the
/// container's id.
fn container_cgroup(pod_cgroup: &Path, container_id: &str) -> Option<PathBuf> {
    std::fs::read_dir(pod_cgroup)
        .ok()?
        .flatten()
        .find(|entry| entry.file_name().to_string_lossy().contains(container_id))
        .map(|entry| entry.path())
}

/// A memory limit must stay above what is in use, or the kernel kills on the spot.
fn check_memory_decrease(
    pod: &Pod,
    cgroup: &Path,
    current: &PodCgroup,
    desired: &PodCgroup,
    updates: &[ContainerUpdate],
) -> Result<(), String> {
    let pod_limit = desired
        .memory_max
        .filter(|desired| current.memory_max.is_none_or(|current| *desired < current));
    let shrinking: Vec<&ContainerUpdate> = updates
        .iter()
        .filter(|u| {
            u.desired.memory_limit != 0
                && (u.current.memory_limit == 0 || u.desired.memory_limit < u.current.memory_limit)
        })
        .collect();
    if pod_limit.is_none() && shrinking.is_empty() {
        return Ok(());
    }
    let Some(pod_usage) = read_usage(cgroup) else {
        return Err(format!(
            "unable to read memory usage for pod {:?}",
            describe(pod)
        ));
    };
    let mut errors = Vec::new();
    if let Some(limit) = pod_limit
        && pod_usage >= limit
    {
        errors.push(format!(
            "attempting to set pod memory limit ({limit}) below current usage ({pod_usage})"
        ));
    }
    for update in shrinking {
        let usage = container_cgroup(cgroup, &update.id).and_then(|dir| read_usage(&dir));
        if let Some(usage) = usage
            && usage >= update.desired.memory_limit
        {
            errors.push(format!(
                "attempting to set container {:?} memory limit ({}) below current usage ({usage})",
                update.container.name, update.desired.memory_limit
            ));
        }
    }
    match errors.as_slice() {
        [] => Ok(()),
        [one] => Err(format!("cannot decrease memory limits: {one}")),
        many => Err(format!(
            "cannot decrease memory limits: [{}]",
            many.join(", ")
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    MemoryLimit,
    CpuLimit,
    CpuRequest,
}

struct Actuation<'a, R> {
    syncer: &'a Syncer<R>,
    pod: &'a Pod,
    sandbox_id: &'a str,
    cgroup: PathBuf,
    current: PodCgroup,
    desired: PodCgroup,
}

impl<R: Runtime> Actuation<'_, R> {
    async fn set_pod(&mut self, part: Part) -> Result<(), String> {
        let (resource, mut merged) = (
            if part == Part::MemoryLimit {
                MEMORY
            } else {
                CPU
            },
            self.current.clone(),
        );
        match part {
            Part::MemoryLimit => merged.memory_max = self.desired.memory_max,
            Part::CpuLimit => merged.cpu_max = self.desired.cpu_max,
            Part::CpuRequest => merged.cpu_weight = self.desired.cpu_weight,
        }
        let (overhead, resources) = sandbox_resources(self.pod);
        let notified = self
            .syncer
            .runtime
            .update_pod_sandbox_resources(self.sandbox_id, overhead, resources)
            .await;
        match notified {
            Ok(()) => {}
            Err(error) if error.kind == ErrorKind::Unimplemented => {}
            Err(error) => {
                return Err(format!(
                    "failed to notify runtime for UpdatePodSandboxResources (resource={resource}); resize rejected: {}",
                    error.message
                ));
            }
        }
        let written = crate::metrics::cgroup_operation("update", || match part {
            Part::MemoryLimit => merged.write_memory_max(&self.cgroup),
            Part::CpuLimit => merged.write_cpu_max(&self.cgroup),
            Part::CpuRequest => merged.write_cpu_weight(&self.cgroup),
        });
        written.map_err(|error| format!("failed to set the pod cgroup's {resource}: {error}"))?;
        self.current = merged;
        self.syncer
            .allocations
            .set_cgroup(uid(self.pod), self.current.clone())
            .map_err(|error| error.to_string())
    }

    async fn update_containers(
        &self,
        updates: &mut [ContainerUpdate],
        memory: bool,
    ) -> Result<(), String> {
        for update in updates {
            let next = if memory {
                Amounts {
                    memory_limit: update.desired.memory_limit,
                    memory_request: update.desired.memory_request,
                    ..update.current
                }
            } else {
                Amounts {
                    cpu_limit: update.desired.cpu_limit,
                    cpu_request: update.desired.cpu_request,
                    ..update.current
                }
            };
            let resources = container_resources(
                self.pod,
                &with_amounts(&update.container, next),
                self.syncer.node_memory_bytes(),
                self.syncer.shared_swap_bytes,
                &self.syncer.huge_page_sizes,
            );
            self.syncer
                .runtime
                .update_container_resources(&update.id, resources)
                .await
                .map_err(|error| error.message)?;
            self.syncer
                .allocations
                .set_actuated(uid(self.pod), &update.container.name, next)
                .map_err(|error| error.to_string())?;
            update.current = next;
        }
        Ok(())
    }
}

/// Carries out the updates of `plan`: memory before CPU, and for each the pod's limit
/// before its containers when it grows and after them when it shrinks.
///
/// # Errors
/// The message of the step that failed; what was done before it stays done.
pub(crate) async fn actuate<R: Runtime>(
    syncer: &Syncer<R>,
    pod: &Pod,
    sandbox_id: &str,
    plan: &Plan,
) -> Result<(), String> {
    let cgroup = syncer.config.cgroup_root.join(pod_cgroup_path(pod));
    let (current, desired) = plan.cgroup.clone().unwrap_or_else(|| {
        let set = pod_cgroup(pod, syncer.config.pod_pids_limit);
        (set.clone(), set)
    });
    let (mut memory, mut cpu) = (plan.memory.clone(), plan.cpu.clone());
    let unlimited = |limit: Option<i64>| limit.unwrap_or(i64::MAX);
    // A volume gives memory back before the pod's limit shrinks and takes more only
    // after it has grown.
    let resize_volumes = |shrinking: bool| -> Result<(), String> {
        for volume in plan.volumes.iter().filter(|v| v.shrinks() == shrinking) {
            volume
                .apply()
                .map_err(|error| format!("failed to resize volume {}: {error}", volume.name))?;
        }
        Ok(())
    };
    resize_volumes(true)?;
    let mut actuation = Actuation {
        syncer,
        pod,
        sandbox_id,
        cgroup,
        current,
        desired,
    };

    let (was, will) = (
        unlimited(actuation.current.memory_max),
        unlimited(actuation.desired.memory_max),
    );
    if !memory.is_empty() || was != will {
        check_memory_decrease(
            pod,
            &actuation.cgroup,
            &actuation.current,
            &actuation.desired,
            &memory,
        )?;
        if will > was {
            actuation.set_pod(Part::MemoryLimit).await?;
        }
        actuation.update_containers(&mut memory, true).await?;
        if will < was {
            actuation.set_pod(Part::MemoryLimit).await?;
        }
    }
    resize_volumes(false)?;

    let quota = |cgroup: &PodCgroup| unlimited(cgroup.cpu_max.map(|(quota, _)| quota));
    let (was, will) = (quota(&actuation.current), quota(&actuation.desired));
    let (weight_was, weight_will) = (actuation.current.cpu_weight, actuation.desired.cpu_weight);
    if !cpu.is_empty() || was != will || weight_was != weight_will {
        // The memory step left its values in the containers.
        for update in &mut cpu {
            update.current.memory_limit = update.desired.memory_limit;
            update.current.memory_request = update.desired.memory_request;
        }
        if will > was {
            actuation.set_pod(Part::CpuLimit).await?;
        }
        if weight_will > weight_was {
            actuation.set_pod(Part::CpuRequest).await?;
        }
        actuation.update_containers(&mut cpu, false).await?;
        if weight_will < weight_was {
            actuation.set_pod(Part::CpuRequest).await?;
        }
        if will < was {
            actuation.set_pod(Part::CpuLimit).await?;
        }
    }
    Ok(())
}

fn resources_json(resources: Option<&ResourceRequirements>) -> String {
    let list = |list: Option<&std::collections::BTreeMap<String, QuantityText>>| {
        list.filter(|list| !list.is_empty())
            .and_then(|list| serde_json::to_string(list).ok())
    };
    let mut fields = Vec::new();
    if let Some(limits) = list(resources.and_then(|r| r.limits.as_ref())) {
        fields.push(format!("\"limits\":{limits}"));
    }
    if let Some(requests) = list(resources.and_then(|r| r.requests.as_ref())) {
        fields.push(format!("\"requests\":{requests}"));
    }
    format!("{{{}}}", fields.join(","))
}

/// The message of a resize event: what the pod asks for, as JSON, after `prefix`.
pub(crate) fn event_message(prefix: &str, pod: &Pod, generation: i64, error: &str) -> String {
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let text = |text: &str| serde_json::to_string(text).unwrap_or_default();
    let containers = |containers: &[Container]| {
        containers
            .iter()
            .map(|c| {
                format!(
                    "{{\"name\":{},\"resources\":{}}}",
                    text(&c.name),
                    resources_json(c.resources.as_ref())
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut fields = Vec::new();
    let init = spec.init_containers.as_deref().unwrap_or_default();
    if !init.is_empty() {
        fields.push(format!("\"initContainers\":[{}]", containers(init)));
    }
    if !spec.containers.is_empty() {
        fields.push(format!("\"containers\":[{}]", containers(&spec.containers)));
    }
    let volumes: Vec<String> = spec
        .volumes
        .iter()
        .flatten()
        .filter_map(|volume| {
            let empty_dir = volume.empty_dir.as_ref()?;
            (empty_dir.medium.as_deref() == Some("Memory")).then(|| {
                format!(
                    "{{\"name\":{},\"emptyDir\":{}}}",
                    text(&volume.name),
                    serde_json::to_string(empty_dir).unwrap_or_default()
                )
            })
        })
        .collect();
    if !volumes.is_empty() {
        fields.push(format!("\"volumes\":[{}]", volumes.join(",")));
    }
    fields.push(format!("\"generation\":{generation}"));
    if !error.is_empty() {
        fields.push(format!("\"error\":{}", text(error)));
    }
    format!("{prefix}: {{{}}}", fields.join(","))
}

#[cfg(test)]
mod tests;
