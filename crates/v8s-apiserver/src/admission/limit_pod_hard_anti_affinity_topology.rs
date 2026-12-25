use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Outcome, Plugin, Request};

const HOSTNAME: &str = "kubernetes.io/hostname";
const REQUIRED_TERMS: &str =
    "/spec/affinity/podAntiAffinity/requiredDuringSchedulingIgnoredDuringExecution";

/// Lets a pod keep others off its node, not off more than that.
pub struct LimitPodHardAntiAffinityTopology;

impl Plugin for LimitPodHardAntiAffinityTopology {
    fn name(&self) -> &'static str {
        "LimitPodHardAntiAffinityTopology"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.sets_pod_spec() {
            return Ok(());
        }
        let terms = object.pointer(REQUIRED_TERMS).and_then(Value::as_array);
        for term in terms.into_iter().flatten() {
            let key = term
                .get("topologyKey")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if key != HOSTNAME {
                return Err(request.forbidden(
                    object,
                    format_args!(
                        "affinity.PodAntiAffinity.RequiredDuringScheduling has TopologyKey {key} \
                         but only key {HOSTNAME} is allowed"
                    ),
                ));
            }
        }
        Ok(())
    }
}
