//! Hints for `trafficDistribution`: each endpoint is for its own zone, and for its own node
//! where that is preferred.

use k8s_openapi::api::discovery::v1::{Endpoint, EndpointHints, ForNode};

use super::{Slices, for_zone, is_ready, zone_hints};
use crate::endpointslice::endpoints_of;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Preference {
    SameZone,
    /// And the same zone where the node has no endpoint.
    SameNode,
}

impl Preference {
    pub(super) fn of(traffic_distribution: &str) -> Option<Self> {
        match traffic_distribution {
            "PreferClose" | "PreferSameZone" => Some(Self::SameZone),
            "PreferSameNode" => Some(Self::SameNode),
            _ => None,
        }
    }

    fn hints(self, endpoint: &Endpoint) -> Option<EndpointHints> {
        let mut hints = endpoint.zone.as_deref().map(for_zone);
        if self == Self::SameNode
            && let Some(node) = &endpoint.node_name
        {
            hints.get_or_insert_default().for_nodes = Some(vec![ForNode { name: node.clone() }]);
        }
        hints
    }

    /// Endpoints that are not ready need no hints; those they have do no harm.
    fn is_met(self, endpoint: &Endpoint) -> bool {
        let wanted = Endpoint {
            hints: self.hints(endpoint),
            ..Endpoint::default()
        };
        !is_ready(endpoint)
            || (zone_hints(endpoint) == zone_hints(&wanted)
                && node_hints(endpoint) == node_hints(&wanted))
    }

    pub(super) fn add_hints(self, slices: &mut Slices<'_>) {
        slices.update_unless(|slice| endpoints_of(slice).iter().all(|e| self.is_met(e)));
        for endpoint in slices.written().filter(|e| is_ready(e)) {
            endpoint.hints = self.hints(endpoint);
        }
    }
}

fn node_hints(endpoint: &Endpoint) -> &[ForNode] {
    endpoint
        .hints
        .as_ref()
        .and_then(|hints| hints.for_nodes.as_deref())
        .unwrap_or_default()
}
