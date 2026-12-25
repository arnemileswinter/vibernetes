//! Service: defaults, the fields that follow from the type, and what a Service holds in the
//! cluster besides itself: cluster IPs and node ports.

mod allocation;
#[cfg(test)]
mod tests;
mod validation;

use serde_json::json;
use v8s_api::meta::validation::{ValidateNameFn, name_is_dns_label};
use v8s_api::status::Status;
use v8s_api::status::field::ErrorList;
use v8s_api::value::Value;

pub(super) use self::allocation::bootstrap_objects;
pub use self::allocation::repair::{ClaimFinding, ClaimFindings};
pub use self::allocation::{InvalidServiceNetwork, ServiceNetwork};
pub(super) use self::validation::{PROTOCOLS, endpoint_ip};
use super::access::{self, default_to, remove, set};
use super::{AGE_COLUMN, Column, Context, Effects, Generation, NAME_COLUMN, Strategy};
use crate::registry::objectmeta::metadata;

pub struct Service;

const CLUSTER_IP: &str = "ClusterIP";
const NODE_PORT: &str = "NodePort";
const LOAD_BALANCER: &str = "LoadBalancer";
const EXTERNAL_NAME: &str = "ExternalName";
const HEADLESS: &str = "None";
const DEFAULT_CLIENT_IP_AFFINITY_SECONDS: i64 = 10800;

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn kind(object: &Value) -> &str {
    access::string(spec(object), "type")
}

fn cluster_ips(object: &Value) -> Vec<&str> {
    access::strings(spec(object), "clusterIPs").collect()
}

fn is_headless(object: &Value) -> bool {
    cluster_ips(object) == [HEADLESS]
}

fn externally_accessible(object: &Value) -> bool {
    matches!(kind(object), LOAD_BALANCER | NODE_PORT)
}

fn needs_health_check(object: &Value) -> bool {
    kind(object) == LOAD_BALANCER
        && access::string(spec(object), "externalTrafficPolicy") == "Local"
}

fn needs_cluster_ip(object: &Value) -> bool {
    kind(object) != EXTERNAL_NAME
}

fn needs_node_port(object: &Value) -> bool {
    match kind(object) {
        NODE_PORT => true,
        LOAD_BALANCER => {
            access::boolean(spec(object), "allocateLoadBalancerNodePorts") != Some(false)
        }
        _ => false,
    }
}

fn node_port(port: &Value) -> i64 {
    access::int(port, "nodePort").unwrap_or(0)
}

/// The node ports the ports name, in order, with repeats.
fn node_ports(object: &Value) -> Vec<i64> {
    access::list(spec(object), "ports")
        .iter()
        .map(node_port)
        .filter(|port| *port != 0)
        .collect()
}

fn health_check_node_port(object: &Value) -> i64 {
    access::int(spec(object), "healthCheckNodePort").unwrap_or(0)
}

fn set_defaults(object: &mut Value) {
    let Some(spec) = access::child_mut(object, "spec") else {
        return;
    };
    default_to(spec, "sessionAffinity", "None");
    match access::string(spec, "sessionAffinity") {
        "None" => remove(spec, "sessionAffinityConfig"),
        "ClientIP"
            if access::at(spec, "sessionAffinityConfig/clientIP/timeoutSeconds").is_none() =>
        {
            let config = json!({
                "clientIP": {"timeoutSeconds": DEFAULT_CLIENT_IP_AFFINITY_SECONDS},
            });
            set(spec, "sessionAffinityConfig", config);
        }
        _ => {}
    }
    default_to(spec, "type", CLUSTER_IP);
    for port in access::list_mut(spec, "ports") {
        default_to(port, "protocol", "TCP");
        let unset = match port.get("targetPort") {
            None | Some(Value::Null) => true,
            Some(Value::Number(n)) => n.as_i64() == Some(0),
            Some(Value::String(s)) => s.is_empty(),
            Some(_) => false,
        };
        if unset {
            let number = port.get("port").cloned().unwrap_or_else(|| 0.into());
            set(port, "targetPort", number);
        }
    }
    let kind = access::string(spec, "type").to_owned();
    if matches!(kind.as_str(), LOAD_BALANCER | NODE_PORT) {
        default_to(spec, "externalTrafficPolicy", "Cluster");
    }
    if matches!(kind.as_str(), CLUSTER_IP | NODE_PORT | LOAD_BALANCER) {
        default_to(spec, "internalTrafficPolicy", "Cluster");
    }
    if kind != LOAD_BALANCER {
        return;
    }
    default_to(spec, "allocateLoadBalancerNodePorts", true);
    let Some(balancer) = object
        .get_mut("status")
        .and_then(|status| status.get_mut("loadBalancer"))
    else {
        return;
    };
    for ingress in access::list_mut(balancer, "ingress") {
        if !access::string(ingress, "ip").is_empty() {
            default_to(ingress, "ipMode", "VIP");
        }
    }
}

/// What a client left out that the stored Service already has allocated.
fn patch_allocated_values(object: &mut Value, old: &Value) {
    let ports_kept = needs_node_port(old) && needs_node_port(object);
    let health_check_kept = needs_health_check(old) && needs_health_check(object);
    let both_have_ips = needs_cluster_ip(old) && needs_cluster_ip(object);
    let Some(new) = access::child_mut(object, "spec") else {
        return;
    };
    let old = spec(old);
    if both_have_ips {
        default_to(new, "clusterIP", access::string(old, "clusterIP"));
        let old_ips = access::list(old, "clusterIPs");
        if access::list(new, "clusterIPs").is_empty() && !old_ips.is_empty() {
            set(new, "clusterIPs", old_ips.to_vec());
        }
    }
    if ports_kept {
        let old_ports = access::list(old, "ports");
        let used: Vec<i64> = old_ports
            .iter()
            .map(node_port)
            .filter(|port| {
                *port != 0
                    && access::list(new, "ports")
                        .iter()
                        .any(|p| node_port(p) == *port)
            })
            .collect();
        for port in access::list_mut(new, "ports") {
            if node_port(port) != 0 {
                continue;
            }
            let name = access::string(port, "name");
            // The last port of a name decides, as in a map filled in order.
            let previous = old_ports
                .iter()
                .rev()
                .find(|p| access::string(p, "name") == name)
                .map_or(0, node_port);
            if previous != 0 && !used.contains(&previous) {
                set(port, "nodePort", previous);
            }
        }
    }
    if health_check_kept && access::int(new, "healthCheckNodePort").unwrap_or(0) == 0 {
        let previous = access::int(old, "healthCheckNodePort").unwrap_or(0);
        if previous != 0 {
            set(new, "healthCheckNodePort", previous);
        }
    }
}

fn same_cluster_ips(a: &Value, b: &Value) -> bool {
    access::string(spec(a), "clusterIP") == access::string(spec(b), "clusterIP")
        && cluster_ips(a) == cluster_ips(b)
}

/// Keeps `clusterIP` and `clusterIPs[0]` in step when a client set only one of them.
fn normalize_cluster_ips(object: &mut Value, old: Option<&Value>) {
    let ip = access::string(spec(object), "clusterIP").to_owned();
    let has_ips = !cluster_ips(object).is_empty();
    let Some(old) = old else {
        if !ip.is_empty()
            && !has_ips
            && let Some(spec) = access::child_mut(object, "spec")
        {
            set(spec, "clusterIPs", vec![Value::from(ip)]);
        }
        return;
    };
    let old_ip = access::string(spec(old), "clusterIP");
    let old_ips = access::list(spec(old), "clusterIPs");
    let same = same_cluster_ips(old, object);
    let Some(new) = access::child_mut(object, "spec") else {
        return;
    };
    if !old_ips.is_empty() && !has_ips && old_ip == ip {
        set(new, "clusterIPs", old_ips.to_vec());
    }
    if old_ip != ip {
        // Compared before the step above, as that step only applies when the two agree.
        if !old_ip.is_empty() && ip.is_empty() {
            if same {
                remove(new, "clusterIPs");
            }
        } else if same {
            set(new, "clusterIPs", vec![Value::from(ip)]);
        }
    }
}

/// Clears what the new type has no use for, where the client left it as it was.
fn drop_type_dependent_fields(object: &mut Value, old: &Value) {
    let same = |key: &str| {
        spec(old).get(key).filter(|v| !v.is_null())
            == spec(object).get(key).filter(|v| !v.is_null())
    };
    let mut cleared: Vec<&str> = Vec::new();
    if needs_cluster_ip(old) && !needs_cluster_ip(object) {
        if same_cluster_ips(old, object) {
            cleared.extend(["clusterIP", "clusterIPs"]);
        }
        if access::list(spec(old), "ipFamilies") == access::list(spec(object), "ipFamilies") {
            cleared.push("ipFamilies");
        }
        if same("ipFamilyPolicy") {
            cleared.push("ipFamilyPolicy");
        }
    }
    let keeps_node_ports = |object: &Value| matches!(kind(object), NODE_PORT | LOAD_BALANCER);
    let clear_node_ports = keeps_node_ports(old) && !keeps_node_ports(object) && {
        let old_ports = node_ports(old);
        node_ports(object)
            .iter()
            .all(|port| old_ports.contains(port))
    };
    if needs_health_check(old)
        && !needs_health_check(object)
        && health_check_node_port(old) == health_check_node_port(object)
    {
        cleared.push("healthCheckNodePort");
    }
    let was_balancer = kind(old) == LOAD_BALANCER;
    let is_balancer = kind(object) == LOAD_BALANCER;
    if was_balancer && !is_balancer {
        let flag = |object: &Value| access::boolean(spec(object), "allocateLoadBalancerNodePorts");
        if flag(old).is_some() && flag(old) == flag(object) {
            cleared.push("allocateLoadBalancerNodePorts");
        }
        if same("loadBalancerClass") {
            cleared.push("loadBalancerClass");
        }
    }
    if externally_accessible(old)
        && !externally_accessible(object)
        && access::string(spec(old), "externalTrafficPolicy")
            == access::string(spec(object), "externalTrafficPolicy")
    {
        cleared.push("externalTrafficPolicy");
    }
    if let Some(spec) = access::existing_mut(object, "spec") {
        for key in cleared {
            remove(spec, key);
        }
        if clear_node_ports {
            for port in access::list_mut(spec, "ports") {
                remove(port, "nodePort");
            }
        }
    }
    if !is_balancer && let Some(status) = access::child_mut(object, "status") {
        set(status, "loadBalancer", json!({}));
    }
}

fn warnings(object: &Value) -> Vec<String> {
    const HINTS: &str = "service.kubernetes.io/topology-aware-hints";
    let annotations = metadata(object).get("annotations");
    if annotations.is_none_or(|annotations| annotations.get(HINTS).is_none()) {
        return Vec::new();
    }
    vec![format!(
        "metadata.annotations[{HINTS}]: has no effect; use service.kubernetes.io/topology-mode"
    )]
}

fn external_ip(object: &Value) -> String {
    let spec = spec(object);
    match kind(object) {
        CLUSTER_IP | NODE_PORT => "<none>".to_owned(),
        LOAD_BALANCER => {
            let ingress = object
                .pointer("/status/loadBalancer/ingress")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let mut names: Vec<&str> = ingress
                .iter()
                .map(|entry| match access::string(entry, "ip") {
                    "" => access::string(entry, "hostname"),
                    ip => ip,
                })
                .filter(|name| !name.is_empty())
                .collect();
            names.sort_unstable();
            names.dedup();
            if names.is_empty() {
                "<pending>".to_owned()
            } else {
                names.join(",")
            }
        }
        EXTERNAL_NAME => access::string(spec, "externalName").to_owned(),
        _ => "<unknown>".to_owned(),
    }
}

fn port_string(object: &Value) -> String {
    let pieces: Vec<String> = access::list(spec(object), "ports")
        .iter()
        .map(|port| {
            let number = access::int(port, "port").unwrap_or(0);
            let protocol = access::string(port, "protocol");
            match node_port(port) {
                node if node > 0 => format!("{number}:{node}/{protocol}"),
                _ => format!("{number}/{protocol}"),
            }
        })
        .collect();
    if pieces.is_empty() {
        "<none>".to_owned()
    } else {
        pieces.join(",")
    }
}

impl Strategy for Service {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_dns_label
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }

    fn returns_deleted_object(&self) -> bool {
        true
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.clusterIP", "spec.type"]
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 7] = [
            NAME_COLUMN,
            Column::new(
                "Type",
                "string",
                "type determines how the Service is exposed. Defaults to ClusterIP. Valid \
                 options are ExternalName, ClusterIP, NodePort, and LoadBalancer. \"ClusterIP\" \
                 allocates a cluster-internal IP address for load-balancing to endpoints. \
                 Endpoints are determined by the selector or if that is not specified, by \
                 manual construction of an Endpoints object or EndpointSlice objects. If \
                 clusterIP is \"None\", no virtual IP is allocated and the endpoints are \
                 published as a set of endpoints rather than a virtual IP. \"NodePort\" builds \
                 on ClusterIP and allocates a port on every node which routes to the same \
                 endpoints as the clusterIP. \"LoadBalancer\" builds on NodePort and creates an \
                 external load-balancer (if supported in the current cloud) which routes to \
                 the same endpoints as the clusterIP. \"ExternalName\" aliases this service to \
                 the specified externalName. Several other fields do not apply to ExternalName \
                 services. More info: \
                 https://kubernetes.io/docs/concepts/services-networking/service/#publishing-services-service-types",
            ),
            Column::new(
                "Cluster-IP",
                "string",
                "clusterIP is the IP address of the service and is usually assigned randomly. \
                 If an address is specified manually, is in-range (as per system \
                 configuration), and is not in use, it will be allocated to the service; \
                 otherwise creation of the service will fail. This field may not be changed \
                 through updates unless the type field is also being changed to ExternalName \
                 (which requires this field to be blank) or the type field is being changed \
                 from ExternalName (in which case this field may optionally be specified, as \
                 describe above).  Valid values are \"None\", empty string (\"\"), or a valid \
                 IP address. Setting this to \"None\" makes a \"headless service\" (no virtual \
                 IP), which is useful when direct endpoint connections are preferred and \
                 proxying is not required.  Only applies to types ClusterIP, NodePort, and \
                 LoadBalancer. If this field is specified when creating a Service of type \
                 ExternalName, creation will fail. This field will be wiped when updating a \
                 Service to type ExternalName. More info: \
                 https://kubernetes.io/docs/concepts/services-networking/service/#virtual-ips-and-service-proxies",
            ),
            Column::new(
                "External-IP",
                "string",
                "externalIPs is a list of IP addresses for which nodes in the cluster will \
                 also accept traffic for this service.  These IPs are not managed by \
                 Kubernetes.  The user is responsible for ensuring that traffic arrives at a \
                 node with this IP.  A common example is external load-balancers that are not \
                 part of the Kubernetes system.",
            ),
            Column::new(
                "Port(s)",
                "string",
                "ports is the list of ports that are exposed by this service. More info: \
                 https://kubernetes.io/docs/concepts/services-networking/service/#virtual-ips-and-service-proxies",
            ),
            AGE_COLUMN,
            Column::new(
                "Selector",
                "string",
                "selector routes service traffic to pods with label keys and values matching \
                 this selector. If empty or not present, the service is assumed to have an \
                 external process managing its endpoints, which Kubernetes will not modify. \
                 Only applies to types ClusterIP, NodePort, and LoadBalancer. Ignored if type \
                 is ExternalName. More info: \
                 https://kubernetes.io/docs/concepts/services-networking/service/",
            )
            .wide(),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let internal = cluster_ips(object).first().copied().unwrap_or("<none>");
        let selector: Vec<String> = access::string_map(spec(object), "selector")
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        let selector = if selector.is_empty() {
            "<none>".to_owned()
        } else {
            selector.join(",")
        };
        vec![
            kind(object).into(),
            internal.into(),
            external_ip(object).into(),
            port_string(object).into(),
            selector.into(),
        ]
    }

    fn begin(
        &self,
        ctx: &Context<'_>,
        object: &mut Value,
        old: Option<&Value>,
    ) -> Result<(), Status> {
        set_defaults(object);
        if ctx.subresource.is_some() {
            return Ok(());
        }
        if let Some(old) = old {
            patch_allocated_values(object, old);
        }
        normalize_cluster_ips(object, old);
        allocation::init_ip_family_fields(ctx, object, old)
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set(object, "status", json!({"loadBalancer": {}}));
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource.is_none() {
            drop_type_dependent_fields(object, old);
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validation::validate_create(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            validation::validate_status_update(object, old)
        } else {
            validation::validate_update(object, old)
        }
    }

    fn warnings(&self, ctx: &Context<'_>, object: &Value, _old: Option<&Value>) -> Vec<String> {
        if ctx.subresource.is_some() {
            return Vec::new();
        }
        warnings(object)
    }

    fn side_effects(
        &self,
        ctx: &Context<'_>,
        object: Option<&Value>,
        old: Option<&Value>,
    ) -> Result<Effects, Status> {
        if ctx.subresource.is_some() {
            return Ok(Effects::default());
        }
        allocation::effects(ctx, object, old)
    }
}
