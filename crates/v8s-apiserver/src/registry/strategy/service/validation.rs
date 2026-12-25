use std::collections::BTreeSet;
use std::net::IpAddr;

use v8s_api::status::field::{BadValue, Error, ErrorList, ErrorType, Path};
use v8s_api::value::Value;

use super::super::access;
use super::super::apimachinery::{
    self, is_valid_port_name, is_valid_port_num, legacy_cidr, legacy_ip, parse_ip_sloppy,
};
use super::{
    CLUSTER_IP, EXTERNAL_NAME, HEADLESS, LOAD_BALANCER, NODE_PORT, cluster_ips,
    externally_accessible, health_check_node_port, is_headless, kind, needs_health_check, spec,
};

const TOPOLOGY_HINTS: &str = "service.kubernetes.io/topology-aware-hints";
const TOPOLOGY_MODE: &str = "service.kubernetes.io/topology-mode";
const SOURCE_RANGES: &str = "service.beta.kubernetes.io/load-balancer-source-ranges";
const MAX_CLIENT_IP_AFFINITY_SECONDS: i64 = 86400;
pub(in super::super) const PROTOCOLS: [&str; 3] = ["SCTP", "TCP", "UDP"];
const IP_FAMILIES: [&str; 2] = ["IPv4", "IPv6"];
const IP_FAMILY_POLICIES: [&str; 3] = ["PreferDualStack", "RequireDualStack", "SingleStack"];

fn json(value: Option<&Value>) -> BadValue {
    BadValue::Json(value.cloned().unwrap_or(Value::Null))
}

fn list_value(values: &[&str]) -> BadValue {
    BadValue::Json(values.iter().copied().map(Value::from).collect())
}

/// A port given as a number or as the name of a container port.
pub(in super::super) fn port_num_or_name(port: Option<&Value>, path: &Path) -> ErrorList {
    match port {
        Some(Value::String(name)) => is_valid_port_name(name)
            .into_iter()
            .map(|message| Error::invalid(path, name.as_str(), message))
            .collect(),
        other => {
            let number = other.and_then(Value::as_i64).unwrap_or(0);
            is_valid_port_num(number)
                .into_iter()
                .map(|message| Error::invalid(path, number, message))
                .collect()
        }
    }
}

/// An address traffic may be sent to: not unspecified, loopback or link-local.
pub(in super::super) fn endpoint_ip(value: &str, path: &Path) -> ErrorList {
    let Some(ip) = parse_ip_sloppy(value) else {
        return Error::invalid(path, value, "must be a valid IP address").into();
    };
    // An IPv4 address written as IPv6 is judged as the IPv4 address it reaches.
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    let mut errors = ErrorList::new();
    let (loopback, link_local, link_local_multicast) = match ip {
        IpAddr::V4(v4) => (
            v4.is_loopback(),
            v4.is_link_local(),
            v4.octets()[..3] == [224, 0, 0],
        ),
        IpAddr::V6(v6) => (
            v6.is_loopback(),
            v6.segments()[0] & 0xffc0 == 0xfe80,
            v6.octets()[0] == 0xff && v6.octets()[1] & 0x0f == 0x02,
        ),
    };
    if ip.is_unspecified() {
        errors.push(Error::invalid(
            path,
            value,
            format!("may not be unspecified ({value})"),
        ));
    }
    if loopback {
        errors.push(Error::invalid(
            path,
            value,
            "may not be in the loopback range (127.0.0.0/8, ::1/128)",
        ));
    }
    if link_local {
        errors.push(Error::invalid(
            path,
            value,
            "may not be in the link-local range (169.254.0.0/16, fe80::/10)",
        ));
    }
    if link_local_multicast {
        errors.push(Error::invalid(
            path,
            value,
            "may not be in the link-local multicast range (224.0.0.0/24, ff02::/10)",
        ));
    }
    errors
}

fn is_ipv6(ip: &str) -> bool {
    matches!(parse_ip_sloppy(ip), Some(IpAddr::V6(_)))
}

/// `clusterIPs`, `ipFamilies` and `ipFamilyPolicy`, each alone and against each other.
pub(super) fn cluster_ips_related_fields(service: &Value, old: Option<&Value>) -> ErrorList {
    let mut errors = ErrorList::new();
    if kind(service) == EXTERNAL_NAME {
        return errors;
    }
    let spec_path = Path::new("spec");
    let ips_path = spec_path.child("clusterIPs");
    let families_path = spec_path.child("ipFamilies");
    let spec = spec(service);
    let ip = access::string(spec, "clusterIP");
    let ips = cluster_ips(service);
    let families: Vec<&str> = access::strings(spec, "ipFamilies").collect();

    if !ip.is_empty() {
        if ips.is_empty() {
            errors.push(Error::required(&ips_path, ""));
        } else if ips[0] != ip {
            errors.push(Error::invalid(
                &ips_path,
                list_value(&ips),
                "first value must match `clusterIP`",
            ));
        }
    } else if !ips.is_empty() {
        errors.push(Error::invalid(
            &ips_path,
            list_value(&ips),
            "must be empty when `clusterIP` is not specified",
        ));
    }

    let mut seen = BTreeSet::new();
    for (i, family) in families.iter().enumerate() {
        if !IP_FAMILIES.contains(family) {
            errors.push(Error::not_supported(
                &families_path.index(i),
                *family,
                &IP_FAMILIES,
            ));
        }
        if !seen.insert(*family) {
            errors.push(Error::duplicate(&families_path.index(i), *family));
        }
    }

    if let Some(policy) = access::opt_string(spec, "ipFamilyPolicy")
        && !IP_FAMILY_POLICIES.contains(&policy)
    {
        errors.push(Error::not_supported(
            &spec_path.child("ipFamilyPolicy"),
            policy,
            &IP_FAMILY_POLICIES,
        ));
    }

    let existing = old.map(cluster_ips).unwrap_or_default();
    let mut has_invalid = false;
    for (i, ip) in ips.iter().enumerate() {
        if i == 0 && *ip == HEADLESS {
            if ips.len() > 1 {
                has_invalid = true;
                errors.push(Error::invalid(
                    &ips_path,
                    list_value(&ips),
                    "'None' must be the first and only value",
                ));
            }
            continue;
        }
        let found = legacy_ip(&ips_path.index(i), ip, true, &existing);
        has_invalid |= !found.is_empty();
        errors.append(found);
    }
    if ips.len() > 2 {
        errors.push(Error::invalid(
            &ips_path,
            list_value(&ips),
            "may only hold up to 2 values",
        ));
    }
    if has_invalid {
        return errors;
    }

    if ips.len() > 1 {
        let v6 = ips.iter().filter(|ip| is_ipv6(ip)).count();
        if v6 == 0 || v6 == ips.len() {
            errors.push(Error::invalid(
                &ips_path,
                list_value(&ips),
                "may specify no more than one IP for each IP family",
            ));
        }
    }

    if !is_headless(service) {
        for (i, (ip, family)) in ips.iter().zip(&families).enumerate() {
            if *family == "IPv4" && is_ipv6(ip) {
                errors.push(Error::invalid(
                    &ips_path.index(i),
                    *ip,
                    format!("expected an IPv4 value as indicated by `ipFamilies[{i}]`"),
                ));
            }
            if *family == "IPv6" && !is_ipv6(ip) {
                errors.push(Error::invalid(
                    &ips_path.index(i),
                    *ip,
                    format!("expected an IPv6 value as indicated by `ipFamilies[{i}]`"),
                ));
            }
        }
    }
    errors
}

fn service_port(
    port: &Value,
    require_name: bool,
    names: &mut BTreeSet<String>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let name = access::string(port, "name");
    if require_name && name.is_empty() {
        errors.push(Error::required(&path.child("name"), ""));
    } else if !name.is_empty() {
        errors.append(apimachinery::dns1123_label(name, &path.child("name")));
        if !names.insert(name.to_owned()) {
            errors.push(Error::duplicate(&path.child("name"), name));
        }
    }
    let number = access::int(port, "port").unwrap_or(0);
    for message in is_valid_port_num(number) {
        errors.push(Error::invalid(&path.child("port"), number, message));
    }
    let protocol = access::string(port, "protocol");
    if protocol.is_empty() {
        errors.push(Error::required(&path.child("protocol"), ""));
    } else if !PROTOCOLS.contains(&protocol) {
        errors.push(Error::not_supported(
            &path.child("protocol"),
            protocol,
            &PROTOCOLS,
        ));
    }
    errors.append(port_num_or_name(
        port.get("targetPort"),
        &path.child("targetPort"),
    ));
    if let Some(app_protocol) = access::opt_string(port, "appProtocol") {
        errors.append(apimachinery::qualified_name(
            app_protocol,
            &path.child("appProtocol"),
        ));
    }
    errors
}

fn client_ip_affinity_config(config: Option<&Value>, path: &Path) -> ErrorList {
    const WHEN: &str = "when session affinity type is ClientIP";
    let Some(config) = config else {
        return Error::required(path, WHEN).into();
    };
    let path = path.child("clientIP");
    let Some(client_ip) = access::field(config, "clientIP") else {
        return Error::required(&path, WHEN).into();
    };
    let path = path.child("timeoutSeconds");
    let Some(timeout) = access::int(client_ip, "timeoutSeconds") else {
        return Error::required(&path, WHEN).into();
    };
    if timeout <= 0 || timeout > MAX_CLIENT_IP_AFFINITY_SECONDS {
        return Error::invalid(
            &path,
            timeout,
            format!("must be greater than 0 and less than {MAX_CLIENT_IP_AFFINITY_SECONDS}"),
        )
        .into();
    }
    ErrorList::new()
}

fn load_balancer_class(service: &Value, old: Option<&Value>) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("spec").child("loadBalancerClass");
    fn class(service: &Value) -> Option<&str> {
        access::opt_string(spec(service), "loadBalancerClass")
    }
    let balancer = kind(service) == LOAD_BALANCER;
    if let Some(old) = old
        && kind(old) == LOAD_BALANCER
        && balancer
        && class(old) != class(service)
    {
        errors.push(Error::invalid(
            &path,
            json(spec(service).get("loadBalancerClass")),
            "may not change once set",
        ));
    }
    match class(service) {
        Some(class) if balancer => errors.append(apimachinery::qualified_name(class, &path)),
        Some(_) => errors.push(Error::forbidden(
            &path,
            "may only be used when `type` is 'LoadBalancer'",
        )),
        None => {}
    }
    errors
}

fn external_traffic_policy(service: &Value) -> ErrorList {
    const POLICIES: [&str; 2] = ["Cluster", "Local"];
    let mut errors = ErrorList::new();
    let path = Path::new("spec");
    let policy = access::string(spec(service), "externalTrafficPolicy");
    if !externally_accessible(service) {
        if !policy.is_empty() {
            errors.push(Error::invalid(
                &path.child("externalTrafficPolicy"),
                policy,
                "may only be set for externally-accessible services",
            ));
        }
    } else if policy.is_empty() {
        errors.push(Error::required(&path.child("externalTrafficPolicy"), ""));
    } else if !POLICIES.contains(&policy) {
        errors.push(Error::not_supported(
            &path.child("externalTrafficPolicy"),
            policy,
            &POLICIES,
        ));
    }

    // A missing health check port is no error here: it is allocated with the write.
    let port = health_check_node_port(service);
    let path = path.child("healthCheckNodePort");
    if !needs_health_check(service) {
        if port != 0 {
            errors.push(Error::invalid(
                &path,
                port,
                "may only be set when `type` is 'LoadBalancer' and `externalTrafficPolicy` is \
                 'Local'",
            ));
        }
    } else if port != 0 {
        for message in is_valid_port_num(port) {
            errors.push(Error::invalid(&path, port, message));
        }
    }
    errors
}

fn internal_traffic_policy(service: &Value) -> ErrorList {
    const POLICIES: [&str; 2] = ["Cluster", "Local"];
    let path = Path::new("spec").child("internalTrafficPolicy");
    match access::opt_string(spec(service), "internalTrafficPolicy") {
        None if matches!(kind(service), NODE_PORT | LOAD_BALANCER | CLUSTER_IP) => {
            Error::required(&path, "").into()
        }
        Some(policy) if !POLICIES.contains(&policy) => {
            Error::not_supported(&path, policy, &POLICIES).into()
        }
        _ => ErrorList::new(),
    }
}

fn traffic_distribution(service: &Value) -> ErrorList {
    const SUPPORTED: [&str; 3] = ["PreferClose", "PreferSameZone", "PreferSameNode"];
    match access::opt_string(spec(service), "trafficDistribution") {
        Some(value) if !SUPPORTED.contains(&value) => Error::not_supported(
            &Path::new("spec").child("trafficDistribution"),
            value,
            &SUPPORTED,
        )
        .into(),
        _ => ErrorList::new(),
    }
}

/// A duplicate whose value is shown as upstream shows the port it compares.
fn duplicate_port(path: &Path, protocol: &str, port: i64) -> Error {
    let protocol = Value::from(protocol);
    Error {
        error_type: ErrorType::Duplicate,
        field: path.as_str().to_owned(),
        bad_value: BadValue::Omitted,
        detail: format!(
            "{{\"Name\":\"\",\"Protocol\":{protocol},\"AppProtocol\":null,\"Port\":{port},\
             \"TargetPort\":0,\"NodePort\":0}}"
        ),
    }
}

fn source_ranges(service: &Value, old: Option<&Value>) -> ErrorList {
    const ONLY_BALANCER: &str = "may only be used when `type` is 'LoadBalancer'";
    let mut errors = ErrorList::new();
    let ranges: Vec<&str> = access::strings(spec(service), "loadBalancerSourceRanges").collect();
    fn annotation(service: &Value) -> Option<&str> {
        service
            .pointer("/metadata/annotations")
            .and_then(|annotations| access::opt_string(annotations, SOURCE_RANGES))
    }
    if !ranges.is_empty() {
        let path = Path::new("spec").child("LoadBalancerSourceRanges");
        if kind(service) != LOAD_BALANCER {
            errors.push(Error::forbidden(&path, ONLY_BALANCER));
        }
        let existing: Vec<&str> = old
            .map(|old| {
                access::strings(spec(old), "loadBalancerSourceRanges")
                    .map(str::trim)
                    .collect()
            })
            .unwrap_or_default();
        for (i, range) in ranges.iter().enumerate() {
            errors.append(legacy_cidr(&path.index(i), range.trim(), true, &existing));
        }
    } else if let Some(value) = annotation(service) {
        let path = Path::new("metadata")
            .child("annotations")
            .key(SOURCE_RANGES);
        if kind(service) != LOAD_BALANCER {
            errors.push(Error::forbidden(&path, ONLY_BALANCER));
        }
        if old.and_then(annotation) != Some(value) && !value.trim().is_empty() {
            for range in value.trim().split(',') {
                errors.append(legacy_cidr(&path, range.trim(), true, &[]));
            }
        }
    }
    errors
}

fn service(service: &Value, old: Option<&Value>) -> ErrorList {
    let mut errors = ErrorList::new();
    let annotations = service.pointer("/metadata/annotations");
    let annotation = |key: &str| annotations.and_then(|a| access::opt_string(a, key));
    if let (Some(mode), Some(hints)) = (annotation(TOPOLOGY_MODE), annotation(TOPOLOGY_HINTS))
        && mode != hints
    {
        errors.push(Error::invalid(
            &Path::new("metadata")
                .child("annotations")
                .key(TOPOLOGY_MODE),
            mode,
            format!("must match annotations[{TOPOLOGY_HINTS}] when both are specified"),
        ));
    }

    let spec_path = Path::new("spec");
    let spec = spec(service);
    let kind = kind(service);
    let ports = access::list(spec, "ports");
    let headless = is_headless(service);
    let ips = cluster_ips(service);
    if ports.is_empty() && !headless && kind != EXTERNAL_NAME {
        errors.push(Error::required(&spec_path.child("ports"), ""));
    }
    match kind {
        LOAD_BALANCER | NODE_PORT if headless => errors.push(Error::invalid(
            &spec_path.child("clusterIPs").index(0),
            HEADLESS,
            format!("may not be set to 'None' for {kind} services"),
        )),
        EXTERNAL_NAME => {
            const NOT_FOR_EXTERNAL_NAME: &str = "may not be set for ExternalName services";
            if !ips.is_empty() {
                errors.push(Error::forbidden(
                    &spec_path.child("clusterIPs"),
                    NOT_FOR_EXTERNAL_NAME,
                ));
            }
            if !access::list(spec, "ipFamilies").is_empty() {
                errors.push(Error::forbidden(
                    &spec_path.child("ipFamilies"),
                    NOT_FOR_EXTERNAL_NAME,
                ));
            }
            if access::field(spec, "ipFamilyPolicy").is_some() {
                errors.push(Error::forbidden(
                    &spec_path.child("ipFamilyPolicy"),
                    NOT_FOR_EXTERNAL_NAME,
                ));
            }
            let name = access::string(spec, "externalName");
            let cname = name.strip_suffix('.').unwrap_or(name);
            if cname.is_empty() {
                errors.push(Error::required(&spec_path.child("externalName"), ""));
            } else {
                errors.append(apimachinery::dns1123_subdomain(
                    cname,
                    &spec_path.child("externalName"),
                ));
            }
        }
        _ => {}
    }

    let ports_path = spec_path.child("ports");
    let mut names = BTreeSet::new();
    for (i, port) in ports.iter().enumerate() {
        errors.append(service_port(
            port,
            ports.len() > 1,
            &mut names,
            &ports_path.index(i),
        ));
    }

    if access::field(spec, "selector").is_some() {
        errors.append(apimachinery::labels(
            access::string_map(spec, "selector"),
            &spec_path.child("selector"),
        ));
    }

    const AFFINITIES: [&str; 2] = ["ClientIP", "None"];
    let affinity = access::string(spec, "sessionAffinity");
    let config = access::field(spec, "sessionAffinityConfig");
    if affinity.is_empty() {
        errors.push(Error::required(&spec_path.child("sessionAffinity"), ""));
    } else if !AFFINITIES.contains(&affinity) {
        errors.push(Error::not_supported(
            &spec_path.child("sessionAffinity"),
            affinity,
            &AFFINITIES,
        ));
    }
    if affinity == "ClientIP" {
        errors.append(client_ip_affinity_config(
            config,
            &spec_path.child("sessionAffinityConfig"),
        ));
    } else if affinity == "None" && config.is_some() {
        errors.push(Error::forbidden(
            &spec_path.child("sessionAffinityConfig"),
            "must not be set when session affinity is None",
        ));
    }

    errors.append(cluster_ips_related_fields(service, old));

    let existing: Vec<&str> = old
        .map(|old| access::strings(super::spec(old), "externalIPs").collect())
        .unwrap_or_default();
    for (i, ip) in access::strings(spec, "externalIPs").enumerate() {
        let path = spec_path.child("externalIPs").index(i);
        let found = legacy_ip(&path, ip, true, &existing);
        if found.is_empty() {
            errors.append(endpoint_ip(ip, &path));
        } else {
            errors.append(found);
        }
    }

    const TYPES: [&str; 4] = [CLUSTER_IP, EXTERNAL_NAME, LOAD_BALANCER, NODE_PORT];
    if kind.is_empty() {
        errors.push(Error::required(&spec_path.child("type"), ""));
    } else if !TYPES.contains(&kind) {
        errors.push(Error::not_supported(&spec_path.child("type"), kind, &TYPES));
    }

    let node_port = |port: &Value| access::int(port, "nodePort").unwrap_or(0);
    let protocol = |port: &Value| access::string(port, "protocol").to_owned();
    if kind == CLUSTER_IP {
        for (i, port) in ports.iter().enumerate() {
            if node_port(port) != 0 {
                errors.push(Error::forbidden(
                    &ports_path.index(i).child("nodePort"),
                    "may not be used when `type` is 'ClusterIP'",
                ));
            }
        }
    }
    let mut node_ports = BTreeSet::new();
    for (i, port) in ports.iter().enumerate() {
        let number = node_port(port);
        if number != 0 && !node_ports.insert((protocol(port), number)) {
            errors.push(Error::duplicate(
                &ports_path.index(i).child("nodePort"),
                number,
            ));
        }
    }
    let mut numbers = BTreeSet::new();
    for (i, port) in ports.iter().enumerate() {
        let number = access::int(port, "port").unwrap_or(0);
        if !numbers.insert((protocol(port), number)) {
            errors.push(duplicate_port(
                &ports_path.index(i),
                &protocol(port),
                number,
            ));
        }
    }

    errors.append(source_ranges(service, old));

    let allocate = access::field(spec, "allocateLoadBalancerNodePorts");
    if allocate.is_some() && kind != LOAD_BALANCER {
        errors.push(Error::forbidden(
            &spec_path.child("allocateLoadBalancerNodePorts"),
            "may only be used when `type` is 'LoadBalancer'",
        ));
    }
    if allocate.is_none() && kind == LOAD_BALANCER {
        errors.push(Error::required(
            &Path::new("allocateLoadBalancerNodePorts"),
            "",
        ));
    }

    errors.append(load_balancer_class(service, None));
    errors.append(external_traffic_policy(service));
    errors.append(internal_traffic_policy(service));
    errors.append(traffic_distribution(service));
    errors
}

pub(super) fn validate_create(object: &Value) -> ErrorList {
    service(object, None)
}

fn upgrade_downgrade_cluster_ips(new: &Value, old: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    if kind(new) == EXTERNAL_NAME || kind(old) == EXTERNAL_NAME {
        return errors;
    }
    if is_headless(old) && is_headless(new) {
        return errors;
    }
    let path = Path::new("spec").child("clusterIPs");
    let (old_ips, new_ips) = (cluster_ips(old), cluster_ips(new));
    let changed = |errors: &mut ErrorList, i: usize| {
        errors.push(Error::invalid(
            &path.index(i),
            list_value(&new_ips),
            "may not change once set",
        ));
    };
    if old_ips.len() == new_ips.len() {
        for (i, (old, new)) in old_ips.iter().zip(&new_ips).enumerate() {
            if old != new {
                changed(&mut errors, i);
            }
        }
    } else if old_ips.len() > new_ips.len() {
        if new_ips.is_empty() {
            errors.push(Error::invalid(
                &path.index(0),
                list_value(&new_ips),
                "primary clusterIP can not be unset",
            ));
        } else if new_ips[0] != old_ips[0] {
            changed(&mut errors, 0);
        }
        let policy = spec(new).get("ipFamilyPolicy");
        if new_ips.len() == 1 && policy.and_then(Value::as_str) != Some("SingleStack") {
            errors.push(Error::invalid(
                &Path::new("spec").child("ipFamilyPolicy"),
                json(policy),
                "must be set to 'SingleStack' when releasing the secondary clusterIP",
            ));
        }
    } else if !old_ips.is_empty() && new_ips[0] != old_ips[0] {
        changed(&mut errors, 0);
    }
    errors
}

fn upgrade_downgrade_ip_families(new: &Value, old: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    if kind(new) == EXTERNAL_NAME || kind(old) == EXTERNAL_NAME {
        return errors;
    }
    if is_headless(new) != is_headless(old) || is_headless(new) {
        return errors;
    }
    let families = |service: &Value| -> Vec<String> {
        access::strings(spec(service), "ipFamilies")
            .map(str::to_owned)
            .collect()
    };
    let (old_families, new_families) = (families(old), families(new));
    let new_ips = cluster_ips(new);
    let path = Path::new("spec").child("ipFamilies").index(0);
    let borrowed: Vec<&str> = new_families.iter().map(String::as_str).collect();
    if old_families.len() == new_families.len() {
        for (old, new) in old_families.iter().zip(&new_families) {
            if old != new {
                errors.push(Error::invalid(
                    &path,
                    list_value(&borrowed),
                    "may not change once set",
                ));
            }
        }
    } else if old_families.len() > new_families.len() {
        if new_ips.is_empty() {
            errors.push(Error::invalid(
                &path,
                list_value(&borrowed),
                "primary ipFamily can not be unset",
            ));
        }
        if !new_families.is_empty() && new_families[0] != old_families[0] {
            errors.push(Error::invalid(
                &path,
                list_value(&new_ips),
                "may not change once set",
            ));
        }
        let policy = spec(new).get("ipFamilyPolicy");
        if new_families.len() == 1 && policy.and_then(Value::as_str) != Some("SingleStack") {
            errors.push(Error::invalid(
                &Path::new("spec").child("ipFamilyPolicy"),
                json(policy),
                "must be set to 'SingleStack' when releasing the secondary ipFamily",
            ));
        }
    } else if !old_families.is_empty() && new_families[0] != old_families[0] {
        errors.push(Error::invalid(
            &path,
            list_value(&new_ips),
            "may not change once set",
        ));
    }
    errors
}

pub(super) fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let mut errors = upgrade_downgrade_cluster_ips(object, old);
    errors.append(upgrade_downgrade_ip_families(object, old));
    errors.append(load_balancer_class(object, Some(old)));
    if needs_health_check(old)
        && needs_health_check(object)
        && health_check_node_port(old) != health_check_node_port(object)
    {
        errors.push(Error::forbidden(
            &Path::new("spec").child("healthCheckNodePort"),
            "field is immutable",
        ));
    }
    errors.append(service(object, Some(old)));
    errors
}

fn ingress(object: &Value) -> &[Value] {
    object
        .pointer("/status/loadBalancer/ingress")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub(super) fn validate_status_update(object: &Value, old: &Value) -> ErrorList {
    const IP_MODES: [&str; 2] = ["Proxy", "VIP"];
    let mut errors = ErrorList::new();
    let path = Path::new("status").child("loadBalancer").child("ingress");
    let entries = ingress(object);
    if kind(object) != LOAD_BALANCER && !entries.is_empty() {
        errors.push(Error::forbidden(
            &path,
            "may only be used when `spec.type` is 'LoadBalancer'",
        ));
        return errors;
    }
    let existing: Vec<&str> = ingress(old)
        .iter()
        .map(|entry| access::string(entry, "ip"))
        .filter(|ip| !ip.is_empty())
        .collect();
    for (i, entry) in entries.iter().enumerate() {
        let path = path.index(i);
        let ip = access::string(entry, "ip");
        if !ip.is_empty() {
            errors.append(legacy_ip(&path.child("ip"), ip, true, &existing));
        }
        match access::opt_string(entry, "ipMode") {
            None if !ip.is_empty() => errors.push(Error::required(
                &path.child("ipMode"),
                "must be specified when `ip` is set",
            )),
            None => {}
            Some(_) if ip.is_empty() => errors.push(Error::forbidden(
                &path.child("ipMode"),
                "may not be specified when `ip` is not set",
            )),
            Some(mode) if !IP_MODES.contains(&mode) => {
                errors.push(Error::not_supported(&path.child("ipMode"), mode, &IP_MODES));
            }
            Some(_) => {}
        }
        let hostname = access::string(entry, "hostname");
        if !hostname.is_empty() {
            errors.append(apimachinery::dns1123_subdomain(
                hostname,
                &path.child("hostname"),
            ));
            if parse_ip_sloppy(hostname).is_some() {
                errors.push(Error::invalid(
                    &path.child("hostname"),
                    hostname,
                    "must be a DNS name, not an IP address",
                ));
            }
        }
    }
    errors
}
