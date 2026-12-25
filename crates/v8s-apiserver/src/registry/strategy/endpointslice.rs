use std::net::IpAddr;

use v8s_api::meta::validation::{is_dns1123_label, is_dns1123_subdomain, is_label_value};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{self, default_to, remove, set};
use super::apimachinery::{self, IMMUTABLE, legacy_ip, parse_ip_sloppy};
use super::service::{PROTOCOLS, endpoint_ip};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};
use crate::registry::objectmeta::metadata;

pub struct EndpointSlice;

const ADDRESS_TYPES: [&str; 3] = ["FQDN", "IPv4", "IPv6"];
const MAX_TOPOLOGY_LABELS: usize = 16;
const MAX_PORTS: usize = 20000;
const MAX_ENDPOINTS: usize = 1000;
const MAX_ADDRESSES: usize = 100;
const MAX_HINTS: usize = 8;
const HOSTNAME_LABEL: &str = "kubernetes.io/hostname";
const ZONE_LABEL: &str = "topology.kubernetes.io/zone";

fn fully_qualified_domain_name(path: &Path, name: &str) -> ErrorList {
    if name.is_empty() {
        return Error::required(path, "").into();
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let found = is_dns1123_subdomain(name);
    if !found.is_empty() {
        return Error::invalid(path, name, found.join(",")).into();
    }
    if !name.contains('.') {
        return Error::invalid(
            path,
            name,
            "should be a domain with at least two segments separated by dots",
        )
        .into();
    }
    for label in name.split('.') {
        let found = is_dns1123_label(label);
        if !found.is_empty() {
            return Error::invalid(path, label, found.join(",")).into();
        }
    }
    ErrorList::new()
}

fn hints(hints: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for (key, check) in [
        ("forZones", is_label_value as fn(&str) -> Vec<String>),
        ("forNodes", is_dns1123_subdomain),
    ] {
        let path = path.child(key);
        let entries = access::list(hints, key);
        if entries.len() > MAX_HINTS {
            errors.push(Error::too_many(&path, entries.len(), MAX_HINTS));
            return errors;
        }
        let mut names: Vec<&str> = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            let path = path.index(i).child("name");
            let name = access::string(entry, "name");
            if names.contains(&name) {
                errors.push(Error::duplicate(&path, name));
            } else {
                names.push(name);
            }
            for message in check(name) {
                errors.push(Error::invalid(&path, name, message));
            }
        }
    }
    errors
}

fn endpoints(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("endpoints");
    let endpoints = access::list(object, "endpoints");
    if endpoints.len() > MAX_ENDPOINTS {
        errors.push(Error::too_many(&path, endpoints.len(), MAX_ENDPOINTS));
        return errors;
    }
    let address_type = access::string(object, "addressType");
    for (i, endpoint) in endpoints.iter().enumerate() {
        let path = path.index(i);
        let addresses_path = path.child("addresses");
        for (j, address) in access::strings(endpoint, "addresses").enumerate() {
            let path = addresses_path.index(j);
            let v6 = matches!(parse_ip_sloppy(address), Some(IpAddr::V6(_)));
            match address_type {
                "IPv4" | "IPv6" => {
                    let found = if address_type == "IPv4" {
                        legacy_ip(&path, address, true, &[])
                    } else {
                        apimachinery::ip(&path, address)
                    };
                    if !found.is_empty() {
                        errors.append(found);
                        continue;
                    }
                    if v6 != (address_type == "IPv6") {
                        errors.push(Error::invalid(
                            &addresses_path,
                            address,
                            format!("must be an {address_type} address"),
                        ));
                    }
                    errors.append(endpoint_ip(address, &path));
                }
                "FQDN" => errors.append(fully_qualified_domain_name(&path, address)),
                _ => {}
            }
        }
        if let Some(node) = access::opt_string(endpoint, "nodeName") {
            for message in is_dns1123_subdomain(node) {
                errors.push(Error::invalid(&path.child("nodeName"), node, message));
            }
        }
        let topology_path = path.child("deprecatedTopology");
        let topology = access::map(endpoint, "deprecatedTopology");
        if topology.len() > MAX_TOPOLOGY_LABELS {
            errors.push(Error::too_many(
                &topology_path,
                topology.len(),
                MAX_TOPOLOGY_LABELS,
            ));
        }
        errors.append(apimachinery::labels(
            access::string_map(endpoint, "deprecatedTopology"),
            &topology_path,
        ));
        if topology.contains_key(ZONE_LABEL) {
            errors.push(Error::internal(
                &topology_path.key(ZONE_LABEL),
                "reserved key was not removed in conversion",
            ));
        }
        if let Some(hostname) = access::opt_string(endpoint, "hostname") {
            errors.append(apimachinery::dns1123_label(
                hostname,
                &path.child("hostname"),
            ));
        }
        if let Some(found) = access::field(endpoint, "hints") {
            errors.append(hints(found, &path.child("hints")));
        }
    }
    errors
}

fn ports(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("ports");
    let ports = access::list(object, "ports");
    if ports.len() > MAX_PORTS {
        errors.push(Error::too_many(&path, ports.len(), MAX_PORTS));
        return errors;
    }
    let mut names: Vec<&str> = Vec::new();
    for (i, port) in ports.iter().enumerate() {
        let path = path.index(i);
        let name = access::string(port, "name");
        if !name.is_empty() {
            errors.append(apimachinery::dns1123_label(name, &path.child("name")));
        }
        if names.contains(&name) {
            errors.push(Error::duplicate(&path.child("name"), name));
        } else {
            names.push(name);
        }
        match access::opt_string(port, "protocol") {
            None => errors.push(Error::required(&path.child("protocol"), "")),
            Some(protocol) if !PROTOCOLS.contains(&protocol) => errors.push(Error::not_supported(
                &path.child("protocol"),
                protocol,
                &PROTOCOLS,
            )),
            Some(_) => {}
        }
        if let Some(app_protocol) = access::opt_string(port, "appProtocol") {
            errors.append(apimachinery::qualified_name(
                app_protocol,
                &path.child("appProtocol"),
            ));
        }
    }
    errors
}

/// The rules upstream keeps next to the type: the address type, and how many addresses an
/// endpoint has. Values an update does not touch are not checked again.
fn declared(object: &Value, old: Option<&Value>) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("addressType");
    let address_type = access::string(object, "addressType");
    match old {
        Some(old) if access::string(old, "addressType") == address_type => {}
        Some(_) => errors.push(Error::invalid(
            &path,
            BadValue::Json(Value::Null),
            IMMUTABLE,
        )),
        None if address_type.is_empty() => errors.push(Error::required(&path, "")),
        None if !ADDRESS_TYPES.contains(&address_type) => {
            errors.push(Error::not_supported(&path, address_type, &ADDRESS_TYPES));
        }
        None => {}
    }
    if old.is_some_and(|old| old.get("endpoints") == object.get("endpoints")) {
        return errors;
    }
    let old_endpoints = old
        .map(|old| access::list(old, "endpoints"))
        .unwrap_or_default();
    for (i, endpoint) in access::list(object, "endpoints").iter().enumerate() {
        let addresses = access::list(endpoint, "addresses");
        let unchanged = old_endpoints
            .get(i)
            .is_some_and(|old| access::list(old, "addresses") == addresses);
        if unchanged {
            continue;
        }
        let path = Path::new("endpoints").index(i).child("addresses");
        if addresses.len() > MAX_ADDRESSES {
            errors.push(Error::too_many(&path, addresses.len(), MAX_ADDRESSES));
        } else if addresses.is_empty() {
            errors.push(Error::required(&path, ""));
        }
    }
    errors
}

fn validate(object: &Value, old: Option<&Value>) -> ErrorList {
    let mut errors = ports(object);
    // Endpoints an older server accepted stay acceptable as long as they are not touched.
    if old.is_none_or(|old| old.get("endpoints") != object.get("endpoints")) {
        errors.append(endpoints(object));
    }
    errors.append(declared(object, old));
    errors
}

fn summary(items: &[String]) -> String {
    const MAX: usize = 3;
    let shown = items
        .iter()
        .take(MAX)
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    if items.len() > MAX {
        format!("{shown} + {} more...", items.len() - MAX)
    } else if shown.is_empty() {
        "<unset>".to_owned()
    } else {
        shown
    }
}

/// Topology is not part of this version: the node name it used to carry moves to
/// `nodeName` when the stored endpoints already named that node.
fn drop_topology(object: &mut Value, old: Option<&Value>) {
    if old.is_some_and(|old| old.get("endpoints") == object.get("endpoints")) {
        return;
    }
    let previous: Vec<String> = old
        .map(|old| access::list(old, "endpoints"))
        .unwrap_or_default()
        .iter()
        .map(|endpoint| {
            access::string(
                access::field(endpoint, "deprecatedTopology").unwrap_or(&Value::Null),
                HOSTNAME_LABEL,
            )
            .to_owned()
        })
        .filter(|name| !name.is_empty())
        .collect();
    for endpoint in access::list_mut(object, "endpoints") {
        let node = endpoint
            .get("deprecatedTopology")
            .and_then(|topology| access::opt_string(topology, HOSTNAME_LABEL))
            .map(str::to_owned);
        if let Some(node) = node
            && access::field(endpoint, "nodeName").is_none()
            && previous.contains(&node)
            && is_dns1123_subdomain(&node).is_empty()
        {
            set(endpoint, "nodeName", node);
        }
        remove(endpoint, "deprecatedTopology");
    }
}

impl Strategy for EndpointSlice {
    /// Set here: the generation also follows the labels.
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 5] = [
            NAME_COLUMN,
            Column::new(
                "AddressType",
                "string",
                "addressType specifies the type of address carried by this EndpointSlice. All \
                 addresses in this slice must be the same type. This field is immutable after \
                 creation. The following address types are currently supported: * IPv4: \
                 Represents an IPv4 Address. * IPv6: Represents an IPv6 Address. * FQDN: \
                 Represents a Fully Qualified Domain Name. (Deprecated) The EndpointSlice \
                 controller only generates, and kube-proxy only processes, slices of \
                 addressType \"IPv4\" and \"IPv6\". No semantics are defined for the \"FQDN\" \
                 type.",
            ),
            Column::new(
                "Ports",
                "string",
                "ports specifies the list of network ports exposed by each endpoint in this \
                 slice. Each port must have a unique name. Each slice may include a maximum of \
                 100 ports. Services always have at least 1 port, so EndpointSlices generated \
                 by the EndpointSlice controller will likewise always have at least 1 port. \
                 EndpointSlices used for other purposes may have an empty ports list.",
            ),
            Column::new(
                "Endpoints",
                "string",
                "endpoints is a list of unique endpoints in this slice. Each slice may include \
                 a maximum of 1000 endpoints.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let ports: Vec<String> = access::list(object, "ports")
            .iter()
            .map(
                |port| match (access::int(port, "port"), access::opt_string(port, "name")) {
                    (Some(number), _) => number.to_string(),
                    (None, Some(name)) => name.to_owned(),
                    (None, None) => "*".to_owned(),
                },
            )
            .collect();
        let addresses: Vec<String> = access::list(object, "endpoints")
            .iter()
            .flat_map(|endpoint| access::strings(endpoint, "addresses"))
            .map(str::to_owned)
            .collect();
        vec![
            access::string(object, "addressType").into(),
            summary(&ports).into(),
            summary(&addresses).into(),
        ]
    }

    fn begin(
        &self,
        _ctx: &Context<'_>,
        object: &mut Value,
        _old: Option<&Value>,
    ) -> Result<(), v8s_api::status::Status> {
        for port in access::list_mut(object, "ports") {
            if port.get("name").is_none_or(Value::is_null) {
                set(port, "name", "");
            }
            default_to(port, "protocol", "TCP");
        }
        Ok(())
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        drop_topology(object, None);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        let body = |object: &Value| {
            let mut body = object.clone();
            remove(&mut body, "metadata");
            body
        };
        let labels = |object: &Value| {
            metadata(object)
                .get("labels")
                .filter(|l| !l.is_null() && l.as_object().is_none_or(|m| !m.is_empty()))
                .cloned()
        };
        if body(object) != body(old) || labels(object) != labels(old) {
            let generation = metadata(old)
                .get("generation")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if let Some(metadata) = access::child_mut(object, "metadata") {
                set(metadata, "generation", generation + 1);
            }
        }
        drop_topology(object, Some(old));
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, None)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate(object, Some(old))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn bodies(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn slice(address_type: &str, ports: Value, endpoints: Value) -> Value {
        let mut object = json!({
            "metadata": {"name": "hello", "namespace": "world"},
            "addressType": address_type,
        });
        object["ports"] = ports;
        object["endpoints"] = endpoints;
        object
    }

    fn http() -> Value {
        json!([{"name": "http", "protocol": "TCP"}])
    }

    fn addresses(list: &[&str]) -> Value {
        json!([{"addresses": list, "hostname": "valid-123"}])
    }

    #[test]
    fn accepts_what_upstream_accepts() {
        let cases = [
            slice("IPv4", http(), addresses(&["10.1.2.3"])),
            slice("IPv6", http(), addresses(&["a00:100::4"])),
            slice(
                "FQDN",
                http(),
                addresses(&["foo.example.com", "example.com", "example.com."]),
            ),
            slice(
                "FQDN",
                json!([{"name": "", "protocol": "TCP"}]),
                addresses(&["hyphens-are-good.example.com"]),
            ),
            slice(
                "IPv4",
                json!([{"name": "tcp", "protocol": "TCP"}, {"name": "udp", "protocol": "UDP"}, {"name": "sctp", "protocol": "SCTP"}]),
                addresses(&["10.1.2.3"]),
            ),
            slice(
                "IPv4",
                json!([{"name": "one", "protocol": "TCP", "appProtocol": "HTTP"}, {"name": "two", "protocol": "TCP", "appProtocol": "https"}, {"name": "three", "protocol": "TCP", "appProtocol": "example.com/custom-protocol"}]),
                addresses(&["10.1.2.3"]),
            ),
            slice("IPv4", json!([]), addresses(&["10.1.2.3"])),
            slice(
                "IPv4",
                http(),
                json!([{"addresses": ["10.1.2.3"], "nodeName": "node1", "zone": "zone1", "hints": {"forZones": [{"name": "zone-a"}], "forNodes": [{"name": "node-1"}]}}]),
            ),
            slice(
                "IPv4",
                http(),
                json!([{"addresses": (0..100).map(|i| format!("10.1.2.{}", i + 1)).collect::<Vec<_>>()}]),
            ),
        ];
        for case in cases {
            let errors = validate(&case, None);
            assert!(errors.is_empty(), "{case}: {:?}", bodies(&errors));
        }
    }

    #[test]
    fn mapped_addresses_are_judged_as_the_addresses_they_reach() {
        for address in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
        ] {
            let object = slice("IPv6", json!([]), addresses(&[address]));
            let errors = validate(&object, None);
            assert!(!errors.is_empty(), "{address}");
        }
        let object = slice("IPv6", json!([]), addresses(&["fd00::1"]));
        assert!(validate(&object, None).is_empty());
    }

    #[test]
    fn reports_what_upstream_reports() {
        let cases: Vec<(Value, usize)> = vec![
            (
                slice(
                    "IPv4",
                    json!([{"name": "", "protocol": "TCP"}, {"name": "", "protocol": "TCP"}]),
                    addresses(&["10.1.2.3"]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    json!([{"name": "aCapital", "protocol": "TCP"}]),
                    addresses(&["10.1.2.3"]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    json!([{"name": "almost_valid", "protocol": "TCP"}]),
                    addresses(&["10.1.2.3"]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    json!([{"name": "http", "protocol": "foo"}]),
                    addresses(&["10.1.2.3"]),
                ),
                1,
            ),
            (
                slice("IPv4", json!([{"name": "http"}]), addresses(&["10.1.2.3"])),
                1,
            ),
            (
                slice(
                    "IPv4",
                    json!([{"name": "http", "protocol": "TCP", "appProtocol": "--"}]),
                    addresses(&["10.1.2.3"]),
                ),
                1,
            ),
            (slice("IPv4", http(), json!([{"addresses": []}])), 1),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": (0..101).map(|i| format!("10.1.2.{}", i + 1)).collect::<Vec<_>>()}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "hostname": "--INVALID"}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "nodeName": "INVALID foo"}]),
                ),
                1,
            ),
            (slice("", http(), addresses(&["10.1.2.3"])), 1),
            (slice("other", http(), addresses(&["10.1.2.3"])), 1),
            (
                slice("IPv4", http(), addresses(&["10.1.2.3", "a00:100::4"])),
                1,
            ),
            (slice("IPv4", http(), addresses(&["10.1.2"])), 1),
            (slice("IPv4", http(), addresses(&["127.0.0.1"])), 1),
            (slice("IPv4", http(), addresses(&["169.254.169.254"])), 1),
            (
                slice("IPv6", http(), addresses(&["a00:100::4", "10.1.2.3"])),
                1,
            ),
            (
                slice("IPv6", http(), addresses(&["fe80::9656:d028:8652:66b6"])),
                1,
            ),
            (slice("IPv6", http(), addresses(&["ff02::1"])), 1),
            (slice("IPv6", http(), addresses(&["2001:db8:0:0::1"])), 1),
            (
                slice(
                    "FQDN",
                    http(),
                    addresses(&[
                        "foo.*",
                        "FOO.example.com",
                        "underscores_are_bad.example.com",
                        "*.example.com",
                    ]),
                ),
                4,
            ),
            (slice("FQDN", http(), addresses(&["example"])), 1),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "hints": {"forZones": [{"name": "inv@lid"}]}}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "hints": {"forZones": [{"name": "zone-a"}, {"name": "zone-a"}]}}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "hints": {"forZones": (0..9).map(|i| json!({"name": format!("zone-{i}")})).collect::<Vec<_>>()}}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "hints": {"forNodes": [{"name": "node-1"}, {"name": "node-1"}]}}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "deprecatedTopology": {"--INVALID": "example.com"}}]),
                ),
                1,
            ),
            (
                slice(
                    "IPv4",
                    http(),
                    json!([{"addresses": ["10.1.2.3"], "deprecatedTopology": {"topology.kubernetes.io/zone": "zone1"}}]),
                ),
                1,
            ),
        ];
        for (case, expected) in cases {
            let errors = validate(&case, None);
            assert_eq!(errors.len(), expected, "{case}: {:?}", bodies(&errors));
        }
        let wrong_family = slice("IPv4", http(), addresses(&["a00:100::4"]));
        assert_eq!(
            bodies(&validate(&wrong_family, None)),
            ["endpoints[0].addresses: Invalid value: \"a00:100::4\": must be an IPv4 address"]
        );
        let too_many: Vec<Value> = (0..1001)
            .map(|_| json!({"addresses": ["10.1.2.3"]}))
            .collect();
        assert_eq!(
            bodies(&validate(&slice("IPv4", http(), too_many.into()), None)),
            ["endpoints: Too many: 1001: must have at most 1000 items"]
        );
    }

    #[test]
    fn updates_keep_the_address_type_and_tolerate_what_is_stored() {
        let old = slice("IPv4", http(), addresses(&["127.0.0.1"]));
        assert!(validate(&old, Some(&old)).is_empty());
        let changed = slice("IPv6", http(), addresses(&["127.0.0.1"]));
        assert_eq!(
            bodies(&validate(&changed, Some(&old))),
            ["addressType: Invalid value: null: field is immutable"]
        );
        let touched = slice("IPv4", http(), addresses(&["127.0.0.2"]));
        assert_eq!(validate(&touched, Some(&old)).len(), 1);
    }

    #[test]
    fn topology_becomes_the_node_name_only_when_stored_endpoints_named_the_node() {
        let with_topology = |node: &str| {
            slice(
                "IPv4",
                http(),
                json!([{"addresses": ["10.1.2.3"], "deprecatedTopology": {HOSTNAME_LABEL: node}}]),
            )
        };
        let mut created = with_topology("node-1");
        drop_topology(&mut created, None);
        assert_eq!(created["endpoints"][0], json!({"addresses": ["10.1.2.3"]}));

        let old = with_topology("node-1");
        let mut updated = slice(
            "IPv4",
            http(),
            json!([{"addresses": ["10.1.2.4"], "deprecatedTopology": {HOSTNAME_LABEL: "node-1"}}]),
        );
        drop_topology(&mut updated, Some(&old));
        assert_eq!(
            updated["endpoints"][0],
            json!({"addresses": ["10.1.2.4"], "nodeName": "node-1"})
        );
    }

    #[test]
    fn the_table_shows_ports_and_addresses() {
        let object = slice(
            "IPv4",
            json!([{"name": "http", "port": 80}, {"name": "named"}, {}]),
            json!([{"addresses": ["10.0.0.1", "10.0.0.2"]}, {"addresses": ["10.0.0.3", "10.0.0.4"]}]),
        );
        assert_eq!(
            EndpointSlice.cells(&object),
            [
                json!("IPv4"),
                json!("80,named,*"),
                json!("10.0.0.1,10.0.0.2,10.0.0.3 + 1 more...")
            ]
        );
    }

    #[tokio::test]
    async fn a_port_without_name_and_protocol_is_stored_with_both() {
        use v8s_api::ident::{GroupVersionResource, ResourceScope};

        use crate::registry::{Registry, WriteOptions, system_user};

        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let (user, options) = (system_user("test"), WriteOptions::default());
        let slices = GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices");
        let scope = ResourceScope::namespaced(slices, "default");
        let mut body = json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {"name": "hand-written"},
            "addressType": "IPv4",
            "ports": [{"port": 80}],
            "endpoints": [{"addresses": ["10.0.0.1"]}],
        });
        let stored = |object: &[u8]| serde_json::from_slice::<Value>(object).unwrap();
        let defaulted = |port: i64| json!([{"name": "", "protocol": "TCP", "port": port}]);

        let written = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        assert_eq!(stored(&written.object)["ports"], defaulted(80));
        let target = scope.object("hand-written");
        assert_eq!(
            stored(&registry.get(&target).unwrap())["ports"],
            defaulted(80)
        );

        body["ports"] = json!([{"port": 8080}]);
        let written = registry
            .update(&user, &target, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        assert_eq!(stored(&written.object)["ports"], defaulted(8080));
        assert_eq!(
            stored(&registry.get(&target).unwrap())["ports"],
            defaulted(8080)
        );
    }
}
