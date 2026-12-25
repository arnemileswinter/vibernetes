use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{self, default_to};
use super::apimachinery::{self, is_valid_port_num, legacy_ip};
use super::service::{PROTOCOLS, endpoint_ip};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct Endpoints;

fn address(address: &Value, path: &Path) -> ErrorList {
    let ip = access::string(address, "ip");
    let mut errors = legacy_ip(&path.child("ip"), ip, true, &[]);
    let hostname = access::string(address, "hostname");
    if !hostname.is_empty() {
        errors.append(apimachinery::dns1123_label(
            hostname,
            &path.child("hostname"),
        ));
    }
    if let Some(node) = access::opt_string(address, "nodeName") {
        for message in is_dns1123_subdomain(node) {
            errors.push(Error::invalid(&path.child("nodeName"), node, message));
        }
    }
    errors.append(endpoint_ip(ip, &path.child("ip")));
    errors
}

fn port(port: &Value, require_name: bool, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let name = access::string(port, "name");
    if require_name && name.is_empty() {
        errors.push(Error::required(&path.child("name"), ""));
    } else if !name.is_empty() {
        errors.append(apimachinery::dns1123_label(name, &path.child("name")));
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
    if let Some(app_protocol) = access::opt_string(port, "appProtocol") {
        errors.append(apimachinery::qualified_name(
            app_protocol,
            &path.child("appProtocol"),
        ));
    }
    errors
}

fn subsets(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("subsets");
    for (i, subset) in access::list(object, "subsets").iter().enumerate() {
        let path = path.index(i);
        let ready = access::list(subset, "addresses");
        let not_ready = access::list(subset, "notReadyAddresses");
        if ready.is_empty() && not_ready.is_empty() {
            errors.push(Error::required(
                &path,
                "must specify `addresses` or `notReadyAddresses`",
            ));
        }
        for (key, addresses) in [("addresses", ready), ("notReadyAddresses", not_ready)] {
            for (j, entry) in addresses.iter().enumerate() {
                errors.append(address(entry, &path.child(key).index(j)));
            }
        }
        let ports = access::list(subset, "ports");
        for (j, entry) in ports.iter().enumerate() {
            errors.append(port(entry, ports.len() > 1, &path.child("ports").index(j)));
        }
    }
    errors
}

fn summary(object: &Value) -> String {
    const MAX: usize = 3;
    let subsets = access::list(object, "subsets");
    if subsets.is_empty() {
        return "<none>".to_owned();
    }
    let mut list: Vec<String> = Vec::new();
    let mut count = 0;
    for subset in subsets {
        let addresses = access::list(subset, "addresses");
        let ports = access::list(subset, "ports");
        if ports.is_empty() {
            count += addresses.len();
            for address in addresses.iter().take(MAX - list.len().min(MAX)) {
                list.push(access::string(address, "ip").to_owned());
            }
            continue;
        }
        for port in ports {
            count += addresses.len();
            let number = access::int(port, "port").unwrap_or(0);
            for address in addresses.iter().take(MAX - list.len().min(MAX)) {
                let ip = access::string(address, "ip");
                list.push(if ip.contains(':') {
                    format!("[{ip}]:{number}")
                } else {
                    format!("{ip}:{number}")
                });
            }
        }
    }
    let joined = list.join(",");
    if count > MAX {
        format!("{joined} + {} more...", count - MAX)
    } else {
        joined
    }
}

impl Strategy for Endpoints {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Endpoints",
                "string",
                "The set of all endpoints is the union of all subsets. Addresses are placed \
                 into subsets according to the IPs they share. A single address with multiple \
                 ports, some of which are ready and some of which are not (because they come \
                 from different containers) will result in the address being displayed in \
                 different subsets for the different ports. No address will appear in both \
                 Addresses and NotReadyAddresses in the same subset. Sets of addresses and \
                 ports that comprise a service.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![summary(object).into()]
    }

    fn begin(
        &self,
        _ctx: &Context<'_>,
        object: &mut Value,
        _old: Option<&Value>,
    ) -> Result<(), v8s_api::status::Status> {
        for subset in access::list_mut(object, "subsets") {
            for port in access::list_mut(subset, "ports") {
                default_to(port, "protocol", "TCP");
            }
        }
        Ok(())
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        subsets(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        // Subsets an older server accepted stay acceptable as long as they are not touched.
        if object.get("subsets") == old.get("subsets") {
            return ErrorList::new();
        }
        subsets(object)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn bodies(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn with(subsets: Value) -> Value {
        let mut object = json!({"metadata": {"name": "mysvc", "namespace": "namespace"}});
        object["subsets"] = subsets;
        object
    }

    fn one(ip: &str) -> Value {
        json!([{"addresses": [{"ip": ip}], "ports": [{"name": "a", "port": 93, "protocol": "TCP"}]}])
    }

    #[test]
    fn accepts_what_upstream_accepts() {
        let cases = [
            json!([
                {"addresses": [{"ip": "10.10.1.1"}, {"ip": "10.10.2.2"}],
                 "ports": [{"name": "a", "port": 8675, "protocol": "TCP"}, {"name": "b", "port": 309, "protocol": "TCP"}]},
                {"addresses": [{"ip": "10.10.3.3"}],
                 "ports": [{"name": "a", "port": 93, "protocol": "TCP"}, {"name": "b", "port": 76, "protocol": "TCP"}]},
            ]),
            json!([{"addresses": [{"ip": "10.10.1.1"}, {"ip": "10.10.2.2"}],
                    "ports": [{"port": 8675, "protocol": "TCP"}]}]),
            json!([]),
            json!([{"addresses": [{"ip": "10.10.1.1"}], "ports": [{"port": 12345, "protocol": "SCTP"}]}]),
            json!([{"addresses": [{"ip": "10.10.1.1"}], "ports": [{"port": 12345, "protocol": "TCP", "appProtocol": "HTTP"}]}]),
            json!([{"addresses": [{"ip": "10.10.1.1"}]}]),
            json!([{"notReadyAddresses": [{"ip": "10.10.1.1", "hostname": "foo", "nodeName": "node-1"}]}]),
        ];
        for subsets in cases {
            let errors = super::subsets(&with(subsets.clone()));
            assert!(errors.is_empty(), "{subsets}: {:?}", bodies(&errors));
        }
    }

    #[test]
    fn reports_what_upstream_reports() {
        let port = |port: Value| json!([{"addresses": [{"ip": "10.10.1.1"}], "ports": [port]}]);
        let cases: Vec<(Value, &str)> = vec![
            (
                json!([{"ports": [{"name": "a", "port": 93, "protocol": "TCP"}]}]),
                "subsets[0]: Required value: must specify `addresses` or `notReadyAddresses`",
            ),
            (
                port(json!({"name": "a", "port": 66000, "protocol": "TCP"})),
                "subsets[0].ports[0].port: Invalid value: 66000: must be between 1 and 65535, \
                 inclusive",
            ),
            (
                port(json!({"name": "a", "port": 93, "protocol": "Protocol"})),
                "subsets[0].ports[0].protocol: Unsupported value: \"Protocol\": supported \
                 values: \"SCTP\", \"TCP\", \"UDP\"",
            ),
            (
                port(json!({"name": "a", "port": 93})),
                "subsets[0].ports[0].protocol: Required value",
            ),
            (
                one("127.0.0.1"),
                "subsets[0].addresses[0].ip: Invalid value: \"127.0.0.1\": may not be in the \
                 loopback range (127.0.0.0/8, ::1/128)",
            ),
            (
                one("169.254.169.254"),
                "subsets[0].addresses[0].ip: Invalid value: \"169.254.169.254\": may not be in \
                 the link-local range (169.254.0.0/16, fe80::/10)",
            ),
            (
                one("224.0.0.1"),
                "subsets[0].addresses[0].ip: Invalid value: \"224.0.0.1\": may not be in the \
                 link-local multicast range (224.0.0.0/24, ff02::/10)",
            ),
            (
                one("0.0.0.0"),
                "subsets[0].addresses[0].ip: Invalid value: \"0.0.0.0\": may not be unspecified \
                 (0.0.0.0)",
            ),
            (
                port(json!({"name": "-_-", "port": 93, "protocol": "TCP"})),
                "subsets[0].ports[0].name: Invalid value: \"-_-\": a lowercase RFC 1123 label \
                 must consist of lower case alphanumeric characters or '-', and must start and \
                 end with an alphanumeric character (e.g. 'my-name',  or '123-abc', regex used \
                 for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?')",
            ),
            (
                port(
                    json!({"name": "p", "port": 93, "protocol": "TCP", "appProtocol": "lots-of[invalid]-{chars}"}),
                ),
                "subsets[0].ports[0].appProtocol: Invalid value: \"lots-of[invalid]-{chars}\": \
                 name part must consist of alphanumeric characters, '-', '_' or '.', and must \
                 start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or \
                 '123-abc', regex used for validation is \
                 '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]')",
            ),
        ];
        for (subsets, expected) in cases {
            assert_eq!(bodies(&super::subsets(&with(subsets))), [expected]);
        }
        let bracketed = "[2001:0db8:85a3:0042:1000:8a2e:0370:7334]";
        let invalid = format!("subsets[0].addresses[0].ip: Invalid value: \"{bracketed}\"");
        assert_eq!(
            bodies(&super::subsets(&with(one(bracketed)))),
            [
                format!("{invalid}: must be a valid IP address, (e.g. 10.9.8.7 or 2001:db8::ffff)"),
                format!("{invalid}: must be a valid IP address"),
            ]
        );
        let unnamed = json!([{"addresses": [{"ip": "10.10.1.1"}],
            "ports": [{"port": 8675, "protocol": "TCP"}, {"name": "b", "port": 309, "protocol": "TCP"}]}]);
        assert_eq!(
            bodies(&super::subsets(&with(unnamed))),
            ["subsets[0].ports[0].name: Required value"]
        );
        let hostname =
            json!([{"addresses": [{"ip": "10.10.1.1", "hostname": "invalid.hostname"}]}]);
        assert_eq!(super::subsets(&with(hostname)).len(), 1);
    }

    #[test]
    fn untouched_subsets_are_not_checked_again() {
        let registry = crate::registry::Registry::new(
            v8s_store::Store::open(
                Box::new(v8s_store::Memory::new()),
                crate::registry::Registry::store_config(v8s_store::Config::default()),
            )
            .unwrap(),
        );
        let user = crate::registry::system_user("test");
        let gvr = v8s_api::ident::GroupVersionResource::from_static("", "v1", "endpoints");
        let ctx = Context {
            registry: &registry,
            info: &registry.resource(&gvr).unwrap(),
            user: &user,
            verb: "update",
            alias: None,
            subresource: None,
            now: v8s_api::time::Time::from_unix(0),
        };
        let old = with(one("127.0.0.1"));
        assert!(Endpoints.validate_update(&ctx, &old, &old).is_empty());
        assert_eq!(
            Endpoints
                .validate_update(&ctx, &with(one("127.0.0.2")), &old)
                .len(),
            1
        );
    }

    #[test]
    fn the_table_shows_the_first_three_endpoints() {
        assert_eq!(summary(&with(json!([]))), "<none>");
        let many = json!([{
            "addresses": [{"ip": "10.0.0.1"}, {"ip": "fd00::2"}],
            "ports": [{"port": 80}, {"port": 443}],
        }]);
        assert_eq!(
            summary(&with(many)),
            "10.0.0.1:80,[fd00::2]:80,10.0.0.1:443 + 1 more..."
        );
    }
}
