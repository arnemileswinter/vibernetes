use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, default_to, existing_mut, field, int, list, list_mut, opt_string, string};
use super::apimachinery::{
    is_valid_port_name, is_valid_port_num, label_selector, legacy_cidr, parse_cidr_sloppy,
    parse_label_selector,
};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const PROTOCOLS: [&str; 3] = ["TCP", "UDP", "SCTP"];
const POLICY_TYPES: [&str; 2] = ["Ingress", "Egress"];
/// Rule lists of the spec and the field of a rule that holds its peers.
const DIRECTIONS: [(&str, &str); 2] = [("ingress", "from"), ("egress", "to")];

pub struct NetworkPolicy;

/// What an update keeps accepting because the stored object already has it.
#[derive(Default)]
struct Options<'a> {
    allow_invalid_label_value_in_selector: bool,
    allow_cidrs_even_if_invalid: Vec<&'a str>,
}

fn validate_port(port: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(protocol) = opt_string(port, "protocol")
        && !PROTOCOLS.contains(&protocol)
    {
        errors.push(Error::not_supported(
            &path.child("protocol"),
            protocol,
            &PROTOCOLS,
        ));
    }
    let end_port = int(port, "endPort");
    let end_path = path.child("endPort");
    match field(port, "port") {
        Some(Value::String(name)) => {
            if let Some(end) = end_port {
                errors.push(Error::invalid(
                    &end_path,
                    end,
                    "may not be specified when `port` is non-numeric",
                ));
            }
            for message in is_valid_port_name(name) {
                errors.push(Error::invalid(&path.child("port"), name.as_str(), message));
            }
        }
        Some(number) => {
            let number = number.as_i64().unwrap_or(0);
            for message in is_valid_port_num(number) {
                errors.push(Error::invalid(&path.child("port"), number, message));
            }
            if let Some(end) = end_port {
                if end < number {
                    errors.push(Error::invalid(
                        &end_path,
                        end,
                        "must be greater than or equal to `port`",
                    ));
                }
                for message in is_valid_port_num(end) {
                    errors.push(Error::invalid(&end_path, end, message));
                }
            }
        }
        None => {
            if let Some(end) = end_port {
                errors.push(Error::invalid(
                    &end_path,
                    end,
                    "may not be specified when `port` is not specified",
                ));
            }
        }
    }
    errors
}

fn validate_ip_block(block: &Value, path: &Path, options: &Options<'_>) -> ErrorList {
    let cidr = string(block, "cidr");
    if cidr.is_empty() {
        return Error::required(&path.child("cidr"), "").into();
    }
    let allowed = &options.allow_cidrs_even_if_invalid;
    let mut errors = legacy_cidr(&path.child("cidr"), cidr, true, allowed);
    let Some((_, network)) = parse_cidr_sloppy(cidr) else {
        return errors;
    };
    for (i, except) in list(block, "except").iter().enumerate() {
        let except = except.as_str().unwrap_or_default();
        let except_path = path.child("except").index(i);
        errors.append(legacy_cidr(&except_path, except, true, allowed));
        let Some((_, excepted)) = parse_cidr_sloppy(except) else {
            continue;
        };
        if !network.contains(excepted.address()) || network.prefix() >= excepted.prefix() {
            errors.push(Error::invalid(
                &except_path,
                except,
                "must be a strict subset of `cidr`",
            ));
        }
    }
    errors
}

fn validate_peer(peer: &Value, path: &Path, options: &Options<'_>) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut peers = 0;
    for key in ["podSelector", "namespaceSelector"] {
        if let Some(selector) = field(peer, key) {
            peers += 1;
            errors.append(label_selector(
                Some(selector),
                &path.child(key),
                options.allow_invalid_label_value_in_selector,
            ));
        }
    }
    let block = field(peer, "ipBlock");
    if let Some(block) = block {
        peers += 1;
        errors.append(validate_ip_block(block, &path.child("ipBlock"), options));
    }
    if peers == 0 {
        errors.push(Error::required(path, "must specify a peer"));
    } else if peers > 1 && block.is_some() {
        errors.push(Error::forbidden(
            path,
            "may not specify both ipBlock and another peer",
        ));
    }
    errors
}

fn validate_spec(object: &Value, options: &Options<'_>) -> ErrorList {
    let empty = Value::Object(Default::default());
    let spec = field(object, "spec").unwrap_or(&empty);
    let path = Path::new("spec");
    let mut errors = label_selector(
        field(spec, "podSelector"),
        &path.child("podSelector"),
        options.allow_invalid_label_value_in_selector,
    );
    for (direction, peers) in DIRECTIONS {
        for (i, rule) in list(spec, direction).iter().enumerate() {
            let rule_path = path.child(direction).index(i);
            for (j, port) in list(rule, "ports").iter().enumerate() {
                errors.append(validate_port(port, &rule_path.child("ports").index(j)));
            }
            for (j, peer) in list(rule, peers).iter().enumerate() {
                errors.append(validate_peer(
                    peer,
                    &rule_path.child(peers).index(j),
                    options,
                ));
            }
        }
    }
    let types = list(spec, "policyTypes");
    if types.len() > POLICY_TYPES.len() {
        errors.push(Error::invalid(
            &path.child("policyTypes"),
            BadValue::Json(types.into()),
            "may not specify more than two policyTypes",
        ));
        return errors;
    }
    for (i, policy_type) in types.iter().enumerate() {
        let policy_type = policy_type.as_str().unwrap_or_default();
        if !POLICY_TYPES.contains(&policy_type) {
            errors.push(Error::not_supported(
                &path.child("policyTypes").index(i),
                policy_type,
                &POLICY_TYPES,
            ));
        }
    }
    errors
}

fn options_from(old: &Value) -> Options<'_> {
    let mut options = Options {
        allow_invalid_label_value_in_selector: !label_selector(
            at(old, "spec/podSelector"),
            &Path::new(""),
            false,
        )
        .is_empty(),
        ..Options::default()
    };
    let Some(spec) = field(old, "spec") else {
        return options;
    };
    for (direction, peers) in DIRECTIONS {
        for rule in list(spec, direction) {
            for block in list(rule, peers)
                .iter()
                .filter_map(|peer| field(peer, "ipBlock"))
            {
                let cidrs = &mut options.allow_cidrs_even_if_invalid;
                cidrs.push(string(block, "cidr"));
                cidrs.extend(list(block, "except").iter().filter_map(Value::as_str));
            }
        }
    }
    options
}

fn set_defaults(object: &mut Value) {
    let Some(spec) = existing_mut(object, "spec") else {
        return;
    };
    for (direction, _) in DIRECTIONS {
        for rule in list_mut(spec, direction) {
            for port in list_mut(rule, "ports") {
                default_to(port, "protocol", "TCP");
            }
        }
    }
    if list(spec, "policyTypes").is_empty() {
        let mut types = vec![Value::from("Ingress")];
        if !list(spec, "egress").is_empty() {
            types.push("Egress".into());
        }
        spec["policyTypes"] = types.into();
    }
}

impl Strategy for NetworkPolicy {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Pod-Selector",
                "string",
                "podSelector selects the pods to which this NetworkPolicy object applies. The \
                 array of rules is applied to any pods selected by this field. An empty selector \
                 matches all pods in the policy's namespace. Multiple network policies can \
                 select the same set of pods. In this case, the ingress rules for each are \
                 combined additively. This field is optional. If it is not specified, it \
                 defaults to an empty selector.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let selector = match at(object, "spec/podSelector") {
            None => "<none>".to_owned(),
            Some(selector) => parse_label_selector(Some(selector))
                .and_then(|selector| selector.as_selector().ok())
                .map_or_else(
                    || "<error>".to_owned(),
                    |selector| match selector.to_string() {
                        text if text.is_empty() => "<none>".to_owned(),
                        text => text,
                    },
                ),
        };
        vec![selector.into()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object, &Options::default())
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate_spec(object, &options_from(old))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    fn policy(spec: Value) -> Value {
        let mut spec = spec;
        spec["podSelector"] = json!({"matchLabels": {"a": "b"}});
        json!({"metadata": {"name": "foo", "namespace": "bar"}, "spec": spec})
    }

    fn port(protocol: Option<&str>, port: Value, end: i64) -> Value {
        let mut value = json!({});
        if let Some(protocol) = protocol {
            value["protocol"] = protocol.into();
        }
        if port != json!(0) {
            value["port"] = port;
        }
        if end != 0 {
            value["endPort"] = end.into();
        }
        value
    }

    fn ports() -> Value {
        json!([
            port(None, json!(80), 0),
            port(Some("TCP"), json!(0), 0),
            port(Some("TCP"), json!(443), 0),
            port(Some("UDP"), json!("dns"), 0),
            port(Some("SCTP"), json!(7777), 0),
        ])
    }

    fn v4() -> Value {
        json!({"cidr": "192.168.0.0/16", "except": ["192.168.3.0/24", "192.168.4.0/24"]})
    }

    fn v6() -> Value {
        json!({"cidr": "fd00:192:168::/48", "except": ["fd00:192:168:3::/64", "fd00:192:168:4::/64"]})
    }

    fn selector() -> Value {
        json!({"matchLabels": {"c": "d"}})
    }

    fn from(peer: Value) -> Value {
        let mut object = policy(json!({"ingress": [{}]}));
        object["spec"]["ingress"][0]["from"] = Value::Array(vec![peer]);
        object
    }

    fn egress_ports(ports: Value) -> Value {
        let mut object = policy(json!({"egress": [{"to": [{"namespaceSelector": selector()}]}]}));
        object["spec"]["egress"][0]["ports"] = ports;
        object
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn check(object: &Value) -> ErrorList {
        validate_spec(
            object,
            &Options {
                allow_invalid_label_value_in_selector: true,
                ..Options::default()
            },
        )
    }

    #[test]
    fn accepts_the_valid_policies() {
        let cases = [
            policy(json!({"ingress": [{}]})),
            policy(json!({"ingress": [{"ports": [{}]}]})),
            policy(json!({"ingress": [{"ports": ports()}]})),
            from(json!({"podSelector": selector()})),
            from(json!({"namespaceSelector": selector()})),
            from(
                json!({"podSelector": {"matchLabels": {"e": "f"}}, "namespaceSelector": selector()}),
            ),
            policy(json!({
                "egress": [{"to": [{"namespaceSelector": selector()}]}],
                "ingress": [{"from": [{"ipBlock": v4()}]}],
            })),
            from(json!({"ipBlock": v4()})),
            policy(json!({"egress": [{"to": [{"ipBlock": v4()}]}], "policyTypes": ["Egress"]})),
            policy(json!({
                "egress": [{"to": [{"ipBlock": v4()}]}],
                "policyTypes": ["Ingress", "Egress"],
            })),
            policy(json!({"egress": [{"ports": ports()}]})),
            policy(json!({
                "egress": [{"to": [{"namespaceSelector": selector()}]}],
                "ingress": [{"from": [{"ipBlock": v6()}]}],
            })),
            from(json!({"ipBlock": v6()})),
            policy(json!({"egress": [{"to": [{"ipBlock": v6()}]}], "policyTypes": ["Egress"]})),
            policy(json!({"egress": [{"ports": [
                port(None, json!(32000), 32768),
                port(Some("UDP"), json!("dns"), 0),
            ]}]})),
            policy(json!({
                "egress": [{"to": [{"namespaceSelector": selector()}], "ports": [
                    port(None, json!(30000), 32768),
                    port(None, json!(32000), 32768),
                ]}],
                "ingress": [{
                    "from": [{"podSelector": {"matchLabels": {"e": "f"}}}],
                    "ports": [port(Some("TCP"), json!(32768), 32768)],
                }],
            })),
        ];
        for object in cases {
            let errors = check(&object);
            assert!(errors.is_empty(), "{object}: {errors:?}");
        }
    }

    #[test]
    fn refuses_the_invalid_policies() {
        let bad_selector = json!({"matchLabels": {"NoUppercaseOrSpecialCharsLike=Equals": "b"}});
        let block =
            |cidr: &str, except: Value| from(json!({"ipBlock": {"cidr": cidr, "except": except}}));
        let cases: Vec<(&str, Value, Vec<&str>)> = vec![
            (
                "namespaceSelector and ipBlock",
                from(json!({"namespaceSelector": selector(), "ipBlock": v4()})),
                vec![
                    "spec.ingress[0].from[0]: Forbidden: may not specify both ipBlock and another peer",
                ],
            ),
            (
                "podSelector and ipBlock",
                policy(json!({"egress": [{"to": [{"podSelector": selector(), "ipBlock": v4()}]}]})),
                vec![
                    "spec.egress[0].to[0]: Forbidden: may not specify both ipBlock and another peer",
                ],
            ),
            (
                "missing from and to type",
                policy(json!({"ingress": [{"from": [{}]}], "egress": [{"to": [{}]}]})),
                vec![
                    "spec.ingress[0].from[0]: Required value: must specify a peer",
                    "spec.egress[0].to[0]: Required value: must specify a peer",
                ],
            ),
            (
                "invalid ingress.ports.protocol",
                policy(json!({"ingress": [{"ports": [port(Some("ICMP"), json!(80), 0)]}]})),
                vec![
                    "spec.ingress[0].ports[0].protocol: Unsupported value: \"ICMP\": supported \
                     values: \"TCP\", \"UDP\", \"SCTP\"",
                ],
            ),
            (
                "invalid ingress.ports.port (int)",
                policy(json!({"ingress": [{"ports": [port(Some("TCP"), json!(123_456_789), 0)]}]})),
                vec![
                    "spec.ingress[0].ports[0].port: Invalid value: 123456789: must be between 1 \
                     and 65535, inclusive",
                ],
            ),
            (
                "invalid egress.ports.port (str)",
                policy(json!({"egress": [{"ports": [port(Some("TCP"), json!("!@#$"), 0)]}]})),
                vec![
                    "spec.egress[0].ports[0].port: Invalid value: \"!@#$\": must contain only \
                     alpha-numeric characters (a-z, 0-9), and hyphens (-)",
                    "spec.egress[0].ports[0].port: Invalid value: \"!@#$\": must contain at least \
                     one letter (a-z)",
                ],
            ),
            (
                "missing cidr field",
                block("", json!([])),
                vec!["spec.ingress[0].from[0].ipBlock.cidr: Required value"],
            ),
            (
                "invalid cidr format",
                block("192.168.5.6", json!([])),
                vec![
                    "spec.ingress[0].from[0].ipBlock.cidr: Invalid value: \"192.168.5.6\": must be \
                     a valid CIDR value, (e.g. 10.9.8.0/24 or 2001:db8::/64)",
                ],
            ),
            (
                "legacy cidr format with strict validation",
                block("001.002.003.000/0", json!([])),
                vec![
                    "spec.ingress[0].from[0].ipBlock.cidr: Invalid value: \"001.002.003.000/0\": \
                     must not have leading 0s in IP or prefix length",
                ],
            ),
            (
                "except field is an empty string",
                block("192.168.0.0/16", json!([""])),
                vec![
                    "spec.ingress[0].from[0].ipBlock.except[0]: Invalid value: \"\": must be a \
                     valid CIDR value, (e.g. 10.9.8.0/24 or 2001:db8::/64)",
                ],
            ),
            (
                "except IP is outside of CIDR range",
                block("192.168.8.0/24", json!(["192.168.9.1/32"])),
                vec![
                    "spec.ingress[0].from[0].ipBlock.except[0]: Invalid value: \
                     \"192.168.9.1/32\": must be a strict subset of `cidr`",
                ],
            ),
            (
                "except IP is not strictly within CIDR range",
                block("192.168.0.0/24", json!(["192.168.0.0/24"])),
                vec![
                    "spec.ingress[0].from[0].ipBlock.except[0]: Invalid value: \
                     \"192.168.0.0/24\": must be a strict subset of `cidr`",
                ],
            ),
            (
                "except IPv6 is outside of CIDR range",
                block("fd00:192:168:1::/64", json!(["fd00:192:168:2::/64"])),
                vec![
                    "spec.ingress[0].from[0].ipBlock.except[0]: Invalid value: \
                     \"fd00:192:168:2::/64\": must be a strict subset of `cidr`",
                ],
            ),
            (
                "invalid policyTypes",
                policy(json!({"policyTypes": ["foo", "bar"]})),
                vec![
                    "spec.policyTypes[0]: Unsupported value: \"foo\": supported values: \
                     \"Ingress\", \"Egress\"",
                    "spec.policyTypes[1]: Unsupported value: \"bar\": supported values: \
                     \"Ingress\", \"Egress\"",
                ],
            ),
            (
                "too many policyTypes",
                policy(json!({"policyTypes": ["foo", "bar", "baz"]})),
                vec![
                    "spec.policyTypes: Invalid value: [\"foo\",\"bar\",\"baz\"]: may not specify \
                     more than two policyTypes",
                ],
            ),
            (
                "multiple ports defined, one port range is invalid",
                egress_ports(json!([
                    port(Some("UDP"), json!(35000), 32768),
                    port(None, json!(32000), 32768),
                ])),
                vec![
                    "spec.egress[0].ports[0].endPort: Invalid value: 32768: must be greater than \
                     or equal to `port`",
                ],
            ),
            (
                "endPort defined with named/string port",
                egress_ports(json!([port(Some("UDP"), json!("dns"), 32768)])),
                vec![
                    "spec.egress[0].ports[0].endPort: Invalid value: 32768: may not be specified \
                     when `port` is non-numeric",
                ],
            ),
            (
                "endPort defined without port defined",
                egress_ports(json!([port(Some("TCP"), json!(0), 32768)])),
                vec![
                    "spec.egress[0].ports[0].endPort: Invalid value: 32768: may not be specified \
                     when `port` is not specified",
                ],
            ),
            (
                "invalid endport range defined",
                egress_ports(json!([port(Some("TCP"), json!(30000), 65537)])),
                vec![
                    "spec.egress[0].ports[0].endPort: Invalid value: 65537: must be between 1 \
                     and 65535, inclusive",
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&check(&object)), expected, "{name}");
        }
        let failing = [
            policy(json!({})).tap_spec("podSelector", bad_selector.clone()),
            from(json!({"podSelector": bad_selector.clone()})),
            from(json!({"namespaceSelector": bad_selector.clone()})),
            policy(json!({"egress": [{"to": [{"podSelector": bad_selector}]}]})),
            block("fd00:192:168::", json!([])),
            block("192.168.0.0/16", json!([" "])),
            block("192.168.0.0/16", json!(["300.300.300.300"])),
            egress_ports(json!([
                port(Some("UDP"), json!(35000), 32768),
                port(Some("TCP"), json!(0), 32768),
                port(Some("TCP"), json!("https"), 32768),
            ])),
        ];
        for object in failing {
            assert!(!check(&object).is_empty(), "{object}");
        }
    }

    trait TapSpec {
        fn tap_spec(self, key: &str, value: Value) -> Self;
    }

    impl TapSpec for Value {
        fn tap_spec(mut self, key: &str, value: Value) -> Self {
            self["spec"][key] = value;
            self
        }
    }

    #[test]
    fn update_keeps_accepting_the_stored_cidrs() {
        let with_except =
            |except: Value| from(json!({"ipBlock": {"cidr": "192.168.0.0/16", "except": except}}));
        let old = with_except(json!(["192.168.2.0/24", "192.168.3.1/24"]));
        let fixed = with_except(json!(["192.168.2.0/24", "192.168.3.0/24"]));
        let kept = with_except(json!([
            "192.168.1.0/24",
            "192.168.2.0/24",
            "192.168.3.1/24"
        ]));
        let check = |new: &Value, old: &Value| validate_spec(new, &options_from(old));
        assert!(check(&fixed, &old).is_empty());
        assert!(check(&kept, &old).is_empty());
        assert!(check(&old, &old).is_empty());
        let added = with_except(json!(["192.168.2.0/24", "192.168.4.1/24"]));
        assert_eq!(
            texts(&check(&added, &old)),
            [
                "spec.ingress[0].from[0].ipBlock.except[1]: Invalid value: \"192.168.4.1/24\": must \
              not have bits set beyond the prefix length"
            ]
        );
        let changed_cidr = from(json!({"ipBlock": {"cidr": "10.0.0.1/8"}}));
        assert_eq!(check(&changed_cidr, &old).len(), 1);
    }

    #[test]
    fn update_keeps_accepting_a_stored_invalid_selector_value() {
        let selector = |value: &str| {
            policy(json!({})).tap_spec(
                "podSelector",
                json!({"matchExpressions": [{"key": "a", "operator": "In", "values": [value]}]}),
            )
        };
        let bad = selector("-bad");
        assert_eq!(validate_spec(&bad, &Options::default()).len(), 1);
        assert!(validate_spec(&bad, &options_from(&bad)).is_empty());
        assert_eq!(
            validate_spec(&bad, &options_from(&selector("good"))).len(),
            1
        );
    }

    #[test]
    fn defaults_protocol_and_policy_types() {
        let mut ingress_only =
            policy(json!({"ingress": [{"ports": [{"port": 80}, {"protocol": "UDP"}]}]}));
        set_defaults(&mut ingress_only);
        assert_eq!(
            ingress_only["spec"]["ingress"][0]["ports"][0]["protocol"],
            "TCP"
        );
        assert_eq!(
            ingress_only["spec"]["ingress"][0]["ports"][1]["protocol"],
            "UDP"
        );
        assert_eq!(ingress_only["spec"]["policyTypes"], json!(["Ingress"]));

        let mut both = policy(json!({"egress": [{"ports": [{}]}]}));
        set_defaults(&mut both);
        assert_eq!(both["spec"]["egress"][0]["ports"][0]["protocol"], "TCP");
        assert_eq!(both["spec"]["policyTypes"], json!(["Ingress", "Egress"]));

        let mut given = policy(json!({"egress": [{}], "policyTypes": ["Egress"]}));
        set_defaults(&mut given);
        assert_eq!(given["spec"]["policyTypes"], json!(["Egress"]));
    }

    #[test]
    fn cell_shows_the_pod_selector() {
        assert_eq!(NetworkPolicy.cells(&policy(json!({}))), [json!("a=b")]);
        let all = json!({"spec": {"podSelector": {}}});
        assert_eq!(NetworkPolicy.cells(&all), [json!("<none>")]);
    }

    #[tokio::test]
    async fn create_defaults_and_validates() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        let user = system_user("test");
        let gvr = GroupVersionResource::from_static("networking.k8s.io", "v1", "networkpolicies");
        let scope = ResourceScope::namespaced(gvr, "default");
        let options = WriteOptions::default();
        let body = json!({
            "metadata": {"name": "foo"},
            "spec": {"podSelector": {}, "egress": [{"ports": [{"port": 53}]}]},
        });
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(object["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
        assert_eq!(object["spec"]["egress"][0]["ports"][0]["protocol"], "TCP");

        let invalid = json!({
            "metadata": {"name": "bar"},
            "spec": {"podSelector": {}, "ingress": [{"from": [{}]}]},
        });
        let refused = registry
            .create(&user, &scope, invalid.to_string().as_bytes(), &options)
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);
        assert!(
            refused
                .message
                .contains("spec.ingress[0].from[0]: Required value: must specify a peer")
        );
    }
}
