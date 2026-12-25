//! A NetworkPolicy as the dataplane needs it: who it applies to and what it allows.
//!
//! A policy the API server accepted can still be news to this node, when the server is of a
//! later version. What cannot be read closes: a rule or a peer allows nobody, and where it
//! is open whom or which direction the policy means, it means all of them.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use v8s_api::selector::{LabelSelector, Selector};

use super::super::cidr::Cidr;
use super::super::hostport::Protocol;

/// A label selector with the text that tells two selectors apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Labels {
    pub key: String,
    pub selector: Selector,
}

impl Labels {
    fn of(selector: Selector) -> Self {
        Self {
            key: selector.to_string(),
            selector,
        }
    }

    fn nothing() -> Self {
        Self {
            key: "\0".to_owned(),
            selector: Selector::nothing(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Peer {
    Pods {
        /// `None`: the namespace of the policy.
        namespaces: Option<Labels>,
        /// `None`: every pod of the namespaces.
        pods: Option<Labels>,
    },
    Block {
        cidr: Cidr,
        except: Vec<Cidr>,
    },
    /// A peer that could not be understood allows nobody.
    Nobody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortRef {
    /// Every port of the protocol.
    All,
    Range(u16, u16),
    /// A container port of the destination pod, by name.
    Named(String),
    /// A port that could not be understood allows nothing.
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Port {
    pub protocol: Protocol,
    pub port: PortRef,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    /// `None`: everyone.
    pub peers: Option<Vec<Peer>>,
    /// `None`: every port of every protocol.
    pub ports: Option<Vec<Port>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Policy {
    pub subject: Labels,
    /// `None`: the policy says nothing about that direction.
    pub ingress: Option<Vec<Rule>>,
    pub egress: Option<Vec<Rule>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawBlock {
    #[serde(default)]
    cidr: String,
    #[serde(default)]
    except: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPeer {
    #[serde(default)]
    pod_selector: Option<LabelSelector>,
    #[serde(default)]
    namespace_selector: Option<LabelSelector>,
    #[serde(default)]
    ip_block: Option<RawBlock>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum IntOrString {
    Int(i64),
    String(String),
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawPort {
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    port: Option<IntOrString>,
    #[serde(default)]
    end_port: Option<i64>,
}

#[derive(Deserialize)]
struct RawPolicy {
    #[serde(default)]
    spec: Option<Map<String, Value>>,
}

/// What is wrong with the parts of a policy that cannot be read.
#[derive(Default)]
struct Unread(Vec<String>);

/// The part of a policy that was asked for is there and cannot be read.
struct Unreadable;

impl Unread {
    fn note(&mut self, path: &str, error: impl std::fmt::Display) {
        self.0.push(format!("{path}: {error}"));
    }

    fn decode<T: DeserializeOwned>(&mut self, path: &str, value: Value) -> Result<T, Unreadable> {
        serde_json::from_value(value).map_err(|error| {
            self.note(path, error);
            Unreadable
        })
    }

    /// Takes a field out of an object; `None` when it is absent or null.
    fn field<T: DeserializeOwned>(
        &mut self,
        object: &mut Map<String, Value>,
        path: &str,
        name: &str,
    ) -> Result<Option<T>, Unreadable> {
        match object.remove(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => self.decode(&format!("{path}.{name}"), value).map(Some),
        }
    }

    fn unknown_fields(&mut self, object: &Map<String, Value>, path: &str) -> bool {
        for name in object.keys() {
            self.note(&format!("{path}.{name}"), "unknown field");
        }
        !object.is_empty()
    }

    fn subject(&mut self, spec: &mut Map<String, Value>) -> Option<Selector> {
        let selector = self.field::<LabelSelector>(spec, "spec", "podSelector");
        let selector = selector.ok()?.unwrap_or_default().as_selector();
        selector
            .map_err(|error| self.note("spec.podSelector", error))
            .ok()
    }

    fn peer_labels(&mut self, path: &str, selector: &LabelSelector) -> Labels {
        match selector.as_selector() {
            Ok(selector) => Labels::of(selector),
            Err(error) => {
                self.note(path, error);
                Labels::nothing()
            }
        }
    }

    fn peer(&mut self, path: &str, value: Value) -> Peer {
        let Ok(raw) = self.decode::<RawPeer>(path, value) else {
            return Peer::Nobody;
        };
        match raw {
            RawPeer {
                ip_block: Some(block),
                pod_selector: None,
                namespace_selector: None,
            } => self.block(path, &block).unwrap_or(Peer::Nobody),
            RawPeer {
                ip_block: None,
                pod_selector,
                namespace_selector,
            } if pod_selector.is_some() || namespace_selector.is_some() => Peer::Pods {
                namespaces: namespace_selector.map(|selector| self.peer_labels(path, &selector)),
                pods: pod_selector.map(|selector| self.peer_labels(path, &selector)),
            },
            _ => {
                self.note(path, "neither an address block nor a selector of pods");
                Peer::Nobody
            }
        }
    }

    // An exception that cannot be read would widen the block if it were skipped.
    fn block(&mut self, path: &str, raw: &RawBlock) -> Option<Peer> {
        let mut cidr = |text: &str| -> Option<Cidr> {
            text.parse::<Cidr>()
                .map_err(|_| self.note(path, format_args!("{text:?} is no address range")))
                .ok()
        };
        Some(Peer::Block {
            cidr: cidr(&raw.cidr)?,
            except: raw
                .except
                .iter()
                .flatten()
                .map(|text| cidr(text))
                .collect::<Option<_>>()?,
        })
    }

    fn port(&mut self, path: &str, value: Value) -> Port {
        const NOTHING: Port = Port {
            protocol: Protocol::Tcp,
            port: PortRef::Nothing,
        };
        let Ok(raw) = self.decode::<RawPort>(path, value) else {
            return NOTHING;
        };
        let protocol = match raw.protocol.as_deref() {
            None | Some("TCP") => Protocol::Tcp,
            Some("UDP") => Protocol::Udp,
            Some("SCTP") => Protocol::Sctp,
            Some(other) => {
                self.note(path, format_args!("unknown protocol {other:?}"));
                return NOTHING;
            }
        };
        let number = |n: i64| u16::try_from(n).ok().filter(|n| *n != 0);
        let port = match (raw.port, raw.end_port) {
            (None, None) => PortRef::All,
            (Some(IntOrString::String(name)), None) => PortRef::Named(name),
            (Some(IntOrString::Int(first)), end) => {
                match (number(first), end.map_or(number(first), number)) {
                    (Some(first), Some(last)) if first <= last => PortRef::Range(first, last),
                    _ => PortRef::Nothing,
                }
            }
            _ => PortRef::Nothing,
        };
        if port == PortRef::Nothing {
            self.note(path, "no port or range of ports");
        }
        Port { protocol, port }
    }

    /// One rule, whose peers are in the field `peers`.
    fn rule(&mut self, path: &str, peers: &str, value: Value) -> Result<Rule, Unreadable> {
        let mut raw: Map<String, Value> = self.decode(path, value)?;
        let from: Option<Vec<Value>> = self.field(&mut raw, path, peers)?;
        let ports: Option<Vec<Value>> = self.field(&mut raw, path, "ports")?;
        if self.unknown_fields(&raw, path) {
            return Err(Unreadable);
        }
        Ok(Rule {
            peers: from.filter(|peers| !peers.is_empty()).map(|list| {
                let list = list.into_iter().enumerate();
                list.map(|(i, peer)| self.peer(&format!("{path}.{peers}[{i}]"), peer))
                    .collect()
            }),
            ports: ports.filter(|ports| !ports.is_empty()).map(|list| {
                let list = list.into_iter().enumerate();
                list.map(|(i, port)| self.port(&format!("{path}.ports[{i}]"), port))
                    .collect()
            }),
        })
    }

    /// The rules of one direction that can be read. Without one the direction is closed.
    fn rules(&mut self, path: &str, peers: &str, list: Vec<Value>) -> Vec<Rule> {
        list.into_iter()
            .enumerate()
            .filter_map(|(i, rule)| self.rule(&format!("{path}[{i}]"), peers, rule).ok())
            .collect()
    }
}

impl Policy {
    /// The policy as far as `bytes` can be read, and what is wrong with the rest.
    pub(crate) fn read(bytes: &[u8]) -> (Self, Vec<String>) {
        let mut unread = Unread::default();
        let policy = match serde_json::from_slice::<RawPolicy>(bytes) {
            Ok(raw) => Self::of_spec(raw.spec.unwrap_or_default(), &mut unread),
            Err(error) => {
                unread.note("spec", error);
                Self::closed(None)
            }
        };
        (policy, unread.0)
    }

    /// What stands in for a policy whose rules are not known: it allows the pods it applies
    /// to nothing in either direction. Without a subject these are all of its namespace.
    pub(crate) fn closed(subject: Option<Labels>) -> Self {
        Self {
            subject: subject.unwrap_or_else(|| Labels::of(Selector::everything())),
            ingress: Some(Vec::new()),
            egress: Some(Vec::new()),
        }
    }

    /// The pods the policy applies to, read apart from the rest of it. `None` when that
    /// cannot be read.
    pub(crate) fn subject_of(bytes: &[u8]) -> Option<Labels> {
        let raw: RawPolicy = serde_json::from_slice(bytes).ok()?;
        let mut spec = raw.spec.unwrap_or_default();
        Unread::default().subject(&mut spec).map(Labels::of)
    }

    fn of_spec(mut spec: Map<String, Value>, unread: &mut Unread) -> Self {
        let subject = unread
            .subject(&mut spec)
            .unwrap_or_else(Selector::everything);
        let types = unread.field::<Vec<String>>(&mut spec, "spec", "policyTypes");
        let ingress = unread.field::<Vec<Value>>(&mut spec, "spec", "ingress");
        let egress = unread.field::<Vec<Value>>(&mut spec, "spec", "egress");
        let (has_ingress, has_egress) = match types {
            Ok(types) => {
                let types = types.unwrap_or_default();
                let unknown = types.iter().find(|t| *t != "Ingress" && *t != "Egress");
                if let Some(unknown) = unknown {
                    unread.note("spec.policyTypes", format_args!("unknown type {unknown:?}"));
                    (true, true)
                } else if types.is_empty() {
                    let rules = egress.as_ref().map_or(true, |rules| {
                        rules.as_ref().is_some_and(|rules| !rules.is_empty())
                    });
                    (true, rules)
                } else {
                    let has = |name: &str| types.iter().any(|t| t == name);
                    (has("Ingress"), has("Egress"))
                }
            }
            Err(Unreadable) => (true, true),
        };
        // What a field nobody here knows takes back from the rules cannot be told.
        let closed = unread.unknown_fields(&spec, "spec");
        let mut rules = |stated: bool,
                         name: &str,
                         peers: &str,
                         list: Result<Option<Vec<Value>>, Unreadable>| {
            let list = list.ok().flatten().unwrap_or_default();
            let rules = unread.rules(&format!("spec.{name}"), peers, list);
            stated.then_some(if closed { Vec::new() } else { rules })
        };
        Self {
            subject: Labels::of(subject),
            ingress: rules(has_ingress, "ingress", "from", ingress),
            egress: rules(has_egress, "egress", "to", egress),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn policy(spec: &serde_json::Value) -> Policy {
        let (policy, unread) = read(spec);
        assert!(unread.is_empty(), "{unread:?}");
        policy
    }

    fn read(spec: &serde_json::Value) -> (Policy, Vec<String>) {
        Policy::read(json!({ "spec": spec }).to_string().as_bytes())
    }

    #[test]
    fn policy_types_follow_the_rules_when_absent() {
        let only_ingress = policy(&json!({"podSelector": {}}));
        assert_eq!(only_ingress.ingress, Some(vec![]));
        assert_eq!(only_ingress.egress, None);
        assert_eq!(only_ingress.subject.key, "");

        let both = policy(&json!({"podSelector": {}, "egress": [{}]}));
        assert_eq!(both.ingress, Some(vec![]));
        assert_eq!(
            both.egress,
            Some(vec![Rule {
                peers: None,
                ports: None
            }])
        );

        let stated =
            policy(&json!({"podSelector": {}, "policyTypes": ["Egress"], "ingress": [{}]}));
        assert_eq!(stated.ingress, None);
        assert_eq!(stated.egress, Some(vec![]));
    }

    #[test]
    fn empty_lists_mean_everything_and_absent_selectors_differ_from_empty_ones() {
        let parsed = policy(&json!({
            "podSelector": {"matchLabels": {"app": "web"}},
            "ingress": [
                {"from": [], "ports": []},
                {"from": [
                    {"podSelector": {}},
                    {"namespaceSelector": {}},
                    {"namespaceSelector": {"matchLabels": {"team": "a"}}, "podSelector": {"matchExpressions": [
                        {"key": "tier", "operator": "In", "values": ["db", "cache"]}]}},
                    {"ipBlock": {"cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"]}},
                ]},
            ],
        }));
        assert_eq!(parsed.subject.key, "app=web");
        let ingress = parsed.ingress.unwrap();
        assert_eq!(
            ingress[0],
            Rule {
                peers: None,
                ports: None
            }
        );
        let peers = ingress[1].peers.as_ref().unwrap();
        let keys = |peer: &Peer| match peer {
            Peer::Pods { namespaces, pods } => (
                namespaces.as_ref().map(|l| l.key.clone()),
                pods.as_ref().map(|l| l.key.clone()),
            ),
            other => panic!("{other:?}"),
        };
        assert_eq!(keys(&peers[0]), (None, Some(String::new())));
        assert_eq!(keys(&peers[1]), (Some(String::new()), None));
        assert_eq!(
            keys(&peers[2]),
            (
                Some("team=a".to_owned()),
                Some("tier in (cache,db)".to_owned())
            )
        );
        assert_eq!(
            peers[3],
            Peer::Block {
                cidr: "10.0.0.0/8".parse().unwrap(),
                except: vec!["10.1.0.0/16".parse().unwrap()],
            }
        );
    }

    #[test]
    fn ports_default_to_tcp_and_ranges_need_a_number() {
        let (parsed, unread) = read(&json!({
            "podSelector": {},
            "policyTypes": ["Egress"],
            "egress": [{"ports": [
                {"port": 80},
                {"protocol": "UDP", "port": 53, "endPort": 60},
                {"protocol": "SCTP"},
                {"port": "http"},
                {"port": "http", "endPort": 90},
                {"port": 90, "endPort": 80},
                {"port": 70000},
                {"protocol": "ICMP", "port": 1},
            ]}],
        }));
        let ports: Vec<(Protocol, PortRef)> = parsed.egress.unwrap()[0]
            .ports
            .clone()
            .unwrap()
            .into_iter()
            .map(|p| (p.protocol, p.port))
            .collect();
        assert_eq!(
            ports,
            [
                (Protocol::Tcp, PortRef::Range(80, 80)),
                (Protocol::Udp, PortRef::Range(53, 60)),
                (Protocol::Sctp, PortRef::All),
                (Protocol::Tcp, PortRef::Named("http".to_owned())),
                (Protocol::Tcp, PortRef::Nothing),
                (Protocol::Tcp, PortRef::Nothing),
                (Protocol::Tcp, PortRef::Nothing),
                (Protocol::Tcp, PortRef::Nothing),
            ]
        );
        assert_eq!(
            unread,
            [
                "spec.egress[0].ports[4]: no port or range of ports",
                "spec.egress[0].ports[5]: no port or range of ports",
                "spec.egress[0].ports[6]: no port or range of ports",
                "spec.egress[0].ports[7]: unknown protocol \"ICMP\"",
            ]
        );
    }

    #[test]
    fn what_cannot_be_read_allows_nobody() {
        let (parsed, unread) = read(&json!({
            "podSelector": {"matchLabels": {"app": "web"}},
            "ingress": [{"from": [
                {},
                {"ipBlock": {"cidr": "10.0.0.0/8"}, "podSelector": {}},
                {"ipBlock": {"cidr": "ten"}},
                {"ipBlock": {"cidr": "10.0.0.0/8", "except": ["x"]}},
                {"podSelector": {}, "serviceSelector": {}},
                {"podSelector": "web"},
            ]}],
        }));
        assert_eq!(parsed.subject.key, "app=web");
        assert_eq!(
            parsed.ingress.unwrap()[0].peers,
            Some(vec![Peer::Nobody; 6])
        );
        assert_eq!(unread.len(), 6, "{unread:?}");
        assert_eq!(
            unread[2],
            "spec.ingress[0].from[2]: \"ten\" is no address range"
        );
        assert!(unread[4].contains("serviceSelector"), "{}", unread[4]);

        let near = json!({"matchExpressions": [{"key": "a", "operator": "Near", "values": ["b"]}]});
        let (parsed, unread) = read(&json!({
            "podSelector": {},
            "ingress": [{"from": [{"podSelector": near}]}],
        }));
        let peers = parsed.ingress.unwrap()[0].peers.clone().unwrap();
        let Peer::Pods { pods, .. } = &peers[0] else {
            panic!("{peers:?}");
        };
        assert_eq!(pods.as_ref().unwrap().selector, Selector::nothing());
        assert_eq!(unread.len(), 1);
    }

    #[test]
    fn an_unreadable_rule_opens_nothing_and_leaves_the_others() {
        let (parsed, unread) = read(&json!({
            "podSelector": {},
            "policyTypes": ["Ingress"],
            "ingress": [
                {"ports": [{"port": 80}]},
                {"ports": [{"port": 81}], "action": "Deny"},
                {"to": [{"podSelector": {}}]},
                {"from": "everyone"},
                "all",
            ],
        }));
        assert_eq!(
            parsed.ingress,
            Some(vec![Rule {
                peers: None,
                ports: Some(vec![Port {
                    protocol: Protocol::Tcp,
                    port: PortRef::Range(80, 80)
                }]),
            }])
        );
        assert_eq!(parsed.egress, None);
        assert_eq!(unread.len(), 4, "{unread:?}");
    }

    #[test]
    fn a_policy_of_unclear_reach_isolates_all_it_can_mean() {
        let near = json!({"matchExpressions": [{"key": "a", "operator": "Near"}]});
        for (spec, everyone, ingress, egress) in [
            (json!({"podSelector": near}), true, true, false),
            (json!({"podSelector": ["web"]}), true, true, false),
            (
                json!({"podSelector": {"matchLabels": {"a": "b"}}, "policyTypes": ["Forward"]}),
                false,
                true,
                true,
            ),
            (
                json!({"podSelector": {}, "policyTypes": 1}),
                true,
                true,
                true,
            ),
            (json!({"podSelector": {}, "egress": 1}), true, true, true),
            (
                json!({"podSelector": {}, "policyTypes": ["Ingress"], "ingress": 1}),
                true,
                true,
                false,
            ),
            (
                json!({"podSelector": {}, "ingress": [{}], "unless": "x"}),
                true,
                true,
                false,
            ),
        ] {
            let (parsed, unread) = read(&spec);
            assert_eq!(unread.len(), 1, "{spec}: {unread:?}");
            assert_eq!(parsed.subject.key.is_empty(), everyone, "{spec}");
            assert_eq!(parsed.ingress, ingress.then(Vec::new), "{spec}");
            assert_eq!(parsed.egress, egress.then(Vec::new), "{spec}");
        }

        for bytes in [&b"{"[..], br#"{"spec": []}"#] {
            let (parsed, unread) = Policy::read(bytes);
            assert_eq!(parsed.subject.key, "");
            assert_eq!(parsed.ingress, Some(vec![]));
            assert_eq!(parsed.egress, Some(vec![]));
            assert_eq!(unread.len(), 1);
        }
    }

    #[test]
    fn an_empty_list_of_types_is_an_absent_one() {
        let parsed = policy(&json!({"podSelector": {}, "policyTypes": [], "egress": [{}]}));
        assert_eq!(parsed.ingress, Some(vec![]));
        assert_eq!(parsed.egress.unwrap().len(), 1);
    }
}
