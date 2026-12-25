//! A NetworkPolicy as the dataplane needs it: who it applies to and what it allows.

use serde::Deserialize;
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
    /// A selector the API server would have refused selects nothing.
    fn of(selector: &LabelSelector) -> Self {
        match selector.as_selector() {
            Ok(selector) => Self {
                key: selector.to_string(),
                selector,
            },
            Err(_) => Self {
                key: "\0".to_owned(),
                selector: Selector::nothing(),
            },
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
#[serde(rename_all = "camelCase")]
struct RawBlock {
    #[serde(default)]
    cidr: String,
    #[serde(default)]
    except: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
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
#[serde(rename_all = "camelCase")]
struct RawPort {
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    port: Option<IntOrString>,
    #[serde(default)]
    end_port: Option<i64>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawRule {
    #[serde(default)]
    from: Option<Vec<RawPeer>>,
    #[serde(default)]
    to: Option<Vec<RawPeer>>,
    #[serde(default)]
    ports: Option<Vec<RawPort>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawSpec {
    #[serde(default)]
    pod_selector: Option<LabelSelector>,
    #[serde(default)]
    policy_types: Option<Vec<String>>,
    #[serde(default)]
    ingress: Option<Vec<RawRule>>,
    #[serde(default)]
    egress: Option<Vec<RawRule>>,
}

#[derive(Deserialize)]
struct RawPolicy {
    #[serde(default)]
    spec: Option<RawSpec>,
}

fn peer(raw: RawPeer) -> Peer {
    match raw {
        RawPeer {
            ip_block: Some(block),
            pod_selector: None,
            namespace_selector: None,
        } => {
            let Ok(cidr) = block.cidr.parse::<Cidr>() else {
                return Peer::Nobody;
            };
            // An exception that cannot be read would widen the block if it were skipped.
            let except: Option<Vec<Cidr>> = block
                .except
                .unwrap_or_default()
                .iter()
                .map(|text| text.parse().ok())
                .collect();
            except.map_or(Peer::Nobody, |except| Peer::Block { cidr, except })
        }
        RawPeer {
            ip_block: None,
            pod_selector,
            namespace_selector,
        } if pod_selector.is_some() || namespace_selector.is_some() => Peer::Pods {
            namespaces: namespace_selector.as_ref().map(Labels::of),
            pods: pod_selector.as_ref().map(Labels::of),
        },
        _ => Peer::Nobody,
    }
}

fn port(raw: RawPort) -> Port {
    let protocol = match raw.protocol.as_deref() {
        None | Some("TCP") => Protocol::Tcp,
        Some("UDP") => Protocol::Udp,
        Some("SCTP") => Protocol::Sctp,
        Some(_) => {
            return Port {
                protocol: Protocol::Tcp,
                port: PortRef::Nothing,
            };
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
    Port { protocol, port }
}

fn rules(raw: Vec<RawRule>, peers_of: impl Fn(&mut RawRule) -> Option<Vec<RawPeer>>) -> Vec<Rule> {
    raw.into_iter()
        .map(|mut rule| Rule {
            peers: peers_of(&mut rule)
                .filter(|peers| !peers.is_empty())
                .map(|peers| peers.into_iter().map(peer).collect()),
            ports: rule
                .ports
                .filter(|ports| !ports.is_empty())
                .map(|ports| ports.into_iter().map(port).collect()),
        })
        .collect()
}

impl Policy {
    /// # Errors
    /// When the bytes are not a NetworkPolicy.
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let spec = serde_json::from_slice::<RawPolicy>(bytes)?
            .spec
            .unwrap_or_default();
        let ingress = rules(spec.ingress.unwrap_or_default(), |rule| rule.from.take());
        let egress = rules(spec.egress.unwrap_or_default(), |rule| rule.to.take());
        let (has_ingress, has_egress) = match &spec.policy_types {
            Some(types) => (
                types.iter().any(|t| t == "Ingress"),
                types.iter().any(|t| t == "Egress"),
            ),
            None => (true, !egress.is_empty()),
        };
        Ok(Self {
            subject: Labels::of(&spec.pod_selector.unwrap_or_default()),
            ingress: has_ingress.then_some(ingress),
            egress: has_egress.then_some(egress),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn policy(spec: &serde_json::Value) -> Policy {
        Policy::from_json(json!({ "spec": spec }).to_string().as_bytes()).unwrap()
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
        let parsed = policy(&json!({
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
    }

    #[test]
    fn what_cannot_be_read_allows_nobody() {
        let parsed = policy(&json!({
            "podSelector": {"matchExpressions": [{"key": "a", "operator": "Near", "values": ["b"]}]},
            "ingress": [{"from": [
                {},
                {"ipBlock": {"cidr": "10.0.0.0/8"}, "podSelector": {}},
                {"ipBlock": {"cidr": "ten"}},
                {"ipBlock": {"cidr": "10.0.0.0/8", "except": ["x"]}},
            ]}],
        }));
        assert_eq!(parsed.subject.selector, Selector::nothing());
        assert_ne!(parsed.subject.key, "");
        assert_eq!(
            parsed.ingress.unwrap()[0].peers,
            Some(vec![Peer::Nobody; 4])
        );
        assert!(Policy::from_json(b"{").is_err());
    }
}
