use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::status::field::ErrorList;
use v8s_api::time::Time;
use v8s_store::{Config, Expect, Memory, Op, Store};

use super::allocation::repair::{ClaimFinding, repair};
use super::validation::{validate_create, validate_status_update, validate_update};
use crate::metrics;
use crate::registry::write::encode;
use crate::registry::{Registry, ServiceNetwork, UserInfo, WriteOptions, system_user};

const SOURCE_RANGES: &str = "service.beta.kubernetes.io/load-balancer-source-ranges";

fn valid() -> Value {
    json!({
        "metadata": {
            "name": "valid",
            "namespace": "valid",
            "labels": {},
            "annotations": {},
            "resourceVersion": "1",
        },
        "spec": {
            "selector": {"key": "val"},
            "sessionAffinity": "None",
            "type": "ClusterIP",
            "ports": [{"name": "p", "protocol": "TCP", "port": 8675, "targetPort": 8675}],
            "internalTrafficPolicy": "Cluster",
        },
    })
}

fn port(name: &str, port: i64, protocol: &str, node_port: i64) -> Value {
    let mut entry = json!({"name": name, "port": port, "protocol": protocol, "targetPort": port});
    if node_port != 0 {
        entry["nodePort"] = node_port.into();
    }
    entry
}

fn add_port(s: &mut Value, entry: Value) {
    s["spec"]["ports"].as_array_mut().unwrap().push(entry);
}

fn typed(s: &mut Value, kind: &str) {
    s["spec"]["type"] = kind.into();
    s["spec"]["externalTrafficPolicy"] = "Cluster".into();
    if kind == "LoadBalancer" {
        s["spec"]["allocateLoadBalancerNodePorts"] = true.into();
    }
}

fn balancer(s: &mut Value) {
    typed(s, "LoadBalancer");
}

fn headless(s: &mut Value) {
    ips(s, &["None"]);
}

fn ips(s: &mut Value, list: &[&str]) {
    s["spec"]["clusterIP"] = list[0].into();
    s["spec"]["clusterIPs"] = json!(list);
}

fn external_name(s: &mut Value) {
    s["spec"]["type"] = "ExternalName".into();
    s["spec"]["externalName"] = "foo.bar.example.com".into();
    s["spec"]
        .as_object_mut()
        .unwrap()
        .remove("internalTrafficPolicy");
}

fn bodies(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

type Tweak = fn(&mut Value);

#[test]
fn create_validation_as_upstream() {
    let cases: Vec<(&str, Tweak, usize)> = vec![
        ("default", |_| {}, 0),
        ("nil selector", |s| s["spec"]["selector"] = Value::Null, 0),
        (
            "invalid selector",
            |s| s["spec"]["selector"]["NoSpecialCharsLike=Equals"] = "bar".into(),
            1,
        ),
        (
            "missing session affinity",
            |s| s["spec"]["sessionAffinity"] = "".into(),
            1,
        ),
        ("missing type", |s| s["spec"]["type"] = "".into(), 1),
        ("missing ports", |s| s["spec"]["ports"] = Value::Null, 1),
        (
            "missing ports but headless",
            |s| {
                s["spec"]["ports"] = Value::Null;
                headless(s);
            },
            0,
        ),
        (
            "empty port[0] name",
            |s| s["spec"]["ports"][0]["name"] = "".into(),
            0,
        ),
        (
            "empty port[1] name",
            |s| add_port(s, port("", 12345, "TCP", 0)),
            1,
        ),
        (
            "empty multi-port port[0] name",
            |s| {
                s["spec"]["ports"][0]["name"] = "".into();
                add_port(s, port("p", 12345, "TCP", 0));
            },
            1,
        ),
        (
            "invalid port name",
            |s| s["spec"]["ports"][0]["name"] = "INVALID".into(),
            1,
        ),
        (
            "missing protocol",
            |s| s["spec"]["ports"][0]["protocol"] = "".into(),
            1,
        ),
        (
            "invalid protocol",
            |s| s["spec"]["ports"][0]["protocol"] = "INVALID".into(),
            1,
        ),
        ("invalid cluster ip", |s| ips(s, &["invalid"]), 1),
        (
            "invalid legacy cluster ip",
            |s| ips(s, &["001.002.003.004"]),
            1,
        ),
        (
            "missing port",
            |s| s["spec"]["ports"][0]["port"] = 0.into(),
            1,
        ),
        (
            "invalid port",
            |s| s["spec"]["ports"][0]["port"] = 65536.into(),
            1,
        ),
        (
            "invalid TargetPort int",
            |s| s["spec"]["ports"][0]["targetPort"] = 65536.into(),
            1,
        ),
        (
            "valid port headless",
            |s| {
                s["spec"]["ports"][0] = port("p", 11722, "TCP", 0);
                headless(s);
            },
            0,
        ),
        (
            "tolerated target port headless 1",
            |s| {
                s["spec"]["ports"][0] = port("p", 11722, "TCP", 0);
                s["spec"]["ports"][0]["targetPort"] = 11721.into();
                headless(s);
            },
            0,
        ),
        (
            "tolerated target port headless 2",
            |s| {
                s["spec"]["ports"][0]["targetPort"] = "target".into();
                headless(s);
            },
            0,
        ),
        (
            "invalid externalIPs localhost",
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["127.0.0.1"]);
            },
            1,
        ),
        (
            "invalid externalIPs unspecified",
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["0.0.0.0"]);
            },
            1,
        ),
        (
            "invalid externalIPs host",
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["myhost.mydomain"]);
            },
            1,
        ),
        (
            "invalid legacy externalIPs",
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["001.002.003.004"]);
            },
            1,
        ),
        (
            "valid externalIPs",
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["1.2.3.4"]);
            },
            0,
        ),
        (
            "dup port name",
            |s| add_port(s, port("p", 12345, "TCP", 0)),
            1,
        ),
        (
            "valid load balancer protocol UDP 1",
            |s| {
                balancer(s);
                s["spec"]["ports"][0]["protocol"] = "UDP".into();
            },
            0,
        ),
        (
            "valid load balancer protocol UDP 2",
            |s| {
                balancer(s);
                s["spec"]["ports"][0] = port("q", 12345, "UDP", 0);
            },
            0,
        ),
        (
            "load balancer with mix protocol",
            |s| {
                balancer(s);
                add_port(s, port("q", 12345, "UDP", 0));
            },
            0,
        ),
        (
            "valid 2",
            |s| {
                s["spec"]["ports"][0]["protocol"] = "UDP".into();
                s["spec"]["ports"][0]["targetPort"] = 12345.into();
            },
            0,
        ),
        (
            "valid 3",
            |s| s["spec"]["ports"][0]["targetPort"] = "http".into(),
            0,
        ),
        ("valid cluster ip - none", headless, 0),
        ("valid type - loadbalancer", balancer, 0),
        (
            "valid type - loadbalancer with allocateLoadBalancerNodePorts=false",
            |s| {
                balancer(s);
                s["spec"]["allocateLoadBalancerNodePorts"] = false.into();
            },
            0,
        ),
        (
            "missing allocateLoadBalancerNodePorts for loadbalancer type",
            |s| {
                balancer(s);
                s["spec"]["allocateLoadBalancerNodePorts"] = Value::Null;
            },
            1,
        ),
        (
            "valid type loadbalancer 2 ports",
            |s| {
                balancer(s);
                add_port(s, port("q", 12345, "TCP", 0));
            },
            0,
        ),
        (
            "duplicate nodeports",
            |s| {
                typed(s, "NodePort");
                add_port(s, port("q", 1, "TCP", 1));
                add_port(s, port("r", 2, "TCP", 1));
            },
            1,
        ),
        (
            "duplicate nodeports (different protocols)",
            |s| {
                typed(s, "NodePort");
                add_port(s, port("q", 1, "TCP", 1));
                add_port(s, port("r", 2, "UDP", 1));
                add_port(s, port("s", 3, "SCTP", 1));
            },
            0,
        ),
        (
            "invalid duplicate ports (with same protocol)",
            |s| {
                add_port(s, port("q", 12345, "TCP", 0));
                add_port(s, port("r", 12345, "TCP", 0));
            },
            1,
        ),
        (
            "valid duplicate ports (with different protocols)",
            |s| {
                add_port(s, port("q", 12345, "TCP", 0));
                add_port(s, port("r", 12345, "UDP", 0));
                add_port(s, port("s", 12345, "SCTP", 0));
            },
            0,
        ),
        ("valid type - nodeport", |s| typed(s, "NodePort"), 0),
        (
            "valid type loadbalancer with NodePort",
            |s| {
                balancer(s);
                add_port(s, port("q", 12345, "TCP", 12345));
            },
            0,
        ),
        (
            "valid type=NodePort service with NodePort",
            |s| {
                typed(s, "NodePort");
                add_port(s, port("q", 12345, "TCP", 12345));
            },
            0,
        ),
        (
            "valid type=NodePort service without NodePort",
            |s| {
                typed(s, "NodePort");
                add_port(s, port("q", 12345, "TCP", 0));
            },
            0,
        ),
        (
            "valid cluster service without NodePort",
            |s| add_port(s, port("q", 12345, "TCP", 0)),
            0,
        ),
        (
            "invalid cluster service with NodePort",
            |s| add_port(s, port("q", 12345, "TCP", 12345)),
            1,
        ),
        (
            "valid port type=LoadBalancer",
            |s| {
                balancer(s);
                add_port(s, port("kubelet", 10250, "TCP", 0));
            },
            0,
        ),
        (
            "valid LoadBalancer source range annotation",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = "1.2.3.0/24, 5.6.0.0/16".into();
            },
            0,
        ),
        (
            "valid empty LoadBalancer source range annotation",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = "".into();
            },
            0,
        ),
        (
            "valid whitespace-only LoadBalancer source range annotation",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = " ".into();
            },
            0,
        ),
        (
            "invalid LoadBalancer source range annotation (hostname)",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = "foo.bar".into();
            },
            1,
        ),
        (
            "invalid LoadBalancer source range annotation (invalid CIDR)",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = "1.2.3.4/33".into();
            },
            1,
        ),
        (
            "source range annotation for non LoadBalancer type service",
            |s| s["metadata"]["annotations"][SOURCE_RANGES] = "1.2.3.0/24".into(),
            1,
        ),
        (
            "empty-but-set source range annotation for non LoadBalancer type service",
            |s| s["metadata"]["annotations"][SOURCE_RANGES] = "".into(),
            1,
        ),
        (
            "invalid legacy LoadBalancer source range",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["001.002.003.000/24"]);
            },
            1,
        ),
        (
            "invalid legacy LoadBalancer source range annotation",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = "001.002.003.000/24".into();
            },
            1,
        ),
        (
            "valid LoadBalancer source range",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["1.2.3.0/24", "5.6.0.0/16"]);
            },
            0,
        ),
        (
            "valid LoadBalancer source range with whitespace",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["1.2.3.0/24 ", " 5.6.0.0/16"]);
            },
            0,
        ),
        (
            "invalid empty LoadBalancer source range",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!([" "]);
            },
            1,
        ),
        (
            "invalid LoadBalancer source range (hostname)",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["foo.bar"]);
            },
            1,
        ),
        (
            "invalid LoadBalancer source range (invalid CIDR)",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["1.2.3.4/33"]);
            },
            1,
        ),
        (
            "invalid source range for non LoadBalancer type service",
            |s| s["spec"]["loadBalancerSourceRanges"] = json!(["1.2.3.0/24", "5.6.0.0/16"]),
            1,
        ),
        (
            "invalid source range annotation ignored with valid source range field",
            |s| {
                balancer(s);
                s["metadata"]["annotations"][SOURCE_RANGES] = "foo.bar".into();
                s["spec"]["loadBalancerSourceRanges"] = json!(["1.2.3.0/24", "5.6.0.0/16"]);
            },
            0,
        ),
        ("valid ExternalName", external_name, 0),
        (
            "valid ExternalName (trailing dot)",
            |s| {
                external_name(s);
                s["spec"]["externalName"] = "foo.bar.example.com.".into();
            },
            0,
        ),
        (
            "invalid ExternalName clusterIP (valid IP)",
            |s| {
                external_name(s);
                ips(s, &["1.2.3.4"]);
            },
            1,
        ),
        (
            "invalid ExternalName clusterIP (None)",
            |s| {
                external_name(s);
                headless(s);
            },
            1,
        ),
        (
            "invalid ExternalName (not a DNS name)",
            |s| {
                external_name(s);
                s["spec"]["externalName"] = "-123".into();
            },
            1,
        ),
        (
            "ExternalName without a name",
            |s| {
                external_name(s);
                s["spec"]["externalName"] = "".into();
            },
            1,
        ),
        (
            "ExternalName with families and policy",
            |s| {
                external_name(s);
                s["spec"]["ipFamilies"] = json!(["IPv4"]);
                s["spec"]["ipFamilyPolicy"] = "SingleStack".into();
            },
            2,
        ),
        (
            "LoadBalancer type cannot have None ClusterIP",
            |s| {
                balancer(s);
                headless(s);
            },
            1,
        ),
        (
            "NodePort type cannot have None ClusterIP",
            |s| {
                typed(s, "NodePort");
                headless(s);
            },
            1,
        ),
        (
            "invalid node port with clusterIP None",
            |s| {
                typed(s, "NodePort");
                add_port(s, port("q", 1, "TCP", 1));
                headless(s);
            },
            1,
        ),
        (
            "sessionAffinityConfig can't be set when session affinity is None",
            |s| s["spec"]["sessionAffinityConfig"] = json!({"clientIP": {"timeoutSeconds": 90}}),
            1,
        ),
        (
            "sessionAffinityConfig is required for ClientIP",
            |s| s["spec"]["sessionAffinity"] = "ClientIP".into(),
            1,
        ),
        (
            "ClientIP config without clientIP",
            |s| {
                s["spec"]["sessionAffinity"] = "ClientIP".into();
                s["spec"]["sessionAffinityConfig"] = json!({});
            },
            1,
        ),
        (
            "ClientIP config without a timeout",
            |s| {
                s["spec"]["sessionAffinity"] = "ClientIP".into();
                s["spec"]["sessionAffinityConfig"] = json!({"clientIP": {}});
            },
            1,
        ),
        (
            "ClientIP timeout out of range",
            |s| {
                s["spec"]["sessionAffinity"] = "ClientIP".into();
                s["spec"]["sessionAffinityConfig"] = json!({"clientIP": {"timeoutSeconds": 86401}});
            },
            1,
        ),
        (
            "valid ClientIP affinity",
            |s| {
                s["spec"]["sessionAffinity"] = "ClientIP".into();
                s["spec"]["sessionAffinityConfig"] = json!({"clientIP": {"timeoutSeconds": 90}});
            },
            0,
        ),
        (
            "allocateLoadBalancerNodePorts on a ClusterIP service",
            |s| s["spec"]["allocateLoadBalancerNodePorts"] = true.into(),
            1,
        ),
        (
            "invalid app protocol",
            |s| s["spec"]["ports"][0]["appProtocol"] = "INVALID/x/y".into(),
            1,
        ),
        (
            "valid app protocol",
            |s| s["spec"]["ports"][0]["appProtocol"] = "HTTP".into(),
            0,
        ),
        (
            "valid custom app protocol",
            |s| s["spec"]["ports"][0]["appProtocol"] = "example.com/protocol".into(),
            0,
        ),
        (
            "invalid ip family",
            |s| s["spec"]["ipFamilies"] = json!(["not-a-valid-ip-family"]),
            1,
        ),
        (
            "invalid ip family policy",
            |s| s["spec"]["ipFamilyPolicy"] = "garbage".into(),
            1,
        ),
        (
            "invalid, more than two families",
            |s| {
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
                s["spec"]["ipFamilies"] = json!(["IPv4", "IPv6", "IPv4"]);
            },
            1,
        ),
        (
            "duplicate families",
            |s| {
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
                s["spec"]["ipFamilies"] = json!(["IPv6", "IPv6"]);
            },
            1,
        ),
        (
            "clusterIPs without clusterIP",
            |s| s["spec"]["clusterIPs"] = json!(["10.0.0.1"]),
            1,
        ),
        (
            "clusterIP without clusterIPs",
            |s| s["spec"]["clusterIP"] = "10.0.0.1".into(),
            1,
        ),
        (
            "clusterIPs[0] differs from clusterIP",
            |s| {
                ips(s, &["10.0.0.10"]);
                s["spec"]["clusterIP"] = "10.0.0.1".into();
            },
            1,
        ),
        (
            "more than two ips",
            |s| {
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
                ips(s, &["10.0.0.10", "2001::1", "10.0.0.11"]);
            },
            1,
        ),
        (
            "two ips of one family",
            |s| {
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
                ips(s, &["10.0.0.10", "10.0.0.11"]);
            },
            1,
        ),
        (
            "None with a second ip",
            |s| {
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
                ips(s, &["None", "10.0.0.1"]);
            },
            1,
        ),
        (
            "ip does not match the family",
            |s| {
                s["spec"]["ipFamilies"] = json!(["IPv6"]);
                ips(s, &["10.0.0.10"]);
            },
            1,
        ),
        (
            "valid dual stack ips",
            |s| {
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
                s["spec"]["ipFamilies"] = json!(["IPv6", "IPv4"]);
                ips(s, &["2001::1", "10.0.0.1"]);
            },
            0,
        ),
        (
            "externalTrafficPolicy on a service that is not externally accessible",
            |s| s["spec"]["externalTrafficPolicy"] = "Cluster".into(),
            1,
        ),
        (
            "externalTrafficPolicy missing on a NodePort service",
            |s| s["spec"]["type"] = "NodePort".into(),
            1,
        ),
        (
            "invalid externalTrafficPolicy",
            |s| {
                typed(s, "NodePort");
                s["spec"]["externalTrafficPolicy"] = "invalid".into();
            },
            1,
        ),
        (
            "healthCheckNodePort without need of one",
            |s| {
                balancer(s);
                s["spec"]["healthCheckNodePort"] = 34567.into();
            },
            1,
        ),
        (
            "healthCheckNodePort out of range",
            |s| {
                balancer(s);
                s["spec"]["externalTrafficPolicy"] = "Local".into();
                s["spec"]["healthCheckNodePort"] = 65536.into();
            },
            1,
        ),
        (
            "valid healthCheckNodePort",
            |s| {
                balancer(s);
                s["spec"]["externalTrafficPolicy"] = "Local".into();
                s["spec"]["healthCheckNodePort"] = 34567.into();
            },
            0,
        ),
        (
            "internalTrafficPolicy missing",
            |s| s["spec"]["internalTrafficPolicy"] = Value::Null,
            1,
        ),
        (
            "invalid internalTrafficPolicy",
            |s| s["spec"]["internalTrafficPolicy"] = "invalid".into(),
            1,
        ),
        (
            "internalTrafficPolicy Local",
            |s| s["spec"]["internalTrafficPolicy"] = "Local".into(),
            0,
        ),
        (
            "valid loadBalancerClass",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerClass"] = "test.com/test-load-balancer-class".into();
            },
            0,
        ),
        (
            "invalid loadBalancerClass",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerClass"] = "Bad/LoadBalancerClass".into();
            },
            1,
        ),
        (
            "loadBalancerClass on a ClusterIP service",
            |s| s["spec"]["loadBalancerClass"] = "test.com/test-load-balancer-class".into(),
            1,
        ),
        (
            "topology annotations that disagree",
            |s| {
                s["metadata"]["annotations"]["service.kubernetes.io/topology-aware-hints"] =
                    "original".into();
                s["metadata"]["annotations"]["service.kubernetes.io/topology-mode"] =
                    "different".into();
            },
            1,
        ),
        (
            "topology annotations that agree",
            |s| {
                s["metadata"]["annotations"]["service.kubernetes.io/topology-aware-hints"] =
                    "same".into();
                s["metadata"]["annotations"]["service.kubernetes.io/topology-mode"] = "same".into();
            },
            0,
        ),
        (
            "valid trafficDistribution",
            |s| s["spec"]["trafficDistribution"] = "PreferClose".into(),
            0,
        ),
        (
            "valid trafficDistribution PreferSameNode",
            |s| s["spec"]["trafficDistribution"] = "PreferSameNode".into(),
            0,
        ),
        (
            "invalid trafficDistribution",
            |s| s["spec"]["trafficDistribution"] = "Random".into(),
            1,
        ),
    ];
    for (name, tweak, expected) in cases {
        let mut service = valid();
        tweak(&mut service);
        let errors = validate_create(&service);
        assert_eq!(errors.len(), expected, "{name}: {:?}", bodies(&errors));
    }
}

#[test]
fn create_validation_texts() {
    let check = |tweak: Tweak, expected: &[&str]| {
        let mut service = valid();
        tweak(&mut service);
        assert_eq!(bodies(&validate_create(&service)), expected);
    };
    check(
        |s| {
            add_port(s, port("q", 8675, "TCP", 0));
        },
        &[
            "spec.ports[1]: Duplicate value: {\"Name\":\"\",\"Protocol\":\"TCP\",\
           \"AppProtocol\":null,\"Port\":8675,\"TargetPort\":0,\"NodePort\":0}",
        ],
    );
    check(
        |s| s["spec"]["type"] = "Bogus".into(),
        &[
            "spec.type: Unsupported value: \"Bogus\": supported values: \"ClusterIP\", \
           \"ExternalName\", \"LoadBalancer\", \"NodePort\"",
        ],
    );
    check(
        |s| {
            typed(s, "NodePort");
            headless(s);
        },
        &[
            "spec.clusterIPs[0]: Invalid value: \"None\": may not be set to 'None' for NodePort \
           services",
        ],
    );
    check(
        |s| {
            s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
            ips(s, &["10.0.0.10", "10.0.0.11"]);
        },
        &[
            "spec.clusterIPs: Invalid value: [\"10.0.0.10\",\"10.0.0.11\"]: may specify no more \
           than one IP for each IP family",
        ],
    );
    check(
        |s| {
            s["spec"]["sessionAffinity"] = "ClientIP".into();
            s["spec"]["sessionAffinityConfig"] = json!({"clientIP": {"timeoutSeconds": 0}});
        },
        &[
            "spec.sessionAffinityConfig.clientIP.timeoutSeconds: Invalid value: 0: must be \
           greater than 0 and less than 86400",
        ],
    );
    check(
        |s| s["spec"]["loadBalancerSourceRanges"] = json!(["1.2.3.0/24"]),
        &[
            "spec.LoadBalancerSourceRanges: Forbidden: may only be used when `type` is \
           'LoadBalancer'",
        ],
    );
    check(
        |s| {
            balancer(s);
            s["spec"]["allocateLoadBalancerNodePorts"] = Value::Null;
        },
        &["allocateLoadBalancerNodePorts: Required value"],
    );
}

#[test]
fn update_validation_as_upstream() {
    let cases: Vec<(&str, Tweak, Tweak, usize)> = vec![
        ("no change", |_| {}, |_| {}, 0),
        (
            "change name",
            |_| {},
            |s| s["spec"]["ports"][0]["name"] = "q".into(),
            0,
        ),
        (
            "change cluster IP",
            |s| ips(s, &["1.2.3.4"]),
            |s| ips(s, &["8.6.7.5"]),
            1,
        ),
        (
            "remove cluster IP",
            |s| ips(s, &["1.2.3.4"]),
            |s| {
                s["spec"]["clusterIP"] = "".into();
                s["spec"]["clusterIPs"] = Value::Null;
            },
            1,
        ),
        (
            "change affinity",
            |_| {},
            |s| {
                s["spec"]["sessionAffinity"] = "ClientIP".into();
                s["spec"]["sessionAffinityConfig"] = json!({"clientIP": {"timeoutSeconds": 90}});
            },
            0,
        ),
        ("change type", |_| {}, balancer, 0),
        ("remove type", |_| {}, |s| s["spec"]["type"] = "".into(), 1),
        (
            "change type -> nodeport",
            |_| {},
            |s| typed(s, "NodePort"),
            0,
        ),
        (
            "add loadBalancerSourceRanges",
            balancer,
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["10.0.0.0/8"]);
            },
            0,
        ),
        (
            "legacy loadBalancerSourceRanges stay valid",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["010.0.0.0/8"]);
            },
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["010.0.0.0/8"]);
            },
            0,
        ),
        (
            "new legacy loadBalancerSourceRanges are refused",
            balancer,
            |s| {
                balancer(s);
                s["spec"]["loadBalancerSourceRanges"] = json!(["010.0.0.0/8"]);
            },
            1,
        ),
        (
            "legacy clusterIP stays valid",
            |s| ips(s, &["001.002.003.004"]),
            |s| ips(s, &["001.002.003.004"]),
            0,
        ),
        (
            "legacy externalIPs stay valid",
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["001.002.003.004"]);
            },
            |s| {
                s["spec"]["externalTrafficPolicy"] = "Cluster".into();
                s["spec"]["externalIPs"] = json!(["001.002.003.004", "1.2.3.5"]);
            },
            0,
        ),
        (
            "Service with ClusterIP type cannot change its set ClusterIP",
            |s| ips(s, &["1.2.3.4"]),
            |s| ips(s, &["1.2.3.5"]),
            1,
        ),
        (
            "Service with ClusterIP type can change type to NodePort",
            |s| ips(s, &["1.2.3.4"]),
            |s| {
                typed(s, "NodePort");
                ips(s, &["1.2.3.4"]);
            },
            0,
        ),
        (
            "headless service can change families",
            |s| {
                headless(s);
                s["spec"]["ipFamilies"] = json!(["IPv4"]);
            },
            |s| {
                headless(s);
                s["spec"]["ipFamilies"] = json!(["IPv6"]);
            },
            0,
        ),
        (
            "ExternalName to ClusterIP with a new address",
            external_name,
            |s| ips(s, &["1.2.3.5"]),
            0,
        ),
        (
            "ClusterIP to ExternalName",
            |s| ips(s, &["1.2.3.4"]),
            external_name,
            0,
        ),
        (
            "primary family may not change",
            |s| {
                ips(s, &["1.2.3.4"]);
                s["spec"]["ipFamilies"] = json!(["IPv4"]);
            },
            |s| {
                ips(s, &["1.2.3.4"]);
                s["spec"]["ipFamilies"] = json!(["IPv6"]);
            },
            2,
        ),
        (
            "secondary ip is released only as SingleStack",
            |s| {
                ips(s, &["1.2.3.4", "2001::1"]);
                s["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
            },
            |s| {
                ips(s, &["1.2.3.4"]);
                s["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
            },
            1,
        ),
        (
            "secondary ip and family released as SingleStack",
            |s| {
                ips(s, &["1.2.3.4", "2001::1"]);
                s["spec"]["ipFamilies"] = json!(["IPv4", "IPv6"]);
                s["spec"]["ipFamilyPolicy"] = "RequireDualStack".into();
            },
            |s| {
                ips(s, &["1.2.3.4"]);
                s["spec"]["ipFamilies"] = json!(["IPv4"]);
                s["spec"]["ipFamilyPolicy"] = "SingleStack".into();
            },
            0,
        ),
        (
            "loadBalancerClass may not be added later",
            balancer,
            |s| {
                balancer(s);
                s["spec"]["loadBalancerClass"] = "test.com/class".into();
            },
            1,
        ),
        (
            "loadBalancerClass may be set when the type becomes LoadBalancer",
            |_| {},
            |s| {
                balancer(s);
                s["spec"]["loadBalancerClass"] = "test.com/class".into();
            },
            0,
        ),
        (
            "loadBalancerClass may not stay when the type stops being LoadBalancer",
            |s| {
                balancer(s);
                s["spec"]["loadBalancerClass"] = "test.com/class".into();
            },
            |s| s["spec"]["loadBalancerClass"] = "test.com/class".into(),
            2,
        ),
        (
            "healthCheckNodePort is immutable while it is needed",
            |s| {
                balancer(s);
                s["spec"]["externalTrafficPolicy"] = "Local".into();
                s["spec"]["healthCheckNodePort"] = 30001.into();
            },
            |s| {
                balancer(s);
                s["spec"]["externalTrafficPolicy"] = "Local".into();
                s["spec"]["healthCheckNodePort"] = 30002.into();
            },
            1,
        ),
    ];
    for (name, before, after, expected) in cases {
        let (mut old, mut new) = (valid(), valid());
        before(&mut old);
        after(&mut new);
        let errors = validate_update(&new, &old);
        assert_eq!(errors.len(), expected, "{name}: {:?}", bodies(&errors));
    }
}

#[test]
fn status_validation_as_upstream() {
    let with = |kind: &str, ingress: Value| {
        let mut service = valid();
        if kind == "LoadBalancer" {
            balancer(&mut service);
        }
        service["status"] = json!({"loadBalancer": {"ingress": ingress}});
        service
    };
    let cases = [
        (
            "LoadBalancer",
            json!([{"ip": "1.2.3.4", "ipMode": "VIP"}]),
            0,
        ),
        (
            "LoadBalancer",
            json!([{"ip": "1.2.3.4", "ipMode": "Proxy"}]),
            0,
        ),
        ("LoadBalancer", json!([{"ip": "1.2.3.4"}]), 1),
        (
            "LoadBalancer",
            json!([{"ip": "1.2.3.4", "ipMode": "invalid"}]),
            1,
        ),
        (
            "LoadBalancer",
            json!([{"ipMode": "VIP", "hostname": "a.example.com"}]),
            1,
        ),
        ("LoadBalancer", json!([{"hostname": "a.example.com"}]), 0),
        ("LoadBalancer", json!([{"hostname": "1.2.3.4"}]), 1),
        ("LoadBalancer", json!([{"hostname": "not_a_name"}]), 1),
        (
            "LoadBalancer",
            json!([{"ip": "001.002.003.004", "ipMode": "VIP"}]),
            1,
        ),
        (
            "LoadBalancer",
            json!([{"ip": "not-an-ip", "ipMode": "VIP"}]),
            1,
        ),
        ("ClusterIP", json!([{"ip": "1.2.3.4", "ipMode": "VIP"}]), 1),
        ("ClusterIP", json!([]), 0),
    ];
    for (kind, ingress, expected) in cases {
        let service = with(kind, ingress.clone());
        let errors = validate_status_update(&service, &valid());
        assert_eq!(
            errors.len(),
            expected,
            "{kind} {ingress}: {:?}",
            bodies(&errors)
        );
    }
    let old = with(
        "LoadBalancer",
        json!([{"ip": "001.002.003.004", "ipMode": "VIP"}]),
    );
    assert!(validate_status_update(&old, &old).is_empty());
}

static SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
static IP_ADDRESSES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "ipaddresses");

struct Fixture {
    registry: Registry,
    user: UserInfo,
}

async fn fixture_with(network: ServiceNetwork) -> Fixture {
    let config = Registry::store_config(Config::default());
    let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
    registry.set_service_network(network);
    registry.bootstrap().await.unwrap();
    Fixture {
        registry,
        user: system_user("test"),
    }
}

async fn fixture() -> Fixture {
    fixture_with(ServiceNetwork::new(&["10.0.0.0/24"], 30000..=30063).unwrap()).await
}

fn target(name: &str) -> ResourceRef {
    ResourceScope::namespaced(SERVICES.clone(), "default").object(name)
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn service(name: &str, spec: Value) -> Value {
    let mut object = json!({"metadata": {"name": name}});
    object["spec"] = spec;
    object
}

fn one_port() -> Value {
    json!([{"port": 80}])
}

impl Fixture {
    async fn create(&self, body: Value) -> Result<Value, Status> {
        self.registry
            .create(
                &self.user,
                &ResourceScope::namespaced(SERVICES.clone(), "default"),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| parse(&written.object))
    }

    async fn update(&self, body: &Value) -> Result<Value, Status> {
        let name = body["metadata"]["name"].as_str().unwrap();
        self.registry
            .update(
                &self.user,
                &target(name),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| parse(&written.object))
    }

    async fn delete(&self, name: &str) {
        self.registry
            .delete(&self.user, &target(name), &DeleteOptions::default())
            .await
            .unwrap();
    }

    fn address(&self, ip: &str) -> Option<Value> {
        self.registry
            .get(&ResourceScope::all(IP_ADDRESSES.clone()).object(ip))
            .ok()
            .map(|bytes| parse(&bytes))
    }

    fn port_is_held(&self, port: i64) -> bool {
        let key = format!("/core/servicenodeports/{port}");
        self.registry.store().get(key.as_bytes()).is_some()
    }
}

#[tokio::test]
async fn a_cluster_ip_service_is_defaulted_and_gets_an_address() {
    let f = fixture().await;
    let created = f
        .create(service(
            "web",
            json!({"ports": one_port(), "selector": {"app": "web"}}),
        ))
        .await
        .unwrap();
    let spec = &created["spec"];
    let ip = spec["clusterIP"].as_str().unwrap();
    assert!(ip.starts_with("10.0.0."), "{ip}");
    assert_eq!(spec["clusterIPs"], json!([ip]));
    assert_eq!(spec["ipFamilies"], json!(["IPv4"]));
    assert_eq!(spec["ipFamilyPolicy"], "SingleStack");
    assert_eq!(spec["type"], "ClusterIP");
    assert_eq!(spec["sessionAffinity"], "None");
    assert_eq!(spec["internalTrafficPolicy"], "Cluster");
    assert_eq!(
        spec["ports"],
        json!([{"port": 80, "protocol": "TCP", "targetPort": 80}])
    );
    assert_eq!(created["status"], json!({"loadBalancer": {}}));
    assert!(created["metadata"].get("generation").is_none());

    let address = f.address(ip).unwrap();
    assert_eq!(
        address["spec"]["parentRef"],
        json!({"resource": "services", "namespace": "default", "name": "web"})
    );
    assert_eq!(
        address["metadata"]["labels"],
        json!({
            "ipaddress.kubernetes.io/ip-family": "IPv4",
            "ipaddress.kubernetes.io/managed-by": "ipallocator.k8s.io",
        })
    );
    assert_eq!(
        address["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );

    f.delete("web").await;
    assert!(f.address(ip).is_none());
}

#[tokio::test]
async fn the_address_of_cluster_dns_is_only_for_the_namespace_it_runs_in() {
    let dns = "10.0.0.2";
    let network = ServiceNetwork::new(&["10.0.0.0/29"], 30000..=30063)
        .unwrap()
        .with_cluster_dns(Some(dns.parse().unwrap()));
    let f = fixture_with(network).await;
    let wanted = |name: &str| service(name, json!({"ports": one_port(), "clusterIP": dns}));
    let refused = f.create(wanted("tenant")).await.unwrap_err();
    assert_eq!(
        refused.message,
        "Service \"tenant\" is invalid: spec.clusterIPs: Invalid value: [\"10.0.0.2\"]: failed \
         to allocate IP 10.0.0.2: provided IP is already allocated"
    );
    // A Service that names no address does not get it either, not even as the last one.
    let mut last = None;
    for n in 0..8 {
        let any = service(&format!("any-{n}"), json!({"ports": one_port()}));
        match f.create(any).await {
            Ok(created) => assert_ne!(created["spec"]["clusterIP"], dns),
            Err(full) => last = Some(full),
        }
    }
    assert!(last.unwrap().message.contains("range is full"));

    let created = f
        .registry
        .create(
            &f.user,
            &ResourceScope::namespaced(SERVICES.clone(), "kube-system"),
            wanted("kube-dns").to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(parse(&created.object)["spec"]["clusterIP"], dns);
}

#[tokio::test]
async fn a_requested_address_is_taken_once_and_only_from_the_range() {
    let f = fixture().await;
    let wanted =
        |name: &str, ip: &str| service(name, json!({"ports": one_port(), "clusterIP": ip}));
    let first = f.create(wanted("a", "10.0.0.7")).await.unwrap();
    assert_eq!(first["spec"]["clusterIPs"], json!(["10.0.0.7"]));

    let taken = f.create(wanted("b", "10.0.0.7")).await.unwrap_err();
    assert_eq!(
        taken.message,
        "Service \"b\" is invalid: spec.clusterIPs: Invalid value: [\"10.0.0.7\"]: failed to \
         allocate IP 10.0.0.7: provided IP is already allocated"
    );
    let outside = f.create(wanted("b", "10.1.0.7")).await.unwrap_err();
    assert_eq!(
        outside.message,
        "Service \"b\" is invalid: spec.clusterIPs: Invalid value: [\"10.1.0.7\"]: failed to \
         allocate IP 10.1.0.7: the provided network does not match the current range"
    );
    let broadcast = f.create(wanted("b", "10.0.0.255")).await.unwrap_err();
    assert_eq!(
        broadcast.message,
        "Service \"b\" is invalid: spec.clusterIPs: Invalid value: [\"10.0.0.255\"]: failed to \
         allocate IP 10.0.0.255: the provided IP (10.0.0.255) is not in the valid range. The \
         range of valid IPs is 10.0.0.0/24"
    );

    f.delete("a").await;
    f.create(wanted("b", "10.0.0.7")).await.unwrap();
}

#[tokio::test]
async fn addresses_are_unique_until_the_range_is_full() {
    let f = fixture_with(ServiceNetwork::new(&["10.0.0.0/29"], 30000..=30063).unwrap()).await;
    let mut seen = Vec::new();
    for i in 0..6 {
        let created = f
            .create(service(&format!("s{i}"), json!({"ports": one_port()})))
            .await
            .unwrap();
        let ip = created["spec"]["clusterIP"].as_str().unwrap().to_owned();
        assert!(!seen.contains(&ip), "{ip} given twice");
        seen.push(ip);
    }
    seen.sort();
    assert_eq!(
        seen,
        [
            "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"
        ]
    );
    let full = f
        .create(service("s6", json!({"ports": one_port()})))
        .await
        .unwrap_err();
    assert_eq!(full.code, 500);
    assert!(
        full.message
            .contains("failed to allocate a serviceIP for Service \"s6\": range is full"),
        "{}",
        full.message
    );
}

#[tokio::test]
async fn headless_and_external_name_services_hold_no_address() {
    let f = fixture().await;
    let headless = f
        .create(service(
            "h",
            json!({"clusterIP": "None", "selector": {"a": "b"}}),
        ))
        .await
        .unwrap();
    assert_eq!(headless["spec"]["clusterIPs"], json!(["None"]));
    assert_eq!(headless["spec"]["ipFamilies"], json!(["IPv4"]));
    assert_eq!(headless["spec"]["ipFamilyPolicy"], "SingleStack");

    let unselected = f
        .create(service("u", json!({"clusterIP": "None"})))
        .await
        .unwrap();
    assert_eq!(unselected["spec"]["ipFamilies"], json!(["IPv4", "IPv6"]));
    assert_eq!(unselected["spec"]["ipFamilyPolicy"], "RequireDualStack");

    let external = f
        .create(service(
            "e",
            json!({"type": "ExternalName", "externalName": "example.com"}),
        ))
        .await
        .unwrap();
    let spec = external["spec"].as_object().unwrap();
    for absent in [
        "clusterIP",
        "clusterIPs",
        "ipFamilies",
        "ipFamilyPolicy",
        "internalTrafficPolicy",
    ] {
        assert!(!spec.contains_key(absent), "{absent}");
    }
}

#[tokio::test]
async fn families_the_cluster_lacks_are_refused() {
    let f = fixture().await;
    let dual = f
        .create(service(
            "d",
            json!({"ports": one_port(), "ipFamilyPolicy": "RequireDualStack"}),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        dual.message,
        "Service \"d\" is invalid: spec.ipFamilyPolicy: Invalid value: \"RequireDualStack\": \
         this cluster is not configured for dual-stack services"
    );
    let v6 = f
        .create(service(
            "d",
            json!({"ports": one_port(), "ipFamilies": ["IPv6"]}),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        v6.message,
        "Service \"d\" is invalid: spec.ipFamilies[0]: Invalid value: \"IPv6\": not configured \
         on this cluster"
    );
    let address = f
        .create(service(
            "d",
            json!({"ports": one_port(), "clusterIP": "2001:db8::1"}),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        address.message,
        "Service \"d\" is invalid: spec.clusterIPs[0]: Invalid value: [\"2001:db8::1\"]: IPv6 \
         is not configured on this cluster"
    );
    let preferred = f
        .create(service(
            "p",
            json!({"ports": one_port(), "ipFamilyPolicy": "PreferDualStack"}),
        ))
        .await
        .unwrap();
    assert_eq!(preferred["spec"]["ipFamilies"], json!(["IPv4"]));
}

#[tokio::test]
async fn node_ports_are_allocated_shared_per_port_and_released() {
    let f = fixture().await;
    let created = f
        .create(service(
            "np",
            json!({
                "type": "NodePort",
                "ports": [
                    {"name": "tcp", "port": 53, "protocol": "TCP"},
                    {"name": "udp", "port": 53, "protocol": "UDP"},
                    {"name": "web", "port": 80, "nodePort": 30007},
                ],
            }),
        ))
        .await
        .unwrap();
    let ports = created["spec"]["ports"].as_array().unwrap();
    let dns = ports[0]["nodePort"].as_i64().unwrap();
    assert!((30000..=30063).contains(&dns), "{dns}");
    assert_eq!(ports[1]["nodePort"], dns);
    assert_eq!(ports[2]["nodePort"], 30007);
    assert_eq!(created["spec"]["externalTrafficPolicy"], "Cluster");
    assert!(f.port_is_held(dns) && f.port_is_held(30007));

    let taken = f
        .create(service(
            "other",
            json!({"type": "NodePort", "ports": [{"port": 80, "nodePort": 30007}]}),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        taken.message,
        "Service \"other\" is invalid: spec.ports[0].nodePort: Invalid value: 30007: provided \
         port is already allocated"
    );
    let outside = f
        .create(service(
            "other",
            json!({"type": "NodePort", "ports": [{"port": 80, "nodePort": 80}]}),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        outside.message,
        "Service \"other\" is invalid: spec.ports[0].nodePort: Invalid value: 80: provided port \
         is not in the valid range. The range of valid ports is 30000-30063"
    );

    f.delete("np").await;
    assert!(!f.port_is_held(dns) && !f.port_is_held(30007));
    f.create(service(
        "other",
        json!({"type": "NodePort", "ports": [{"port": 80, "nodePort": 30007}]}),
    ))
    .await
    .unwrap();
}

#[tokio::test]
async fn the_node_port_range_fills_up() {
    let f = fixture_with(ServiceNetwork::new(&["10.0.0.0/24"], 30000..=30002).unwrap()).await;
    let node_port = |name: &str| service(name, json!({"type": "NodePort", "ports": one_port()}));
    let mut seen = Vec::new();
    for name in ["a", "b", "c"] {
        let created = f.create(node_port(name)).await.unwrap();
        seen.push(created["spec"]["ports"][0]["nodePort"].as_i64().unwrap());
    }
    seen.sort_unstable();
    assert_eq!(seen, [30000, 30001, 30002]);
    let full = f.create(node_port("d")).await.unwrap_err();
    assert_eq!(full.code, 500);
    assert!(
        full.message
            .contains("failed to allocate a nodePort: range is full")
    );
    // The address the refused Service would have had is not held either.
    assert_eq!(
        f.registry
            .list(
                &ResourceScope::all(IP_ADDRESSES.clone()),
                &Default::default()
            )
            .unwrap()
            .items
            .len(),
        3
    );
}

#[tokio::test]
async fn ports_of_the_cluster_itself_are_no_node_ports() {
    let network = ServiceNetwork::new(&["10.0.0.0/24"], 10250..=10257)
        .unwrap()
        .with_own_ports([6443, 10250, 10256].into());
    let f = fixture_with(network).await;
    for own in [10250, 10256] {
        let ports = json!([{"port": 80, "nodePort": own}]);
        let refused = f
            .create(service("own", json!({"type": "NodePort", "ports": ports})))
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422);
        assert!(
            refused.message.contains("belongs to the servers or nodes"),
            "{}",
            refused.message
        );
    }
    let checked = service(
        "checked",
        json!({
            "type": "LoadBalancer",
            "externalTrafficPolicy": "Local",
            "healthCheckNodePort": 10256,
            "ports": one_port(),
        }),
    );
    assert!(f.create(checked).await.is_err());

    let mut given = Vec::new();
    for name in ["a", "b", "c", "d", "e", "f"] {
        let created = f
            .create(service(
                name,
                json!({"type": "NodePort", "ports": one_port()}),
            ))
            .await
            .unwrap();
        given.push(created["spec"]["ports"][0]["nodePort"].as_i64().unwrap());
    }
    given.sort_unstable();
    assert_eq!(given, [10251, 10252, 10253, 10254, 10255, 10257]);
    let full = f
        .create(service(
            "g",
            json!({"type": "NodePort", "ports": one_port()}),
        ))
        .await
        .unwrap_err();
    assert!(full.message.contains("range is full"), "{}", full.message);
}

#[tokio::test]
async fn type_changes_allocate_and_release() {
    let f = fixture().await;
    let created = f
        .create(service("t", json!({"ports": one_port()})))
        .await
        .unwrap();
    let ip = created["spec"]["clusterIP"].as_str().unwrap().to_owned();

    // ClusterIP -> NodePort: a node port appears, the address stays.
    let mut wanted = created.clone();
    wanted["spec"]["type"] = "NodePort".into();
    let node = f.update(&wanted).await.unwrap();
    let node_port = node["spec"]["ports"][0]["nodePort"].as_i64().unwrap();
    assert_eq!(node["spec"]["clusterIP"], ip.as_str());
    assert_eq!(node["spec"]["externalTrafficPolicy"], "Cluster");
    assert!(f.port_is_held(node_port));

    // An update that leaves the node port out keeps it.
    let mut same = node.clone();
    same["spec"]["ports"][0]
        .as_object_mut()
        .unwrap()
        .remove("nodePort");
    let kept = f.update(&same).await.unwrap();
    assert_eq!(kept["spec"]["ports"][0]["nodePort"], node_port);
    assert_eq!(
        kept["metadata"]["resourceVersion"],
        node["metadata"]["resourceVersion"]
    );

    // NodePort -> LoadBalancer with local traffic: a health check port.
    let mut wanted = kept.clone();
    wanted["spec"]["type"] = "LoadBalancer".into();
    wanted["spec"]["externalTrafficPolicy"] = "Local".into();
    let balancer = f.update(&wanted).await.unwrap();
    let health = balancer["spec"]["healthCheckNodePort"].as_i64().unwrap();
    assert_ne!(health, node_port);
    assert_eq!(balancer["spec"]["allocateLoadBalancerNodePorts"], true);
    assert_eq!(balancer["spec"]["ports"][0]["nodePort"], node_port);
    assert!(f.port_is_held(health));

    // LoadBalancer -> ClusterIP: both ports go, and their fields with them.
    let mut wanted = balancer.clone();
    wanted["spec"]["type"] = "ClusterIP".into();
    let cluster = f.update(&wanted).await.unwrap();
    let spec = cluster["spec"].as_object().unwrap();
    for absent in [
        "healthCheckNodePort",
        "externalTrafficPolicy",
        "allocateLoadBalancerNodePorts",
    ] {
        assert!(!spec.contains_key(absent), "{absent}");
    }
    assert!(cluster["spec"]["ports"][0].get("nodePort").is_none());
    assert!(!f.port_is_held(node_port) && !f.port_is_held(health));
    assert_eq!(cluster["spec"]["clusterIP"], ip.as_str());

    // ClusterIP -> ExternalName: the address goes.
    let mut wanted = cluster.clone();
    wanted["spec"]["type"] = "ExternalName".into();
    wanted["spec"]["externalName"] = "example.com".into();
    let external = f.update(&wanted).await.unwrap();
    assert!(external["spec"].get("clusterIP").is_none());
    assert!(external["spec"].get("clusterIPs").is_none());
    assert!(external["spec"].get("ipFamilies").is_none());
    assert!(f.address(&ip).is_none());

    // ExternalName -> ClusterIP: a new address.
    let mut wanted = external.clone();
    wanted["spec"]["type"] = "ClusterIP".into();
    wanted["spec"]
        .as_object_mut()
        .unwrap()
        .remove("externalName");
    let back = f.update(&wanted).await.unwrap();
    let new_ip = back["spec"]["clusterIP"].as_str().unwrap();
    assert!(f.address(new_ip).is_some());
    assert_eq!(back["spec"]["ipFamilies"], json!(["IPv4"]));

    // The address may not change, nor go away, while the type keeps one.
    let mut wanted = back.clone();
    wanted["spec"]["clusterIP"] = "10.0.0.99".into();
    wanted["spec"]["clusterIPs"] = json!(["10.0.0.99"]);
    let refused = f.update(&wanted).await.unwrap_err();
    assert!(
        refused.message.contains(
            "spec.clusterIPs[0]: Invalid value: [\"10.0.0.99\"]: may not change once set"
        ),
        "{}",
        refused.message
    );
    let mut wanted = back.clone();
    wanted["spec"].as_object_mut().unwrap().remove("clusterIP");
    wanted["spec"].as_object_mut().unwrap().remove("clusterIPs");
    let unchanged = f.update(&wanted).await.unwrap();
    assert_eq!(unchanged["spec"]["clusterIP"], new_ip);
}

#[tokio::test]
async fn node_ports_change_with_the_ports() {
    let f = fixture().await;
    let created = f
        .create(service(
            "p",
            json!({"type": "NodePort", "ports": [
                {"name": "a", "port": 80, "nodePort": 30001},
                {"name": "b", "port": 81, "nodePort": 30002},
            ]}),
        ))
        .await
        .unwrap();
    let mut wanted = created.clone();
    wanted["spec"]["ports"] = json!([
        {"name": "a", "port": 80, "nodePort": 30003},
        {"name": "c", "port": 82},
    ]);
    let updated = f.update(&wanted).await.unwrap();
    let dynamic = updated["spec"]["ports"][1]["nodePort"].as_i64().unwrap();
    assert!(f.port_is_held(30003) && f.port_is_held(dynamic));
    assert!(!f.port_is_held(30001) && !f.port_is_held(30002));

    let balancer = f
        .create(service(
            "lb",
            json!({"type": "LoadBalancer", "allocateLoadBalancerNodePorts": false, "ports": one_port()}),
        ))
        .await
        .unwrap();
    assert!(balancer["spec"]["ports"][0].get("nodePort").is_none());
    assert!(balancer["spec"].get("healthCheckNodePort").is_none());
}

#[tokio::test]
async fn status_is_written_through_its_subresource_only() {
    let f = fixture().await;
    let created = f
        .create(service(
            "lb",
            json!({"type": "LoadBalancer", "ports": one_port()}),
        ))
        .await
        .unwrap();
    let mut wanted = created.clone();
    wanted["status"] = json!({"loadBalancer": {"ingress": [{"ip": "192.0.2.1"}]}});
    wanted["spec"]["sessionAffinity"] = "ClientIP".into();
    let status = target("lb").subresource("status");
    let written = f
        .registry
        .update(
            &f.user,
            &status,
            wanted.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .map(|written| parse(&written.object))
        .unwrap();
    assert_eq!(
        written["status"]["loadBalancer"]["ingress"],
        json!([{"ip": "192.0.2.1", "ipMode": "VIP"}])
    );
    assert_eq!(written["spec"], created["spec"]);

    // Leaving the type drops the load balancer's status.
    let mut wanted = written.clone();
    wanted["spec"]["type"] = "ClusterIP".into();
    let cluster = f.update(&wanted).await.unwrap();
    assert_eq!(cluster["status"], json!({"loadBalancer": {}}));
}

#[tokio::test]
async fn a_range_that_is_going_away_gives_no_addresses() {
    let f = fixture().await;
    let cidrs = GroupVersionResource::from_static("networking.k8s.io", "v1", "servicecidrs");
    let scope = ResourceScope::all(cidrs);
    f.registry
        .create(
            &f.user,
            &scope,
            json!({"metadata": {"name": "second"}, "spec": {"cidrs": ["10.9.0.0/24"]}})
                .to_string()
                .as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let wanted =
        |name: &str, ip: &str| service(name, json!({"ports": one_port(), "clusterIP": ip}));
    f.create(wanted("a", "10.9.0.5")).await.unwrap();

    let mut second = parse(&f.registry.get(&scope.object("second")).unwrap());
    second["status"] = json!({"conditions": [{
        "type": "Ready", "status": "False", "reason": "Terminating", "message": "",
        "lastTransitionTime": "2026-01-01T00:00:00Z",
    }]});
    let status = scope.object("second").subresource("status");
    f.registry
        .update(
            &f.user,
            &status,
            second.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let refused = f.create(wanted("b", "10.9.0.6")).await.unwrap_err();
    assert!(
        refused
            .message
            .contains("the provided network does not match the current range")
    );
}

const NOW: i64 = 1_767_225_600;

/// A Service of namespace `bar` as it lies in the store.
fn stored_service(name: &str, spec: &Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": "bar", "uid": name},
        "spec": spec,
    })
}

fn stored_address(ip: &str, resource: &str, name: &str) -> Value {
    let family = if ip.contains(':') { "IPv6" } else { "IPv4" };
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "IPAddress",
        "metadata": {
            "name": ip,
            "uid": ip,
            "creationTimestamp": Time::from_unix(NOW).to_string(),
            "labels": {
                "ipaddress.kubernetes.io/ip-family": family,
                "ipaddress.kubernetes.io/managed-by": "ipallocator.k8s.io",
            },
        },
        "spec": {"parentRef": {"resource": resource, "namespace": "bar", "name": name}},
    })
}

fn told(findings: &[ClaimFinding]) -> Vec<String> {
    findings
        .iter()
        .map(|found| format!("{} {}", found.reason, found.message))
        .collect()
}

impl Fixture {
    async fn put_bytes(&self, key: &str, value: &'static [u8]) {
        let op = Op::Put {
            key: key.to_owned().into(),
            value: value.into(),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        self.registry.commit(vec![op]).await.unwrap();
    }

    /// Writes past everything that keeps claims and Services in step.
    async fn put(&self, gvr: &GroupVersionResource, namespace: Option<&str>, object: &Value) {
        let name = object["metadata"]["name"].as_str().unwrap();
        let encoding = encode(object).unwrap();
        let op = Op::Put {
            key: self.registry.resource(gvr).unwrap().key(namespace, name),
            value: encoding.bytes.clone(),
            revision_at: Some(encoding.rv_offset),
            expect: Expect::Any,
            ttl: None,
        };
        self.registry.commit(vec![op]).await.unwrap();
    }

    async fn repaired_ips(&self, later: i64) -> Vec<String> {
        let now = Time::from_unix(NOW + later);
        let findings = repair(&self.registry, now, &|| true).await;
        assert!(findings.failure.is_none());
        told(&findings.cluster_ips)
    }

    async fn repaired_ports(&self) -> Vec<String> {
        let now = Time::from_unix(NOW);
        let findings = repair(&self.registry, now, &|| true).await;
        assert!(findings.failure.is_none());
        told(&findings.node_ports)
    }
}

async fn repairable() -> Fixture {
    fixture_with(ServiceNetwork::new(&["10.0.0.0/16", "2001:db8::/64"], 100..=200).unwrap()).await
}

struct Repair {
    name: &'static str,
    services: &'static [(&'static str, &'static [&'static str])],
    /// Address, resource and name of what it is for.
    addresses: &'static [(&'static str, &'static str, &'static str)],
    later: i64,
    /// The addresses there afterwards, and the Service each is for.
    left: &'static [(&'static str, &'static str)],
    told: &'static [&'static str],
}

const UNCHANGED: Repair = Repair {
    name: "",
    services: &[],
    addresses: &[],
    later: 0,
    left: &[],
    told: &[],
};

#[tokio::test]
async fn cluster_ip_claims_are_repaired_as_upstream() {
    let cases = [
        Repair {
            name: "no changes needed",
            services: &[("test-svc", &["10.0.1.1", "2001:db8::10"])],
            addresses: &[
                ("10.0.1.1", "services", "test-svc"),
                ("2001:db8::10", "services", "test-svc"),
            ],
            left: &[("10.0.1.1", "test-svc"), ("2001:db8::10", "test-svc")],
            ..UNCHANGED
        },
        Repair {
            name: "create dual stack",
            services: &[("test-svc", &["10.0.1.1", "2001:db8::10"])],
            left: &[("10.0.1.1", "test-svc"), ("2001:db8::10", "test-svc")],
            told: &[
                "ClusterIPNotAllocated Cluster IP [IPv4]: 10.0.1.1 is not allocated; repairing",
                "ClusterIPNotAllocated Cluster IP [IPv6]: 2001:db8::10 is not allocated; repairing",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "create from a secondary range",
            services: &[("test-svc", &["192.168.1.1"])],
            left: &[("192.168.1.1", "test-svc")],
            told: &[
                "ClusterIPNotAllocated Cluster IP [IPv4]: 192.168.1.1 is not allocated; repairing",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "wrong references",
            services: &[("test-svc", &["10.0.1.1", "2001:db8::10"])],
            addresses: &[
                ("10.0.1.1", "services", "test-svc2"),
                ("2001:db8::10", "gateways", "test-svc"),
            ],
            left: &[("10.0.1.1", "test-svc"), ("2001:db8::10", "test-svc")],
            told: &[
                "ClusterIPNotAllocated the ClusterIP [IPv4]: 10.0.1.1 for Service bar/test-svc \
                 has a wrong reference; repairing",
                "ClusterIPNotAllocated the ClusterIP [IPv6]: 2001:db8::10 for Service \
                 bar/test-svc has a wrong reference; repairing",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "one IP out of range",
            services: &[("test-svc", &["192.168.2.1", "2001:db8::10"])],
            addresses: &[
                ("192.168.2.1", "services", "test-svc"),
                ("2001:db8::10", "services", "test-svc"),
            ],
            left: &[("192.168.2.1", "test-svc"), ("2001:db8::10", "test-svc")],
            told: &[
                "ClusterIPOutOfRange Cluster IP [IPv4]: 192.168.2.1 is not within any configured \
                 Service CIDR; please recreate service",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "orphan within the grace period",
            addresses: &[("10.0.1.1", "services", "test-svc")],
            left: &[("10.0.1.1", "test-svc")],
            ..UNCHANGED
        },
        Repair {
            name: "orphan after the grace period",
            addresses: &[("10.0.1.1", "services", "test-svc")],
            later: 70,
            told: &[
                "IPAddressNotAllocated IPAddress: 10.0.1.1 for Service bar/test-svc appears to \
                 have leaked: cleaning up",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "network address",
            services: &[("test-svc", &["10.0.0.0"])],
            addresses: &[("10.0.0.0", "services", "test-svc")],
            left: &[("10.0.0.0", "test-svc")],
            told: &[
                "ClusterIPOutOfRange Cluster IP [IPv4]: 10.0.0.0 is not within any configured \
                 Service CIDR; please recreate service",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "broadcast address",
            services: &[("test-svc", &["10.0.255.255"])],
            addresses: &[("10.0.255.255", "services", "test-svc")],
            left: &[("10.0.255.255", "test-svc")],
            told: &[
                "ClusterIPOutOfRange Cluster IP [IPv4]: 10.0.255.255 is not within any configured \
                 Service CIDR; please recreate service",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "IPv6 subnet address",
            services: &[("test-svc", &["2001:db8::"])],
            addresses: &[("2001:db8::", "services", "test-svc")],
            left: &[("2001:db8::", "test-svc")],
            told: &[
                "ClusterIPOutOfRange Cluster IP [IPv6]: 2001:db8:: is not within any configured \
                 Service CIDR; please recreate service",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "last IPv6 address",
            services: &[("test-svc", &["2001:db8::ffff:ffff:ffff:ffff"])],
            addresses: &[("2001:db8::ffff:ffff:ffff:ffff", "services", "test-svc")],
            left: &[("2001:db8::ffff:ffff:ffff:ffff", "test-svc")],
            ..UNCHANGED
        },
        Repair {
            name: "two addresses for one Service",
            services: &[("test-svc", &["10.0.1.1"])],
            addresses: &[
                ("10.0.1.1", "services", "test-svc"),
                ("10.0.1.2", "services", "test-svc"),
            ],
            left: &[("10.0.1.1", "test-svc")],
            told: &[
                "IPAddressWrongReference IPAddress: 10.0.1.2 for Service bar/test-svc has a wrong \
                 reference; cleaning up",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "two Services with one address",
            services: &[("test-svc", &["10.0.1.1"]), ("test-svc2", &["10.0.1.1"])],
            addresses: &[("10.0.1.1", "services", "test-svc2")],
            left: &[("10.0.1.1", "test-svc2")],
            told: &[
                "ClusterIPAlreadyAllocated Cluster IP [IPv4]:10.0.1.1 was assigned to multiple \
                 services; please recreate service",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "address for something else",
            addresses: &[("10.0.1.1", "gateways", "test")],
            told: &[
                "IPAddressNotAllocated IPAddress 10.0.1.1 appears to have been modified, not \
                 referencing a Service &ParentReference{Group:,Resource:gateways,Namespace:bar,\
                 Name:test,}: cleaning up",
            ],
            ..UNCHANGED
        },
        Repair {
            name: "not an address",
            services: &[("test-svc", &["10.0.1.x"])],
            told: &[
                "ClusterIPNotValid Cluster IP 10.0.1.x is not a valid IP; please recreate Service",
            ],
            ..UNCHANGED
        },
    ];
    let cidrs = GroupVersionResource::from_static("networking.k8s.io", "v1", "servicecidrs");
    let custom = json!({"metadata": {"name": "custom"}, "spec": {"cidrs": ["192.168.1.0/24"]}});
    for case in cases {
        let f = repairable().await;
        f.put(&cidrs, None, &custom).await;
        for (name, ips) in case.services {
            let service = stored_service(name, &json!({"clusterIP": ips[0], "clusterIPs": ips}));
            f.put(&SERVICES, Some("bar"), &service).await;
        }
        for (ip, resource, name) in case.addresses {
            let address = stored_address(ip, resource, name);
            f.put(&IP_ADDRESSES, None, &address).await;
        }
        assert_eq!(f.repaired_ips(case.later).await, case.told, "{}", case.name);
        let addresses = f.registry.resource(&IP_ADDRESSES).unwrap();
        let count = usize::try_from(f.registry.object_count(&addresses)).unwrap();
        assert_eq!(count, case.left.len(), "{}", case.name);
        for (ip, service) in case.left {
            let address = f.address(ip).unwrap();
            let parent = json!({"resource": "services", "namespace": "bar", "name": service});
            assert_eq!(address["spec"]["parentRef"], parent, "{}", case.name);
        }
    }
}

#[tokio::test]
async fn a_claim_is_relabelled_in_place_and_a_foreign_one_left_alone() {
    let f = repairable().await;
    let spec = json!({"clusterIP": "10.0.1.1", "clusterIPs": ["10.0.1.1"]});
    let service = stored_service("test-svc", &spec);
    f.put(&SERVICES, Some("bar"), &service).await;
    for ip in ["10.0.1.1", "10.0.1.2"] {
        let mut address = stored_address(ip, "services", "test-svc");
        address["metadata"]["labels"] = Value::Null;
        f.put(&IP_ADDRESSES, None, &address).await;
    }
    assert_eq!(f.repaired_ips(70).await, [""; 0]);
    let held = f.address("10.0.1.1").unwrap();
    let expected = stored_address("10.0.1.1", "services", "test-svc");
    assert_eq!(held["metadata"]["labels"], expected["metadata"]["labels"]);
    assert_eq!(held["metadata"]["uid"], "10.0.1.1");
    assert!(f.address("10.0.1.2").is_some());
}

#[tokio::test]
async fn a_deleted_address_comes_back_and_cannot_be_taken_meanwhile() {
    let f = fixture().await;
    let body = service("web", json!({"ports": one_port(), "clusterIP": "10.0.0.9"}));
    f.create(body).await.unwrap();
    assert!(told(&f.registry.repair_service_claims(&|| true).await.cluster_ips).is_empty());
    let target = ResourceScope::all(IP_ADDRESSES.clone()).object("10.0.0.9");
    f.registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(
        told(&f.registry.repair_service_claims(&|| true).await.cluster_ips),
        ["ClusterIPNotAllocated Cluster IP [IPv4]: 10.0.0.9 is not allocated; repairing"]
    );
    let body = service(
        "thief",
        json!({"ports": one_port(), "clusterIP": "10.0.0.9"}),
    );
    assert!(f.create(body).await.is_err());
    f.delete("web").await;
    assert!(f.address("10.0.0.9").is_none());
}

#[tokio::test]
async fn node_port_claims_are_repaired_as_upstream() {
    let f = repairable().await;
    let services = [
        ("five", json!({"ports": [{"nodePort": 111}]})),
        ("four", json!({"ports": [{}]})),
        ("one", json!({"ports": [{"nodePort": 111}]})),
        ("six", json!({"healthCheckNodePort": 144})),
        ("three", json!({"ports": [{"nodePort": 201}]})),
        (
            "two",
            json!({"ports": [{"nodePort": 122}, {"nodePort": 133}]}),
        ),
    ];
    for (name, spec) in &services {
        let service = stored_service(name, spec);
        f.put(&SERVICES, Some("bar"), &service).await;
    }
    let leaked = Op::Put {
        key: "/core/servicenodeports/150".into(),
        value: "bar/gone".into(),
        revision_at: None,
        expect: Expect::Absent,
        ttl: None,
    };
    f.registry.commit(vec![leaked]).await.unwrap();
    let twice = "PortAlreadyAllocated Port 111 was assigned to multiple services; please recreate \
                 service";
    let outside = "PortOutOfRange Port 201 is not within the port range 100-200; please recreate \
                   service";
    assert_eq!(
        f.repaired_ports().await,
        [
            "PortNotAllocated Port 111 is not allocated; repairing",
            twice,
            "PortNotAllocated Port 144 is not allocated; repairing",
            outside,
            "PortNotAllocated Port 122 is not allocated; repairing",
            "PortNotAllocated Port 133 is not allocated; repairing",
        ]
    );
    let held: Vec<i64> = (100..=201).filter(|port| f.port_is_held(*port)).collect();
    assert_eq!(held, [111, 122, 133, 144]);
    assert_eq!(f.repaired_ports().await, [twice, outside]);
}

const SERVICE_UNREAD: &str = "UnknownError The Service cannot be read from the store; no cluster \
                              IP is released while that is so";

#[tokio::test]
async fn nothing_is_released_while_a_service_cannot_be_read() {
    let one_ip = |ip: &str| json!({"clusterIP": ip, "clusterIPs": [ip]});
    let broken: [&[u8]; 3] = [
        b"{",
        br#"{"metadata": {}, "spec": {"clusterIPs": "10.0.1.1"}}"#,
        br#"{"metadata": {}, "spec": {"ports": [{"nodePort": "111"}]}}"#,
    ];
    for bytes in broken {
        let f = repairable().await;
        f.put_bytes("/core/services/bar/broken", bytes).await;
        for (name, ip) in [
            ("lost", "10.0.1.2"),
            ("wrong", "10.0.1.3"),
            ("same", "10.0.1.1"),
        ] {
            let mut spec = one_ip(ip);
            if name == "lost" {
                spec["ports"] = json!([{"nodePort": 122}]);
            }
            let service = stored_service(name, &spec);
            f.put(&SERVICES, Some("bar"), &service).await;
        }
        for (ip, resource, name) in [
            ("10.0.1.1", "services", "broken"),
            ("10.0.1.3", "services", "gone"),
            ("10.0.1.4", "services", "gone"),
            ("10.0.1.5", "gateways", "gone"),
            ("10.0.1.6", "services", "lost"),
        ] {
            let address = stored_address(ip, resource, name);
            f.put(&IP_ADDRESSES, None, &address).await;
        }
        f.put_bytes("/core/servicenodeports/150", b"bar/gone").await;

        assert_eq!(
            f.repaired_ips(70).await,
            [
                SERVICE_UNREAD,
                "ClusterIPNotAllocated Cluster IP [IPv4]: 10.0.1.2 is not allocated; repairing",
                "UnknownError Unable to allocate ClusterIP [IPv4]: 10.0.1.1 due to an unknown \
                 error",
                "ClusterIPNotAllocated the ClusterIP [IPv4]: 10.0.1.3 for Service bar/wrong has \
                 a wrong reference; repairing",
                "UnknownError Unable to get parent Service for IPAddress 10.0.1.1 due to an \
                 unknown error",
            ]
        );
        for last in 1..=6 {
            assert!(f.address(&format!("10.0.1.{last}")).is_some(), "{last}");
        }
        let kept = f.address("10.0.1.1").unwrap();
        assert_eq!(kept["spec"]["parentRef"]["name"], "broken");
        assert!(f.port_is_held(122) && f.port_is_held(150));

        let gone = Op::Delete {
            key: "/core/services/bar/broken".into(),
            last: None,
            revision_at: None,
            expect: Expect::Any,
        };
        f.registry.commit(vec![gone]).await.unwrap();
        assert_eq!(f.repaired_ips(70).await.len(), 4);
        let left = (1..=6).filter(|last| f.address(&format!("10.0.1.{last}")).is_some());
        assert_eq!(left.collect::<Vec<_>>(), [1, 2, 3]);
        assert!(f.port_is_held(122) && !f.port_is_held(150));
    }
}

#[tokio::test]
async fn a_claim_that_cannot_be_read_stays_as_it_is() {
    let f = repairable().await;
    let spec = json!({"clusterIP": "10.0.1.1", "clusterIPs": ["10.0.1.1"]});
    let service = stored_service("test-svc", &spec);
    f.put(&SERVICES, Some("bar"), &service).await;
    let keys = ["10.0.1.1", "10.0.1.2"].map(|ip| format!("/networking.k8s.io/ipaddresses/{ip}"));
    for key in &keys {
        f.put_bytes(key, b"{").await;
    }
    assert_eq!(
        f.repaired_ips(70).await,
        ["UnknownError Unable to allocate ClusterIP [IPv4]: 10.0.1.1 due to an unknown error"]
    );
    for key in &keys {
        let kept = f.registry.store().get(key.as_bytes()).unwrap();
        assert_eq!(&kept.bytes[..], b"{");
    }
}

#[tokio::test]
async fn an_address_is_claimed_while_a_range_cannot_be_read() {
    let f = repairable().await;
    f.put_bytes("/networking.k8s.io/servicecidrs/broken", b"{")
        .await;
    let spec = json!({"clusterIP": "192.168.1.1", "clusterIPs": ["192.168.1.1"]});
    let service = stored_service("test-svc", &spec);
    f.put(&SERVICES, Some("bar"), &service).await;
    assert_eq!(
        f.repaired_ips(0).await,
        ["ClusterIPNotAllocated Cluster IP [IPv4]: 192.168.1.1 is not allocated; repairing"]
    );
}

async fn two_unclaimed() -> Fixture {
    let f = repairable().await;
    for (name, ip) in [("a", "10.0.1.1"), ("b", "10.0.1.2")] {
        let spec = json!({"clusterIP": ip, "clusterIPs": [ip], "ports": [{"nodePort": 111}]});
        f.put(&SERVICES, Some("bar"), &stored_service(name, &spec))
            .await;
    }
    f
}

#[tokio::test]
async fn a_pass_ends_before_the_next_object_when_told_to() {
    let f = two_unclaimed().await;
    let asked = AtomicUsize::new(0);
    let go_on = || asked.fetch_add(1, Ordering::Relaxed) == 0;
    let findings = f.registry.repair_service_claims(&go_on).await;
    assert!(findings.failure.is_none());
    assert_eq!(findings.cluster_ips.len(), 1);
    assert!(findings.node_ports.is_empty());
    assert!(f.address("10.0.1.1").is_some() && f.address("10.0.1.2").is_none());
}

#[tokio::test]
async fn a_store_that_refuses_a_claim_is_told_on_the_service() {
    let f = two_unclaimed().await;
    f.registry.store().shutdown().await;
    let failures = || {
        [
            metrics::CLUSTER_IP_REPAIR_FAILURES.get().get(),
            metrics::NODE_PORT_REPAIR_FAILURES.get().get(),
        ]
    };
    let before = failures();
    let findings = f.registry.repair_service_claims(&|| true).await;
    assert!(findings.failure.is_some());
    assert!(
        before
            .into_iter()
            .zip(failures())
            .all(|(before, after)| after > before)
    );
    assert_eq!(
        told(&findings.cluster_ips),
        ["UnknownError Unable to allocate ClusterIP [IPv4]: 10.0.1.1 due to an unknown error"]
    );
    assert_eq!(
        told(&findings.node_ports),
        ["UnknownError Unable to allocate port 111 due to an unknown error"]
    );
}

#[tokio::test]
async fn findings_are_counted_by_type_of_error() {
    let f = repairable().await;
    for (name, ip, port) in [
        ("a", "10.0.1.1", 111),
        ("b", "10.0.1.1", 111),
        ("c", "10.9.9.9", 201),
        ("d", "none", 112),
    ] {
        let spec = json!({"clusterIP": ip, "clusterIPs": [ip], "ports": [{"nodePort": port}]});
        f.put(&SERVICES, Some("bar"), &stored_service(name, &spec))
            .await;
    }
    let leaked = stored_address("10.0.1.4", "gateways", "gone");
    f.put(&IP_ADDRESSES, None, &leaked).await;
    f.put_bytes("/core/servicenodeports/150", b"bar/gone").await;
    let counts = || {
        let (ips, ports) = (
            &metrics::CLUSTER_IP_REPAIR_ERRORS,
            &metrics::NODE_PORT_REPAIR_ERRORS,
        );
        let ips = ["repair", "duplicate", "outOfRange", "invalid", "leak"]
            .map(|kind| ips.with(&[kind]).get());
        let ports =
            ["repair", "duplicate", "outOfRange", "leak"].map(|kind| ports.with(&[kind]).get());
        ips.into_iter().chain(ports).collect::<Vec<_>>()
    };
    // Other tests count as well.
    let before = counts();
    f.repaired_ips(0).await;
    for (kind, (before, after)) in before.into_iter().zip(counts()).enumerate() {
        assert!(after > before, "{kind}");
    }

    f.put_bytes("/core/services/bar/e", b"{").await;
    let unknown = || metrics::CLUSTER_IP_REPAIR_ERRORS.with(&["unknown"]).get();
    let before = unknown();
    f.repaired_ips(0).await;
    assert!(unknown() > before);
}
