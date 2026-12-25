//! Table tests ported from upstream `validation_test.go`, on JSON values.

use serde_json::json;
use v8s_api::status::field::{ErrorList, Path};
use v8s_api::value::Value;

use super::defaults::{drop_disabled_fields, set_defaults};
use super::scheduling::{
    validate_scheduling_gates, validate_tolerations, validate_topology_spread_constraints,
};
use super::security::{
    validate_app_armor_annotations_and_fields_match_on_create, validate_host_users,
    validate_pod_security_context, validate_pod_specific_annotations,
    validate_seccomp_annotations_and_fields, validate_windows_host_process_pod,
    validate_windows_security_context_options,
};
use super::{
    Options, not_supported_or_required, set_pod_defaults, validate, validate_dns_config,
    validate_hostname_override, validate_os, validate_overhead, validate_pod_resources,
    validate_template, validate_template_for_selector,
};

fn rendered(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

/// Each expected text must appear in an error of its own, and nothing else may be reported.
#[track_caller]
fn assert_errors(name: &str, errors: &ErrorList, expected: &[&str]) {
    let mut left = rendered(errors);
    for text in expected {
        match left.iter().position(|error| error.contains(text)) {
            Some(i) => {
                left.remove(i);
            }
            None => panic!(
                "{name}: no error contains {text:?} in {:?}",
                rendered(errors)
            ),
        }
    }
    assert!(left.is_empty(), "{name}: unexpected errors {left:?}");
}

#[track_caller]
fn assert_outcome(name: &str, errors: &ErrorList, expect_error: bool) {
    assert_eq!(
        !errors.is_empty(),
        expect_error,
        "{name}: got {:?}",
        rendered(errors)
    );
}

#[track_caller]
fn assert_mentions(name: &str, errors: &ErrorList, text: &str) {
    assert!(
        rendered(errors).iter().any(|error| error.contains(text)),
        "{name}: no error contains {text:?} in {:?}",
        rendered(errors)
    );
}

fn container(name: &str) -> Value {
    json!({
        "name": name,
        "image": "image",
        "imagePullPolicy": "IfNotPresent",
        "terminationMessagePolicy": "File",
    })
}

fn merged(mut base: Value, overrides: Value) -> Value {
    if let (Some(base), Value::Object(overrides)) = (base.as_object_mut(), overrides) {
        base.extend(overrides);
    }
    base
}

/// The pod spec upstream's `podtest.MakePod` builds, with `overrides` on top.
fn spec(overrides: Value) -> Value {
    merged(
        json!({
            "containers": [container("ctr")],
            "restartPolicy": "Always",
            "dnsPolicy": "ClusterFirst",
            "terminationGracePeriodSeconds": 30,
        }),
        overrides,
    )
}

fn pod_options() -> Options {
    Options {
        resource_is_pod: true,
        ..Options::default()
    }
}

fn cpu_and_memory(cpu: &str, memory: &str) -> Value {
    json!({ "cpu": cpu, "memory": memory })
}

#[test]
fn pod_spec_accepts() {
    let node_affinity = json!({ "nodeAffinity": {
        "requiredDuringSchedulingIgnoredDuringExecution": { "nodeSelectorTerms": [{
            "matchExpressions": [{ "key": "key2", "operator": "In", "values": ["value1", "value2"] }],
            "matchFields": [{ "key": "metadata.name", "operator": "In", "values": ["host1"] }],
        }]},
        "preferredDuringSchedulingIgnoredDuringExecution": [{
            "weight": 10,
            "preference": { "matchExpressions": [{ "key": "foo", "operator": "In", "values": ["bar"] }] },
        }],
    }});
    let host_port = merged(
        container("ctr"),
        json!({ "ports": [{ "hostPort": 8080, "containerPort": 8080, "protocol": "TCP" }] }),
    );
    let resize = merged(
        container("ctr"),
        json!({ "resizePolicy": [{ "resourceName": "cpu", "restartPolicy": "NotRequired" }] }),
    );
    let cases = [
        ("populate basic fields, leave defaults for most", json!({})),
        (
            "populate all fields",
            json!({
                "initContainers": [container("ictr")],
                "volumes": [{ "name": "vol", "emptyDir": {} }],
                "nodeSelector": { "key": "value" },
                "nodeName": "foobar",
                "activeDeadlineSeconds": i32::MAX,
                "serviceAccountName": "acct",
                "serviceAccount": "acct",
            }),
        ),
        (
            "populate HostNetwork",
            json!({ "containers": [host_port], "hostNetwork": true }),
        ),
        (
            "populate RunAsUser SupplementalGroups FSGroup with minID 0",
            json!({ "securityContext": { "supplementalGroups": [0], "runAsUser": 0, "fsGroup": 0 } }),
        ),
        (
            "populate RunAsUser SupplementalGroups FSGroup with maxID 2147483647",
            json!({ "securityContext": {
                "supplementalGroups": [2_147_483_647], "runAsUser": 2_147_483_647, "fsGroup": 2_147_483_647,
            }}),
        ),
        ("populate HostIPC", json!({ "hostIPC": true })),
        ("populate HostPID", json!({ "hostPID": true })),
        ("populate Affinity", json!({ "affinity": node_affinity })),
        (
            "populate HostAliases",
            json!({ "hostAliases": [{ "ip": "12.34.56.78", "hostnames": ["host1", "host2"] }] }),
        ),
        (
            "populate HostAliases with `foo.bar` hostnames",
            json!({ "hostAliases": [{ "ip": "12.34.56.78", "hostnames": ["host1.foo", "host2.bar"] }] }),
        ),
        (
            "populate HostAliases with HostNetwork",
            json!({
                "hostAliases": [{ "ip": "12.34.56.78", "hostnames": ["host1.foo", "host2.bar"] }],
                "hostNetwork": true,
            }),
        ),
        (
            "populate PriorityClassName",
            json!({ "priorityClassName": "valid-name" }),
        ),
        (
            "populate ShareProcessNamespace",
            json!({ "shareProcessNamespace": true }),
        ),
        (
            "HostPID with ShareProcessNamespace disabled",
            json!({ "hostPID": true, "shareProcessNamespace": false }),
        ),
        (
            "populate RuntimeClassName",
            json!({ "runtimeClassName": "valid-sandbox" }),
        ),
        ("populate Overhead", json!({ "overhead": {} })),
        (
            "populate FSGroupChangePolicy",
            json!({ "securityContext": { "fsGroupChangePolicy": "Always" } }),
        ),
        (
            "resources resize policy for containers",
            json!({ "containers": [resize] }),
        ),
        (
            "populate SupplementalGroupsPolicy",
            json!({ "securityContext": { "supplementalGroupsPolicy": "Strict" } }),
        ),
        (
            "populate PodLevelResources without OS",
            json!({ "resources": { "limits": cpu_and_memory("100m", "200Mi") } }),
        ),
        (
            "populate PodLevelResources with valid OS",
            json!({ "resources": { "limits": cpu_and_memory("100m", "200Mi") }, "os": { "name": "linux" } }),
        ),
    ];
    for (name, overrides) in cases {
        let errors = validate(&spec(overrides), None, &Path::new("field"), &pod_options());
        assert_errors(name, &errors, &[]);
    }
}

#[test]
fn pod_spec_rejects() {
    let security = |context: Value| json!({ "securityContext": context });
    let port = |host: i64| {
        merged(
            container("ctr"),
            json!({ "ports": [{ "hostPort": host, "containerPort": 2600, "protocol": "TCP" }] }),
        )
    };
    let hungry = merged(
        container("container"),
        json!({ "resources": { "limits": cpu_and_memory("200m", "200Mi") } }),
    );
    let cases: Vec<(&str, Value, &[&str])> = vec![
        (
            "bad DNS policy",
            json!({ "dnsPolicy": "invalid" }),
            &["field.dnsPolicy: Unsupported value: \"invalid\""],
        ),
        (
            "bad service account name",
            json!({ "serviceAccountName": "invalidName", "serviceAccount": "invalidName" }),
            &["field.serviceAccountName: Invalid value: \"invalidName\""],
        ),
        (
            "bad derprecated service account",
            json!({ "serviceAccountName": "validname", "serviceAccount": "invalidName" }),
            &[
                "field.deprecatedServiceAccount: Invalid value: \"invalidName\": must be the same as serviceAccountName: \"validname\"",
            ],
        ),
        (
            "bad restart policy",
            json!({ "restartPolicy": "UnknowPolicy" }),
            &["field.restartPolicy: Unsupported value: \"UnknowPolicy\""],
        ),
        (
            "with hostNetwork hostPort unspecified",
            json!({ "containers": [port(0)], "hostNetwork": true }),
            &[
                "field.containers[0].ports[0].hostPort: Invalid value: 0: must match `containerPort` when `hostNetwork` is true",
            ],
        ),
        (
            "with hostNetwork hostPort not equal to containerPort",
            json!({ "containers": [port(8080)], "hostNetwork": true }),
            &[
                "field.containers[0].ports[0].hostPort: Invalid value: 8080: must match `containerPort` when `hostNetwork` is true",
            ],
        ),
        (
            "with hostAliases with invalid IP",
            json!({ "hostAliases": [{ "ip": "999.999.999.999", "hostnames": ["host1", "host2"] }] }),
            &["field.hostAliases[0].ip: Invalid value: \"999.999.999.999\""],
        ),
        (
            "with hostAliases with invalid legacy IP with strict IP validation",
            json!({ "hostAliases": [{ "ip": "001.002.003.004", "hostnames": ["host1", "host2"] }] }),
            &["field.hostAliases[0].ip: Invalid value: \"001.002.003.004\""],
        ),
        (
            "with hostAliases with invalid hostname",
            json!({ "hostAliases": [{ "ip": "12.34.56.78", "hostnames": ["@#$^#@#$"] }] }),
            &["field.hostAliases[0].hostnames[0]: Invalid value: \"@#$^#@#$\""],
        ),
        (
            "bad supplementalGroups large than math.MaxInt32",
            security(json!({ "supplementalGroups": [2_147_483_648_i64, 1234] })),
            &[
                "field.securityContext.supplementalGroups[0]: Invalid value: 2147483648: must be between 0 and 2147483647, inclusive",
            ],
        ),
        (
            "bad supplementalGroups less than 0",
            security(json!({ "supplementalGroups": [-1, 1234] })),
            &[
                "field.securityContext.supplementalGroups[0]: Invalid value: -1: must be between 0 and 2147483647, inclusive",
            ],
        ),
        (
            "bad runAsUser large than math.MaxInt32",
            security(json!({ "runAsUser": 2_147_483_648_i64 })),
            &["field.securityContext.runAsUser: Invalid value: 2147483648"],
        ),
        (
            "bad runAsUser less than 0",
            security(json!({ "runAsUser": -1 })),
            &["field.securityContext.runAsUser: Invalid value: -1"],
        ),
        (
            "bad fsGroup large than math.MaxInt32",
            security(json!({ "fsGroup": 2_147_483_648_i64 })),
            &["field.securityContext.fsGroup: Invalid value: 2147483648"],
        ),
        (
            "bad fsGroup less than 0",
            security(json!({ "fsGroup": -1 })),
            &["field.securityContext.fsGroup: Invalid value: -1"],
        ),
        (
            "bad-active-deadline-seconds",
            json!({ "activeDeadlineSeconds": 0 }),
            &[
                "field.activeDeadlineSeconds: Invalid value: 0: must be between 1 and 2147483647, inclusive",
            ],
        ),
        (
            "active-deadline-seconds-too-large",
            json!({ "activeDeadlineSeconds": 2_147_483_648_i64 }),
            &["field.activeDeadlineSeconds: Invalid value: 2147483648"],
        ),
        (
            "bad nodeName",
            json!({ "nodeName": "node name" }),
            &["field.nodeName: Invalid value: \"node name\""],
        ),
        (
            "bad PriorityClassName",
            json!({ "priorityClassName": "InvalidName" }),
            &["field.priorityClassName: Invalid value: \"InvalidName\""],
        ),
        (
            "ShareProcessNamespace and HostPID both set",
            json!({ "hostPID": true, "shareProcessNamespace": true }),
            &[
                "field.shareProcessNamespace: Invalid value: true: ShareProcessNamespace and HostPID cannot both be enabled",
            ],
        ),
        (
            "bad RuntimeClassName",
            json!({ "runtimeClassName": "invalid/sandbox" }),
            &["field.runtimeClassName: Invalid value: \"invalid/sandbox\""],
        ),
        (
            "bad empty fsGroupchangepolicy",
            security(json!({ "fsGroupChangePolicy": "" })),
            &["field.securityContext.fsGroupChangePolicy: Unsupported value: \"\""],
        ),
        (
            "bad invalid fsgroupchangepolicy",
            security(json!({ "fsGroupChangePolicy": "invalid" })),
            &["field.securityContext.fsGroupChangePolicy: Unsupported value: \"invalid\""],
        ),
        (
            "bad empty SupplementalGroupsPolicy",
            security(json!({ "supplementalGroupsPolicy": "" })),
            &["field.securityContext.supplementalGroupsPolicy: Unsupported value: \"\""],
        ),
        (
            "bad invalid SupplementalGroupsPolicy",
            security(json!({ "supplementalGroupsPolicy": "invalid" })),
            &["field.securityContext.supplementalGroupsPolicy: Unsupported value: \"invalid\""],
        ),
        (
            "bad OS for PodLevelResources hides bad cpu limit",
            json!({
                "resources": { "limits": cpu_and_memory("100m", "200Mi") },
                "containers": [hungry],
                "os": { "name": "windows" },
            }),
            &["field.resources: Forbidden: may not be set for a windows pod"],
        ),
    ];
    for (name, overrides, expected) in cases {
        let errors = validate(&spec(overrides), None, &Path::new("field"), &pod_options());
        assert_errors(name, &errors, expected);
    }
}

#[test]
fn restart_and_dns_policy() {
    let restart = ["Always", "OnFailure", "Never"];
    let dns = ["ClusterFirstWithHostNet", "ClusterFirst", "Default", "None"];
    let cases: [(&str, &[&str], bool); 11] = [
        ("Always", &restart, false),
        ("OnFailure", &restart, false),
        ("Never", &restart, false),
        ("", &restart, true),
        ("newpolicy", &restart, true),
        ("ClusterFirst", &dns, false),
        ("Default", &dns, false),
        ("ClusterFirstWithHostNet", &dns, false),
        ("None", &dns, false),
        ("invalid", &dns, true),
        ("", &dns, true),
    ];
    for (policy, valid, expect_error) in cases {
        let errors = not_supported_or_required(policy, &Path::new("field"), valid);
        assert_outcome(policy, &errors, expect_error);
    }
}

#[test]
fn dns_config() {
    let chars = |n: usize| "a".repeat(n);
    let many = |n: usize| -> Vec<String> {
        let named = [
            "custom",
            "mydomain.com",
            "local",
            "cluster.local",
            "svc.cluster.local",
            "default.svc.cluster.local.",
        ];
        let numbered = (7..=n).map(|i| i.to_string());
        named
            .into_iter()
            .map(str::to_owned)
            .chain(numbered)
            .collect()
    };
    let long_list = |first: usize| -> Vec<String> {
        std::iter::once(chars(first))
            .chain(std::iter::repeat_n(chars(63), 31))
            .collect()
    };
    let short_list = |first: usize| -> Vec<String> {
        std::iter::once(chars(first))
            .chain(std::iter::repeat_n(chars(50), 5))
            .collect()
    };
    let three = json!(["127.0.0.1", "10.0.0.10", "8.8.8.8"]);
    let cases = [
        ("valid: empty DNSConfig", json!({}), "ClusterFirst", false),
        (
            "valid: 1 option",
            json!({ "options": [{ "name": "ndots", "value": "2" }] }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: 1 nameserver",
            json!({ "nameservers": ["127.0.0.1"] }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: DNSNone with 1 nameserver",
            json!({ "nameservers": ["127.0.0.1"] }),
            "None",
            false,
        ),
        (
            "valid: 1 search path",
            json!({ "searches": ["custom"] }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: 1 search path with trailing period",
            json!({ "searches": ["custom."] }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: 3 nameservers and 6 search paths(legacy)",
            json!({ "nameservers": three, "searches": many(6) }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: 3 nameservers and 32 search paths",
            json!({ "nameservers": three, "searches": many(32) }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: 256 characters in search path list(legacy)",
            json!({ "searches": short_list(1) }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: 2048 characters in search path list",
            json!({ "searches": long_list(64) }),
            "ClusterFirst",
            false,
        ),
        (
            "valid: ipv6 nameserver",
            json!({ "nameservers": ["FE80::0202:B3FF:FE1E:8329"] }),
            "ClusterFirst",
            false,
        ),
        (
            "invalid: 4 nameservers",
            json!({ "nameservers": ["127.0.0.1", "10.0.0.10", "8.8.8.8", "1.2.3.4"] }),
            "ClusterFirst",
            true,
        ),
        (
            "valid: 7 search paths",
            json!({ "searches": ["custom", "mydomain.com", "local", "cluster.local", "svc.cluster.local", "default.svc.cluster.local", "exceeded"] }),
            "ClusterFirst",
            false,
        ),
        (
            "invalid: 33 search paths",
            json!({ "searches": many(33) }),
            "ClusterFirst",
            true,
        ),
        (
            "valid: 257 characters in search path list",
            json!({ "searches": short_list(2) }),
            "ClusterFirst",
            false,
        ),
        (
            "invalid: 2049 characters in search path list",
            json!({ "searches": long_list(65) }),
            "ClusterFirst",
            true,
        ),
        (
            "invalid search path",
            json!({ "searches": ["custom?"] }),
            "ClusterFirst",
            true,
        ),
        (
            "invalid nameserver",
            json!({ "nameservers": ["invalid"] }),
            "ClusterFirst",
            true,
        ),
        (
            "invalid legacy IP nameserver with strict IP validation",
            json!({ "nameservers": ["001.002.003.004"] }),
            "ClusterFirst",
            true,
        ),
        (
            "invalid empty option name",
            json!({ "options": [{ "value": "2" }] }),
            "ClusterFirst",
            true,
        ),
        (
            "invalid: DNSNone with 0 nameserver",
            json!({ "searches": ["custom"] }),
            "None",
            true,
        ),
    ];
    for (name, config, policy, expect_error) in cases {
        let errors = validate_dns_config(Some(&config), policy, &Path::new("dnsConfig"));
        assert_outcome(name, &errors, expect_error);
    }
    let errors = validate_dns_config(None, "None", &Path::new("dnsConfig"));
    assert_errors(
        "DNSNone without dnsConfig",
        &errors,
        &["dnsConfig: Required value: must provide `dnsConfig` when `dnsPolicy` is None"],
    );
    let underscore = json!({ "searches": ["_sip._tcp.abc_d.example.com"] });
    let errors = validate_dns_config(Some(&underscore), "ClusterFirst", &Path::new("dnsConfig"));
    assert_errors("underscores in a search path", &errors, &[]);
}

#[test]
fn readiness_gates() {
    let cases = [
        ("no gate", json!([]), false),
        (
            "one readiness gate",
            json!([{ "conditionType": "example.com/condition" }]),
            false,
        ),
        (
            "two readiness gates",
            json!([{ "conditionType": "example.com/condition1" }, { "conditionType": "example.com/condition2" }]),
            false,
        ),
        (
            "invalid condition type",
            json!([{ "conditionType": "invalid/condition/type" }]),
            true,
        ),
    ];
    for (name, gates, expect_error) in cases {
        let errors = validate(
            &spec(json!({ "readinessGates": gates })),
            None,
            &Path::new("field"),
            &pod_options(),
        );
        assert_outcome(name, &errors, expect_error);
        if expect_error {
            assert_mentions(name, &errors, "field.readinessGates[0].conditionType");
        }
    }
}

#[test]
fn scheduling_gates() {
    const FORMAT: &str = "name part must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character";
    let gates = |names: &[&str]| -> Vec<Value> {
        names.iter().map(|name| json!({ "name": name })).collect()
    };
    let cases: [(&str, Vec<Value>, &[&str]); 6] = [
        ("nil gates", Vec::new(), &[]),
        (
            "empty string in gates",
            gates(&["foo", ""]),
            &[
                "field[1]: Invalid value: \"\": name part must be non-empty",
                FORMAT,
            ],
        ),
        ("legal gates", gates(&["foo", "bar"]), &[]),
        ("illegal gates", gates(&["foo", "\nbar"]), &[FORMAT]),
        (
            "duplicated gates (single duplication)",
            gates(&["foo", "bar", "bar"]),
            &["field[2]: Duplicate value: \"bar\""],
        ),
        (
            "duplicated gates (multiple duplications)",
            gates(&["foo", "bar", "foo", "baz", "foo", "bar"]),
            &[
                "field[2]: Duplicate value: \"foo\"",
                "field[4]: Duplicate value: \"foo\"",
                "field[5]: Duplicate value: \"bar\"",
            ],
        ),
    ];
    for (name, gates, expected) in cases {
        let errors = validate_scheduling_gates(&gates, &Path::new("field"));
        assert_errors(name, &errors, expected);
    }
}

#[test]
fn tolerations() {
    let cases = [
        (
            "invalid toleration key",
            json!({ "key": "nospecialchars^=@", "operator": "Equal", "value": "bar", "effect": "NoSchedule" }),
            "spec.tolerations[0].key",
        ),
        (
            "invalid toleration operator",
            json!({ "key": "foo", "operator": "In", "value": "bar", "effect": "NoSchedule" }),
            "spec.tolerations[0].operator: Unsupported value: \"In\": supported values: \"Equal\", \"Exists\"",
        ),
        (
            "value must be empty when `operator` is 'Exists'",
            json!({ "key": "foo", "operator": "Exists", "value": "bar", "effect": "NoSchedule" }),
            "spec.tolerations[0].operator: Invalid value: \"bar\": value must be empty when `operator` is 'Exists'",
        ),
        (
            "operator must be 'Exists' when `key` is empty",
            json!({ "operator": "Equal", "value": "bar", "effect": "NoSchedule" }),
            "spec.tolerations[0].operator: Invalid value: \"Equal\": operator must be Exists when `key` is empty",
        ),
        (
            "effect must be 'NoExecute' when `TolerationSeconds` is set",
            json!({ "key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoSchedule", "tolerationSeconds": 20 }),
            "spec.tolerations[0].effect: Invalid value: \"NoSchedule\": effect must be 'NoExecute' when `tolerationSeconds` is set",
        ),
        (
            "numeric operator Lt requires feature gate (gate disabled)",
            json!({ "key": "node.kubernetes.io/sla", "operator": "Lt", "value": "950", "effect": "NoSchedule" }),
            "Unsupported value: \"Lt\"",
        ),
        (
            "numeric operator Gt requires feature gate (gate disabled)",
            json!({ "key": "node.kubernetes.io/sla", "operator": "Gt", "value": "950", "effect": "NoSchedule" }),
            "Unsupported value: \"Gt\"",
        ),
    ];
    let path = Path::new("spec").child("tolerations");
    for (name, toleration, expected) in cases {
        let errors = validate_tolerations(&[toleration], &path, &Options::default());
        assert_errors(name, &errors, &[expected]);
    }

    let comparing = Options {
        allow_taint_toleration_comparison_operators: true,
        ..Options::default()
    };
    let numeric = |value: &str| {
        let toleration =
            json!({ "key": "sla", "operator": "Gt", "value": value, "effect": "NoSchedule" });
        validate_tolerations(&[toleration], &path, &comparing)
    };
    assert_errors("numeric value", &numeric("950"), &[]);
    assert_errors("negative numeric value", &numeric("-5"), &[]);
    assert_errors(
        "leading zero",
        &numeric("0950"),
        &[
            "spec.tolerations[0].value: Invalid value: \"0950\": must be a valid decimal integer in canonical form",
        ],
    );
    assert_errors(
        "out of range",
        &numeric("9223372036854775808"),
        &["strconv.ParseInt: parsing \"9223372036854775808\": value out of range"],
    );
}

fn affinity_errors(affinity: &Value) -> ErrorList {
    validate(
        &spec(json!({ "affinity": affinity })),
        None,
        &Path::new("spec"),
        &pod_options(),
    )
}

const REQUIRED: &str = "requiredDuringSchedulingIgnoredDuringExecution";
const PREFERRED: &str = "preferredDuringSchedulingIgnoredDuringExecution";

#[test]
fn node_affinity_rejects() {
    let required =
        |term: Value| json!({ "nodeAffinity": { REQUIRED: { "nodeSelectorTerms": [term] } } });
    let prefix = "spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms";
    let cases = [
        (
            "invalid node selector requirement in node affinity, operator can't be null",
            required(json!({ "matchExpressions": [{ "key": "key1" }] })),
            format!(
                "{prefix}[0].matchExpressions[0].operator: Invalid value: \"\": not a valid selector operator"
            ),
        ),
        (
            "invalid node selector requirement in node affinity, key is invalid",
            required(
                json!({ "matchExpressions": [{ "key": "invalid key ___@#", "operator": "Exists" }] }),
            ),
            format!("{prefix}[0].matchExpressions[0].key"),
        ),
        (
            "invalid node field selector requirement in node affinity, more values for field selector",
            required(
                json!({ "matchFields": [{ "key": "metadata.name", "operator": "In", "values": ["host1", "host2"] }] }),
            ),
            format!(
                "{prefix}[0].matchFields[0].values: Required value: must be only one value when `operator` is 'In' or 'NotIn' for node field selector"
            ),
        ),
        (
            "invalid node field selector requirement in node affinity, invalid operator",
            required(json!({ "matchFields": [{ "key": "metadata.name", "operator": "Exists" }] })),
            format!(
                "{prefix}[0].matchFields[0].operator: Invalid value: \"Exists\": not a valid selector operator"
            ),
        ),
        (
            "invalid node field selector requirement in node affinity, invalid key",
            required(
                json!({ "matchFields": [{ "key": "metadata.namespace", "operator": "In", "values": ["ns1"] }] }),
            ),
            format!(
                "{prefix}[0].matchFields[0].key: Invalid value: \"metadata.namespace\": not a valid field selector key"
            ),
        ),
        (
            "invalid preferredSchedulingTerm in node affinity, weight should be in range 1-100",
            json!({ "nodeAffinity": { PREFERRED: [{
                "weight": 199,
                "preference": { "matchExpressions": [{ "key": "foo", "operator": "In", "values": ["bar"] }] },
            }]}}),
            "weight: Invalid value: 199: must be in the range 1-100".to_owned(),
        ),
        (
            "invalid requiredDuringSchedulingIgnoredDuringExecution node selector, nodeSelectorTerms must have at least one term",
            json!({ "nodeAffinity": { REQUIRED: { "nodeSelectorTerms": [] } } }),
            format!("{prefix}: Required value: must have at least one node selector term"),
        ),
        (
            "invalid required node affinity, value of NodeSelectorRequirement should be a valid label value",
            required(
                json!({ "matchExpressions": [{ "key": "key1", "operator": "In", "values": ["-1"] }] }),
            ),
            format!(
                "{prefix}[0].matchExpressions[0].values[0]: Invalid value: \"-1\": a valid label must be an empty string or consist of"
            ),
        ),
    ];
    for (name, affinity, expected) in cases {
        assert_errors(name, &affinity_errors(&affinity), &[&expected]);
    }
}

#[test]
fn pod_affinity_rejects() {
    let exists = json!({ "matchExpressions": [{ "key": "key2", "operator": "Exists" }] });
    let weighted = |kind: &str, term: Value, weight: i64| json!({ kind: { PREFERRED: [{ "weight": weight, "podAffinityTerm": term }] } });
    let anti = "spec.affinity.podAntiAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm";
    let cases = [
        (
            "invalid weight in preferredDuringSchedulingIgnoredDuringExecution in pod affinity annotations, weight should be in range 1-100",
            weighted("podAffinity", json!({ "labelSelector": exists, "namespaces": ["ns"], "topologyKey": "region" }), 109),
            "weight: Invalid value: 109: must be in the range 1-100".to_owned(),
        ),
        (
            "invalid labelSelector in preferredDuringSchedulingIgnoredDuringExecution in podaffinity annotations, values should be empty if the operator is Exists",
            weighted(
                "podAntiAffinity",
                json!({
                    "labelSelector": { "matchExpressions": [{ "key": "key2", "operator": "Exists", "values": ["value1", "value2"] }] },
                    "namespaces": ["ns"],
                    "topologyKey": "region",
                }),
                10,
            ),
            format!("{anti}.labelSelector.matchExpressions[0].values"),
        ),
        (
            "invalid namespaceSelector in preferredDuringSchedulingIgnoredDuringExecution in podaffinity, In operator must include Values",
            weighted(
                "podAntiAffinity",
                json!({
                    "namespaceSelector": { "matchExpressions": [{ "key": "key2", "operator": "In" }] },
                    "namespaces": ["ns"],
                    "topologyKey": "region",
                }),
                10,
            ),
            format!("{anti}.namespaceSelector.matchExpressions[0].values"),
        ),
        (
            "invalid namespaceSelector in preferredDuringSchedulingIgnoredDuringExecution in podaffinity, Exists operator can not have values",
            weighted(
                "podAntiAffinity",
                json!({
                    "namespaceSelector": { "matchExpressions": [{ "key": "key2", "operator": "Exists", "values": ["value1", "value2"] }] },
                    "namespaces": ["ns"],
                    "topologyKey": "region",
                }),
                10,
            ),
            format!("{anti}.namespaceSelector.matchExpressions[0].values"),
        ),
        (
            "invalid name space in preferredDuringSchedulingIgnoredDuringExecution in podaffinity annotations, namespace should be valid",
            weighted("podAffinity", json!({ "labelSelector": exists, "namespaces": ["INVALID_NAMESPACE"], "topologyKey": "region" }), 10),
            "spec.affinity.podAffinity.preferredDuringSchedulingIgnoredDuringExecution[0].podAffinityTerm.namespace: Invalid value: \"INVALID_NAMESPACE\"".to_owned(),
        ),
    ];
    for (name, affinity, expected) in cases {
        assert_errors(name, &affinity_errors(&affinity), &[&expected]);
    }
}

/// The four places a pod affinity term can be in: soft and hard, affinity and anti-affinity.
fn in_every_place(term: &Value) -> Vec<(String, Value)> {
    let mut places = Vec::new();
    for kind in ["podAffinity", "podAntiAffinity"] {
        places.push((
            format!("soft {kind}"),
            json!({ kind: { PREFERRED: [{ "weight": 10, "podAffinityTerm": term }] } }),
        ));
        places.push((
            format!("hard {kind}"),
            json!({ kind: { REQUIRED: [term] } }),
        ));
    }
    places
}

#[test]
fn pod_affinity_term_rejects_in_every_place() {
    let not_in = json!({ "matchExpressions": [{ "key": "key", "operator": "NotIn", "values": ["value1", "value2"] }] });
    let cases: [(&str, Value, &[&str]); 5] = [
        (
            "empty topologyKey is not allowed",
            json!({
                "labelSelector": { "matchExpressions": [{ "key": "key2", "operator": "In", "values": ["value1", "value2"] }] },
                "namespaces": ["ns"],
            }),
            &[
                "topologyKey: Required value: can not be empty",
                "topologyKey: Invalid value: \"\": name part must be non-empty",
                "name part must consist of alphanumeric characters",
            ],
        ),
        (
            "key in MatchLabelKeys isn't correctly defined",
            json!({ "labelSelector": not_in, "topologyKey": "k8s.io/zone", "matchLabelKeys": ["/simple"] }),
            &["matchLabelKeys[0]: Invalid value: \"/simple\": prefix part must be non-empty"],
        ),
        (
            "key in MismatchLabelKeys isn't correctly defined",
            json!({ "labelSelector": not_in, "topologyKey": "k8s.io/zone", "mismatchLabelKeys": ["/simple"] }),
            &["mismatchLabelKeys[0]: Invalid value: \"/simple\": prefix part must be non-empty"],
        ),
        (
            "key exists in both matchLabelKeys and labelSelector",
            json!({
                "labelSelector": { "matchExpressions": [
                    { "key": "key", "operator": "In", "values": ["value1"] },
                    { "key": "key", "operator": "NotIn", "values": ["value2"] },
                ]},
                "topologyKey": "k8s.io/zone",
                "matchLabelKeys": ["key"],
            }),
            &["[0]: Invalid value: \"key\": exists in both matchLabelKeys and labelSelector"],
        ),
        (
            "key exists in both MatchLabelKeys and MismatchLabelKeys",
            json!({
                "labelSelector": not_in,
                "topologyKey": "k8s.io/zone",
                "matchLabelKeys": ["samekey"],
                "mismatchLabelKeys": ["samekey"],
            }),
            &[
                "matchLabelKeys[0]: Invalid value: \"samekey\": exists in both matchLabelKeys and mismatchLabelKeys",
            ],
        ),
    ];
    for (name, term, expected) in cases {
        for (place, affinity) in in_every_place(&term) {
            assert_errors(
                &format!("{place}: {name}"),
                &affinity_errors(&affinity),
                expected,
            );
        }
    }
}

#[test]
fn topology_spread_constraints() {
    let constraint = |extra: Value| {
        merged(
            json!({ "maxSkew": 1, "topologyKey": "k8s.io/zone", "whenUnsatisfiable": "DoNotSchedule" }),
            extra,
        )
    };
    let twice = json!({ "matchExpressions": [
        { "key": "foo", "operator": "NotIn", "values": ["value1"] },
        { "key": "foo", "operator": "NotIn", "values": ["value2", "value3"] },
    ]});
    let once = json!({ "matchExpressions": [{ "key": "foo", "operator": "NotIn", "values": ["value1"] }] });
    let invalid_labels =
        json!({ "matchLabels": { "NoUppercaseOrSpecialCharsLike=Equals": "foo" } });
    let preferred = Options::default;
    let legacy = || Options {
        old_pod_violates_match_label_keys_validation: true,
        ..Options::default()
    };
    let lenient = || Options {
        allow_invalid_topology_spread_constraint_label_selector: true,
        ..Options::default()
    };
    const BOTH: &str = "exists in both matchLabelKeys and labelSelector";
    let cases: Vec<(&str, Vec<Value>, Options, &[&str])> = vec![
        (
            "all required fields ok",
            vec![constraint(json!({ "minDomains": 3 }))],
            preferred(),
            &[],
        ),
        (
            "missing MaxSkew",
            vec![json!({ "topologyKey": "k8s.io/zone", "whenUnsatisfiable": "DoNotSchedule" })],
            preferred(),
            &["field[0].maxSkew: Invalid value: 0: must be greater than zero"],
        ),
        (
            "negative MaxSkew",
            vec![constraint(json!({ "maxSkew": -1 }))],
            preferred(),
            &["field[0].maxSkew: Invalid value: -1: must be greater than zero"],
        ),
        (
            "can use MinDomains with ScheduleAnyway, when MinDomains = nil",
            vec![constraint(json!({ "whenUnsatisfiable": "ScheduleAnyway" }))],
            preferred(),
            &[],
        ),
        (
            "negative minDomains is invalid",
            vec![constraint(json!({ "minDomains": -1 }))],
            preferred(),
            &["field[0].minDomains: Invalid value: -1: must be greater than zero"],
        ),
        (
            "cannot use non-nil MinDomains with ScheduleAnyway",
            vec![constraint(
                json!({ "whenUnsatisfiable": "ScheduleAnyway", "minDomains": 10 }),
            )],
            preferred(),
            &[
                "field[0].minDomains: Invalid value: 10: can only use minDomains if whenUnsatisfiable=DoNotSchedule, not ScheduleAnyway",
            ],
        ),
        (
            "use negative MinDomains with ScheduleAnyway(invalid)",
            vec![constraint(
                json!({ "whenUnsatisfiable": "ScheduleAnyway", "minDomains": -1 }),
            )],
            preferred(),
            &[
                "field[0].minDomains: Invalid value: -1: must be greater than zero",
                "can only use minDomains if whenUnsatisfiable=DoNotSchedule, not ScheduleAnyway",
            ],
        ),
        (
            "missing TopologyKey",
            vec![json!({ "maxSkew": 1, "whenUnsatisfiable": "DoNotSchedule" })],
            preferred(),
            &["field[0].topologyKey: Required value: can not be empty"],
        ),
        (
            "missing scheduling mode",
            vec![json!({ "maxSkew": 1, "topologyKey": "k8s.io/zone" })],
            preferred(),
            &[
                "field[0].whenUnsatisfiable: Unsupported value: \"\": supported values: \"DoNotSchedule\", \"ScheduleAnyway\"",
            ],
        ),
        (
            "unsupported scheduling mode",
            vec![constraint(json!({ "whenUnsatisfiable": "N/A" }))],
            preferred(),
            &["field[0].whenUnsatisfiable: Unsupported value: \"N/A\""],
        ),
        (
            "multiple constraints ok with all required fields",
            vec![
                constraint(json!({})),
                json!({ "maxSkew": 2, "topologyKey": "k8s.io/node", "whenUnsatisfiable": "ScheduleAnyway" }),
            ],
            preferred(),
            &[],
        ),
        (
            "multiple constraints missing TopologyKey on partial ones",
            vec![
                json!({ "maxSkew": 1, "whenUnsatisfiable": "ScheduleAnyway" }),
                constraint(json!({ "maxSkew": 2 })),
            ],
            preferred(),
            &["field[0].topologyKey: Required value: can not be empty"],
        ),
        (
            "duplicate constraints",
            vec![constraint(json!({})), constraint(json!({ "maxSkew": 2 }))],
            preferred(),
            &[
                "field[0].{topologyKey, whenUnsatisfiable}: Duplicate value: \"{k8s.io/zone, DoNotSchedule}\"",
            ],
        ),
        (
            "supported policy name set on NodeAffinityPolicy and NodeTaintsPolicy",
            vec![constraint(
                json!({ "nodeAffinityPolicy": "Honor", "nodeTaintsPolicy": "Ignore" }),
            )],
            preferred(),
            &[],
        ),
        (
            "unsupported policy name set on NodeAffinityPolicy",
            vec![constraint(
                json!({ "nodeAffinityPolicy": "Unknown", "nodeTaintsPolicy": "Ignore" }),
            )],
            preferred(),
            &[
                "field[0].nodeAffinityPolicy: Unsupported value: \"Unknown\": supported values: \"Honor\", \"Ignore\"",
            ],
        ),
        (
            "unsupported policy name set on NodeTaintsPolicy",
            vec![constraint(
                json!({ "nodeAffinityPolicy": "Honor", "nodeTaintsPolicy": "Unknown" }),
            )],
            preferred(),
            &["field[0].nodeTaintsPolicy: Unsupported value: \"Unknown\""],
        ),
        (
            "key in MatchLabelKeys isn't correctly defined",
            vec![constraint(
                json!({ "labelSelector": {}, "matchLabelKeys": ["/simple"] }),
            )],
            preferred(),
            &[
                "field[0].matchLabelKeys[0]: Invalid value: \"/simple\": prefix part must be non-empty",
            ],
        ),
        (
            "key in MatchLabelKeys isn't correctly defined when AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is false",
            vec![constraint(
                json!({ "labelSelector": {}, "matchLabelKeys": ["/simple"] }),
            )],
            legacy(),
            &[
                "field[0].matchLabelKeys[0]: Invalid value: \"/simple\": prefix part must be non-empty",
            ],
        ),
        (
            "key exists in both MatchLabelKeys and LabelSelector",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": twice }),
            )],
            preferred(),
            &[
                "field[0][0]: Invalid value: \"foo\": exists in both matchLabelKeys and labelSelector",
            ],
        ),
        (
            "key exists in both MatchLabelKeys and LabelSelector when AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is false",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": { "matchExpressions": [{ "key": "foo", "operator": "NotIn", "values": ["value1", "value2"] }] } }),
            )],
            legacy(),
            &[
                "field[0].matchLabelKeys[0]: Invalid value: \"foo\": exists in both matchLabelKeys and labelSelector",
            ],
        ),
        (
            "key in MatchLabelKeys is forbidden to be specified when LabelSelector is not set",
            vec![constraint(json!({ "matchLabelKeys": ["foo"] }))],
            preferred(),
            &[
                "field[0].matchLabelKeys: Forbidden: must not be specified when labelSelector is not set",
            ],
        ),
        (
            "key in MatchLabelKeys is forbidden to be specified when LabelSelector is not set and AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is false",
            vec![constraint(json!({ "matchLabelKeys": ["foo"] }))],
            legacy(),
            &[
                "field[0].matchLabelKeys: Forbidden: must not be specified when labelSelector is not set",
            ],
        ),
        (
            "invalid MatchLabels set on LabelSelector when AllowInvalidTopologySpreadConstraintLabelSelector is false",
            vec![constraint(json!({ "labelSelector": invalid_labels }))],
            preferred(),
            &[
                "field[0].labelSelector.matchLabels: Invalid value: \"NoUppercaseOrSpecialCharsLike=Equals\"",
            ],
        ),
        (
            "invalid MatchLabels set on LabelSelector when AllowInvalidTopologySpreadConstraintLabelSelector is true",
            vec![constraint(json!({ "labelSelector": invalid_labels }))],
            lenient(),
            &[],
        ),
        (
            "valid MatchLabels set on LabelSelector when AllowInvalidTopologySpreadConstraintLabelSelector is false",
            vec![constraint(
                json!({ "labelSelector": { "matchLabels": { "foo": "foo" } } }),
            )],
            preferred(),
            &[],
        ),
        (
            "invalid MatchLabelKeys when OldPodViolatesMatchLabelKeysValidation is false",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": twice }),
            )],
            preferred(),
            &[
                "field[0][0]: Invalid value: \"foo\": exists in both matchLabelKeys and labelSelector",
            ],
        ),
        (
            "invalid MatchLabelKeys when OldPodViolatesMatchLabelKeysValidation is true",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": twice }),
            )],
            legacy(),
            &[
                "field[0].matchLabelKeys[0]: Invalid value: \"foo\": exists in both matchLabelKeys and labelSelector",
            ],
        ),
        (
            "valid MatchLabelKeys when OldPodViolatesMatchLabelKeysValidation is false",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": once }),
            )],
            preferred(),
            &[],
        ),
        (
            "invalid MatchLabelKeys when AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is false and OldPodViolatesLegacyMatchLabelKeysValidation is false",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": once }),
            )],
            legacy(),
            &[BOTH],
        ),
        (
            "invalid MatchLabelKeys when AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is false and OldPodViolatesLegacyMatchLabelKeysValidation is true",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": once }),
            )],
            preferred(),
            &[],
        ),
        (
            "valid MatchLabelKeys when AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is false and OldPodViolatesLegacyMatchLabelKeysValidation is false",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": { "matchExpressions": [] } }),
            )],
            legacy(),
            &[],
        ),
        (
            "invalid MatchLabelKeys when AllowMatchLabelKeysInPodTopologySpread is false and AllowMatchLabelKeysInPodTopologySpreadSelectorMerge is true",
            vec![constraint(
                json!({ "matchLabelKeys": ["foo"], "labelSelector": twice }),
            )],
            legacy(),
            &[
                "field[0].matchLabelKeys[0]: Invalid value: \"foo\": exists in both matchLabelKeys and labelSelector",
            ],
        ),
    ];
    for (name, constraints, options, expected) in cases {
        let errors =
            validate_topology_spread_constraints(&constraints, &Path::new("field"), &options);
        assert_errors(name, &errors, expected);
    }
}

fn sysctl_errors(names: &[&str], spec_extra: Value, options: &Options) -> ErrorList {
    let sysctls: Vec<Value> = names.iter().map(|name| json!({ "name": name })).collect();
    let spec = merged(
        json!({ "securityContext": { "sysctls": sysctls } }),
        spec_extra,
    );
    validate_pod_security_context(&spec, &Path::new("foo"), options)
}

#[test]
fn sysctl_names() {
    let valid = [
        "a.b.c.d", "a", "a_b", "a-b", "abc", "abc.def", "a/b/c/d", "a/b.c",
    ];
    let long = "a".repeat(256);
    let invalid = [
        "*", "ä", "a_", "_", "__", "_a", "_a._b", "-", ".", "a.", ".a", "a.b.", "a*.b", "a*b",
        "*a", "a.*", "*", "abc*", "a.abc*", "a.b.*", "Abc", "/", "/a", "a/abc*", "a/b/*", &long,
    ];
    let options = Options::default();
    for name in valid {
        assert_errors(name, &sysctl_errors(&[name], json!({}), &options), &[]);
    }
    for name in invalid {
        let errors = sysctl_errors(&[name], json!({}), &options);
        assert_errors(
            name,
            &errors,
            &["must have at most 253 characters and match regex"],
        );
    }
    let errors = sysctl_errors(&[""], json!({}), &options);
    assert_errors(
        "empty name",
        &errors,
        &["foo.securityContext.sysctls[0].name: Required value"],
    );
}

#[test]
fn sysctls() {
    let strict = Options::default();
    let lenient = Options {
        allow_namespaced_sysctls_for_host_net_and_host_ipc: true,
        ..Options::default()
    };
    let net = [
        "net.ipv4.conf.enp3s0/200.forwarding",
        "net/ipv4/conf/enp3s0.200/forwarding",
    ];
    let ipc = ["kernel.shmmax", "kernel.msgmax"];
    let valid = ["net.foo.bar", "kernel.shmmax", net[0], net[1]];
    assert_errors("valid", &sysctl_errors(&valid, json!({}), &strict), &[]);
    let errors = sysctl_errors(&["i..nvalid", "_invalid"], json!({}), &strict);
    assert_errors(
        "invalid",
        &errors,
        &[
            "foo.securityContext.sysctls[0].name: Invalid value: \"i..nvalid\"",
            "foo.securityContext.sysctls[1].name: Invalid value: \"_invalid\"",
        ],
    );
    let errors = sysctl_errors(&["kernel.shmmax", "kernel.shmmax"], json!({}), &strict);
    assert_errors(
        "duplicates",
        &errors,
        &["foo.securityContext.sysctls[1].name: Duplicate value: \"kernel.shmmax\""],
    );
    let host_network = json!({ "hostNetwork": true });
    assert_errors(
        "host network",
        &sysctl_errors(&net, host_network.clone(), &strict),
        &[
            "may not be specified when 'hostNetwork' is true",
            "may not be specified when 'hostNetwork' is true",
        ],
    );
    assert_errors(
        "host network, allowed",
        &sysctl_errors(&net, host_network, &lenient),
        &[],
    );
    let host_ipc = json!({ "hostIPC": true });
    assert_errors(
        "host IPC",
        &sysctl_errors(&ipc, host_ipc.clone(), &strict),
        &[
            "may not be specified when 'hostIPC' is true",
            "may not be specified when 'hostIPC' is true",
        ],
    );
    assert_errors(
        "host IPC, allowed",
        &sysctl_errors(&ipc, host_ipc, &lenient),
        &[],
    );
}

#[test]
fn overhead() {
    let options = Options::default();
    let errors = validate_overhead(
        &json!({ "cpu": "10", "memory": "10G" }),
        &Path::new("overheads"),
        &options,
    );
    assert_errors("Valid Overhead for CPU + Memory", &errors, &[]);
    let errors = validate_overhead(
        &json!({ "my.org": "10m" }),
        &Path::new("resources"),
        &options,
    );
    assert_outcome("Invalid Overhead Resources", &errors, true);
}

#[test]
fn os() {
    let cases = [
        ("empty OS field", json!({}), true),
        ("valid OS linux", json!({ "name": "linux" }), false),
        ("valid OS windows", json!({ "name": "windows" }), false),
        ("empty OS", json!({ "name": "" }), true),
        ("invalid OS", json!({ "name": "dummyOS" }), true),
    ];
    for (name, os, expect_error) in cases {
        assert_outcome(
            name,
            &validate_os(&os, &Path::new("spec").child("os")),
            expect_error,
        );
    }
    let errors = validate(&spec(json!({})), None, &Path::new("spec"), &pod_options());
    assert_errors("no OS field", &errors, &[]);
    let errors = validate_os(
        &json!({ "name": "dummyOS" }),
        &Path::new("spec").child("os"),
    );
    assert_errors(
        "invalid OS",
        &errors,
        &["spec.os: Unsupported value: \"dummyOS\": supported values: \"linux\", \"windows\""],
    );
}

#[test]
fn os_specific_fields() {
    let linux = spec(json!({
        "os": { "name": "linux" },
        "securityContext": { "windowsOptions": { "runAsUserName": "user" } },
    }));
    let errors = validate(&linux, None, &Path::new("spec"), &pod_options());
    assert_errors(
        "windows options on linux",
        &errors,
        &[
            "spec.securityContext.windowsOptions: Forbidden: windows options cannot be set for a linux pod",
        ],
    );
    let windows = spec(json!({
        "os": { "name": "windows" },
        "securityContext": { "fsGroup": 1, "sysctls": [{ "name": "a", "value": "b" }] },
        "hostPID": true,
        "shareProcessNamespace": false,
    }));
    let errors = validate(&windows, None, &Path::new("spec"), &pod_options());
    assert_errors(
        "linux fields on windows",
        &errors,
        &[
            "spec.securityContext.fsGroup: Forbidden: cannot be set for a windows pod",
            "spec.securityContext.sysctls: Forbidden: cannot be set for a windows pod",
            "spec.hostPID: Forbidden: cannot be set for a windows pod",
            "spec.shareProcessNamespace: Forbidden: cannot be set for a windows pod",
        ],
    );
}

#[test]
fn hostname_override() {
    const FIELD: &str = "spec.hostnameOverride";
    let long = "a".repeat(65);
    let exact = "a".repeat(64);
    let cases: [(&str, Value, &[&str]); 10] = [
        (
            "Set HostnameOverride, but empty string",
            json!({ "hostnameOverride": "" }),
            &["spec.hostnameOverride: Invalid value: \"\""],
        ),
        (
            "Set HostnameOverride, less than 64 characters",
            json!({ "hostnameOverride": "a" }),
            &[],
        ),
        (
            "HostnameOverride is set should not error",
            json!({ "hostnameOverride": "custom-host" }),
            &[],
        ),
        (
            "Set HostnameOverride, equal 64 characters",
            json!({ "hostnameOverride": exact }),
            &[],
        ),
        (
            "Set HostnameOverride, but longer than 64 characters",
            json!({ "hostnameOverride": long }),
            &["spec.hostnameOverride: Too long: may not be more than 64 bytes"],
        ),
        (
            "Set HostnameOverride, but not RFC 1123 DNS subdomain should error",
            json!({ "hostnameOverride": "Not-RFC1123" }),
            &["spec.hostnameOverride: Invalid value: \"Not-RFC1123\""],
        ),
        (
            "SetHostnameAsFQDN=true and HostnameOverride is set should error",
            json!({ "setHostnameAsFQDN": true, "hostnameOverride": "custom-host" }),
            &[
                "spec.hostnameOverride: Forbidden: may not be specified when setHostnameAsFQDN is true",
            ],
        ),
        (
            "SetHostnameAsFQDN=false and HostnameOverride is set should not error",
            json!({ "setHostnameAsFQDN": false, "hostnameOverride": "custom-host" }),
            &[],
        ),
        (
            "HostNetwork=true and HostnameOverride is set should error",
            json!({ "hostnameOverride": "custom-host", "hostNetwork": true }),
            &["spec.hostnameOverride: Forbidden: may not be specified when hostNetwork is true"],
        ),
        (
            "HostNetwork=false and HostnameOverride is set should not error",
            json!({ "hostnameOverride": "custom-host", "hostNetwork": false }),
            &[],
        ),
    ];
    for (name, spec, expected) in cases {
        let errors = validate_hostname_override(&spec, &Path::new("spec"));
        assert_errors(name, &errors, expected);
        assert!(
            rendered(&errors)
                .iter()
                .all(|error| error.starts_with(FIELD))
        );
    }
}

#[test]
fn host_users() {
    let cgroup = |mode: &str| json!([{ "name": "test-container", "securityContext": { "cgroupOptions": { "mountMode": mode } } }]);
    let devices = json!([{ "name": "test-container", "volumeDevices": [{ "name": "test-volume", "devicePath": "/dev/test-device" }] }]);
    let host_network = Options {
        allow_user_namespaces_host_network_support: true,
        ..Options::default()
    };
    let volume_devices = Options {
        allow_user_namespaces_with_volume_devices: true,
        ..Options::default()
    };
    let plain = Options::default;
    let cases = [
        ("empty", json!({}), plain(), true),
        (
            "hostUsers unset",
            json!({ "securityContext": {} }),
            plain(),
            true,
        ),
        (
            "hostUsers=false",
            json!({ "hostUsers": false }),
            plain(),
            true,
        ),
        (
            "hostUsers=true",
            json!({ "hostUsers": true }),
            plain(),
            true,
        ),
        (
            "hostUsers=false & volumes",
            json!({ "hostUsers": false, "volumes": [
                { "name": "configmap", "configMap": { "name": "configmap" } },
                { "name": "secret", "secret": { "secretName": "secret" } },
                { "name": "downward-api", "downwardAPI": {} },
                { "name": "proj", "projected": {} },
                { "name": "empty-dir", "emptyDir": {} },
            ]}),
            plain(),
            true,
        ),
        (
            "hostUsers=false - stateful volume",
            json!({ "hostUsers": false, "volumes": [{ "name": "host-path", "hostPath": {} }] }),
            plain(),
            true,
        ),
        (
            "hostUsers=true - stateful volume",
            json!({ "hostUsers": true, "volumes": [{ "name": "host-path", "hostPath": {} }] }),
            plain(),
            true,
        ),
        (
            "hostUsers=false & HostNetwork",
            json!({ "hostUsers": false, "hostNetwork": true }),
            plain(),
            false,
        ),
        (
            "hostUsers=false & HostNetwork & container cgroupOptions ReadWrite",
            json!({ "hostUsers": false, "hostNetwork": true, "containers": cgroup("ReadWrite") }),
            host_network.clone(),
            false,
        ),
        (
            "hostUsers=false & HostNetwork & initContainer cgroupOptions ReadWrite",
            json!({ "hostUsers": false, "hostNetwork": true, "initContainers": cgroup("ReadWrite") }),
            host_network.clone(),
            false,
        ),
        (
            "hostUsers=false & HostNetwork & container cgroupOptions ReadOnly",
            json!({ "hostUsers": false, "hostNetwork": true, "containers": cgroup("ReadOnly") }),
            host_network.clone(),
            true,
        ),
        (
            "hostUsers=false & container cgroupOptions ReadWrite without HostNetwork",
            json!({ "hostUsers": false, "containers": cgroup("ReadWrite") }),
            host_network.clone(),
            true,
        ),
        (
            "hostUsers=true & HostNetwork & container cgroupOptions ReadWrite",
            json!({ "hostUsers": true, "hostNetwork": true, "containers": cgroup("ReadWrite") }),
            host_network,
            true,
        ),
        (
            "hostUsers=false & HostPID",
            json!({ "hostUsers": false, "hostPID": true }),
            plain(),
            false,
        ),
        (
            "hostUsers=false & HostIPC",
            json!({ "hostUsers": false, "hostIPC": true }),
            plain(),
            false,
        ),
        (
            "hostUsers=false & container volumeDevice",
            json!({ "hostUsers": false, "containers": devices }),
            plain(),
            false,
        ),
        (
            "hostUsers=false & initContainer volumeDevice",
            json!({ "hostUsers": false, "initContainers": devices }),
            plain(),
            false,
        ),
        (
            "hostUsers=false & ephemeralContainer volumeDevice",
            json!({ "hostUsers": false, "ephemeralContainers": devices }),
            plain(),
            false,
        ),
        (
            "opts: Allow... & hostUsers=false & container volumeDevice",
            json!({ "hostUsers": false, "containers": devices }),
            volume_devices.clone(),
            true,
        ),
        (
            "opts: Allow... & hostUsers=false & initContainer volumeDevice",
            json!({ "hostUsers": false, "initContainers": devices }),
            volume_devices,
            true,
        ),
    ];
    for (name, spec, options, success) in cases {
        let errors = validate_host_users(&spec, &Path::new("spec"), &options);
        assert_outcome(name, &errors, !success);
    }
    let errors = validate_host_users(
        &json!({ "hostUsers": false, "hostNetwork": true, "hostPID": true, "hostIPC": true }),
        &Path::new("spec"),
        &Options::default(),
    );
    assert_errors(
        "host namespaces",
        &errors,
        &[
            "spec.hostNetwork: Forbidden: when `hostUsers` is false",
            "spec.HostPID: Forbidden: when `hostUsers` is false",
            "spec.HostIPC: Forbidden: when `hostUsers` is false",
        ],
    );
}

#[test]
fn windows_security_context_options() {
    let dns_domain = format!("{}.liSH\\Container. User", "fOo".repeat(20));
    let short_segment = format!("{}.l\\Container. User", "fOo".repeat(20));
    let single_segment = format!("{}\\Container. User", "a".repeat(42));
    let long_spec = "a".repeat(64 * 1024 + 1);
    let long_netbios = format!("NetBios {}\\user", "a".repeat(8));
    let long_dns = format!(
        "{}.com\\user",
        &format!("{}.", "a".repeat(63)).repeat(4)[..253]
    );
    let long_user = "a".repeat(105);
    let bad_dns = format!("{}.com-\\user", "a".repeat(32));
    let cases = [
        ("an empty struct", json!({}), ""),
        (
            "a valid input",
            json!({ "gmsaCredentialSpecName": "dummy-gmsa-crep-spec-name", "gmsaCredentialSpec": "dummy-gmsa-crep-spec-contents" }),
            "",
        ),
        (
            "a GMSA cred spec name that is not a valid resource name",
            json!({ "gmsaCredentialSpecName": "not_a-valid-gmsa-crep-spec-name" }),
            "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character",
        ),
        (
            "empty GMSA cred spec contents",
            json!({ "gmsaCredentialSpec": "" }),
            "gmsaCredentialSpec cannot be an empty string",
        ),
        (
            "GMSA cred spec contents that are too long",
            json!({ "gmsaCredentialSpec": long_spec }),
            "gmsaCredentialSpec size must be under",
        ),
        (
            "a valid RunAsUserName",
            json!({ "runAsUserName": "Container. User" }),
            "",
        ),
        (
            "a valid RunAsUserName with NetBios Domain",
            json!({ "runAsUserName": "Network Service\\Container. User" }),
            "",
        ),
        (
            "a valid RunAsUserName with DNS Domain",
            json!({ "runAsUserName": dns_domain }),
            "",
        ),
        (
            "a valid RunAsUserName with DNS Domain with a single character segment",
            json!({ "runAsUserName": short_segment }),
            "",
        ),
        (
            "a valid RunAsUserName with a long single segment DNS Domain",
            json!({ "runAsUserName": single_segment }),
            "",
        ),
        (
            "an empty RunAsUserName",
            json!({ "runAsUserName": "" }),
            "runAsUserName cannot be an empty string",
        ),
        (
            "RunAsUserName containing a control character",
            json!({ "runAsUserName": "Container\tUser" }),
            "runAsUserName cannot contain control characters",
        ),
        (
            "RunAsUserName containing too many backslashes",
            json!({ "runAsUserName": "Container\\Foo\\Lish" }),
            "runAsUserName cannot contain more than one backslash",
        ),
        (
            "RunAsUserName containing backslash but empty Domain",
            json!({ "runAsUserName": "\\User" }),
            "runAsUserName's Domain doesn't match the NetBios nor the DNS format",
        ),
        (
            "RunAsUserName containing backslash but empty User",
            json!({ "runAsUserName": "Container\\" }),
            "runAsUserName's User cannot be empty",
        ),
        (
            "RunAsUserName's NetBios Domain is too long",
            json!({ "runAsUserName": long_netbios }),
            "runAsUserName's Domain doesn't match the NetBios",
        ),
        (
            "RunAsUserName's DNS Domain is too long",
            json!({ "runAsUserName": long_dns }),
            "runAsUserName's Domain length must be under",
        ),
        (
            "RunAsUserName's User is too long",
            json!({ "runAsUserName": long_user }),
            "runAsUserName's User length must not be longer than",
        ),
        (
            "RunAsUserName's User cannot contain only spaces or periods",
            json!({ "runAsUserName": "... ..." }),
            "runAsUserName's User cannot contain only periods or spaces",
        ),
        (
            "RunAsUserName's NetBios Domain cannot start with a dot",
            json!({ "runAsUserName": ".FooLish\\User" }),
            "runAsUserName's Domain doesn't match the NetBios",
        ),
        (
            "RunAsUserName's NetBios Domain cannot contain invalid characters",
            json!({ "runAsUserName": "Foo? Lish?\\User" }),
            "runAsUserName's Domain doesn't match the NetBios",
        ),
        (
            "RunAsUserName's DNS Domain cannot contain invalid characters",
            json!({ "runAsUserName": bad_dns }),
            "runAsUserName's Domain doesn't match the NetBios nor the DNS format",
        ),
        (
            "RunAsUserName's User cannot contain invalid characters",
            json!({ "runAsUserName": "Container/User" }),
            "runAsUserName's User cannot contain the following characters",
        ),
    ];
    assert_errors(
        "a nil pointer",
        &validate_windows_security_context_options(None, &Path::default()),
        &[],
    );
    for (name, options, expected) in cases {
        let errors = validate_windows_security_context_options(Some(&options), &Path::default());
        if expected.is_empty() {
            assert_errors(name, &errors, &[]);
        } else {
            let first = rendered(&errors).into_iter().next().unwrap_or_default();
            assert!(first.contains(expected), "{name}: got {first:?}");
        }
    }
}

#[test]
fn windows_host_process_pod() {
    let host_process = |value: bool| json!({ "windowsOptions": { "hostProcess": value } });
    let with = |value: bool| json!({ "name": "container", "securityContext": host_process(value) });
    let bare = json!({ "name": "container" });
    let cases = [
        (
            "pod-wide HostProcess=true, and HostNetwork unset should not validate",
            json!({ "securityContext": host_process(true), "containers": [bare] }),
            true,
        ),
        (
            "pod-wide HostProcess=true, and HostNetwork set should validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [bare] }),
            false,
        ),
        (
            "pod-wide HostProcess=true, HostNetwork set, and containers setting HostProcess=true should validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [with(true)], "initContainers": [with(true)] }),
            false,
        ),
        (
            "pod-wide HostProcess=nil, HostNetwork set, and all containers setting HostProcess=true should validate",
            json!({ "hostNetwork": true, "containers": [with(true)], "initContainers": [with(true)] }),
            false,
        ),
        (
            "some containers setting HostProcess=true, and others setting HostProcess=false should not validate",
            json!({ "hostNetwork": true, "containers": [with(true)], "initContainers": [with(false)] }),
            true,
        ),
        (
            "some containers setting HostProcess=true, and other leaving HostProcess unset should not validate",
            json!({ "hostNetwork": true, "containers": [with(true)], "initContainers": [bare] }),
            true,
        ),
        (
            "pod-wide HostProcess=true, some containers setting HostProcess=true, and init containers setting HostProcess=false should not validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [with(true)], "initContainers": [with(false)] }),
            true,
        ),
        (
            "pod-wide HostProcess=true, some containers setting HostProcess=true, and others setting HostProcess=false should not validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [with(true), with(false)] }),
            true,
        ),
        (
            "pod-wide HostProcess=true, some containers setting HostProcess=true, and others leaving HostProcess=nil should validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [with(true), bare] }),
            false,
        ),
        (
            "pod-wide HostProcess=false, some contaienrs setting HostProccess=true should not validate",
            json!({ "hostNetwork": true, "securityContext": host_process(false), "containers": [with(true), bare] }),
            true,
        ),
        (
            "Pod's HostProcess set to true but all containers override to false should not validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [with(false)] }),
            true,
        ),
        (
            "Non-HostProcess ephemeral container in HostProcess pod should not validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [bare], "ephemeralContainers": [with(false)] }),
            true,
        ),
        (
            "HostProcess ephemeral container in HostProcess pod should validate",
            json!({ "hostNetwork": true, "securityContext": host_process(true), "containers": [bare], "ephemeralContainers": [bare] }),
            false,
        ),
        (
            "Non-HostProcess ephemeral container in Non-HostProcess pod should validate",
            json!({ "containers": [bare], "ephemeralContainers": [with(false)] }),
            false,
        ),
        (
            "HostProcess ephemeral container in Non-HostProcess pod should not validate",
            json!({ "containers": [bare], "ephemeralContainers": [with(true)] }),
            true,
        ),
    ];
    for (name, spec, expect_error) in cases {
        let errors = validate_windows_host_process_pod(&spec, &Path::new("spec"));
        assert_outcome(name, &errors, expect_error);
    }
}

#[test]
fn pod_resource_consistency() {
    const HUGE: &str = "hugepages-2Mi";
    let requesting = |requests: Value| json!({ "resources": { "requests": requests } });
    let limited = |limits: Value| json!({ "resources": { "limits": limits } });
    let cases: Vec<(&str, Value, Options, &[&str])> = vec![
        (
            "aggregate container requests less than pod requests",
            json!({
                "resources": { "requests": cpu_and_memory("10", "10Mi") },
                "containers": [requesting(cpu_and_memory("5", "5Mi")), requesting(cpu_and_memory("4", "3Mi"))],
            }),
            Options::default(),
            &[],
        ),
        (
            "aggregate container requests equal to pod requests",
            json!({
                "resources": { "requests": cpu_and_memory("10", "10Mi") },
                "containers": [requesting(cpu_and_memory("5", "5Mi")), requesting(cpu_and_memory("5", "5Mi"))],
            }),
            Options::default(),
            &[],
        ),
        (
            "aggregate container requests greater than pod requests",
            json!({
                "resources": { "requests": cpu_and_memory("10", "10Mi") },
                "containers": [requesting(cpu_and_memory("6", "5Mi")), requesting(cpu_and_memory("8", "7Mi"))],
            }),
            Options::default(),
            &[
                "spec.resources.requests[cpu]: Invalid value: \"10\": must be greater than or equal to aggregate container requests of 14",
                "spec.resources.requests[memory]: Invalid value: \"10Mi\": must be greater than or equal to aggregate container requests of 12Mi",
            ],
        ),
        (
            "container requests with resources unsupported at pod-level",
            json!({
                "resources": { "requests": cpu_and_memory("10", "10Mi") },
                "containers": [
                    requesting(json!({ "cpu": "6", "memory": "5Mi", "storage": "10Gi" })),
                    requesting(json!({ "cpu": "4", "memory": "3Mi", "storage": "5Gi" })),
                ],
            }),
            Options::default(),
            &[],
        ),
        (
            "aggregate container limits less than pod limits",
            json!({
                "resources": { "limits": { "cpu": "10", "memory": "10Mi", HUGE: "10Mi" } },
                "containers": [
                    limited(json!({ "cpu": "5", "memory": "5Mi", HUGE: "4Mi" })),
                    limited(json!({ "cpu": "4", "memory": "3Mi", HUGE: "4Mi" })),
                ],
            }),
            Options::default(),
            &[],
        ),
        (
            "aggregate container limits equal to pod limits",
            json!({
                "resources": { "limits": { "cpu": "10", "memory": "10Mi", HUGE: "8Mi" } },
                "containers": [
                    limited(json!({ "cpu": "5", "memory": "5Mi", HUGE: "4Mi" })),
                    limited(json!({ "cpu": "5", "memory": "5Mi", HUGE: "4Mi" })),
                ],
            }),
            Options::default(),
            &[],
        ),
        (
            "aggregate container limits greater than pod limits",
            json!({
                "resources": { "limits": cpu_and_memory("10", "10Mi") },
                "containers": [limited(cpu_and_memory("5", "5Mi")), limited(cpu_and_memory("6", "9Mi"))],
            }),
            Options::default(),
            &[],
        ),
        (
            "hugepage aggregate container limits greater than pod limits",
            json!({
                "resources": { "limits": { "cpu": "10", HUGE: "4Mi" } },
                "containers": [limited(json!({ "cpu": "6", HUGE: "4Mi" })), limited(json!({ "cpu": "6", HUGE: "4Mi" }))],
            }),
            Options::default(),
            &[
                "spec.resources.limits[hugepages-2Mi]: Invalid value: \"4Mi\": must be greater than or equal to aggregate container limits of 8Mi",
            ],
        ),
        (
            "individual container limits greater than pod limits",
            json!({
                "resources": { "limits": cpu_and_memory("10", "10Mi") },
                "containers": [limited(cpu_and_memory("11", "5Mi"))],
            }),
            Options::default(),
            &[
                "spec.resources.containers[0][cpu].limits: Invalid value: \"11\": must be less than or equal to pod limits of 10",
            ],
        ),
        (
            "individual init container limits greater than pod limits",
            json!({
                "resources": { "limits": cpu_and_memory("10", "10Mi") },
                "initContainers": [limited(cpu_and_memory("11", "5Mi"))],
            }),
            Options::default(),
            &[
                "spec.initContainers[0].resources.limits[cpu]: Invalid value: \"11\": must be less than or equal to pod limits of 10",
            ],
        ),
        (
            "individual init container limits greater than pod limits allowed when ratcheted on update",
            json!({
                "resources": { "limits": cpu_and_memory("10", "10Mi") },
                "initContainers": [limited(cpu_and_memory("11", "5Mi"))],
            }),
            Options {
                allow_init_container_limits_exceeding_pod_limits: true,
                ..Options::default()
            },
            &[],
        ),
    ];
    for (name, spec, options, expected) in cases {
        let errors =
            validate_pod_resources(&spec, &Default::default(), &Path::new("spec"), &options);
        assert_errors(name, &errors, expected);
    }
}

#[test]
fn init_containers_count_towards_the_aggregate() {
    let requesting = |cpu: &str| json!({ "resources": { "requests": { "cpu": cpu } } });
    let sidecar = merged(requesting("2"), json!({ "restartPolicy": "Always" }));
    let spec = json!({
        "resources": { "requests": { "cpu": "4" } },
        "containers": [requesting("1")],
        "initContainers": [sidecar, requesting("3")],
    });
    let errors = validate_pod_resources(
        &spec,
        &Default::default(),
        &Path::new("spec"),
        &Options::default(),
    );
    assert_errors(
        "sidecar plus init container",
        &errors,
        &["must be greater than or equal to aggregate container requests of 5"],
    );
}

#[test]
fn pod_specific_annotations() {
    let annotated = |key: &str, value: &str| json!({ "annotations": { key: value } });
    let one = spec(json!({}));
    let cases: [(&str, Value, &str); 13] = [
        (
            "must be a valid pod seccomp profile",
            annotated("seccomp.security.alpha.kubernetes.io/pod", "foo"),
            "must be a valid seccomp profile",
        ),
        (
            "must be a valid container seccomp profile",
            annotated("container.seccomp.security.alpha.kubernetes.io/foo", "foo"),
            "must be a valid seccomp profile",
        ),
        (
            "must be a non-empty container profile in seccomp annotation",
            annotated("container.seccomp.security.alpha.kubernetes.io/foo", ""),
            "must be a valid seccomp profile",
        ),
        (
            "must be a relative path in a node-local seccomp profile annotation",
            annotated("seccomp.security.alpha.kubernetes.io/pod", "localhost//foo"),
            "must be a relative path",
        ),
        (
            "must not start with '../'",
            annotated(
                "seccomp.security.alpha.kubernetes.io/pod",
                "localhost/../foo",
            ),
            "must not contain '..'",
        ),
        (
            "AppArmor profile must apply to a container",
            annotated(
                "container.apparmor.security.beta.kubernetes.io/fake-ctr",
                "runtime/default",
            ),
            "metadata.annotations[container.apparmor.security.beta.kubernetes.io/fake-ctr]: Invalid value: \"fake-ctr\": container not found",
        ),
        (
            "AppArmor profile format must be valid",
            annotated(
                "container.apparmor.security.beta.kubernetes.io/ctr",
                "bad-name",
            ),
            "invalid AppArmor profile name",
        ),
        (
            "only default AppArmor profile may start with runtime/",
            annotated(
                "container.apparmor.security.beta.kubernetes.io/ctr",
                "runtime/foo",
            ),
            "invalid AppArmor profile name",
        ),
        (
            "mirror-pod present without nodeName",
            annotated("kubernetes.io/config.mirror", ""),
            "must set spec.nodeName if mirror pod annotation is set",
        ),
        (
            "mirror-pod populated without nodeName",
            annotated("kubernetes.io/config.mirror", "foo"),
            "must set spec.nodeName if mirror pod annotation is set",
        ),
        (
            "invalid pod-deletion-cost",
            annotated("controller.kubernetes.io/pod-deletion-cost", "text"),
            "metadata.annotations[controller.kubernetes.io/pod-deletion-cost]: Invalid value: \"text\": must be a 32bit integer",
        ),
        (
            "invalid leading zeros pod-deletion-cost",
            annotated("controller.kubernetes.io/pod-deletion-cost", "008"),
            "metadata.annotations[controller.kubernetes.io/pod-deletion-cost]: Invalid value: \"008\": must be a 32bit integer",
        ),
        (
            "invalid leading plus sign pod-deletion-cost",
            annotated("controller.kubernetes.io/pod-deletion-cost", "+10"),
            "metadata.annotations[controller.kubernetes.io/pod-deletion-cost]: Invalid value: \"+10\": must be a 32bit integer",
        ),
    ];
    let path = Path::new("metadata").child("annotations");
    for (name, meta, expected) in cases {
        let errors = validate_pod_specific_annotations(&meta, &one, &path, &Options::default());
        assert_errors(name, &errors, &[expected]);
    }
    let valid = json!({ "annotations": {
        "controller.kubernetes.io/pod-deletion-cost": "-100",
        "seccomp.security.alpha.kubernetes.io/pod": "localhost/foo",
        "container.apparmor.security.beta.kubernetes.io/ctr": "localhost/foo",
        "scheduler.alpha.kubernetes.io/tolerations": "[{\"key\":\"foo\",\"operator\":\"Exists\"}]",
    }});
    let errors = validate_pod_specific_annotations(&valid, &one, &path, &Options::default());
    assert_errors("valid annotations", &errors, &[]);
}

#[test]
fn seccomp_and_app_armor_fields_match_annotations() {
    let annotated = |key: &str, value: &str| json!({ "annotations": { key: value } });
    let path = Path::new("spec");
    let pod = json!({ "securityContext": { "seccompProfile": { "type": "Unconfined" } }, "containers": [container("ctr")] });
    let errors = validate_seccomp_annotations_and_fields(
        &annotated(
            "seccomp.security.alpha.kubernetes.io/pod",
            "runtime/default",
        ),
        &pod,
        &path,
    );
    assert_errors(
        "must match seccomp profile type and pod annotation",
        &errors,
        &[
            "spec.securityContext.seccompProfile.type: Forbidden: seccomp type in annotation and field must match",
        ],
    );
    let in_container = |context: Value| json!({ "containers": [merged(container("ctr"), json!({ "securityContext": context }))] });
    let errors = validate_seccomp_annotations_and_fields(
        &annotated(
            "container.seccomp.security.alpha.kubernetes.io/ctr",
            "runtime/default",
        ),
        &in_container(json!({ "seccompProfile": { "type": "Unconfined" } })),
        &path,
    );
    assert_errors(
        "must match seccomp profile type and container annotation",
        &errors,
        &[
            "spec.containers[0].securityContext.seccompProfile.type: Forbidden: seccomp type in annotation and field must match",
        ],
    );
    let app_armor = "container.apparmor.security.beta.kubernetes.io/ctr";
    let errors = validate_app_armor_annotations_and_fields_match_on_create(
        &annotated(app_armor, "runtime/default"),
        &in_container(json!({ "appArmorProfile": { "type": "Unconfined" } })),
        &path,
    );
    assert_errors(
        "mismatched AppArmor field and annotation types",
        &errors,
        &[
            "spec.containers[0].securityContext.appArmorProfile.type: Forbidden: apparmor type in annotation and field must match",
        ],
    );
    let errors = validate_app_armor_annotations_and_fields_match_on_create(
        &annotated(app_armor, "runtime/default"),
        &json!({ "securityContext": { "appArmorProfile": { "type": "Unconfined" } }, "containers": [container("ctr")] }),
        &path,
    );
    assert_errors(
        "mismatched AppArmor pod field and annotation types",
        &errors,
        &["Forbidden: apparmor type in annotation and field must match"],
    );
    let errors = validate_app_armor_annotations_and_fields_match_on_create(
        &annotated(app_armor, "localhost/foo"),
        &in_container(
            json!({ "appArmorProfile": { "type": "Localhost", "localhostProfile": "bar" } }),
        ),
        &path,
    );
    assert_errors(
        "mismatched AppArmor localhost profiles",
        &errors,
        &[
            "spec.containers[0].securityContext.appArmorProfile.localhostProfile: Forbidden: apparmor profile in annotation and field must match",
        ],
    );
}

#[test]
fn template() {
    let template = |metadata: Value, overrides: Value| json!({ "metadata": metadata, "spec": spec(overrides) });
    let path = Path::new("spec").child("template");
    let options = Options::default();
    let good = template(json!({ "labels": { "a": "b" } }), json!({}));
    assert_errors(
        "valid template",
        &validate_template(&good, &path, &options),
        &[],
    );
    let bad_label = template(
        json!({ "labels": { "NoUppercaseOrSpecialCharsLike=Equals": "bar" } }),
        json!({}),
    );
    assert_mentions(
        "bad label",
        &validate_template(&bad_label, &path, &options),
        "spec.template.labels: Invalid value: \"NoUppercaseOrSpecialCharsLike=Equals\"",
    );
    let ephemeral = template(
        json!({}),
        json!({ "ephemeralContainers": [container("debug")] }),
    );
    assert_mentions(
        "ephemeral containers",
        &validate_template(&ephemeral, &path, &options),
        "spec.template.spec.ephemeralContainers: Forbidden: ephemeral containers not allowed in pod template",
    );

    let selected = validate_template_for_selector(Some(&good), [("a", "b")], &path, &options);
    assert_errors("selector matches", &selected, &[]);
    let unselected = validate_template_for_selector(Some(&good), [("a", "c")], &path, &options);
    assert_errors(
        "selector does not match",
        &unselected,
        &[
            "spec.template.metadata.labels: Invalid value: {\"a\":\"b\"}: `selector` does not match template `labels`",
        ],
    );
    let missing = validate_template_for_selector(None, [("a", "b")], &path, &options);
    assert_errors("no template", &missing, &["spec.template: Required value"]);
    let never = template(
        json!({ "labels": { "a": "b" } }),
        json!({ "restartPolicy": "Never", "activeDeadlineSeconds": 5 }),
    );
    let errors = validate_template_for_selector(Some(&never), [("a", "b")], &path, &options);
    assert_errors(
        "restart policy and deadline",
        &errors,
        &[
            "spec.template.spec.restartPolicy: Unsupported value: \"Never\": supported values: \"Always\"",
            "spec.template.spec.activeDeadlineSeconds: Forbidden: activeDeadlineSeconds in ReplicationController is not Supported",
        ],
    );
}

#[test]
fn options_from_the_old_spec() {
    let fresh = Options::new(None, None, None);
    assert!(!fresh.allow_invalid_pod_deletion_cost);
    assert!(!fresh.allow_taint_toleration_comparison_operators);
    assert!(!fresh.allow_indivisible_huge_pages_values);
    assert!(fresh.allow_container_restart_policy_rules);
    assert!(!fresh.allow_only_recursive_selinux_change_policy);

    let old = json!({
        "tolerations": [{ "key": "sla", "operator": "Gt", "value": "5" }],
        "hostUsers": false,
        "hostNetwork": true,
        "podNetwork": "Isolated",
        "securityContext": { "sysctls": [{ "name": "net.ipv4.ip_forward", "value": "1" }] },
        "containers": [{ "name": "ctr", "volumeDevices": [{ "name": "v", "devicePath": "/dev/x" }] }],
        "topologySpreadConstraints": [{
            "matchLabelKeys": ["foo"],
            "labelSelector": { "matchLabels": { "Bad Key": "x" }, "matchExpressions": [
                { "key": "foo", "operator": "In", "values": ["a"] },
                { "key": "foo", "operator": "In", "values": ["b"] },
            ]},
        }],
        "affinity": { "nodeAffinity": { REQUIRED: { "nodeSelectorTerms": [{
            "matchExpressions": [{ "key": "k", "operator": "In", "values": ["-1"] }],
        }]}}},
    });
    let old_meta =
        json!({ "annotations": { "controller.kubernetes.io/pod-deletion-cost": "008" } });
    let ratcheted = Options::new(None, Some(&old), Some(&old_meta));
    assert!(ratcheted.allow_invalid_pod_deletion_cost);
    assert!(ratcheted.allow_taint_toleration_comparison_operators);
    assert!(ratcheted.allow_user_namespaces_host_network_support);
    assert!(ratcheted.allow_user_namespaces_with_volume_devices);
    assert!(ratcheted.allow_pod_network);
    assert!(ratcheted.allow_namespaced_sysctls_for_host_net_and_host_ipc);
    assert!(ratcheted.allow_invalid_topology_spread_constraint_label_selector);
    assert!(ratcheted.old_pod_violates_match_label_keys_validation);
    assert!(ratcheted.allow_invalid_label_value_in_required_node_affinity);
    assert!(!ratcheted.allow_invalid_label_value_in_selector);
    assert!(!ratcheted.resource_is_pod);
}

#[test]
fn spec_defaults() {
    let mut spec =
        json!({ "containers": [{ "name": "ctr", "image": "image" }], "serviceAccount": "acct" });
    set_defaults(&mut spec);
    assert_eq!(spec["dnsPolicy"], "ClusterFirst");
    assert_eq!(spec["restartPolicy"], "Always");
    assert_eq!(spec["terminationGracePeriodSeconds"], 30);
    assert_eq!(spec["schedulerName"], "default-scheduler");
    assert_eq!(spec["securityContext"], json!({}));
    assert_eq!(spec["serviceAccountName"], "acct");
    assert_eq!(spec.get("enableServiceLinks"), None);

    let mut kept = json!({
        "dnsPolicy": "Default",
        "restartPolicy": "Never",
        "terminationGracePeriodSeconds": 5,
        "schedulerName": "mine",
        "serviceAccountName": "new",
        "serviceAccount": "old",
        "overhead": { "cpu": "1.0005" },
        "resources": { "limits": { "cpu": "0.0001" }, "requests": { "memory": "1Gi" } },
    });
    set_defaults(&mut kept);
    assert_eq!(kept["dnsPolicy"], "Default");
    assert_eq!(kept["restartPolicy"], "Never");
    assert_eq!(kept["terminationGracePeriodSeconds"], 5);
    assert_eq!(kept["schedulerName"], "mine");
    assert_eq!(kept["serviceAccount"], "new");
    assert_eq!(kept["overhead"]["cpu"], "1001m");
    assert_eq!(kept["resources"]["limits"]["cpu"], "1m");
    assert_eq!(kept["resources"]["requests"]["memory"], "1Gi");
}

#[test]
fn pod_defaults() {
    let mut pod = json!({
        "spec": {
            "hostNetwork": true,
            "terminationGracePeriodSeconds": -5,
            "containers": [{
                "name": "ctr",
                "ports": [{ "containerPort": 80 }, { "containerPort": 81, "hostPort": 90 }],
                "resources": { "limits": { "cpu": "1", "memory": "1Gi", "swap": "1Gi" }, "requests": { "memory": "500Mi" } },
                "livenessProbe": { "httpGet": { "path": "/", "port": 80 } },
                "lifecycle": { "preStop": { "httpGet": { "path": "/", "port": 80, "protocol": "H2C" } } },
            }],
            "initContainers": [{ "name": "init", "ports": [{ "containerPort": 82 }], "resources": { "limits": { "cpu": "2" } } }],
        },
        "status": { "podIP": "10.0.0.1" },
    });
    set_pod_defaults(&mut pod);
    let spec = &pod["spec"];
    assert_eq!(spec["terminationGracePeriodSeconds"], 1);
    assert_eq!(spec["enableServiceLinks"], true);
    let ctr = &spec["containers"][0];
    assert_eq!(ctr["ports"][0]["hostPort"], 80);
    assert_eq!(ctr["ports"][1]["hostPort"], 90);
    assert_eq!(
        ctr["resources"]["requests"],
        json!({ "cpu": "1", "memory": "500Mi" })
    );
    assert_eq!(ctr["livenessProbe"]["httpGet"]["protocol"], "HTTP1");
    assert_eq!(ctr["lifecycle"]["preStop"]["httpGet"]["protocol"], "H2C");
    let init = &spec["initContainers"][0];
    assert_eq!(init["ports"][0]["hostPort"], 82);
    assert_eq!(init["resources"]["requests"], json!({ "cpu": "2" }));
    assert_eq!(pod["status"]["podIPs"], json!([{ "ip": "10.0.0.1" }]));

    let mut from_list = json!({ "spec": { "containers": [] }, "status": { "podIPs": [{ "ip": "10.0.0.2" }, { "ip": "fd00::2" }] } });
    set_pod_defaults(&mut from_list);
    assert_eq!(from_list["status"]["podIP"], "10.0.0.2");
    assert_eq!(from_list["spec"]["enableServiceLinks"], true);
    assert_eq!(from_list["spec"]["terminationGracePeriodSeconds"], 30);
}

#[test]
fn service_account_alias_defaults() {
    let cases = [
        ("neither set", "", "", ""),
        ("both set to the same value", "a", "a", "a"),
        ("both set, serviceAccountName wins", "a", "b", "a"),
        ("only serviceAccountName set", "a", "", "a"),
        ("only deprecated alias set", "", "a", "a"),
    ];
    for (name, account, deprecated, expected) in cases {
        let mut pod = json!({ "spec": {} });
        for (key, value) in [
            ("serviceAccountName", account),
            ("serviceAccount", deprecated),
        ] {
            if !value.is_empty() {
                pod["spec"][key] = value.into();
            }
        }
        set_pod_defaults(&mut pod);
        for key in ["serviceAccountName", "serviceAccount"] {
            let got = pod["spec"]
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default();
            assert_eq!(got, expected, "{name}: {key}");
        }
    }
}

#[test]
fn pod_status_ip_defaults() {
    let ips = |ips: &[&str]| -> Value { ips.iter().map(|ip| json!({ "ip": ip })).collect() };
    type Case<'a> = (&'a str, &'a str, &'a [&'a str], &'a str, &'a [&'a str]);
    let cases: [Case; 5] = [
        (
            "only podIP, podIPs synthesized",
            "10.0.0.1",
            &[],
            "10.0.0.1",
            &["10.0.0.1"],
        ),
        (
            "mismatched, podIP authoritative",
            "10.0.0.2",
            &["10.0.0.1", "2000::"],
            "10.0.0.2",
            &["10.0.0.2"],
        ),
        (
            "only podIPs, podIP filled",
            "",
            &["10.0.0.1", "2000::"],
            "10.0.0.1",
            &["10.0.0.1", "2000::"],
        ),
        (
            "consistent dual-stack preserved",
            "10.0.0.1",
            &["10.0.0.1", "2000::"],
            "10.0.0.1",
            &["10.0.0.1", "2000::"],
        ),
        ("neither set", "", &[], "", &[]),
    ];
    for (name, ip, list, expect_ip, expect_list) in cases {
        let mut pod = json!({ "status": {} });
        if !ip.is_empty() {
            pod["status"]["podIP"] = ip.into();
        }
        if !list.is_empty() {
            pod["status"]["podIPs"] = ips(list);
        }
        set_pod_defaults(&mut pod);
        let status = &pod["status"];
        assert_eq!(
            status
                .get("podIP")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            expect_ip,
            "{name}"
        );
        let expected = (!expect_list.is_empty()).then(|| ips(expect_list));
        assert_eq!(status.get("podIPs"), expected.as_ref(), "{name}");
    }
}

#[test]
fn termination_grace_period_defaults() {
    for (name, grace, expected) in [
        ("negative clamped to 1", -1, 1),
        ("zero preserved", 0, 0),
        ("positive preserved", 42, 42),
    ] {
        let mut pod = json!({ "spec": { "terminationGracePeriodSeconds": grace } });
        set_pod_defaults(&mut pod);
        assert_eq!(
            pod["spec"]["terminationGracePeriodSeconds"], expected,
            "{name}"
        );
    }
}

#[test]
fn request_defaults() {
    let resources =
        json!({ "requests": { "memory": "0" }, "limits": { "cpu": "100m", "memory": "1Gi" } });
    let swap_only =
        |swap: &str| json!({ "name": "c", "resources": { "limits": { "swap": swap } } });
    let mut pod = json!({ "spec": {
        "containers": [{ "resources": resources }, swap_only("1Gi")],
        "initContainers": [{ "resources": resources }, swap_only("512Mi")],
        "resources": { "limits": { "swap": "2Gi" } },
    }});
    set_pod_defaults(&mut pod);
    for key in ["containers", "initContainers"] {
        let requests = &pod["spec"][key][0]["resources"]["requests"];
        assert_eq!(requests, &json!({ "cpu": "100m", "memory": "0" }), "{key}");
        assert_eq!(
            pod["spec"][key][1]["resources"].get("requests"),
            None,
            "{key}: limit-only"
        );
    }
    assert_eq!(pod["spec"]["resources"].get("requests"), None);
}

#[test]
fn host_network_port_defaults() {
    let ports = json!([{ "ports": [{ "containerPort": 8080 }] }]);
    let mut pod =
        json!({ "spec": { "hostNetwork": true, "containers": ports, "initContainers": ports } });
    set_pod_defaults(&mut pod);
    for key in ["containers", "initContainers"] {
        assert_eq!(pod["spec"][key][0]["ports"][0]["hostPort"], 8080, "{key}");
    }
    let mut template = json!({ "spec": { "hostNetwork": true, "containers": ports } });
    super::set_template_defaults(&mut template);
    assert_eq!(
        template["spec"]["containers"][0]["ports"][0].get("hostPort"),
        None
    );
}

#[test]
fn a_scheduling_group_is_kept_only_where_one_is_stored() {
    let group = json!({"podGroupName": "workers"});
    let mut new = json!({"schedulingGroup": group});
    drop_disabled_fields(&mut new, None);
    assert_eq!(new, json!({}));

    let mut changed = json!({"schedulingGroup": group});
    drop_disabled_fields(&mut changed, Some(&json!({})));
    assert_eq!(changed, json!({}));

    let stored = json!({"schedulingGroup": group});
    let mut kept = stored.clone();
    drop_disabled_fields(&mut kept, Some(&stored));
    assert_eq!(kept, stored);
}
