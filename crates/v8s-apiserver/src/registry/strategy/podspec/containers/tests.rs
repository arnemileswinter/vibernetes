use serde_json::json;

use super::*;

fn texts(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

/// Every error must contain `expected`; there must be at least one.
fn all_contain(name: &str, errors: &ErrorList, expected: &str) {
    assert!(!errors.is_empty(), "{name}: expected a failure");
    for error in errors {
        let text = error.to_string();
        assert!(
            text.contains(expected),
            "{name}: {text:?} lacks {expected:?}"
        );
    }
}

fn path() -> Path {
    Path::new("field")
}

fn with_scope<T>(volumes: &[Value], run: impl FnOnce(&PodScope<'_>) -> T) -> T {
    let volumes: Volumes<'_> = volumes
        .iter()
        .map(|volume| (string(volume, "name"), volume))
        .collect();
    let claims = BTreeSet::new();
    run(&PodScope {
        volumes: &volumes,
        claim_names: &claims,
        grace_period: Some(30),
        restart_policy: "Always",
        host_users: true,
        os: None,
    })
}

fn container(name: &str) -> Value {
    json!({"name": name, "image": "image", "imagePullPolicy": "IfNotPresent",
           "terminationMessagePolicy": "File"})
}

fn merged(mut base: Value, extra: Value) -> Value {
    if let (Some(base), Value::Object(extra)) = (base.as_object_mut(), extra) {
        base.extend(extra);
    }
    base
}

fn containers(list: &[Value], options: &Options) -> Vec<String> {
    with_scope(&[], |pod| {
        texts(&validate_containers(
            list,
            pod,
            &Path::new("containers"),
            options,
        ))
    })
}

fn rules_options() -> Options {
    Options {
        allow_container_restart_policy_rules: true,
        allow_restart_all_containers: true,
        allow_env_files_validation: true,
        ..Options::default()
    }
}

#[test]
fn ports() {
    let good = [
        json!([{"name": "abc", "containerPort": 80, "hostPort": 80, "protocol": "TCP"}]),
        json!([{"name": "easy", "containerPort": 82, "protocol": "TCP"},
               {"name": "as", "containerPort": 83, "protocol": "UDP"},
               {"name": "do-re-me", "containerPort": 84, "protocol": "SCTP"}]),
        json!([{"containerPort": 85, "protocol": "TCP"}]),
        json!([]),
    ];
    for ports in good {
        let errors = validate_ports(ports.as_array().unwrap(), &path());
        assert!(errors.is_empty(), "{ports}: {errors:?}");
    }
    let bad = [
        (
            "name > 15 characters",
            json!([{"name": "a".repeat(16), "containerPort": 80, "protocol": "TCP"}]),
            "name: Invalid value",
            "15",
        ),
        (
            "name contains invalid characters",
            json!([{"name": "a.b.c", "containerPort": 80, "protocol": "TCP"}]),
            "name: Invalid value",
            "alpha-numeric",
        ),
        (
            "name is a number",
            json!([{"name": "80", "containerPort": 80, "protocol": "TCP"}]),
            "name: Invalid value",
            "at least one letter",
        ),
        (
            "name not unique",
            json!([{"name": "abc", "containerPort": 80, "protocol": "TCP"}, {"name": "abc", "containerPort": 81, "protocol": "TCP"}]),
            "[1].name: Duplicate value",
            "\"abc\"",
        ),
        (
            "zero container port",
            json!([{"containerPort": 0, "protocol": "TCP"}]),
            "containerPort: Required value",
            "",
        ),
        (
            "invalid container port",
            json!([{"containerPort": 65536, "protocol": "TCP"}]),
            "containerPort: Invalid value",
            "between",
        ),
        (
            "invalid host port",
            json!([{"containerPort": 80, "hostPort": 65536, "protocol": "TCP"}]),
            "hostPort: Invalid value",
            "between",
        ),
        (
            "invalid protocol case",
            json!([{"containerPort": 80, "protocol": "tcp"}]),
            "protocol: Unsupported value",
            "supported values: \"SCTP\", \"TCP\", \"UDP\"",
        ),
        (
            "invalid protocol",
            json!([{"containerPort": 80, "protocol": "ICMP"}]),
            "protocol: Unsupported value",
            "supported values: \"SCTP\", \"TCP\", \"UDP\"",
        ),
        (
            "protocol required",
            json!([{"name": "abc", "containerPort": 80}]),
            "protocol: Required value",
            "",
        ),
    ];
    for (name, ports, kind, detail) in bad {
        let errors = validate_ports(ports.as_array().unwrap(), &path());
        all_contain(name, &errors, kind);
        all_contain(name, &errors, detail);
    }
}

fn field_ref(path: &str) -> Value {
    json!({"name": "abc", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": path}}})
}

#[test]
fn env() {
    let good = json!([
        {"name": "abc", "value": "value"},
        {"name": "ABC", "value": "value"},
        {"name": "AbC_123", "value": "value"},
        {"name": "abc", "value": ""},
        {"name": "a.b.c", "value": "value"},
        {"name": "a-b-c", "value": "value"},
        {"name": "!\"#$%&'()", "value": "value"},
        {"name": "* +,-./0123456789", "value": "value"},
        {"name": ":;<>?@", "value": "value"},
        {"name": "[\\]^_`{}|~", "value": "value"},
        field_ref("metadata.annotations['key']"),
        field_ref("metadata.labels['key']"),
        field_ref("metadata.name"),
        field_ref("metadata.namespace"),
        field_ref("metadata.uid"),
        field_ref("spec.nodeName"),
        field_ref("spec.serviceAccountName"),
        field_ref("status.hostIP"),
        field_ref("status.hostIPs"),
        field_ref("status.podIP"),
        field_ref("status.podIPs"),
        {"name": "secret_value", "valueFrom": {"secretKeyRef": {"name": "some-secret", "key": "secret-key"}}},
        {"name": "ENV_VAR_1", "valueFrom": {"configMapKeyRef": {"name": "some-config-map", "key": "some-key"}}},
        {"name": "limits", "valueFrom": {"resourceFieldRef": {"containerName": "c", "resource": "limits.ephemeral-storage"}}},
        {"name": "hp", "valueFrom": {"resourceFieldRef": {"resource": "requests.hugepages-2Mi", "divisor": "1Mi"}}},
        {"name": "cpu", "valueFrom": {"resourceFieldRef": {"resource": "limits.cpu", "divisor": "1m"}}},
        {"name": "file", "valueFrom": {"fileKeyRef": {"key": "k", "volumeName": "vol", "path": "a/b"}}},
    ]);
    let errors = validate_env(good.as_array().unwrap(), &path(), &rules_options());
    assert!(errors.is_empty(), "{:?}", texts(&errors));

    let supported = "supported values: \"metadata.name\", \"metadata.namespace\", \
                     \"metadata.uid\", \"spec.nodeName\", \"spec.serviceAccountName\", \
                     \"status.hostIP\", \"status.hostIPs\", \"status.podIP\", \"status.podIPs\"";
    let bad = [
        ("illegal character", json!({"name": "a!b=c", "value": "v"}), "field[0].name: Invalid value: \"a!b=c\": a valid environment variable name must consist only of printable ASCII characters other than '='".to_owned()),
        ("zero-length name", json!({"name": ""}), "field[0].name: Required value".to_owned()),
        ("value and valueFrom specified", merged(field_ref("metadata.name"), json!({"value": "foo"})), "[0].valueFrom: Invalid value: \"\": may not be specified when `value` is not empty".to_owned()),
        ("valueFrom without a source", json!({"name": "abc", "valueFrom": {}}), "[0].valueFrom: Invalid value: \"\": must specify one of: `fieldRef`, `resourceFieldRef`, `configMapKeyRef` or `secretKeyRef".to_owned()),
        ("fieldRef and secretKeyRef", json!({"name": "abc", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.name"}, "secretKeyRef": {"name": "a-secret", "key": "a-key"}}}), "[0].valueFrom: Invalid value: \"\": may not have more than one field specified at a time".to_owned()),
        ("fieldRef and configMapKeyRef", json!({"name": "some_var_name", "valueFrom": {"fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.name"}, "configMapKeyRef": {"name": "some-config-map", "key": "some-key"}}}), "[0].valueFrom: Invalid value: \"\": may not have more than one field specified at a time".to_owned()),
        ("secretKeyRef.name invalid", json!({"name": "abc", "valueFrom": {"secretKeyRef": {"name": "$%^&*#", "key": "a-key"}}}), "[0].valueFrom.secretKeyRef.name: Invalid value".to_owned()),
        ("configMapKeyRef.name invalid", json!({"name": "abc", "valueFrom": {"configMapKeyRef": {"name": "$%^&*#", "key": "some-key"}}}), "[0].valueFrom.configMapKeyRef.name: Invalid value".to_owned()),
        ("missing key", json!({"name": "abc", "valueFrom": {"configMapKeyRef": {"name": "cm"}}}), "[0].valueFrom.configMapKeyRef.key: Required value".to_owned()),
        ("bad key", json!({"name": "abc", "valueFrom": {"secretKeyRef": {"name": "s", "key": "a/b"}}}), "[0].valueFrom.secretKeyRef.key: Invalid value: \"a/b\": a valid config key".to_owned()),
        ("missing FieldPath", json!({"name": "abc", "valueFrom": {"fieldRef": {"apiVersion": "v1"}}}), "[0].valueFrom.fieldRef.fieldPath: Required value".to_owned()),
        ("missing APIVersion", json!({"name": "abc", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}}), "[0].valueFrom.fieldRef.apiVersion: Required value".to_owned()),
        ("invalid fieldPath", field_ref("metadata.whoops"), "[0].valueFrom.fieldRef.fieldPath: Invalid value: \"metadata.whoops\": error converting fieldPath: field label not supported: metadata.whoops".to_owned()),
        ("unsupported version", json!({"name": "abc", "valueFrom": {"fieldRef": {"apiVersion": "v2", "fieldPath": "metadata.name"}}}), "error converting fieldPath: unsupported pod version: v2".to_owned()),
        ("metadata.name with subscript", field_ref("metadata.name['key']"), "[0].valueFrom.fieldRef.fieldPath: Invalid value: \"metadata.name['key']\": error converting fieldPath: field label does not support subscript".to_owned()),
        ("metadata.labels without subscript", field_ref("metadata.labels"), format!("[0].valueFrom.fieldRef.fieldPath: Unsupported value: \"metadata.labels\": {supported}")),
        ("metadata.annotations without subscript", field_ref("metadata.annotations"), format!("[0].valueFrom.fieldRef.fieldPath: Unsupported value: \"metadata.annotations\": {supported}")),
        ("metadata.annotations with invalid key", field_ref("metadata.annotations['invalid~key']"), "field[0].valueFrom.fieldRef: Invalid value: \"invalid~key\"".to_owned()),
        ("metadata.labels with invalid key", field_ref("metadata.labels['Www.k8s.io/test']"), "field[0].valueFrom.fieldRef: Invalid value: \"Www.k8s.io/test\"".to_owned()),
        ("unsupported fieldPath", field_ref("status.phase"), format!("valueFrom.fieldRef.fieldPath: Unsupported value: \"status.phase\": {supported}")),
        ("resource missing", json!({"name": "a", "valueFrom": {"resourceFieldRef": {}}}), "[0].valueFrom.resourceFieldRef.resource: Required value".to_owned()),
        ("resource unsupported", json!({"name": "a", "valueFrom": {"resourceFieldRef": {"resource": "limits.disk"}}}), "resourceFieldRef.resource: Unsupported value: \"limits.disk\": supported values: \"limits.cpu\", \"limits.ephemeral-storage\", \"limits.memory\", \"requests.cpu\", \"requests.ephemeral-storage\", \"requests.memory\"".to_owned()),
        ("cpu divisor", json!({"name": "a", "valueFrom": {"resourceFieldRef": {"resource": "limits.cpu", "divisor": "2"}}}), "resourceFieldRef.divisor: Invalid value: \"limits.cpu\": only divisor's values 1m and 1 are supported with the cpu resource".to_owned()),
        ("memory divisor", json!({"name": "a", "valueFrom": {"resourceFieldRef": {"resource": "requests.memory", "divisor": "1m"}}}), "only divisor's values 1, 1k, 1M, 1G, 1T, 1P, 1E, 1Ki, 1Mi, 1Gi, 1Ti, 1Pi, 1Ei are supported with the memory resource".to_owned()),
        ("file key missing parts", json!({"name": "a", "valueFrom": {"fileKeyRef": {"key": "k", "volumeName": "v"}}}), "[0].valueFrom.fileKeyRef.path: Required value".to_owned()),
        ("file key backsteps", json!({"name": "a", "valueFrom": {"fileKeyRef": {"key": "k", "volumeName": "v", "path": "a/../b"}}}), "fileKeyRef.path: Invalid value: \"a/../b\": must not contain '..'".to_owned()),
    ];
    for (name, var, expected) in bad {
        let errors = validate_env(&[var], &path(), &Options::default());
        all_contain(name, &errors, &expected);
    }
    let errors = validate_env(
        &[json!({"name": "abc", "valueFrom": {}})],
        &path(),
        &rules_options(),
    );
    all_contain("with env files", &errors, "`secretKeyRef` or `fileKeyRef`");
}

#[test]
fn env_from() {
    let good = json!([
        {"configMapRef": {"name": "abc"}},
        {"prefix": "abc_", "configMapRef": {"name": "abc"}},
        {"prefix": "a.b.c_", "secretRef": {"name": "abc"}},
        {"prefix": "96", "secretRef": {"name": "abc"}},
    ]);
    assert!(validate_env_from(good.as_array().unwrap(), &path()).is_empty());
    let bad = [
        (
            "zero-length name",
            json!({"configMapRef": {"name": ""}}),
            "field[0].configMapRef.name: Required value",
        ),
        (
            "invalid name",
            json!({"configMapRef": {"name": "$"}}),
            "field[0].configMapRef.name: Invalid value",
        ),
        (
            "invalid prefix",
            json!({"prefix": "a=b", "configMapRef": {"name": "abc"}}),
            "field[0].prefix: Invalid value: \"a=b\": a valid environment variable name must consist only of printable ASCII characters other than '='",
        ),
        (
            "zero-length secret name",
            json!({"secretRef": {"name": ""}}),
            "field[0].secretRef.name: Required value",
        ),
        (
            "invalid secret name",
            json!({"secretRef": {"name": "&"}}),
            "field[0].secretRef.name: Invalid value",
        ),
        (
            "no refs",
            json!({}),
            "field: Invalid value: \"\": must specify one of: `configMapRef` or `secretRef`",
        ),
        (
            "multiple refs",
            json!({"secretRef": {"name": "abc"}, "configMapRef": {"name": "abc"}}),
            "field: Invalid value: \"\": may not have more than one field specified at a time",
        ),
    ];
    for (name, source, expected) in bad {
        all_contain(name, &validate_env_from(&[source], &path()), expected);
    }
}

fn mount_volumes() -> Vec<Value> {
    vec![
        json!({"name": "abc", "persistentVolumeClaim": {"claimName": "testclaim1"}}),
        json!({"name": "abc-123", "persistentVolumeClaim": {"claimName": "testclaim2"}}),
        json!({"name": "123", "hostPath": {"path": "/foo/baz", "type": ""}}),
        json!({"name": "ephemeral", "ephemeral": {"volumeClaimTemplate": {}}}),
        json!({"name": "image-volume", "image": {"reference": "quay.io/my/artifact:v1"}}),
    ]
}

fn mounts(list: &Value, devices: &[(&str, &str)], container: &Value) -> ErrorList {
    let volumes = mount_volumes();
    let volumes: Volumes<'_> = volumes.iter().map(|v| (string(v, "name"), v)).collect();
    let devices: BTreeMap<&str, &str> = devices.iter().copied().collect();
    validate_volume_mounts(
        list.as_array().unwrap(),
        &devices,
        &volumes,
        Some(container),
        &path(),
    )
}

#[test]
fn volume_mounts() {
    let plain = container("c");
    let devices = [("xyz", "/foofoo"), ("uvw", "/foofoo/share/test")];
    let good = json!([
        {"name": "abc", "mountPath": "/foo"},
        {"name": "123", "mountPath": "/bar"},
        {"name": "abc-123", "mountPath": "/baz"},
        {"name": "abc-123", "mountPath": "/baa", "subPath": ""},
        {"name": "abc-123", "mountPath": "/bab", "subPath": "baz"},
        {"name": "abc-123", "mountPath": "d:", "subPath": ""},
        {"name": "abc-123", "mountPath": "F:", "subPath": ""},
        {"name": "abc-123", "mountPath": "G:\\mount", "subPath": ""},
        {"name": "abc-123", "mountPath": "/bac", "subPath": ".baz"},
        {"name": "abc-123", "mountPath": "/bad", "subPath": "..baz"},
        {"name": "ephemeral", "mountPath": "/foobar"},
        {"name": "123", "mountPath": "rro-disabled", "recursiveReadOnly": "Disabled"},
        {"name": "123", "mountPath": "rro-ifpossible", "readOnly": true, "recursiveReadOnly": "IfPossible"},
        {"name": "123", "mountPath": "rro-enabled", "readOnly": true, "recursiveReadOnly": "Enabled"},
        {"name": "123", "mountPath": "mp-none", "mountPropagation": "None"},
        {"name": "123", "mountPath": "bmo", "bindMountOptions": ["noexec", "nodev", "nosuid"]},
        {"name": "image-volume", "mountPath": "/image-volume"},
    ]);
    let errors = mounts(&good, &devices, &plain);
    assert!(errors.is_empty(), "{:?}", texts(&errors));

    let bad = [
        (
            "empty name",
            json!([{"name": "", "mountPath": "/foo"}]),
            "field[0].name: Required value",
        ),
        (
            "name not found",
            json!([{"name": "", "mountPath": "/foo"}]),
            "field[0].name: Not found: \"\"",
        ),
        (
            "empty mountpath",
            json!([{"name": "abc", "mountPath": ""}]),
            "field[0].mountPath: Required value",
        ),
        (
            "mountpath collision",
            json!([{"name": "foo", "mountPath": "/path/a"}, {"name": "bar", "mountPath": "/path/a"}]),
            "field[1].mountPath: Invalid value: \"/path/a\": must be unique",
        ),
        (
            "absolute subpath",
            json!([{"name": "abc", "mountPath": "/bar", "subPath": "/baz"}]),
            "field.subPath: Invalid value: \"/baz\": must be a relative path",
        ),
        (
            "subpath in ..",
            json!([{"name": "abc", "mountPath": "/bar", "subPath": "../baz"}]),
            "field.subPath: Invalid value: \"../baz\": must not contain '..'",
        ),
        (
            "subpath contains ..",
            json!([{"name": "abc", "mountPath": "/bar", "subPath": "baz/../bat"}]),
            "must not contain '..'",
        ),
        (
            "subpath ends in ..",
            json!([{"name": "abc", "mountPath": "/bar", "subPath": "./.."}]),
            "must not contain '..'",
        ),
        (
            "volume device name",
            json!([{"name": "xyz", "mountPath": "/bar"}]),
            "field[0].name: Invalid value: \"xyz\": must not already exist in volumeDevices",
        ),
        (
            "volume device path",
            json!([{"name": "uvw", "mountPath": "/foofoo/share/test"}]),
            "field[0].mountPath: Invalid value: \"/foofoo/share/test\": must not already exist as a path in volumeDevices",
        ),
        (
            "subpath and subpathexpr",
            json!([{"name": "abc", "mountPath": "/bar", "subPath": "a", "subPathExpr": "b"}]),
            "field[0].subPathExpr: Invalid value: \"b\": subPathExpr and subPath are mutually exclusive",
        ),
        (
            "bidirectional unprivileged",
            json!([{"name": "abc", "mountPath": "/bar", "mountPropagation": "Bidirectional"}]),
            "field.mountPropagation: Forbidden: Bidirectional mount propagation is available only to privileged containers",
        ),
        (
            "invalid propagation",
            json!([{"name": "abc", "mountPath": "/bar", "mountPropagation": "invalid"}]),
            "field.mountPropagation: Unsupported value: \"invalid\": supported values: \"Bidirectional\", \"HostToContainer\", \"None\"",
        ),
        (
            "rro not readonly",
            json!([{"name": "123", "mountPath": "/x", "recursiveReadOnly": "Enabled"}]),
            "field.recursiveReadOnly: Forbidden: may only be specified when readOnly is true",
        ),
        (
            "rro with propagation",
            json!([{"name": "123", "mountPath": "/x", "readOnly": true, "mountPropagation": "HostToContainer", "recursiveReadOnly": "Enabled"}]),
            "field.recursiveReadOnly: Forbidden: may only be specified when mountPropagation is None or not specified",
        ),
        (
            "rro unknown",
            json!([{"name": "123", "mountPath": "/x", "readOnly": true, "recursiveReadOnly": "Unknown"}]),
            "field.recursiveReadOnly: Unsupported value: \"Unknown\": supported values: \"Disabled\", \"Enabled\", \"IfPossible\"",
        ),
        (
            "bind option unknown",
            json!([{"name": "123", "mountPath": "/x", "bindMountOptions": ["ro"]}]),
            "field[0].bindMountOptions[0]: Unsupported value: \"ro\": supported values: \"nodev\", \"noexec\", \"nosuid\"",
        ),
        (
            "bind option twice",
            json!([{"name": "123", "mountPath": "/x", "bindMountOptions": ["nodev", "nodev"]}]),
            "field[0].bindMountOptions[1]: Duplicate value: \"nodev\"",
        ),
        (
            "bind option on image",
            json!([{"name": "image-volume", "mountPath": "/x", "bindMountOptions": ["nodev"]}]),
            "bindMountOptions may not be used with image volumes",
        ),
    ];
    for (name, list, expected) in bad {
        let errors = texts(&mounts(&list, &devices, &plain));
        assert!(
            errors.iter().any(|e| e.contains(expected)),
            "{name}: {errors:?} lacks {expected:?}"
        );
    }
    let privileged = merged(
        container("c"),
        json!({"securityContext": {"privileged": true}}),
    );
    let list = json!([{"name": "abc", "mountPath": "/bar", "mountPropagation": "Bidirectional"}]);
    assert!(mounts(&list, &[], &privileged).is_empty());
}

#[test]
fn volume_devices() {
    let volumes = [
        json!({"name": "abc", "persistentVolumeClaim": {"claimName": "testclaim1"}}),
        json!({"name": "abc-123", "persistentVolumeClaim": {"claimName": "testclaim2"}}),
        json!({"name": "def", "hostPath": {"path": "/foo/baz"}}),
        json!({"name": "ephemeral", "ephemeral": {}}),
    ];
    let volumes: Volumes<'_> = volumes.iter().map(|v| (string(v, "name"), v)).collect();
    let mounts: BTreeMap<&str, &str> = [("abc-123", "/foobar"), ("ghi", "/hugepages")].into();
    let check = |devices: Value| {
        texts(&validate_volume_devices(
            devices.as_array().unwrap(),
            &mounts,
            &volumes,
            &path(),
        ))
    };
    assert_eq!(
        check(json!([{"name": "abc", "devicePath": "/foofoo"},
                     {"name": "ephemeral", "devicePath": "/disk"}])),
        [""; 0]
    );
    let bad = [
        (
            json!([{"name": "", "devicePath": "/foo"}]),
            "field[0].name: Required value",
        ),
        (
            json!([{"name": "abc", "devicePath": "/a"}, {"name": "abc", "devicePath": "/b"}]),
            "field[1].name: Invalid value: \"abc\": must be unique",
        ),
        (
            json!([{"name": "def", "devicePath": "/a"}]),
            "field[0].name: Invalid value: \"def\": can only use volume source type of PersistentVolumeClaim or Ephemeral for block mode",
        ),
        (
            json!([{"name": "nope", "devicePath": "/a"}]),
            "field[0].name: Not found: \"nope\"",
        ),
        (
            json!([{"name": "abc", "devicePath": ""}]),
            "field[0].devicePath: Required value",
        ),
        (
            json!([{"name": "abc", "devicePath": "/a"}, {"name": "ephemeral", "devicePath": "/a"}]),
            "field[1].devicePath: Invalid value: \"/a\": must be unique",
        ),
        (
            json!([{"name": "abc", "devicePath": "/a/../b"}]),
            "field[0].devicePath: Invalid value: \"/a/../b\": can not contain backsteps ('..')",
        ),
        (
            json!([{"name": "abc-123", "devicePath": "/a"}]),
            "field[0].name: Invalid value: \"abc-123\": must not already exist in volumeMounts",
        ),
        (
            json!([{"name": "abc", "devicePath": "/foobar"}]),
            "field[0].devicePath: Invalid value: \"/foobar\": must not already exist as a path in volumeMounts",
        ),
    ];
    for (devices, expected) in bad {
        let errors = check(devices.clone());
        assert!(
            errors.iter().any(|e| e == expected),
            "{devices}: {errors:?}"
        );
    }
}

#[test]
fn probes() {
    let exec = json!({"exec": {"command": ["echo"]}, "successThreshold": 1});
    for (kind, probe) in [
        (ProbeKind::Liveness, None),
        (ProbeKind::Liveness, Some(exec.clone())),
        (
            ProbeKind::Readiness,
            Some(merged(exec.clone(), json!({"successThreshold": 3}))),
        ),
        (
            ProbeKind::Startup,
            Some(merged(
                exec.clone(),
                json!({"terminationGracePeriodSeconds": 10}),
            )),
        ),
        (
            ProbeKind::Liveness,
            Some(json!({"grpc": {"port": 1234, "mode": "TLS"}, "successThreshold": 1})),
        ),
    ] {
        let errors = validate_probe(probe.as_ref(), kind, Some(30), &path());
        assert!(errors.is_empty(), "{probe:?}: {:?}", texts(&errors));
    }
    let bad = [
        (
            ProbeKind::Readiness,
            json!({}),
            "field: Required value: must specify a handler type",
        ),
        (
            ProbeKind::Readiness,
            merged(exec.clone(), json!({"initialDelaySeconds": -1})),
            "field.initialDelaySeconds: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            ProbeKind::Readiness,
            merged(exec.clone(), json!({"timeoutSeconds": -1})),
            "field.timeoutSeconds: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            ProbeKind::Readiness,
            merged(exec.clone(), json!({"periodSeconds": -1})),
            "field.periodSeconds: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            ProbeKind::Readiness,
            merged(exec.clone(), json!({"successThreshold": -1})),
            "field.successThreshold: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            ProbeKind::Readiness,
            merged(exec.clone(), json!({"failureThreshold": -1})),
            "field.failureThreshold: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            ProbeKind::Liveness,
            merged(exec.clone(), json!({"terminationGracePeriodSeconds": 0})),
            "field.terminationGracePeriodSeconds: Invalid value: 0: must be greater than 0",
        ),
        (
            ProbeKind::Readiness,
            merged(exec.clone(), json!({"terminationGracePeriodSeconds": 10})),
            "field.terminationGracePeriodSeconds: Invalid value: 10: must not be set for readinessProbes",
        ),
        (
            ProbeKind::Liveness,
            merged(exec.clone(), json!({"successThreshold": 2})),
            "field.successThreshold: Invalid value: 2: must be 1",
        ),
        (
            ProbeKind::Startup,
            merged(exec.clone(), json!({"successThreshold": 0})),
            "field.successThreshold: Invalid value: 0: must be 1",
        ),
        (
            ProbeKind::Liveness,
            json!({"grpc": {"port": 0}, "successThreshold": 1}),
            "field.grpc.port: Invalid value: 0: must be between 1 and 65535, inclusive",
        ),
        (
            ProbeKind::Liveness,
            json!({"grpc": {"port": 1, "mode": "mTLS"}, "successThreshold": 1}),
            "field.grpc.mode: Unsupported value: \"mTLS\": supported values: \"Plaintext\", \"TLS\"",
        ),
        (
            ProbeKind::Liveness,
            json!({"sleep": {"seconds": 1}, "successThreshold": 1}),
            "field: Required value: must specify a handler type",
        ),
    ];
    for (kind, probe, expected) in bad {
        let errors = texts(&validate_probe(Some(&probe), kind, Some(30), &path()));
        assert!(errors.iter().any(|e| e == expected), "{probe}: {errors:?}");
    }
}

#[test]
fn handlers() {
    let kinds = ["exec", "httpGet", "tcpSocket", "sleep"];
    let good = [
        json!({"exec": {"command": ["echo"]}}),
        json!({"httpGet": {"path": "/", "port": 1, "host": "", "scheme": "HTTP"}}),
        json!({"httpGet": {"path": "/foo", "port": 65535, "host": "host", "scheme": "HTTP"}}),
        json!({"httpGet": {"path": "/", "port": "port", "host": "", "scheme": "HTTP"}}),
        json!({"httpGet": {"path": "/", "port": "port", "scheme": "HTTP", "httpHeaders": [{"name": "Host", "value": "foo.example.com"}]}}),
        json!({"httpGet": {"path": "/", "port": "port", "scheme": "HTTP", "httpHeaders": [{"name": "X-Forwarded-For", "value": "1.2.3.4"}, {"name": "X-Forwarded-For", "value": "5.6.7.8"}]}}),
        json!({"httpGet": {"path": "/", "port": 80, "scheme": "HTTP", "protocol": "HTTP2"}}),
        json!({"tcpSocket": {"port": "http"}}),
        json!({"sleep": {"seconds": 30}}),
    ];
    for handler in good {
        let errors = validate_handler(&handler, &kinds, Some(30), &path());
        assert!(errors.is_empty(), "{handler}: {:?}", texts(&errors));
    }
    let bad = [
        (
            json!({}),
            "field: Required value: must specify a handler type",
        ),
        (
            json!({"exec": {"command": []}}),
            "field.exec.command: Required value",
        ),
        (
            json!({"httpGet": {"path": "", "port": 0, "host": ""}}),
            "field.httpGet.path: Required value",
        ),
        (
            json!({"httpGet": {"path": "/foo", "port": 65536, "host": "host", "scheme": "HTTP"}}),
            "field.httpGet.port: Invalid value: 65536: must be between 1 and 65535, inclusive",
        ),
        (
            json!({"httpGet": {"path": "", "port": "", "host": "", "scheme": "HTTP"}}),
            "field.httpGet.port: Invalid value: \"\": must contain at least one letter (a-z)",
        ),
        (
            json!({"httpGet": {"path": "/", "port": 1, "scheme": "FTP"}}),
            "field.httpGet.scheme: Unsupported value: \"FTP\": supported values: \"HTTP\", \"HTTPS\"",
        ),
        (
            json!({"httpGet": {"path": "/", "port": "port", "scheme": "HTTP", "httpHeaders": [{"name": "Host:", "value": "foo.example.com"}]}}),
            "field.httpGet.httpHeaders: Invalid value: \"Host:\": a valid HTTP header must consist of alphanumeric characters or '-' (e.g. 'X-Header-Name', regex used for validation is '[-A-Za-z0-9]+')",
        ),
        (
            json!({"httpGet": {"path": "/", "port": "port", "scheme": "HTTP", "httpHeaders": [{"name": "X_Forwarded_For", "value": "foo.example.com"}]}}),
            "field.httpGet.httpHeaders: Invalid value: \"X_Forwarded_For\"",
        ),
        (
            json!({"httpGet": {"path": "/", "port": 1, "scheme": "HTTPS", "protocol": "HTTP2"}}),
            "field.httpGet.protocol: Invalid value: \"HTTP2\": is only supported with HTTP (H2C)",
        ),
        (
            json!({"httpGet": {"path": "/", "port": 1, "scheme": "HTTP", "protocol": "HTTP2", "host": "h"}}),
            "field.httpGet.host: Invalid value: \"h\": must be empty when `protocol` is \"HTTP2\"",
        ),
        (
            json!({"httpGet": {"path": "/", "port": 1, "scheme": "HTTP", "protocol": "HTTP3"}}),
            "field.httpGet.protocol: Unsupported value: \"HTTP3\": supported values: \"HTTP1\", \"HTTP2\"",
        ),
        (
            json!({"exec": {"command": ["echo"]}, "tcpSocket": {"port": 1}}),
            "field.tcpSocket: Forbidden: may not specify more than 1 handler type",
        ),
        (
            json!({"exec": {"command": ["echo"]}, "httpGet": {}, "sleep": {"seconds": 1}}),
            "field.sleep: Forbidden: may not specify more than 1 handler type",
        ),
        (
            json!({"sleep": {"seconds": 31}}),
            "field.sleep: Invalid value: 31: must be non-negative and less than terminationGracePeriodSeconds (30)",
        ),
        (
            json!({"sleep": {"seconds": -1}}),
            "field.sleep: Invalid value: -1: must be non-negative and less than terminationGracePeriodSeconds (30)",
        ),
    ];
    for (handler, expected) in bad {
        let errors = texts(&validate_handler(&handler, &kinds, Some(30), &path()));
        assert!(
            errors.iter().any(|e| e.starts_with(expected)),
            "{handler}: {errors:?}"
        );
    }
}

#[test]
fn stop_signals() {
    let p = path();
    assert!(validate_stop_signal("SIGKILL", &p, Some("linux")).is_empty());
    assert!(validate_stop_signal("SIGRTMIN+15", &p, Some("linux")).is_empty());
    assert!(validate_stop_signal("SIGRTMAX-14", &p, Some("linux")).is_empty());
    assert!(validate_stop_signal("SIGTERM", &p, Some("windows")).is_empty());
    assert_eq!(
        texts(&validate_stop_signal("SIGHUP", &p, None)),
        ["field: Forbidden: may not be set for containers with empty `spec.os.name`"]
    );
    assert_eq!(
        texts(&validate_stop_signal("SIGHUP", &p, Some("windows"))),
        ["field: Unsupported value: \"SIGHUP\": supported values: \"SIGKILL\", \"SIGTERM\""]
    );
    let errors = texts(&validate_stop_signal("SIGRTMIN+16", &p, Some("linux")));
    assert!(errors[0].starts_with(
        "field: Unsupported value: \"SIGRTMIN+16\": supported values: \"SIGABRT\", \"SIGALRM\","
    ));
    assert_eq!(linux_signals().len(), 65);
}

#[test]
fn pull_and_resize_policies() {
    for policy in ["Always", "IfNotPresent", "Never"] {
        assert!(validate_pull_policy(policy, &path()).is_empty());
    }
    assert_eq!(
        texts(&validate_pull_policy("", &path())),
        ["field: Required value"]
    );
    assert_eq!(
        texts(&validate_pull_policy("foo", &path())),
        [
            "field: Unsupported value: \"foo\": supported values: \"Always\", \"IfNotPresent\", \
          \"Never\""
        ]
    );

    let check = |policies: Value, restart: &str| {
        texts(&validate_resize_policy(
            policies.as_array().unwrap(),
            &path(),
            restart,
        ))
    };
    for good in [
        json!([{"resourceName": "cpu", "restartPolicy": "NotRequired"}, {"resourceName": "memory", "restartPolicy": "RestartContainer"}]),
        json!([{"resourceName": "memory", "restartPolicy": "NotRequired"}]),
        json!([]),
    ] {
        assert_eq!(check(good, "Always"), [""; 0]);
    }
    assert_eq!(
        check(
            json!([{"resourceName": "cpu", "restartPolicy": "NotRequired"}, {"resourceName": "cpu", "restartPolicy": "RestartContainer"}]),
            "Always"
        ),
        ["field[1]: Duplicate value: \"cpu\""]
    );
    assert_eq!(
        check(
            json!([{"resourceName": "cpuuu", "restartPolicy": "NotRequired"}]),
            "Always"
        ),
        ["field: Unsupported value: \"cpuuu\": supported values: \"cpu\", \"memory\""]
    );
    assert_eq!(
        check(
            json!([{"resourceName": "", "restartPolicy": "NotRequired"}]),
            "Always"
        ),
        ["field: Required value"]
    );
    assert_eq!(
        check(
            json!([{"resourceName": "cpu", "restartPolicy": "Restarrrt"}]),
            "Always"
        ),
        [
            "field: Unsupported value: \"Restarrrt\": supported values: \"NotRequired\", \
          \"RestartContainer\""
        ]
    );
    assert_eq!(
        check(
            json!([{"resourceName": "cpu", "restartPolicy": ""}]),
            "Always"
        ),
        ["field: Required value"]
    );
    assert_eq!(
        check(
            json!([{"resourceName": "memory", "restartPolicy": "RestartContainer"}]),
            "Never"
        ),
        [
            "field: Invalid value: \"RestartContainer\": must be 'NotRequired' when pod \
          `restartPolicy` is 'Never'"
        ]
    );
}

#[test]
fn regular_containers() {
    let options = rules_options();
    assert_eq!(containers(&[], &options), ["containers: Required value"]);
    let good = [
        container("abc"),
        merged(
            container("abc-123"),
            json!({"ports": [{"containerPort": 80, "hostPort": 80, "protocol": "TCP"}]}),
        ),
        merged(
            container("life"),
            json!({"lifecycle": {"preStop": {"exec": {"command": ["ls", "-l"]}}}}),
        ),
        merged(
            container("res"),
            json!({"resources": {"limits": {"cpu": "10", "memory": "10G", "my.org/resource": "10"}}}),
        ),
        merged(
            container("probes"),
            json!({
            "livenessProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1},
            "readinessProbe": {"httpGet": {"path": "/", "port": "http", "scheme": "HTTP"}},
            "startupProbe": {"exec": {"command": ["true"]}, "successThreshold": 1}}),
        ),
        merged(
            container("rules"),
            json!({"restartPolicy": "Never", "restartPolicyRules": [{"action": "Restart", "exitCodes": {"operator": "In", "values": [42]}}]}),
        ),
        merged(
            container("fallback"),
            json!({"terminationMessagePolicy": "FallbackToLogsOnError"}),
        ),
    ];
    assert_eq!(containers(&good, &options), [""; 0]);

    let bad = [
        (
            "zero-length name",
            json!({"name": "", "image": "image", "imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "File"}),
            "containers[0].name: Required value",
        ),
        (
            "zero-length image",
            json!({"name": "abc", "image": "", "imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "File"}),
            "containers[0].image: Required value",
        ),
        (
            "name > 63 characters",
            container(&"a".repeat(64)),
            "containers[0].name: Invalid value",
        ),
        (
            "name not a DNS label",
            container("a.b.c"),
            "containers[0].name: Invalid value: \"a.b.c\": must not contain dots",
        ),
        (
            "invalid lifecycle, no exec command",
            merged(
                container("life-123"),
                json!({"lifecycle": {"preStop": {"exec": {}}}}),
            ),
            "containers[0].lifecycle.preStop.exec.command: Required value",
        ),
        (
            "invalid lifecycle, no http path",
            merged(
                container("life-123"),
                json!({"lifecycle": {"preStop": {"httpGet": {"port": 80, "scheme": "HTTP"}}}}),
            ),
            "containers[0].lifecycle.preStop.httpGet.path: Required value",
        ),
        (
            "invalid lifecycle, no http port",
            merged(
                container("life-123"),
                json!({"lifecycle": {"preStop": {"httpGet": {"path": "/", "scheme": "HTTP"}}}}),
            ),
            "containers[0].lifecycle.preStop.httpGet.port: Invalid value: 0",
        ),
        (
            "invalid lifecycle, no http scheme",
            merged(
                container("life-123"),
                json!({"lifecycle": {"preStop": {"httpGet": {"path": "/", "port": 80}}}}),
            ),
            "containers[0].lifecycle.preStop.httpGet.scheme: Unsupported value: \"\"",
        ),
        (
            "invalid lifecycle, no tcp socket port",
            merged(
                container("life-123"),
                json!({"lifecycle": {"preStop": {"tcpSocket": {}}}}),
            ),
            "containers[0].lifecycle.preStop.tcpSocket.port: Invalid value: 0",
        ),
        (
            "invalid lifecycle, zero tcp socket port",
            merged(
                container("life-123"),
                json!({"lifecycle": {"preStop": {"tcpSocket": {"port": 0}}}}),
            ),
            "containers[0].lifecycle.preStop.tcpSocket.port: Invalid value: 0",
        ),
        (
            "invalid lifecycle, no action",
            merged(container("life-123"), json!({"lifecycle": {"preStop": {}}})),
            "containers[0].lifecycle.preStop: Required value: must specify a handler type",
        ),
        (
            "stop signal without os",
            merged(
                container("life-123"),
                json!({"lifecycle": {"stopSignal": "SIGTERM"}}),
            ),
            "containers[0].lifecycle.stopSignal: Forbidden",
        ),
        (
            "invalid readiness probe, terminationGracePeriodSeconds set",
            merged(
                container("life-123"),
                json!({"readinessProbe": {"tcpSocket": {"port": 80}, "terminationGracePeriodSeconds": 10}}),
            ),
            "containers[0].readinessProbe.terminationGracePeriodSeconds: Invalid value: 10",
        ),
        (
            "invalid liveness probe, no tcp socket port",
            merged(
                container("live-123"),
                json!({"livenessProbe": {"tcpSocket": {}, "successThreshold": 1}}),
            ),
            "containers[0].livenessProbe.tcpSocket.port: Invalid value: 0",
        ),
        (
            "invalid liveness probe, no action",
            merged(
                container("live-123"),
                json!({"livenessProbe": {"successThreshold": 1}}),
            ),
            "containers[0].livenessProbe: Required value",
        ),
        (
            "invalid liveness probe, successThreshold != 1",
            merged(
                container("live-123"),
                json!({"livenessProbe": {"tcpSocket": {"port": 80}, "successThreshold": 2}}),
            ),
            "containers[0].livenessProbe.successThreshold: Invalid value: 2: must be 1",
        ),
        (
            "invalid startup probe, successThreshold != 1",
            merged(
                container("startup-123"),
                json!({"startupProbe": {"tcpSocket": {"port": 80}, "successThreshold": 2}}),
            ),
            "containers[0].startupProbe.successThreshold: Invalid value: 2: must be 1",
        ),
        (
            "invalid liveness probe, negative numbers",
            merged(
                container("live-123"),
                json!({"livenessProbe": {"tcpSocket": {"port": 80}, "initialDelaySeconds": -1, "successThreshold": 1}}),
            ),
            "containers[0].livenessProbe.initialDelaySeconds: Invalid value: -1",
        ),
        (
            "invalid message termination policy",
            merged(
                container("life-123"),
                json!({"terminationMessagePolicy": "Unknown"}),
            ),
            "containers[0].terminationMessagePolicy: Unsupported value: \"Unknown\": supported values: \"File\", \"FallbackToLogsOnError\"",
        ),
        (
            "empty message termination policy",
            json!({"name": "life-123", "image": "image", "imagePullPolicy": "IfNotPresent"}),
            "containers[0].terminationMessagePolicy: Required value",
        ),
        (
            "empty pull policy",
            json!({"name": "abc", "image": "image", "terminationMessagePolicy": "File"}),
            "containers[0].imagePullPolicy: Required value",
        ),
        (
            "invalid env var name",
            merged(container("abc"), json!({"env": [{"name": "ev!1="}]})),
            "containers[0].env[0].name: Invalid value",
        ),
        (
            "unknown volume name",
            merged(
                container("abc"),
                json!({"volumeMounts": [{"name": "anything", "mountPath": "/foo"}]}),
            ),
            "containers[0].volumeMounts[0].name: Not found: \"anything\"",
        ),
        (
            "invalid resource limit",
            merged(
                container("abc-123"),
                json!({"resources": {"limits": {"disk": "10G"}}}),
            ),
            "containers[0].resources.limits[disk]: Invalid value: \"disk\": must be a standard resource for containers",
        ),
        (
            "request exceeds limit",
            merged(
                container("abc-123"),
                json!({"resources": {"requests": {"cpu": "2500m"}, "limits": {"cpu": "2"}}}),
            ),
            "containers[0].resources.requests: Invalid value: \"2500m\": must be less than or equal to cpu limit of 2",
        ),
        (
            "unknown claim",
            merged(
                container("abc-123"),
                json!({"resources": {"claims": [{"name": "c"}]}}),
            ),
            "containers[0].resources.claims[0]: Not found: \"c\": must be one of the names in pod.spec.resourceClaims which is empty",
        ),
        (
            "unsupported restart policy",
            merged(container("c"), json!({"restartPolicy": "Sometimes"})),
            "containers[0].restartPolicy: Unsupported value: \"Sometimes\": supported values: \"Always\", \"Never\", \"OnFailure\"",
        ),
        (
            "rules without policy",
            merged(
                container("c"),
                json!({"restartPolicyRules": [{"action": "Restart", "exitCodes": {"operator": "In", "values": [1]}}]}),
            ),
            "containers[0].restartPolicy: Required value: must specify restartPolicy when restart rules are used",
        ),
        (
            "rule without exit codes",
            merged(
                container("c"),
                json!({"restartPolicy": "Never", "restartPolicyRules": [{"action": "Restart"}]}),
            ),
            "containers[0].restartPolicyRules[0].exitCodes: Required value: must be specified",
        ),
        (
            "rule with unknown action",
            merged(
                container("c"),
                json!({"restartPolicy": "Never", "restartPolicyRules": [{"action": "Stop", "exitCodes": {"operator": "In", "values": [1]}}]}),
            ),
            "containers[0].restartPolicyRules[0].action: Unsupported value: \"Stop\": supported values: \"Restart\", \"RestartAllContainers\"",
        ),
        (
            "rule with unknown operator",
            merged(
                container("c"),
                json!({"restartPolicy": "Never", "restartPolicyRules": [{"action": "Restart", "exitCodes": {"operator": "Gt", "values": [1]}}]}),
            ),
            "containers[0].restartPolicyRules[0].exitCodes.operator: Unsupported value: \"Gt\": supported values: \"In\", \"NotIn\"",
        ),
        (
            "read-write cgroup in host cgroup namespace",
            merged(
                container("c"),
                json!({"hostCgroupNamespace": true, "securityContext": {"cgroupOptions": {"mountMode": "ReadWrite"}}}),
            ),
            "containers[0].securityContext.cgroupOptions.mountMode: Invalid value: \"ReadWrite\": cannot be set to ReadWrite when `hostCgroupNamespace` is true, unless `privileged` is true",
        ),
    ];
    for (name, bad, expected) in bad {
        let errors = containers(&[bad], &options);
        assert!(
            errors.iter().any(|e| e.starts_with(expected)),
            "{name}: {errors:?} lacks {expected:?}"
        );
    }

    let twice = [container("abc"), container("abc")];
    assert_eq!(
        containers(&twice, &options),
        ["containers[1].name: Duplicate value: \"abc\""]
    );
    let port = |name: &str| {
        merged(
            container(name),
            json!({"ports": [{"containerPort": 80, "hostPort": 80, "protocol": "TCP"}]}),
        )
    };
    assert_eq!(
        containers(&[port("abc"), port("def")], &options),
        ["containers[1].ports[0].hostPort: Duplicate value: \"TCP//80\""]
    );
    let many: Vec<Value> = (0..21)
        .map(|_| json!({"action": "Restart", "exitCodes": {"operator": "In", "values": [1]}}))
        .collect();
    assert_eq!(
        containers(
            &[merged(
                container("c"),
                json!({"restartPolicy": "Never", "restartPolicyRules": many})
            )],
            &options
        ),
        ["containers[0].restartPolicyRules: Too many: 21: must have at most 20 items"]
    );
    assert_eq!(
        containers(
            &[merged(container("c"), json!({"restartPolicy": "Never"}))],
            &Options::default()
        ),
        ["containers[0].restartPolicy: Forbidden: may not be set for non-init containers"]
    );
}

fn init(list: &[Value], regular: &[Value], options: &Options) -> Vec<String> {
    with_scope(&[], |pod| {
        texts(&validate_init_containers(
            list,
            regular,
            pod,
            &Path::new("initContainers"),
            options,
        ))
    })
}

#[test]
fn init_containers() {
    let regular = [container("app")];
    let options = rules_options();
    let sidecar = merged(
        container("sidecar"),
        json!({
        "restartPolicy": "Always",
        "lifecycle": {"preStop": {"exec": {"command": ["ls"]}}},
        "livenessProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1},
        "readinessProbe": {"tcpSocket": {"port": 80}},
        "startupProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1},
        "resizePolicy": [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]}),
    );
    let good = [
        container("init"),
        merged(
            container("ports"),
            json!({"ports": [{"containerPort": 80, "hostPort": 80, "protocol": "TCP"}]}),
        ),
        merged(
            container("same-port"),
            json!({"ports": [{"containerPort": 80, "hostPort": 80, "protocol": "TCP"}]}),
        ),
        sidecar,
        merged(container("never"), json!({"restartPolicy": "Never"})),
    ];
    assert_eq!(init(&good, &regular, &options), [""; 0]);
    assert_eq!(init(&[], &regular, &options), [""; 0]);

    let cases = [
        (
            "empty name",
            json!({"name": "", "image": "image", "imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "File"}),
            "initContainers[0].name: Required value",
        ),
        (
            "name collision with regular container",
            container("app"),
            "initContainers[0].name: Duplicate value: \"app\"",
        ),
        (
            "invalid termination message policy",
            merged(
                container("init"),
                json!({"terminationMessagePolicy": "Unknown"}),
            ),
            "initContainers[0].terminationMessagePolicy: Unsupported value: \"Unknown\"",
        ),
        (
            "duplicate ports",
            merged(
                container("abc"),
                json!({"ports": [{"containerPort": 8080, "hostPort": 8080, "protocol": "TCP"}, {"containerPort": 8080, "hostPort": 8080, "protocol": "TCP"}]}),
            ),
            "initContainers[0].ports[1].hostPort: Duplicate value: \"TCP//8080\"",
        ),
        (
            "uses disallowed field: Lifecycle",
            merged(
                container("debug"),
                json!({"lifecycle": {"preStop": {"exec": {"command": ["ls", "-l"]}}}}),
            ),
            "initContainers[0].lifecycle: Forbidden: may not be set for init containers without restartPolicy=Always",
        ),
        (
            "uses disallowed field: LivenessProbe",
            merged(
                container("debug"),
                json!({"livenessProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1}}),
            ),
            "initContainers[0].livenessProbe: Forbidden: may not be set for init containers without restartPolicy=Always",
        ),
        (
            "uses disallowed field: ReadinessProbe",
            merged(
                container("debug"),
                json!({"readinessProbe": {"tcpSocket": {"port": 80}}}),
            ),
            "initContainers[0].readinessProbe: Forbidden: may not be set for init containers without restartPolicy=Always",
        ),
        (
            "uses disallowed field: StartupProbe",
            merged(
                container("debug"),
                json!({"startupProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1}}),
            ),
            "initContainers[0].startupProbe: Forbidden: may not be set for init containers without restartPolicy=Always",
        ),
        (
            "unsupported restart policy",
            merged(container("init"), json!({"restartPolicy": "Invalid"})),
            "initContainers[0].restartPolicy: Unsupported value: \"Invalid\": supported values: \"Always\", \"Never\", \"OnFailure\"",
        ),
        (
            "sidecar: invalid startup probe",
            merged(
                container("restartable-init"),
                json!({"restartPolicy": "Always", "startupProbe": {"tcpSocket": {"port": 80}, "successThreshold": 2}}),
            ),
            "initContainers[0].startupProbe.successThreshold: Invalid value: 2: must be 1",
        ),
        (
            "sidecar: invalid readiness probe",
            merged(
                container("restartable-init"),
                json!({"restartPolicy": "Always", "readinessProbe": {"tcpSocket": {"port": 80}, "terminationGracePeriodSeconds": 10}}),
            ),
            "initContainers[0].readinessProbe.terminationGracePeriodSeconds: Invalid value: 10: must not be set for readinessProbes",
        ),
        (
            "sidecar: invalid liveness probe",
            merged(
                container("restartable-init"),
                json!({"restartPolicy": "Always", "livenessProbe": {"tcpSocket": {"port": 80}, "successThreshold": 2}}),
            ),
            "initContainers[0].livenessProbe.successThreshold: Invalid value: 2: must be 1",
        ),
        (
            "sidecar: invalid lifecycle",
            merged(
                container("restartable-init"),
                json!({"restartPolicy": "Always", "lifecycle": {"preStop": {"exec": {}}}}),
            ),
            "initContainers[0].lifecycle.preStop.exec.command: Required value",
        ),
        (
            "RestartContainer resize policy without sidecar",
            merged(
                container("init"),
                json!({"resizePolicy": [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]}),
            ),
            "initContainers[0].resizePolicy[0].restartPolicy: Invalid value: \"RestartContainer\": must not be set to 'RestartContainer' for non-sidecar initContainers",
        ),
        (
            "rules without policy",
            merged(
                container("init"),
                json!({"restartPolicyRules": [{"action": "Restart", "exitCodes": {"operator": "In", "values": [1]}}]}),
            ),
            "initContainers[0].restartPolicy: Required value: must specify restartPolicy when restart rules are used",
        ),
    ];
    for (name, bad, expected) in cases {
        let errors = init(&[bad], &regular, &options);
        assert!(
            errors.iter().any(|e| e.starts_with(expected)),
            "{name}: {errors:?} lacks {expected:?}"
        );
    }

    let without_rules = Options::default();
    assert_eq!(
        init(
            &[merged(container("init"), json!({"restartPolicy": "Never"}))],
            &regular,
            &without_rules
        ),
        [
            "initContainers[0].restartPolicy: Unsupported value: \"Never\": supported values: \"Always\""
        ]
    );
    let no_restart_all = Options {
        allow_container_restart_policy_rules: true,
        ..Options::default()
    };
    let sidecar_rules = merged(
        container("init"),
        json!({"restartPolicy": "Always", "restartPolicyRules": [{"action": "Restart", "exitCodes": {"operator": "In", "values": [1]}}]}),
    );
    assert_eq!(
        init(&[sidecar_rules], &regular, &no_restart_all),
        [
            "initContainers[0].restartPolicyRules: Forbidden: restartPolicyRules are not allowed for init containers with restart policy Always"
        ]
    );
    let allowed = Options {
        allow_existing_restart_container_for_non_sidecar_init_container: true,
        ..rules_options()
    };
    let resize = merged(
        container("init"),
        json!({"resizePolicy": [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]}),
    );
    assert_eq!(init(&[resize], &regular, &allowed), [""; 0]);
}

fn ephemeral(list: &[Value]) -> Vec<String> {
    let regular = [container("ctr")];
    let init = [container("ictr")];
    let volumes = [json!({"name": "vol", "emptyDir": {}})];
    with_scope(&volumes, |pod| {
        texts(&validate_ephemeral_containers(
            list,
            &regular,
            &init,
            pod,
            &Path::new("ephemeralContainers"),
            &Options::default(),
        ))
    })
}

#[test]
fn ephemeral_containers() {
    assert_eq!(ephemeral(&[]), [""; 0]);
    let good = [
        container("debug"),
        merged(container("debug1"), json!({"targetContainerName": "ctr"})),
        merged(
            container("debug2"),
            json!({"targetContainerName": "ictr", "resources": {}}),
        ),
        merged(
            container("debug3"),
            json!({
            "command": ["bash"], "args": ["bash"], "workingDir": "/",
            "envFrom": [{"configMapRef": {"name": "dummy"}, "prefix": "pfx"}],
            "env": [{"name": "TEST", "value": "TRUE"}],
            "volumeMounts": [{"name": "vol", "mountPath": "/vol"}],
            "terminationMessagePath": "/dev/termination-log",
            "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}},
            "stdin": true, "stdinOnce": true, "tty": true}),
        ),
    ];
    assert_eq!(ephemeral(&good), [""; 0]);

    let cases = [
        (
            "Name Collision with Container.Containers",
            vec![container("ctr"), container("debug1")],
            "ephemeralContainers[0].name: Duplicate value: \"ctr\"",
        ),
        (
            "Name Collision with Container.InitContainers",
            vec![container("ictr")],
            "ephemeralContainers[0].name: Duplicate value: \"ictr\"",
        ),
        (
            "Name Collision with EphemeralContainers",
            vec![container("debug1"), container("debug1")],
            "ephemeralContainers[1].name: Duplicate value: \"debug1\"",
        ),
        (
            "empty Container",
            vec![json!({})],
            "ephemeralContainers[0].name: Required value",
        ),
        (
            "empty Container Name",
            vec![
                json!({"name": "", "image": "image", "imagePullPolicy": "IfNotPresent", "terminationMessagePolicy": "File"}),
            ],
            "ephemeralContainers[0].name: Required value",
        ),
        (
            "whitespace padded image name",
            vec![merged(container("debug"), json!({"image": "  image"}))],
            "ephemeralContainers[0].image: Invalid value: \"  image\": must not have leading or trailing whitespace",
        ),
        (
            "invalid image pull policy",
            vec![merged(
                container("debug"),
                json!({"imagePullPolicy": "PullThreeTimes"}),
            )],
            "ephemeralContainers[0].imagePullPolicy: Unsupported value: \"PullThreeTimes\"",
        ),
        (
            "TargetContainerName doesn't exist",
            vec![merged(
                container("debug"),
                json!({"targetContainerName": "bogus"}),
            )],
            "ephemeralContainers[0].targetContainerName: Not found: \"bogus\"",
        ),
        (
            "Targets an ephemeral container",
            vec![
                container("debug"),
                merged(
                    container("debugception"),
                    json!({"targetContainerName": "debug"}),
                ),
            ],
            "ephemeralContainers[1].targetContainerName: Not found: \"debug\"",
        ),
        (
            "Container uses disallowed field: Lifecycle",
            vec![merged(
                container("debug"),
                json!({"lifecycle": {"preStop": {"exec": {"command": ["ls", "-l"]}}}}),
            )],
            "ephemeralContainers[0].lifecycle: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: LivenessProbe",
            vec![merged(
                container("debug"),
                json!({"livenessProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1}}),
            )],
            "ephemeralContainers[0].livenessProbe: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: Ports",
            vec![merged(
                container("debug"),
                json!({"ports": [{"protocol": "TCP", "containerPort": 80}]}),
            )],
            "ephemeralContainers[0].ports: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: ReadinessProbe",
            vec![merged(
                container("debug"),
                json!({"readinessProbe": {"tcpSocket": {"port": 80}}}),
            )],
            "ephemeralContainers[0].readinessProbe: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: StartupProbe",
            vec![merged(
                container("debug"),
                json!({"startupProbe": {"tcpSocket": {"port": 80}, "successThreshold": 1}}),
            )],
            "ephemeralContainers[0].startupProbe: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: Resources",
            vec![merged(
                container("debug"),
                json!({"resources": {"limits": {"cpu": "10"}}}),
            )],
            "ephemeralContainers[0].resources: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: VolumeMount.SubPath",
            vec![merged(
                container("debug"),
                json!({"volumeMounts": [{"name": "vol", "mountPath": "/vol"}, {"name": "vol", "mountPath": "/volsub", "subPath": "foo"}]}),
            )],
            "ephemeralContainers[0].volumeMounts[1].subPath: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: VolumeMount.SubPathExpr",
            vec![merged(
                container("debug"),
                json!({"volumeMounts": [{"name": "vol", "mountPath": "/vol"}, {"name": "vol", "mountPath": "/volsub", "subPathExpr": "$(POD_NAME)"}]}),
            )],
            "ephemeralContainers[0].volumeMounts[1].subPathExpr: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Disallowed field with other errors should only return a single Forbidden",
            vec![merged(
                container("debug"),
                json!({"lifecycle": {"preStop": {"exec": {"command": []}}}}),
            )],
            "ephemeralContainers[0].lifecycle: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Container uses disallowed field: ResizePolicy",
            vec![merged(
                container("resources-resize-policy"),
                json!({"resizePolicy": [{"resourceName": "cpu", "restartPolicy": "NotRequired"}]}),
            )],
            "ephemeralContainers[0].resizePolicy: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Forbidden RestartPolicy: Always",
            vec![merged(container("foo"), json!({"restartPolicy": "Always"}))],
            "ephemeralContainers[0].restartPolicy: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Forbidden RestartPolicyRules",
            vec![merged(container("foo"), json!({"restartPolicyRules": []}))],
            "ephemeralContainers[0].restartPolicyRules: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Forbidden cgroup options",
            vec![merged(
                container("foo"),
                json!({"securityContext": {"cgroupOptions": {}}}),
            )],
            "ephemeralContainers[0].securityContext.cgroupOptions: Forbidden: cannot be set for an Ephemeral Container",
        ),
        (
            "Forbidden host cgroup namespace",
            vec![merged(
                container("foo"),
                json!({"hostCgroupNamespace": true}),
            )],
            "ephemeralContainers[0].hostCgroupNamespace: Forbidden: cannot be set for an Ephemeral Container",
        ),
    ];
    for (name, list, expected) in cases {
        let errors = ephemeral(&list);
        assert!(
            errors.iter().any(|e| e.starts_with(expected)),
            "{name}: {errors:?} lacks {expected:?}"
        );
    }
    let single = ephemeral(&[merged(
        container("debug"),
        json!({"lifecycle": {"preStop": {"exec": {"command": []}}}}),
    )]);
    assert_eq!(single.len(), 1, "{single:?}");
}

fn security(sc: &Value, host_users: bool, options: &Options) -> Vec<String> {
    texts(&validate_security_context(
        Some(sc),
        &path(),
        host_users,
        options,
    ))
}

#[test]
fn security_contexts() {
    let options = Options::default();
    let good = [
        json!({}),
        json!({"privileged": true, "capabilities": {"add": ["foo"], "drop": ["bar"]}, "seLinuxOptions": {"user": "user"}, "runAsUser": 1, "runAsGroup": 2, "runAsNonRoot": false, "allowPrivilegeEscalation": true, "procMount": "Default", "seccompProfile": {"type": "RuntimeDefault"}}),
        json!({"runAsUser": 0, "runAsGroup": 2_147_483_647i64}),
        json!({"allowPrivilegeEscalation": false, "privileged": false}),
        json!({"seccompProfile": {"type": "Localhost", "localhostProfile": "foo/bar.json"}}),
        json!({"appArmorProfile": {"type": "Localhost", "localhostProfile": "foo"}}),
        json!({"appArmorProfile": {"type": "Unconfined"}}),
        json!({"cgroupOptions": {"mountMode": "ReadOnly"}}),
        json!({"windowsOptions": {"gmsaCredentialSpecName": "spec.name", "gmsaCredentialSpec": "{}", "runAsUserName": "DOMAIN\\user"}}),
    ];
    for sc in good {
        assert_eq!(security(&sc, true, &options), [""; 0], "{sc}");
    }
    assert_eq!(
        security(&json!({"procMount": "Unmasked"}), false, &options),
        [""; 0]
    );
    assert!(validate_security_context(None, &path(), true, &options).is_empty());

    let cases = [
        (
            json!({"runAsUser": -1}),
            "field.runAsUser: Invalid value: -1: must be between 0 and 2147483647, inclusive",
        ),
        (
            json!({"runAsGroup": -1}),
            "field.runAsGroup: Invalid value: -1: must be between 0 and 2147483647, inclusive",
        ),
        (
            json!({"runAsUser": 2_147_483_648i64}),
            "field.runAsUser: Invalid value: 2147483648: must be between 0 and 2147483647, inclusive",
        ),
        (
            json!({"procMount": "Unmasked"}),
            "field.procMount: Invalid value: \"Unmasked\": `hostUsers` must be false to use `Unmasked`",
        ),
        (
            json!({"procMount": "Other"}),
            "field.procMount: Unsupported value: \"Other\": supported values: \"Default\", \"Unmasked\"",
        ),
        (
            json!({"privileged": true, "allowPrivilegeEscalation": false}),
            "field: Invalid value: {\"allowPrivilegeEscalation\":false,\"privileged\":true}: cannot set `allowPrivilegeEscalation` to false and `privileged` to true",
        ),
        (
            json!({"seccompProfile": {}}),
            "field.seccompProfile.type: Required value: type is required when seccompProfile is set",
        ),
        (
            json!({"seccompProfile": {"type": "Other"}}),
            "field.seccompProfile.type: Unsupported value: \"Other\": supported values: \"Localhost\", \"RuntimeDefault\", \"Unconfined\"",
        ),
        (
            json!({"seccompProfile": {"type": "OCI"}}),
            "field.seccompProfile.type: Unsupported value: \"OCI\": supported values: \"Localhost\", \"RuntimeDefault\", \"Unconfined\"",
        ),
        (
            json!({"seccompProfile": {"type": "Localhost"}}),
            "field.seccompProfile.localhostProfile: Required value: must be set when seccomp type is Localhost",
        ),
        (
            json!({"seccompProfile": {"type": "Localhost", "localhostProfile": "/abs"}}),
            "field.seccompProfile.localhostProfile: Invalid value: \"/abs\": must be a relative path",
        ),
        (
            json!({"seccompProfile": {"type": "Localhost", "localhostProfile": "a/../b"}}),
            "field.seccompProfile.localhostProfile: Invalid value: \"a/../b\": must not contain '..'",
        ),
        (
            json!({"appArmorProfile": {}}),
            "field.appArmorProfile.type: Required value: type is required when appArmorProfile is set",
        ),
        (
            json!({"appArmorProfile": {"type": "Other"}}),
            "field.appArmorProfile.type: Unsupported value: \"Other\": supported values: \"Localhost\", \"RuntimeDefault\", \"Unconfined\"",
        ),
        (
            json!({"appArmorProfile": {"type": "Localhost"}}),
            "field.appArmorProfile.localhostProfile: Required value: must be set when AppArmor type is Localhost",
        ),
        (
            json!({"appArmorProfile": {"type": "Localhost", "localhostProfile": ""}}),
            "field.appArmorProfile.localhostProfile: Required value: must be set when AppArmor type is Localhost",
        ),
        (
            json!({"appArmorProfile": {"type": "Localhost", "localhostProfile": " foo "}}),
            "field.appArmorProfile.localhostProfile: Invalid value: \" foo \": must not be padded with whitespace",
        ),
        (
            json!({"appArmorProfile": {"type": "Localhost", "localhostProfile": "a".repeat(4096)}}),
            "field.appArmorProfile.localhostProfile: Too long: may not be more than 4095 bytes",
        ),
        (
            json!({"appArmorProfile": {"type": "RuntimeDefault", "localhostProfile": "foo"}}),
            "field.appArmorProfile.localhostProfile: Invalid value: \"foo\": can only be set when AppArmor type is Localhost",
        ),
        (
            json!({"privileged": true, "cgroupOptions": {"mountMode": "ReadOnly"}}),
            "field.cgroupOptions.mountMode: Invalid value: \"ReadOnly\": cannot be set to ReadOnly when `privileged` is true",
        ),
    ];
    for (sc, expected) in cases {
        let errors = security(&sc, true, &options);
        assert!(errors.iter().any(|e| e == expected), "{sc}: {errors:?}");
    }
    let sys_admin =
        json!({"allowPrivilegeEscalation": false, "capabilities": {"add": ["CAP_SYS_ADMIN"]}});
    let errors = security(&sys_admin, true, &options);
    assert!(errors[0].ends_with(
        "cannot set `allowPrivilegeEscalation` to false and `capabilities.Add` CAP_SYS_ADMIN"
    ));
    let lenient = Options {
        allow_sys_admin_when_privilege_escalation_false: true,
        allow_security_profile_oci: true,
        ..Options::default()
    };
    assert_eq!(security(&sys_admin, true, &lenient), [""; 0]);
    assert_eq!(
        security(&json!({"seccompProfile": {"type": "OCI"}}), true, &lenient),
        [""; 0]
    );
    let errors = security(
        &json!({"seccompProfile": {"type": "RuntimeDefault", "localhostProfile": "x"}}),
        true,
        &options,
    );
    assert!(
        errors[0].ends_with("can only be set when seccomp type is Localhost"),
        "{errors:?}"
    );
}

#[test]
fn windows_security_context_options() {
    let check = |options: Value| {
        texts(&validate_windows_security_context_options(
            Some(&options),
            &path(),
        ))
    };
    let good = [
        json!({}),
        json!({"gmsaCredentialSpecName": "dummy-gmsa-crep-spec-name", "gmsaCredentialSpec": "dummy-gmsa-crep-spec-contents"}),
        json!({"runAsUserName": "ContainerAdministrator"}),
        json!({"runAsUserName": "NT AUTHORITY\\NETWORK SERVICE"}),
        json!({"runAsUserName": "Kubernetes.io\\ContainerAdministrator"}),
        json!({"runAsUserName": "container. '_-.!~`&^%#$'{}()"}),
    ];
    for options in good {
        assert_eq!(check(options.clone()), [""; 0], "{options}");
    }
    assert!(validate_windows_security_context_options(None, &path()).is_empty());
    let cases = [
        (json!({"gmsaCredentialSpecName": "i-am-a-lady-bug"}), ""),
        (
            json!({"gmsaCredentialSpecName": "not_a-valid-gmsa-crep-spec-name"}),
            "field.gmsaCredentialSpecName: Invalid value: \"not_a-valid-gmsa-crep-spec-name\": a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character",
        ),
        (
            json!({"gmsaCredentialSpec": ""}),
            "field.gmsaCredentialSpec: Invalid value: \"\": gmsaCredentialSpec cannot be an empty string",
        ),
        (
            json!({"gmsaCredentialSpec": "x".repeat(64 * 1024 + 1)}),
            "gmsaCredentialSpec size must be under 64 KiB",
        ),
        (
            json!({"runAsUserName": ""}),
            "runAsUserName cannot be an empty string",
        ),
        (
            json!({"runAsUserName": "Container\\Admin\\istrator"}),
            "runAsUserName cannot contain more than one backslash",
        ),
        (
            json!({"runAsUserName": format!("{}\\User", "a".repeat(256))}),
            "runAsUserName's Domain length must be under 256 characters",
        ),
        (
            json!({"runAsUserName": "\\User"}),
            "runAsUserName's Domain doesn't match the NetBios nor the DNS format",
        ),
        (
            json!({"runAsUserName": format!("NetBios {}\\user", "a".repeat(8))}),
            "runAsUserName's Domain doesn't match the NetBios",
        ),
        (
            json!({"runAsUserName": ".FooLish\\User"}),
            "runAsUserName's Domain doesn't match the NetBios",
        ),
        (
            json!({"runAsUserName": "Foo? Lish?\\User"}),
            "runAsUserName's Domain doesn't match the NetBios",
        ),
        (
            json!({"runAsUserName": format!("{}.com-\\user", "a".repeat(32))}),
            "runAsUserName's Domain doesn't match the NetBios nor the DNS format",
        ),
        (
            json!({"runAsUserName": format!("{}.liSH\\Container. User", "fOo".repeat(20))}),
            "",
        ),
        (
            json!({"runAsUserName": format!("{}\\Container. User", "a".repeat(42))}),
            "",
        ),
        (
            json!({"runAsUserName": "..\\User"}),
            "runAsUserName's Domain doesn't match the NetBios nor the DNS format",
        ),
        (
            json!({"runAsUserName": "DOMAIN\\"}),
            "runAsUserName's User cannot be empty",
        ),
        (
            json!({"runAsUserName": format!("DOMAIN\\{}", "a".repeat(105))}),
            "runAsUserName's User length must not be longer than 104 characters",
        ),
        (
            json!({"runAsUserName": ".. ..."}),
            "runAsUserName's User cannot contain only periods or spaces",
        ),
        (
            json!({"runAsUserName": "Container:Admin"}),
            "runAsUserName's User cannot contain the following characters: \"/\\:;|=,+*?<>@[]",
        ),
        (
            json!({"runAsUserName": "Container\tAdmin"}),
            "runAsUserName cannot contain control characters",
        ),
    ];
    for (options, expected) in cases {
        let errors = check(options.clone());
        if expected.is_empty() {
            assert_eq!(errors, [""; 0]);
        } else {
            assert!(
                errors.iter().any(|e| e.contains(expected)),
                "{options}: {errors:?}"
            );
        }
    }
    // A DNS name longer than a NetBios name is a valid domain.
    assert_eq!(
        check(json!({"runAsUserName": "this.is.a.long.domain.name\\User"})),
        [""; 0]
    );
}

#[test]
fn pod_only_image_checks() {
    let p = Path::new("containers");
    assert!(validate_containers_only_for_pod(&[container("a")], &p).is_empty());
    assert_eq!(
        texts(&validate_containers_only_for_pod(
            &[container("a"), json!({"image": " x"})],
            &p
        )),
        [
            "containers[1].image: Invalid value: \" x\": must not have leading or trailing \
          whitespace"
        ]
    );
    assert_eq!(
        texts(&validate_container_image("", &p)),
        ["containers: Required value"]
    );
    assert_eq!(texts(&validate_container_image("x ", &p)).len(), 1);
    assert!(validate_container_image("x", &p).is_empty());
}

#[test]
fn option_probes() {
    let spec = json!({
        "hostUsers": false,
        "containers": [{"name": "a", "volumeDevices": [{"name": "d", "devicePath": "/d"}],
                        "env": [{"name": "e", "valueFrom": {"fileKeyRef": {}}}],
                        "restartPolicy": "Never",
                        "securityContext": {"capabilities": {"add": ["CAP_SYS_ADMIN"]}, "seccompProfile": {"type": "OCI"}},
                        "restartPolicyRules": [{"action": "RestartAllContainers"}]}],
        "initContainers": [{"name": "i", "resizePolicy": [{"resourceName": "cpu", "restartPolicy": "RestartContainer"}]}]});
    assert!(has_user_namespaces_with_volume_devices(&spec));
    assert!(has_env_file_key_ref(&spec));
    assert!(container_restart_rules_in_use(&spec));
    assert!(restart_all_containers_action_in_use(&spec));
    assert!(has_sys_admin_and_privilege_escalation_false(&spec));
    assert!(seccomp_profile_oci_in_use(&spec));
    assert!(has_restart_container_for_non_sidecar_init_container(&spec));
    let plain = json!({"containers": [container("a")], "initContainers": [{"name": "i", "restartPolicy": "Always"}]});
    assert!(!has_user_namespaces_with_volume_devices(&plain));
    assert!(!has_env_file_key_ref(&plain));
    assert!(!container_restart_rules_in_use(&plain));
    assert!(!restart_all_containers_action_in_use(&plain));
    assert!(!has_sys_admin_and_privilege_escalation_false(&plain));
    assert!(!seccomp_profile_oci_in_use(&plain));
    assert!(!has_restart_container_for_non_sidecar_init_container(
        &plain
    ));
    assert_eq!(all_containers(&spec).count(), 2);
}

#[test]
fn pull_policy_defaults_from_the_image() {
    for (image, policy) in [
        ("foo:latest", "Always"),
        ("foo", "Always"),
        ("registry.example:5000/a/b", "Always"),
        ("foo:v1", "IfNotPresent"),
        ("foo:notlatest", "IfNotPresent"),
        (
            "foo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "IfNotPresent",
        ),
        (
            "foo:latest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "Always",
        ),
        ("Invalid Image", "IfNotPresent"),
        ("", "IfNotPresent"),
    ] {
        let mut container = json!({"name": "a", "image": image});
        set_defaults(&mut container);
        assert_eq!(container["imagePullPolicy"], policy, "{image}");
    }
    let mut kept = json!({"image": "foo", "imagePullPolicy": "Never"});
    set_defaults(&mut kept);
    assert_eq!(kept["imagePullPolicy"], "Never");
}

#[test]
fn container_defaults() {
    let mut container = json!({
        "name": "a", "image": "foo:1",
        "ports": [{"containerPort": 80}, {"containerPort": 53, "protocol": "UDP"}],
        "env": [{"name": "n", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
                {"name": "f", "valueFrom": {"fileKeyRef": {"key": "k", "volumeName": "v", "path": "p"}}}],
        "resources": {"limits": {"cpu": "100m", "memory": "1.5", "swap": "1Gi"}, "requests": {"cpu": "0.0001"}},
        "livenessProbe": {"httpGet": {"port": 80}},
        "readinessProbe": {"grpc": {"port": 80}, "timeoutSeconds": 5},
        "startupProbe": {"exec": {"command": ["true"]}, "periodSeconds": 0},
        "lifecycle": {"postStart": {"httpGet": {"port": 1, "path": "/x", "scheme": "HTTPS"}}, "preStop": {"httpGet": {"port": 1}}}
    });
    set_defaults(&mut container);
    assert_eq!(container["terminationMessagePath"], "/dev/termination-log");
    assert_eq!(container["terminationMessagePolicy"], "File");
    assert_eq!(
        container["ports"],
        json!([{"containerPort": 80, "protocol": "TCP"}, {"containerPort": 53, "protocol": "UDP"}])
    );
    assert_eq!(
        container["env"][0]["valueFrom"]["fieldRef"]["apiVersion"],
        "v1"
    );
    assert_eq!(
        container["env"][1]["valueFrom"]["fileKeyRef"]["optional"],
        false
    );
    assert_eq!(container["resources"]["requests"], json!({"cpu": "1m"}));
    assert_eq!(container["resources"]["limits"]["memory"], "1.5");
    assert_eq!(
        container["livenessProbe"],
        json!({"httpGet": {"port": 80, "path": "/", "scheme": "HTTP"}, "timeoutSeconds": 1, "periodSeconds": 10, "successThreshold": 1, "failureThreshold": 3})
    );
    assert_eq!(
        container["readinessProbe"]["grpc"],
        json!({"port": 80, "service": ""})
    );
    assert_eq!(container["readinessProbe"]["timeoutSeconds"], 5);
    assert_eq!(container["startupProbe"]["periodSeconds"], 10);
    assert_eq!(
        container["lifecycle"]["postStart"]["httpGet"],
        json!({"port": 1, "path": "/x", "scheme": "HTTPS"})
    );
    assert_eq!(
        container["lifecycle"]["preStop"]["httpGet"],
        json!({"port": 1, "path": "/", "scheme": "HTTP"})
    );
    assert!(
        container["lifecycle"]["preStop"]
            .get("timeoutSeconds")
            .is_none()
    );

    default_requests_from_limits(&mut container);
    assert_eq!(
        container["resources"]["requests"],
        json!({"cpu": "1m", "memory": "1.5"})
    );
    default_host_network_ports(&mut container);
    assert_eq!(container["ports"][0]["hostPort"], 80);
    default_http_probe_protocol(&mut container);
    assert_eq!(container["livenessProbe"]["httpGet"]["protocol"], "HTTP1");
    assert_eq!(
        container["lifecycle"]["preStop"]["httpGet"]["protocol"],
        "HTTP1"
    );
    assert!(
        container["readinessProbe"]["grpc"]
            .get("protocol")
            .is_none()
    );

    let mut only_limits = json!({"resources": {"limits": {"cpu": 1}}});
    default_requests_from_limits(&mut only_limits);
    assert_eq!(only_limits["resources"]["requests"], json!({"cpu": 1}));
    let mut bare = json!({"resources": {}});
    default_requests_from_limits(&mut bare);
    assert_eq!(bare, json!({"resources": {}}));
}
