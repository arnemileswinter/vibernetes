use serde_json::json;

use super::*;

type Expected<'a> = &'a [(&'a str, &'a str, &'a str)];

/// Checks one volume the way the upstream table does: the number of errors, and for each
/// expected one its kind (`I`nvalid, `R`equired, `F`orbidden, `N`ot supported, `D`uplicate),
/// the end of its field and a part of its text.
fn check_with(name: &str, volume: &Value, options: &Options, expected: Expected<'_>) {
    let volumes = [volume.clone()];
    let (valid, errors) = validate(&volumes, None, &Path::new("field"), options);
    let shown: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(errors.len(), expected.len(), "{name}: {shown:?}");
    assert_eq!(valid.len(), usize::from(expected.is_empty()), "{name}");
    for (kind, field, detail) in expected {
        let kind = match *kind {
            "I" => "Invalid value",
            "R" => "Required value",
            "F" => "Forbidden",
            "N" => "Unsupported value",
            _ => "Duplicate value",
        };
        let found = errors.iter().any(|error| {
            let body = error.body();
            body.starts_with(kind) && error.field.ends_with(field) && body.contains(detail)
        });
        assert!(
            found,
            "{name}: no {kind} at {field} with {detail:?} in {shown:?}"
        );
    }
}

fn check(name: &str, volume: &Value, expected: Expected<'_>) {
    check_with(name, volume, &Options::default(), expected);
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "reads better at the call sites"
)]
fn source(name: &str, key: &str, source: Value) -> Value {
    json!({"name": name, key: source})
}

#[test]
fn names_and_source_count() {
    let empty = |name: &str| source(name, "emptyDir", json!({}));
    for name in ["empty", "123", "empty-123", "123-empty"] {
        check(name, &empty(name), &[]);
    }
    check("zero-length name", &empty(""), &[("R", "name", "")]);
    check(
        "name > 63 characters",
        &empty(&"a".repeat(64)),
        &[("I", "name", "must be no more than")],
    );
    check(
        "name has dots",
        &empty("a.b.c"),
        &[("I", "name", "must not contain dots")],
    );
    check(
        "name not a DNS label",
        &empty("Not a DNS label!"),
        &[("I", "name", "a lowercase RFC 1123 label must consist of")],
    );
    check(
        "more than one source",
        &json!({"name": "dups", "emptyDir": {},
                "hostPath": {"path": "/mnt/path", "type": "Directory"}}),
        &[("F", "hostPath", "may not specify more than 1 volume")],
    );
    check(
        "no volume source",
        &json!({"name": "volume"}),
        &[("R", "field[0]", "must specify a volume type")],
    );
    check(
        "negative size limit and mode out of range",
        &source("e", "emptyDir", json!({"sizeLimit": "-1", "mode": 0o2000})),
        &[
            (
                "F",
                "emptyDir.sizeLimit",
                "SizeLimit field must be a valid resource quantity",
            ),
            ("I", "emptyDir.mode", "between 0 and 01777"),
        ],
    );
}

#[test]
fn host_path_disks_and_git_repo() {
    let host = |path: &str, kind: &str| {
        source("hostpath", "hostPath", json!({"path": path, "type": kind}))
    };
    check("default HostPath", &host("/mnt/path", "Directory"), &[]);
    check("valid HostPath", &host("/mnt/path", "Socket"), &[]);
    check(
        "invalid HostPath",
        &host("/mnt/path", "invalid"),
        &[("N", "type", "")],
    );
    check(
        "invalid HostPath backsteps",
        &host("/mnt/path/..", "Directory"),
        &[("I", "path", "must not contain '..'")],
    );
    check(
        "valid GcePersistentDisk",
        &source(
            "gce-pd",
            "gcePersistentDisk",
            json!({"pdName": "my-PD", "fsType": "ext4", "partition": 1}),
        ),
        &[],
    );
    check(
        "GcePersistentDisk without name and with a bad partition",
        &source("gce-pd", "gcePersistentDisk", json!({"partition": 256})),
        &[
            ("R", "persistentDisk.pdName", ""),
            ("I", "persistentDisk.partition", "between 1 and 255"),
        ],
    );
    check(
        "valid AWSElasticBlockStore",
        &source(
            "aws-ebs",
            "awsElasticBlockStore",
            json!({"volumeID": "my-PD", "fsType": "ext4", "partition": 1}),
        ),
        &[],
    );
    let git = |name: &str, repository: &str, directory: &str| {
        source(
            name,
            "gitRepo",
            json!({"repository": repository, "directory": directory}),
        )
    };
    check(
        "valid GitRepo",
        &source(
            "git-repo",
            "gitRepo",
            json!({"repository": "my-repo", "revision": "hashstring", "directory": "target"}),
        ),
        &[],
    );
    check(
        "valid GitRepo in .",
        &git("git-repo-dot", "my-repo", "."),
        &[],
    );
    check(
        "valid GitRepo with .. in name",
        &git("git-repo-dot-dot-foo", "my-repo", "..foo"),
        &[],
    );
    check(
        "GitRepo starts with ../",
        &git("gitrepo", "foo", "../dots/bar"),
        &[("I", "gitRepo.directory", "must not contain '..'")],
    );
    check(
        "GitRepo contains ..",
        &git("gitrepo", "foo", "dots/../bar"),
        &[("I", "gitRepo.directory", "must not contain '..'")],
    );
    check(
        "GitRepo absolute target",
        &git("gitrepo", "foo", "/abstarget"),
        &[("I", "gitRepo.directory", "")],
    );
}

#[test]
fn iscsi_sources() {
    let iscsi = |portal: &str, iqn: &str| {
        source(
            "iscsi",
            "iscsi",
            json!({"targetPortal": portal, "iqn": iqn, "lun": 1, "fsType": "ext4"}),
        )
    };
    let with = |key: &str, value: Value| {
        let mut volume = iscsi("127.0.0.1", "iqn.2015-02.example.com:test");
        volume["iscsi"][key] = value;
        volume
    };
    check(
        "valid ISCSI",
        &iscsi("127.0.0.1", "iqn.2015-02.example.com:test"),
        &[],
    );
    check(
        "valid IQN: eui format",
        &iscsi("127.0.0.1", "eui.0123456789ABCDEF"),
        &[],
    );
    check(
        "valid IQN: naa format",
        &iscsi("127.0.0.1", "naa.62004567BA64678D0123456789ABCDEF"),
        &[],
    );
    check(
        "empty portal",
        &iscsi("", "iqn.2015-02.example.com:test"),
        &[("R", "iscsi.targetPortal", "")],
    );
    check(
        "empty iqn",
        &iscsi("127.0.0.1", ""),
        &[("R", "iscsi.iqn", "")],
    );
    check(
        "invalid IQN: iqn format",
        &iscsi("127.0.0.1", "iqn.2015-02.example.com:test;ls;"),
        &[("I", "iscsi.iqn", "must be valid format")],
    );
    check(
        "invalid IQN: eui format",
        &iscsi("127.0.0.1", "eui.0123456789ABCDEFGHIJ"),
        &[("I", "iscsi.iqn", "")],
    );
    check(
        "invalid IQN: naa format",
        &iscsi("127.0.0.1", "naa.62004567BA_4-78D.123456789ABCDEF"),
        &[("I", "iscsi.iqn", "")],
    );
    check(
        "unknown kind of IQN",
        &iscsi("127.0.0.1", "example.com:test"),
        &[(
            "I",
            "iscsi.iqn",
            "must be valid format starting with iqn, eui, or naa",
        )],
    );
    check(
        "valid initiatorName",
        &with("initiatorName", "iqn.2015-02.example.com:init".into()),
        &[],
    );
    check(
        "invalid initiatorName",
        &with("initiatorName", "2015-02.example.com:init".into()),
        &[("I", "iscsi.initiatorname", "")],
    );
    check(
        "empty secret for discovery",
        &with("chapAuthDiscovery", true.into()),
        &[("R", "iscsi.secretRef", "")],
    );
    check(
        "empty secret for session",
        &with("chapAuthSession", true.into()),
        &[("R", "iscsi.secretRef", "")],
    );
    check(
        "lun out of range",
        &with("lun", 256.into()),
        &[("I", "iscsi.lun", "between 0 and 255")],
    );
    let mut long = with("initiatorName", "iqn.2015-02.example.com:init".into());
    long["iscsi"]["targetPortal"] = "a".repeat(60).into();
    check(
        "portal too long for the initiator",
        &long,
        &[("I", "name", "Total length of")],
    );
}

#[test]
fn secrets_and_config_maps() {
    for (kind, name_key, volume) in [
        ("secret", "secretName", "secret"),
        ("configMap", "name", "cfgmap"),
    ] {
        let object = |extra: Value| {
            let mut body = json!({name_key: "my-object"});
            for (key, value) in extra.as_object().unwrap() {
                body[key] = value.clone();
            }
            source(volume, kind, body)
        };
        let item = |extra: Value| {
            let mut item = json!({"key": "key", "path": "filename"});
            for (key, value) in extra.as_object().unwrap() {
                item[key] = value.clone();
            }
            object(json!({"items": [item]}))
        };
        let at = |suffix: &str| -> &'static str { format!("{kind}.{suffix}").leak() };
        check("valid", &object(json!({})), &[]);
        check(
            "valid with defaultMode",
            &object(json!({"defaultMode": 0o644})),
            &[],
        );
        check(
            "valid with defaultUser",
            &object(json!({"defaultUser": 1001})),
            &[],
        );
        check(
            "valid with projection and mode",
            &item(json!({"mode": 0o644})),
            &[],
        );
        check(
            "valid with projection and user",
            &item(json!({"user": 1001})),
            &[],
        );
        check(
            "valid with subdir projection",
            &item(json!({"path": "dir/filename"})),
            &[],
        );
        check(
            "missing name",
            &source(volume, kind, json!({})),
            &[("R", at(name_key), "")],
        );
        check(
            "missing path",
            &item(json!({"path": ""})),
            &[("R", at("items[0].path"), "")],
        );
        check(
            "leading ..",
            &item(json!({"path": "../foo"})),
            &[("I", at("items[0].path"), "")],
        );
        check(
            ".. inside",
            &item(json!({"path": "foo/../bar"})),
            &[("I", at("items[0].path"), "")],
        );
        check(
            "invalid positive defaultMode",
            &object(json!({"defaultMode": 0o1000})),
            &[("I", at("defaultMode"), "between 0 and 0777")],
        );
        check(
            "invalid negative defaultMode",
            &object(json!({"defaultMode": -1})),
            &[("I", at("defaultMode"), "")],
        );
        check(
            "invalid positive defaultUser",
            &object(json!({"defaultUser": 2_147_483_648_i64})),
            &[("I", at("defaultUser"), "between 0 and 2147483647")],
        );
        check(
            "invalid negative defaultUser",
            &object(json!({"defaultUser": -1})),
            &[("I", at("defaultUser"), "")],
        );
        check(
            "projection and invalid positive user",
            &item(json!({"user": 2_147_483_648_i64})),
            &[("I", at("items[0].user"), "")],
        );
        check(
            "projection and invalid negative user",
            &item(json!({"user": -1})),
            &[("I", at("items[0].user"), "")],
        );
    }
}

#[test]
fn network_and_cloud_sources() {
    let table: Vec<(&str, &str, Value, Expected<'static>)> = vec![
        (
            "valid Glusterfs",
            "glusterfs",
            json!({"endpoints": "host1", "path": "path"}),
            &[],
        ),
        (
            "empty hosts",
            "glusterfs",
            json!({"endpoints": "", "path": "path"}),
            &[("R", "glusterfs.endpoints", "")],
        ),
        (
            "empty path",
            "glusterfs",
            json!({"endpoints": "host", "path": ""}),
            &[("R", "glusterfs.path", "")],
        ),
        (
            "valid NFS",
            "nfs",
            json!({"server": "my-server", "path": "/whatever"}),
            &[],
        ),
        (
            "missing server",
            "nfs",
            json!({"server": "", "path": "/tmp"}),
            &[("R", "nfs.server", "")],
        ),
        (
            "missing path",
            "nfs",
            json!({"server": "my-server", "path": ""}),
            &[
                ("R", "nfs.path", ""),
                ("I", "nfs.path", "must be an absolute path"),
            ],
        ),
        (
            "relative path",
            "nfs",
            json!({"server": "my-server", "path": "tmp"}),
            &[("I", "nfs.path", "must be an absolute path")],
        ),
        (
            "valid Flocker -- datasetUUID",
            "flocker",
            json!({"datasetUUID": "d846b09d-223d-43df-ab5b-d6db2206a0e4"}),
            &[],
        ),
        (
            "valid Flocker -- datasetName",
            "flocker",
            json!({"datasetName": "datasetName"}),
            &[],
        ),
        (
            "both empty",
            "flocker",
            json!({"datasetName": ""}),
            &[(
                "R",
                "flocker",
                "one of datasetName and datasetUUID is required",
            )],
        ),
        (
            "both specified",
            "flocker",
            json!({"datasetName": "datasetName", "datasetUUID": "d846b09d-223d-43df-ab5b-d6db2206a0e4"}),
            &[("I", "flocker", "can not be specified simultaneously")],
        ),
        (
            "slash in flocker datasetName",
            "flocker",
            json!({"datasetName": "foo/bar"}),
            &[("I", "flocker.datasetName", "must not contain '/'")],
        ),
        (
            "valid RBD",
            "rbd",
            json!({"monitors": ["foo"], "image": "bar", "fsType": "ext4"}),
            &[],
        ),
        (
            "empty rbd monitors",
            "rbd",
            json!({"monitors": [], "image": "bar"}),
            &[("R", "rbd.monitors", "")],
        ),
        (
            "empty image",
            "rbd",
            json!({"monitors": ["foo"], "image": ""}),
            &[("R", "rbd.image", "")],
        ),
        (
            "valid Cinder",
            "cinder",
            json!({"volumeID": "29ea5088-4f60-4757-962e-dba678767887", "fsType": "ext4"}),
            &[],
        ),
        (
            "Cinder without id and secret name",
            "cinder",
            json!({"secretRef": {}}),
            &[
                ("R", "cinder.volumeID", ""),
                ("R", "cinder.secretRef.name", ""),
            ],
        ),
        ("valid CephFS", "cephfs", json!({"monitors": ["foo"]}), &[]),
        (
            "empty cephfs monitors",
            "cephfs",
            json!({"monitors": []}),
            &[("R", "cephfs.monitors", "")],
        ),
        (
            "FC valid targetWWNs and lun",
            "fc",
            json!({"targetWWNs": ["some_wwn"], "lun": 1, "fsType": "ext4"}),
            &[],
        ),
        (
            "FC valid wwids",
            "fc",
            json!({"wwids": ["some_wwid"], "fsType": "ext4"}),
            &[],
        ),
        (
            "FC empty targetWWNs and wwids",
            "fc",
            json!({"targetWWNs": [], "lun": 1, "wwids": []}),
            &[(
                "R",
                "fc.targetWWNs",
                "must specify either targetWWNs or wwids",
            )],
        ),
        (
            "FC invalid: both targetWWNs and wwids simultaneously",
            "fc",
            json!({"targetWWNs": ["some_wwn"], "lun": 1, "wwids": ["some_wwid"]}),
            &[(
                "I",
                "fc.targetWWNs",
                "targetWWNs and wwids can not be specified simultaneously",
            )],
        ),
        (
            "FC valid targetWWNs and empty lun",
            "fc",
            json!({"targetWWNs": ["wwn"]}),
            &[("R", "fc.lun", "lun is required if targetWWNs is specified")],
        ),
        (
            "FC valid targetWWNs and invalid lun",
            "fc",
            json!({"targetWWNs": ["wwn"], "lun": 256}),
            &[("I", "fc.lun", "must be between 0 and 255, inclusive")],
        ),
        (
            "valid FlexVolume",
            "flexVolume",
            json!({"driver": "kubernetes.io/blue", "fsType": "ext4"}),
            &[],
        ),
        (
            "FlexVolume without driver and with a reserved option",
            "flexVolume",
            json!({"options": {"kubernetes.io/x": "y", "ok": "y"}}),
            &[
                ("R", "flexVolume.driver", ""),
                (
                    "I",
                    "flexVolume.options[kubernetes.io/x]",
                    "namespaces are reserved",
                ),
            ],
        ),
        (
            "valid AzureFile",
            "azureFile",
            json!({"secretName": "key", "shareName": "share"}),
            &[],
        ),
        (
            "AzureFile empty secret",
            "azureFile",
            json!({"secretName": "", "shareName": "share"}),
            &[("R", "azureFile.secretName", "")],
        ),
        (
            "AzureFile empty share",
            "azureFile",
            json!({"secretName": "name", "shareName": ""}),
            &[("R", "azureFile.shareName", "")],
        ),
        (
            "valid Quobyte",
            "quobyte",
            json!({"registry": "registry:7861", "volume": "volume", "user": "root", "group": "root", "tenant": "ThisIsSomeTenantUUID"}),
            &[],
        ),
        (
            "empty registry quobyte",
            "quobyte",
            json!({"volume": "/test", "tenant": "ThisIsSomeTenantUUID"}),
            &[("R", "quobyte.registry", "")],
        ),
        (
            "wrong format registry quobyte",
            "quobyte",
            json!({"registry": "registry7861", "volume": "/test"}),
            &[("I", "quobyte.registry", "")],
        ),
        (
            "wrong format multiple registries quobyte",
            "quobyte",
            json!({"registry": "registry:7861,reg2", "volume": "/test"}),
            &[("I", "quobyte.registry", "")],
        ),
        (
            "empty volume quobyte",
            "quobyte",
            json!({"registry": "registry:7861", "tenant": "ThisIsSomeTenantUUID"}),
            &[("R", "quobyte.volume", "")],
        ),
        (
            "empty tenant quobyte",
            "quobyte",
            json!({"registry": "registry:7861", "volume": "/test", "tenant": ""}),
            &[],
        ),
        (
            "too long tenant quobyte",
            "quobyte",
            json!({"registry": "registry:7861", "volume": "/test", "tenant": "this is too long to be a valid uuid so this test has to fail on the maximum length validation of the tenant."}),
            &[("R", "quobyte.tenant", "")],
        ),
        (
            "valid AzureDisk",
            "azureDisk",
            json!({"diskName": "foo", "diskURI": "https://blob/vhds/bar.vhd"}),
            &[],
        ),
        (
            "AzureDisk empty disk name",
            "azureDisk",
            json!({"diskName": "", "diskURI": "https://blob/vhds/bar.vhd"}),
            &[("R", "azureDisk.diskName", "")],
        ),
        (
            "AzureDisk empty disk uri",
            "azureDisk",
            json!({"diskName": "foo", "diskURI": ""}),
            &[("R", "azureDisk.diskURI", "")],
        ),
        (
            "AzureDisk managed with a blob uri",
            "azureDisk",
            json!({"diskName": "foo", "diskURI": "https://blob/vhds/bar.vhd", "kind": "Managed", "cachingMode": "Sometimes"}),
            &[
                ("N", "azureDisk.cachingMode", ""),
                ("N", "azureDisk.diskURI", "/subscriptions/"),
            ],
        ),
        (
            "valid scaleio volume",
            "scaleIO",
            json!({"gateway": "http://abcd/efg", "system": "test-system", "volumeName": "test-vol-1"}),
            &[],
        ),
        (
            "ScaleIO with empty name",
            "scaleIO",
            json!({"gateway": "http://abcd/efg", "system": "test-system", "volumeName": ""}),
            &[("R", "scaleIO.volumeName", "")],
        ),
        (
            "ScaleIO with empty gateway",
            "scaleIO",
            json!({"gateway": "", "system": "test-system", "volumeName": "test-vol-1"}),
            &[("R", "scaleIO.gateway", "")],
        ),
        (
            "ScaleIO with empty system",
            "scaleIO",
            json!({"gateway": "http://agc/efg/gateway", "system": "", "volumeName": "test-vol-1"}),
            &[("R", "scaleIO.system", "")],
        ),
        (
            "valid vsphere, photon and portworx are named",
            "vsphereVolume",
            json!({}),
            &[("R", "vsphereVolume.volumePath", "")],
        ),
        (
            "photon without id",
            "photonPersistentDisk",
            json!({}),
            &[("R", "photonPersistentDisk.pdID", "")],
        ),
        (
            "portworx without id",
            "portworxVolume",
            json!({}),
            &[("R", "portworxVolume.volumeID", "")],
        ),
        (
            "storageos names",
            "storageos",
            json!({"volumeName": "Bad_Name", "volumeNamespace": "also bad", "secretRef": {}}),
            &[
                ("I", "storageos.volumeName", ""),
                ("I", "storageos.volumeNamespace", ""),
                ("R", "storageos.secretRef.name", ""),
            ],
        ),
        (
            "claim without name",
            "persistentVolumeClaim",
            json!({}),
            &[("R", "persistentVolumeClaim.claimName", "")],
        ),
        ("valid CSI", "csi", json!({"driver": "test-driver"}), &[]),
        (
            "CSI driver name: ok no punctuations",
            "csi",
            json!({"driver": "comgooglestoragecsigcepd"}),
            &[],
        ),
        (
            "CSI driver name: ok dot only",
            "csi",
            json!({"driver": "io.kubernetes.storage.csi.flex"}),
            &[],
        ),
        (
            "CSI driver name: ok dash only",
            "csi",
            json!({"driver": "io-kubernetes-storage-csi-flex"}),
            &[],
        ),
        (
            "CSI driver name: invalid underscore",
            "csi",
            json!({"driver": "io_kubernetes_storage_csi_flex"}),
            &[("I", "csi.driver", "")],
        ),
        (
            "CSI driver name: invalid dot underscores",
            "csi",
            json!({"driver": "io.kubernetes.storage_csi.flex"}),
            &[("I", "csi.driver", "")],
        ),
        (
            "CSI driver name: ok beginning with number",
            "csi",
            json!({"driver": "2io.kubernetes.storage-csi.flex"}),
            &[],
        ),
        (
            "CSI driver name: ok ending with number",
            "csi",
            json!({"driver": "io.kubernetes.storage-csi.flex2"}),
            &[],
        ),
        (
            "CSI driver name: invalid dot dash underscores",
            "csi",
            json!({"driver": "io.kubernetes-storage.csi_flex"}),
            &[("I", "csi.driver", "")],
        ),
        (
            "CSI driver name: ok length 63",
            "csi",
            json!({"driver": "a".repeat(63)}),
            &[],
        ),
        (
            "CSI driver name: invalid length > 63",
            "csi",
            json!({"driver": "a".repeat(64)}),
            &[("T", "csi.driver", "")],
        ),
        (
            "CSI driver name: invalid start char",
            "csi",
            json!({"driver": "_comgooglestoragecsigcepd"}),
            &[("I", "csi.driver", "")],
        ),
        (
            "CSI driver name: invalid end char",
            "csi",
            json!({"driver": "comgooglestoragecsigcepd/"}),
            &[("I", "csi.driver", "")],
        ),
        (
            "CSI driver name: invalid separators",
            "csi",
            json!({"driver": "com/google/storage/csi~gcepd"}),
            &[("I", "csi.driver", "")],
        ),
        (
            "CSI valid nodePublishSecretRef",
            "csi",
            json!({"driver": "com.google.gcepd", "nodePublishSecretRef": {"name": "foobar"}}),
            &[],
        ),
        (
            "CSI nodePublishSecretRef.name: invalid",
            "csi",
            json!({"driver": "com.google.gcepd", "nodePublishSecretRef": {"name": "foobar/"}}),
            &[("I", "csi.name", "")],
        ),
        (
            "CSI nodePublishSecretRef.name: missing",
            "csi",
            json!({"driver": "com.google.gcepd", "nodePublishSecretRef": {}}),
            &[("R", "csi.nodePublishSecretRef.name", "")],
        ),
        (
            "CSI without driver",
            "csi",
            json!({}),
            &[("R", "csi.driver", "")],
        ),
    ];
    for (name, key, body, expected) in table {
        if expected.iter().any(|(kind, ..)| *kind == "T") {
            let volume = source("v", key, body);
            let (_, errors) = validate(&[volume], None, &Path::new("field"), &Options::default());
            assert!(
                errors.iter().any(|e| e.body().starts_with("Too long")),
                "{name}"
            );
            continue;
        }
        check(name, &source("v", key, body), expected);
    }
}

#[test]
fn downward_api() {
    let file = |extra: Value| {
        let mut file = json!({"path": "path", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.labels"}});
        for (key, value) in extra.as_object().unwrap() {
            file[key] = value.clone();
        }
        source("downapi", "downwardAPI", json!({"items": [file]}))
    };
    let field_ref =
        |path: &str| json!({"path": "p", "fieldRef": {"apiVersion": "v1", "fieldPath": path}});
    let resource = |path: &str, name: &str| json!({"path": path, "resourceFieldRef": {"containerName": "test-container", "resource": name}});
    check(
        "valid DownwardAPI",
        &source(
            "downwardapi",
            "downwardAPI",
            json!({"items": [
                field_ref("metadata.labels"),
                field_ref("metadata.labels['key']"),
                field_ref("metadata.labels['test.example.com/key']"),
                field_ref("metadata.annotations"),
                field_ref("metadata.annotations['key']"),
                field_ref("metadata.annotations['TEST.EXAMPLE.COM/key']"),
                field_ref("metadata.namespace"),
                field_ref("metadata.name"),
                field_ref("metadata.uid"),
                resource("cpu_limit", "limits.cpu"),
                resource("cpu_request", "requests.cpu"),
                resource("memory_limit", "limits.memory"),
                resource("memory_request", "requests.memory"),
            ]}),
        ),
        &[],
    );
    check(
        "hugepages-downwardAPI-enabled",
        &source(
            "downwardapi",
            "downwardAPI",
            json!({"items": [
                resource("hugepages_request", "requests.hugepages-2Mi"),
                resource("hugepages_limit", "limits.hugepages-2Mi"),
            ]}),
        ),
        &[],
    );
    check(
        "downapi valid defaultMode",
        &source("downapi", "downwardAPI", json!({"defaultMode": 0o644})),
        &[],
    );
    check(
        "downapi valid item mode",
        &file(json!({"mode": 0o644})),
        &[],
    );
    check(
        "downapi invalid positive item mode",
        &file(json!({"mode": 0o1000})),
        &[("I", "downwardAPI.mode", "")],
    );
    check(
        "downapi invalid negative item mode",
        &file(json!({"mode": -1})),
        &[("I", "downwardAPI.mode", "")],
    );
    check(
        "downapi valid defaultUser",
        &source("downapi", "downwardAPI", json!({"defaultUser": 1001})),
        &[],
    );
    check("downapi valid item user", &file(json!({"user": 1001})), &[]);
    check(
        "downapi invalid positive item user",
        &file(json!({"user": 2_147_483_648_i64})),
        &[("I", "downwardAPI.user", "")],
    );
    check(
        "downapi invalid negative item user",
        &file(json!({"user": -1})),
        &[("I", "downwardAPI.user", "")],
    );
    check(
        "downapi empty metatada path",
        &file(json!({"path": ""})),
        &[("R", "downwardAPI.path", "")],
    );
    check(
        "downapi absolute path",
        &file(json!({"path": "/absolutepath"})),
        &[("I", "downwardAPI.path", "must be a relative path")],
    );
    check(
        "downapi dot dot path",
        &file(json!({"path": "../../passwd"})),
        &[("I", "downwardAPI.path", "must not contain '..'")],
    );
    check(
        "downapi dot dot file name",
        &file(json!({"path": "..badFileName"})),
        &[("I", "downwardAPI.path", "must not start with '..'")],
    );
    check(
        "downapi dot dot first level dirent",
        &file(json!({"path": "..badDirName/goodFileName"})),
        &[("I", "downwardAPI.path", "must not start with '..'")],
    );
    check(
        "downapi fieldRef and ResourceFieldRef together",
        &file(
            json!({"path": "test", "resourceFieldRef": {"containerName": "test-container", "resource": "requests.memory"}}),
        ),
        &[(
            "I",
            "downwardAPI",
            "fieldRef and resourceFieldRef can not be specified simultaneously",
        )],
    );
    check(
        "downapi invalid positive defaultMode",
        &source("downapi", "downwardAPI", json!({"defaultMode": 0o1000})),
        &[("I", "downwardAPI.defaultMode", "")],
    );
    check(
        "downapi invalid negative defaultMode",
        &source("downapi", "downwardAPI", json!({"defaultMode": -1})),
        &[("I", "downwardAPI.defaultMode", "")],
    );
    check(
        "downapi invalid positive defaultUser",
        &source(
            "downapi",
            "downwardAPI",
            json!({"defaultUser": 2_147_483_648_i64}),
        ),
        &[("I", "downwardAPI.defaultUser", "")],
    );
    check(
        "downapi invalid negative defaultUser",
        &source("downapi", "downwardAPI", json!({"defaultUser": -1})),
        &[("I", "downwardAPI.defaultUser", "")],
    );
    let selector = |field_ref: Value| {
        source(
            "d",
            "downwardAPI",
            json!({"items": [{"path": "p", "fieldRef": field_ref}]}),
        )
    };
    check(
        "no api version",
        &selector(json!({"fieldPath": "metadata.name"})),
        &[("R", "fieldRef.apiVersion", "")],
    );
    check(
        "no field path",
        &selector(json!({"apiVersion": "v1"})),
        &[("R", "fieldRef.fieldPath", "")],
    );
    check(
        "unknown version",
        &selector(json!({"apiVersion": "v2", "fieldPath": "metadata.name"})),
        &[(
            "I",
            "fieldRef.fieldPath",
            "error converting fieldPath: unsupported pod version: v2",
        )],
    );
    check(
        "unknown label",
        &selector(json!({"apiVersion": "v1", "fieldPath": "metadata.whoknows"})),
        &[(
            "I",
            "fieldRef.fieldPath",
            "error converting fieldPath: field label not supported: metadata.whoknows",
        )],
    );
    check(
        "subscript on a plain field",
        &selector(json!({"apiVersion": "v1", "fieldPath": "metadata.name['key']"})),
        &[(
            "I",
            "fieldRef.fieldPath",
            "field label does not support subscript",
        )],
    );
    check(
        "field not for volumes",
        &selector(json!({"apiVersion": "v1", "fieldPath": "status.podIP"})),
        &[(
            "N",
            "fieldRef.fieldPath",
            "\"metadata.annotations\", \"metadata.labels\"",
        )],
    );
    check(
        "bad label subscript",
        &selector(json!({"apiVersion": "v1", "fieldPath": "metadata.labels['Bad Key']"})),
        &[("I", "fieldRef", "name part must consist of")],
    );
    check(
        "neither reference",
        &source("d", "downwardAPI", json!({"items": [{"path": "p"}]})),
        &[(
            "R",
            "downwardAPI",
            "one of fieldRef and resourceFieldRef is required",
        )],
    );
    let resource_ref = |selector: Value| {
        source(
            "d",
            "downwardAPI",
            json!({"items": [{"path": "p", "resourceFieldRef": selector}]}),
        )
    };
    check(
        "no container",
        &resource_ref(json!({"resource": "limits.cpu"})),
        &[("R", "resourceFieldRef.containerName", "")],
    );
    check(
        "no resource",
        &resource_ref(json!({"containerName": "c"})),
        &[("R", "resourceFieldRef.resource", "")],
    );
    check(
        "unknown resource",
        &resource_ref(json!({"containerName": "c", "resource": "limits.gpu"})),
        &[("N", "resourceFieldRef.resource", "")],
    );
    check(
        "cpu divisor",
        &resource_ref(json!({"containerName": "c", "resource": "limits.cpu", "divisor": "2"})),
        &[(
            "I",
            "resourceFieldRef.divisor",
            "only divisor's values 1m and 1 are supported with the cpu resource",
        )],
    );
    check(
        "memory divisor",
        &resource_ref(
            json!({"containerName": "c", "resource": "requests.memory", "divisor": "1m"}),
        ),
        &[(
            "I",
            "resourceFieldRef.divisor",
            "supported with the memory resource",
        )],
    );
    check(
        "memory divisor ok",
        &resource_ref(
            json!({"containerName": "c", "resource": "requests.memory", "divisor": "1Mi"}),
        ),
        &[],
    );
}

#[test]
fn projected() {
    let projected = |body: Value| source("projected-volume", "projected", body);
    let one = |key: &str, projection: Value| projected(json!({"sources": [{key: projection}]}));
    let token = |extra: Value| {
        let mut token =
            json!({"audience": "foo-audience", "expirationSeconds": 6000, "path": "foo-path"});
        for (key, value) in extra.as_object().unwrap() {
            token[key] = value.clone();
        }
        one("serviceAccountToken", token)
    };
    let certificate = |extra: Value| {
        let mut body = json!({"signerName": "example.com/foo", "keyType": "ED25519", "credentialBundlePath": "credbundle.pem"});
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        one("podCertificate", body)
    };
    let big = 2_147_483_648_i64;
    check(
        "Projected more than one projection in a source",
        &projected(
            json!({"sources": [{"secret": {"name": "foo"}}, {"secret": {"name": "foo"}, "downwardAPI": {}}]}),
        ),
        &[(
            "F",
            "projected.sources[1]",
            "may not specify more than 1 volume type per source",
        )],
    );
    check(
        "Projected more than one projection in a source, unnamed",
        &projected(json!({"sources": [{"secret": {}}, {"secret": {}, "downwardAPI": {}}]})),
        &[
            ("R", "projected.sources[0].secret.name", ""),
            ("R", "projected.sources[1].secret.name", ""),
            ("F", "projected.sources[1]", ""),
        ],
    );
    let secret = |extra: (&str, Value)| {
        let mut body = json!({"sources": [{"secret": {"name": "foo"}}]});
        body[extra.0] = extra.1;
        projected(body)
    };
    check(
        "Projected valid defaultMode",
        &secret(("defaultMode", 0o644.into())),
        &[],
    );
    check(
        "Projected invalid positive defaultMode",
        &secret(("defaultMode", 0o1000.into())),
        &[("I", "projected.defaultMode", "")],
    );
    check(
        "Projected invalid negative defaultMode",
        &secret(("defaultMode", (-1).into())),
        &[("I", "projected.defaultMode", "")],
    );
    check(
        "Projected valid defaultUser",
        &secret(("defaultUser", 1001.into())),
        &[],
    );
    check(
        "Projected invalid positive defaultUser",
        &secret(("defaultUser", big.into())),
        &[("I", "projected.defaultUser", "")],
    );
    check(
        "Projected invalid negative defaultUser",
        &secret(("defaultUser", (-1).into())),
        &[("I", "projected.defaultUser", "")],
    );
    check(
        "Projected ServiceAccountToken valid user",
        &token(json!({"user": 1001})),
        &[],
    );
    check(
        "Projected ServiceAccountToken invalid positive user",
        &token(json!({"user": big})),
        &[("I", "projected.sources[0].serviceAccountToken.user", "")],
    );
    check(
        "Projected ServiceAccountToken invalid negative user",
        &token(json!({"user": -1})),
        &[("I", "projected.sources[0].serviceAccountToken.user", "")],
    );
    check(
        "token without expiry",
        &one("serviceAccountToken", json!({"path": "p"})),
        &[("R", "serviceAccountToken.expirationSeconds", "")],
    );
    check(
        "token too short lived",
        &token(json!({"expirationSeconds": 599})),
        &[(
            "I",
            "serviceAccountToken.expirationSeconds",
            "may not specify a duration less than 10 minutes",
        )],
    );
    check(
        "token too long lived",
        &token(json!({"expirationSeconds": (1_i64 << 32) + 1})),
        &[(
            "I",
            "serviceAccountToken.expirationSeconds",
            "may not specify a duration larger than 2^32 seconds",
        )],
    );
    check(
        "token without path",
        &token(json!({"path": ""})),
        &[("R", "projected.path", "")],
    );
    check(
        "token outside the volume",
        &token(json!({"path": "../token"})),
        &[("I", "projected.path", "must not contain '..'")],
    );
    let tolerant = Options {
        allow_non_local_projected_token_path: true,
        ..Options::default()
    };
    check_with(
        "token outside the volume, tolerated",
        &token(json!({"path": "../token"})),
        &tolerant,
        &[],
    );
    let bundle = |body: Value| one("clusterTrustBundle", body);
    check(
        "Projected ClusterTrustBundle valid user",
        &bundle(json!({"path": "foo-path", "name": "foo", "user": 1001})),
        &[],
    );
    check(
        "Projected ClusterTrustBundle invalid positive user",
        &bundle(json!({"path": "foo-path", "name": "foo", "user": big})),
        &[("I", "projected.sources[0].clusterTrustBundle.user", "")],
    );
    check(
        "Projected ClusterTrustBundle invalid negative user",
        &bundle(json!({"path": "foo-path", "name": "foo", "user": -1})),
        &[("I", "projected.sources[0].clusterTrustBundle.user", "")],
    );
    check(
        "bundle by name and signer",
        &bundle(json!({"path": "p", "name": "foo", "signerName": "example.com/foo"})),
        &[(
            "I",
            "clusterTrustBundle",
            "only one of name and signerName may be used",
        )],
    );
    check(
        "bundle by neither",
        &bundle(json!({"path": "p"})),
        &[(
            "R",
            "clusterTrustBundle",
            "either name or signerName must be specified",
        )],
    );
    check(
        "bundle by signer with selector",
        &bundle(
            json!({"path": "p", "signerName": "example.com/foo", "labelSelector": {"matchLabels": {"a": "b"}}}),
        ),
        &[],
    );
    check(
        "bundle by name with selector",
        &bundle(json!({"path": "p", "name": "foo", "labelSelector": {}})),
        &[(
            "I",
            "clusterTrustBundle.labelSelector",
            "labelSelector must be unset if name is specified",
        )],
    );
    check(
        "bundle with a misnamed signer bundle",
        &bundle(json!({"path": "p", "name": "example.com:foo:Bar"})),
        &[(
            "I",
            "clusterTrustBundle.name",
            "not a valid clustertrustbundlename",
        )],
    );
    check(
        "bundle without path",
        &bundle(json!({"name": "foo"})),
        &[("R", "clusterTrustBundle.path", "")],
    );
    check(
        "Projected PodCertificate valid user",
        &certificate(json!({"user": 1001})),
        &[],
    );
    check(
        "Projected PodCertificate invalid positive user",
        &certificate(json!({"user": big})),
        &[("I", "projected.sources[0].podCertificate.user", "")],
    );
    check(
        "Projected PodCertificate invalid negative user",
        &certificate(json!({"user": -1})),
        &[("I", "projected.sources[0].podCertificate.user", "")],
    );
    check(
        "certificate key type",
        &certificate(json!({"keyType": "RSA1024"})),
        &[("N", "podCertificate.keyType", "\"ED25519\"")],
    );
    check(
        "certificate ML-DSA key not tolerated",
        &certificate(json!({"keyType": "MLDSA65"})),
        &[("N", "podCertificate.keyType", "")],
    );
    let mldsa = Options {
        allow_mldsa_pod_certificate_key_types: true,
        ..Options::default()
    };
    check_with(
        "certificate ML-DSA key",
        &certificate(json!({"keyType": "MLDSA65"})),
        &mldsa,
        &[],
    );
    check(
        "certificate lifetime too short",
        &certificate(json!({"maxExpirationSeconds": 3599})),
        &[(
            "I",
            "podCertificate.maxExpirationSeconds",
            "must be >= 3600",
        )],
    );
    check(
        "certificate lifetime too long",
        &certificate(json!({"maxExpirationSeconds": 7_862_401})),
        &[(
            "I",
            "podCertificate.maxExpirationSeconds",
            "must be <= 7862400",
        )],
    );
    check(
        "certificate lifetime too long for a kubernetes.io signer",
        &certificate(json!({"signerName": "kubernetes.io/foo", "maxExpirationSeconds": 86_401})),
        &[(
            "I",
            "podCertificate.maxExpirationSeconds",
            "must be <= 86400",
        )],
    );
    check(
        "certificate without paths",
        &certificate(json!({"credentialBundlePath": ""})),
        &[(
            "R",
            "podCertificate",
            "specify at least one of credentialBundlePath, keyPath, and certificateChainPath",
        )],
    );
    check(
        "certificate with the same path twice",
        &certificate(json!({"keyPath": "credbundle.pem"})),
        &[("I", "projected", "conflicting duplicate paths")],
    );
    check(
        "certificate annotations",
        &certificate(json!({"userAnnotations": {"plain": "x", "acme.io/ok": "y"}})),
        &[(
            "I",
            "podCertificate.userAnnotations",
            "must be a domain-prefixed key",
        )],
    );
    check(
        "duplicate paths across sources",
        &projected(json!({"sources": [
            {"secret": {"name": "a", "items": [{"key": "k", "path": "same"}]}},
            {"configMap": {"name": "b", "items": [{"key": "k", "path": "same"}]}}]})),
        &[("I", "projected", "conflicting duplicate paths")],
    );
}

#[test]
fn image_and_ephemeral() {
    let image = |name: &str, reference: &str, policy: &str| {
        source(
            name,
            "image",
            json!({"reference": reference, "pullPolicy": policy}),
        )
    };
    check(
        "valid image volume on pod",
        &image("image-volume", "quay.io/my/artifact:v1", "IfNotPresent"),
        &[],
    );
    check(
        "image volume with empty name",
        &image("", "quay.io/my/artifact:v1", "IfNotPresent"),
        &[("R", "name", "")],
    );
    check(
        "image volume with empty reference on pod",
        &image("image-volume", "", "IfNotPresent"),
        &[("R", "image.reference", "")],
    );
    let tolerant = Options {
        allow_empty_image_volume_reference: true,
        ..Options::default()
    };
    check_with(
        "image volume with empty reference allowed for ratcheting",
        &image("image-volume", "", "IfNotPresent"),
        &tolerant,
        &[],
    );
    check(
        "image volume with wrong pullPolicy",
        &image("image-volume", "quay.io/my/artifact:v1", "wrong"),
        &[("N", "image.pullPolicy", "")],
    );
    check(
        "image volume without pullPolicy",
        &image("image-volume", "quay.io/my/artifact:v1", ""),
        &[("R", "image.pullPolicy", "")],
    );

    let claim =
        json!({"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}});
    check(
        "ephemeral",
        &source(
            "e",
            "ephemeral",
            json!({"volumeClaimTemplate": {"spec": claim}}),
        ),
        &[],
    );
    check(
        "ephemeral without template",
        &source("e", "ephemeral", json!({})),
        &[("R", "ephemeral.volumeClaimTemplate", "")],
    );
    check(
        "ephemeral with a named template and a bad spec",
        &source(
            "e",
            "ephemeral",
            json!({"volumeClaimTemplate": {
            "metadata": {"name": "n", "labels": {"a": "b"}, "finalizers": ["x"]},
            "spec": {"accessModes": ["ReadWriteOnce"]}}}),
        ),
        &[
            ("F", "volumeClaimTemplate.metadata.name", "cannot be set"),
            (
                "F",
                "volumeClaimTemplate.metadata.finalizers",
                "cannot be set",
            ),
            ("R", "volumeClaimTemplate.spec.resources[storage]", ""),
        ],
    );
}

#[test]
fn pod_context() {
    let claim =
        json!({"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}});
    let volumes = [
        json!({"name": "data", "ephemeral": {"volumeClaimTemplate": {"spec": claim}}}),
        json!({"name": "other", "persistentVolumeClaim": {"claimName": "pod-data"}}),
        json!({"name": "other", "emptyDir": {}}),
    ];
    let meta = json!({"name": "pod"});
    let (valid, errors) = validate(
        &volumes,
        Some(&meta),
        &Path::new("volumes"),
        &Options::default(),
    );
    let shown: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        [
            "volumes[1].persistentVolumeClaim.claimName: Invalid value: \"pod-data\": must not \
             reference a PVC that gets created for an ephemeral volume",
            "volumes[2].name: Duplicate value: \"other\"",
        ]
    );
    assert_eq!(valid.keys().copied().collect::<Vec<_>>(), ["data", "other"]);

    let long = json!({"name": "p".repeat(250)});
    let (_, errors) = validate(
        &volumes[..1],
        Some(&long),
        &Path::new("volumes"),
        &Options::default(),
    );
    assert_eq!(errors.len(), 1);
    assert!(
        errors.0[0]
            .to_string()
            .starts_with("volumes[0].name: Invalid value: \"data\": PVC name \"")
    );
}

#[test]
fn option_probes() {
    let spec = |volumes: Value| json!({"volumes": volumes});
    let token = |path: &str| {
        spec(
            json!([{"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": path}}]}}]),
        )
    };
    assert!(!has_non_local_projected_token_path(&token("token")));
    assert!(has_non_local_projected_token_path(&token("../token")));
    assert!(has_non_local_projected_token_path(&token("/token")));
    let certificate = |key: &str| json!([{"name": "c", "projected": {"sources": [{"podCertificate": {"keyType": key}}]}}]);
    assert!(has_mldsa_pod_certificate_projection(
        certificate("MLDSA44").as_array().unwrap()
    ));
    assert!(!has_mldsa_pod_certificate_projection(
        certificate("ED25519").as_array().unwrap()
    ));
    assert!(has_empty_image_volume_reference(&spec(
        json!([{"name": "i", "image": {}}])
    )));
    assert!(!has_empty_image_volume_reference(&spec(
        json!([{"name": "i", "image": {"reference": "a"}}])
    )));
    assert!(!has_empty_image_volume_reference(&json!({})));
}

#[test]
fn defaults() {
    let defaulted = |mut volume: Value| {
        set_defaults(&mut volume);
        volume
    };
    assert_eq!(
        defaulted(json!({"name": "v"})),
        json!({"name": "v", "emptyDir": {}})
    );
    for (reference, policy) in [
        ("image", "Always"),
        ("image:latest", "Always"),
        ("registry:5000/image", "Always"),
        ("image:v1", "IfNotPresent"),
        ("image@sha256:abc", "IfNotPresent"),
        ("", "IfNotPresent"),
    ] {
        let volume = defaulted(json!({"name": "v", "image": {"reference": reference}}));
        assert_eq!(volume["image"]["pullPolicy"], policy, "{reference}");
    }
    assert_eq!(
        defaulted(json!({"name": "v", "image": {"reference": "a", "pullPolicy": "Never"}}))["image"]
            ["pullPolicy"],
        "Never"
    );
    for key in ["secret", "configMap", "downwardAPI", "projected"] {
        assert_eq!(
            defaulted(json!({"name": "v", key: {}}))[key]["defaultMode"],
            420,
            "{key}"
        );
        assert_eq!(
            defaulted(json!({"name": "v", key: {"defaultMode": 256}}))[key]["defaultMode"],
            256
        );
    }
    assert_eq!(
        defaulted(json!({"name": "v", "hostPath": {"path": "/"}}))["hostPath"]["type"],
        ""
    );
    assert_eq!(
        defaulted(json!({"name": "v", "iscsi": {}}))["iscsi"]["iscsiInterface"],
        "default"
    );
    assert_eq!(
        defaulted(json!({"name": "v", "rbd": {}}))["rbd"],
        json!({"pool": "rbd", "user": "admin", "keyring": "/etc/ceph/keyring"})
    );
    assert_eq!(
        defaulted(json!({"name": "v", "azureDisk": {}}))["azureDisk"],
        json!({"cachingMode": "ReadWrite", "fsType": "ext4", "readOnly": false, "kind": "Shared"})
    );
    assert_eq!(
        defaulted(json!({"name": "v", "scaleIO": {}}))["scaleIO"],
        json!({"storageMode": "ThinProvisioned", "fsType": "xfs"})
    );
    assert_eq!(
        defaulted(
            json!({"name": "v", "downwardAPI": {"items": [{"fieldRef": {"fieldPath": "metadata.name"}}, {"resourceFieldRef": {}}]}})
        )["downwardAPI"]["items"],
        json!([{"fieldRef": {"fieldPath": "metadata.name", "apiVersion": "v1"}}, {"resourceFieldRef": {}}])
    );
    assert_eq!(
        defaulted(json!({"name": "v", "projected": {"sources": [
            {"serviceAccountToken": {"path": "t"}},
            {"downwardAPI": {"items": [{"fieldRef": {"fieldPath": "metadata.name"}}]}}]}}))["projected"]
            ["sources"],
        json!([
            {"serviceAccountToken": {"path": "t", "expirationSeconds": 3600}},
            {"downwardAPI": {"items": [{"fieldRef": {"fieldPath": "metadata.name", "apiVersion": "v1"}}]}}])
    );
    assert_eq!(
        defaulted(json!({"name": "v", "ephemeral": {"volumeClaimTemplate": {"spec": {}}}}))["ephemeral"]
            ["volumeClaimTemplate"]["spec"]["volumeMode"],
        "Filesystem"
    );
}
