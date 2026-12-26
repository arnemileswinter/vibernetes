//! The `Table` and `PartialObjectMetadata` representations of objects.

use std::cmp::Reverse;

use bytes::Bytes;
use serde_json::{Map, Value, json};
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::registry::ResourceInfo;
use crate::registry::strategy::{AGE_COLUMN, Column, NAME_COLUMN, human_duration, time_since};

/// How much of each object a table row carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IncludeObject {
    None,
    Metadata,
    Object,
}

impl IncludeObject {
    pub fn parse(value: Option<&str>) -> Result<Self, Status> {
        match value {
            None | Some("" | "Metadata") => Ok(Self::Metadata),
            Some("None") => Ok(Self::None),
            Some("Object") => Ok(Self::Object),
            Some(other) => Err(Status::bad_request(format!(
                "includeObject: Unsupported value: {other:?}: supported values: \"None\", \
                 \"Metadata\", \"Object\""
            ))),
        }
    }
}

/// The `metadata` of a list-shaped response.
#[derive(Debug, Clone, Default)]
pub(super) struct ListMeta {
    pub resource_version: String,
    pub continue_token: Option<String>,
    pub remaining: Option<u64>,
    /// The shard selector the list was made with.
    pub shard: Option<String>,
}

impl ListMeta {
    pub fn to_value(&self) -> Value {
        let mut meta = Map::new();
        meta.insert(
            "resourceVersion".to_owned(),
            self.resource_version.as_str().into(),
        );
        if let Some(token) = &self.continue_token {
            meta.insert("continue".to_owned(), token.as_str().into());
        }
        if let Some(remaining) = self.remaining {
            meta.insert("remainingItemCount".to_owned(), remaining.into());
        }
        if let Some(selector) = &self.shard {
            meta.insert("shardInfo".to_owned(), json!({"selector": selector}));
        }
        meta.into()
    }
}

fn parse(bytes: &[u8]) -> Result<Value, Status> {
    serde_json::from_slice(bytes).map_err(|e| Status::internal_error(format!("stored object: {e}")))
}

/// The version transformed responses are written in.
pub(super) const META_API_VERSION: &str = "meta.k8s.io/v1";

fn partial(object: &Value) -> Value {
    json!({
        "kind": "PartialObjectMetadata",
        "apiVersion": META_API_VERSION,
        "metadata": object.get("metadata").cloned().unwrap_or_else(|| json!({})),
    })
}

/// One object as `PartialObjectMetadata`.
pub(super) fn metadata(bytes: &[u8]) -> Result<Value, Status> {
    Ok(partial(&parse(bytes)?))
}

/// Objects as a `PartialObjectMetadataList`.
pub(super) fn metadata_list(items: &[Bytes], meta: &ListMeta) -> Result<Value, Status> {
    let items = items
        .iter()
        .map(|bytes| metadata(bytes))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "kind": "PartialObjectMetadataList",
        "apiVersion": META_API_VERSION,
        "metadata": meta.to_value(),
        "items": items,
    }))
}

/// The columns of a `Scale` and its cells. The name and the age are described as those of
/// the resource are, which differ between custom and built-in resources.
fn scale_columns(scale: &Value, custom: bool, now: Time) -> ([Column; 4], Value) {
    let (desired, available, age) = if custom {
        (
            "Number of desired replicas",
            "Number of actual replicas",
            "date",
        )
    } else {
        (
            "replicas is the desired number of instances for the scaled object.",
            "replicas is the actual number of observed instances of the scaled object.",
            AGE_COLUMN.kind,
        )
    };
    let columns = [
        NAME_COLUMN,
        Column::new("Desired", "integer", desired),
        Column::new("Available", "integer", available),
        Column {
            kind: age,
            ..AGE_COLUMN
        },
    ];
    // A custom resource shows no value where the object has none.
    let replicas = |path: &str| match scale.pointer(path) {
        None if !custom => Value::from(0),
        found => found.cloned().unwrap_or_default(),
    };
    let created = scale.pointer("/metadata/creationTimestamp");
    let age = match created.and_then(Value::as_str) {
        Some(created) => created.parse::<Time>().map_or_else(
            |_| "<invalid>".to_owned(),
            |created| human_duration(now.unix() - created.unix()),
        ),
        None => "<unknown>".to_owned(),
    };
    let cells = json!([
        scale.pointer("/metadata/name"),
        replicas("/spec/replicas"),
        replicas("/status/replicas"),
        age,
    ]);
    (columns, cells)
}

/// The `Table` of the `Scale` of an object of the resource.
fn scale_table(
    info: &ResourceInfo,
    scale: Value,
    meta: &Value,
    include: IncludeObject,
    now: Time,
) -> Value {
    let custom = info.strategy.custom_columns().is_some();
    let (columns, cells) = scale_columns(&scale, custom, now);
    let columns: Vec<Value> = columns.iter().map(definition).collect();
    let mut table = envelope(&columns, meta);
    table["rows"] = vec![with_object(cells, scale, include)].into();
    table
}

/// One object, or its `Scale`, as a `Table`.
pub(super) fn object_table(
    info: &ResourceInfo,
    bytes: &[u8],
    meta: &Value,
    include: IncludeObject,
    now: Time,
) -> Result<Value, Status> {
    let object = parse(bytes)?;
    if object["kind"] == "Scale" && object["apiVersion"] == "autoscaling/v1" {
        return Ok(scale_table(info, object, meta, include, now));
    }
    let mut table = head(info, meta);
    table["rows"] = vec![object_row(info, object, include, now)].into();
    Ok(table)
}

/// The objects of a list as a `Table` with the columns of the resource.
pub(super) fn table(
    info: &ResourceInfo,
    items: &[Bytes],
    meta: &Value,
    include: IncludeObject,
    now: Time,
) -> Result<Value, Status> {
    let mut rows = Vec::with_capacity(items.len());
    let mut default = None;
    for (index, bytes) in items.iter().enumerate() {
        let object = parse(bytes)?;
        if info.strategy.is_default(&object) {
            let meta = |key| {
                object["metadata"][key]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            };
            let marked = (meta("creationTimestamp"), Reverse(meta("name")), index);
            default = default.max(Some(marked));
        }
        rows.push(object_row(info, object, include, now));
    }
    if let Some((_, Reverse(name), index)) = default {
        rows[index]["cells"][0] = format!("{name} (default)").into();
    }
    let mut table = head(info, meta);
    table["rows"] = rows.into();
    Ok(table)
}

fn definition(column: &Column) -> Value {
    json!({
        "name": column.name,
        "type": column.kind,
        "format": column.format,
        "description": column.description,
        "priority": column.priority,
    })
}

fn envelope(definitions: &[Value], meta: &Value) -> Value {
    json!({
        "kind": "Table",
        "apiVersion": META_API_VERSION,
        "metadata": meta,
        "columnDefinitions": definitions,
    })
}

/// A `Table` of the resource without its rows: the columns are those of its strategy,
/// or data of its definition.
pub(super) fn head(info: &ResourceInfo, meta: &Value) -> Value {
    let definitions: Vec<Value> = match info.strategy.custom_columns() {
        Some(columns) => columns
            .iter()
            .map(|column| {
                json!({
                    "name": column.name,
                    "type": column.kind,
                    "format": column.format,
                    "description": column.description,
                    "priority": column.priority,
                })
            })
            .collect(),
        None => info.strategy.columns().iter().map(definition).collect(),
    };
    envelope(&definitions, meta)
}

/// A row with as much of its object as was asked for.
fn with_object(cells: Value, object: Value, include: IncludeObject) -> Value {
    let mut row = json!({});
    row["cells"] = cells;
    match include {
        IncludeObject::None => {}
        IncludeObject::Metadata => row["object"] = partial(&object),
        IncludeObject::Object => row["object"] = object,
    }
    row
}

/// The row of one object in the resource's `Table`.
pub(super) fn row(
    info: &ResourceInfo,
    bytes: &[u8],
    include: IncludeObject,
    now: Time,
) -> Result<Value, Status> {
    Ok(object_row(info, parse(bytes)?, include, now))
}

fn object_row(info: &ResourceInfo, object: Value, include: IncludeObject, now: Time) -> Value {
    let name = || {
        object
            .pointer("/metadata/name")
            .cloned()
            .unwrap_or_default()
    };
    let mut own = info.strategy.cells(&object).into_iter();
    let cells: Vec<Value> = if info.strategy.custom_columns().is_some() {
        std::iter::once(name()).chain(own).collect()
    } else {
        info.strategy
            .columns()
            .iter()
            .map(|column| match column.name {
                "Name" => name(),
                "Age" => time_since(object.pointer("/metadata/creationTimestamp"), now).into(),
                _ => own.next().unwrap_or_default(),
            })
            .collect()
    };
    with_object(cells.into(), object, include)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::*;
    use crate::registry::Catalog;

    #[test]
    fn a_scale_has_columns_of_its_own() {
        let now = "2001-01-02T00:00:00Z".parse().unwrap();
        let mut scale = json!({
            "kind": "Scale",
            "apiVersion": "autoscaling/v1",
            "metadata": {"name": "g", "creationTimestamp": "2001-01-01T21:00:00Z"},
            "spec": {"replicas": 3},
            "status": {"replicas": 2},
        });
        let (columns, cells) = scale_columns(&scale, false, now);
        let kinds = columns.map(|column| (column.name, column.kind));
        assert_eq!(
            kinds,
            [
                ("Name", "string"),
                ("Desired", "integer"),
                ("Available", "integer"),
                ("Age", "string"),
            ]
        );
        assert_eq!(cells, json!(["g", 3, 2, "3h"]));

        scale["spec"] = json!({});
        assert_eq!(
            scale_columns(&scale, false, now).1,
            json!(["g", 0, 2, "3h"])
        );
        let (columns, cells) = scale_columns(&scale, true, now);
        assert_eq!(columns[3].kind, "date");
        assert_eq!(cells, json!(["g", null, 2, "3h"]));
    }

    /// The columns of every resource that is listed, those of wide output with a star.
    const LISTED: &[(&str, &str)] = &[
        (
            "apiservices.apiregistration.k8s.io",
            "Name, Service, Available, Age",
        ),
        (
            "certificatesigningrequests.certificates.k8s.io",
            "Name, Age, SignerName, Requestor, RequestedDuration, Condition",
        ),
        (
            "clusterrolebindings.rbac.authorization.k8s.io",
            "Name, Role, Age, Users*, Groups*, ServiceAccounts*",
        ),
        ("clusterroles.rbac.authorization.k8s.io", "Name, Created At"),
        (
            "clustertrustbundles.certificates.k8s.io",
            "Name, SignerName",
        ),
        ("configmaps", "Name, Data, Age"),
        (
            "controllerrevisions.apps",
            "Name, Controller, Revision, Age",
        ),
        (
            "cronjobs.batch",
            "Name, Schedule, Timezone, Suspend, Active, Last Schedule, Age, Containers*, Images*, Selector*",
        ),
        (
            "csidrivers.storage.k8s.io",
            "Name, AttachRequired, PodInfoOnMount, StorageCapacity, TokenRequests, RequiresRepublish, Modes, Age",
        ),
        ("csinodes.storage.k8s.io", "Name, Drivers, Age"),
        ("csistoragecapacities.storage.k8s.io", "Name, Created At"),
        (
            "customresourcedefinitions.apiextensions.k8s.io",
            "Name, Scope, Versions, Created At, Group*, Kind*, ShortNames*, Established*",
        ),
        (
            "daemonsets.apps",
            "Name, Desired, Current, Ready, Up-to-date, Available, Node Selector, Age, Containers*, Images*, Selector*",
        ),
        (
            "deployments.apps",
            "Name, Ready, Up-to-date, Available, Age, Containers*, Images*, Selector*",
        ),
        ("deviceclasses.resource.k8s.io", "Name, Age"),
        (
            "devicetaintrules.resource.k8s.io",
            "Name, Key, Value, Effect, TimeAdded, Age",
        ),
        ("endpoints", "Name, Endpoints, Age"),
        (
            "endpointslices.discovery.k8s.io",
            "Name, AddressType, Ports, Endpoints, Age",
        ),
        (
            "events",
            "Last Seen, Type, Reason, Object, Subobject*, Source*, Message, First Seen*, Count*, Name*",
        ),
        (
            "events.events.k8s.io",
            "Last Seen, Type, Reason, Object, Subobject*, Source*, Message, First Seen*, Count*, Name*",
        ),
        (
            "flowschemas.flowcontrol.apiserver.k8s.io",
            "Name, PriorityLevel, MatchingPrecedence, DistinguisherMethod, Age, MissingPL",
        ),
        (
            "horizontalpodautoscalers.autoscaling",
            "Name, Reference, Targets, MinPods, MaxPods, Replicas, Age",
        ),
        (
            "ingressclasses.networking.k8s.io",
            "Name, Controller, Parameters, Age",
        ),
        (
            "ingresses.networking.k8s.io",
            "Name, Class, Hosts, Address, Ports, Age",
        ),
        ("ipaddresses.networking.k8s.io", "Name, ParentRef"),
        (
            "jobs.batch",
            "Name, Status, Completions, Duration, Age, Containers*, Images*, Selector*",
        ),
        ("leases.coordination.k8s.io", "Name, Holder, Age"),
        ("limitranges", "Name, Created At"),
        (
            "mutatingadmissionpolicies.admissionregistration.k8s.io",
            "Name, Mutations, ParamKind, Age",
        ),
        (
            "mutatingadmissionpolicybindings.admissionregistration.k8s.io",
            "Name, PolicyName, ParamRef, Age",
        ),
        (
            "mutatingwebhookconfigurations.admissionregistration.k8s.io",
            "Name, Webhooks, Age",
        ),
        ("namespaces", "Name, Status, Age"),
        (
            "networkpolicies.networking.k8s.io",
            "Name, Pod-Selector, Age",
        ),
        (
            "nodes",
            "Name, Status, Roles, Age, Version, Internal-IP*, External-IP*, OS-Image*, Kernel-Version*, Container-Runtime*",
        ),
        (
            "persistentvolumeclaims",
            "Name, Status, Volume, Capacity, Access Modes, StorageClass, VolumeAttributesClass, Age, VolumeMode*",
        ),
        (
            "persistentvolumes",
            "Name, Capacity, Access Modes, Reclaim Policy, Status, Claim, StorageClass, VolumeAttributesClass, Reason, Age, VolumeMode*",
        ),
        (
            "podcertificaterequests.certificates.k8s.io",
            "Name, PodName, ServiceAccountName, NodeName, SignerName, State, UnverifiedUserAnnotations",
        ),
        (
            "poddisruptionbudgets.policy",
            "Name, Min Available, Max Unavailable, Allowed Disruptions, Age",
        ),
        (
            "pods",
            "Name, Ready, Status, Restarts, Age, IP*, Node*, Nominated Node*, Readiness Gates*",
        ),
        ("podtemplates", "Name, Containers, Images, Pod Labels"),
        (
            "priorityclasses.scheduling.k8s.io",
            "Name, Value, Global-Default, Age, PreemptionPolicy",
        ),
        (
            "prioritylevelconfigurations.flowcontrol.apiserver.k8s.io",
            "Name, Type, NominalConcurrencyShares, Queues, HandSize, QueueLengthLimit, Age",
        ),
        (
            "replicasets.apps",
            "Name, Desired, Current, Ready, Age, Containers*, Images*, Selector*",
        ),
        (
            "replicationcontrollers",
            "Name, Desired, Current, Ready, Age, Containers*, Images*, Selector*",
        ),
        ("resourceclaims.resource.k8s.io", "Name, State, Age"),
        ("resourceclaimtemplates.resource.k8s.io", "Name, Age"),
        ("resourcequotas", "Name, Request, Limit, Age"),
        (
            "resourceslices.resource.k8s.io",
            "Name, Node, Driver, Pool, Age",
        ),
        (
            "rolebindings.rbac.authorization.k8s.io",
            "Name, Role, Age, Users*, Groups*, ServiceAccounts*",
        ),
        ("roles.rbac.authorization.k8s.io", "Name, Created At"),
        ("runtimeclasses.node.k8s.io", "Name, Handler, Age"),
        ("secrets", "Name, Type, Data, Age"),
        ("serviceaccounts", "Name, Age"),
        ("servicecidrs.networking.k8s.io", "Name, CIDRs, Age"),
        (
            "services",
            "Name, Type, Cluster-IP, External-IP, Port(s), Age, Selector*",
        ),
        (
            "statefulsets.apps",
            "Name, Ready, Age, Containers*, Images*",
        ),
        (
            "storageclasses.storage.k8s.io",
            "Name, Provisioner, ReclaimPolicy, VolumeBindingMode, AllowVolumeExpansion, Age",
        ),
        (
            "storageversionmigrations.storagemigration.k8s.io",
            "Name, Resource, Status",
        ),
        (
            "validatingadmissionpolicies.admissionregistration.k8s.io",
            "Name, Validations, ParamKind, Age",
        ),
        (
            "validatingadmissionpolicybindings.admissionregistration.k8s.io",
            "Name, PolicyName, ParamRef, Age",
        ),
        (
            "validatingwebhookconfigurations.admissionregistration.k8s.io",
            "Name, Webhooks, Age",
        ),
        (
            "volumeattachments.storage.k8s.io",
            "Name, Attacher, PV, Node, Attached, Age",
        ),
        (
            "volumeattributesclasses.storage.k8s.io",
            "Name, DriverName, Age",
        ),
    ];

    #[test]
    fn every_listed_resource_has_the_columns_of_upstream() {
        let mut expected: BTreeMap<_, _> = LISTED.iter().copied().collect();
        let catalog = Catalog::builtin();
        let listed: Vec<_> = catalog.iter().filter(|i| i.has_verb("list")).collect();
        for info in &listed {
            let resource = info.group_resource().to_string();
            let columns: Vec<_> = info
                .strategy
                .columns()
                .iter()
                .map(|column| match column.priority {
                    0 => column.name.to_owned(),
                    _ => format!("{}*", column.name),
                })
                .collect();
            let upstream = expected.get(&*resource).copied();
            assert_eq!(Some(&*columns.join(", ")), upstream, "{resource}");
        }
        for info in &listed {
            expected.remove(&*info.group_resource().to_string());
        }
        assert_eq!(expected, BTreeMap::new(), "not served");
    }

    fn info(resource: &str) -> Arc<ResourceInfo> {
        Catalog::builtin()
            .iter()
            .find(|info| info.group_resource().to_string() == resource)
            .unwrap()
    }

    const CREATED: &str = "2001-01-01T00:00:00Z";
    const NOW: &str = "2001-01-01T00:05:00Z";

    /// The cells of an object that is five minutes old.
    fn cells(resource: &str, mut object: Value) -> Value {
        object["metadata"]["name"] = "a".into();
        object["metadata"]["creationTimestamp"] = CREATED.into();
        let now = NOW.parse().unwrap();
        let row = object_row(&info(resource), object, IncludeObject::None, now);
        row["cells"].clone()
    }

    #[test]
    fn rows_read_like_those_of_upstream() {
        let accounts = json!({"secrets": [{}]});
        assert_eq!(cells("serviceaccounts", accounts), json!(["a", "5m"]));
        for resource in [
            "limitranges",
            "roles.rbac.authorization.k8s.io",
            "clusterroles.rbac.authorization.k8s.io",
            "csistoragecapacities.storage.k8s.io",
        ] {
            assert_eq!(cells(resource, json!({})), json!(["a", CREATED]));
        }
        let address = json!({"spec": {"parentRef": {
            "group": "mygroup",
            "resource": "myresource",
            "namespace": "mynamespace",
            "name": "myname",
        }}});
        assert_eq!(
            cells("ipaddresses.networking.k8s.io", address),
            json!(["a", "myresource.mygroup/mynamespace/myname"])
        );

        let definition = json!({
            "spec": {
                "group": "example.com",
                "scope": "Namespaced",
                "names": {"kind": "Gear", "shortNames": ["g", "gr"]},
                "versions": [
                    {"name": "v2", "served": true, "storage": true},
                    {"name": "v1", "served": true, "storage": false},
                    {"name": "v0", "served": false, "storage": false},
                ],
            },
            "status": {"conditions": [{"type": "Established", "status": "True"}]},
        });
        assert_eq!(
            cells("customresourcedefinitions.apiextensions.k8s.io", definition),
            json!([
                "a",
                "Namespaced",
                "v1,v2(storage)",
                CREATED,
                "example.com",
                "Gear",
                "g,gr",
                true
            ])
        );

        let request = "podcertificaterequests.certificates.k8s.io";
        let issued = json!({
            "spec": {
                "podName": "pod-1",
                "serviceAccountName": "sa-1",
                "nodeName": "node-1",
                "signerName": "foo.com/abc",
                "unverifiedUserAnnotations": {"test/foo": "abc", "test/domain": "bar"},
            },
            "status": {"conditions": [{"type": "Issued", "status": "True"}]},
        });
        let annotations = "test/domain=bar,test/foo=abc";
        assert_eq!(
            cells(request, issued),
            json!([
                "a",
                "pod-1",
                "sa-1",
                "node-1",
                "foo.com/abc",
                "Issued",
                annotations
            ])
        );
        assert_eq!(
            cells(request, json!({"spec": {"podName": "p"}})),
            json!(["a", "p", "", "", "", "Pending", "<none>"])
        );
    }

    #[test]
    fn rows_of_storage_read_like_those_of_upstream() {
        let drivers = json!({"spec": {"drivers": [{"name": "x"}, {"name": "y"}]}});
        assert_eq!(
            cells("csinodes.storage.k8s.io", drivers),
            json!(["a", 2, "5m"])
        );
        let class = json!({"driverName": "x"});
        assert_eq!(
            cells("volumeattributesclasses.storage.k8s.io", class),
            json!(["a", "x", "5m"])
        );

        let driver = "csidrivers.storage.k8s.io";
        assert_eq!(
            cells(driver, json!({"spec": {}})),
            json!(["a", true, false, false, "<unset>", false, "<none>", "5m"])
        );
        let full = json!({"spec": {
            "attachRequired": false,
            "podInfoOnMount": true,
            "storageCapacity": true,
            "tokenRequests": [{"audience": "x"}, {"audience": "y"}],
            "requiresRepublish": true,
            "volumeLifecycleModes": ["Persistent", "Ephemeral"],
        }});
        let modes = "Persistent,Ephemeral";
        assert_eq!(
            cells(driver, full),
            json!(["a", false, true, true, "x,y", true, modes, "5m"])
        );

        let attachment = "volumeattachments.storage.k8s.io";
        let source = json!({"persistentVolumeName": "pv"});
        let attached = json!({
            "spec": {"attacher": "x", "nodeName": "n", "source": source},
            "status": {"attached": true},
        });
        assert_eq!(
            cells(attachment, attached),
            json!(["a", "x", "pv", "n", true, "5m"])
        );
        let inline = json!({"spec": {"attacher": "x", "nodeName": "n", "source": {}}});
        assert_eq!(
            cells(attachment, inline),
            json!(["a", "x", "", "n", false, "5m"])
        );
    }

    #[test]
    fn rows_of_devices_read_like_those_of_upstream() {
        let claim = |object| cells("resourceclaims.resource.k8s.io", object)[1].clone();
        let deleted = json!({"deletionTimestamp": CREATED});
        assert_eq!(claim(json!({"spec": {}})), "pending");
        assert_eq!(claim(json!({"metadata": deleted})), "deleted");
        assert_eq!(claim(json!({"status": {"allocation": {}}})), "allocated");
        let reserved = json!({"allocation": {}, "reservedFor": [{}]});
        assert_eq!(claim(json!({"status": reserved})), "allocated,reserved");
        assert_eq!(
            claim(json!({"metadata": deleted, "status": reserved})),
            "deleted,allocated,reserved"
        );

        let slice = "resourceslices.resource.k8s.io";
        let of_node = json!({"spec": {"nodeName": "n", "driver": "x", "pool": {"name": "p"}}});
        assert_eq!(cells(slice, of_node), json!(["a", "n", "x", "p", "5m"]));
        let of_all = json!({"spec": {"allNodes": true, "driver": "x", "pool": {"name": "p"}}});
        assert_eq!(cells(slice, of_all), json!(["a", "", "x", "p", "5m"]));

        let rule = "devicetaintrules.resource.k8s.io";
        let taint = json!({"key": "k", "value": "v", "effect": "NoExecute"});
        assert_eq!(
            cells(rule, json!({"spec": {"taint": taint}})),
            json!(["a", "k", "v", "NoExecute", "", "5m"])
        );
        let added = &cells(rule, json!({"spec": {"taint": {"timeAdded": CREATED}}}))[4];
        assert!(added.as_str().unwrap().contains('y'), "{added}");
    }

    #[test]
    fn a_storage_class_shows_what_holds_where_it_says_nothing() {
        let nfs = "kubernetes.io/nfs";
        let class = |mut object: Value| {
            object["provisioner"] = nfs.into();
            cells("storageclasses.storage.k8s.io", object)
        };
        let (retain, wait) = ("Retain", "WaitForFirstConsumer");
        assert_eq!(
            class(json!({})),
            json!(["a", nfs, "Delete", "Immediate", false, "5m"])
        );
        assert_eq!(
            class(json!({"reclaimPolicy": retain, "volumeBindingMode": "Immediate"})),
            json!(["a", nfs, retain, "Immediate", false, "5m"])
        );
        let expandable = json!({
            "reclaimPolicy": retain,
            "volumeBindingMode": wait,
            "allowVolumeExpansion": true,
        });
        assert_eq!(
            class(expandable),
            json!(["a", nfs, retain, wait, true, "5m"])
        );
    }

    #[test]
    fn a_list_shows_the_storage_class_that_is_the_default() {
        let earlier = "2000-12-31T23:00:00Z";
        let info = info("storageclasses.storage.k8s.io");
        let now = CREATED.parse().unwrap();
        let class = |(name, created, default): (&str, &str, bool)| {
            let annotations = json!({
                "storageclass.kubernetes.io/is-default-class": default.to_string(),
            });
            let metadata =
                json!({"name": name, "creationTimestamp": created, "annotations": annotations});
            Bytes::from(json!({"metadata": metadata}).to_string())
        };
        let names = |table: &Value| {
            let rows = table["rows"].as_array().unwrap().iter();
            rows.map(|row| row["cells"][0].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        for (classes, expected) in [
            (
                vec![("standard", CREATED, true)],
                vec!["standard (default)"],
            ),
            (
                vec![("standard", CREATED, true), ("fast", earlier, false)],
                vec!["standard (default)", "fast"],
            ),
            (
                vec![("standard", earlier, true), ("fast", CREATED, true)],
                vec!["standard", "fast (default)"],
            ),
            (
                vec![("zeta", CREATED, true), ("alpha", CREATED, true)],
                vec!["zeta", "alpha (default)"],
            ),
            (vec![("standard", CREATED, false)], vec!["standard"]),
        ] {
            let items: Vec<Bytes> = classes.into_iter().map(class).collect();
            let listed = table(&info, &items, &json!({}), IncludeObject::None, now).unwrap();
            assert_eq!(names(&listed), expected);
        }
        let one = class(("standard", CREATED, true));
        let shown = object_table(&info, &one, &json!({}), IncludeObject::None, now).unwrap();
        assert_eq!(names(&shown), ["standard"]);
    }

    #[test]
    fn events_keep_the_order_of_the_list() {
        let events = [
            ("Item 1", "2014-01-15T00:00:00Z"),
            ("Item 2", "1987-06-17T00:00:00Z"),
            ("Item 3", "2002-12-25T00:00:00Z"),
        ];
        let items = events.map(|(message, at)| {
            let event = json!({"message": message, "firstTimestamp": at, "lastTimestamp": at});
            Bytes::from(event.to_string())
        });
        let now = "2014-01-15T00:00:00Z".parse().unwrap();
        let listed = table(
            &info("events"),
            &items,
            &json!({}),
            IncludeObject::None,
            now,
        )
        .unwrap();
        for (row, (message, _)) in events.into_iter().enumerate() {
            assert_eq!(listed["rows"][row]["cells"][6], message);
        }
    }

    #[test]
    fn durations_read_like_kubectl() {
        let cases = [
            (-5, "<invalid>"),
            (0, "0s"),
            (119, "119s"),
            (120, "2m"),
            (125, "2m5s"),
            (600, "10m"),
            (3 * 3600 + 60, "3h1m"),
            (8 * 3600 + 60, "8h"),
            (48 * 3600, "2d"),
            (50 * 3600, "2d2h"),
            (9 * 86400, "9d"),
            (800 * 86400, "2y70d"),
            (9 * 365 * 86400, "9y"),
        ];
        for (seconds, expected) in cases {
            assert_eq!(human_duration(seconds), expected);
        }
    }
}
