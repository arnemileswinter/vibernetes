//! The built-in tables and the registry of kinds and resources over them.

use std::borrow::Cow;
use std::sync::OnceLock;

use super::table::{self, Tables, VERBS};
use super::{NONE, Schema};

mod generated {
    use super::super::table::{
        Extra, Field, Group, GroupVersion, Kind, KindEntry, ListType, Node, ProtoType, Resource,
        Span, Str, Union,
    };

    include!(concat!(env!("OUT_DIR"), "/builtin.rs"));
}

static BUILTIN: Tables = Tables {
    strs: Cow::Borrowed(generated::STRS),
    nodes: Cow::Borrowed(&generated::NODES),
    fields: Cow::Borrowed(&generated::FIELDS),
    extras: Cow::Borrowed(&generated::EXTRAS),
    lists: Cow::Borrowed(&generated::LISTS),
    subs: Cow::Borrowed(&generated::SUBS),
    unions: Cow::Borrowed(&generated::UNIONS),
    kinds: Cow::Borrowed(&generated::KINDS),
    groups: Cow::Borrowed(&generated::GROUPS),
    versions: Cow::Borrowed(&generated::VERSIONS),
    resources: Cow::Borrowed(&generated::RESOURCES),
    proto_order: OnceLock::new(),
};

impl Tables {
    /// The tables of every type in the Kubernetes v1.38 API.
    #[must_use]
    pub fn builtin() -> &'static Self {
        &BUILTIN
    }

    /// The schema of a kind, including kinds that only occur in request and
    /// response bodies (`Status`, `DeleteOptions`, list kinds, ...). The
    /// core group is `""`.
    #[must_use]
    pub fn kind(&self, group: &str, version: &str, kind: &str) -> Option<Schema<'_>> {
        let key = |e: &table::KindEntry| (self.str(e.group), self.str(e.version), self.str(e.kind));
        let at = self
            .kinds
            .binary_search_by(|e| key(e).cmp(&(group, version, kind)))
            .ok()?;
        Some(Schema {
            t: self,
            id: self.kinds[at].node,
        })
    }

    /// Every kind that resolves to a schema, as (group, version, kind),
    /// sorted.
    pub fn kinds(&self) -> impl ExactSizeIterator<Item = (&str, &str, &str)> {
        self.kinds
            .iter()
            .map(|e| (self.str(e.group), self.str(e.version), self.str(e.kind)))
    }

    /// API groups in discovery order, the core group `""` first.
    pub fn groups(&self) -> impl ExactSizeIterator<Item = Group<'_>> {
        self.groups.iter().map(move |g| Group { t: self, g })
    }

    #[must_use]
    pub fn group(&self, name: &str) -> Option<Group<'_>> {
        self.groups().find(|g| g.name() == name)
    }

    /// A resource (`pods`) or subresource (`pods/status`) of a group version.
    #[must_use]
    pub fn resource(&self, group: &str, version: &str, name: &str) -> Option<Resource<'_>> {
        self.group(group)?.version(version)?.resource(name)
    }
}

/// An API group.
#[derive(Clone, Copy)]
pub struct Group<'a> {
    t: &'a Tables,
    g: &'a table::Group,
}

impl<'a> Group<'a> {
    /// The group name; `""` for the core group.
    #[must_use]
    pub fn name(self) -> &'a str {
        self.t.str(self.g.name)
    }

    /// Versions in discovery order.
    pub fn versions(self) -> impl ExactSizeIterator<Item = GroupVersion<'a>> {
        self.t.versions[self.g.versions.range()]
            .iter()
            .map(move |v| GroupVersion { t: self.t, v })
    }

    #[must_use]
    pub fn version(self, version: &str) -> Option<GroupVersion<'a>> {
        self.versions().find(|v| v.version() == version)
    }

    #[must_use]
    pub fn preferred_version(self) -> GroupVersion<'a> {
        let at = (self.g.versions.start + self.g.preferred) as usize;
        GroupVersion {
            t: self.t,
            v: &self.t.versions[at],
        }
    }
}

/// One version of an API group.
#[derive(Clone, Copy)]
pub struct GroupVersion<'a> {
    t: &'a Tables,
    v: &'a table::GroupVersion,
}

impl<'a> GroupVersion<'a> {
    #[must_use]
    pub fn group(self) -> &'a str {
        self.t.str(self.v.group)
    }

    #[must_use]
    pub fn version(self) -> &'a str {
        self.t.str(self.v.version)
    }

    fn entries(self) -> &'a [table::Resource] {
        &self.t.resources[self.v.resources.range()]
    }

    /// Resources and subresources sorted by name; the subresources of a
    /// resource follow it directly.
    pub fn resources(self) -> impl ExactSizeIterator<Item = Resource<'a>> {
        let gv = self;
        self.entries().iter().map(move |r| Resource { gv, r })
    }

    #[must_use]
    pub fn resource(self, name: &str) -> Option<Resource<'a>> {
        let entries = self.entries();
        let at = entries
            .binary_search_by(|r| self.t.str(r.name).cmp(name))
            .ok()?;
        Some(Resource {
            gv: self,
            r: &entries[at],
        })
    }
}

/// What discovery says about a resource or subresource.
#[derive(Clone, Copy)]
pub struct Resource<'a> {
    gv: GroupVersion<'a>,
    r: &'a table::Resource,
}

impl<'a> Resource<'a> {
    #[must_use]
    pub fn group_version(self) -> GroupVersion<'a> {
        self.gv
    }

    /// The plural name, or `plural/subresource`.
    #[must_use]
    pub fn name(self) -> &'a str {
        self.gv.t.str(self.r.name)
    }

    #[must_use]
    pub fn is_subresource(self) -> bool {
        self.name().contains('/')
    }

    /// The singular name; `""` for subresources.
    #[must_use]
    pub fn singular(self) -> &'a str {
        self.gv.t.str(self.r.singular)
    }

    /// Group, version and kind of the object the endpoint takes and returns.
    /// For subresources such as `scale` it differs from the group version
    /// the resource is served in.
    #[must_use]
    pub fn kind(self) -> (&'a str, &'a str, &'a str) {
        let t = self.gv.t;
        (
            t.str(self.r.kind_group),
            t.str(self.r.kind_version),
            t.str(self.r.kind),
        )
    }

    /// The schema of [`Resource::kind`]. `None` for kinds that are request
    /// options rather than objects (`PodExecOptions`, ...).
    #[must_use]
    pub fn schema(self) -> Option<Schema<'a>> {
        (self.r.node != NONE).then_some(Schema {
            t: self.gv.t,
            id: self.r.node,
        })
    }

    #[must_use]
    pub fn namespaced(self) -> bool {
        self.r.namespaced
    }

    /// Supported verbs, sorted.
    pub fn verbs(self) -> impl Iterator<Item = &'static str> {
        let bits = self.r.verbs;
        VERBS
            .iter()
            .enumerate()
            .filter(move |(bit, _)| bits & (1 << bit) != 0)
            .map(|(_, verb)| *verb)
    }

    pub fn short_names(self) -> impl ExactSizeIterator<Item = &'a str> + Clone {
        self.gv.t.strs(self.r.short_names)
    }

    pub fn categories(self) -> impl ExactSizeIterator<Item = &'a str> + Clone {
        self.gv.t.strs(self.r.categories)
    }

    /// The hash discovery reports for the stored version; `""` if the
    /// resource is not stored.
    #[must_use]
    pub fn storage_version_hash(self) -> &'a str {
        self.gv.t.str(self.r.storage_version_hash)
    }

    /// The subresources of this resource.
    pub fn subresources(self) -> impl Iterator<Item = Resource<'a>> {
        let name = self.name();
        self.gv.resources().filter(move |r| {
            r.name()
                .strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Kind, ListType, Proto, ProtoType};
    use super::*;

    fn kind(group: &str, version: &str, kind: &str) -> Schema<'static> {
        Tables::builtin().kind(group, version, kind).unwrap()
    }

    #[test]
    fn kinds_resolve_including_payload_only_kinds() {
        assert_eq!(kind("", "v1", "Pod").name(), "io.k8s.api.core.v1.Pod");
        for (group, version, name) in [
            ("", "v1", "Status"),
            ("", "v1", "DeleteOptions"),
            ("apps", "v1", "DeleteOptions"),
            ("batch", "v1", "WatchEvent"),
            ("autoscaling", "v1", "Scale"),
            ("", "v1", "Binding"),
            ("policy", "v1", "Eviction"),
            ("authentication.k8s.io", "v1", "TokenRequest"),
            ("authorization.k8s.io", "v1", "SubjectAccessReview"),
            ("meta.k8s.io", "v1", "Table"),
            ("meta.k8s.io", "v1", "PartialObjectMetadata"),
            ("meta.k8s.io", "v1beta1", "PartialObjectMetadataList"),
            ("apps", "v1", "DeploymentList"),
            ("apiextensions.k8s.io", "v1", "CustomResourceDefinition"),
            ("apiregistration.k8s.io", "v1", "APIService"),
        ] {
            assert_eq!(
                kind(group, version, name).kind(),
                Kind::Struct,
                "{group}/{version} {name}"
            );
        }
        assert!(Tables::builtin().kind("apps", "v1", "Pod").is_none());
    }

    #[test]
    fn a_reference_can_override_the_map_type_of_its_definition() {
        let reference = kind("", "v1", "Binding").field("target").unwrap().schema();
        assert_eq!(reference.name(), "io.k8s.api.core.v1.ObjectReference");
        assert!(reference.atomic());

        let claim = kind("", "v1", "PersistentVolume")
            .field("spec")
            .unwrap()
            .schema()
            .field("claimRef")
            .unwrap();
        assert!(!claim.schema().atomic());
        assert_eq!(claim.schema().name(), reference.name());
        let (uid, twin) = (
            claim.schema().field("uid").unwrap(),
            reference.field("uid").unwrap(),
        );
        assert_eq!(uid.schema(), twin.schema());
        assert_eq!(
            uid.proto().map(|p| p.path.to_vec()),
            twin.proto().map(|p| p.path.to_vec())
        );
    }

    #[test]
    fn resources_carry_discovery_information() {
        let t = Tables::builtin();
        let pods = t.resource("", "v1", "pods").unwrap();
        assert_eq!(pods.kind(), ("", "v1", "Pod"));
        assert_eq!(pods.singular(), "pod");
        assert!(pods.namespaced());
        assert_eq!(pods.short_names().collect::<Vec<_>>(), ["po"]);
        assert_eq!(pods.categories().collect::<Vec<_>>(), ["all"]);
        assert_eq!(
            pods.verbs().collect::<Vec<_>>(),
            [
                "create",
                "delete",
                "deletecollection",
                "get",
                "list",
                "patch",
                "update",
                "watch"
            ]
        );
        assert_eq!(pods.schema(), Some(kind("", "v1", "Pod")));
        let subresources: Vec<_> = pods.subresources().map(Resource::name).collect();
        assert!(subresources.contains(&"pods/status") && subresources.contains(&"pods/eviction"));
        assert!(subresources.iter().all(|name| name.starts_with("pods/")));

        let eviction = t.resource("", "v1", "pods/eviction").unwrap();
        assert_eq!(eviction.kind(), ("policy", "v1", "Eviction"));
        assert_eq!(eviction.schema(), Some(kind("policy", "v1", "Eviction")));
        assert_eq!(eviction.verbs().collect::<Vec<_>>(), ["create"]);
        assert!(
            t.resource("", "v1", "pods/exec")
                .unwrap()
                .schema()
                .is_none()
        );

        let nodes = t.resource("", "v1", "nodes").unwrap();
        assert!(!nodes.namespaced());
        let scale = t.resource("apps", "v1", "deployments/scale").unwrap();
        assert_eq!(scale.kind(), ("autoscaling", "v1", "Scale"));
        let crds = t
            .resource("apiextensions.k8s.io", "v1", "customresourcedefinitions")
            .unwrap();
        assert_eq!(crds.short_names().collect::<Vec<_>>(), ["crd", "crds"]);
    }

    #[test]
    fn groups_enumerate_in_discovery_order() {
        let t = Tables::builtin();
        let groups: Vec<_> = t.groups().map(Group::name).collect();
        assert_eq!(groups[..3], ["", "apiregistration.k8s.io", "apps"]);
        let autoscaling = t.group("autoscaling").unwrap();
        assert_eq!(
            autoscaling
                .versions()
                .map(GroupVersion::version)
                .collect::<Vec<_>>(),
            ["v2", "v1"]
        );
        assert_eq!(autoscaling.preferred_version().version(), "v2");
        assert!(
            t.groups()
                .all(|g| g.versions().all(|v| v.resources().len() > 0))
        );
    }

    #[test]
    fn every_resource_kind_with_a_body_has_a_schema() {
        let t = Tables::builtin();
        let without: Vec<_> = t
            .groups()
            .flat_map(Group::versions)
            .flat_map(GroupVersion::resources)
            .filter(|r| r.schema().is_none())
            .map(|r| r.kind().2)
            .collect();
        assert!(
            without.iter().all(|kind| kind.ends_with("Options")),
            "{without:?}"
        );
    }

    #[test]
    fn fields_carry_structure_and_merge_semantics() {
        let spec = kind("", "v1", "Pod").field("spec").unwrap().schema();
        let containers = spec.field("containers").unwrap();
        assert!(containers.required());
        assert!(containers.patch_merge());
        assert_eq!(containers.patch_merge_key(), Some("name"));
        let list = containers.schema();
        assert_eq!(list.kind(), Kind::List);
        assert_eq!(list.list_type(), ListType::Map);
        assert_eq!(list.list_map_keys().collect::<Vec<_>>(), ["name"]);
        let container = list.items().unwrap();
        assert_eq!(container.name(), "io.k8s.api.core.v1.Container");

        let ports = container.field("ports").unwrap().schema();
        assert_eq!(
            ports.list_map_keys().collect::<Vec<_>>(),
            ["containerPort", "protocol"]
        );
        let port = serde_json::json!({ "containerPort": 80 });
        assert_eq!(
            ports.list_map_key(&port),
            Some(vec![80.into(), "TCP".into()])
        );

        let limits = container
            .child("resources")
            .unwrap()
            .child("limits")
            .unwrap();
        assert_eq!(limits.kind(), Kind::Map);
        assert_eq!(limits.child("cpu").unwrap().kind(), Kind::Quantity);

        let strategy = kind("apps", "v1", "Deployment")
            .child("spec")
            .unwrap()
            .field("strategy")
            .unwrap();
        assert!(strategy.patch_retain_keys());
        assert_eq!(strategy.default(), Some("{}"));

        let selector = kind("", "v1", "Service")
            .child("spec")
            .unwrap()
            .child("selector")
            .unwrap();
        assert!(selector.atomic());
        let finalizers = kind("", "v1", "Pod")
            .child("metadata")
            .unwrap()
            .child("finalizers")
            .unwrap();
        assert_eq!(finalizers.list_type(), ListType::Set);

        let subject = kind("rbac.authorization.k8s.io", "v1", "RoleBinding")
            .child("subjects")
            .and_then(Schema::items)
            .unwrap();
        assert_eq!(subject.unions().len(), 0);
        let seccomp = container
            .child("securityContext")
            .unwrap()
            .child("seccompProfile")
            .unwrap();
        let union = seccomp.unions().next().unwrap();
        assert_eq!(union.discriminator(), Some("type"));
        assert!(
            union
                .members()
                .any(|member| member == ("localhostProfile", "LocalhostProfile"))
        );
    }

    #[test]
    fn special_types_have_their_kind() {
        let meta = kind("", "v1", "Pod").child("metadata").unwrap();
        assert_eq!(meta.child("creationTimestamp").unwrap().kind(), Kind::Time);
        let managed = meta.child("managedFields").and_then(Schema::items).unwrap();
        assert_eq!(managed.child("fieldsV1").unwrap().kind(), Kind::Any);
        let lease = kind("coordination.k8s.io", "v1", "Lease")
            .child("spec")
            .unwrap();
        assert_eq!(lease.child("renewTime").unwrap().kind(), Kind::MicroTime);
        let probe = kind("", "v1", "Pod")
            .child("spec")
            .unwrap()
            .child("containers")
            .unwrap();
        let http = probe
            .items()
            .unwrap()
            .child("livenessProbe")
            .unwrap()
            .child("httpGet")
            .unwrap();
        assert_eq!(http.child("port").unwrap().kind(), Kind::IntOrString);
        assert_eq!(
            kind("", "v1", "Secret")
                .child("data")
                .unwrap()
                .child("k")
                .unwrap()
                .kind(),
            Kind::Bytes
        );
        let revision = kind("apps", "v1", "ControllerRevision");
        assert_eq!(revision.child("data").unwrap().kind(), Kind::RawExtension);
        assert_eq!(revision.child("revision").unwrap().kind(), Kind::Int64);

        let props = Tables::builtin()
            .kind("apiextensions.k8s.io", "v1", "CustomResourceDefinition")
            .and_then(|crd| {
                crd.child("spec")?
                    .child("versions")?
                    .items()?
                    .child("schema")
            })
            .and_then(|validation| validation.child("openAPIV3Schema"))
            .unwrap();
        assert_eq!(props.child("default").unwrap().kind(), Kind::Any);
        let items = props.child("items").unwrap();
        assert_eq!(items.kind(), Kind::SchemaOrArray);
        assert_eq!(items.items(), Some(props));
        assert_eq!(props.child("properties").unwrap().child("x"), Some(props));
    }

    #[test]
    fn fields_carry_protobuf_encoding() {
        let pod = kind("", "v1", "Pod");
        assert!(pod.field("apiVersion").unwrap().proto().is_none());
        let proto =
            |schema: Schema<'static>, name: &str| schema.field(name).unwrap().proto().unwrap();
        assert_eq!(
            proto(pod, "spec"),
            Proto {
                path: &[2],
                ty: ProtoType::Message,
                wrapped: false,
                optional: false,
            }
        );
        let spec = pod.child("spec").unwrap();
        assert_eq!(proto(spec, "hostNetwork").ty, ProtoType::Bool);
        assert_eq!(proto(spec, "nodeSelector").ty, ProtoType::String);
        assert_eq!(proto(spec, "activeDeadlineSeconds").ty, ProtoType::Int64);

        // Volume sources are a nested message in protobuf and inline in JSON.
        let volume = spec.child("volumes").and_then(Schema::items).unwrap();
        assert_eq!(proto(volume, "name").path, [1]);
        assert_eq!(proto(volume, "emptyDir").path, [2, 2]);
        let rule = kind(
            "admissionregistration.k8s.io",
            "v1",
            "ValidatingAdmissionPolicy",
        )
        .child("spec")
        .and_then(|spec| {
            spec.child("matchConstraints")?
                .child("resourceRules")?
                .items()
        })
        .unwrap();
        assert_eq!(proto(rule, "resourceNames").path, [1]);
        assert_eq!(proto(rule, "operations").path, [2, 1]);
        assert_eq!(proto(rule, "apiGroups").path, [2, 2, 1]);

        let user = kind("authentication.k8s.io", "v1", "TokenReview")
            .child("status")
            .and_then(|status| status.child("user"))
            .unwrap();
        assert_eq!(
            proto(user, "extra"),
            Proto {
                path: &[4],
                ty: ProtoType::String,
                wrapped: true,
                optional: true,
            }
        );
        assert_eq!(
            proto(user, "groups"),
            Proto {
                path: &[3],
                ty: ProtoType::String,
                wrapped: false,
                optional: true,
            }
        );
        assert_eq!(proto(kind("", "v1", "Secret"), "data").ty, ProtoType::Bytes);

        // Pointers are optional, values are not.
        assert!(proto(spec, "hostUsers").optional);
        assert!(!proto(spec, "hostNetwork").optional);
        assert!(proto(spec, "securityContext").optional);
        assert!(!proto(pod, "status").optional);
    }
}
