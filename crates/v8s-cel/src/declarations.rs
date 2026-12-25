//! The fields of the objects Kubernetes hands to expressions.

use crate::types::Sig::{self, Bool, Dyn, Int, List, Map, Object, String, Timestamp};

const KIND: Sig = Object(
    "kubernetes.GroupVersionKind",
    &[("group", String), ("version", String), ("kind", String)],
);

const RESOURCE: Sig = Object(
    "kubernetes.GroupVersionResource",
    &[("group", String), ("version", String), ("resource", String)],
);

const USER_INFO: Sig = Object(
    "kubernetes.UserInfo",
    &[
        ("username", String),
        ("uid", String),
        ("groups", List(&String)),
        ("extra", Map(&String, &List(&String))),
    ],
);

/// `request` in admission policies and match conditions.
pub(crate) const ADMISSION_REQUEST: Sig = Object(
    "kubernetes.AdmissionRequest",
    &[
        ("kind", KIND),
        ("resource", RESOURCE),
        ("subResource", String),
        ("requestKind", KIND),
        ("requestResource", RESOURCE),
        ("requestSubResource", String),
        ("name", String),
        ("namespace", String),
        ("operation", String),
        ("userInfo", USER_INFO),
        ("dryRun", Bool),
        ("options", Dyn),
    ],
);

const NAMESPACE_CONDITION: Sig = Object(
    "kubernetes.NamespaceCondition",
    &[
        ("status", String),
        ("type", String),
        ("lastTransitionTime", Timestamp),
        ("message", String),
        ("reason", String),
    ],
);

/// `namespaceObject` in admission policies.
pub(crate) const NAMESPACE: Sig = Object(
    "kubernetes.Namespace",
    &[
        (
            "metadata",
            Object(
                "kubernetes.NamespaceMetadata",
                &[
                    ("name", String),
                    ("generateName", String),
                    ("namespace", String),
                    ("labels", Map(&String, &String)),
                    ("annotations", Map(&String, &String)),
                    ("UID", String),
                    ("creationTimestamp", Timestamp),
                    ("deletionGracePeriodSeconds", Int),
                    ("deletionTimestamp", Timestamp),
                    ("generation", Int),
                    ("resourceVersion", String),
                    ("finalizers", List(&String)),
                ],
            ),
        ),
        (
            "spec",
            Object("kubernetes.NamespaceSpec", &[("finalizers", List(&String))]),
        ),
        (
            "status",
            Object(
                "kubernetes.NamespaceStatus",
                &[
                    ("conditions", List(&NAMESPACE_CONDITION)),
                    ("phase", String),
                ],
            ),
        ),
    ],
);

/// What `JSONPatch{…}` constructs.
pub(crate) const JSON_PATCH: Sig = Object(
    "JSONPatch",
    &[
        ("op", String),
        ("path", String),
        ("from", String),
        ("value", Dyn),
    ],
);
