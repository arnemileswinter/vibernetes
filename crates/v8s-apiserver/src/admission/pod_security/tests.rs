use serde_json::{Value, json};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;

use super::api::policy_to_evaluate;
use super::policy::{check_ids, evaluate};
use super::*;
use crate::admission::Step;
use crate::admission::tests::{Fixture, NAMESPACES, PODS, pod};
use crate::registry::{WriteOptions, Written};

fn at(level: Level, minor: u32) -> LevelVersion {
    LevelVersion {
        level,
        version: Version::Minor(minor),
    }
}

fn latest(level: Level) -> LevelVersion {
    LevelVersion {
        level,
        version: Version::Latest,
    }
}

fn detail(policy: LevelVersion, pod: &Value) -> String {
    forbidden_detail(&evaluate(policy, &pod["metadata"], &pod["spec"]))
}

/// Upstream's rendered fixtures: every pod with the levels and versions it must pass
/// and fail.
#[test]
fn upstream_fixtures_pass_and_fail_as_upstream_says() {
    let fixtures: Vec<Value> = serde_json::from_str(include_str!("fixtures.json")).unwrap();
    let (mut cases, mut wrong) = (0, Vec::new());
    for fixture in &fixtures {
        // The fixtures are pods as a client writes them; the API server's defaulting
        // gives a volume without a source its empty directory before any check runs.
        let mut pod = fixture["pod"].clone();
        for volume in pod["spec"]["volumes"].as_array_mut().into_iter().flatten() {
            if volume.as_object().is_some_and(|fields| fields.len() == 1) {
                volume["emptyDir"] = json!({});
            }
        }
        let pod = &pod;
        for (key, level, expect_allowed) in [
            ("baseline_pass", Level::Baseline, true),
            ("baseline_fail", Level::Baseline, false),
            ("restricted_pass", Level::Restricted, true),
            ("restricted_fail", Level::Restricted, false),
        ] {
            for minor in fixture[key].as_array().into_iter().flatten() {
                let minor = u32::try_from(minor.as_u64().unwrap()).unwrap();
                cases += 1;
                let found = detail(at(level, minor), pod);
                if found.is_empty() != expect_allowed {
                    wrong.push(format!(
                        "{} at {key} v1.{minor}: {found:?}",
                        pod["metadata"]["name"]
                    ));
                }
            }
        }
    }
    assert_eq!(fixtures.len(), 396);
    assert_eq!(cases, 4841);
    assert!(wrong.is_empty(), "{} wrong: {:#?}", wrong.len(), wrong);
}

#[test]
fn every_upstream_check_exists() {
    assert_eq!(
        check_ids().collect::<Vec<_>>(),
        [
            "appArmorProfile",
            "capabilities_baseline",
            "hostNamespaces",
            "hostPathVolumes",
            "hostPorts",
            "hostProbesAndHostLifecycle",
            "privileged",
            "procMount",
            "seLinuxOptions",
            "seccompProfile_baseline",
            "sysctls",
            "windowsHostProcess",
            "allowPrivilegeEscalation",
            "capabilities_restricted",
            "cgroupOptions",
            "procMount_restricted",
            "restrictedVolumes",
            "runAsNonRoot",
            "runAsUser",
            "seccompProfile_restricted",
        ]
    );
}

fn offender() -> Value {
    json!({
        "metadata": {
            "name": "bad",
            "annotations": {
                "container.apparmor.security.beta.kubernetes.io/a": "unconfined",
                "seccomp.security.alpha.kubernetes.io/pod": "unconfined",
            },
        },
        "spec": {
            "hostNetwork": true,
            "hostPID": true,
            "securityContext": {
                "runAsUser": 0,
                "sysctls": [{"name": "kernel.msgmax", "value": "1"}, {"name": "net.ipv4.tcp_rmem", "value": "1"}],
                "seLinuxOptions": {"type": "spc_t", "user": "u"},
                "seccompProfile": {"type": "Unconfined"},
                "windowsOptions": {"hostProcess": true},
            },
            "volumes": [
                {"name": "h", "hostPath": {"path": "/"}},
                {"name": "n", "nfs": {"server": "s", "path": "/"}},
                {"name": "e", "emptyDir": {}},
            ],
            "initContainers": [{
                "name": "i",
                "image": "x",
                "securityContext": {"privileged": true, "procMount": "Unmasked"},
            }],
            "containers": [
                {
                    "name": "a",
                    "image": "x",
                    "ports": [{"containerPort": 80, "hostPort": 80}, {"containerPort": 81, "hostPort": 9}],
                    "securityContext": {
                        "capabilities": {"add": ["NET_ADMIN", "CHOWN", "NET_BIND_SERVICE"], "drop": ["ALL"]},
                        "allowPrivilegeEscalation": false,
                        "runAsNonRoot": false,
                    },
                    "livenessProbe": {"httpGet": {"host": "example.com", "port": 80}},
                },
                {
                    "name": "b",
                    "image": "x",
                    "ports": [{"containerPort": 80, "hostPort": 80}],
                    "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}},
                },
            ],
        },
    })
}

#[test]
fn findings_read_as_upstream_words_them() {
    let pod = offender();
    assert_eq!(
        detail(latest(Level::Baseline), &pod),
        "forbidden AppArmor profile (annotation must not set AppArmor profile type to \
         \"container.apparmor.security.beta.kubernetes.io/a=\"unconfined\"\"), \
         non-default capabilities (containers \"a\", \"b\" must not include \"NET_ADMIN\", \
         \"SYS_ADMIN\" in securityContext.capabilities.add), \
         host namespaces (hostNetwork=true, hostPID=true), \
         hostPath volumes (volume \"h\"), \
         hostPort (containers \"a\", \"b\" use hostPorts 80, 9), \
         probe or lifecycle host (container \"a\" uses probe or lifecycle host \"example.com\"), \
         privileged (container \"i\" must not set securityContext.privileged=true), \
         procMount (container \"i\" must not set securityContext.procMount to \"Unmasked\"), \
         seLinuxOptions (pod set forbidden securityContext.seLinuxOptions: type \"spc_t\"; \
         user may not be set), \
         seccompProfile (pod must not set securityContext.seccompProfile.type to \
         \"Unconfined\"), \
         forbidden sysctls (kernel.msgmax), \
         hostProcess (pod must not set securityContext.windowsOptions.hostProcess=true)"
    );
    assert_eq!(
        detail(latest(Level::Restricted), &pod),
        "forbidden AppArmor profile (annotation must not set AppArmor profile type to \
         \"container.apparmor.security.beta.kubernetes.io/a=\"unconfined\"\"), \
         host namespaces (hostNetwork=true, hostPID=true), \
         hostPort (containers \"a\", \"b\" use hostPorts 80, 9), \
         probe or lifecycle host (container \"a\" uses probe or lifecycle host \"example.com\"), \
         privileged (container \"i\" must not set securityContext.privileged=true), \
         seLinuxOptions (pod set forbidden securityContext.seLinuxOptions: type \"spc_t\"; \
         user may not be set), \
         forbidden sysctls (kernel.msgmax), \
         hostProcess (pod must not set securityContext.windowsOptions.hostProcess=true), \
         allowPrivilegeEscalation != false (containers \"i\", \"b\" must set \
         securityContext.allowPrivilegeEscalation=false), \
         unrestricted capabilities (containers \"i\", \"b\" must set \
         securityContext.capabilities.drop=[\"ALL\"]; containers \"a\", \"b\" must not include \
         \"CHOWN\", \"NET_ADMIN\", \"SYS_ADMIN\" in securityContext.capabilities.add), \
         procMount (container \"i\" must not set securityContext.procMount to \"Unmasked\"), \
         restricted volume types (volumes \"h\", \"n\" use restricted volume types \
         \"hostPath\", \"nfs\"), \
         runAsNonRoot != true (container \"a\" must not set \
         securityContext.runAsNonRoot=false), \
         runAsUser=0 (pod must not set runAsUser=0), \
         seccompProfile (pod must not set securityContext.seccompProfile.type to \
         \"Unconfined\")"
    );
    assert_eq!(detail(latest(Level::Privileged), &pod), "");
}

#[test]
fn versions_pin_what_a_level_means() {
    let pod = offender();
    // Before v1.19 seccomp was an annotation, before v1.34 probe hosts were free and
    // tcp_rmem only became safe in v1.32.
    let old = detail(at(Level::Baseline, 18), &pod);
    assert!(old.contains(
        "seccompProfile (forbidden annotation seccomp.security.alpha.kubernetes.io/pod=\"unconfined\")"
    ));
    assert!(!old.contains("probe or lifecycle host"));
    assert!(old.contains("forbidden sysctls (kernel.msgmax, net.ipv4.tcp_rmem)"));
    // A version from the future means what the newest known one means.
    assert_eq!(
        detail(at(Level::Restricted, 999), &pod),
        detail(latest(Level::Restricted), &pod)
    );
    // Restricted without its later checks still holds the baseline ones it replaces.
    let early = detail(at(Level::Restricted, 7), &pod);
    assert!(early.contains("non-default capabilities"));
    assert!(!early.contains("allowPrivilegeEscalation"));
    assert!(!early.contains("runAsUser=0"));
    assert!(early.contains("restricted volume types"));
    assert!(!early.contains("hostPath volumes"));
}

#[test]
fn labels_select_the_policy() {
    let defaults = Policy::default();
    let parse = |labels: Value| {
        let (policy, errors) = policy_to_evaluate(
            &json!({"metadata": {"name": "team", "labels": labels}}),
            defaults,
        );
        (policy, errors.aggregate().unwrap_or_default())
    };
    let policy = |enforce, audit, warn| Policy {
        enforce,
        audit,
        warn,
    };
    let privileged = latest(Level::Privileged);

    assert_eq!(parse(json!({})), (defaults, String::new()));
    // Enforce alone also warns, at the same version.
    assert_eq!(
        parse(
            json!({"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "v1.25"})
        ),
        (
            policy(
                at(Level::Restricted, 25),
                privileged,
                at(Level::Restricted, 25)
            ),
            String::new()
        )
    );
    assert_eq!(
        parse(json!({
            "pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/audit": "restricted",
            "pod-security.kubernetes.io/audit-version": "v1.0",
            "pod-security.kubernetes.io/warn": "privileged",
        })),
        (
            policy(
                latest(Level::Baseline),
                at(Level::Restricted, 0),
                privileged
            ),
            String::new()
        )
    );
    assert_eq!(
        parse(
            json!({"pod-security.kubernetes.io/enforce": "baseline", "pod-security.kubernetes.io/warn-version": "v1.2"})
        ),
        (
            policy(latest(Level::Baseline), privileged, at(Level::Baseline, 2)),
            String::new()
        )
    );
    // A bad enforce level fails closed, bad audit and warn levels fail open, a bad
    // version means latest.
    assert_eq!(
        parse(json!({
            "pod-security.kubernetes.io/enforce": "bogus",
            "pod-security.kubernetes.io/enforce-version": "1.25",
            "pod-security.kubernetes.io/audit": "Baseline",
            "pod-security.kubernetes.io/warn": "",
        })),
        (
            policy(latest(Level::Restricted), privileged, privileged),
            "[metadata.labels[pod-security.kubernetes.io/enforce]: Invalid value: \"bogus\": \
             must be one of privileged, baseline, restricted, \
             metadata.labels[pod-security.kubernetes.io/enforce-version]: Invalid value: \
             \"1.25\": must be \"latest\" or \"v1.x\", \
             metadata.labels[pod-security.kubernetes.io/audit]: Invalid value: \"Baseline\": \
             must be one of privileged, baseline, restricted, \
             metadata.labels[pod-security.kubernetes.io/warn]: Invalid value: \"\": must be \
             one of privileged, baseline, restricted]"
                .to_owned()
        )
    );
    for bad in [
        "v1.01",
        "v2.0",
        "v1.",
        "v1.x",
        "1.0",
        "v1.-1",
        "v1.99999999999999999999",
    ] {
        let (_, errors) = parse(json!({"pod-security.kubernetes.io/audit-version": bad}));
        assert!(errors.contains("must be \"latest\" or \"v1.x\""), "{bad}");
    }
    for good in ["v1.0", "v1.9", "v1.10", "latest"] {
        let (_, errors) = parse(json!({"pod-security.kubernetes.io/audit-version": good}));
        assert_eq!(errors, "", "{good}");
    }
}

#[test]
fn only_updates_that_can_matter_are_evaluated() {
    let base = json!({
        "spec": {
            "initContainers": [{"name": "i", "image": "a"}],
            "containers": [{"name": "c", "image": "a"}],
            "ephemeralContainers": [{"name": "e", "image": "a"}],
            "volumes": [{"name": "v", "emptyDir": {"sizeLimit": "1Gi"}}, {"name": "s", "secret": {"secretName": "x"}}],
        },
    });
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut pod = base.clone();
        change(&mut pod);
        is_significant_pod_update(&pod, &base)
    };
    assert!(!changed(&|_| {}));
    assert!(!changed(
        &|pod| pod["metadata"] = json!({"labels": {"a": "b"}})
    ));
    assert!(!changed(
        &|pod| pod["spec"]["activeDeadlineSeconds"] = 5.into()
    ));
    assert!(!changed(
        &|pod| pod["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = "2Gi".into()
    ));
    assert!(!changed(
        &|pod| pod["spec"]["containers"][0]["resources"] = json!({"limits": {"cpu": "1"}})
    ));
    assert!(changed(
        &|pod| pod["spec"]["containers"][0]["image"] = "b".into()
    ));
    assert!(changed(
        &|pod| pod["spec"]["initContainers"][0]["image"] = "b".into()
    ));
    assert!(changed(
        &|pod| pod["spec"]["ephemeralContainers"][0]["image"] = "b".into()
    ));
    assert!(changed(&|pod| {
        pod["spec"]["ephemeralContainers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "debug", "image": "a"}));
    }));
    assert!(changed(&|pod| pod["spec"]["initContainers"] = json!([])));
    assert!(changed(
        &|pod| pod["spec"]["volumes"][0]["emptyDir"]["medium"] = "Memory".into()
    ));
    assert!(changed(
        &|pod| pod["spec"]["volumes"][1]["secret"]["secretName"] = "y".into()
    ));
    assert!(changed(
        &|pod| pod["spec"]["volumes"][1] = json!({"name": "new", "emptyDir": {}})
    ));
}

fn plugin(configuration: PodSecurityConfiguration) -> Vec<Step> {
    vec![Step::sync(PodSecurity::new(configuration))]
}

async fn fixture(configuration: PodSecurityConfiguration) -> Fixture {
    Fixture::new(plugin(configuration)).await
}

async fn label_namespace(f: &Fixture, name: &str, labels: Value) -> Result<Written, Status> {
    let target = ResourceRef::cluster(NAMESPACES.clone(), name);
    let mut stored: Value = serde_json::from_slice(&f.registry.get(&target).unwrap()).unwrap();
    stored["metadata"]["labels"] = labels;
    f.registry
        .update(
            &f.user,
            &target,
            stored.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
}

async fn create_pod(f: &Fixture, body: &Value) -> Result<Written, Status> {
    f.registry
        .create(
            &f.user,
            &ResourceScope::namespaced(PODS.clone(), "default"),
            body.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
}

fn annotation<'a>(written: &'a Written, key: &str) -> Option<&'a str> {
    let key = format!("pod-security.kubernetes.io/{key}");
    written
        .audit_annotations
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, value)| value.as_str())
}

fn privileged_pod(name: &str) -> Value {
    let mut body = pod(name);
    body["spec"]["containers"][0]["securityContext"] = json!({"privileged": true});
    body
}

fn restricted_pod(name: &str) -> Value {
    let mut body = pod(name);
    body["spec"]["securityContext"] =
        json!({"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}});
    body["spec"]["containers"][0]["securityContext"] =
        json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}});
    body
}

#[tokio::test]
async fn the_namespace_labels_enforce_audit_and_warn() {
    let f = fixture(PodSecurityConfiguration::default()).await;

    // Nothing is labelled: everything is privileged.
    let written = create_pod(&f, &privileged_pod("free")).await.unwrap();
    assert_eq!(
        annotation(&written, "enforce-policy"),
        Some("privileged:latest")
    );
    assert!(written.warnings.is_empty());

    label_namespace(
        &f,
        "default",
        json!({
            "pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/enforce-version": "v1.30",
            "pod-security.kubernetes.io/audit": "restricted",
            "pod-security.kubernetes.io/warn": "restricted",
        }),
    )
    .await
    .unwrap();

    let refused = create_pod(&f, &privileged_pod("p")).await.unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "pods \"p\" is forbidden: violates PodSecurity \"baseline:v1.30\": privileged \
         (container \"c\" must not set securityContext.privileged=true)"
    );

    let violations = "would violate PodSecurity \"restricted:latest\": allowPrivilegeEscalation \
                      != false (container \"c\" must set \
                      securityContext.allowPrivilegeEscalation=false), unrestricted capabilities \
                      (container \"c\" must set securityContext.capabilities.drop=[\"ALL\"]), \
                      runAsNonRoot != true (pod or container \"c\" must set \
                      securityContext.runAsNonRoot=true), seccompProfile (pod or container \"c\" \
                      must set securityContext.seccompProfile.type to \"RuntimeDefault\" or \
                      \"Localhost\")";
    let written = create_pod(&f, &pod("plain")).await.unwrap();
    assert_eq!(
        annotation(&written, "enforce-policy"),
        Some("baseline:v1.30")
    );
    assert_eq!(annotation(&written, "audit-violations"), Some(violations));
    assert_eq!(written.warnings, [violations]);

    let written = create_pod(&f, &restricted_pod("good")).await.unwrap();
    assert_eq!(annotation(&written, "audit-violations"), None);
    assert!(written.warnings.is_empty());

    // An update that changes nothing a check reads is not evaluated again, one that
    // changes an image is.
    label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "restricted"}),
    )
    .await
    .unwrap();
    let target = ResourceRef::namespaced(PODS.clone(), "default", "plain");
    let stored: Value = serde_json::from_slice(&f.registry.get(&target).unwrap()).unwrap();
    let update = async |body: &Value| {
        f.registry
            .update(
                &f.user,
                &target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
    };
    let mut relabelled = stored.clone();
    relabelled["metadata"]["labels"] = json!({"a": "b"});
    let written = update(&relabelled).await.unwrap();
    assert_eq!(annotation(&written, "enforce-policy"), None);
    let mut other_image: Value = serde_json::from_slice(&written.object).unwrap();
    other_image["spec"]["containers"][0]["image"] = "other".into();
    let refused = update(&other_image).await.unwrap_err();
    assert!(
        refused.message.starts_with(
            "pods \"plain\" is forbidden: violates PodSecurity \"restricted:latest\": "
        ),
        "{}",
        refused.message
    );
}

#[tokio::test]
async fn pod_templates_are_warned_about_but_never_refused() {
    let f = fixture(PodSecurityConfiguration::default()).await;
    label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "baseline"}),
    )
    .await
    .unwrap();
    let deployments = GroupVersionResource::from_static("apps", "v1", "deployments");
    let body = json!({
        "metadata": {"name": "d"},
        "spec": {
            "selector": {"matchLabels": {"app": "d"}},
            "template": {
                "metadata": {"labels": {"app": "d"}},
                "spec": privileged_pod("x")["spec"],
            },
        },
    });
    let written = f
        .registry
        .create(
            &f.user,
            &ResourceScope::namespaced(deployments, "default"),
            body.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        written.warnings,
        [
            "would violate PodSecurity \"baseline:latest\": privileged (container \"c\" must not \
          set securityContext.privileged=true)"
        ]
    );
    assert_eq!(annotation(&written, "enforce-policy"), None);
}

#[tokio::test]
async fn exemptions_and_defaults_come_from_the_configuration() {
    let restricted = LevelVersion {
        level: Level::Restricted,
        version: Version::Latest,
    };
    let configuration = PodSecurityConfiguration {
        defaults: Policy {
            enforce: restricted,
            audit: restricted,
            warn: restricted,
        },
        exempt_usernames: vec!["system:admin".to_owned()],
        exempt_runtime_classes: vec!["sandbox".to_owned()],
        exempt_namespaces: vec!["kube-system".to_owned()],
    };
    let mut f = fixture(configuration).await;

    // The default applies without any label.
    let refused = create_pod(&f, &pod("plain")).await.unwrap_err();
    assert!(
        refused
            .message
            .contains("violates PodSecurity \"restricted:latest\"")
    );

    let mut sandboxed = privileged_pod("sandboxed");
    sandboxed["spec"]["runtimeClassName"] = "sandbox".into();
    let written = create_pod(&f, &sandboxed).await.unwrap();
    assert_eq!(annotation(&written, "exempt"), Some("runtimeClass"));

    let written = f
        .registry
        .create(
            &f.user,
            &ResourceScope::namespaced(PODS.clone(), "kube-system"),
            privileged_pod("system").to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(annotation(&written, "exempt"), Some("namespace"));

    // Labels on an exempt namespace are accepted and called out.
    let written = label_namespace(
        &f,
        "kube-system",
        json!({"pod-security.kubernetes.io/enforce": "baseline", "pod-security.kubernetes.io/enforce-version": "v1.5", "pod-security.kubernetes.io/audit-version": "v1.1"}),
    )
    .await
    .unwrap();
    assert_eq!(
        written.warnings,
        [
            "namespace \"kube-system\" is exempt from Pod Security, and the policy \
          (enforce=baseline:v1.5, audit=restricted:v1.1) will be ignored"
        ]
    );

    f.user.name = "system:admin".to_owned();
    let written = create_pod(&f, &privileged_pod("admin")).await.unwrap();
    assert_eq!(annotation(&written, "exempt"), Some("user"));
}

#[tokio::test]
async fn namespace_labels_are_validated_and_new_levels_checked_against_existing_pods() {
    let f = fixture(PodSecurityConfiguration::default()).await;
    let invalid = f
        .create(
            &NAMESPACES,
            None,
            json!({"metadata": {"name": "bad", "labels": {"pod-security.kubernetes.io/enforce": "bogus"}}}),
        )
        .await
        .unwrap_err();
    assert_eq!(invalid.code, 422);
    assert_eq!(
        invalid.message,
        "Namespace \"bad\" is invalid: metadata.labels[pod-security.kubernetes.io/enforce]: \
         Invalid value: \"bogus\": must be one of privileged, baseline, restricted"
    );
    let refused = label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/warn-version": "new"}),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.code, 422);

    // Pods of every kind: fine, two replicas of one controller and a loner that are
    // privileged, one that only restricted minds.
    let owned = |name: &str| {
        let mut body = privileged_pod(name);
        body["metadata"]["ownerReferences"] = json!([{
            "apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs", "uid": "1", "controller": true,
        }]);
        body
    };
    for body in [
        restricted_pod("fine"),
        owned("replica-b"),
        owned("replica-a"),
        privileged_pod("loner"),
        pod("plain"),
    ] {
        create_pod(&f, &body).await.unwrap();
    }

    let written = label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "baseline"}),
    )
    .await
    .unwrap();
    assert_eq!(
        written.warnings,
        [
            "existing pods in namespace \"default\" violate the new PodSecurity enforce level \
             \"baseline:latest\"",
            "loner (and 2 other pods): privileged",
        ]
    );
    // A stricter level is checked again, the same or a laxer one is not.
    let written = label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "restricted"}),
    )
    .await
    .unwrap();
    assert_eq!(
        written.warnings,
        [
            "existing pods in namespace \"default\" violate the new PodSecurity enforce level \
             \"restricted:latest\"",
            "loner (and 2 other pods): privileged, allowPrivilegeEscalation != false, \
             unrestricted capabilities, runAsNonRoot != true, seccompProfile",
            "plain: allowPrivilegeEscalation != false, unrestricted capabilities, runAsNonRoot \
             != true, seccompProfile",
        ]
    );
    let written = label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "baseline"}),
    )
    .await
    .unwrap();
    assert!(written.warnings.is_empty());
    let written = label_namespace(&f, "default", json!({})).await.unwrap();
    assert!(written.warnings.is_empty());
}

#[tokio::test]
async fn the_check_of_existing_pods_is_bounded() {
    let mut bounded = PodSecurity::new(PodSecurityConfiguration::default());
    bounded.max_pods_to_check = 2;
    let f = Fixture::new(vec![Step::sync(bounded)]).await;
    for name in ["a", "b", "c", "d"] {
        create_pod(&f, &privileged_pod(name)).await.unwrap();
    }
    let written = label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "baseline"}),
    )
    .await
    .unwrap();
    assert_eq!(
        written.warnings,
        [
            "new PodSecurity enforce level only checked against the first 2 of 4 existing pods",
            "existing pods in namespace \"default\" violate the new PodSecurity enforce level \
             \"baseline:latest\"",
            "a (and 1 other pod): privileged",
        ]
    );

    let mut hurried = PodSecurity::new(PodSecurityConfiguration::default());
    hurried.pod_check_timeout = std::time::Duration::ZERO;
    let f = Fixture::new(vec![Step::sync(hurried)]).await;
    for name in ["a", "b", "c"] {
        create_pod(&f, &privileged_pod(name)).await.unwrap();
    }
    let written = label_namespace(
        &f,
        "default",
        json!({"pod-security.kubernetes.io/enforce": "baseline"}),
    )
    .await
    .unwrap();
    assert_eq!(
        written.warnings[0],
        "new PodSecurity enforce level only checked against the first 1 of 3 existing pods"
    );
}

#[test]
fn a_value_that_cannot_be_read_is_a_finding() {
    for (path, value) in [
        ("/containers/0/ports/0/hostPort", json!(80.0)),
        ("/securityContext/runAsUser", json!(0.0)),
        ("/containers/0/securityContext/privileged", json!("true")),
        ("/hostNetwork", json!(1)),
        ("/containers/0/securityContext/capabilities/add", json!([5])),
    ] {
        let mut pod = restricted_pod("p");
        pod["spec"]["containers"][0]["ports"] = json!([{"hostPort": 0}]);
        pod["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = json!([]);
        pod["spec"]["containers"][0]["securityContext"]["privileged"] = false.into();
        pod["spec"]["securityContext"]["runAsUser"] = 1.into();
        pod["spec"]["hostNetwork"] = false.into();
        for level in [Level::Baseline, Level::Restricted] {
            assert_eq!(detail(latest(level), &pod), "");
        }
        *pod["spec"].pointer_mut(path).unwrap() = value;
        for level in [Level::Baseline, Level::Restricted] {
            let detail = detail(latest(level), &pod);
            assert!(detail.starts_with("unreadable field ("), "{path}: {detail}");
        }
        assert_eq!(detail(latest(Level::Privileged), &pod), "");
    }
}

#[tokio::test]
async fn a_port_of_the_host_is_refused_however_it_is_written() {
    let f = fixture(PodSecurityConfiguration::default()).await;
    let labels = json!({"pod-security.kubernetes.io/enforce": "restricted"});
    label_namespace(&f, "default", labels).await.unwrap();
    let create = async |port: &str| {
        let mut body = restricted_pod("p");
        body["spec"]["containers"][0]["ports"] = json!([{"containerPort": 1, "hostPort": "HERE"}]);
        let body = body.to_string().replace("\"HERE\"", port);
        f.registry
            .create(
                &f.user,
                &ResourceScope::namespaced(PODS.clone(), "default"),
                body.as_bytes(),
                &WriteOptions::default(),
            )
            .await
    };
    for (port, code) in [("80", 403), ("80.0", 400), ("8e1", 400), ("99999.0", 400)] {
        assert_eq!(create(port).await.unwrap_err().code, code, "{port}");
    }
    create("-0").await.unwrap();
}
