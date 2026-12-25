//! The settings of a `KubeSchedulerConfiguration` for a scheduler that is a process of its
//! own: how it finds its server and its peers, how much it does at once and how it is
//! profiled. This one runs inside the leading server, so they have no effect here.

use serde::Deserialize;
use v8s_api::time::Duration;

use super::File;

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct LeaderElection {
    leader_elect: Option<bool>,
    lease_duration: Option<Duration>,
    renew_deadline: Option<Duration>,
    retry_period: Option<Duration>,
    resource_lock: Option<String>,
    resource_name: Option<String>,
    resource_namespace: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ClientConnection {
    kubeconfig: Option<String>,
    accept_content_types: Option<String>,
    content_type: Option<String>,
    qps: Option<f32>,
    burst: Option<i32>,
}

/// Whether the file asks for something other than upstream's default. An empty value
/// stands for the default.
fn differs<T: PartialEq + Default>(set: Option<&T>, default: &T) -> bool {
    set.is_some_and(|set| set != default && *set != T::default())
}

fn text_differs(set: Option<&String>, default: &str) -> bool {
    differs(set, &default.to_owned())
}

/// The settings without effect that the file sets to something else than their defaults.
pub(super) fn settings(file: &File) -> Vec<&'static str> {
    let leader = file.leader_election.as_ref();
    let client = file.client_connection.as_ref();
    let profiling = file.enable_profiling.unwrap_or(true);
    let period = |of: fn(&LeaderElection) -> Option<&Duration>, default: i64| {
        differs(leader.and_then(of), &Duration::from_secs(default))
    };
    let election = |of: fn(&LeaderElection) -> Option<&String>, default: &str| {
        text_differs(leader.and_then(of), default)
    };
    let connection = |of: fn(&ClientConnection) -> Option<&String>, default: &str| {
        text_differs(client.and_then(of), default)
    };
    let settings = [
        ("parallelism", differs(file.parallelism.as_ref(), &16)),
        (
            "leaderElection.leaderElect",
            leader.is_some_and(|leader| leader.leader_elect == Some(false)),
        ),
        (
            "leaderElection.leaseDuration",
            period(|leader| leader.lease_duration.as_ref(), 15),
        ),
        (
            "leaderElection.renewDeadline",
            period(|leader| leader.renew_deadline.as_ref(), 10),
        ),
        (
            "leaderElection.retryPeriod",
            period(|leader| leader.retry_period.as_ref(), 2),
        ),
        (
            "leaderElection.resourceLock",
            election(|leader| leader.resource_lock.as_ref(), "leases"),
        ),
        (
            "leaderElection.resourceName",
            election(|leader| leader.resource_name.as_ref(), "kube-scheduler"),
        ),
        (
            "leaderElection.resourceNamespace",
            election(|leader| leader.resource_namespace.as_ref(), "kube-system"),
        ),
        (
            "clientConnection.kubeconfig",
            connection(|client| client.kubeconfig.as_ref(), ""),
        ),
        (
            "clientConnection.acceptContentTypes",
            connection(|client| client.accept_content_types.as_ref(), ""),
        ),
        (
            "clientConnection.contentType",
            connection(
                |client| client.content_type.as_ref(),
                "application/vnd.kubernetes.protobuf",
            ),
        ),
        (
            "clientConnection.qps",
            differs(client.and_then(|client| client.qps.as_ref()), &50.0),
        ),
        (
            "clientConnection.burst",
            differs(client.and_then(|client| client.burst.as_ref()), &100),
        ),
        ("enableProfiling", !profiling),
        (
            "enableContentionProfiling",
            file.enable_contention_profiling
                .is_some_and(|set| set != profiling),
        ),
        (
            "delayCacheUntilActive",
            file.delay_cache_until_active == Some(true),
        ),
    ];
    let set = settings.into_iter().filter(|(_, differs)| *differs);
    set.map(|(name, _)| name).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[expect(clippy::needless_pass_by_value, reason = "literals at every call")]
    fn named(settings_of_file: Value) -> Vec<&'static str> {
        let mut file = json!({"apiVersion": "v", "kind": "k"});
        file.as_object_mut()
            .unwrap()
            .extend(settings_of_file.as_object().unwrap().clone());
        settings(&serde_json::from_value(file).unwrap())
    }

    #[test]
    fn settings_that_say_what_holds_anyway_are_not_named() {
        assert!(named(json!({})).is_empty());
        let defaults = json!({
            "parallelism": 16,
            "leaderElection": {
                "leaderElect": true, "leaseDuration": "15s", "renewDeadline": "0s",
                "resourceLock": "leases", "resourceName": "",
            },
            "clientConnection": {"kubeconfig": "", "qps": 50, "burst": 0},
            "enableProfiling": true,
            "enableContentionProfiling": true,
            "delayCacheUntilActive": false,
        });
        assert!(named(defaults).is_empty());
    }

    #[test]
    fn settings_that_ask_for_something_else_are_named() {
        let others = json!({
            "parallelism": 4,
            "leaderElection": {"leaderElect": false, "retryPeriod": "5s"},
            "clientConnection": {"kubeconfig": "/etc/kubeconfig", "qps": 100},
            "enableProfiling": false,
            "enableContentionProfiling": false,
            "delayCacheUntilActive": true,
        });
        assert_eq!(
            named(others),
            [
                "parallelism",
                "leaderElection.leaderElect",
                "leaderElection.retryPeriod",
                "clientConnection.kubeconfig",
                "clientConnection.qps",
                "enableProfiling",
                "delayCacheUntilActive",
            ]
        );
    }
}
