//! The stored FlowSchemas and PriorityLevelConfigurations as the dispatcher reads them, and
//! which schema a request falls under.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Deserializer};

use crate::authn::{AUTHENTICATED_GROUP, UNAUTHENTICATED_GROUP, UserInfo};
use crate::authz::PRIVILEGED_GROUP;
use crate::request_info::RequestInfo;

pub const EXEMPT: &str = "exempt";
pub const CATCH_ALL: &str = "catch-all";

const ALL: &str = "*";
const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";
const DEFAULT_PRECEDENCE: i32 = 1000;
const DEFAULT_SHARES: u32 = 30;
const CATCH_ALL_PRECEDENCE: i32 = 10000;
const CATCH_ALL_SHARES: u32 = 5;

fn or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Named {
    #[serde(deserialize_with = "or_default")]
    name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ServiceAccount {
    #[serde(deserialize_with = "or_default")]
    namespace: String,
    #[serde(deserialize_with = "or_default")]
    name: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Subject {
    #[serde(deserialize_with = "or_default")]
    kind: String,
    user: Option<Named>,
    group: Option<Named>,
    service_account: Option<ServiceAccount>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct ResourceRule {
    #[serde(deserialize_with = "or_default")]
    verbs: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    api_groups: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    resources: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    cluster_scope: bool,
    #[serde(deserialize_with = "or_default")]
    namespaces: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct NonResourceRule {
    #[serde(deserialize_with = "or_default")]
    verbs: Vec<String>,
    #[serde(rename = "nonResourceURLs", deserialize_with = "or_default")]
    urls: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Rule {
    #[serde(deserialize_with = "or_default")]
    subjects: Vec<Subject>,
    #[serde(deserialize_with = "or_default")]
    resource_rules: Vec<ResourceRule>,
    #[serde(deserialize_with = "or_default")]
    non_resource_rules: Vec<NonResourceRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Metadata {
    #[serde(deserialize_with = "or_default")]
    name: String,
    #[serde(deserialize_with = "or_default")]
    uid: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Typed {
    #[serde(rename = "type", deserialize_with = "or_default")]
    kind: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Condition {
    #[serde(rename = "type", deserialize_with = "or_default")]
    kind: String,
    #[serde(deserialize_with = "or_default")]
    status: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SchemaStatus {
    #[serde(deserialize_with = "or_default")]
    conditions: Vec<Condition>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct SchemaSpec {
    #[serde(deserialize_with = "or_default")]
    priority_level_configuration: Named,
    matching_precedence: Option<i32>,
    distinguisher_method: Option<Typed>,
    #[serde(deserialize_with = "or_default")]
    rules: Vec<Rule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StoredSchema {
    metadata: Metadata,
    #[serde(deserialize_with = "or_default")]
    spec: SchemaSpec,
    #[serde(deserialize_with = "or_default")]
    status: SchemaStatus,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Queuing {
    #[serde(deserialize_with = "or_default")]
    queues: usize,
    #[serde(deserialize_with = "or_default")]
    hand_size: usize,
    #[serde(deserialize_with = "or_default")]
    queue_length_limit: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LimitResponse {
    #[serde(rename = "type", deserialize_with = "or_default")]
    kind: String,
    queuing: Option<Queuing>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Limited {
    nominal_concurrency_shares: Option<u32>,
    lendable_percent: Option<u32>,
    borrowing_limit_percent: Option<u32>,
    #[serde(deserialize_with = "or_default")]
    limit_response: LimitResponse,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Exempt {
    nominal_concurrency_shares: Option<u32>,
    lendable_percent: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LevelSpec {
    #[serde(rename = "type", deserialize_with = "or_default")]
    kind: String,
    limited: Option<Limited>,
    exempt: Option<Exempt>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StoredLevel {
    metadata: Metadata,
    #[serde(deserialize_with = "or_default")]
    spec: LevelSpec,
}

/// What tells the flows of one schema apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distinguisher {
    None,
    ByUser,
    ByNamespace,
}

#[derive(Debug, Clone)]
pub struct FlowSchema {
    pub name: Arc<str>,
    pub uid: Arc<str>,
    pub precedence: i32,
    /// The name of the priority level requests of this schema go to.
    pub level: Arc<str>,
    pub distinguisher: Distinguisher,
    /// Whether the level is missing; such a schema matches nothing.
    pub dangling: bool,
    /// The `Dangling` condition the stored object carries, if any.
    pub recorded_dangling: Option<bool>,
    rules: Vec<Rule>,
}

/// What a priority level does with a request it has no seat for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// The level has no limit.
    Exempt,
    Reject,
    Queue {
        queues: usize,
        hand_size: usize,
        queue_length_limit: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityLevel {
    pub name: Arc<str>,
    pub uid: Arc<str>,
    pub shares: u32,
    pub lendable_percent: u32,
    /// `None`: the level may borrow as much as there is.
    pub borrowing_limit_percent: Option<u32>,
    pub response: Response,
}

/// The schemas in the order they are tried, and the levels by name. The mandatory
/// `exempt` and `catch-all` objects are part of it whether they are stored or not.
#[derive(Debug, Clone)]
pub struct Configuration {
    /// Grows with every change of the stored objects.
    pub version: u64,
    pub schemas: Vec<FlowSchema>,
    pub levels: BTreeMap<Arc<str>, PriorityLevel>,
}

impl Default for Configuration {
    fn default() -> Self {
        Self::digest(0, Vec::new(), Vec::new())
    }
}

fn group(name: &str) -> Subject {
    Subject {
        kind: "Group".to_owned(),
        group: Some(Named {
            name: name.to_owned(),
        }),
        ..Subject::default()
    }
}

/// Every request of the given groups.
fn everything(groups: &[&str]) -> Rule {
    let all = || vec![ALL.to_owned()];
    Rule {
        subjects: groups.iter().map(|name| group(name)).collect(),
        resource_rules: vec![ResourceRule {
            verbs: all(),
            api_groups: all(),
            resources: all(),
            cluster_scope: true,
            namespaces: all(),
        }],
        non_resource_rules: vec![NonResourceRule {
            verbs: all(),
            urls: all(),
        }],
    }
}

impl FlowSchema {
    /// Reads a stored FlowSchema.
    ///
    /// # Errors
    /// When the bytes are not a FlowSchema.
    pub fn from_stored(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let stored: StoredSchema = serde_json::from_slice(bytes)?;
        let distinguisher = match stored.spec.distinguisher_method.as_ref() {
            Some(method) if method.kind == "ByUser" => Distinguisher::ByUser,
            Some(method) if method.kind == "ByNamespace" => Distinguisher::ByNamespace,
            _ => Distinguisher::None,
        };
        let recorded_dangling = stored
            .status
            .conditions
            .iter()
            .find(|condition| condition.kind == "Dangling")
            .map(|condition| condition.status == "True");
        Ok(Self {
            name: stored.metadata.name.into(),
            uid: stored.metadata.uid.into(),
            precedence: stored
                .spec
                .matching_precedence
                .unwrap_or(DEFAULT_PRECEDENCE),
            level: stored.spec.priority_level_configuration.name.into(),
            distinguisher,
            dangling: false,
            recorded_dangling,
            rules: stored.spec.rules,
        })
    }

    fn mandatory(name: &str, precedence: i32, distinguisher: Distinguisher, rule: Rule) -> Self {
        Self {
            name: name.into(),
            uid: "".into(),
            precedence,
            level: name.into(),
            distinguisher,
            dangling: false,
            recorded_dangling: None,
            rules: vec![rule],
        }
    }

    #[must_use]
    pub fn matches(&self, info: &RequestInfo, user: &UserInfo) -> bool {
        self.rules.iter().any(|rule| rule.matches(info, user))
    }

    /// What tells this request's flow from the others of the schema.
    #[must_use]
    pub fn flow<'a>(&self, info: &'a RequestInfo, user: &'a UserInfo) -> &'a str {
        match self.distinguisher {
            Distinguisher::None => "",
            Distinguisher::ByUser => &user.name,
            Distinguisher::ByNamespace => &info.namespace,
        }
    }
}

impl PriorityLevel {
    /// Reads a stored PriorityLevelConfiguration.
    ///
    /// # Errors
    /// When the bytes are not a PriorityLevelConfiguration.
    pub fn from_stored(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        let stored: StoredLevel = serde_json::from_slice(bytes)?;
        let (name, uid) = (stored.metadata.name.into(), stored.metadata.uid.into());
        if stored.spec.kind == "Exempt" {
            let exempt = stored.spec.exempt.unwrap_or_default();
            return Ok(Self {
                name,
                uid,
                shares: exempt.nominal_concurrency_shares.unwrap_or(0),
                lendable_percent: exempt.lendable_percent.unwrap_or(0),
                borrowing_limit_percent: None,
                response: Response::Exempt,
            });
        }
        let limited = stored.spec.limited.unwrap_or_default();
        let response = match limited.limit_response.queuing {
            Some(queuing) if limited.limit_response.kind == "Queue" => Response::Queue {
                queues: queuing.queues,
                hand_size: queuing.hand_size,
                queue_length_limit: queuing.queue_length_limit,
            },
            _ => Response::Reject,
        };
        Ok(Self {
            name,
            uid,
            shares: limited.nominal_concurrency_shares.unwrap_or(DEFAULT_SHARES),
            lendable_percent: limited.lendable_percent.unwrap_or(0),
            borrowing_limit_percent: limited.borrowing_limit_percent,
            response,
        })
    }

    fn mandatory(name: &str, shares: u32, response: Response) -> Self {
        Self {
            name: name.into(),
            uid: "".into(),
            shares,
            lendable_percent: 0,
            borrowing_limit_percent: None,
            response,
        }
    }
}

impl Configuration {
    /// Orders the schemas, marks those whose level is missing, and adds the mandatory
    /// objects that are not among the given ones.
    #[must_use]
    pub fn digest(version: u64, mut schemas: Vec<FlowSchema>, levels: Vec<PriorityLevel>) -> Self {
        let mut levels: BTreeMap<Arc<str>, PriorityLevel> = levels
            .into_iter()
            .map(|level| (level.name.clone(), level))
            .collect();
        levels
            .entry(EXEMPT.into())
            .or_insert_with(|| PriorityLevel::mandatory(EXEMPT, 0, Response::Exempt));
        levels.entry(CATCH_ALL.into()).or_insert_with(|| {
            PriorityLevel::mandatory(CATCH_ALL, CATCH_ALL_SHARES, Response::Reject)
        });
        if !schemas.iter().any(|schema| &*schema.name == EXEMPT) {
            schemas.push(FlowSchema::mandatory(
                EXEMPT,
                1,
                Distinguisher::None,
                everything(&[PRIVILEGED_GROUP]),
            ));
        }
        if !schemas.iter().any(|schema| &*schema.name == CATCH_ALL) {
            schemas.push(FlowSchema::mandatory(
                CATCH_ALL,
                CATCH_ALL_PRECEDENCE,
                Distinguisher::ByUser,
                everything(&[AUTHENTICATED_GROUP, UNAUTHENTICATED_GROUP]),
            ));
        }
        for schema in &mut schemas {
            schema.dangling = !levels.contains_key(&schema.level);
        }
        schemas.sort_by(|a, b| (a.precedence, &a.name).cmp(&(b.precedence, &b.name)));
        Self {
            version,
            schemas,
            levels,
        }
    }

    /// The first schema that matches the request and its level; the catch-all when none
    /// does. `None` only when the catch-all itself points nowhere.
    #[must_use]
    pub fn classify(
        &self,
        info: &RequestInfo,
        user: &UserInfo,
    ) -> Option<(&FlowSchema, &PriorityLevel)> {
        let usable = || self.schemas.iter().filter(|schema| !schema.dangling);
        let schema = usable()
            .find(|schema| schema.matches(info, user))
            .or_else(|| usable().find(|schema| &*schema.name == CATCH_ALL))?;
        Some((schema, self.levels.get(&schema.level)?))
    }
}

fn contains(wanted: &str, list: &[String]) -> bool {
    matches!(list, [only] if only == ALL) || list.iter().any(|entry| entry == wanted)
}

impl Subject {
    fn matches(&self, user: &UserInfo) -> bool {
        match self.kind.as_str() {
            "User" => self
                .user
                .as_ref()
                .is_some_and(|subject| subject.name == ALL || subject.name == user.name),
            "Group" => self
                .group
                .as_ref()
                .is_some_and(|subject| subject.name == ALL || user.groups.contains(&subject.name)),
            "ServiceAccount" => self.service_account.as_ref().is_some_and(|subject| {
                let Some(account) = user.name.strip_prefix(SERVICE_ACCOUNT_PREFIX) else {
                    return false;
                };
                match account.split_once(':') {
                    Some((namespace, name)) => {
                        namespace == subject.namespace
                            && (subject.name == ALL || name == subject.name)
                    }
                    None => false,
                }
            }),
            _ => false,
        }
    }
}

impl ResourceRule {
    fn matches(&self, info: &RequestInfo) -> bool {
        let resource = if info.subresource.is_empty() {
            contains(&info.resource, &self.resources)
        } else {
            let joined = format!("{}/{}", info.resource, info.subresource);
            contains(&joined, &self.resources)
        };
        if !resource
            || !contains(&info.verb, &self.verbs)
            || !contains(&info.api_group, &self.api_groups)
        {
            return false;
        }
        if info.namespace.is_empty() {
            return self.cluster_scope;
        }
        contains(&info.namespace, &self.namespaces)
    }
}

impl NonResourceRule {
    fn matches(&self, info: &RequestInfo) -> bool {
        contains(&info.verb, &self.verbs)
            && self.urls.iter().any(|url| {
                if url == ALL || *url == info.path {
                    return true;
                }
                let prefix = url.strip_suffix('*').unwrap_or(url);
                if prefix.ends_with('/') {
                    info.path.starts_with(prefix)
                } else {
                    info.path
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/'))
                }
            })
    }
}

impl Rule {
    fn matches(&self, info: &RequestInfo, user: &UserInfo) -> bool {
        if !self.subjects.iter().any(|subject| subject.matches(user)) {
            return false;
        }
        if info.is_resource_request {
            self.resource_rules.iter().any(|rule| rule.matches(info))
        } else {
            self.non_resource_rules
                .iter()
                .any(|rule| rule.matches(info))
        }
    }
}

#[cfg(test)]
mod tests {
    use http::Method;
    use serde_json::json;

    use super::*;

    fn info(method: &Method, path: &str) -> RequestInfo {
        RequestInfo::resolve(method, path, None).unwrap()
    }

    fn user(name: &str, groups: &[&str]) -> UserInfo {
        UserInfo {
            name: name.to_owned(),
            groups: groups.iter().map(ToString::to_string).collect(),
            ..UserInfo::default()
        }
    }

    fn schema(name: &str, precedence: i32, level: &str, rules: &serde_json::Value) -> FlowSchema {
        let stored = json!({
            "metadata": {"name": name, "uid": format!("uid-{name}")},
            "spec": {
                "priorityLevelConfiguration": {"name": level},
                "matchingPrecedence": precedence,
                "distinguisherMethod": {"type": "ByNamespace"},
                "rules": rules,
            },
        });
        FlowSchema::from_stored(stored.to_string().as_bytes()).unwrap()
    }

    fn level(name: &str, spec: &serde_json::Value) -> PriorityLevel {
        let stored =
            json!({"metadata": {"name": name, "uid": format!("uid-{name}")}, "spec": spec});
        PriorityLevel::from_stored(stored.to_string().as_bytes()).unwrap()
    }

    fn queuing(shares: u32) -> serde_json::Value {
        json!({
            "type": "Limited",
            "limited": {
                "nominalConcurrencyShares": shares,
                "lendablePercent": 50,
                "limitResponse": {
                    "type": "Queue",
                    "queuing": {"queues": 8, "handSize": 2, "queueLengthLimit": 5},
                },
            },
        })
    }

    #[test]
    fn a_stored_level_is_read_with_its_defaults() {
        let read = level("workload", &queuing(40));
        assert_eq!(read.shares, 40);
        assert_eq!(read.lendable_percent, 50);
        assert_eq!(read.borrowing_limit_percent, None);
        assert_eq!(
            read.response,
            Response::Queue {
                queues: 8,
                hand_size: 2,
                queue_length_limit: 5
            }
        );
        let rejecting = level(
            "strict",
            &json!({"type": "Limited", "limited": {"limitResponse": {"type": "Reject"}}}),
        );
        assert_eq!(rejecting.shares, 30);
        assert_eq!(rejecting.response, Response::Reject);
        let exempt = level("free", &json!({"type": "Exempt"}));
        assert_eq!(exempt.response, Response::Exempt);
        assert_eq!(exempt.shares, 0);
    }

    #[test]
    fn the_mandatory_objects_are_there_without_being_stored() {
        let configuration = Configuration::default();
        let admin = user("admin", &["system:masters", "system:authenticated"]);
        let jane = user("jane", &["system:authenticated"]);
        let nobody = user("system:anonymous", &["system:unauthenticated"]);
        let pods = info(&Method::GET, "/api/v1/namespaces/default/pods");
        let (schema, level) = configuration.classify(&pods, &admin).unwrap();
        assert_eq!((&*schema.name, level.response), (EXEMPT, Response::Exempt));
        for user in [&jane, &nobody] {
            let (schema, level) = configuration.classify(&pods, user).unwrap();
            assert_eq!(
                (&*schema.name, level.response),
                (CATCH_ALL, Response::Reject)
            );
            assert_eq!(schema.flow(&pods, user), user.name);
        }
    }

    #[test]
    fn the_schema_of_lowest_precedence_that_matches_wins_and_names_break_ties() {
        let pods = json!([{
            "subjects": [{"kind": "Group", "group": {"name": "system:authenticated"}}],
            "resourceRules": [{
                "verbs": ["get", "list"],
                "apiGroups": [""],
                "resources": ["pods", "pods/status"],
                "namespaces": ["default"],
            }],
        }]);
        let configuration = Configuration::digest(
            7,
            vec![
                schema("late", 500, "workload", &pods),
                schema("b-early", 200, "workload", &pods),
                schema("a-early", 200, "workload", &pods),
            ],
            vec![level("workload", &queuing(40))],
        );
        let jane = user("jane", &["system:authenticated"]);
        let chosen = |method: &Method, path: &str| {
            let request = info(method, path);
            let (schema, _) = configuration.classify(&request, &jane).unwrap();
            schema.name.to_string()
        };
        assert_eq!(
            chosen(&Method::GET, "/api/v1/namespaces/default/pods"),
            "a-early"
        );
        assert_eq!(
            chosen(&Method::GET, "/api/v1/namespaces/default/pods/web/status"),
            "a-early"
        );
        // Another verb, namespace, subresource or scope is another matter.
        for (method, path) in [
            (Method::POST, "/api/v1/namespaces/default/pods"),
            (Method::GET, "/api/v1/namespaces/other/pods"),
            (Method::GET, "/api/v1/namespaces/default/pods/web/log"),
            (Method::GET, "/api/v1/pods"),
            (Method::GET, "/apis/apps/v1/namespaces/default/deployments"),
            (Method::GET, "/healthz"),
        ] {
            assert_eq!(chosen(&method, path), CATCH_ALL, "{method} {path}");
        }
        let request = info(&Method::GET, "/api/v1/namespaces/default/pods");
        let (schema, _) = configuration.classify(&request, &jane).unwrap();
        assert_eq!(schema.flow(&request, &jane), "default");
    }

    #[test]
    fn subjects_are_users_groups_and_service_accounts() {
        let everything = |subject: serde_json::Value| {
            json!([{
                "subjects": [subject],
                "resourceRules": [{
                    "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"],
                    "clusterScope": true, "namespaces": ["*"],
                }],
            }])
        };
        let account = |name: &str| {
            json!({
                "kind": "ServiceAccount",
                "serviceAccount": {"namespace": "kube-system", "name": name},
            })
        };
        let jane = json!({"kind": "User", "user": {"name": "jane"}});
        let configuration = Configuration::digest(
            1,
            vec![
                schema("one-user", 100, "workload", &everything(jane)),
                schema(
                    "one-account",
                    200,
                    "workload",
                    &everything(account("builder")),
                ),
                schema("a-namespace", 300, "workload", &everything(account("*"))),
            ],
            vec![level("workload", &queuing(40))],
        );
        let nodes = info(&Method::GET, "/api/v1/nodes");
        let chosen = |name: &str| {
            let requester = user(name, &["system:authenticated"]);
            let (schema, _) = configuration.classify(&nodes, &requester).unwrap();
            schema.name.to_string()
        };
        assert_eq!(chosen("jane"), "one-user");
        assert_eq!(chosen("joe"), CATCH_ALL);
        assert_eq!(
            chosen("system:serviceaccount:kube-system:builder"),
            "one-account"
        );
        assert_eq!(
            chosen("system:serviceaccount:kube-system:other"),
            "a-namespace"
        );
        assert_eq!(
            chosen("system:serviceaccount:kube-system-2:builder"),
            CATCH_ALL
        );
    }

    #[test]
    fn non_resource_urls_match_whole_or_as_a_prefix() {
        let rule = |urls: &[&str]| NonResourceRule {
            verbs: vec!["get".to_owned()],
            urls: urls.iter().map(ToString::to_string).collect(),
        };
        let matches = |urls: &[&str], path: &str| rule(urls).matches(&info(&Method::GET, path));
        assert!(matches(&["/healthz"], "/healthz"));
        assert!(matches(&["/healthz"], "/healthz/etcd"));
        assert!(!matches(&["/healthz"], "/healthzz"));
        assert!(matches(&["/apis/*"], "/apis/apps"));
        assert!(!matches(&["/apis/*"], "/api"));
        assert!(matches(&["*"], "/version"));
        assert!(!rule(&["*"]).matches(&info(&Method::POST, "/version")));
    }

    #[test]
    fn a_schema_whose_level_is_missing_dangles_and_matches_nothing() {
        let everyone = json!([{
            "subjects": [{"kind": "Group", "group": {"name": "*"}}],
            "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}],
        }]);
        let configuration = Configuration::digest(
            1,
            vec![schema("lost", 10, "nowhere", &everyone)],
            Vec::new(),
        );
        let lost = configuration
            .schemas
            .iter()
            .find(|schema| &*schema.name == "lost")
            .unwrap();
        assert!(lost.dangling);
        assert_eq!(lost.recorded_dangling, None);
        let jane = user("jane", &["system:authenticated"]);
        let version = info(&Method::GET, "/version");
        let (schema, _) = configuration.classify(&version, &jane).unwrap();
        assert_eq!(&*schema.name, CATCH_ALL);
    }
}
