use std::sync::Mutex;

use super::*;
use crate::authz::{Authorization, Decision};

/// Allows what the predicate allows and notes every question as
/// `verb group/resource/subresource namespace/name`.
struct Permissions<F> {
    allow: F,
    asked: Mutex<Vec<String>>,
}

impl<F: Fn(&Attributes<'_>) -> bool> Permissions<F> {
    fn new(allow: F) -> Self {
        Self {
            allow,
            asked: Mutex::default(),
        }
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

impl<F: Fn(&Attributes<'_>) -> bool + Send + Sync> Authorizer for Permissions<F> {
    fn authorize(&self, a: &Attributes<'_>) -> Authorization {
        self.asked.lock().unwrap().push(format!(
            "{} {}/{}/{} {}/{}",
            a.verb, a.api_group, a.resource, a.subresource, a.namespace, a.name
        ));
        Authorization {
            decision: if (self.allow)(a) {
                Decision::Allow
            } else {
                Decision::NoOpinion
            },
            reason: "deny by default".to_owned(),
            error: String::new(),
        }
    }
}

fn permitted(a: &Attributes<'_>) -> bool {
    let user = a.user.name.as_str();
    let group = a.user.groups.first().map_or("", String::as_str);
    let on = a.verb.starts_with("impersonate-on:")
        && (a.verb.ends_with("list") || a.verb.ends_with("get"));
    on || match (a.verb, a.resource) {
        ("impersonate:serviceaccount", "serviceaccounts") => user == "sa-impersonater",
        ("impersonate:arbitrary-node", "nodes") => {
            user == "node-impersonater" || user == "system:serviceaccount:default:node"
        }
        ("impersonate:associated-node", "nodes") => group == "associate-node-impersonater",
        ("impersonate:user-info", "users") => [
            "user-impersonater",
            "many-groups-impersonater",
            "many-extras-impersonater",
            "mixed-impersonater",
        ]
        .contains(&user),
        ("impersonate:user-info", "uids") => user == "user-impersonater",
        ("impersonate:user-info", "groups") => {
            group == "group-impersonater"
                || (user == "many-groups-impersonater" && a.name == "*")
                || (user == "mixed-impersonater" && a.name != "*")
        }
        ("impersonate:user-info", "userextras") => {
            (group == "extra-setter-scopes" && a.subresource == "pandas.io/scopes")
                || (user == "many-extras-impersonater" && a.subresource == "*" && a.name == "*")
                || (user == "mixed-impersonater" && a.subresource == "tags.io/env" && a.name != "*")
        }
        ("impersonate", _) => user == "legacy-impersonater",
        _ => false,
    }
}

fn identity(name: &str, groups: &[&str]) -> UserInfo {
    UserInfo {
        name: name.to_owned(),
        groups: groups.iter().map(|&g| g.to_owned()).collect(),
        ..UserInfo::default()
    }
}

fn extra(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
    entries
        .iter()
        .map(|(key, values)| {
            let values = values.iter().map(|&v| v.to_owned()).collect();
            ((*key).to_owned(), values)
        })
        .collect()
}

fn pod<'a>(user: &'a UserInfo, verb: &'a str) -> Attributes<'a> {
    Attributes {
        user,
        verb,
        is_resource_request: true,
        path: "",
        namespace: "bar",
        api_group: "",
        api_version: "v1",
        resource: "pods",
        subresource: "",
        name: "foo",
        field_selector: "",
        label_selector: "",
    }
}

/// The outcome, the message of a refusal and the questions asked on the way.
fn attempt(
    requester: &UserInfo,
    wanted: &UserInfo,
    verb: &str,
) -> (Result<Impersonated, String>, Vec<String>) {
    let permissions = Permissions::new(permitted);
    let outcome = authorize(&permissions, wanted, &pod(requester, verb)).map_err(|status| {
        assert_eq!(status.code, 403);
        status.message
    });
    (outcome, permissions.asked())
}

fn allowed(requester: &UserInfo, wanted: &UserInfo, constraint: Option<&str>) -> Vec<String> {
    let (outcome, asked) = attempt(requester, wanted, "get");
    let outcome = outcome.unwrap();
    assert_eq!(outcome.constraint, constraint);
    assert_eq!(outcome.user.name, wanted.name);
    assert_eq!(outcome.user.uid, wanted.uid);
    assert_eq!(outcome.user.extra, wanted.extra);
    asked
}

#[test]
fn a_refusal_names_the_permission_of_the_first_mode_that_fits() {
    let cases = [
        (
            identity("tester", &[]),
            identity("anyone", &[]),
            "get",
            "users.authentication.k8s.io \"anyone\" is forbidden: User \"tester\" cannot \
             impersonate:user-info resource \"users\" in API group \"authentication.k8s.io\" at \
             the cluster scope: deny by default",
        ),
        (
            identity("user-impersonater", &[]),
            identity("anyone", &[]),
            "create",
            "pods \"foo\" is forbidden: User \"user-impersonater\" cannot \
             impersonate-on:user-info:create resource \"pods\" in API group \"\" in the namespace \
             \"bar\": deny by default",
        ),
        (
            identity("sa-impersonater", &[]),
            identity("system:node:node1", &[]),
            "get",
            "nodes.authentication.k8s.io \"node1\" is forbidden: User \"sa-impersonater\" cannot \
             impersonate:arbitrary-node resource \"nodes\" in API group \"authentication.k8s.io\" \
             at the cluster scope: deny by default",
        ),
        (
            identity("node-impersonater", &[]),
            identity("system:node:node1", &[]),
            "create",
            "pods \"foo\" is forbidden: User \"node-impersonater\" cannot \
             impersonate-on:arbitrary-node:create resource \"pods\" in API group \"\" in the \
             namespace \"bar\": deny by default",
        ),
        (
            identity("user-impersonater", &["group-impersonater"]),
            identity("system:admin", &["system:masters"]),
            "get",
            "groups.authentication.k8s.io \"system:masters\" is forbidden: User \
             \"user-impersonater\" cannot impersonate:user-info resource \"groups\" in API group \
             \"authentication.k8s.io\" at the cluster scope: impersonating the system:masters \
             group is not allowed",
        ),
    ];
    for (requester, wanted, verb, message) in cases {
        let (outcome, _) = attempt(&requester, &wanted, verb);
        assert_eq!(outcome.unwrap_err(), message);
    }
}

#[test]
fn an_extra_value_needs_its_own_permission() {
    let requester = identity("user-impersonater", &["group-impersonater"]);
    let mut wanted = identity("system:admin", &["some-group"]);
    wanted.extra = extra(&[("pandas.io/scopes", &["scope-a", "scope-b"])]);
    let (outcome, _) = attempt(&requester, &wanted, "get");
    assert_eq!(
        outcome.unwrap_err(),
        "userextras.authentication.k8s.io \"scope-a\" is forbidden: User \"user-impersonater\" \
         cannot impersonate:user-info resource \"userextras/pandas.io/scopes\" in API group \
         \"authentication.k8s.io\" at the cluster scope: deny by default"
    );

    let requester = identity("user-impersonater", &["extra-setter-scopes"]);
    wanted.groups.clear();
    let asked = allowed(&requester, &wanted, Some("impersonate:user-info"));
    assert_eq!(
        asked,
        [
            "impersonate-on:user-info:get /pods/ bar/foo",
            "impersonate:user-info authentication.k8s.io/users/ /system:admin",
            "impersonate:user-info authentication.k8s.io/userextras/pandas.io/scopes /scope-a",
            "impersonate:user-info authentication.k8s.io/userextras/pandas.io/scopes /scope-b",
        ]
    );
}

#[test]
fn the_uid_is_checked_too() {
    let requester = identity("user-impersonater", &[]);
    let mut wanted = identity("anyone", &[]);
    wanted.uid = "1234".to_owned();
    let asked = allowed(&requester, &wanted, Some("impersonate:user-info"));
    assert_eq!(
        asked[2],
        "impersonate:user-info authentication.k8s.io/uids/ /1234"
    );
}

#[test]
fn a_service_account_comes_with_its_groups() {
    let requester = identity("sa-impersonater", &[]);
    let wanted = identity("system:serviceaccount:default:default", &[]);
    let (outcome, asked) = attempt(&requester, &wanted, "list");
    let outcome = outcome.unwrap();
    assert_eq!(outcome.constraint, Some("impersonate:serviceaccount"));
    assert_eq!(
        outcome.user.groups,
        [
            "system:serviceaccounts",
            "system:serviceaccounts:default",
            "system:authenticated"
        ]
    );
    assert_eq!(
        asked,
        [
            "impersonate-on:serviceaccount:list /pods/ bar/foo",
            "impersonate:serviceaccount authentication.k8s.io/serviceaccounts/ default/default",
        ]
    );
}

#[test]
fn nodes_and_service_accounts_are_impersonated_by_name_only() {
    let node_requester = identity("node-impersonater", &[]);
    let node = identity("system:node:node1", &[]);
    let (outcome, _) = attempt(&node_requester, &node, "get");
    assert_eq!(
        outcome.unwrap().user.groups,
        ["system:nodes", "system:authenticated"]
    );
    let sa_requester = identity("sa-impersonater", &[]);
    let account = identity("system:serviceaccount:default:default", &[]);
    for (requester, plain) in [(node_requester, node), (sa_requester, account)] {
        let mut with_uid = plain.clone();
        with_uid.uid = "1".to_owned();
        let mut with_groups = plain.clone();
        with_groups.groups = vec!["system:nodes".to_owned()];
        let mut with_extra = plain;
        with_extra.extra = extra(&[("example.com/a", &["b"])]);
        for wanted in [with_uid, with_groups, with_extra] {
            assert!(attempt(&requester, &wanted, "get").0.is_err());
        }
    }
}

#[test]
fn a_service_account_acts_as_the_node_it_runs_on() {
    let on = |nodes: &[&str]| UserInfo {
        extra: extra(&[
            (NODE_NAME_KEY, nodes),
            ("authentication.kubernetes.io/pod-name", &["agent"]),
        ]),
        ..identity(
            "system:serviceaccount:default:default",
            &["associate-node-impersonater"],
        )
    };
    let node = identity("system:node:node1", &[]);
    let asked = allowed(&on(&["node1"]), &node, Some("impersonate:associated-node"));
    assert_eq!(
        asked,
        [
            "impersonate-on:associated-node:get /pods/ bar/foo",
            "impersonate:associated-node authentication.k8s.io/nodes/ /*",
        ]
    );
    for nodes in [&["node2"][..], &["node1", "node1"], &[]] {
        let (outcome, asked) = attempt(&on(nodes), &node, "get");
        assert!(outcome.is_err());
        assert!(!asked.iter().any(|q| q.contains("associated-node")));
    }
    // A user who is no service account cannot claim a node.
    let mut user = on(&["node1"]);
    user.name = "user-impersonater".to_owned();
    let (outcome, _) = attempt(&user, &node, "get");
    assert_eq!(
        outcome.unwrap_err(),
        "nodes.authentication.k8s.io \"node1\" is forbidden: User \"user-impersonater\" cannot \
         impersonate:arbitrary-node resource \"nodes\" in API group \"authentication.k8s.io\" at \
         the cluster scope: deny by default"
    );
}

#[test]
fn the_associated_node_is_authorized_without_the_values_of_the_requester() {
    let requester = UserInfo {
        extra: extra(&[(NODE_NAME_KEY, &["node1"]), ("a.io/b", &["c"])]),
        ..identity("system:serviceaccount:default:default", &[])
    };
    let permissions = Permissions::new(|a: &Attributes<'_>| {
        !a.verb.contains("associated-node")
            || a.user.extra == extra(&[(ASSOCIATED_NODE_KEYS, &["a.io/b", NODE_NAME_KEY])])
    });
    let node = identity("system:node:node1", &[]);
    let outcome = authorize(&permissions, &node, &pod(&requester, "get")).unwrap();
    assert_eq!(outcome.constraint, Some("impersonate:associated-node"));
}

#[test]
fn many_groups_or_extra_values_are_first_asked_for_at_once() {
    let groups = ["g1", "g2", "g3", "g4"];
    let requester = identity("many-groups-impersonater", &[]);
    let asked = allowed(
        &requester,
        &identity("bob", &groups),
        Some("impersonate:user-info"),
    );
    assert_eq!(
        asked[2..],
        ["impersonate:user-info authentication.k8s.io/groups/ /*"]
    );
    let (outcome, _) = attempt(&requester, &identity("bob", &groups[..3]), "get");
    assert!(outcome.is_err(), "three are asked for one by one");

    let requester = identity("many-extras-impersonater", &[]);
    let mut wanted = identity("bob", &[]);
    wanted.extra = extra(&[("a.io/a", &["1", "2"]), ("a.io/b", &["1", "2"])]);
    let asked = allowed(&requester, &wanted, Some("impersonate:user-info"));
    assert_eq!(
        asked[2..],
        ["impersonate:user-info authentication.k8s.io/userextras/* /*"]
    );

    let requester = identity("mixed-impersonater", &[]);
    let mut wanted = identity("bob", &groups);
    wanted.extra = extra(&[("tags.io/env", &["a", "b", "c", "d"])]);
    let asked = allowed(&requester, &wanted, Some("impersonate:user-info"));
    assert_eq!(asked.len(), 2 + 5 + 5);
}

#[test]
fn some_groups_and_extra_fields_are_never_allowed_narrowly() {
    let anything = |a: &Attributes<'_>| a.verb != "impersonate";
    let requester = identity("anyone", &[]);
    let with_groups = |groups: &[&str]| identity("bob", groups);
    let with_extra = |entries: &[(&str, &[&str])]| UserInfo {
        extra: extra(entries),
        ..identity("bob", &[])
    };
    let cases = [
        (
            with_groups(&["a", "b", "c", ""]),
            "impersonating the empty string group is not allowed",
        ),
        (
            with_groups(&["a", "b", "c", "system:masters"]),
            "impersonating the system:masters group is not allowed",
        ),
        (
            with_groups(&["a", "b", "c", "vibernetes:cluster-admins"]),
            "impersonating a group of the server itself is not allowed",
        ),
        (
            identity("vibernetes:manifests", &[]),
            "impersonating a user of the server itself is not allowed",
        ),
        (
            with_extra(&[("", &["v"])]),
            "impersonating the empty string key in extra is not allowed",
        ),
        (
            with_extra(&[("scopes", &["v"])]),
            "impersonating an invalid key in extra is not allowed",
        ),
        (
            with_extra(&[("example.com/Scopes", &["v"])]),
            "impersonating a non-lowercase key in extra is not allowed",
        ),
        (
            with_extra(&[("example.com/scopes", &[])]),
            "impersonating empty values in extra is not allowed",
        ),
        (
            with_extra(&[("example.com/scopes", &["v", ""])]),
            "impersonating the empty string value in extra is not allowed",
        ),
    ];
    for (wanted, reason) in cases {
        let permissions = Permissions::new(anything);
        let refused = authorize(&permissions, &wanted, &pod(&requester, "get")).unwrap_err();
        assert!(refused.message.contains(reason), "{}", refused.message);
    }
}

#[test]
fn the_verb_impersonate_still_allows_everything_it_did() {
    let requester = identity("legacy-impersonater", &[]);
    let mut wanted = identity("system:admin", &["system:masters"]);
    wanted.uid = "7".to_owned();
    wanted.extra = extra(&[("scopes", &["a"])]);
    let (outcome, asked) = attempt(&requester, &wanted, "delete");
    let outcome = outcome.unwrap();
    assert_eq!(outcome.constraint, None);
    assert_eq!(
        outcome.user.groups,
        ["system:masters", "system:authenticated"]
    );
    assert_eq!(
        asked,
        [
            "impersonate-on:user-info:delete /pods/ bar/foo",
            "impersonate /users/ /system:admin",
            "impersonate authentication.k8s.io/uids/ /7",
            "impersonate /groups/ /system:masters",
            "impersonate authentication.k8s.io/userextras/scopes /a",
        ]
    );
    let account = identity("system:serviceaccount:default:default", &[]);
    let (_, asked) = attempt(&requester, &account, "delete");
    assert_eq!(
        asked[1..],
        ["impersonate /serviceaccounts/ default/default"]
    );
    let node = identity("system:node:node1", &[]);
    let (outcome, _) = attempt(&requester, &node, "delete");
    assert_eq!(outcome.unwrap().user.groups, ["system:authenticated"]);
}

#[test]
fn the_group_for_whether_somebody_is_authenticated_is_added() {
    let requester = identity("legacy-impersonater", &[]);
    for (wanted, groups) in [
        (
            identity(ANONYMOUS_USER, &[]),
            &["system:unauthenticated"][..],
        ),
        (identity("jane", &[]), &["system:authenticated"][..]),
        (
            identity("jane", &["system:unauthenticated"]),
            &["system:unauthenticated"][..],
        ),
        (
            identity("jane", &["devs", "system:authenticated"]),
            &["devs", "system:authenticated"][..],
        ),
    ] {
        let (outcome, _) = attempt(&requester, &wanted, "delete");
        assert_eq!(outcome.unwrap().user.groups, groups);
    }
}

fn headers(entries: &[(&'static str, &[u8])]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in entries {
        headers.append(*name, HeaderValue::from_bytes(value).unwrap());
    }
    headers
}

#[test]
fn the_headers_are_read_and_taken_off() {
    let mut given = headers(&[
        ("accept", b"*/*"),
        ("impersonate-user", "jürgen".as_bytes()),
        ("impersonate-uid", b"1"),
        ("impersonate-group", b"a"),
        ("impersonate-group", b"b"),
        ("impersonate-extra-example.com%2fscopes", b"x"),
        ("impersonate-extra-example.com%2fscopes", b"y"),
        ("impersonate-extra-not%zzencoded", b"z"),
    ]);
    let wanted = requested(&mut given).unwrap().unwrap();
    assert_eq!(wanted.name, "jürgen");
    assert_eq!(wanted.uid, "1");
    assert_eq!(wanted.groups, ["a", "b"]);
    assert_eq!(
        wanted.extra,
        extra(&[
            ("example.com/scopes", &["x", "y"]),
            ("not%zzencoded", &["z"])
        ])
    );
    assert_eq!(given, headers(&[("accept", b"*/*")]));
}

#[test]
fn a_request_without_a_user_to_act_as() {
    let mut plain = headers(&[("accept", b"*/*")]);
    assert_eq!(requested(&mut plain).unwrap(), None);
    for name in [
        "impersonate-uid",
        "impersonate-group",
        "impersonate-extra-scopes",
    ] {
        let status = requested(&mut headers(&[(name, b"x")])).unwrap_err();
        assert_eq!(status.code, 400, "{name}");
    }
}

#[test]
fn a_user_and_a_uid_are_named_once() {
    for given in [
        &[("impersonate-user", &b""[..])][..],
        &[("impersonate-uid", b"")],
        &[("impersonate-user", b"jane"), ("impersonate-uid", b"")],
        &[("impersonate-user", b"jane"), ("impersonate-user", b"joe")],
        &[("impersonate-user", b"jane"), ("impersonate-user", b"")],
        &[
            ("impersonate-user", b"jane"),
            ("impersonate-uid", b"1"),
            ("impersonate-uid", b"1"),
        ],
    ] {
        let status = requested(&mut headers(given)).unwrap_err();
        assert_eq!(status.code, 400, "{given:?}");
    }
}

#[test]
fn an_unreadable_header_is_refused() {
    for name in [
        "impersonate-user",
        "impersonate-uid",
        "impersonate-group",
        "impersonate-extra-scopes",
    ] {
        let mut given = headers(&[("impersonate-user", b"jane"), (name, b"\xff")]);
        if name == "impersonate-user" {
            given = headers(&[(name, b"\xff")]);
        }
        assert_eq!(requested(&mut given).unwrap_err().code, 400, "{name}");
    }
}
