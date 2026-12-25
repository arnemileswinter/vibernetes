use std::sync::LazyLock;

use serde_json::{Value, json};
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, Validity};

use super::*;
use crate::remote::testing::temporary;

/// The authority of the issuers here, so that nothing depends on those of the system.
static AUTHORITY: LazyLock<String> = LazyLock::new(|| {
    let validity = Validity {
        not_before: 0,
        not_after: 4_000_000_000,
    };
    let (authority, _) =
        CertificateAuthority::generate(KeyType::DEFAULT, "issuer-ca", validity).unwrap();
    crate::pki::pem_encode("CERTIFICATE", authority.certificate())
});

fn parse_all(jwt: &Value, disallowed: &[&str]) -> Result<Vec<Issuer>, String> {
    let document = json!({
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "AuthenticationConfiguration",
        "jwt": jwt,
    });
    let disallowed: Vec<String> = disallowed.iter().map(ToString::to_string).collect();
    parse(document.to_string().as_bytes(), &disallowed).map_err(|e| e.to_string())
}

/// What is wrong with the first of these issuers, without the path to it.
fn refusal(jwt: &Value) -> String {
    let error = parse_all(&json!([jwt]), &[]).err().unwrap_or_default();
    error.replace("jwt[0].", "")
}

/// An issuer with these fields put over valid ones.
fn with(part: &str, fields: &Value) -> Value {
    let mut jwt = json!({
        "issuer": {
            "url": "https://issuer-url",
            "audiences": ["audience"],
            "certificateAuthority": *AUTHORITY,
        },
        "claimMappings": {"username": {"claim": "sub", "prefix": ""}},
    });
    match fields.as_object() {
        Some(fields) => {
            for (name, value) in fields {
                jwt[part][name] = value.clone();
            }
        }
        None => jwt[part] = fields.clone(),
    }
    jwt
}

#[test]
fn documents() {
    assert!(parse_all(&json!([]), &[]).unwrap().is_empty());
    let valid = with("issuer", &json!({}));
    assert_eq!(
        parse_all(&json!([valid]), &["https://own"]).unwrap().len(),
        1
    );
    assert_eq!(
        parse_all(&json!([valid, valid]), &[]).err().unwrap(),
        r#"jwt[1].issuer.url: Duplicate value: "https://issuer-url""#
    );
    assert_eq!(
        parse_all(&json!([valid]), &["a", "https://issuer-url"])
            .err()
            .unwrap(),
        "jwt[0].issuer.url: Invalid value: \"https://issuer-url\": URL must not overlap with \
         disallowed issuers: [a https://issuer-url]"
    );
    let many = vec![valid; 65];
    assert!(
        parse_all(&json!(many), &[])
            .err()
            .unwrap()
            .contains("Too many")
    );
    let discovery = |url: &str| {
        with(
            "issuer",
            &json!({"url": url, "discoveryURL": "https://discovery-url/x"}),
        )
    };
    assert_eq!(
        parse_all(
            &json!([discovery("https://a"), discovery("https://b")]),
            &[]
        )
        .err()
        .unwrap(),
        r#"jwt[1].issuer.discoveryURL: Duplicate value: "https://discovery-url/x""#
    );
    assert!(refusal(&with("issuer", &json!({"unknown": 1}))).contains("strict decoding error"));
}

#[test]
fn anonymous_requests_are_not_opened_by_the_file() {
    let read = |anonymous: Value| {
        let document = json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "AuthenticationConfiguration",
            "anonymous": anonymous,
        });
        parse(document.to_string().as_bytes(), &[]).map(|issuers| issuers.len())
    };
    assert_eq!(read(json!({"enabled": false})).unwrap(), 0);
    assert!(read(json!({"enabled": true})).is_err());
    assert!(read(json!({"enabled": true, "conditions": [{"path": "/livez"}]})).is_err());
    assert!(read(json!({"enabled": false, "conditions": [{"path": "/livez"}]})).is_err());
}

#[test]
fn issuer_urls() {
    for (url, want) in [
        ("", "issuer.url: Required value"),
        (
            "https://issuer-url:invalid-port",
            r#"issuer.url: Invalid value: "https://issuer-url:invalid-port": invalid port after host"#,
        ),
        (
            "http://issuer-url",
            r#"issuer.url: Invalid value: "http://issuer-url": URL scheme must be https"#,
        ),
        (
            "https://user:pass@issuer-url",
            "issuer.url: Invalid value: \"https://user:pass@issuer-url\": URL must not contain \
             a username or password",
        ),
        (
            "https://issuer-url?query",
            r#"issuer.url: Invalid value: "https://issuer-url?query": URL must not contain a query"#,
        ),
        (
            "https://issuer-url#fragment",
            "issuer.url: Invalid value: \"https://issuer-url#fragment\": URL must not contain a \
             fragment",
        ),
        ("https://issuer-url", ""),
        ("https://issuer-url:8443/path", ""),
        ("https://[::1]:8443", ""),
        ("https://[::1]", ""),
    ] {
        assert_eq!(
            refusal(&with("issuer", &json!({"url": url}))),
            want,
            "{url}"
        );
    }
}

#[test]
fn discovery_urls() {
    let same = "discoveryURL must be different from URL";
    for (issuer, discovery, want) in [
        ("https://issuer-url", "", ""),
        ("https://issuer-url", "https://oidc.oidc-namespace.svc", ""),
        (
            "https://issuer-url",
            "https://oidc.oidc-namespace.svc/path",
            "",
        ),
        (
            "https://issuer-url",
            "http://oidc",
            "URL scheme must be https",
        ),
        (
            "https://issuer-url",
            "https://oidc?query",
            "URL must not contain a query",
        ),
        (
            "https://issuer-url",
            "https://oidc#f",
            "URL must not contain a fragment",
        ),
        ("https://issuer-url", "https://issuer-url", same),
        ("https://issuer-url", "https://issuer-url/", same),
        ("https://issuer-url", "https://issuer-url///", same),
        ("https://issuer-url/", "https://issuer-url", same),
    ] {
        let refusal = refusal(&with(
            "issuer",
            &json!({"url": issuer, "discoveryURL": discovery}),
        ));
        let want = match want {
            "" => String::new(),
            want => format!("issuer.discoveryURL: Invalid value: \"{discovery}\": {want}"),
        };
        assert_eq!(refusal, want, "{issuer} {discovery}");
    }
}

#[test]
fn audiences() {
    for (audiences, policy, want) in [
        (
            json!([]),
            "",
            "issuer.audiences: Required value: at least one jwt[0].issuer.audiences is required",
        ),
        (json!([""]), "", "issuer.audiences[0]: Required value"),
        (
            json!(["audience"]),
            "MatchExact",
            "issuer.audienceMatchPolicy: Invalid value: \"MatchExact\": audienceMatchPolicy must \
             be empty or MatchAny for single audience",
        ),
        (json!(["audience"]), "", ""),
        (json!(["audience"]), "MatchAny", ""),
        (
            json!(["audience", "audience"]),
            "MatchAny",
            r#"issuer.audiences[1]: Duplicate value: "audience""#,
        ),
        (
            json!(["audience1", "audience2"]),
            "",
            "issuer.audienceMatchPolicy: Invalid value: \"\": audienceMatchPolicy must be \
             MatchAny for multiple audiences",
        ),
        (json!(["audience1", "audience2"]), "MatchAny", ""),
    ] {
        let fields = json!({"audiences": audiences, "audienceMatchPolicy": policy});
        let want = want.replace("jwt[0].", "");
        assert_eq!(
            refusal(&with("issuer", &fields)),
            want,
            "{audiences} {policy}"
        );
    }
}

#[test]
fn authorities_and_egress() {
    let refusal = |fields: Value| refusal(&with("issuer", &fields));
    assert_eq!(
        refusal(json!({"certificateAuthority": "invalid"})),
        "issuer.certificateAuthority: Invalid value: \"<omitted>\": data does not contain any \
         valid RSA or ECDSA certificates"
    );
    assert_eq!(
        refusal(json!({"egressSelectorType": "panda"})),
        "issuer.egressSelectorType: Invalid value: \"panda\": egress selector must be either \
         controlplane or cluster"
    );
    assert!(refusal(json!({"egressSelectorType": "cluster"})).contains("this server has none"));
}

#[test]
fn claim_validation_rules() {
    let refusal = |rules: Value| refusal(&with("claimValidationRules", &rules));
    for (rules, want) in [
        (
            json!([{}]),
            "[0]: Required value: claim or expression is required",
        ),
        (
            json!([{"claim": "claim", "expression": "expression"}]),
            r#"[0]: Invalid value: "claim": claim and expression can't both be set"#,
        ),
        (
            json!([{"claim": "claim", "message": "message"}]),
            r#"[0].message: Invalid value: "message": may not be specified when claim is set"#,
        ),
        (
            json!([{"expression": "claims.foo == 'bar'", "requiredValue": "value"}]),
            "[0].requiredValue: Invalid value: \"value\": may not be specified when expression \
             is set",
        ),
        (
            json!([{"claim": "claim"}, {"claim": "claim"}]),
            r#"[1].claim: Duplicate value: "claim""#,
        ),
        (
            json!([{"expression": "claims.foo == 'bar'"}, {"expression": "claims.foo == 'bar'"}]),
            r#"[1].expression: Duplicate value: "claims.foo == 'bar'""#,
        ),
        (
            json!([{"expression": "'text'"}]),
            r#"[0].expression: Invalid value: "'text'": must evaluate to bool but got string"#,
        ),
    ] {
        assert_eq!(refusal(rules), format!("claimValidationRules{want}"));
    }
    let undeclared = refusal(json!([{"expression": "foo.bar"}]));
    assert!(undeclared.contains("compilation failed: ERROR: <input>:1:1: undeclared reference"));
    let valid = json!([
        {"claim": "claim1", "requiredValue": "value1"},
        {"claim": "claim2", "requiredValue": "value2"},
        {"expression": "has(claims.email_verified)"},
    ]);
    assert_eq!(refusal(valid), "");
}

#[test]
fn user_validation_rules() {
    let refusal = |rules: Value| refusal(&with("userValidationRules", &rules));
    assert_eq!(
        refusal(json!([{}])),
        "userValidationRules[0].expression: Required value"
    );
    let rule = json!({"expression": "user.username == 'foo'"});
    assert_eq!(
        refusal(json!([rule, rule])),
        "userValidationRules[1].expression: Duplicate value: \"user.username == 'foo'\""
    );
    assert!(refusal(json!([{"expression": "claims.sub == 'a'"}])).contains("undeclared"));
    assert!(refusal(json!([{"expression": "user.username"}])).contains("must evaluate to bool"));
    assert!(refusal(json!([{"expression": "user.unknown == 'a'"}])).contains("compilation failed"));
    let system = "!user.username.startsWith('system:') && user.groups.all(g, g != 'a')";
    assert_eq!(refusal(json!([{"expression": system}, rule])), "");
}

#[test]
fn claim_mappings() {
    let both = "claim and expression can't both be set";
    let prefix = "Required value: prefix is required when claim is set. It can be set to an \
                  empty string to disable prefixing";
    for name in ["username", "groups"] {
        let refusal = |mapping: Value| refusal(&with("claimMappings", &json!({name: mapping})));
        assert_eq!(
            refusal(json!({"claim": "claim", "expression": "claims.a"})),
            format!("claimMappings.{name}: Invalid value: \"\": {both}")
        );
        assert_eq!(
            refusal(json!({"expression": "claims.a", "prefix": "prefix"})),
            format!(
                "claimMappings.{name}.prefix: Invalid value: \"prefix\": may not be specified \
                 when expression is set"
            )
        );
        assert_eq!(
            refusal(json!({"claim": "claim"})),
            format!("claimMappings.{name}.prefix: {prefix}")
        );
        assert!(refusal(json!({"expression": "foo.bar"})).contains("compilation failed"));
        for reserved in ["system:", "system:node:", "vibernetes:"] {
            let refusal = refusal(json!({"claim": "claim", "prefix": reserved}));
            assert!(
                refusal.contains("are reserved for the cluster itself"),
                "{reserved}"
            );
        }
    }
    assert_eq!(
        refusal(&with("claimMappings", &json!({"username": {}}))),
        "claimMappings.username: Required value: claim or expression is required"
    );
    let uid = |uid: Value| refusal(&with("claimMappings", &json!({"uid": uid})));
    assert_eq!(
        uid(json!({"claim": "claim", "expression": "claims.uid"})),
        format!("claimMappings.uid: Invalid value: \"\": {both}")
    );
    assert!(uid(json!({"expression": "foo.bar"})).contains("compilation failed"));
    assert_eq!(uid(json!({"claim": "uid"})), "");
}

#[test]
fn extra_mappings() {
    let refusal = |extra: Value| refusal(&with("claimMappings", &json!({"extra": extra})));
    let key = |key: &str| refusal(json!([{"key": key, "valueExpression": "claims.extra"}]));
    assert_eq!(key(""), "claimMappings.extra[0].key: Required value");
    assert!(key("foo").contains("must be a domain-prefixed path"));
    assert_eq!(
        key("example.org/Foo"),
        r#"claimMappings.extra[0].key: Invalid value: "example.org/Foo": must be lowercase"#
    );
    for reserved in [
        "k8s.io",
        "example.k8s.io",
        "kubernetes.io",
        "example.kubernetes.io",
    ] {
        assert!(
            key(&format!("{reserved}/foo")).contains("are reserved for Kubernetes use"),
            "{reserved}"
        );
    }
    for free in [
        "ak8s.io",
        "example.ak8s.io",
        "bkubernetes.io",
        "example.bkubernetes.io",
    ] {
        assert_eq!(key(&format!("{free}/foo")), "", "{free}");
    }
    let foo = |expression: &str| json!({"key": "example.org/foo", "valueExpression": expression});
    assert_eq!(
        refusal(json!([foo("")])),
        "claimMappings.extra[0].valueExpression: Required value"
    );
    assert_eq!(
        refusal(json!([foo("claims.a"), foo("claims.b")])),
        r#"claimMappings.extra[1].key: Duplicate value: "example.org/foo""#
    );
    assert!(refusal(json!([foo("foo.bar")])).contains("compilation failed"));
}

#[test]
fn an_email_has_to_be_verified() {
    let refused = |username: &str, extra: &str, rule: &str| {
        let mut jwt = with(
            "claimMappings",
            &json!({
                "username": {"expression": username},
                "extra": [{"key": "example.org/foo", "valueExpression": extra}],
            }),
        );
        jwt["claimValidationRules"] = json!([{"expression": rule}]);
        let refusal = refusal(&jwt);
        assert!(
            refusal.is_empty() || refusal.contains("claims.email_verified must be used"),
            "{refusal}"
        );
        !refusal.is_empty()
    };
    let rule = "claims.a == 'b'";
    for username in [
        "claims.email",
        "claims.?email.orValue('')",
        "claims['email']",
        "['yay', string(claims.email), 'panda'].join(' ')",
        "has(claims.email) ? claims.email : claims.sub",
        "claims.email.trim()",
    ] {
        assert!(refused(username, "claims.extra", rule), "{username}");
        assert!(!refused(username, "claims.email_verified", rule));
        assert!(!refused(
            username,
            "claims.?email_verified.orValue('')",
            rule
        ));
        assert!(refused(username, "claims.email_verified_", rule));
        assert!(!refused(
            username,
            "claims.extra",
            "claims.?email_verified.orValue(true) == true"
        ));
    }
    for username in [
        "claims.email_",
        "claims.other.claims.email",
        "claims.?email_verified.orValue(false) ? claims.email : claims.sub",
    ] {
        assert!(!refused(username, "claims.extra", rule), "{username}");
    }
}

fn flags() -> OidcFlags {
    OidcFlags {
        issuer_url: Some("https://issuer-url".to_owned()),
        client_id: Some("client".to_owned()),
        ca_file: Some(temporary(&AUTHORITY)),
        ..OidcFlags::default()
    }
}

#[test]
fn flags_describe_an_issuer() {
    assert!(OidcFlags::default().issuer(&[]).unwrap().is_none());
    let read = |flags: OidcFlags| flags.issuer(&["https://own".to_owned()]);
    let issuer = read(flags()).unwrap().unwrap();
    assert_eq!(issuer.requirements.audiences, ["client"]);
    assert_eq!(issuer.requirements.algorithms, [TokenAlgorithm::Rs256]);
    let prefix = |claim: Option<&str>, prefix: Option<&str>| {
        let flags = OidcFlags {
            username_claim: claim.map(str::to_owned),
            username_prefix: prefix.map(str::to_owned),
            ..flags()
        };
        match read(flags).unwrap().unwrap().mapping.username {
            Names::Claim { claim, prefix } => (claim, prefix),
            Names::Expression(_) => panic!("an expression"),
        }
    };
    let named = |claim: &str, prefix: &str| (claim.to_owned(), prefix.to_owned());
    assert_eq!(prefix(None, None), named("sub", "https://issuer-url#"));
    assert_eq!(prefix(Some("email"), None), named("email", ""));
    assert_eq!(prefix(Some("email"), Some("x:")), named("email", "x:"));
    assert_eq!(prefix(None, Some("-")), named("sub", ""));
}

#[test]
fn flags_that_describe_none() {
    let refused = |change: fn(&mut OidcFlags)| {
        let mut flags = flags();
        change(&mut flags);
        flags.issuer(&["https://own".to_owned()]).is_err()
    };
    assert!(!refused(|_| {}));
    assert!(refused(|flags| flags.issuer_url = None));
    assert!(refused(|flags| flags.client_id = None));
    assert!(refused(|flags| flags.client_id = Some(String::new())));
    assert!(refused(
        |flags| flags.issuer_url = Some("http://issuer".to_owned())
    ));
    assert!(refused(
        |flags| flags.issuer_url = Some("https://own".to_owned())
    ));
    assert!(refused(
        |flags| flags.username_prefix = Some("system:".to_owned())
    ));
    assert!(refused(|flags| {
        flags.groups_claim = Some("groups".to_owned());
        flags.groups_prefix = Some("system:".to_owned());
    }));
    assert!(refused(
        |flags| flags.signing_algs = Some(vec!["HS256".to_owned()])
    ));
    assert!(refused(
        |flags| flags.signing_algs = Some(vec!["none".to_owned()])
    ));
    assert!(refused(|flags| flags.signing_algs = Some(Vec::new())));
    assert!(refused(
        |flags| flags.required_claims = vec!["claim".to_owned()]
    ));
}
