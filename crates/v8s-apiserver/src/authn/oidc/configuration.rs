//! The token issuers of an `AuthenticationConfiguration` file or of the `--oidc-*` flags.

use std::collections::BTreeSet;
use std::path::PathBuf;

use http::Uri;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use v8s_api::status::field::{Error, ErrorList, Path as Field};
use v8s_crypto::alg::TokenAlgorithm;
use v8s_crypto::cert::TrustBundle;

use super::claims::{Expression, Mapping, Names, Rule, is_reserved};
use super::token::Requirements;
use crate::config_file::{self, ConfigError};
use crate::registry::strategy::domain_prefixed_path;

const KIND: &str = "AuthenticationConfiguration";
const MAX_ISSUERS: usize = 64;

/// An issuer whose tokens are accepted, and what they make of a user.
pub(super) struct Issuer {
    pub url: String,
    pub discovery_url: Option<String>,
    pub trust: TrustBundle,
    pub requirements: Requirements,
    pub mapping: Mapping,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    jwt: Option<Vec<Jwt>>,
    #[serde(default)]
    anonymous: Option<Anonymous>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Anonymous {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    conditions: Option<Vec<AnonymousCondition>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnonymousCondition {
    #[serde(rename = "path")]
    _path: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct Jwt {
    issuer: IssuerFields,
    claim_validation_rules: Option<Vec<ClaimRule>>,
    claim_mappings: Mappings,
    user_validation_rules: Option<Vec<UserRule>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct IssuerFields {
    url: String,
    #[serde(rename = "discoveryURL")]
    discovery_url: Option<String>,
    certificate_authority: Option<String>,
    audiences: Option<Vec<String>>,
    audience_match_policy: Option<String>,
    egress_selector_type: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct ClaimRule {
    claim: String,
    required_value: String,
    expression: String,
    message: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct UserRule {
    expression: String,
    message: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Mappings {
    username: PrefixedClaim,
    groups: PrefixedClaim,
    uid: Claim,
    extra: Option<Vec<Extra>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct PrefixedClaim {
    claim: String,
    prefix: Option<String>,
    expression: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Claim {
    claim: String,
    expression: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase", default)]
struct Extra {
    key: String,
    value_expression: String,
}

fn check_url(url: &str, field: &Field, errors: &mut ErrorList) {
    let mut refuse = |detail: &str| errors.push(Error::invalid(field, url, detail));
    let Ok(uri) = url.parse::<Uri>() else {
        refuse("is not a URL");
        return;
    };
    if uri.scheme_str() != Some("https") {
        refuse("URL scheme must be https");
    }
    if let Some(authority) = uri.authority() {
        let (credentials, host) = authority
            .as_str()
            .rsplit_once('@')
            .map_or((false, authority.as_str()), |(_, host)| (true, host));
        if credentials {
            refuse("URL must not contain a username or password");
        }
        if host != authority.host() && authority.port_u16().is_none() {
            refuse("invalid port after host");
        }
    }
    if url.contains('?') {
        refuse("URL must not contain a query");
    }
    if url.contains('#') {
        refuse("URL must not contain a fragment");
    }
}

/// The authorities of a PEM bundle, or those the system trusts.
fn trust(pem: Option<&str>) -> Result<TrustBundle, String> {
    let Some(pem) = pem.filter(|pem| !pem.is_empty()) else {
        return TrustBundle::system().map_err(|e| e.to_string());
    };
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .ok()
        .filter(|certificates| !certificates.is_empty())
        .ok_or_else(|| "data does not contain any valid RSA or ECDSA certificates".to_owned())?;
    TrustBundle::new(certificates).map_err(|e| e.to_string())
}

/// Checks the issuer and returns whom to trust when talking to it.
fn check_issuer(
    issuer: &IssuerFields,
    disallowed: &[String],
    field: &Field,
    errors: &mut ErrorList,
) -> Option<TrustBundle> {
    let url_field = field.child("url");
    if issuer.url.is_empty() {
        errors.push(Error::required(&url_field, ""));
    } else {
        if disallowed.contains(&issuer.url) {
            errors.push(Error::invalid(
                &url_field,
                issuer.url.as_str(),
                format!(
                    "URL must not overlap with disallowed issuers: [{}]",
                    disallowed.join(" ")
                ),
            ));
        }
        check_url(&issuer.url, &url_field, errors);
    }
    if let Some(discovery) = issuer
        .discovery_url
        .as_deref()
        .filter(|url| !url.is_empty())
    {
        let field = field.child("discoveryURL");
        if discovery.trim_end_matches('/') == issuer.url.trim_end_matches('/') {
            errors.push(Error::invalid(
                &field,
                discovery,
                "discoveryURL must be different from URL",
            ));
        }
        check_url(discovery, &field, errors);
    }
    let audiences_field = field.child("audiences");
    let audiences = issuer.audiences.as_deref().unwrap_or_default();
    if audiences.is_empty() {
        errors.push(Error::required(
            &audiences_field,
            format!("at least one {audiences_field} is required"),
        ));
    }
    let mut seen = BTreeSet::new();
    for (index, audience) in audiences.iter().enumerate() {
        let field = audiences_field.index(index);
        if audience.is_empty() {
            errors.push(Error::required(&field, ""));
        }
        if !seen.insert(audience) {
            errors.push(Error::duplicate(&field, audience.as_str()));
        }
    }
    let policy = issuer.audience_match_policy.as_deref().unwrap_or_default();
    let policy_error = match (audiences.len(), policy) {
        (0, _) | (_, "MatchAny") | (1, "") => None,
        (1, _) => Some("audienceMatchPolicy must be empty or MatchAny for single audience"),
        _ => Some("audienceMatchPolicy must be MatchAny for multiple audiences"),
    };
    if let Some(detail) = policy_error {
        errors.push(Error::invalid(
            &field.child("audienceMatchPolicy"),
            policy,
            detail,
        ));
    }
    if let Some(selector) = issuer
        .egress_selector_type
        .as_deref()
        .filter(|selector| !selector.is_empty())
    {
        let detail = match selector {
            "controlplane" | "cluster" => {
                "egress lookup required with egress selector type: this server has none"
            }
            _ => "egress selector must be either controlplane or cluster",
        };
        errors.push(Error::invalid(
            &field.child("egressSelectorType"),
            selector,
            detail,
        ));
    }
    match trust(issuer.certificate_authority.as_deref()) {
        Ok(trust) => Some(trust),
        Err(detail) => {
            errors.push(Error::invalid(
                &field.child("certificateAuthority"),
                "<omitted>",
                detail,
            ));
            None
        }
    }
}

const BOTH: &str = "claim and expression can't both be set";
const NEITHER: &str = "claim or expression is required";
/// The types of an expression that gives names.
const NAMES: [&str; 3] = ["string", "list", "null_type"];

/// Compiles, and adds what is wrong to `errors`.
fn compiled(
    result: Result<Expression, String>,
    source: &str,
    field: &Field,
    errors: &mut ErrorList,
) -> Option<Expression> {
    result
        .map_err(|e| errors.push(Error::invalid(field, source, e)))
        .ok()
}

fn prefixed(
    given: &PrefixedClaim,
    types: &[&str],
    field: &Field,
    errors: &mut ErrorList,
) -> Option<Names> {
    match (given.claim.as_str(), given.expression.as_str()) {
        ("", "") => None,
        ("", source) => {
            if let Some(prefix) = &given.prefix {
                errors.push(Error::invalid(
                    &field.child("prefix"),
                    prefix.as_str(),
                    "may not be specified when expression is set",
                ));
            }
            let expression = Expression::of_claims(source, types);
            compiled(expression, source, &field.child("expression"), errors).map(Names::Expression)
        }
        (claim, "") => {
            let field = field.child("prefix");
            let Some(prefix) = &given.prefix else {
                errors.push(Error::required(
                    &field,
                    "prefix is required when claim is set. It can be set to an empty string to \
                     disable prefixing",
                ));
                return None;
            };
            if is_reserved(prefix) {
                errors.push(Error::invalid(
                    &field,
                    prefix.as_str(),
                    "names with this prefix are reserved for the cluster itself",
                ));
            }
            Some(Names::Claim {
                claim: claim.to_owned(),
                prefix: prefix.clone(),
            })
        }
        _ => {
            errors.push(Error::invalid(field, "", BOTH));
            None
        }
    }
}

fn claim_rules(
    rules: &[ClaimRule],
    field: &Field,
    errors: &mut ErrorList,
) -> (Vec<(String, String)>, Vec<Rule>) {
    let (mut required, mut compiled_rules) = (Vec::new(), Vec::new());
    let (mut claims, mut expressions) = (BTreeSet::new(), BTreeSet::new());
    for (index, rule) in rules.iter().enumerate() {
        let field = field.index(index);
        match (rule.claim.as_str(), rule.expression.as_str()) {
            ("", "") => errors.push(Error::required(&field, NEITHER)),
            (claim, "") => {
                if !rule.message.is_empty() {
                    errors.push(Error::invalid(
                        &field.child("message"),
                        rule.message.as_str(),
                        "may not be specified when claim is set",
                    ));
                }
                if !claims.insert(claim) {
                    errors.push(Error::duplicate(&field.child("claim"), claim));
                }
                required.push((claim.to_owned(), rule.required_value.clone()));
            }
            ("", source) => {
                if !rule.required_value.is_empty() {
                    errors.push(Error::invalid(
                        &field.child("requiredValue"),
                        rule.required_value.as_str(),
                        "may not be specified when expression is set",
                    ));
                }
                let field = field.child("expression");
                if !expressions.insert(source) {
                    errors.push(Error::duplicate(&field, source));
                    continue;
                }
                let expression = Expression::of_claims(source, &["bool"]);
                compiled_rules.extend(compiled(expression, source, &field, errors).map(
                    |expression| Rule {
                        expression,
                        message: rule.message.clone(),
                    },
                ));
            }
            (claim, _) => errors.push(Error::invalid(&field, claim, BOTH)),
        }
    }
    (required, compiled_rules)
}

fn user_rules(rules: &[UserRule], field: &Field, errors: &mut ErrorList) -> Vec<Rule> {
    let mut seen = BTreeSet::new();
    let mut compiled_rules = Vec::new();
    for (
        index,
        UserRule {
            expression,
            message,
        },
    ) in rules.iter().enumerate()
    {
        let field = field.index(index).child("expression");
        if expression.is_empty() {
            errors.push(Error::required(&field, ""));
        } else if !seen.insert(expression) {
            errors.push(Error::duplicate(&field, expression.as_str()));
        } else {
            let rule = compiled(Expression::of_user(expression), expression, &field, errors);
            compiled_rules.extend(rule.map(|expression| Rule {
                expression,
                message: message.clone(),
            }));
        }
    }
    compiled_rules
}

fn extra(given: &[Extra], field: &Field, errors: &mut ErrorList) -> Vec<(String, Expression)> {
    let mut seen = BTreeSet::new();
    let mut mapped = Vec::new();
    for (
        index,
        Extra {
            key,
            value_expression,
        },
    ) in given.iter().enumerate()
    {
        let field = field.index(index);
        let key_field = field.child("key");
        errors.append(domain_prefixed_path(&key_field, key));
        if *key != key.to_lowercase() {
            errors.push(Error::invalid(
                &key_field,
                key.as_str(),
                "must be lowercase",
            ));
        }
        let domain = key.split_once('/').map_or("", |(domain, _)| domain);
        let reserved = ["kubernetes.io", "k8s.io"].iter().any(|reserved| {
            domain
                .strip_suffix(reserved)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        });
        if reserved {
            errors.push(Error::invalid(
                &key_field,
                key.as_str(),
                "k8s.io, kubernetes.io and their subdomains are reserved for Kubernetes use",
            ));
        }
        if !seen.insert(key) {
            errors.push(Error::duplicate(&key_field, key.as_str()));
            continue;
        }
        let field = field.child("valueExpression");
        if value_expression.is_empty() {
            errors.push(Error::required(&field, ""));
            continue;
        }
        let expression = Expression::of_claims(value_expression, &NAMES);
        let expression = compiled(expression, value_expression, &field, errors);
        mapped.extend(expression.map(|expression| (key.clone(), expression)));
    }
    mapped
}

fn check_mapping(jwt: &Jwt, field: &Field, errors: &mut ErrorList) -> Option<Mapping> {
    let (required, claim_rules) = claim_rules(
        jwt.claim_validation_rules.as_deref().unwrap_or_default(),
        &field.child("claimValidationRules"),
        errors,
    );
    let mappings = &jwt.claim_mappings;
    let mapping_field = field.child("claimMappings");
    let username_field = mapping_field.child("username");
    if mappings.username.claim.is_empty() && mappings.username.expression.is_empty() {
        errors.push(Error::required(&username_field, NEITHER));
    }
    let username = prefixed(&mappings.username, &["string"], &username_field, errors);
    let groups = prefixed(
        &mappings.groups,
        &NAMES,
        &mapping_field.child("groups"),
        errors,
    );
    let uid_field = mapping_field.child("uid");
    let uid = match (
        mappings.uid.claim.as_str(),
        mappings.uid.expression.as_str(),
    ) {
        ("", "") => None,
        (claim, "") => Some(Names::Claim {
            claim: claim.to_owned(),
            prefix: String::new(),
        }),
        ("", source) => {
            let expression = Expression::of_claims(source, &["string"]);
            compiled(expression, source, &uid_field.child("expression"), errors)
                .map(Names::Expression)
        }
        _ => {
            errors.push(Error::invalid(&uid_field, "", BOTH));
            None
        }
    };
    let extra = extra(
        mappings.extra.as_deref().unwrap_or_default(),
        &mapping_field.child("extra"),
        errors,
    );
    // An address nobody verified is whatever its owner wrote there.
    if let Some(Names::Expression(name)) = &username
        && name.reads_claim("email")
        && !std::iter::once(name)
            .chain(extra.iter().map(|(_, expression)| expression))
            .chain(claim_rules.iter().map(|rule| &rule.expression))
            .any(|expression| expression.reads_claim("email_verified"))
    {
        errors.push(Error::invalid(
            &username_field.child("expression"),
            mappings.username.expression.as_str(),
            "claims.email_verified must be used in claimMappings.username.expression or \
             claimMappings.extra[*].valueExpression or claimValidationRules[*].expression when \
             claims.email is used in claimMappings.username.expression",
        ));
    }
    let user_rules = user_rules(
        jwt.user_validation_rules.as_deref().unwrap_or_default(),
        &field.child("userValidationRules"),
        errors,
    );
    Some(Mapping {
        username: username?,
        groups,
        uid,
        extra,
        required,
        claim_rules,
        user_rules,
    })
}

fn check(
    jwt: &Jwt,
    algorithms: &[TokenAlgorithm],
    disallowed: &[String],
    field: &Field,
    errors: &mut ErrorList,
) -> Option<Issuer> {
    let trust = check_issuer(&jwt.issuer, disallowed, &field.child("issuer"), errors);
    let mapping = check_mapping(jwt, field, errors);
    let fields = &jwt.issuer;
    Some(Issuer {
        url: fields.url.clone(),
        discovery_url: fields.discovery_url.clone().filter(|url| !url.is_empty()),
        trust: trust?,
        requirements: Requirements {
            audiences: fields.audiences.clone().unwrap_or_default(),
            algorithms: algorithms.to_vec(),
        },
        mapping: mapping?,
    })
}

/// The issuers of a document. None of them may be one of `disallowed`.
pub(super) fn parse(text: &[u8], disallowed: &[String]) -> Result<Vec<Issuer>, ConfigError> {
    let document: Document = config_file::decode(text, KIND)?;
    let configured = document.jwt.unwrap_or_default();
    let root = Field::new("jwt");
    let mut errors = ErrorList::new();
    if configured.len() > MAX_ISSUERS {
        errors.push(Error::too_many(&root, configured.len(), MAX_ISSUERS));
        ConfigError::check(&errors)?;
    }
    if let Some(anonymous) = &document.anonymous {
        let field = Field::new("anonymous");
        let conditions = anonymous.conditions.as_deref().unwrap_or_default();
        if anonymous.enabled {
            errors.push(Error::invalid(
                &field.child("enabled"),
                true,
                "requests without credentials are answered on the health and version paths only, \
                 with --anonymous-health-checks",
            ));
        } else if !conditions.is_empty() {
            errors.push(Error::invalid(
                &field.child("conditions"),
                "",
                "enabled should be set to true when conditions are defined",
            ));
        }
    }
    let (mut urls, mut discovery_urls) = (BTreeSet::new(), BTreeSet::new());
    let mut issuers = Vec::with_capacity(configured.len());
    for (index, jwt) in configured.iter().enumerate() {
        let field = root.index(index);
        issuers.extend(check(
            jwt,
            TokenAlgorithm::ALL,
            disallowed,
            &field,
            &mut errors,
        ));
        let field = field.child("issuer");
        if !urls.insert(jwt.issuer.url.as_str()) {
            let url = jwt.issuer.url.as_str();
            errors.push(Error::duplicate(&field.child("url"), url));
        }
        let discovery = jwt.issuer.discovery_url.as_deref().unwrap_or_default();
        if !discovery.is_empty() && !discovery_urls.insert(discovery) {
            errors.push(Error::duplicate(&field.child("discoveryURL"), discovery));
        }
    }
    ConfigError::check(&errors)?;
    Ok(issuers)
}

/// The values of the `--oidc-*` flags, `None` for one that was not given.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OidcFlags {
    pub issuer_url: Option<String>,
    pub client_id: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub username_claim: Option<String>,
    pub username_prefix: Option<String>,
    pub groups_claim: Option<String>,
    pub groups_prefix: Option<String>,
    pub signing_algs: Option<Vec<String>>,
    /// `claim=value`.
    pub required_claims: Vec<String>,
}

impl OidcFlags {
    /// The issuer the flags describe, `None` when none was given.
    pub(super) fn issuer(&self, disallowed: &[String]) -> Result<Option<Issuer>, ConfigError> {
        if *self == Self::default() {
            return Ok(None);
        }
        let invalid = ConfigError::Invalid;
        let (Some(url), Some(client_id)) = (&self.issuer_url, &self.client_id) else {
            return Err(invalid(
                "oidc-issuer-url and oidc-client-id must be specified together when any \
                 oidc-* flags are set"
                    .to_owned(),
            ));
        };
        let algorithms = match &self.signing_algs {
            None => vec![TokenAlgorithm::Rs256],
            Some(names) => names
                .iter()
                .map(|name| name.parse())
                .collect::<Result<Vec<TokenAlgorithm>, _>>()
                .map_err(|e| invalid(format!("oidc-signing-algs: {e}")))?,
        };
        if algorithms.is_empty() {
            return Err(invalid("oidc-signing-algs: no algorithm".to_owned()));
        }
        let certificate_authority = match &self.ca_file {
            None => None,
            Some(path) => Some(
                String::from_utf8(config_file::read(path)?)
                    .map_err(|_| invalid("oidc-ca-file is not PEM".to_owned()))?,
            ),
        };
        let username_claim = self
            .username_claim
            .clone()
            .unwrap_or_else(|| "sub".to_owned());
        // Names of another issuer stand apart unless they are told not to.
        let username_prefix = match self.username_prefix.as_deref().unwrap_or_default() {
            "-" => String::new(),
            "" if username_claim != "email" => format!("{url}#"),
            prefix => prefix.to_owned(),
        };
        let mut rules = Vec::new();
        for given in &self.required_claims {
            let (claim, value) = given.split_once('=').ok_or_else(|| {
                invalid(format!("oidc-required-claim: {given:?} is no key=value"))
            })?;
            rules.push(ClaimRule {
                claim: claim.to_owned(),
                required_value: value.to_owned(),
                ..ClaimRule::default()
            });
        }
        let groups_claim = self.groups_claim.clone().unwrap_or_default();
        let jwt = Jwt {
            issuer: IssuerFields {
                url: url.clone(),
                audiences: Some(vec![client_id.clone()]),
                certificate_authority,
                ..IssuerFields::default()
            },
            claim_validation_rules: Some(rules),
            claim_mappings: Mappings {
                username: PrefixedClaim {
                    claim: username_claim,
                    prefix: Some(username_prefix),
                    ..PrefixedClaim::default()
                },
                groups: PrefixedClaim {
                    prefix: (!groups_claim.is_empty())
                        .then(|| self.groups_prefix.clone().unwrap_or_default()),
                    claim: groups_claim,
                    ..PrefixedClaim::default()
                },
                ..Mappings::default()
            },
            user_validation_rules: None,
        };
        let mut errors = ErrorList::new();
        let issuer = check(
            &jwt,
            &algorithms,
            disallowed,
            &Field::new("oidc"),
            &mut errors,
        );
        ConfigError::check(&errors)?;
        Ok(issuer)
    }
}

#[cfg(test)]
#[path = "configuration_tests.rs"]
mod tests;
