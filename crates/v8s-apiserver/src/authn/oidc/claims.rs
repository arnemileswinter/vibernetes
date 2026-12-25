//! From the claims of a verified token to a user: the claims or expressions that give
//! name, groups, UID and extra fields, and the rules both have to meet.

use std::sync::LazyLock;

use serde_json::{Number, Value, json};
use v8s_api::schema::OwnedSchema;
use v8s_cel::{Activation, Budget, Env, Program, RUNTIME_BUDGET, Type};

use super::super::{CREDENTIAL_ID_KEY, UserInfo};
use super::token::Claims;
use crate::authz::OWN_PREFIX;

const CLAIMS: &str = "claims";
const USER: &str = "user";

/// Names the cluster gives meaning to itself. No token of another issuer gets one,
/// whatever its claims and the configuration make of them.
const RESERVED: [&str; 2] = ["system:", OWN_PREFIX];

pub(super) fn is_reserved(name: &str) -> bool {
    RESERVED.iter().any(|reserved| name.starts_with(reserved))
}

/// `user` of a user validation rule.
static USER_SCHEMA: LazyLock<Option<OwnedSchema>> = LazyLock::new(|| {
    let texts = json!({"type": "array", "items": {"type": "string"}});
    let schema = json!({"type": "object", "properties": {
        "username": {"type": "string"},
        "uid": {"type": "string"},
        "groups": texts.clone(),
        "extra": {"type": "object", "additionalProperties": texts},
    }});
    OwnedSchema::from_openapi(&schema).ok()
});

/// An expression with what it is expected to give.
#[derive(Debug)]
pub(super) struct Expression {
    source: String,
    program: Program,
}

impl Expression {
    fn compile(env: &Env<'_>, source: &str, types: &[&str]) -> Result<Self, String> {
        let program = env
            .compile(source)
            .map_err(|e| format!("compilation failed: {}", e.message))?;
        match program.output() {
            Some(output) if !types.contains(&output) => Err(match types {
                [one] => format!("must evaluate to {one} but got {output}"),
                _ => format!("must evaluate to one of [{}]", types.join(" ")),
            }),
            _ => Ok(Self {
                source: source.to_owned(),
                program,
            }),
        }
    }

    /// An expression over `claims`.
    pub fn of_claims(source: &str, types: &[&str]) -> Result<Self, String> {
        Self::compile(
            &Env::new().variable(CLAIMS, Type::Dyn).escaped_names(true),
            source,
            types,
        )
    }

    /// A rule over `user`.
    pub fn of_user(source: &str) -> Result<Self, String> {
        let schema = USER_SCHEMA
            .as_ref()
            .ok_or_else(|| "the type of the user is not usable".to_owned())?;
        let env = Env::new()
            .variable(USER, Type::Schema(schema.root()))
            .escaped_names(true);
        Self::compile(&env, source, &["bool"])
    }

    pub fn reads_claim(&self, claim: &str) -> bool {
        self.program.reads(CLAIMS, claim)
    }

    fn eval(
        &self,
        activation: &Activation<'_>,
        budget: &mut Budget,
    ) -> Result<v8s_cel::Value, String> {
        self.program
            .eval(activation, budget)
            .map_err(|e| format!("expression '{}' resulted in error: {e}", self.source))
    }
}

/// A rule and what is said when it does not hold.
#[derive(Debug)]
pub(super) struct Rule {
    pub expression: Expression,
    pub message: String,
}

impl Rule {
    fn check(&self, activation: &Activation<'_>, budget: &mut Budget) -> Result<(), String> {
        let value = self.expression.eval(activation, budget)?;
        match value.as_bool() {
            Some(true) => Ok(()),
            Some(false) => Err(format!(
                "validation expression '{}' failed: {}",
                self.expression.source, self.message
            )),
            None => Err("validation expression must return a boolean".to_owned()),
        }
    }
}

/// Where a name or a list of names comes from.
#[derive(Debug)]
pub(super) enum Names {
    Claim { claim: String, prefix: String },
    Expression(Expression),
}

#[derive(Debug)]
pub(super) struct Mapping {
    pub username: Names,
    pub groups: Option<Names>,
    pub uid: Option<Names>,
    /// Keys and the expressions for their values.
    pub extra: Vec<(String, Expression)>,
    /// Claims that have to be there with exactly this text.
    pub required: Vec<(String, String)>,
    pub claim_rules: Vec<Rule>,
    pub user_rules: Vec<Rule>,
}

/// Every number as upstream's expressions see the numbers of a claim: a double.
fn as_doubles(value: &mut Value) {
    match value {
        Value::Number(number) => {
            if let Some(double) = number.as_f64().and_then(Number::from_f64) {
                *number = double;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(as_doubles),
        Value::Object(fields) => fields.values_mut().for_each(as_doubles),
        _ => {}
    }
}

fn text_claim(claims: &Claims, claim: &str, what: &str) -> Result<String, String> {
    match claims.get(claim) {
        None => Err(format!("parse {what} claims {claim:?}: claim not present")),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(format!("parse {what} claims {claim:?}: not a string")),
    }
}

/// The names of a value that is a string or a list of strings; empty ones do not count.
fn names(value: &v8s_cel::Value) -> Result<Vec<String>, String> {
    let malformed = || "expression must return a string or a list of strings".to_owned();
    let names: Vec<&str> = match value {
        v8s_cel::Value::Null => Vec::new(),
        v8s_cel::Value::String(name) => vec![&**name],
        v8s_cel::Value::List(items) => items
            .iter()
            .map(v8s_cel::Value::as_str)
            .collect::<Option<_>>()
            .ok_or_else(malformed)?,
        _ => return Err(malformed()),
    };
    Ok(names
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect())
}

impl Mapping {
    /// The claim the groups are read from as it is.
    pub fn groups_claim(&self) -> Option<&str> {
        match &self.groups {
            Some(Names::Claim { claim, .. }) => Some(claim),
            _ => None,
        }
    }

    fn username(
        &self,
        claims: &Claims,
        activation: &Activation<'_>,
        budget: &mut Budget,
    ) -> Result<String, String> {
        match &self.username {
            Names::Expression(expression) => expression
                .eval(activation, budget)?
                .as_str()
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    "username claim expression must return a string that is not empty".to_owned()
                }),
            Names::Claim { claim, prefix } => {
                let name = text_claim(claims, claim, "username")?;
                if name.is_empty() {
                    return Err(format!("the username claim {claim:?} is empty"));
                }
                if claim == "email" {
                    match claims.get("email_verified") {
                        None | Some(Value::Bool(true)) => {}
                        Some(_) => return Err("email not verified".to_owned()),
                    }
                }
                Ok(format!("{prefix}{name}"))
            }
        }
    }

    fn groups(
        &self,
        claims: &Claims,
        activation: &Activation<'_>,
        budget: &mut Budget,
    ) -> Result<Vec<String>, String> {
        match &self.groups {
            None => Ok(Vec::new()),
            Some(Names::Expression(expression)) => names(&expression.eval(activation, budget)?),
            Some(Names::Claim { claim, prefix }) => {
                let malformed = || format!("parse groups claim {claim:?}: not a list of strings");
                let groups: Vec<&str> = match claims.get(claim) {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::String(group)) => vec![group.as_str()],
                    Some(Value::Array(groups)) => groups
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<_>>()
                        .ok_or_else(malformed)?,
                    Some(_) => return Err(malformed()),
                };
                Ok(groups
                    .iter()
                    .map(|group| format!("{prefix}{group}"))
                    .collect())
            }
        }
    }

    /// The user of a verified token.
    pub fn user(&self, claims: &Claims) -> Result<UserInfo, String> {
        let mut doubles = Value::Object(claims.clone());
        as_doubles(&mut doubles);
        let activation = Activation::new().bind(CLAIMS, v8s_cel::Value::from_json(&doubles));
        let mut budget = Budget::new(RUNTIME_BUDGET).with_deadline(crate::limits::deadline());
        let mut user = UserInfo {
            name: self.username(claims, &activation, &mut budget)?,
            groups: self.groups(claims, &activation, &mut budget)?,
            ..UserInfo::default()
        };
        match &self.uid {
            None => {}
            Some(Names::Claim { claim, .. }) => user.uid = text_claim(claims, claim, "uid")?,
            Some(Names::Expression(expression)) => {
                user.uid = expression
                    .eval(&activation, &mut budget)?
                    .as_str()
                    .ok_or_else(|| "uid claim expression must return a string".to_owned())?
                    .to_owned();
            }
        }
        if let Some(id) = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            let credential = vec![format!("JTI={id}")];
            user.extra.insert(CREDENTIAL_ID_KEY.to_owned(), credential);
        }
        for (key, expression) in &self.extra {
            let values = names(&expression.eval(&activation, &mut budget)?)?;
            if !values.is_empty() {
                user.extra.insert(key.clone(), values);
            }
        }
        for (claim, wanted) in &self.required {
            match claims.get(claim) {
                None => return Err(format!("required claim {claim} not present in ID token")),
                Some(Value::String(found)) if found == wanted => {}
                Some(_) => return Err(format!("required claim {claim} value does not match")),
            }
        }
        for rule in &self.claim_rules {
            rule.check(&activation, &mut budget)?;
        }
        self.check_user(&user)?;
        Ok(user)
    }

    fn check_user(&self, user: &UserInfo) -> Result<(), String> {
        if let Some(name) = std::iter::once(&user.name)
            .chain(&user.groups)
            .find(|name| is_reserved(name))
        {
            return Err(format!(
                "the name {name:?} is reserved for the cluster itself"
            ));
        }
        if self.user_rules.is_empty() {
            return Ok(());
        }
        let schema = USER_SCHEMA
            .as_ref()
            .ok_or_else(|| "the type of the user is not usable".to_owned())?;
        let value = json!({
            "username": user.name,
            "uid": user.uid,
            "groups": user.groups,
            "extra": user.extra,
        });
        let value = v8s_cel::Value::from_json_typed(&value, schema.root());
        let activation = Activation::new().bind(USER, value);
        let mut budget = Budget::new(RUNTIME_BUDGET).with_deadline(crate::limits::deadline());
        for rule in &self.user_rules {
            rule.check(&activation, &mut budget)?;
        }
        Ok(())
    }
}
