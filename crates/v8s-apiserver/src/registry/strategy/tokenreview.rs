//! TokenReview: checks a bearer token with the server's token authenticators.

use serde_json::json;
use v8s_api::ident::GroupKind;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, Path};
use v8s_api::value::Value;

use super::selfsubjectreview::user_info;
use super::{Context, Strategy};
use crate::authn::{mark_authenticated, may_see};

pub struct TokenReview;

impl Strategy for TokenReview {
    fn review(&self, ctx: &Context<'_>, object: &mut Value) -> Option<Result<(), Status>> {
        let token = object
            .pointer("/spec/token")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if token.is_empty() {
            let error = Error::required(&Path::new("spec").child("token"), "");
            let kind = GroupKind::new("authentication.k8s.io", "TokenReview");
            return Some(Err(Status::invalid(&kind, "", &error.into())));
        }
        let wanted: Vec<String> = object
            .pointer("/spec/audiences")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let Some(tokens) = ctx.registry.tokens() else {
            object["status"] = json!({"user": {}, "error": "token authentication is not set up"});
            return Some(Ok(()));
        };
        // A token bound to no audience is one for the server itself.
        let own: Vec<String> = tokens
            .audiences
            .iter()
            .filter(|audience| wanted.is_empty() || wanted.contains(audience))
            .cloned()
            .collect();
        let now = std::time::SystemTime::now();
        let mut outcome = Ok(None);
        for authenticator in may_see(&tokens.authenticators, token) {
            let asked = (!wanted.is_empty())
                .then(|| authenticator.authenticate_for(token, &wanted, now))
                .flatten();
            let answer = asked.unwrap_or_else(|| {
                let user = authenticator.authenticate_token(token, now)?;
                Ok(user.map(|user| (user, own.clone())))
            });
            match answer {
                Ok(None) => {}
                Ok(Some(_)) => {
                    outcome = answer;
                    break;
                }
                // Another may still know the token; the first refusal is the one told.
                Err(_) if outcome.is_ok() => outcome = answer,
                Err(_) => {}
            }
        }
        object["status"] = match outcome {
            Ok(Some((_, audiences))) if audiences.is_empty() => json!({
                "user": {},
                "error": "token audiences are not among the requested audiences",
            }),
            Ok(Some((user, audiences))) => json!({
                "authenticated": true,
                "user": user_info(&mark_authenticated(user)),
                "audiences": audiences,
            }),
            Ok(None) => json!({"user": {}}),
            Err(error) => json!({"user": {}, "error": error.to_string()}),
        };
        Some(Ok(()))
    }
}
