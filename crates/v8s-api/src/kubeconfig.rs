//! What can be said of a kubeconfig without taking it apart.

use serde_json::Value;

use crate::patch::yaml;

/// Fields of a user that carry the credential itself; others name the file it is in.
const CREDENTIALS: [&str; 4] = ["token", "password", "client-key-data", "auth-provider"];

/// Whether any user of the file has its credential in the file itself. Also true of a text
/// that is not YAML: what it holds is not known.
#[must_use]
pub fn holds_secret(text: &[u8]) -> bool {
    let Ok(document) = yaml::to_value(text) else {
        return true;
    };
    let users = document.get("users").and_then(Value::as_array);
    // Whatever name the fields of a user are under: readers take more than one.
    let mut fields = users
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .flat_map(|named| named.values());
    fields.any(|user| {
        CREDENTIALS
            .iter()
            .filter_map(|field| user.get(field))
            .any(|value| !value.is_null() && *value != "")
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_credential_is_told_from_the_name_of_its_file() {
        let holds = |users: Value| {
            let file = json!({"kind": "Config", "users": users});
            holds_secret(file.to_string().as_bytes())
        };
        for user in [
            json!({"tokenFile": "/run/secrets/token"}),
            json!({"client-certificate-data": "QQ==", "client-key": "key.pem"}),
            json!({"token": "", "password": null}),
            json!(null),
        ] {
            assert!(!holds(json!([{"name": "a", "user": user}])), "{user}");
        }
        for user in [
            json!({"token": "s"}),
            json!({"token": "s", "tokenFile": "/run/secrets/token"}),
            json!({"username": "a", "password": "s"}),
            json!({"client-certificate": "a.crt", "client-key-data": "QQ=="}),
            json!({"auth-provider": {"config": {"id-token": "s"}}}),
        ] {
            let plain = json!({"name": "a", "user": {}});
            assert!(holds(json!([plain, {"name": "b", "user": user}])), "{user}");
        }
        assert!(!holds(json!(null)));
        assert!(holds_secret(b"users: [`"));
    }
}
