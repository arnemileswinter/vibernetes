use v8s_api::meta::validation::is_dns1123_label;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::{Context, Generation, Strategy};

pub struct RuntimeClass;

fn handler(object: &Value) -> &str {
    object
        .get("handler")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl Strategy for RuntimeClass {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        is_dns1123_label(handler(object))
            .into_iter()
            .map(|message| Error::invalid(&Path::new("handler"), handler(object), message))
            .collect()
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = self.validate(ctx, object);
        if handler(object) != handler(old) {
            errors.push(Error::invalid(
                &Path::new("handler"),
                handler(object),
                "field is immutable",
            ));
        }
        errors
    }
}
