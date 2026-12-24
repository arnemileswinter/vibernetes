use v8s_api::value::Value;

use super::{Generation, Strategy, field_at};

pub struct Node;

impl Strategy for Node {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["spec.unschedulable"]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        let value = field_at(object, name);
        if name == "spec.unschedulable" && value.is_empty() {
            return "false".to_owned();
        }
        value
    }
}
