use v8s_api::value::Value;

use super::{AGE_COLUMN, Column, Generation, NAME_COLUMN, Strategy};

pub struct ServiceAccount;

impl Strategy for ServiceAccount {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Secrets",
                "string",
                "Secrets is a list of the secrets in the same namespace that pods running using \
                 this ServiceAccount are allowed to use.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let secrets = object.get("secrets").and_then(Value::as_array);
        vec![secrets.map_or(0, Vec::len).into()]
    }
}
