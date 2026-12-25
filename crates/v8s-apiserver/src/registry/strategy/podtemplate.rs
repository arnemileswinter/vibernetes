use v8s_api::status::field::{ErrorList, Path};
use v8s_api::value::Value;

use super::access::{existing_mut, string_map};
use super::podspec::{self, Options};
use super::scale::format_labels;
use super::{Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct PodTemplate;

const COLUMNS: [Column; 4] = [
    NAME_COLUMN,
    Column::new(
        "Containers",
        "string",
        "Names of each container in the template.",
    ),
    Column::new(
        "Images",
        "string",
        "Images referenced by each container in the template.",
    ),
    Column::new("Pod Labels", "string", "The labels for the pod template."),
];

fn validate(object: &Value, old: Option<&Value>) -> ErrorList {
    let template = object.get("template").unwrap_or(&Value::Null);
    let options = Options::for_template(Some(template), old.and_then(|old| old.get("template")));
    podspec::validate_template(template, &Path::new("template"), &options)
}

impl Strategy for PodTemplate {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let template = object.get("template").unwrap_or(&Value::Null);
        let (names, images) = podspec::container_cells(template);
        let meta = template.get("metadata").unwrap_or(&Value::Null);
        vec![
            names.into(),
            images.into(),
            format_labels(string_map(meta, "labels"), "<none>").into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(template) = existing_mut(object, "template") {
            podspec::set_template_defaults(template, None);
        }
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if let Some(template) = existing_mut(object, "template") {
            podspec::set_template_defaults(template, old.get("template"));
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, None)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate(object, Some(old))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn row_lists_containers_images_and_labels() {
        let template = json!({"template": {
            "metadata": {"labels": {"b": "2", "a": "1"}},
            "spec": {"containers": [{"name": "x", "image": "i:1"}, {"name": "y", "image": "j"}]},
        }});
        assert_eq!(
            PodTemplate.cells(&template),
            [json!("x,y"), json!("i:1,j"), json!("a=1,b=2")]
        );
        assert_eq!(PodTemplate.cells(&json!({}))[2], "<none>");
    }
}
