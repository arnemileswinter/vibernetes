//! Patch requests: the patch formats and server-side apply of `v8s-api`, through the
//! write path of updates.

use v8s_api::ident::ResourceRef;
use v8s_api::patch::{APPLY_PATCH_YAML, PatchOptions, STRATEGIC_MERGE_PATCH, patcher, yaml};
use v8s_api::schema::{Floats, fit_numbers};
use v8s_api::status::Status;
use v8s_api::status::field::Path;
use v8s_api::value::{MAX_REQUEST_BODY, Map, Value};

use super::write::{Ownership, Transformed};
use super::{FieldValidation, Registry, UserInfo, WriteOptions, Written, now};

/// Bytes the `copy` operations of one JSON patch may duplicate.
pub(crate) const MAX_COPY_BYTES: usize = MAX_REQUEST_BODY;

impl Registry {
    /// Patches the object, or the part of it the subresource in `target` owns, with a body
    /// of `content_type`. An apply patch creates the object if there is none.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive; 415 for a patch type the kind does not
    /// accept.
    pub async fn patch(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        content_type: &str,
        body: &[u8],
        force: Option<bool>,
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let info = self.resource_of(target)?;
        // Custom resources have no patch strategy: upstream refuses the type for them.
        let schema = info.schema().filter(|_| !info.is_custom());
        let patch = patcher(content_type, schema.is_some())?;
        let subresource = target.subresource.as_deref();
        let ownership = Ownership::new(&info, subresource);
        let resource = info.group_resource();
        let (field_manager, now) = (options.field_manager.as_deref(), now());
        let alias = self.aliased(&target.gvr);
        let duplicates = if content_type == APPLY_PATCH_YAML
            && options.field_validation != FieldValidation::Ignore
        {
            yaml::duplicate_keys(body)
        } else {
            Vec::new()
        };
        let apply = |current: Option<&_>| {
            let viewed = match (alias, current) {
                (Some(alias), Some(stored)) => Some(alias.as_alias(Clone::clone(stored))),
                _ => None,
            };
            let current = viewed.as_ref().or(current);
            // A status patch addresses `/status` even on an object that has none yet.
            let with_status = current
                .filter(|_| subresource == Some("status"))
                .filter(|object| object.get("status").is_none_or(Value::is_null))
                .map(|object| {
                    let mut object = Clone::clone(object);
                    if let Some(fields) = object.as_object_mut() {
                        fields.insert("status".to_owned(), Value::Object(Map::new()));
                    }
                    object
                });
            let current = with_status.as_ref().or(current);
            let patch_options = PatchOptions {
                resource: &resource,
                name: &target.name,
                fields: &ownership.manager(&info, subresource),
                field_manager: field_manager.unwrap_or_default(),
                force,
                now,
                max_copy_bytes: MAX_COPY_BYTES,
            };
            let mut outcome = patch(current, body, schema, &patch_options)?;
            // Upstream reads what this patch makes from values, not from JSON: a whole
            // float is the integer. What is none is left for the decoder to refuse.
            if let Some(schema) = schema.filter(|_| content_type == STRATEGIC_MERGE_PATCH) {
                drop(fit_numbers(
                    &mut outcome.object,
                    schema,
                    &Path::default(),
                    Floats::Converted,
                ));
            }
            if options.field_validation == FieldValidation::Strict && !duplicates.is_empty() {
                return Err(Status::bad_request(format!(
                    "error strict decoding patch: error converting YAML to JSON: yaml: \
                     unmarshal errors:\n  {}",
                    duplicates.join("\n  ")
                )));
            }
            Ok(Transformed {
                object: match alias {
                    Some(alias) => alias.as_stored(outcome.object, &info.gvk)?,
                    None => outcome.object,
                },
                managed: content_type == APPLY_PATCH_YAML,
            })
        };
        let stored = alias.map(|alias| alias.target(target));
        let at = stored.as_ref().unwrap_or(target);
        let through = alias.map(|_| options.through(&target.gvr));
        let write_options = through.as_ref().unwrap_or(options);
        let mut written = self.transform(user, at, &apply, write_options).await?;
        if let Some(alias) = alias {
            written = alias.written(written);
        }
        written.warnings.extend(duplicates);
        written.created &= content_type == APPLY_PATCH_YAML;
        Ok(written)
    }
}
