//! Patch requests: the patch formats and server-side apply of `v8s-api`, through the
//! write path of updates.

use v8s_api::ident::ResourceRef;
use v8s_api::patch::{APPLY_PATCH_YAML, PatchOptions, patcher};
use v8s_api::status::Status;

use super::write::{Ownership, Transformed};
use super::{Registry, UserInfo, WriteOptions, Written, now};

/// Bytes the `copy` operations of one JSON patch may duplicate.
const MAX_COPY_BYTES: usize = 8 * 1024 * 1024;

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
        let info = self.resource(&target.gvr)?;
        // Custom resources have no patch strategy: upstream refuses the type for them.
        let schema = info.schema().filter(|_| !info.is_custom());
        let patch = patcher(content_type, schema.is_some())?;
        let subresource = target.subresource.as_deref();
        let ownership = Ownership::new(&info, subresource);
        let resource = info.group_resource();
        let (field_manager, now) = (options.field_manager.as_deref(), now());
        let alias = self.aliased(&target.gvr);
        let apply = |current: Option<&_>| {
            let viewed = match (alias, current) {
                (Some(alias), Some(stored)) => Some(alias.as_alias(Clone::clone(stored))),
                _ => None,
            };
            let current = viewed.as_ref().or(current);
            let patch_options = PatchOptions {
                resource: &resource,
                name: &target.name,
                fields: &ownership.manager(&info, subresource),
                field_manager: field_manager.unwrap_or_default(),
                force,
                now,
                max_copy_bytes: MAX_COPY_BYTES,
            };
            let outcome = patch(current, body, schema, &patch_options)?;
            Ok(Transformed {
                object: match alias {
                    Some(alias) => alias.as_stored(outcome.object),
                    None => outcome.object,
                },
                managed: content_type == APPLY_PATCH_YAML,
            })
        };
        let stored = alias.map(|alias| alias.target(target));
        let at = stored.as_ref().unwrap_or(target);
        let mut written = self.transform(user, at, &apply, options).await?;
        if let Some(alias) = alias {
            written = alias.written(written);
        }
        written.created &= content_type == APPLY_PATCH_YAML;
        Ok(written)
    }
}
