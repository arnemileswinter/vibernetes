//! Admission of requests that open a connection to an object: exec, attach, port
//! forwarding and proxying.

use v8s_api::ident::{GroupVersionKind, ResourceRef};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Registry, UserInfo};
use crate::admission::{Operation, Options, Outcome, Request};

impl Registry {
    /// Asks admission whether `user` may connect to the subresource in `target`.
    /// `options` is the request's options object of the core kind `kind`, such as
    /// `PodExecOptions`. The answer is that object as admission leaves it: the
    /// connection is to be made with it.
    ///
    /// # Errors
    /// The refusal of a plugin, or 404 for a resource that is not served.
    pub async fn admit_connect(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        kind: &str,
        mut options: Value,
    ) -> Result<Value, Status> {
        let Some(chain) = self.admission() else {
            return Ok(options);
        };
        let info = self.resource(&target.gvr)?;
        let kind = GroupVersionKind::new("", "v1", kind);
        let request = Request {
            registry: self,
            operation: Operation::Connect,
            user,
            resource: &info.gvr,
            kind: &kind,
            requested: (&kind, &info.gvr),
            subresource: target.subresource.as_deref().unwrap_or_default(),
            namespace: target.namespace.as_deref().unwrap_or_default(),
            name: &target.name,
            old_object: None,
            options: Options::None,
            dry_run: false,
        };
        let mut outcome = Outcome::default();
        chain.admit(&request, &mut options, &mut outcome).await?;
        chain.validate(&request, &options, &mut outcome).await?;
        Ok(options)
    }
}
