//! Admission: the plugins every write passes between authorization and the store.
//!
//! [`Chain`] runs its plugins in order, first all mutations ([`Chain::admit`]), then,
//! on the object as it will be stored, all checks ([`Chain::validate`]). The registry
//! calls both for every create, update and delete; handlers call them for connect
//! requests. One plugin lives in one file named after it.

mod namespace_lifecycle;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::pin::Pin;

use v8s_api::client::DeleteOptions;
use v8s_api::ident::{
    GroupResource, GroupVersionKind, GroupVersionResource, ResourceRef, ResourceScope,
};
use v8s_api::status::Status;
use v8s_api::value::Value;

pub use self::namespace_lifecycle::NamespaceLifecycle;
use crate::registry::{ListOptions, Registry, UserInfo};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create,
    Update,
    Delete,
    Connect,
}

impl Operation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
        }
    }
}

/// The options of the request, as an admission review reports them.
#[derive(Debug, Clone, PartialEq)]
pub enum Options<'a> {
    None,
    /// `CreateOptions`, `UpdateOptions` or `PatchOptions` by operation.
    Write {
        field_manager: Option<&'a str>,
        field_validation: &'a str,
    },
    Delete(&'a DeleteOptions),
}

/// What is asked, by whom. The object itself is passed alongside: it is `Null` when the
/// operation has none (delete), and the options object of a connect request.
pub struct Request<'a> {
    pub registry: &'a Registry,
    pub operation: Operation,
    pub user: &'a UserInfo,
    pub resource: &'a GroupVersionResource,
    pub kind: &'a GroupVersionKind,
    /// Empty for the resource itself.
    pub subresource: &'a str,
    /// Empty for cluster-scoped resources.
    pub namespace: &'a str,
    /// Empty for a create that leaves the name to `generateName`.
    pub name: &'a str,
    /// The stored object for update and delete.
    pub old_object: Option<&'a Value>,
    pub options: Options<'a>,
    pub dry_run: bool,
}

impl Request<'_> {
    #[must_use]
    pub fn group_resource(&self) -> GroupResource {
        self.resource.group_resource()
    }

    /// Whether the request is for the given resource, whatever its version.
    #[must_use]
    pub fn is_resource(&self, group: &str, resource: &str) -> bool {
        self.resource.group == group && self.resource.resource == resource
    }

    /// A 403 naming the object as upstream names it: by its name, else its `generateName`.
    #[must_use]
    pub fn forbidden(&self, object: &Value, cause: impl std::fmt::Display) -> Status {
        let meta = |key| object.pointer(key).and_then(Value::as_str).unwrap_or("");
        let name = if object.is_object() {
            match meta("/metadata/name") {
                "" => meta("/metadata/generateName"),
                name => name,
            }
        } else {
            self.name
        };
        Status::forbidden(&self.group_resource(), name, cause)
    }

    /// The stored object, `None` when it does not exist.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn get(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Option<Value>, Status> {
        let target = ResourceRef {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
            name: name.into(),
            subresource: None,
        };
        match self.registry.get(&target) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(Status::internal_error),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(Status::internal_error(status.message)),
        }
    }

    /// The name of the class marked as default by one of the annotations; of several,
    /// the newest, then the first by name.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn default_class(
        &self,
        gvr: &GroupVersionResource,
        annotations: &[&str],
    ) -> Result<Option<String>, Status> {
        let meta = |class: &Value, key: &str| {
            class
                .pointer(&format!("/metadata/{key}"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let mut defaults: Vec<(String, String)> = self
            .list(gvr, None)?
            .iter()
            .filter(|class| {
                annotations.iter().any(|annotation| {
                    class
                        .pointer("/metadata/annotations")
                        .and_then(|a| a.get(annotation))
                        .and_then(Value::as_str)
                        == Some("true")
                })
            })
            .map(|class| (meta(class, "creationTimestamp"), meta(class, "name")))
            .collect();
        defaults.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(defaults.into_iter().next().map(|(_, name)| name))
    }

    /// Every stored object of a resource, in one namespace or in all.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn list(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
    ) -> Result<Vec<Value>, Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        let listed = self
            .registry
            .list(&scope, &ListOptions::default())
            .map_err(|status| Status::internal_error(status.message))?;
        listed
            .items
            .iter()
            .map(|bytes| serde_json::from_slice(bytes).map_err(Status::internal_error))
            .collect()
    }
}

#[derive(Debug, Default)]
pub struct Outcome {
    /// One entry per `Warning` header.
    pub warnings: Vec<String>,
    pub audit_annotations: Vec<(String, String)>,
    /// A webhook or policy changed the object: it must be defaulted again, and the
    /// built-in plugins see it once more.
    pub mutated_externally: bool,
    /// Set while the mutating plugins run a second time.
    pub reinvocation: bool,
}

/// A plugin that decides from the request and the registry's state alone.
pub trait Plugin: Send + Sync {
    fn name(&self) -> &'static str;

    /// May change the object. Runs before validation of the object.
    ///
    /// # Errors
    /// The `Status` that refuses the request.
    fn admit(
        &self,
        _request: &Request<'_>,
        _object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        Ok(())
    }

    /// Sees the object as it will be stored.
    ///
    /// # Errors
    /// The `Status` that refuses the request.
    fn validate(
        &self,
        _request: &Request<'_>,
        _object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        Ok(())
    }
}

/// A plugin that waits for something: another server, or a write of its own.
pub trait AsyncPlugin: Send + Sync {
    fn name(&self) -> &'static str;

    fn admit<'a>(
        &'a self,
        _request: &'a Request<'a>,
        _object: &'a mut Value,
        _outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn validate<'a>(
        &'a self,
        _request: &'a Request<'a>,
        _object: &'a Value,
        _outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

pub enum Step {
    Sync(Box<dyn Plugin>),
    Async(Box<dyn AsyncPlugin>),
}

impl Step {
    pub fn sync(plugin: impl Plugin + 'static) -> Self {
        Self::Sync(Box::new(plugin))
    }

    pub fn asynchronous(plugin: impl AsyncPlugin + 'static) -> Self {
        Self::Async(Box::new(plugin))
    }

    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sync(plugin) => plugin.name(),
            Self::Async(plugin) => plugin.name(),
        }
    }
}

pub struct Chain {
    steps: Vec<Step>,
}

impl Chain {
    #[must_use]
    pub fn new(steps: Vec<Step>) -> Self {
        Self { steps }
    }

    /// The names of the plugins in the order they run.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        self.steps.iter().map(Step::name)
    }

    async fn mutate(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for step in &self.steps {
            match step {
                Step::Sync(plugin) => plugin.admit(request, object, outcome)?,
                Step::Async(plugin) => plugin.admit(request, object, outcome).await?,
            }
        }
        Ok(())
    }

    /// Runs the mutating phase. When a webhook or policy changed the object, every
    /// plugin runs once more so that none decides on an object it has not seen.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub async fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        self.mutate(request, object, outcome).await?;
        if outcome.mutated_externally {
            outcome.reinvocation = true;
            let again = self.mutate(request, object, outcome).await;
            outcome.reinvocation = false;
            again?;
        }
        Ok(())
    }

    /// Runs the validating phase.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub async fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for step in &self.steps {
            match step {
                Step::Sync(plugin) => plugin.validate(request, object, outcome)?,
                Step::Async(plugin) => plugin.validate(request, object, outcome).await?,
            }
        }
        Ok(())
    }
}
