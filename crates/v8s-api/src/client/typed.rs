use std::marker::PhantomData;

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{Client, DeleteOptions, ListOptions, Object, Patch, Result, WriteOptions};
use crate::ident::{ResourceRef, ResourceScope};
use crate::status::Status;

/// A typed view of one collection: the same operations as [`Client`], encoding and decoding
/// `T` at the edge. `T` is whatever shape the caller needs of the resource, not necessarily
/// all of it.
pub struct Typed<'c, T> {
    client: &'c dyn Client,
    scope: ResourceScope,
    shape: PhantomData<fn() -> T>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedList<T> {
    pub resource_version: String,
    pub continue_token: Option<String>,
    pub items: Vec<T>,
}

fn decode<T: DeserializeOwned>(object: &Object) -> Result<T> {
    object
        .decode()
        .map_err(|e| Status::internal_error(format_args!("decoding response: {e}")))
}

fn encode<T: Serialize>(object: &T) -> Result<Bytes> {
    serde_json::to_vec(object)
        .map(Bytes::from)
        .map_err(|e| Status::bad_request(format!("encoding request: {e}")))
}

impl<'c, T: DeserializeOwned + Serialize> Typed<'c, T> {
    #[must_use]
    pub fn new(client: &'c dyn Client, scope: ResourceScope) -> Self {
        Self {
            client,
            scope,
            shape: PhantomData,
        }
    }

    fn object(&self, name: &str) -> ResourceRef {
        self.scope.object(name)
    }

    /// # Errors
    /// The `Status` of the failed request, or an internal error when the response does not
    /// decode as `T`. The same holds for the other operations.
    pub async fn get(&self, name: &str) -> Result<T> {
        decode(&self.client.get(&self.object(name)).await?)
    }

    pub async fn list(&self, options: &ListOptions) -> Result<TypedList<T>> {
        let list = self.client.list(&self.scope, options).await?;
        Ok(TypedList {
            resource_version: list.resource_version,
            continue_token: list.continue_token,
            items: list.items.iter().map(decode).collect::<Result<_>>()?,
        })
    }

    pub async fn create(&self, object: &T, options: &WriteOptions) -> Result<T> {
        decode(
            &self
                .client
                .create(&self.scope, encode(object)?, options)
                .await?,
        )
    }

    pub async fn update(&self, name: &str, object: &T, options: &WriteOptions) -> Result<T> {
        decode(
            &self
                .client
                .update(&self.object(name), encode(object)?, options)
                .await?,
        )
    }

    /// Replaces only the object's status.
    pub async fn update_status(&self, name: &str, object: &T, options: &WriteOptions) -> Result<T> {
        let target = self.object(name).subresource("status");
        decode(
            &self
                .client
                .update(&target, encode(object)?, options)
                .await?,
        )
    }

    pub async fn patch(&self, name: &str, patch: Patch, options: &WriteOptions) -> Result<T> {
        decode(
            &self
                .client
                .patch(&self.object(name), patch, options)
                .await?,
        )
    }

    pub async fn delete(&self, name: &str, options: &DeleteOptions) -> Result<()> {
        self.client
            .delete(&self.object(name), options)
            .await
            .map(drop)
    }
}
