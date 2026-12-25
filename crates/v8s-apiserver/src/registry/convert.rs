//! Version conversion at the storage boundary, for resources served in versions other
//! than the one an object is stored in.

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use v8s_api::status::Status;
use v8s_api::value::{Value, to_canonical_bytes};

use super::strategy::Strategy;
use super::{Registry, ResourceInfo, parse_stored};

pub type ConvertFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<Value>, Status>> + Send + 'a>>;

/// The form a conversion produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The version the resource is served at.
    Served,
    /// The version new objects are stored in.
    Storage,
}

pub trait Conversion: Send + Sync {
    /// Every stored object already has the served form: nothing is read or copied.
    fn serves_stored(&self) -> bool;

    /// Converts in process. False if the object needs [`Conversion::remote`]; it is then
    /// unchanged. Converting an object that has the target form changes nothing.
    fn local(&self, object: &mut Value, target: Target) -> bool;

    /// Whether some objects need [`Conversion::remote`].
    fn leaves_process(&self) -> bool {
        false
    }

    /// Converts by asking outside the process. The result has one object per input, in
    /// order.
    fn remote<'a>(&'a self, objects: Vec<Value>, _target: Target) -> ConvertFuture<'a> {
        Box::pin(async move { Ok(objects) })
    }
}

fn active(strategy: &dyn Strategy) -> Option<&dyn Conversion> {
    strategy.conversion().filter(|c| !c.serves_stored())
}

/// The served form of stored bytes, as far as it can be had in process.
pub(super) fn view(strategy: &dyn Strategy, stored: Bytes) -> Bytes {
    let Some(conversion) = active(strategy) else {
        return stored;
    };
    let Ok(mut object) = serde_json::from_slice::<Value>(&stored) else {
        return stored;
    };
    if conversion.local(&mut object, Target::Served) {
        to_canonical_bytes(&object)
    } else {
        stored
    }
}

pub(super) fn view_all(strategy: &dyn Strategy, items: &mut [Bytes]) {
    if active(strategy).is_some() {
        for item in items {
            *item = view(strategy, std::mem::take(item));
        }
    }
}

async fn single(
    conversion: &dyn Conversion,
    object: Value,
    target: Target,
) -> Result<Value, Status> {
    conversion
        .remote(vec![object], target)
        .await?
        .pop()
        .ok_or_else(|| Status::internal_error("conversion returned no object"))
}

/// A stored object in its served form.
pub(super) async fn served(strategy: &dyn Strategy, stored: &[u8]) -> Result<Value, Status> {
    let mut object = parse_stored(stored)?;
    if let Some(conversion) = active(strategy)
        && !conversion.local(&mut object, Target::Served)
    {
        object = single(conversion, object, Target::Served).await?;
    }
    Ok(object)
}

/// The form of `object` that is stored, when it is not `object` itself.
pub(super) async fn storage(
    strategy: &dyn Strategy,
    object: &Value,
) -> Result<Option<Value>, Status> {
    let Some(conversion) = active(strategy) else {
        return Ok(None);
    };
    let mut converted = object.clone();
    if !conversion.local(&mut converted, Target::Storage) {
        converted = single(conversion, converted, Target::Storage).await?;
    }
    Ok(Some(converted))
}

/// The served form of bytes that are in stored form or already served.
pub(super) async fn finish(
    strategy: &dyn Strategy,
    items: Vec<Bytes>,
) -> Result<Vec<Bytes>, Status> {
    let Some(conversion) = active(strategy) else {
        return Ok(items);
    };
    let mut out = Vec::with_capacity(items.len());
    let mut pending = Vec::new();
    let mut slots = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        let mut object = parse_stored(&item)?;
        if conversion.local(&mut object, Target::Served) {
            out.push(to_canonical_bytes(&object));
        } else {
            out.push(item);
            pending.push(object);
            slots.push(index);
        }
    }
    if pending.is_empty() {
        return Ok(out);
    }
    let converted = conversion.remote(pending, Target::Served).await?;
    if converted.len() != slots.len() {
        return Err(Status::internal_error(
            "conversion returned a different number of objects",
        ));
    }
    for (slot, object) in slots.into_iter().zip(converted) {
        out[slot] = to_canonical_bytes(&object);
    }
    Ok(out)
}

pub(super) async fn finish_one(strategy: &dyn Strategy, item: Bytes) -> Result<Bytes, Status> {
    finish(strategy, vec![item])
        .await?
        .pop()
        .ok_or_else(|| Status::internal_error("conversion returned no object"))
}

impl Registry {
    /// Completes what [`Registry::get`], [`Registry::list`] and a watch return for a
    /// resource whose conversion leaves the process: those answer without waiting, with
    /// such objects still in their stored version. A no-op for every other resource.
    ///
    /// # Errors
    /// The conversion failed.
    pub async fn served_form(
        &self,
        info: &ResourceInfo,
        items: Vec<Bytes>,
    ) -> Result<Vec<Bytes>, Status> {
        match info.strategy.conversion() {
            Some(conversion) if conversion.leaves_process() => finish(&*info.strategy, items).await,
            _ => Ok(items),
        }
    }
}
