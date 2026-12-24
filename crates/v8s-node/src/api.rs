//! The API resources the agent reads and writes, and the conversions between its clock and
//! API timestamps.

use bytes::Bytes;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, Time};
use k8s_openapi::jiff::Timestamp;
use serde::Serialize;
use v8s_api::client::{Client, Object, Result, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;

pub(crate) const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
pub(crate) const EVENTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "events");
pub(crate) const LEASES: GroupVersionResource =
    GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases");

pub(crate) fn time(unix_seconds: i64) -> Time {
    Time(Timestamp::from_second(unix_seconds).unwrap_or(Timestamp::UNIX_EPOCH))
}

pub(crate) fn time_from_nanos(unix_nanos: i64) -> Time {
    time(unix_nanos.div_euclid(1_000_000_000))
}

pub(crate) fn micro_time(unix_nanos: i64) -> MicroTime {
    MicroTime(
        Timestamp::from_microsecond(unix_nanos.div_euclid(1_000)).unwrap_or(Timestamp::UNIX_EPOCH),
    )
}

pub(crate) fn encode<T: Serialize>(object: &T) -> Result<Bytes> {
    serde_json::to_vec(object)
        .map(Bytes::from)
        .map_err(|e| Status::bad_request(format!("encoding request: {e}")))
}

pub(crate) async fn create<T: Serialize>(
    client: &dyn Client,
    scope: &ResourceScope,
    object: &T,
) -> Result<Object> {
    client
        .create(scope, encode(object)?, &WriteOptions::default())
        .await
}

pub(crate) async fn update<T: Serialize>(
    client: &dyn Client,
    target: &ResourceRef,
    object: &T,
) -> Result<Object> {
    client
        .update(target, encode(object)?, &WriteOptions::default())
        .await
}
