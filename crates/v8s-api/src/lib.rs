//! API machinery: GVK/GVR, object metadata, schemas, selectors, patch, server-side apply.

pub mod apply;
pub mod cidr;
pub mod client;
mod gofmt;
pub mod ident;
pub mod intstr;
pub mod legacy_token;
pub mod meta;
pub mod patch;
pub mod proto;
pub mod quantity;
pub mod schema;
pub mod selector;
pub mod status;
pub mod time;
pub mod timezone;
pub mod value;
pub mod zpages;
