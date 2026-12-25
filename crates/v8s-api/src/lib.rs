//! API machinery: GVK/GVR, object metadata, schemas, selectors, patch, server-side apply.

pub mod apply;
pub mod cidr;
pub mod client;
pub mod connections;
pub mod contain;
mod gofmt;
pub mod ident;
pub mod intstr;
pub mod kubeconfig;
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
pub mod weight;
pub mod zpages;
