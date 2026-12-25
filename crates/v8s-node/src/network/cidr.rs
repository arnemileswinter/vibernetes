//! Address ranges of the pod network: the cluster's one implementation.

pub(crate) use v8s_api::cidr::address;
pub use v8s_api::cidr::{Cidr, Family, ParseError as ParseCidrError};
