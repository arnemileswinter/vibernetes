//! HTTP API server: authn, authz, admission, registry, CRDs, aggregation.

pub mod audit;
pub mod authn;
pub mod authz;
pub mod health;
pub mod inprocess;
pub mod pki;
mod query;
pub mod registry;
pub mod request_info;
pub mod sealer;
pub mod serve;
pub mod tls;
pub mod version;
