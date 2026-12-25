//! HTTP API server: authn, authz, admission, registry, CRDs, aggregation.

pub mod admission;
pub mod aggregator;
pub mod audit;
pub mod authn;
pub mod authz;
mod compress;
pub mod crd;
pub mod discovery;
mod document;
pub mod egress;
mod gzip;
pub mod handlers;
pub mod health;
pub mod inprocess;
pub mod limits;
pub mod metrics;
pub mod openapi;
pub mod pki;
mod query;
pub mod registry;
pub mod request_info;
pub mod resource_metrics;
pub mod sealer;
pub mod serve;
pub mod streaming;
pub mod tls;
pub mod version;
