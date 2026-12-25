//! The API client of agents: [`v8s_api::client::Client`] over HTTP/2 and TLS 1.3.

mod config;
mod connection;
mod http;
mod identity;
mod join;
mod kubeconfig;
mod metrics;
mod request;
mod servers;
mod watch;

pub use self::config::{
    Config, Credentials, Error, Server, Servers, Token, WarningHook, certificates_from_pem,
    private_key_from_pem,
};
pub use self::http::HttpClient;
pub use self::identity::{Rotation, ServingCertificate};
pub use self::join::{Join, JoinError, JoinToken, Joined, TokenNodes, is_joined};
pub use self::kubeconfig::{
    Users as KubeconfigUsers, load as load_kubeconfig, load_users as load_kubeconfig_users,
};
pub use self::metrics::{collect_metrics, serving_certificate_not_renewed};
