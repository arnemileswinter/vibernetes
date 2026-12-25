//! The kubeconfig files that say how the API server reaches webhooks and who it is to them.

use std::path::Path;
use std::sync::{Arc, Weak};
use std::time::Duration;

use tracing::warn;
use v8s_apiserver::admission::{Backend, Identity, Kubeconfigs, WebhookUsers};
use v8s_client::{Credentials, load_kubeconfig, load_kubeconfig_users};
use v8s_crypto::tls::ClientCertificate;

/// How often credentials in files are read again.
const REFRESH: Duration = Duration::from_secs(60);

pub struct Files;

/// What the server presents for `credentials`, renewed for as long as it is in use.
fn identity(credentials: Credentials) -> Result<Arc<Identity>, String> {
    let mut certificate = None;
    let identity = match credentials.read().map_err(|e| e.to_string())? {
        Credentials::Certificate { chain, key } => {
            let shown = ClientCertificate::new(chain, &key).map_err(|e| e.to_string())?;
            certificate = Some(Arc::clone(&shown));
            Identity::new(Some(shown))
        }
        Credentials::Token(token) => {
            let identity = Identity::default();
            identity
                .set_token(token.expose())
                .map_err(|e| e.to_string())?;
            identity
        }
        _ => Identity::default(),
    };
    let identity = Arc::new(identity);
    if matches!(
        credentials,
        Credentials::TokenFile(_) | Credentials::CertificateFiles { .. }
    ) {
        tokio::spawn(renew(credentials, Arc::downgrade(&identity), certificate));
    }
    Ok(identity)
}

async fn renew(
    credentials: Credentials,
    identity: Weak<Identity>,
    certificate: Option<Arc<ClientCertificate>>,
) {
    loop {
        tokio::time::sleep(REFRESH).await;
        let Some(identity) = identity.upgrade() else {
            return;
        };
        let renewed = match (credentials.read(), &certificate) {
            (Ok(Credentials::Certificate { chain, key }), Some(certificate)) => {
                certificate.replace(chain, &key).map_err(|e| e.to_string())
            }
            (Ok(Credentials::Token(token)), _) => identity
                .set_token(token.expose())
                .map_err(|e| e.to_string()),
            (Ok(_), _) => Ok(()),
            (Err(error), _) => Err(error.to_string()),
        };
        if let Err(error) = renewed {
            warn!(error, "keeping the previous webhook credentials");
        }
    }
}

impl Kubeconfigs for Files {
    fn backend(&self, path: &Path) -> Result<Backend, String> {
        let config = load_kubeconfig(path, None).map_err(|e| e.to_string())?;
        Ok(Backend {
            host: config.server.host().to_owned(),
            port: config.server.port(),
            path: config.server.path().to_owned(),
            server_name: config.server.tls_name().clone(),
            trust: config.trust,
            identity: identity(config.credentials)?,
        })
    }

    fn users(&self, path: &Path) -> Result<WebhookUsers, String> {
        let file = load_kubeconfig_users(path).map_err(|e| e.to_string())?;
        let users = file.users.into_iter().map(|(name, credentials)| {
            let identity =
                identity(credentials).map_err(|reason| format!("user {name:?}: {reason}"))?;
            Ok::<_, String>((name, identity))
        });
        Ok(WebhookUsers {
            by_server: users.collect::<Result<_, _>>()?,
            current: file.current,
        })
    }
}
