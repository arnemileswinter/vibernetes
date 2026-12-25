//! JSON questions to a server that is known by its URL.

use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{Method, Request, Uri};
use rustls_pki_types::CertificateDer;
use thiserror::Error;
use v8s_crypto::key::PrivateKey;

use super::{Client, EgressError, ResolveError, ServerTrust, lookup_host};
use crate::serve::{BodyError, full, read_body};

/// Bytes of an answer that are read; an answer may repeat the objects of the question.
const MAX_ANSWER: usize = 64 << 20;
const JSON: &str = "application/json";

#[derive(Debug, Error)]
pub enum CalloutError {
    #[error("the URL must be https://host[:port][/path], without credentials")]
    Url,
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    Request(#[from] http::Error),
    #[error("the answer: {0}")]
    Answer(#[from] BodyError),
    #[error("no answer within {0:?}")]
    Timeout(Duration),
}

pub struct Callout {
    host: String,
    port: u16,
    path: String,
    client: Client,
    timeout: Duration,
}

impl Callout {
    /// `server_name` replaces the URL's host in the check of the certificate. `timeout`
    /// is for a whole call.
    ///
    /// # Errors
    /// When `url` is no URL of a server that speaks TLS.
    pub fn new(
        url: &str,
        trust: &ServerTrust,
        identity: Option<(Vec<CertificateDer<'static>>, &PrivateKey)>,
        server_name: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, CalloutError> {
        let uri: Uri = url.parse().map_err(|_| CalloutError::Url)?;
        let authority = uri.authority().ok_or(CalloutError::Url)?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if uri.scheme_str() != Some("https")
            || uri.query().is_some()
            || authority.as_str().contains('@')
            || host.is_empty()
        {
            return Err(CalloutError::Url);
        }
        Ok(Self {
            host: host.to_owned(),
            port: authority.port_u16().unwrap_or(443),
            path: uri.path().trim_end_matches('/').to_owned(),
            client: Client::presenting(trust, identity, server_name.unwrap_or(host))?
                .with_authority(authority.as_str().to_owned()),
            timeout,
        })
    }

    /// Posts `body` to `verb` below the URL. Returns the status and the body of the answer.
    pub async fn post(&self, verb: &str, body: Bytes) -> Result<(u16, Bytes), CalloutError> {
        tokio::time::timeout(self.timeout, self.exchange(verb, body))
            .await
            .map_err(|_| CalloutError::Timeout(self.timeout))?
    }

    async fn exchange(&self, verb: &str, body: Bytes) -> Result<(u16, Bytes), CalloutError> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}/{verb}", self.path))
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(full(body))?;
        let address = lookup_host(&self.host, self.port).await?;
        let response = self.client.send(address, request).await?;
        let status = response.status().as_u16();
        Ok((status, read_body(response.into_body(), MAX_ANSWER).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(url: &str) -> bool {
        let trust = ServerTrust::from_pem(b"").unwrap();
        let callout = Callout::new(url, &trust, None, None, Duration::from_secs(1));
        matches!(callout, Err(CalloutError::Url))
    }

    #[test]
    fn only_servers_behind_tls_are_called() {
        assert!(!refused("https://extender.example/scheduler/"));
        assert!(!refused("https://[::1]:8443"));
        for url in [
            "http://extender.example",
            "extender.example",
            "/scheduler",
            "https://user:password@extender.example",
            "https://extender.example/?verb=",
            "",
        ] {
            assert!(refused(url), "{url}");
        }
    }
}
