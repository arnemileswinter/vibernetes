#![allow(dead_code, clippy::unwrap_used, reason = "shared test helpers")]

use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use v8s_apiserver::pki::{Identity, Pki, PkiConfig};

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "v8s-apiserver-it-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn pki(dir: &TempDir) -> Pki {
    let config = PkiConfig {
        dir: dir.0.join("pki"),
        key_type: v8s_crypto::alg::KeyType::DEFAULT,
        cluster_domain: "cluster.local".into(),
        service_ip: "10.43.0.1".parse().unwrap(),
        dns_names: vec![],
        ip_addresses: vec![],
    };
    Pki::load_or_create(config, SystemTime::now()).unwrap()
}

pub fn client_config(pki: &Pki, identity: Option<&Identity>, alpn: &[&str]) -> ClientConfig {
    let identity = identity.map(|i| (vec![i.certificate.clone()], &i.private_key));
    let mut config = v8s_crypto::tls::client_config(pki.cluster_ca().trust(), identity).unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    config
}

pub async fn connect(
    addr: SocketAddr,
    config: ClientConfig,
) -> std::io::Result<TlsStream<TcpStream>> {
    connect_as(addr, config, "localhost").await
}

pub async fn connect_as(
    addr: SocketAddr,
    config: ClientConfig,
    name: &'static str,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from(name).unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
}
