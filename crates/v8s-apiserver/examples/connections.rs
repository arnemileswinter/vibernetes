//! Opens idle connections to a running server so that its memory per
//! connection can be read from `/proc/<pid>/status`:
//! `connections <host:port> <ca.crt> <count> <h1|h2>`.
//! Holds the connections until stdin closes.

use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use v8s_crypto::cert::TrustBundle;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [addr, ca, count, protocol] = args.as_slice() else {
        return Err("usage: connections <host:port> <ca.crt> <count> <h1|h2>".into());
    };
    let roots = CertificateDer::pem_file_iter(ca)?.collect::<Result<Vec<_>, _>>()?;
    let mut config = v8s_crypto::tls::client_config(&TrustBundle::new(roots)?, None)?;
    let h2 = protocol == "h2";
    config.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let connector = TlsConnector::from(Arc::new(config));

    let mut held = Vec::new();
    let mut buf = [0u8; 4096];
    for _ in 0..count.parse::<usize>()? {
        let tcp = TcpStream::connect(addr.as_str()).await?;
        let mut stream = connector
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        if h2 {
            // Client preface and an empty SETTINGS frame: an established, idle HTTP/2 connection.
            stream
                .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
                .await?;
        } else {
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
        }
        let _ = stream.read(&mut buf).await?;
        held.push(stream);
    }
    println!("holding {} connections", held.len());
    let _ = tokio::io::stdin().read(&mut buf).await;
    Ok(())
}
