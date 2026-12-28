use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use shamir_engine::function::{HttpRequest, HttpResponse, NetGateway, NetGatewayError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::shamir_db::gateway::http_exchange::{system_tls, tls_config};
use crate::shamir_db::http_gateway::HttpNetGateway;

const DEADLINE: Duration = Duration::from_secs(15);

fn self_signed(name: &str) -> (CertificateDer<'static>, Arc<ServerConfig>) {
    let certified = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
        .unwrap();
    (certificate, Arc::new(config))
}

/// `https://localhost` against a server that shows `served`, trusting `trusted`.
async fn fetch_localhost(
    served: Arc<ServerConfig>,
    trusted: CertificateDer<'static>,
) -> Result<HttpResponse, NetGatewayError> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut roots = RootCertStore::empty();
    roots.add(trusted).unwrap();
    let gateway =
        HttpNetGateway::new(vec!["localhost".into()]).with_tls_config(tls_config(roots).unwrap());
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        // The client refuses a bad certificate during the handshake.
        let Ok(mut stream) = TlsAcceptor::from(served).accept(stream).await else {
            return;
        };
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure")
            .await;
        let _ = stream.shutdown().await;
    };
    let request = HttpRequest {
        method: "GET".into(),
        url: format!("https://localhost:{port}/"),
        headers: vec![],
        body: vec![],
    };
    let (result, ()) = tokio::time::timeout(DEADLINE, async {
        tokio::join!(gateway.fetch(request), server)
    })
    .await
    .expect("https exchange timed out");
    result
}

fn assert_handshake_failed(result: Result<HttpResponse, NetGatewayError>) {
    match result {
        Err(NetGatewayError::Transport(message)) => {
            assert!(message.contains("TLS handshake failed"), "{message}")
        }
        other => panic!("expected a TLS failure, got {other:?}"),
    }
}

#[tokio::test]
async fn https_with_a_trusted_certificate_succeeds() {
    let (certificate, server) = self_signed("localhost");
    let response = fetch_localhost(server, certificate).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"secure");
}

#[tokio::test]
async fn https_with_an_untrusted_certificate_is_refused() {
    let (_, server) = self_signed("localhost");
    let (other, _) = self_signed("localhost");
    assert_handshake_failed(fetch_localhost(server, other).await);
}

#[tokio::test]
async fn https_with_a_certificate_of_another_host_is_refused() {
    let (certificate, server) = self_signed("other.test");
    assert_handshake_failed(fetch_localhost(server, certificate).await);
}

#[tokio::test]
async fn the_certificates_of_the_operating_system_are_loaded() {
    let first = system_tls().await.expect("trusted certificates");
    let second = system_tls().await.expect("trusted certificates");
    assert!(Arc::ptr_eq(&first, &second), "read once per process");
}
