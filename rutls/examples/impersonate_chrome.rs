
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use rustls::ClientConfig;
use rutls::presets;
use boring_rustls_provider::provider;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Initialize the boring-rustls-provider
    let provider = provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
        rustls::OwnedTrustAnchor::from_subject_spki_name_constraints(
            ta.subject,
            ta.spki,
            ta.name_constraints,
        )
    }));

    // 2. Use rutls::RutlsClient::builder() and apply the fingerprint
    let spec = presets::chrome_120();
    let config = ClientConfig::builder()
        .with_safe_defaults()
        .with_custom_certificate_verifier(Arc::new(rustls::client::WebPkiVerifier::new(root_store, None)))
        .with_client_auth_cert(vec![], rustls::PrivateKey(vec![]))?
        .with_fingerprint(spec);

    let connector = TlsConnector::from(Arc::new(config));
    let domain = "google.com";
    let stream = TcpStream::connect(format!("{}:443", domain)).await?;

    // 4. Connect to google.com:443
    let mut tls_stream = connector.connect(domain.try_into().unwrap(), stream).await?;

    // 5. Send a simple HTTP GET and print the response status
    use tokio::io::{AsyncWriteExt, AsyncReadExt};
    tls_stream.write_all(b"GET / HTTP/1.1\r\nHost: google.com\r\nConnection: close\r\n\r\n").await?;

    let mut response = Vec::new();
    tls_stream.read_to_end(&mut response).await?;

    let response_str = String::from_utf8_lossy(&response);
    if let Some(status_line) = response_str.lines().next() {
        println!("Response Status: {}", status_line);
    } else {
        println!("Could not parse response");
    }

    Ok(())
}
