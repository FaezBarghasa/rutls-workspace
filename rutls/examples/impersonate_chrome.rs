
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

// Use the ClientConfig from your forked `rutls-core`
use rutls_core::client::ClientConfig;
use rutls_core::RootCertStore;

// Import the BoringSSL provider
use boring_rustls_provider::provider as boring_provider;

// Import the preset from the `rutls` crate
use rutls::presets;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Initialize the `boring-rustls-provider`
    // This sets BoringSSL as the cryptographic backend.
    let crypto_provider = boring_provider();

    // Create a root certificate store to verify the server certificate.
    // We are using the `webpki-roots` crate for a convenient set of root CAs.
    let mut root_store = RootCertStore::empty();
    root_store.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
        rustls::OwnedTrustAnchor::from_subject_spki_name_constraints(
            ta.subject,
            ta.spki,
            ta.name_constraints,
        )
    }));

    // 2. & 3. Build a client configuration and apply the Chrome 120 fingerprint.
    // We use `builder_with_provider` to ensure our BoringSSL provider is used.
    println!("Applying Chrome 120 fingerprint...");
    let spec = presets::chrome_120();
    let config = ClientConfig::builder_with_provider(Arc::new(crypto_provider))
        .with_safe_defaults()
        .with_root_certificates(root_store)
        // This is the custom method you added to `rutls-core`'s builder
        .with_fingerprint(spec)
        .with_no_client_auth();

    // 4. Connect to google.com:443 using the custom configuration.
    let connector = TlsConnector::from(Arc::new(config));
    let domain = "google.com";
    let stream = TcpStream::connect(format!("{}:443", domain)).await?;

    println!("Establishing TLS connection to {}...", domain);
    let domain = domain.try_into()?;
    let mut tls_stream = connector.connect(domain, stream).await?;
    println!("TLS connection established.");

    // 5. Send a simple HTTP GET request and print the response status.
    println!("Sending HTTP GET request...");
    let request = "GET / HTTP/1.1\r\nHost: google.com\r\nConnection: close\r\nAccept: */*\r\n\r\n";
    tls_stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    tls_stream.read_to_end(&mut response).await?;

    let response_str = String::from_utf8_lossy(&response);
    if let Some(status_line) = response_str.lines().next() {
        println!("\nResponse Status: {}", status_line);
    } else {
        println!("\nCould not parse HTTP response.");
    }

    Ok(())
}
