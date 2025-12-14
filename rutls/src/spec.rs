#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionId {
    ServerName,
    StatusRequest,
    SupportedGroups,
    SupportedVersions,
    SignatureAlgorithms,
    ApplicationLayerProtocolNegotiation,
    PskKeyExchangeModes,
    KeyShare,
    Padding,
    Grease,
    // Add other extensions as needed
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreaseStyle {
    None,
    Random,
    Fixed(u16),
}

#[derive(Debug, Clone)]
pub struct ClientHelloSpec {
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<ExtensionId>,
    pub tls_vers_min: u16,
    pub tls_vers_max: u16,
    pub compression_methods: Vec<u8>,
    pub grease_style: GreaseStyle,
}

impl Default for ClientHelloSpec {
    fn default() -> Self {
        Self {
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
            tls_vers_min: 0x0303, // TLS 1.2
            tls_vers_max: 0x0304, // TLS 1.3
            compression_methods: vec![0],
            grease_style: GreaseStyle::None,
        }
    }
}
