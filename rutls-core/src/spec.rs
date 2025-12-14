//! TLS ClientHello specification for fingerprint customization.
//!
//! This module defines the structures used to specify custom TLS fingerprints,
//! allowing fine-grained control over ClientHello construction.

use crate::grease::GreaseValue;

/// TLS Extension identifier
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtensionId {
    /// Server Name Indication (SNI) - RFC 6066
    ServerName,
    /// Maximum Fragment Length - RFC 6066
    MaxFragmentLength,
    /// Client Certificate URL - RFC 6066
    ClientCertificateUrl,
    /// Trusted CA Keys - RFC 6066
    TrustedCaKeys,
    /// Truncated HMAC - RFC 6066
    TruncatedHmac,
    /// Status Request (OCSP Stapling) - RFC 6066
    StatusRequest,
    /// Supported Groups (Elliptic Curves) - RFC 8422
    SupportedGroups,
    /// EC Point Formats - RFC 8422
    EcPointFormats,
    /// Signature Algorithms - RFC 8446
    SignatureAlgorithms,
    /// Use SRTP - RFC 5764
    UseSrtp,
    /// Heartbeat - RFC 6520
    Heartbeat,
    /// Application Layer Protocol Negotiation - RFC 7301
    ApplicationLayerProtocolNegotiation,
    /// Signed Certificate Timestamp - RFC 6962
    SignedCertificateTimestamp,
    /// Client Certificate Type - RFC 7250
    ClientCertificateType,
    /// Server Certificate Type - RFC 7250
    ServerCertificateType,
    /// Padding - RFC 7685
    Padding,
    /// Encrypt Then Mac - RFC 7366
    EncryptThenMac,
    /// Extended Master Secret - RFC 7627
    ExtendedMasterSecret,
    /// Session Ticket - RFC 5077
    SessionTicket,
    /// Pre-Shared Key - RFC 8446
    PreSharedKey,
    /// Early Data - RFC 8446
    EarlyData,
    /// Supported Versions - RFC 8446
    SupportedVersions,
    /// Cookie - RFC 8446
    Cookie,
    /// PSK Key Exchange Modes - RFC 8446
    PskKeyExchangeModes,
    /// Certificate Authorities - RFC 8446
    CertificateAuthorities,
    /// OID Filters - RFC 8446
    OidFilters,
    /// Post Handshake Auth - RFC 8446
    PostHandshakeAuth,
    /// Signature Algorithms Cert - RFC 8446
    SignatureAlgorithmsCert,
    /// Key Share - RFC 8446
    KeyShare,
    /// Compress Certificate - RFC 8879
    CompressCertificate,
    /// Record Size Limit - RFC 8449
    RecordSizeLimit,
    /// Delegated Credentials - draft-ietf-tls-subcerts
    DelegatedCredentials,
    /// Application Settings (ALPS) - draft-vvv-tls-alps
    ApplicationSettings,
    /// Encrypted Client Hello (ECH) - draft-ietf-tls-esni
    EncryptedClientHello,
    /// Renegotiation Info - RFC 5746
    RenegotiationInfo,
    /// GREASE extension (placeholder for random values)
    Grease,
    /// Custom extension with raw ID
    Custom(u16),
}

impl ExtensionId {
    /// Convert to the wire format extension type ID
    pub fn to_u16(&self) -> u16 {
        match self {
            Self::ServerName => 0,
            Self::MaxFragmentLength => 1,
            Self::ClientCertificateUrl => 2,
            Self::TrustedCaKeys => 3,
            Self::TruncatedHmac => 4,
            Self::StatusRequest => 5,
            Self::SupportedGroups => 10,
            Self::EcPointFormats => 11,
            Self::SignatureAlgorithms => 13,
            Self::UseSrtp => 14,
            Self::Heartbeat => 15,
            Self::ApplicationLayerProtocolNegotiation => 16,
            Self::SignedCertificateTimestamp => 18,
            Self::ClientCertificateType => 19,
            Self::ServerCertificateType => 20,
            Self::Padding => 21,
            Self::EncryptThenMac => 22,
            Self::ExtendedMasterSecret => 23,
            Self::SessionTicket => 35,
            Self::PreSharedKey => 41,
            Self::EarlyData => 42,
            Self::SupportedVersions => 43,
            Self::Cookie => 44,
            Self::PskKeyExchangeModes => 45,
            Self::CertificateAuthorities => 47,
            Self::OidFilters => 48,
            Self::PostHandshakeAuth => 49,
            Self::SignatureAlgorithmsCert => 50,
            Self::KeyShare => 51,
            Self::CompressCertificate => 27,
            Self::RecordSizeLimit => 28,
            Self::DelegatedCredentials => 34,
            Self::ApplicationSettings => 17513,  // ALPS
            Self::EncryptedClientHello => 65037, // ECH draft
            Self::RenegotiationInfo => 65281,
            Self::Grease => 0x0a0a, // Will be replaced with actual GREASE value
            Self::Custom(id) => *id,
        }
    }

    /// Create from raw extension type ID
    pub fn from_u16(id: u16) -> Self {
        match id {
            0 => Self::ServerName,
            1 => Self::MaxFragmentLength,
            2 => Self::ClientCertificateUrl,
            3 => Self::TrustedCaKeys,
            4 => Self::TruncatedHmac,
            5 => Self::StatusRequest,
            10 => Self::SupportedGroups,
            11 => Self::EcPointFormats,
            13 => Self::SignatureAlgorithms,
            14 => Self::UseSrtp,
            15 => Self::Heartbeat,
            16 => Self::ApplicationLayerProtocolNegotiation,
            18 => Self::SignedCertificateTimestamp,
            19 => Self::ClientCertificateType,
            20 => Self::ServerCertificateType,
            21 => Self::Padding,
            22 => Self::EncryptThenMac,
            23 => Self::ExtendedMasterSecret,
            35 => Self::SessionTicket,
            41 => Self::PreSharedKey,
            42 => Self::EarlyData,
            43 => Self::SupportedVersions,
            44 => Self::Cookie,
            45 => Self::PskKeyExchangeModes,
            47 => Self::CertificateAuthorities,
            48 => Self::OidFilters,
            49 => Self::PostHandshakeAuth,
            50 => Self::SignatureAlgorithmsCert,
            51 => Self::KeyShare,
            27 => Self::CompressCertificate,
            28 => Self::RecordSizeLimit,
            34 => Self::DelegatedCredentials,
            17513 => Self::ApplicationSettings,
            65037 => Self::EncryptedClientHello,
            65281 => Self::RenegotiationInfo,
            _ => Self::Custom(id),
        }
    }
}

/// GREASE injection style
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreaseStyle {
    /// No GREASE values
    None,
    /// Use random GREASE values (Chrome-like)
    Random,
    /// Use specific fixed GREASE values
    Fixed(Vec<u16>),
    /// Use GREASE values from a specific browser profile
    Chrome,
    /// Firefox-style GREASE (less aggressive)
    Firefox,
}

impl Default for GreaseStyle {
    fn default() -> Self {
        Self::None
    }
}

/// Compression method for ClientHello
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionMethod {
    /// Null compression (required by TLS 1.3)
    Null,
    /// Deflate compression (legacy)
    Deflate,
    /// Custom compression method
    Custom(u8),
}

impl CompressionMethod {
    pub fn to_u8(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Deflate => 1,
            Self::Custom(v) => *v,
        }
    }
}

/// Named group (elliptic curve) for key exchange
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedGroup {
    /// X25519 (Curve25519)
    X25519,
    /// NIST P-256
    Secp256r1,
    /// NIST P-384
    Secp384r1,
    /// NIST P-521
    Secp521r1,
    /// X448
    X448,
    /// GREASE group
    Grease,
    /// Custom group
    Custom(u16),
}

impl NamedGroup {
    pub fn to_u16(&self) -> u16 {
        match self {
            Self::X25519 => 0x001d,
            Self::Secp256r1 => 0x0017,
            Self::Secp384r1 => 0x0018,
            Self::Secp521r1 => 0x0019,
            Self::X448 => 0x001e,
            Self::Grease => 0x0a0a,
            Self::Custom(v) => *v,
        }
    }
}

/// ClientHello specification for TLS fingerprint customization
#[derive(Debug, Clone)]
pub struct ClientHelloSpec {
    /// Cipher suites in order of preference
    pub cipher_suites: Vec<u16>,

    /// Extensions in order of appearance
    pub extensions: Vec<ExtensionId>,

    /// Minimum TLS version (for legacy_version field)
    pub tls_vers_min: u16,

    /// Maximum TLS version
    pub tls_vers_max: u16,

    /// Compression methods (usually just null for TLS 1.3)
    pub compression_methods: Vec<u8>,

    /// GREASE injection style
    pub grease_style: GreaseStyle,

    /// Supported named groups for key exchange
    pub supported_groups: Vec<NamedGroup>,

    /// ALPN protocols (e.g., h2, http/1.1)
    pub alpn_protocols: Vec<Vec<u8>>,

    /// Signature algorithms
    pub signature_algorithms: Vec<u16>,

    /// Signature algorithms for certificates
    pub signature_algorithms_cert: Option<Vec<u16>>,

    /// PSK key exchange modes
    pub psk_key_exchange_modes: Vec<u8>,

    /// Supported versions for the extension
    pub supported_versions: Vec<u16>,

    /// EC point formats
    pub ec_point_formats: Vec<u8>,

    /// Record size limit
    pub record_size_limit: Option<u16>,

    /// Compress certificate algorithms
    pub compress_certificate: Option<Vec<u16>>,

    /// Session ticket if resuming
    pub session_ticket: Option<Vec<u8>>,

    /// Padding target length (for Padding extension)
    pub padding_target: Option<usize>,
}

impl Default for ClientHelloSpec {
    fn default() -> Self {
        Self {
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
            tls_vers_min: 0x0301,         // TLS 1.0
            tls_vers_max: 0x0304,         // TLS 1.3
            compression_methods: vec![0], // null compression
            grease_style: GreaseStyle::None,
            supported_groups: vec![
                NamedGroup::X25519,
                NamedGroup::Secp256r1,
                NamedGroup::Secp384r1,
            ],
            alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            signature_algorithms: vec![
                0x0403, // ecdsa_secp256r1_sha256
                0x0503, // ecdsa_secp384r1_sha384
                0x0603, // ecdsa_secp521r1_sha512
                0x0804, // rsa_pss_rsae_sha256
                0x0805, // rsa_pss_rsae_sha384
                0x0806, // rsa_pss_rsae_sha512
                0x0401, // rsa_pkcs1_sha256
                0x0501, // rsa_pkcs1_sha384
                0x0601, // rsa_pkcs1_sha512
            ],
            signature_algorithms_cert: None,
            psk_key_exchange_modes: vec![1],          // psk_dhe_ke
            supported_versions: vec![0x0304, 0x0303], // TLS 1.3, TLS 1.2
            ec_point_formats: vec![0],                // uncompressed
            record_size_limit: None,
            compress_certificate: None,
            session_ticket: None,
            padding_target: None,
        }
    }
}

impl ClientHelloSpec {
    /// Create a new empty spec
    pub fn new() -> Self {
        Self::default()
    }

    /// Set cipher suites
    pub fn with_cipher_suites(mut self, suites: Vec<u16>) -> Self {
        self.cipher_suites = suites;
        self
    }

    /// Set extension order
    pub fn with_extensions(mut self, extensions: Vec<ExtensionId>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Set GREASE style
    pub fn with_grease(mut self, style: GreaseStyle) -> Self {
        self.grease_style = style;
        self
    }

    /// Set ALPN protocols
    pub fn with_alpn(mut self, protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = protocols;
        self
    }

    /// Set supported groups
    pub fn with_groups(mut self, groups: Vec<NamedGroup>) -> Self {
        self.supported_groups = groups;
        self
    }

    /// Set supported versions
    pub fn with_versions(mut self, min: u16, max: u16) -> Self {
        self.tls_vers_min = min;
        self.tls_vers_max = max;
        self
    }

    /// Enable padding to target length
    pub fn with_padding(mut self, target: usize) -> Self {
        self.padding_target = Some(target);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extension_id_round_trip() {
        let id = ExtensionId::ServerName;
        assert_eq!(ExtensionId::from_u16(id.to_u16()), id);
    }

    #[test]
    fn test_default_spec() {
        let spec = ClientHelloSpec::default();
        assert!(spec.compression_methods.contains(&0));
        assert!(!spec.supported_groups.is_empty());
    }

    #[test]
    fn test_spec_builder() {
        let spec = ClientHelloSpec::new()
            .with_grease(GreaseStyle::Chrome)
            .with_padding(512);

        assert_eq!(spec.grease_style, GreaseStyle::Chrome);
        assert_eq!(spec.padding_target, Some(512));
    }
}
