//! ClientHello generation with fingerprint support.
//!
//! This module implements custom ClientHello generation that supports:
//! - Target-length padding (Chrome-style)
//! - GREASE value injection
//! - Custom extension ordering
//! - Duplicate extensions (for GREASE)

use crate::grease::GreaseGenerator;
use crate::spec::{ClientHelloSpec, ExtensionId, NamedGroup};
use rustls::pki_types::ServerName;

/// Simple extension builder without spec dependency
pub struct ExtensionBuilder {
    // Stateless builder
}

impl ExtensionBuilder {
    pub fn new() -> Self {
        Self {}
    }

    pub fn encode_server_name(&self, server_name: &ServerName) -> Vec<u8> {
        let mut buf = Vec::new();
        let name_str = server_name.to_str(); let name_bytes = name_str.as_bytes();

        // server_name_list length
        let list_len = 1 + 2 + name_bytes.len();
        buf.extend_from_slice(&(list_len as u16).to_be_bytes());

        // name_type: host_name (0)
        buf.push(0);

        // hostname length and data
        buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(name_bytes);

        buf
    }

    pub fn encode_supported_groups(
        &self,
        groups: &[NamedGroup],
        grease: &mut GreaseGenerator,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut group_values = Vec::new();

        for group in groups {
            match group {
                NamedGroup::Grease => group_values.push(grease.next_group()),
                _ => group_values.push(group.to_u16()),
            }
        }

        let groups_len = group_values.len() * 2;
        buf.extend_from_slice(&(groups_len as u16).to_be_bytes());

        for g in group_values {
            buf.extend_from_slice(&g.to_be_bytes());
        }

        buf
    }

    pub fn encode_ec_point_formats(&self, formats: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(formats.len() as u8);
        buf.extend_from_slice(formats);
        buf
    }

    pub fn encode_signature_algorithms(&self, algorithms: &[u16]) -> Vec<u8> {
        let mut buf = Vec::new();
        let algs_len = algorithms.len() * 2;
        buf.extend_from_slice(&(algs_len as u16).to_be_bytes());

        for alg in algorithms {
            buf.extend_from_slice(&alg.to_be_bytes());
        }

        buf
    }

    pub fn encode_alpn(&self, protocols: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut protocols_data = Vec::new();

        for proto in protocols {
            protocols_data.push(proto.len() as u8);
            protocols_data.extend_from_slice(proto);
        }

        buf.extend_from_slice(&(protocols_data.len() as u16).to_be_bytes());
        buf.extend_from_slice(&protocols_data);

        buf
    }

    pub fn encode_compress_certificate(&self, algorithms: &[u16]) -> Vec<u8> {
        let mut buf = Vec::new();
        let algs_len = algorithms.len();
        buf.push(algs_len as u8);

        for alg in algorithms {
            buf.extend_from_slice(&alg.to_be_bytes());
        }

        buf
    }

    pub fn encode_supported_versions(&self, versions: &[u16]) -> Vec<u8> {
        let mut buf = Vec::new();
        let versions_len = versions.len() * 2;
        buf.push(versions_len as u8);

        for ver in versions {
            buf.extend_from_slice(&ver.to_be_bytes());
        }

        buf
    }

    pub fn encode_psk_key_exchange_modes(&self, modes: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(modes.len() as u8);
        buf.extend_from_slice(modes);
        buf
    }

    pub fn encode_key_share(&self, groups: &[NamedGroup], grease: &mut GreaseGenerator) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut shares = Vec::new();

        // Generate key shares for each group (simplified - just placeholders)
        for group in groups {
            if matches!(group, NamedGroup::Grease) {
                let grease_group = grease.next_group();
                shares.extend_from_slice(&grease_group.to_be_bytes());
                shares.extend_from_slice(&1u16.to_be_bytes()); // length
                shares.push(0); // empty key
            } else {
                let group_id = group.to_u16();
                shares.extend_from_slice(&group_id.to_be_bytes());

                // Key length depends on group
                let key_len = match group {
                    NamedGroup::X25519 | NamedGroup::X448 => 32,
                    NamedGroup::Secp256r1 => 65,
                    NamedGroup::Secp384r1 => 97,
                    NamedGroup::Secp521r1 => 133,
                    _ => 32,
                };

                shares.extend_from_slice(&(key_len as u16).to_be_bytes());
                shares.extend_from_slice(&vec![0u8; key_len]);
            }
        }

        buf.extend_from_slice(&(shares.len() as u16).to_be_bytes());
        buf.extend_from_slice(&shares);

        buf
    }

    pub fn encode_status_request(&self) -> Vec<u8> {
        vec![
            1, // status_type: ocsp
            0, 0, // responder_id_list length
            0, 0, // request_extensions length
        ]
    }

    pub fn encode_application_settings(&self, protocols: &[Vec<u8>]) -> Vec<u8> {
        // ALPS - simplified implementation
        let mut buf = Vec::new();

        for proto in protocols {
            buf.push(proto.len() as u8);
            buf.extend_from_slice(proto);
            buf.extend_from_slice(&0u16.to_be_bytes()); // empty settings
        }

        buf
    }
}

impl Default for ExtensionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Extension data for two-pass generation
#[derive(Debug, Clone)]
struct Extension {
    id: u16,
    data: Vec<u8>,
}

impl Extension {
    fn new(id: u16, data: Vec<u8>) -> Self {
        Self { id, data }
    }

    fn encoded_len(&self) -> usize {
        2 + 2 + self.data.len() // type (2) + length (2) + data
    }

    fn encode(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.id.to_be_bytes());
        buf.extend_from_slice(&(self.data.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.data);
    }
}

/// Generate a ClientHello with fingerprint customization.
///
/// This implements a two-pass approach:
/// 1. Generate all extensions into a Vec
/// 2. Calculate padding if needed
/// 3. Encode the final ClientHello
pub fn make_client_hello(
    spec: &ClientHelloSpec,
    server_name: &ServerName,
    session_id: &[u8],
    random: &[u8; 32],
) -> Result<Vec<u8>, String> {
    // Initialize GREASE generator
    let mut grease_gen = match spec.grease_style {
        crate::spec::GreaseStyle::Chrome => GreaseGenerator::chrome(),
        crate::spec::GreaseStyle::Firefox => GreaseGenerator::firefox(),
        crate::spec::GreaseStyle::Random => GreaseGenerator::random(),
        crate::spec::GreaseStyle::None => GreaseGenerator::none(),
        crate::spec::GreaseStyle::Fixed(ref values) => {
            GreaseGenerator::fixed_values(values.clone())
        }
    };

    // First pass: Generate all extensions
    let mut extensions = Vec::new();
    let builder = ExtensionBuilder::new();

    for ext_id in &spec.extensions {
        match ext_id {
            ExtensionId::Grease => {
                // Add GREASE extension
                let grease_value = grease_gen.next_extension();
                extensions.push(Extension::new(grease_value, vec![]));
            }
            ExtensionId::ServerName => {
                let data = builder.encode_server_name(server_name);
                extensions.push(Extension::new(0x0000, data));
            }
            ExtensionId::SupportedGroups => {
                let data = builder.encode_supported_groups(&spec.supported_groups, &mut grease_gen);
                extensions.push(Extension::new(0x000a, data));
            }
            ExtensionId::EcPointFormats => {
                let data = builder.encode_ec_point_formats(&spec.ec_point_formats);
                extensions.push(Extension::new(0x000b, data));
            }
            ExtensionId::SignatureAlgorithms => {
                let data = builder.encode_signature_algorithms(&spec.signature_algorithms);
                extensions.push(Extension::new(0x000d, data));
            }
            ExtensionId::ApplicationLayerProtocolNegotiation => {
                let data = builder.encode_alpn(&spec.alpn_protocols);
                extensions.push(Extension::new(0x0010, data));
            }
            ExtensionId::SignedCertificateTimestamp => {
                extensions.push(Extension::new(0x0012, vec![]));
            }
            ExtensionId::ExtendedMasterSecret => {
                extensions.push(Extension::new(0x0017, vec![]));
            }
            ExtensionId::CompressCertificate => {
                if let Some(ref algs) = spec.compress_certificate {
                    let data = builder.encode_compress_certificate(algs);
                    extensions.push(Extension::new(0x001b, data));
                }
            }
            ExtensionId::SessionTicket => {
                let data = spec.session_ticket.clone().unwrap_or_default();
                extensions.push(Extension::new(0x0023, data));
            }
            ExtensionId::SupportedVersions => {
                let data = builder.encode_supported_versions(&spec.supported_versions);
                extensions.push(Extension::new(0x002b, data));
            }
            ExtensionId::PskKeyExchangeModes => {
                let data = builder.encode_psk_key_exchange_modes(&spec.psk_key_exchange_modes);
                extensions.push(Extension::new(0x002d, data));
            }
            ExtensionId::KeyShare => {
                let data = builder.encode_key_share(&spec.supported_groups, &mut grease_gen);
                extensions.push(Extension::new(0x0033, data));
            }
            ExtensionId::RenegotiationInfo => {
                extensions.push(Extension::new(0xff01, vec![0x00]));
            }
            ExtensionId::StatusRequest => {
                let data = builder.encode_status_request();
                extensions.push(Extension::new(0x0005, data));
            }
            ExtensionId::ApplicationSettings => {
                // ALPS - Application-Layer Protocol Settings
                let data = builder.encode_application_settings(&spec.alpn_protocols);
                extensions.push(Extension::new(0x4469, data));
            }
            ExtensionId::RecordSizeLimit => {
                if let Some(limit) = spec.record_size_limit {
                    let data = limit.to_be_bytes().to_vec();
                    extensions.push(Extension::new(0x001c, data));
                }
            }
            ExtensionId::DelegatedCredentials => {
                // Firefox uses this
                let data = builder.encode_signature_algorithms(&spec.signature_algorithms);
                extensions.push(Extension::new(0x0022, data));
            }
            ExtensionId::Padding => {
                // Placeholder - will be calculated in second pass
                extensions.push(Extension::new(0x0015, vec![]));
            }
            _ => {
                // Unknown extension - skip
            }
        }
    }

    // Calculate current size (without padding)
    let mut current_size = 0;

    // ClientHello header
    current_size += 1; // HandshakeType
    current_size += 3; // Length (will be filled later)
    current_size += 2; // client_version
    current_size += 32; // random
    current_size += 1 + session_id.len(); // session_id
    current_size += 2 + (spec.cipher_suites.len() * 2); // cipher_suites
    current_size += 1 + spec.compression_methods.len(); // compression_methods

    // Extensions length field
    current_size += 2;

    // All extensions except padding
    for ext in &extensions {
        if ext.id != 0x0015 {
            // Not padding
            current_size += ext.encoded_len();
        }
    }

    // Second pass: Calculate padding if needed
    if let Some(target_len) = spec.padding_target {
        let padding_needed = if current_size < target_len {
            target_len - current_size - 4 // -4 for padding extension header
        } else {
            0
        };

        // Update padding extension
        for ext in &mut extensions {
            if ext.id == 0x0015 {
                ext.data = vec![0; padding_needed];
                break;
            }
        }
    } else {
        // Remove padding extension if no target
        extensions.retain(|e| e.id != 0x0015);
    }

    // Final encoding
    let mut buf = Vec::new();

    // ClientHello header
    buf.push(0x01); // HandshakeType::ClientHello

    // Placeholder for length (will fill later)
    let length_pos = buf.len();
    buf.extend_from_slice(&[0, 0, 0]);

    // client_version (legacy, always 0x0303 for TLS 1.2)
    buf.extend_from_slice(&spec.tls_vers_max.to_be_bytes());

    // random
    buf.extend_from_slice(random);

    // session_id
    buf.push(session_id.len() as u8);
    buf.extend_from_slice(session_id);

    // cipher_suites
    let cipher_len = (spec.cipher_suites.len() * 2) as u16;
    buf.extend_from_slice(&cipher_len.to_be_bytes());
    for cipher in &spec.cipher_suites {
        buf.extend_from_slice(&cipher.to_be_bytes());
    }

    // compression_methods
    buf.push(spec.compression_methods.len() as u8);
    buf.extend_from_slice(&spec.compression_methods);

    // extensions
    let ext_start = buf.len();
    buf.extend_from_slice(&[0, 0]); // Placeholder for extensions length

    for ext in &extensions {
        ext.encode(&mut buf);
    }

    // Fill in extensions length
    let ext_len = (buf.len() - ext_start - 2) as u16;
    buf[ext_start..ext_start + 2].copy_from_slice(&ext_len.to_be_bytes());

    // Fill in total length
    let total_len = (buf.len() - length_pos - 3) as u32;
    buf[length_pos..length_pos + 3].copy_from_slice(&total_len.to_be_bytes()[1..4]);

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::NamedGroup;

    #[test]
    fn test_extension_encoding() {
        let ext = Extension::new(0x0000, vec![1, 2, 3]);
        assert_eq!(ext.encoded_len(), 2 + 2 + 3);

        let mut buf = Vec::new();
        ext.encode(&mut buf);
        assert_eq!(buf.len(), 7);
        assert_eq!(&buf[0..2], &[0x00, 0x00]); // type
        assert_eq!(&buf[2..4], &[0x00, 0x03]); // length
        assert_eq!(&buf[4..7], &[1, 2, 3]); // data
    }
}
