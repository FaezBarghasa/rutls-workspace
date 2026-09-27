//! TLS extension encoding and serialization.
//!
//! This module provides utilities for encoding TLS extensions in the
//! ClientHello message according to the fingerprint specification.

use crate::grease::GreaseGenerator;
use crate::spec::{ClientHelloSpec, ExtensionId, NamedGroup};

/// Extension writer for building TLS extension payloads
pub struct ExtensionWriter {
    buffer: Vec<u8>,
}

impl ExtensionWriter {
    pub fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(512),
        }
    }

    /// Write a u8
    pub fn write_u8(&mut self, value: u8) {
        self.buffer.push(value);
    }

    /// Write a u16 in big-endian
    pub fn write_u16(&mut self, value: u16) {
        self.buffer.extend_from_slice(&value.to_be_bytes());
    }

    /// Write raw bytes
    pub fn write_bytes(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// Write a length-prefixed vector (u16 length prefix)
    pub fn write_vec16(&mut self, data: &[u8]) {
        self.write_u16(data.len() as u16);
        self.write_bytes(data);
    }

    /// Write a length-prefixed vector (u8 length prefix)
    pub fn write_vec8(&mut self, data: &[u8]) {
        self.write_u8(data.len() as u8);
        self.write_bytes(data);
    }

    /// Get the buffer contents
    pub fn finish(self) -> Vec<u8> {
        self.buffer
    }
}

impl Default for ExtensionWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// Build extensions from a spec
pub struct ExtensionBuilder<'a> {
    spec: &'a ClientHelloSpec,
    grease: GreaseGenerator,
    sni: Option<String>,
}

impl<'a> ExtensionBuilder<'a> {
    pub fn new(spec: &'a ClientHelloSpec) -> Self {
        use crate::spec::GreaseStyle;

        let grease = match &spec.grease_style {
            GreaseStyle::None => GreaseGenerator::fixed(0x0a0a, 0x0a0a, 0x0a0a).unwrap(),
            GreaseStyle::Random => GreaseGenerator::new(),
            GreaseStyle::Chrome => GreaseGenerator::chrome(),
            GreaseStyle::Firefox => GreaseGenerator::new(), // Firefox-like
            GreaseStyle::Fixed(values) => {
                let ext = values.first().copied().unwrap_or(0x0a0a);
                let cipher = values.get(1).copied().unwrap_or(ext);
                let group = values.get(2).copied().unwrap_or(ext);
                GreaseGenerator::fixed(ext, cipher, group).unwrap()
            }
        };

        Self {
            spec,
            grease,
            sni: None,
        }
    }

    /// Set the SNI (Server Name Indication)
    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    /// Build all extensions in the spec order
    pub fn build(&mut self) -> Vec<u8> {
        let mut extensions = Vec::new();

        for ext_id in &self.spec.extensions {
            if let Some(ext_data) = self.encode_extension(ext_id) {
                extensions.extend_from_slice(&ext_data);
            }
        }

        extensions
    }

    /// Encode a single extension
    fn encode_extension(&mut self, id: &ExtensionId) -> Option<Vec<u8>> {
        match id {
            ExtensionId::Grease => Some(self.encode_grease_extension()),
            ExtensionId::ServerName => self.encode_sni(),
            ExtensionId::SupportedVersions => Some(self.encode_supported_versions()),
            ExtensionId::SupportedGroups => Some(self.encode_supported_groups()),
            ExtensionId::KeyShare => Some(self.encode_key_share()),
            ExtensionId::SignatureAlgorithms => Some(self.encode_signature_algorithms()),
            ExtensionId::ApplicationLayerProtocolNegotiation => Some(self.encode_alpn()),
            ExtensionId::StatusRequest => Some(self.encode_status_request()),
            ExtensionId::EcPointFormats => Some(self.encode_ec_point_formats()),
            ExtensionId::ExtendedMasterSecret => Some(self.encode_extended_master_secret()),
            ExtensionId::SessionTicket => Some(self.encode_session_ticket()),
            ExtensionId::PskKeyExchangeModes => Some(self.encode_psk_key_exchange_modes()),
            ExtensionId::CompressCertificate => self.encode_compress_certificate(),
            ExtensionId::Padding => self.encode_padding(),
            ExtensionId::RenegotiationInfo => Some(self.encode_renegotiation_info()),
            ExtensionId::SignedCertificateTimestamp => Some(self.encode_sct()),
            ExtensionId::RecordSizeLimit => self.encode_record_size_limit(),
            ExtensionId::Custom(ext_type) => Some(self.encode_custom(*ext_type)),
            _ => None, // Unimplemented extensions return None
        }
    }

    fn encode_grease_extension(&mut self) -> Vec<u8> {
        let grease_type = self.grease.next_extension();
        let mut w = ExtensionWriter::new();
        w.write_u16(grease_type);
        w.write_u16(1); // length
        w.write_u8(0); // empty payload
        w.finish()
    }

    fn encode_sni(&self) -> Option<Vec<u8>> {
        let sni = self.sni.as_ref()?;
        let mut w = ExtensionWriter::new();

        // Extension type: server_name (0)
        w.write_u16(0);

        // Extension length (will be filled)
        let name_bytes = sni.as_bytes();
        let entry_len = 1 + 2 + name_bytes.len(); // type + length + name
        let list_len = entry_len;

        w.write_u16((2 + list_len) as u16); // extension data length
        w.write_u16(list_len as u16); // server name list length
        w.write_u8(0); // name type: host_name
        w.write_u16(name_bytes.len() as u16);
        w.write_bytes(name_bytes);

        Some(w.finish())
    }

    fn encode_supported_versions(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(43); // supported_versions

        let versions_len = self.spec.supported_versions.len() * 2;
        w.write_u16((1 + versions_len) as u16);
        w.write_u8(versions_len as u8);

        for ver in &self.spec.supported_versions {
            w.write_u16(*ver);
        }

        w.finish()
    }

    fn encode_supported_groups(&mut self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(10); // supported_groups

        let mut groups: Vec<u16> = Vec::new();

        for group in &self.spec.supported_groups {
            match group {
                NamedGroup::Grease => groups.push(self.grease.next_group()),
                _ => groups.push(group.to_u16()),
            }
        }

        let groups_len = groups.len() * 2;
        w.write_u16((2 + groups_len) as u16);
        w.write_u16(groups_len as u16);

        for g in groups {
            w.write_u16(g);
        }

        w.finish()
    }

    fn encode_key_share(&mut self) -> Vec<u8> {
        // For now, we'll create a placeholder for key share
        // In a real implementation, this would include actual key exchange public keys
        let mut w = ExtensionWriter::new();
        w.write_u16(51); // key_share

        // Empty key share client hello (will be populated by actual TLS stack)
        w.write_u16(0);

        w.finish()
    }

    fn encode_signature_algorithms(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(13); // signature_algorithms

        let algs_len = self.spec.signature_algorithms.len() * 2;
        w.write_u16((2 + algs_len) as u16);
        w.write_u16(algs_len as u16);

        for alg in &self.spec.signature_algorithms {
            w.write_u16(*alg);
        }

        w.finish()
    }

    fn encode_alpn(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(16); // application_layer_protocol_negotiation

        let mut protocols_data = Vec::new();
        for proto in &self.spec.alpn_protocols {
            protocols_data.push(proto.len() as u8);
            protocols_data.extend_from_slice(proto);
        }

        w.write_u16((2 + protocols_data.len()) as u16);
        w.write_u16(protocols_data.len() as u16);
        w.write_bytes(&protocols_data);

        w.finish()
    }

    fn encode_status_request(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(5); // status_request
        w.write_u16(5); // length
        w.write_u8(1); // status_type: ocsp
        w.write_u16(0); // responder_id_list length
        w.write_u16(0); // request_extensions length
        w.finish()
    }

    fn encode_ec_point_formats(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(11); // ec_point_formats

        let formats = &self.spec.ec_point_formats;
        w.write_u16((1 + formats.len()) as u16);
        w.write_u8(formats.len() as u8);
        for f in formats {
            w.write_u8(*f);
        }

        w.finish()
    }

    fn encode_extended_master_secret(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(23); // extended_master_secret
        w.write_u16(0); // empty extension
        w.finish()
    }

    fn encode_session_ticket(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(35); // session_ticket

        if let Some(ticket) = &self.spec.session_ticket {
            w.write_u16(ticket.len() as u16);
            w.write_bytes(ticket);
        } else {
            w.write_u16(0);
        }

        w.finish()
    }

    fn encode_psk_key_exchange_modes(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(45); // psk_key_exchange_modes

        let modes = &self.spec.psk_key_exchange_modes;
        w.write_u16((1 + modes.len()) as u16);
        w.write_u8(modes.len() as u8);
        for m in modes {
            w.write_u8(*m);
        }

        w.finish()
    }

    fn encode_compress_certificate(&self) -> Option<Vec<u8>> {
        let algos = self.spec.compress_certificate.as_ref()?;
        let mut w = ExtensionWriter::new();
        w.write_u16(27); // compress_certificate

        let algos_len = algos.len() * 2;
        w.write_u16((1 + algos_len) as u16);
        w.write_u8(algos_len as u8);
        for alg in algos {
            w.write_u16(*alg);
        }

        Some(w.finish())
    }

    fn encode_padding(&self) -> Option<Vec<u8>> {
        let target = self.spec.padding_target?;
        let mut w = ExtensionWriter::new();
        w.write_u16(21); // padding

        // Calculate current size and add padding to reach target
        // This is a simplified version - real implementation would
        // account for the current ClientHello size
        let padding_len = target.saturating_sub(4);
        w.write_u16(padding_len as u16);
        w.write_bytes(&vec![0u8; padding_len]);

        Some(w.finish())
    }

    fn encode_renegotiation_info(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(65281); // renegotiation_info
        w.write_u16(1); // length
        w.write_u8(0); // empty renegotiated_connection
        w.finish()
    }

    fn encode_sct(&self) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(18); // signed_certificate_timestamp
        w.write_u16(0); // empty (request SCTs)
        w.finish()
    }

    fn encode_record_size_limit(&self) -> Option<Vec<u8>> {
        let limit = self.spec.record_size_limit?;
        let mut w = ExtensionWriter::new();
        w.write_u16(28); // record_size_limit
        w.write_u16(2);
        w.write_u16(limit);
        Some(w.finish())
    }

    fn encode_custom(&self, ext_type: u16) -> Vec<u8> {
        let mut w = ExtensionWriter::new();
        w.write_u16(ext_type);
        w.write_u16(0); // empty custom extension
        w.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extension_writer() {
        let mut w = ExtensionWriter::new();
        w.write_u16(0x1234);
        w.write_u8(0x56);

        let data = w.finish();
        assert_eq!(data, vec![0x12, 0x34, 0x56]);
    }

    #[test]
    fn test_encode_sni() {
        let spec = ClientHelloSpec::default();
        let builder = ExtensionBuilder::new(&spec).with_sni("example.com");

        let sni = builder.encode_sni().unwrap();
        assert!(!sni.is_empty());
        // Extension type should be 0x0000
        assert_eq!(sni[0], 0x00);
        assert_eq!(sni[1], 0x00);
    }
}
