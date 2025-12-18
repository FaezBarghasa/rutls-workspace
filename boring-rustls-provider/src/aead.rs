//! AEAD (Authenticated Encryption with Associated Data) implementations using BoringSSL.
//!
//! Provides AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 using BoringSSL's high-level AEAD API.

use boring::symm::{aead_open, aead_seal, Cipher};
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm,
    UnsupportedOperationError,
};
use rustls::{ConnectionTrafficSecrets, ContentType, ProtocolVersion};
use zeroize::Zeroizing;

/// Tag size for GCM and ChaCha20-Poly1305 (16 bytes = 128 bits)
const TAG_LEN: usize = 16;

/// AES-128-GCM AEAD algorithm
#[derive(Debug)]
pub struct Aes128Gcm;

impl Tls13AeadAlgorithm for Aes128Gcm {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(BoringAeadEncrypter::new(Cipher::aes_128_gcm(), key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(BoringAeadDecrypter::new(Cipher::aes_128_gcm(), key, iv))
    }

    fn key_len(&self) -> usize {
        16
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes128Gcm { key, iv })
    }
}

/// AES-256-GCM AEAD algorithm
#[derive(Debug)]
pub struct Aes256Gcm;

impl Tls13AeadAlgorithm for Aes256Gcm {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(BoringAeadEncrypter::new(Cipher::aes_256_gcm(), key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(BoringAeadDecrypter::new(Cipher::aes_256_gcm(), key, iv))
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Aes256Gcm { key, iv })
    }
}

/// ChaCha20-Poly1305 AEAD algorithm
#[derive(Debug)]
pub struct ChaCha20Poly1305;

impl Tls13AeadAlgorithm for ChaCha20Poly1305 {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(BoringAeadEncrypter::new(
            Cipher::chacha20_poly1305(),
            key,
            iv,
        ))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(BoringAeadDecrypter::new(
            Cipher::chacha20_poly1305(),
            key,
            iv,
        ))
    }

    fn key_len(&self) -> usize {
        32
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

/// Generic AEAD encrypter using BoringSSL
struct BoringAeadEncrypter {
    cipher: Cipher,
    key: Zeroizing<Vec<u8>>,
    iv: Iv,
}

impl BoringAeadEncrypter {
    fn new(cipher: Cipher, key: AeadKey, iv: Iv) -> Self {
        Self {
            cipher,
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv,
        }
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        aead_seal(self.cipher, &self.key, Some(nonce), aad, plaintext)
            .map_err(|_| rustls::Error::EncryptError)
    }
}

impl MessageEncrypter for BoringAeadEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let total_len = msg.payload.len() + 1 + TAG_LEN; // +1 for content type
        let aad = make_tls13_aad(total_len);

        // Build plaintext: payload + content type byte
        let mut plaintext = Vec::with_capacity(msg.payload.len() + 1);
        plaintext.extend_from_slice(msg.payload);
        plaintext.push(msg.typ.into());

        // XOR sequence number with IV to create nonce
        let nonce = self.iv.nonce(seq);

        let ciphertext = self.seal(nonce.as_ref(), &aad, &plaintext)?;

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2, // TLS 1.3 uses 1.2 in record layer
            ciphertext,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN // +1 for content type, +TAG_LEN for auth tag
    }
}

/// Generic AEAD decrypter using BoringSSL
struct BoringAeadDecrypter {
    cipher: Cipher,
    key: Zeroizing<Vec<u8>>,
    iv: Iv,
}

impl BoringAeadDecrypter {
    fn new(cipher: Cipher, key: AeadKey, iv: Iv) -> Self {
        Self {
            cipher,
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv,
        }
    }

    fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Vec<u8>, rustls::Error> {
        aead_open(
            self.cipher,
            &self.key,
            Some(nonce),
            aad,
            ciphertext_with_tag,
        )
        .map_err(|_| rustls::Error::DecryptError)
    }
}

impl MessageDecrypter for BoringAeadDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        let payload = &msg.payload;
        let aad = make_tls13_aad(payload.len());

        // XOR sequence number with IV to create nonce
        let nonce = self.iv.nonce(seq);

        let plaintext = self.open(nonce.as_ref(), &aad, payload)?;

        if plaintext.is_empty() {
            return Err(rustls::Error::DecryptError);
        }

        // Extract content type from last byte
        let content_type = ContentType::from(*plaintext.last().unwrap());
        let plaintext_len = plaintext.len() - 1;

        // Copy plaintext back into the message payload
        let payload = msg.payload_mut().as_mut();
        payload[..plaintext_len].copy_from_slice(&plaintext[..plaintext_len]);

        Ok(msg.into_plain_message(content_type, plaintext_len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes128_gcm_key_len() {
        assert_eq!(Aes128Gcm.key_len(), 16);
    }

    #[test]
    fn test_aes256_gcm_key_len() {
        assert_eq!(Aes256Gcm.key_len(), 32);
    }

    #[test]
    fn test_chacha20_poly1305_key_len() {
        assert_eq!(ChaCha20Poly1305.key_len(), 32);
    }
}
