//! TLS 1.2 specific cryptographic implementations.
//!
//! Provides TLS 1.2 cipher suites with AEAD and PRF implementations.

use crate::aead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use crate::hash::{Sha256, Sha384};
use crate::kx::ALL_KX_GROUPS;
use boring::hash::MessageDigest;
use boring::pkey::PKey;
use boring::sign::Signer;
use boring::symm::{Cipher, Crypter, Mode};
use rustls::crypto::cipher::{
    AeadKey, BorrowedPayload, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, UnsupportedOperationError,
};
use rustls::crypto::{CipherSuiteCommon, KeyExchangeAlgorithm};
use rustls::{
    CipherSuite, ConnectionTrafficSecrets, ContentType, ProtocolVersion, SignatureScheme,
    Tls12CipherSuite,
};
use zeroize::Zeroizing;

/// Tag size for GCM and ChaCha20-Poly1305
const TAG_LEN: usize = 16;

/// Explicit nonce size for TLS 1.2
const EXPLICIT_NONCE_LEN: usize = 8;

// TLS 1.2 Cipher Suite definitions

pub static ECDHE_ECDSA_AES128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &Sha256,
    },
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
    ],
    aead_alg: &Tls12Aes128Gcm,
    prf_provider: &Tls12Prf256,
};

pub static ECDHE_ECDSA_AES256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &Sha384,
    },
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
    ],
    aead_alg: &Tls12Aes256Gcm,
    prf_provider: &Tls12Prf384,
};

pub static ECDHE_ECDSA_CHACHA20_POLY1305: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256,
    },
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: &[
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
    ],
    aead_alg: &Tls12ChaCha20Poly1305,
    prf_provider: &Tls12Prf256,
};

pub static ECDHE_RSA_AES128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &Sha256,
    },
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: &[
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ],
    aead_alg: &Tls12Aes128Gcm,
    prf_provider: &Tls12Prf256,
};

pub static ECDHE_RSA_AES256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &Sha384,
    },
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: &[
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ],
    aead_alg: &Tls12Aes256Gcm,
    prf_provider: &Tls12Prf384,
};

pub static ECDHE_RSA_CHACHA20_POLY1305: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        hash_provider: &Sha256,
    },
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: &[
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ],
    aead_alg: &Tls12ChaCha20Poly1305,
    prf_provider: &Tls12Prf256,
};

// TLS 1.2 AEAD Algorithms

#[derive(Debug)]
struct Tls12Aes128Gcm;

impl Tls12AeadAlgorithm for Tls12Aes128Gcm {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(Tls12GcmEncrypter {
            cipher: Cipher::aes_128_gcm(),
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv: iv.to_vec(),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(Tls12GcmDecrypter {
            cipher: Cipher::aes_128_gcm(),
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv: iv.to_vec(),
        })
    }

    fn key_len(&self) -> usize {
        16
    }

    fn fixed_iv_len(&self) -> usize {
        4
    }

    fn explicit_nonce_len(&self) -> usize {
        EXPLICIT_NONCE_LEN
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let mut full_iv = [0u8; 12];
        full_iv[..4].copy_from_slice(iv);
        Ok(ConnectionTrafficSecrets::Aes128Gcm {
            key,
            iv: Iv::copy(&full_iv),
        })
    }
}

#[derive(Debug)]
struct Tls12Aes256Gcm;

impl Tls12AeadAlgorithm for Tls12Aes256Gcm {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(Tls12GcmEncrypter {
            cipher: Cipher::aes_256_gcm(),
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv: iv.to_vec(),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(Tls12GcmDecrypter {
            cipher: Cipher::aes_256_gcm(),
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv: iv.to_vec(),
        })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn fixed_iv_len(&self) -> usize {
        4
    }

    fn explicit_nonce_len(&self) -> usize {
        EXPLICIT_NONCE_LEN
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        let mut full_iv = [0u8; 12];
        full_iv[..4].copy_from_slice(iv);
        Ok(ConnectionTrafficSecrets::Aes256Gcm {
            key,
            iv: Iv::copy(&full_iv),
        })
    }
}

#[derive(Debug)]
struct Tls12ChaCha20Poly1305;

impl Tls12AeadAlgorithm for Tls12ChaCha20Poly1305 {
    fn encrypter(&self, key: AeadKey, iv: &[u8], extra: &[u8]) -> Box<dyn MessageEncrypter> {
        Box::new(Tls12ChaChaEncrypter {
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv: Iv::copy(iv),
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        Box::new(Tls12ChaChaDecrypter {
            key: Zeroizing::new(key.as_ref().to_vec()),
            iv: Iv::copy(iv),
        })
    }

    fn key_len(&self) -> usize {
        32
    }

    fn fixed_iv_len(&self) -> usize {
        12
    }

    fn explicit_nonce_len(&self) -> usize {
        0 // ChaCha20-Poly1305 uses implicit nonce
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: &[u8],
        explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(ConnectionTrafficSecrets::Chacha20Poly1305 {
            key,
            iv: Iv::copy(iv),
        })
    }
}

// GCM Encrypter/Decrypter for TLS 1.2

struct Tls12GcmEncrypter {
    cipher: Cipher,
    key: Zeroizing<Vec<u8>>,
    iv: Vec<u8>,
}

impl MessageEncrypter for Tls12GcmEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        // Build nonce: fixed IV (4 bytes) + explicit nonce (8 bytes from seq)
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.iv);
        nonce[4..].copy_from_slice(&seq.to_be_bytes());

        // AAD for TLS 1.2
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        let ciphertext = self.seal(&nonce, &aad, msg.payload)?;

        // Prepend explicit nonce (8 bytes)
        let mut output = Vec::with_capacity(EXPLICIT_NONCE_LEN + ciphertext.len());
        output.extend_from_slice(&nonce[4..]); // explicit nonce
        output.extend_from_slice(&ciphertext);

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, output))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        EXPLICIT_NONCE_LEN + payload_len + TAG_LEN
    }
}

impl Tls12GcmEncrypter {
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut crypter = Crypter::new(self.cipher, Mode::Encrypt, &self.key, Some(nonce))
            .map_err(|_| rustls::Error::EncryptError)?;

        crypter
            .aad_update(aad)
            .map_err(|_| rustls::Error::EncryptError)?;

        let mut output = vec![0u8; plaintext.len() + TAG_LEN + self.cipher.block_size()];
        let mut count = crypter
            .update(plaintext, &mut output)
            .map_err(|_| rustls::Error::EncryptError)?;

        count += crypter
            .finalize(&mut output[count..])
            .map_err(|_| rustls::Error::EncryptError)?;

        let mut tag = [0u8; TAG_LEN];
        crypter
            .get_tag(&mut tag)
            .map_err(|_| rustls::Error::EncryptError)?;

        output.truncate(count);
        output.extend_from_slice(&tag);

        Ok(output)
    }
}

struct Tls12GcmDecrypter {
    cipher: Cipher,
    key: Zeroizing<Vec<u8>>,
    iv: Vec<u8>,
}

impl MessageDecrypter for Tls12GcmDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        let payload = &msg.payload;

        if payload.len() < EXPLICIT_NONCE_LEN + TAG_LEN {
            return Err(rustls::Error::DecryptError);
        }

        // Extract explicit nonce
        let (explicit_nonce, ciphertext_with_tag) = payload.split_at(EXPLICIT_NONCE_LEN);

        // Build full nonce
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.iv);
        nonce[4..].copy_from_slice(explicit_nonce);

        // AAD
        let plaintext_len = ciphertext_with_tag.len() - TAG_LEN;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plaintext_len);

        let plaintext = self.open(&nonce, &aad, ciphertext_with_tag)?;

        // Copy plaintext back
        let dest = msg.payload_mut().as_mut();
        dest[..plaintext.len()].copy_from_slice(&plaintext);

        Ok(msg.into_plain_message(msg.typ, plaintext.len()))
    }
}

impl Tls12GcmDecrypter {
    fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Vec<u8>, rustls::Error> {
        if ciphertext_with_tag.len() < TAG_LEN {
            return Err(rustls::Error::DecryptError);
        }

        let (ciphertext, tag) = ciphertext_with_tag.split_at(ciphertext_with_tag.len() - TAG_LEN);

        let mut crypter = Crypter::new(self.cipher, Mode::Decrypt, &self.key, Some(nonce))
            .map_err(|_| rustls::Error::DecryptError)?;

        crypter
            .set_tag(tag)
            .map_err(|_| rustls::Error::DecryptError)?;
        crypter
            .aad_update(aad)
            .map_err(|_| rustls::Error::DecryptError)?;

        let mut output = vec![0u8; ciphertext.len() + self.cipher.block_size()];
        let mut count = crypter
            .update(ciphertext, &mut output)
            .map_err(|_| rustls::Error::DecryptError)?;

        count += crypter
            .finalize(&mut output[count..])
            .map_err(|_| rustls::Error::DecryptError)?;

        output.truncate(count);
        Ok(output)
    }
}

// ChaCha20-Poly1305 Encrypter/Decrypter for TLS 1.2

struct Tls12ChaChaEncrypter {
    key: Zeroizing<Vec<u8>>,
    iv: Iv,
}

impl MessageEncrypter for Tls12ChaChaEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        let nonce = self.iv.nonce(seq);
        let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());

        let ciphertext = self.seal(nonce.as_ref(), &aad, msg.payload)?;

        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, ciphertext))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + TAG_LEN
    }
}

impl Tls12ChaChaEncrypter {
    fn seal(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let cipher = Cipher::chacha20_poly1305();
        let mut crypter = Crypter::new(cipher, Mode::Encrypt, &self.key, Some(nonce))
            .map_err(|_| rustls::Error::EncryptError)?;

        crypter
            .aad_update(aad)
            .map_err(|_| rustls::Error::EncryptError)?;

        let mut output = vec![0u8; plaintext.len() + TAG_LEN + cipher.block_size()];
        let mut count = crypter
            .update(plaintext, &mut output)
            .map_err(|_| rustls::Error::EncryptError)?;

        count += crypter
            .finalize(&mut output[count..])
            .map_err(|_| rustls::Error::EncryptError)?;

        let mut tag = [0u8; TAG_LEN];
        crypter
            .get_tag(&mut tag)
            .map_err(|_| rustls::Error::EncryptError)?;

        output.truncate(count);
        output.extend_from_slice(&tag);

        Ok(output)
    }
}

struct Tls12ChaChaDecrypter {
    key: Zeroizing<Vec<u8>>,
    iv: Iv,
}

impl MessageDecrypter for Tls12ChaChaDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, rustls::Error> {
        let payload = &msg.payload;

        if payload.len() < TAG_LEN {
            return Err(rustls::Error::DecryptError);
        }

        let nonce = self.iv.nonce(seq);
        let plaintext_len = payload.len() - TAG_LEN;
        let aad = make_tls12_aad(seq, msg.typ, msg.version, plaintext_len);

        let plaintext = self.open(nonce.as_ref(), &aad, payload)?;

        let dest = msg.payload_mut().as_mut();
        dest[..plaintext.len()].copy_from_slice(&plaintext);

        Ok(msg.into_plain_message(msg.typ, plaintext.len()))
    }
}

impl Tls12ChaChaDecrypter {
    fn open(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext_with_tag: &[u8],
    ) -> Result<Vec<u8>, rustls::Error> {
        if ciphertext_with_tag.len() < TAG_LEN {
            return Err(rustls::Error::DecryptError);
        }

        let cipher = Cipher::chacha20_poly1305();
        let (ciphertext, tag) = ciphertext_with_tag.split_at(ciphertext_with_tag.len() - TAG_LEN);

        let mut crypter = Crypter::new(cipher, Mode::Decrypt, &self.key, Some(nonce))
            .map_err(|_| rustls::Error::DecryptError)?;

        crypter
            .set_tag(tag)
            .map_err(|_| rustls::Error::DecryptError)?;
        crypter
            .aad_update(aad)
            .map_err(|_| rustls::Error::DecryptError)?;

        let mut output = vec![0u8; ciphertext.len() + cipher.block_size()];
        let mut count = crypter
            .update(ciphertext, &mut output)
            .map_err(|_| rustls::Error::DecryptError)?;

        count += crypter
            .finalize(&mut output[count..])
            .map_err(|_| rustls::Error::DecryptError)?;

        output.truncate(count);
        Ok(output)
    }
}

// PRF implementations

#[derive(Debug)]
struct Tls12Prf256;

impl rustls::crypto::tls12::Prf for Tls12Prf256 {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn rustls::crypto::ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), rustls::Error> {
        let shared_secret = kx.complete(peer_pub_key)?;
        prf_sha256(output, shared_secret.secret_bytes(), label, seed);
        Ok(())
    }

    fn for_secret(&self, output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        prf_sha256(output, secret, label, seed);
    }
}

#[derive(Debug)]
struct Tls12Prf384;

impl rustls::crypto::tls12::Prf for Tls12Prf384 {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn rustls::crypto::ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), rustls::Error> {
        let shared_secret = kx.complete(peer_pub_key)?;
        prf_sha384(output, shared_secret.secret_bytes(), label, seed);
        Ok(())
    }

    fn for_secret(&self, output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        prf_sha384(output, secret, label, seed);
    }
}

/// TLS 1.2 PRF using HMAC-SHA256
fn prf_sha256(output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    p_hash(output, secret, label, seed, MessageDigest::sha256());
}

/// TLS 1.2 PRF using HMAC-SHA384
fn prf_sha384(output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
    p_hash(output, secret, label, seed, MessageDigest::sha384());
}

/// P_hash function for TLS PRF
fn p_hash(output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8], digest: MessageDigest) {
    // A(0) = seed (label + seed)
    // A(i) = HMAC(secret, A(i-1))
    // P_hash = HMAC(secret, A(1) + seed) + HMAC(secret, A(2) + seed) + ...

    let mut combined_seed = Vec::with_capacity(label.len() + seed.len());
    combined_seed.extend_from_slice(label);
    combined_seed.extend_from_slice(seed);

    let mut a = hmac(secret, &combined_seed, digest);
    let mut offset = 0;

    while offset < output.len() {
        // P_i = HMAC(secret, A(i) + seed)
        let mut input = Vec::with_capacity(a.len() + combined_seed.len());
        input.extend_from_slice(&a);
        input.extend_from_slice(&combined_seed);

        let p = hmac(secret, &input, digest);
        let to_copy = std::cmp::min(p.len(), output.len() - offset);
        output[offset..offset + to_copy].copy_from_slice(&p[..to_copy]);

        offset += to_copy;

        // A(i+1) = HMAC(secret, A(i))
        a = hmac(secret, &a, digest);
    }
}

fn hmac(key: &[u8], data: &[u8], digest: MessageDigest) -> Vec<u8> {
    let pkey = PKey::hmac(key).expect("HMAC key creation failed");
    let mut signer = Signer::new(digest, &pkey).expect("Signer creation failed");
    signer.update(data).expect("HMAC update failed");
    signer.sign_to_vec().expect("HMAC sign failed")
}

/// Make TLS 1.2 AAD (additional authenticated data)
fn make_tls12_aad(seq: u64, typ: ContentType, version: ProtocolVersion, len: usize) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8] = typ.into();
    aad[9..11].copy_from_slice(&u16::from(version).to_be_bytes());
    aad[11..13].copy_from_slice(&(len as u16).to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_tls12_aad() {
        let aad = make_tls12_aad(
            1,
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            100,
        );
        assert_eq!(aad.len(), 13);
        assert_eq!(&aad[..8], &1u64.to_be_bytes());
    }
}
