//! TLS 1.3 specific cryptographic implementations.
//!
//! Provides HKDF (HMAC-based Key Derivation Function) for TLS 1.3.

use boring::hash::MessageDigest;
use boring::pkey::PKey;
use boring::sign::Signer;
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use zeroize::Zeroizing;

/// HKDF using SHA-256
#[derive(Debug)]
pub struct HkdfSha256;

impl Hkdf for HkdfSha256 {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zero_ikm = vec![0u8; 32]; // SHA-256 output length
        self.extract_from_secret(salt, &zero_ikm)
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        // HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
        let salt = salt.unwrap_or(&[0u8; 32]);
        let prk = hmac_sha256(salt, secret);
        Box::new(HkdfExpanderSha256 {
            prk: Zeroizing::new(prk),
        })
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        Box::new(HkdfExpanderSha256 {
            prk: Zeroizing::new(okm.as_ref().to_vec()),
        })
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> rustls::crypto::hmac::Tag {
        let result = hmac_sha256(key.as_ref(), message);
        rustls::crypto::hmac::Tag::try_from(result.as_slice())
            .expect("HMAC-SHA256 output length mismatch")
    }
}

/// HKDF-Expand for SHA-256
struct HkdfExpanderSha256 {
    prk: Zeroizing<Vec<u8>>,
}

impl HkdfExpander for HkdfExpanderSha256 {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        hkdf_expand_sha256(&self.prk, info, output)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut output = [0u8; 32];
        self.expand_slice(info, &mut output)
            .expect("OKM block expansion failed");
        OkmBlock::try_from(&output[..]).expect("OKM block size mismatch")
    }

    fn hash_len(&self) -> usize {
        32
    }
}

/// HKDF using SHA-384
#[derive(Debug)]
pub struct HkdfSha384;

impl Hkdf for HkdfSha384 {
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zero_ikm = vec![0u8; 48]; // SHA-384 output length
        self.extract_from_secret(salt, &zero_ikm)
    }

    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let salt = salt.unwrap_or(&[0u8; 48]);
        let prk = hmac_sha384(salt, secret);
        Box::new(HkdfExpanderSha384 {
            prk: Zeroizing::new(prk),
        })
    }

    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        Box::new(HkdfExpanderSha384 {
            prk: Zeroizing::new(okm.as_ref().to_vec()),
        })
    }

    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> rustls::crypto::hmac::Tag {
        let result = hmac_sha384(key.as_ref(), message);
        rustls::crypto::hmac::Tag::try_from(result.as_slice())
            .expect("HMAC-SHA384 output length mismatch")
    }
}

/// HKDF-Expand for SHA-384
struct HkdfExpanderSha384 {
    prk: Zeroizing<Vec<u8>>,
}

impl HkdfExpander for HkdfExpanderSha384 {
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        hkdf_expand_sha384(&self.prk, info, output)
    }

    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut output = [0u8; 48];
        self.expand_slice(info, &mut output)
            .expect("OKM block expansion failed");
        OkmBlock::try_from(&output[..48.min(OkmBlock::MAX_LEN)]).expect("OKM block size mismatch")
    }

    fn hash_len(&self) -> usize {
        48
    }
}

/// HMAC-SHA256 helper
fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let pkey = PKey::hmac(key).expect("HMAC key creation failed");
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey).expect("Signer creation failed");
    signer.update(data).expect("HMAC update failed");
    signer.sign_to_vec().expect("HMAC sign failed")
}

/// HMAC-SHA384 helper
fn hmac_sha384(key: &[u8], data: &[u8]) -> Vec<u8> {
    let pkey = PKey::hmac(key).expect("HMAC key creation failed");
    let mut signer = Signer::new(MessageDigest::sha384(), &pkey).expect("Signer creation failed");
    signer.update(data).expect("HMAC update failed");
    signer.sign_to_vec().expect("HMAC sign failed")
}

/// HKDF-Expand for SHA-256
fn hkdf_expand_sha256(
    prk: &[u8],
    info: &[&[u8]],
    output: &mut [u8],
) -> Result<(), OutputLengthError> {
    hkdf_expand(prk, info, output, 32, MessageDigest::sha256())
}

/// HKDF-Expand for SHA-384
fn hkdf_expand_sha384(
    prk: &[u8],
    info: &[&[u8]],
    output: &mut [u8],
) -> Result<(), OutputLengthError> {
    hkdf_expand(prk, info, output, 48, MessageDigest::sha384())
}

/// Generic HKDF-Expand implementation
fn hkdf_expand(
    prk: &[u8],
    info: &[&[u8]],
    output: &mut [u8],
    hash_len: usize,
    digest: MessageDigest,
) -> Result<(), OutputLengthError> {
    // HKDF-Expand: output = T(1) | T(2) | T(3) | ...
    // T(0) = empty
    // T(i) = HMAC-Hash(PRK, T(i-1) | info | i)

    if output.len() > 255 * hash_len {
        return Err(OutputLengthError);
    }

    let mut t = Vec::with_capacity(hash_len);
    let mut offset = 0;
    let mut counter: u8 = 1;

    while offset < output.len() {
        let pkey = PKey::hmac(prk).map_err(|_| OutputLengthError)?;
        let mut signer = Signer::new(digest, &pkey).map_err(|_| OutputLengthError)?;

        // T(i-1)
        signer.update(&t).map_err(|_| OutputLengthError)?;

        // info
        for chunk in info {
            signer.update(chunk).map_err(|_| OutputLengthError)?;
        }

        // counter
        signer.update(&[counter]).map_err(|_| OutputLengthError)?;

        t = signer.sign_to_vec().map_err(|_| OutputLengthError)?;

        let to_copy = std::cmp::min(hash_len, output.len() - offset);
        output[offset..offset + to_copy].copy_from_slice(&t[..to_copy]);

        offset += to_copy;
        counter = counter.checked_add(1).ok_or(OutputLengthError)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hkdf_sha256_extract() {
        let hkdf = HkdfSha256;
        let expander = hkdf.extract_from_zero_ikm(None);
        assert_eq!(expander.hash_len(), 32);
    }

    #[test]
    fn test_hkdf_sha384_extract() {
        let hkdf = HkdfSha384;
        let expander = hkdf.extract_from_zero_ikm(None);
        assert_eq!(expander.hash_len(), 48);
    }

    #[test]
    fn test_hkdf_expand() {
        let hkdf = HkdfSha256;
        let expander = hkdf.extract_from_secret(None, b"secret");
        let mut output = [0u8; 32];
        expander.expand_slice(&[b"label"], &mut output).unwrap();
        assert!(!output.iter().all(|&b| b == 0));
    }
}
