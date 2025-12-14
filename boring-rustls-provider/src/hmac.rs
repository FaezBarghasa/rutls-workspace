//! HMAC implementations using BoringSSL.
//!
//! Provides HMAC-SHA256, HMAC-SHA384, and HMAC-SHA512.

use boring::hash::MessageDigest;
use boring::pkey::PKey;
use boring::sign::Signer;
use rustls::crypto::hmac::{Hmac, Key, Tag};

/// HMAC-SHA256
#[derive(Clone, Copy, Debug)]
pub struct HmacSha256;

impl Hmac for HmacSha256 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(BoringHmacKey::new(MessageDigest::sha256(), key))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

/// HMAC-SHA384
#[derive(Clone, Copy, Debug)]
pub struct HmacSha384;

impl Hmac for HmacSha384 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(BoringHmacKey::new(MessageDigest::sha384(), key))
    }

    fn hash_output_len(&self) -> usize {
        48
    }
}

/// HMAC-SHA512
#[derive(Clone, Copy, Debug)]
pub struct HmacSha512;

impl Hmac for HmacSha512 {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(BoringHmacKey::new(MessageDigest::sha512(), key))
    }

    fn hash_output_len(&self) -> usize {
        64
    }
}

/// HMAC key implementation using BoringSSL
struct BoringHmacKey {
    digest: MessageDigest,
    key: Vec<u8>,
}

impl BoringHmacKey {
    fn new(digest: MessageDigest, key: &[u8]) -> Self {
        Self {
            digest,
            key: key.to_vec(),
        }
    }

    fn compute_hmac(&self, data: &[u8]) -> Result<Vec<u8>, boring::error::ErrorStack> {
        let pkey = PKey::hmac(&self.key)?;
        let mut signer = Signer::new(self.digest, &pkey)?;
        signer.update(data)?;
        signer.sign_to_vec()
    }
}

impl Key for BoringHmacKey {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        // Concatenate all data
        let mut data = Vec::with_capacity(
            first.len() + middle.iter().map(|m| m.len()).sum::<usize>() + last.len(),
        );
        data.extend_from_slice(first);
        for m in middle {
            data.extend_from_slice(m);
        }
        data.extend_from_slice(last);

        let result = self.compute_hmac(&data).expect("HMAC computation failed");
        Tag::try_from(result.as_slice()).expect("HMAC tag length mismatch")
    }

    fn tag_len(&self) -> usize {
        match self.digest.type_() {
            boring::nid::Nid::SHA256 => 32,
            boring::nid::Nid::SHA384 => 48,
            boring::nid::Nid::SHA512 => 64,
            _ => panic!("Unsupported digest type"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256() {
        let hmac = HmacSha256;
        let key = hmac.with_key(b"secret");
        let tag = key.sign_concat(b"hello", &[], b" world");
        assert_eq!(tag.as_ref().len(), 32);
    }

    #[test]
    fn test_hmac_sha384() {
        let hmac = HmacSha384;
        let key = hmac.with_key(b"secret");
        let tag = key.sign_concat(b"hello", &[], b" world");
        assert_eq!(tag.as_ref().len(), 48);
    }
}
