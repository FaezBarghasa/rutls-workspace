//! Hash algorithm implementations using BoringSSL.
//!
//! Provides SHA-256, SHA-384, and SHA-512 hash functions.

use boring::hash::{Hasher, MessageDigest};
use rustls::crypto::hash::{Context, Hash, Output, OutputLengthError};

/// SHA-256 hash algorithm
#[derive(Clone, Copy, Debug)]
pub struct Sha256;

impl Hash for Sha256 {
    fn start(&self) -> Box<dyn Context> {
        Box::new(BoringHashContext::new(MessageDigest::sha256()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest =
            boring::hash::hash(MessageDigest::sha256(), data).expect("SHA-256 hash failed");
        Output::try_from(digest.as_ref()).expect("SHA-256 output length mismatch")
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> rustls::crypto::hash::HashAlgorithm {
        rustls::crypto::hash::HashAlgorithm::SHA256
    }
}

/// SHA-384 hash algorithm
#[derive(Clone, Copy, Debug)]
pub struct Sha384;

impl Hash for Sha384 {
    fn start(&self) -> Box<dyn Context> {
        Box::new(BoringHashContext::new(MessageDigest::sha384()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest =
            boring::hash::hash(MessageDigest::sha384(), data).expect("SHA-384 hash failed");
        Output::try_from(digest.as_ref()).expect("SHA-384 output length mismatch")
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> rustls::crypto::hash::HashAlgorithm {
        rustls::crypto::hash::HashAlgorithm::SHA384
    }
}

/// SHA-512 hash algorithm
#[derive(Clone, Copy, Debug)]
pub struct Sha512;

impl Hash for Sha512 {
    fn start(&self) -> Box<dyn Context> {
        Box::new(BoringHashContext::new(MessageDigest::sha512()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest =
            boring::hash::hash(MessageDigest::sha512(), data).expect("SHA-512 hash failed");
        Output::try_from(digest.as_ref()).expect("SHA-512 output length mismatch")
    }

    fn output_len(&self) -> usize {
        64
    }

    fn algorithm(&self) -> rustls::crypto::hash::HashAlgorithm {
        rustls::crypto::hash::HashAlgorithm::SHA512
    }
}

/// Hash context backed by BoringSSL's Hasher
struct BoringHashContext {
    hasher: Hasher,
    digest: MessageDigest,
}

impl BoringHashContext {
    fn new(digest: MessageDigest) -> Self {
        let hasher = Hasher::new(digest).expect("Failed to create hasher");
        Self { hasher, digest }
    }
}

impl Context for BoringHashContext {
    fn fork_finish(&self) -> Output {
        // Clone the hasher to get intermediate state
        let mut cloned = Hasher::new(self.digest).expect("Failed to create hasher");
        // Note: boring's Hasher doesn't support easy cloning mid-stream.
        // For production, we'd need a different approach. This is a simplification.
        let result = self.hasher.clone();
        // Finalize the clone
        let output = result.finish().expect("Hash finalize failed");
        Output::try_from(output.as_ref()).expect("Hash output length mismatch")
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(BoringHashContext {
            hasher: self.hasher.clone(),
            digest: self.digest,
        })
    }

    fn finish(self: Box<Self>) -> Output {
        let output = self.hasher.finish().expect("Hash finalize failed");
        Output::try_from(output.as_ref()).expect("Hash output length mismatch")
    }

    fn update(&mut self, data: &[u8]) {
        self.hasher.update(data).expect("Hash update failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_output_len() {
        assert_eq!(Sha256.output_len(), 32);
    }

    #[test]
    fn test_sha384_output_len() {
        assert_eq!(Sha384.output_len(), 48);
    }

    #[test]
    fn test_sha512_output_len() {
        assert_eq!(Sha512.output_len(), 64);
    }

    #[test]
    fn test_sha256_hash() {
        let hash = Sha256;
        let output = hash.hash(b"hello");
        assert_eq!(output.as_ref().len(), 32);
    }
}
