//! Signature verification implementations using BoringSSL.
//!
//! Provides verification for RSA and ECDSA signatures.

use boring::ec::EcKey;
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::PKey;
use boring::rsa::Rsa;
use boring::sign::Verifier;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use rustls::SignatureScheme;

/// All supported signature verification algorithms
pub static SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512,
        RSA_PSS_SHA256,
        RSA_PSS_SHA384,
        RSA_PSS_SHA512,
        ECDSA_P256_SHA256,
        ECDSA_P384_SHA384,
        ECDSA_P521_SHA512,
    ],
    mapping: &[
        (SignatureScheme::RSA_PKCS1_SHA256, &[RSA_PKCS1_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_SHA512]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[ECDSA_P256_SHA256]),
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP521_SHA512, &[ECDSA_P521_SHA512]),
    ],
};

// RSA PKCS#1 v1.5 algorithms
pub static RSA_PKCS1_SHA256: &dyn SignatureVerificationAlgorithm = &RsaPkcs1Sha256;
pub static RSA_PKCS1_SHA384: &dyn SignatureVerificationAlgorithm = &RsaPkcs1Sha384;
pub static RSA_PKCS1_SHA512: &dyn SignatureVerificationAlgorithm = &RsaPkcs1Sha512;

// RSA PSS algorithms
pub static RSA_PSS_SHA256: &dyn SignatureVerificationAlgorithm = &RsaPssSha256;
pub static RSA_PSS_SHA384: &dyn SignatureVerificationAlgorithm = &RsaPssSha384;
pub static RSA_PSS_SHA512: &dyn SignatureVerificationAlgorithm = &RsaPssSha512;

// ECDSA algorithms
pub static ECDSA_P256_SHA256: &dyn SignatureVerificationAlgorithm = &EcdsaP256Sha256;
pub static ECDSA_P384_SHA384: &dyn SignatureVerificationAlgorithm = &EcdsaP384Sha384;
pub static ECDSA_P521_SHA512: &dyn SignatureVerificationAlgorithm = &EcdsaP521Sha512;

// OID constants for algorithm identification
mod oid {
    pub const RSA_ENCRYPTION: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];
    pub const RSA_PSS: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a,
    ];
    pub const ECDSA_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const ECDSA_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    pub const ECDSA_P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
}

// RSA PKCS#1 v1.5 implementations
#[derive(Debug)]
struct RsaPkcs1Sha256;

impl SignatureVerificationAlgorithm for RsaPkcs1Sha256 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_ENCRYPTION)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_ENCRYPTION)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_rsa_pkcs1(MessageDigest::sha256(), public_key, message, signature)
    }
}

#[derive(Debug)]
struct RsaPkcs1Sha384;

impl SignatureVerificationAlgorithm for RsaPkcs1Sha384 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_ENCRYPTION)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_ENCRYPTION)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_rsa_pkcs1(MessageDigest::sha384(), public_key, message, signature)
    }
}

#[derive(Debug)]
struct RsaPkcs1Sha512;

impl SignatureVerificationAlgorithm for RsaPkcs1Sha512 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_ENCRYPTION)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_ENCRYPTION)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_rsa_pkcs1(MessageDigest::sha512(), public_key, message, signature)
    }
}

// RSA PSS implementations
#[derive(Debug)]
struct RsaPssSha256;

impl SignatureVerificationAlgorithm for RsaPssSha256 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_PSS)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_PSS)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_rsa_pss(MessageDigest::sha256(), public_key, message, signature)
    }
}

#[derive(Debug)]
struct RsaPssSha384;

impl SignatureVerificationAlgorithm for RsaPssSha384 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_PSS)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_PSS)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_rsa_pss(MessageDigest::sha384(), public_key, message, signature)
    }
}

#[derive(Debug)]
struct RsaPssSha512;

impl SignatureVerificationAlgorithm for RsaPssSha512 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_PSS)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::RSA_PSS)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_rsa_pss(MessageDigest::sha512(), public_key, message, signature)
    }
}

// ECDSA implementations
#[derive(Debug)]
struct EcdsaP256Sha256;

impl SignatureVerificationAlgorithm for EcdsaP256Sha256 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::ECDSA_P256)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::ECDSA_P256)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_ecdsa(
            Nid::X9_62_PRIME256V1,
            MessageDigest::sha256(),
            public_key,
            message,
            signature,
        )
    }
}

#[derive(Debug)]
struct EcdsaP384Sha384;

impl SignatureVerificationAlgorithm for EcdsaP384Sha384 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::ECDSA_P384)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::ECDSA_P384)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_ecdsa(
            Nid::SECP384R1,
            MessageDigest::sha384(),
            public_key,
            message,
            signature,
        )
    }
}

#[derive(Debug)]
struct EcdsaP521Sha512;

impl SignatureVerificationAlgorithm for EcdsaP521Sha512 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::ECDSA_P521)
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(oid::ECDSA_P521)
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_ecdsa(
            Nid::SECP521R1,
            MessageDigest::sha512(),
            public_key,
            message,
            signature,
        )
    }
}

/// Verify RSA PKCS#1 v1.5 signature
fn verify_rsa_pkcs1(
    digest: MessageDigest,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let rsa = Rsa::public_key_from_der(public_key).map_err(|_| InvalidSignature)?;
    let pkey = PKey::from_rsa(rsa).map_err(|_| InvalidSignature)?;

    let mut verifier = Verifier::new(digest, &pkey).map_err(|_| InvalidSignature)?;

    verifier.update(message).map_err(|_| InvalidSignature)?;

    verifier
        .verify(signature)
        .map_err(|_| InvalidSignature)?
        .then_some(())
        .ok_or(InvalidSignature)
}

/// Verify RSA PSS signature
fn verify_rsa_pss(
    digest: MessageDigest,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let rsa = Rsa::public_key_from_der(public_key).map_err(|_| InvalidSignature)?;
    let pkey = PKey::from_rsa(rsa).map_err(|_| InvalidSignature)?;

    let mut verifier = Verifier::new(digest, &pkey).map_err(|_| InvalidSignature)?;

    verifier
        .set_rsa_padding(boring::rsa::Padding::PKCS1_PSS)
        .map_err(|_| InvalidSignature)?;
    verifier
        .set_rsa_mgf1_md(digest)
        .map_err(|_| InvalidSignature)?;
    verifier
        .set_rsa_pss_saltlen(boring::sign::RsaPssSaltlen::DIGEST_LENGTH)
        .map_err(|_| InvalidSignature)?;

    verifier.update(message).map_err(|_| InvalidSignature)?;

    verifier
        .verify(signature)
        .map_err(|_| InvalidSignature)?
        .then_some(())
        .ok_or(InvalidSignature)
}

/// Verify ECDSA signature
fn verify_ecdsa(
    curve: Nid,
    digest: MessageDigest,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    let ec_group = boring::ec::EcGroup::from_curve_name(curve).map_err(|_| InvalidSignature)?;

    let mut ctx = boring::bn::BigNumContext::new().map_err(|_| InvalidSignature)?;

    let point = boring::ec::EcPoint::from_bytes(&ec_group, public_key, &mut ctx)
        .map_err(|_| InvalidSignature)?;

    let ec_key = EcKey::from_public_key(&ec_group, &point).map_err(|_| InvalidSignature)?;

    let pkey = PKey::from_ec_key(ec_key).map_err(|_| InvalidSignature)?;

    let mut verifier = Verifier::new(digest, &pkey).map_err(|_| InvalidSignature)?;

    verifier.update(message).map_err(|_| InvalidSignature)?;

    verifier
        .verify(signature)
        .map_err(|_| InvalidSignature)?
        .then_some(())
        .ok_or(InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_supported_algorithms_count() {
        assert_eq!(SUPPORTED_ALGORITHMS.all.len(), 9);
        assert_eq!(SUPPORTED_ALGORITHMS.mapping.len(), 9);
    }
}
