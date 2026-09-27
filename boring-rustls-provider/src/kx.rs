//! Key exchange implementations using BoringSSL.
//!
//! Supports X25519 and NIST P-256/P-384/P-521 curves for ECDHE key exchange.

use boring::derive::Deriver;
use boring::ec::{EcGroup, EcKey};
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::NamedGroup;
use zeroize::Zeroizing;

/// X25519 key exchange group
#[derive(Debug)]
pub struct X25519;

/// SECP256R1 (P-256) key exchange group
#[derive(Debug)]
pub struct SECP256R1;

/// SECP384R1 (P-384) key exchange group
#[derive(Debug)]
pub struct SECP384R1;

/// SECP521R1 (P-521) key exchange group
#[derive(Debug)]
pub struct SECP521R1;

/// All supported key exchange groups
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] = &[&X25519, &SECP256R1, &SECP384R1];

impl SupportedKxGroup for X25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        X25519KeyExchange::new()
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl SupportedKxGroup for SECP256R1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        EcdhKeyExchange::new(Nid::X9_62_PRIME256V1, NamedGroup::secp256r1)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl SupportedKxGroup for SECP384R1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        EcdhKeyExchange::new(Nid::SECP384R1, NamedGroup::secp384r1)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }
}

impl SupportedKxGroup for SECP521R1 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        EcdhKeyExchange::new(Nid::SECP521R1, NamedGroup::secp521r1)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp521r1
    }
}

/// X25519 key exchange implementation
struct X25519KeyExchange {
    private_key: PKey<Private>,
    public_key: Vec<u8>,
}

impl X25519KeyExchange {
    fn new() -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let private_key = PKey::generate_x25519()
            .map_err(|_| rustls::Error::General("X25519 key generation failed".into()))?;

        let public_key = private_key
            .raw_public_key()
            .map_err(|_| rustls::Error::General("Failed to get X25519 public key".into()))?;

        Ok(Box::new(Self {
            private_key,
            public_key,
        }))
    }
}

impl ActiveKeyExchange for X25519KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        // Create peer public key
        let peer_pkey = PKey::public_key_from_raw_bytes(peer_pub_key, boring::pkey::Id::X25519)
            .map_err(|_| rustls::Error::General("Invalid X25519 peer public key".into()))?;

        // Derive shared secret
        let mut deriver = Deriver::new(&self.private_key)
            .map_err(|_| rustls::Error::General("X25519 deriver creation failed".into()))?;

        deriver
            .set_peer(&peer_pkey)
            .map_err(|_| rustls::Error::General("X25519 set peer failed".into()))?;

        let shared_secret = deriver
            .derive_to_vec()
            .map_err(|_| rustls::Error::General("X25519 derivation failed".into()))?;

        Ok(SharedSecret::from(Zeroizing::new(shared_secret).as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// ECDH key exchange implementation for NIST curves
struct EcdhKeyExchange {
    private_key: PKey<Private>,
    public_key: Vec<u8>,
    group: NamedGroup,
}

impl EcdhKeyExchange {
    fn new(nid: Nid, group: NamedGroup) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let ec_group = EcGroup::from_curve_name(nid)
            .map_err(|_| rustls::Error::General("EC group creation failed".into()))?;

        let ec_key = EcKey::generate(&ec_group)
            .map_err(|_| rustls::Error::General("EC key generation failed".into()))?;

        // Get public key in uncompressed point format
        let public_key = ec_key
            .public_key()
            .to_bytes(
                &ec_group,
                boring::ec::PointConversionForm::UNCOMPRESSED,
                &mut boring::bn::BigNumContext::new()
                    .map_err(|_| rustls::Error::General("BigNum context creation failed".into()))?,
            )
            .map_err(|_| rustls::Error::General("Failed to get EC public key".into()))?;

        let private_key = PKey::from_ec_key(ec_key)
            .map_err(|_| rustls::Error::General("EC to PKey conversion failed".into()))?;

        Ok(Box::new(Self {
            private_key,
            public_key,
            group,
        }))
    }
}

impl ActiveKeyExchange for EcdhKeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        // Get the curve NID based on our group
        let nid = match self.group {
            NamedGroup::secp256r1 => Nid::X9_62_PRIME256V1,
            NamedGroup::secp384r1 => Nid::SECP384R1,
            NamedGroup::secp521r1 => Nid::SECP521R1,
            _ => return Err(rustls::Error::General("Unsupported curve".into())),
        };

        let ec_group = EcGroup::from_curve_name(nid)
            .map_err(|_| rustls::Error::General("EC group creation failed".into()))?;

        // Parse peer's public key
        let mut ctx = boring::bn::BigNumContext::new()
            .map_err(|_| rustls::Error::General("BigNum context creation failed".into()))?;

        let peer_point = boring::ec::EcPoint::from_bytes(&ec_group, peer_pub_key, &mut ctx)
            .map_err(|_| rustls::Error::General("Invalid EC peer public key".into()))?;

        let peer_ec_key = EcKey::from_public_key(&ec_group, &peer_point)
            .map_err(|_| rustls::Error::General("Peer EC key creation failed".into()))?;

        let peer_pkey = PKey::from_ec_key(peer_ec_key)
            .map_err(|_| rustls::Error::General("Peer PKey creation failed".into()))?;

        // Derive shared secret
        let mut deriver = Deriver::new(&self.private_key)
            .map_err(|_| rustls::Error::General("ECDH deriver creation failed".into()))?;

        deriver
            .set_peer(&peer_pkey)
            .map_err(|_| rustls::Error::General("ECDH set peer failed".into()))?;

        let shared_secret = deriver
            .derive_to_vec()
            .map_err(|_| rustls::Error::General("ECDH derivation failed".into()))?;

        Ok(SharedSecret::from(Zeroizing::new(shared_secret).as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn group(&self) -> NamedGroup {
        self.group
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_key_exchange() {
        let alice = X25519.start().unwrap();
        let bob = X25519.start().unwrap();

        let alice_secret = Box::new(X25519KeyExchange {
            private_key: PKey::generate_x25519().unwrap(),
            public_key: alice.pub_key().to_vec(),
        })
        .complete(bob.pub_key());

        // Just verify the exchange doesn't panic
        // Note: Full verification would require comparing secrets
    }

    #[test]
    fn test_secp256r1_key_exchange() {
        let alice = SECP256R1.start().unwrap();
        let bob = SECP256R1.start().unwrap();

        assert_eq!(alice.group(), NamedGroup::secp256r1);
        assert_eq!(bob.group(), NamedGroup::secp256r1);
        assert!(!alice.pub_key().is_empty());
        assert!(!bob.pub_key().is_empty());
    }
}
