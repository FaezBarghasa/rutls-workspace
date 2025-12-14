use boring::symm::{Cipher, Crypter, Mode, Nonce};
use rutls_core::crypto::Aead;
use rutls_core::Tls13AeadAlgorithm;

const TAG_SIZE: usize = 16;

struct BoringAead {
    cipher: Cipher,
    key: Vec<u8>,
}

impl Aead for BoringAead {
    fn seal(&self, nonce: &[u8], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, ()> {
        let mut crypter = Crypter::new(&self.cipher, Mode::Encrypt, &self.key, Some(nonce))
            .map_err(|_| ())?;
        crypter.aad_update(aad).map_err(|_| ())?;
        let mut out = vec![0; data.len()];
        crypter.update(data, &mut out).map_err(|_| ())?;
        let mut tag = vec![0; TAG_SIZE];
        crypter.finalize(&mut []).map_err(|_| ())?;
        crypter.get_tag(&mut tag).map_err(|_| ())?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn open(&self, nonce: &[u8], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, ()> {
        if data.len() < TAG_SIZE {
            return Err(());
        }
        let (ciphertext, tag) = data.split_at(data.len() - TAG_SIZE);
        let mut crypter = Crypter::new(&self.cipher, Mode::Decrypt, &self.key, Some(nonce))
            .map_err(|_| ())?;
        crypter.set_tag(tag).map_err(|_| ())?;
        crypter.aad_update(aad).map_err(|_| ())?;
        let mut out = vec![0; ciphertext.len()];
        crypter.update(ciphertext, &mut out).map_err(|_| ())?;
        crypter.finalize(&mut []).map_err(|_| ())?;
        Ok(out)
    }
}

pub struct BoringAes128Gcm;

impl Tls13AeadAlgorithm for BoringAes128Gcm {
    fn new_aead(&self, key: &[u8], _nonce: &[u8]) -> Box<dyn Aead> {
        Box::new(BoringAead {
            cipher: Cipher::aes_128_gcm(),
            key: key.to_vec(),
        })
    }
}

pub struct BoringAes256Gcm;

impl Tls13AeadAlgorithm for BoringAes256Gcm {
    fn new_aead(&self, key: &[u8], _nonce: &[u8]) -> Box<dyn Aead> {
        Box::new(BoringAead {
            cipher: Cipher::aes_256_gcm(),
            key: key.to_vec(),
        })
    }
}
