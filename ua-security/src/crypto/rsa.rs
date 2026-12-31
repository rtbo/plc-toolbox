use hmac::digest;
use rsa::traits::PublicKeyParts;
use sha1::Sha1;
use sha2::Sha256;

const RSA_PKCS1V15_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_OAEP_URI: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep";

/// The number of bytes of a block taken by OAEP padding with SHA-1
const OAEP_SHA1_OVERHEAD: usize = 2 * 20 + 2;

#[derive(Debug)]
pub struct RsaPkcs1v15Verify<'a, D> {
    key: &'a rsa::PublicKey,
    hasher: D,
}

impl<'a> super::AsymVerify<'a> for RsaPkcs1v15Verify<'a, Sha256> {
    const URI: &'static str = RSA_PKCS1V15_SHA256_URI;

    fn new(key: crate::PublicKeyRef<'a>) -> Self {
        let key = key.as_rsa();
        Self {
            key,
            hasher: Default::default(),
        }
    }

    fn signature_len(&self) -> usize {
        self.key.size()
    }

    fn add_data(&mut self, data: &[u8]) {
        use digest::Digest;

        self.hasher.update(data);
    }

    fn verify(self, signature: &[u8]) -> bool {
        use digest::Digest;

        let hash = self.hasher.finalize();
        self.key
            .pkcs1v15_verify_prehash::<Sha256>(&hash, signature)
            .is_ok()
    }
}

impl<'a, D: digest::Digest + rsa::pkcs8::AssociatedOid> RsaPkcs1v15Verify<'a, D> {
    pub fn try_new(key: crate::PublicKeyRef<'a>) -> Option<Self> {
        match key {
            crate::PublicKeyRef::Rsa(rsa_key) => Some(Self {
                key: rsa_key,
                hasher: D::new(),
            }),
        }
    }
}

#[derive(Debug)]
pub struct RsaPkcs1v15Sign<'a, D> {
    key: &'a rsa::PrivateKey,
    hasher: D,
}

impl<'a> super::AsymSign<'a> for RsaPkcs1v15Sign<'a, Sha256> {
    const URI: &'static str = RSA_PKCS1V15_SHA256_URI;

    fn new(key: crate::PrivateKeyRef<'a>) -> Self {
        let key = key.as_rsa();
        Self {
            key,
            hasher: Default::default(),
        }
    }

    fn signature_len(&self) -> usize {
        self.key.size()
    }

    fn add_data(&mut self, data: &[u8]) {
        use digest::Digest;

        self.hasher.update(data);
    }

    fn sign(self) -> Vec<u8> {
        use digest::Digest;

        let hash = self.hasher.finalize();
        self.key
            .pkcs1v15_sign_prehash::<Sha256>(&hash)
            .expect("Failed to sign data")
    }
}

/// RSA-OAEP encryption using SHA-1
#[derive(Debug)]
pub struct RsaOaepEncrypt<'a> {
    key: &'a rsa::PublicKey,
}

impl<'a> super::AsymEncrypt<'a> for RsaOaepEncrypt<'a> {
    const URI: &'static str = RSA_OAEP_URI;

    fn new(key: crate::PublicKeyRef<'a>) -> Self {
        Self { key: key.as_rsa() }
    }

    fn plain_block_len(&self) -> usize {
        self.key.size() - OAEP_SHA1_OVERHEAD
    }

    fn cipher_block_len(&self) -> usize {
        self.key.size()
    }

    fn encrypt_block(&self, plaintext: &[u8], ciphertext: &mut [u8]) -> usize {
        debug_assert!(plaintext.len() <= self.plain_block_len());

        let cipher = self
            .key
            .oaep_encrypt::<Sha1>(plaintext)
            .expect("Failed to encrypt data");
        ciphertext[..cipher.len()].copy_from_slice(&cipher);
        cipher.len()
    }
}

/// RSA-OAEP decryption using SHA-1
#[derive(Debug)]
pub struct RsaOaepDecrypt<'a> {
    key: &'a rsa::PrivateKey,
}

impl<'a> super::AsymDecrypt<'a> for RsaOaepDecrypt<'a> {
    const URI: &'static str = RSA_OAEP_URI;

    fn new(key: crate::PrivateKeyRef<'a>) -> Self {
        Self { key: key.as_rsa() }
    }

    fn plain_block_len(&self) -> usize {
        self.key.size() - OAEP_SHA1_OVERHEAD
    }

    fn cipher_block_len(&self) -> usize {
        self.key.size()
    }

    fn decrypt_block(&self, ciphertext: &[u8], plaintext: &mut [u8]) -> crate::Result<usize> {
        let plain = self
            .key
            .oaep_decrypt::<Sha1>(ciphertext)
            .map_err(|_| crate::Error::DecryptionFailed)?;
        plaintext[..plain.len()].copy_from_slice(&plain);
        Ok(plain.len())
    }
}
