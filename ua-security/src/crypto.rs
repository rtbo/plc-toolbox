//! Cryptographic primitives, and the traits that the security policies are built from.

use rand::Rng;

pub mod aes;
pub mod der;
pub mod hmac;
pub mod prf;
pub mod rsa;

pub enum KeyInfo {
    Rsa(usize),
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;

    let result = sha1::Sha1::digest(data);
    result.into()
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;

    let result = sha2::Sha256::digest(data);
    result.into()
}

pub fn nonce(len: usize) -> Vec<u8> {
    let mut nonce = vec![0u8; len];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut nonce);
    nonce
}

/// Signature with a private key
pub trait AsymSign<'a>: Sized {
    const URI: &'static str;

    fn new(key: crate::PrivateKeyRef<'a>) -> Self;
    /// The length of the signature in bytes, which depends on the key
    fn signature_len(&self) -> usize;
    fn add_data(&mut self, data: &[u8]);
    fn sign(self) -> Vec<u8>;

    fn sign_msg(mut self, message: &[u8]) -> Vec<u8> {
        self.add_data(message);
        self.sign()
    }
}

/// Signature verification with a public key
pub trait AsymVerify<'a>: Sized {
    const URI: &'static str;

    fn new(key: crate::PublicKeyRef<'a>) -> Self;
    /// The length of the signature in bytes, which depends on the key
    fn signature_len(&self) -> usize;
    fn add_data(&mut self, data: &[u8]);
    fn verify(self, signature: &[u8]) -> bool;

    fn verify_msg(mut self, message: &[u8], signature: &[u8]) -> bool {
        self.add_data(message);
        self.verify(signature)
    }
}

/// Block encryption with a public key
pub trait AsymEncrypt<'a>: Sized {
    const URI: &'static str;

    fn new(key: crate::PublicKeyRef<'a>) -> Self;
    /// The maximum number of bytes that can be encrypted into one block
    fn plain_block_len(&self) -> usize;
    fn cipher_block_len(&self) -> usize;
    /// Encrypt at most `plain_block_len` bytes and return the number of bytes written
    fn encrypt_block(&self, plaintext: &[u8], ciphertext: &mut [u8]) -> usize;
}

/// Block decryption with a private key
pub trait AsymDecrypt<'a>: Sized {
    const URI: &'static str;

    fn new(key: crate::PrivateKeyRef<'a>) -> Self;
    fn plain_block_len(&self) -> usize;
    fn cipher_block_len(&self) -> usize;
    /// Decrypt one block and return the number of bytes written
    fn decrypt_block(&self, ciphertext: &[u8], plaintext: &mut [u8]) -> crate::Result<usize>;
}

/// Message authentication with a shared key
pub trait SymSignature: Sized {
    const URI: &'static str;
    /// The length of the signature in bytes
    const LEN: usize;

    fn new(key: &[u8]) -> Self;
    fn add_data(&mut self, data: &[u8]);
    fn sign(self) -> Vec<u8>;
    fn verify(self, signature: &[u8]) -> bool;

    fn sign_msg(mut self, message: &[u8]) -> Vec<u8> {
        self.add_data(message);
        self.sign()
    }

    fn verify_msg(mut self, message: &[u8], signature: &[u8]) -> bool {
        self.add_data(message);
        self.verify(signature)
    }
}

/// In place encryption with a shared key. The data length must be a multiple of `BLOCK_LEN`.
pub trait SymCipher: Sized {
    const URI: &'static str;
    const BLOCK_LEN: usize;

    fn new(key: &[u8], iv: &[u8]) -> Self;
    fn encrypt(self, data: &mut [u8]);
    fn decrypt(self, data: &mut [u8]);
}
