mod basic256sha256;
pub mod der;
pub mod pki;
pub mod prf;
mod rsa;
pub mod x509;

pub use ::rsa::sha2;
pub use sha1;

pub use basic256sha256::Basic256Sha256Policy;

use rand::Rng;
use sha1::Digest;

pub const AES256_SHA256_POLICY_URI: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss";
pub const BASIC256_SHA256_POLICY_URI: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";
pub const ECC_P256_AESGSM_POLICY_URI: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_AesGcm";

pub enum PubKeyInfo {
    Rsa(usize),
    Ecc(usize),
}

impl PubKeyInfo {
    pub fn compatible_policies(&self) -> &'static [&'static str] {
        match self {
            PubKeyInfo::Rsa(bits) => match bits {
                // 2048..=4096 => &[AES256_SHA256_POLICY_URI, BASIC256_SHA256_POLICY_URI],
                2048..=4096 => &[BASIC256_SHA256_POLICY_URI],
                _ => &[],
            },
            PubKeyInfo::Ecc(bits) => match bits {
                // 256 => &[ECC_P256_AESGSM_POLICY_URI],
                _ => &[],
            },
        }
    }
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let result = sha1::Sha1::digest(data);
    result.into()
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let result = sha2::Sha256::digest(data);
    result.into()
}

pub trait AsymEncryptionAlgo {
    const URI: &'static str;

    fn plain_block_len(&self) -> usize;
    fn cipher_block_len(&self) -> usize;

    fn encrypt_block(&self, plaintext: &[u8], ciphertext: &mut [u8]) -> usize;
    fn decrypt_block(&self, ciphertext: &[u8], plaintext: &mut [u8]) -> usize;
}

pub trait AsymSignatureAlgo {
    const URI: &'static str;

    /// The length of the signature in bytes
    const LEN: usize;

    fn sign_msg(&self, message: &[u8], buffer: &mut [u8]);
    fn verify_msg(&self, message: &[u8], signature: &[u8]) -> bool;
}

pub trait SymEncryptionAlgo {
    const URI: &'static str;

    const BLOCK_LEN: usize;

    fn encrypt_msg(&self, key: &[u8], iv: &[u8], message: &mut [u8]);
    fn decrypt_msg(&self, key: &[u8], iv: &[u8], message: &mut [u8]);
}

pub trait SymSignatureAlgo {
    const URI: &'static str;

    /// The length of the signature in bytes
    const LEN: usize;

    fn sign_msg(&self, key: &[u8], message: &[u8], signature: &mut [u8]);
    fn verify_msg(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

pub trait SecurityPolicy: Sized {
    const URI: &'static str;

    /// The length of the nonce in bytes
    const NONCE_LEN: usize;

    /// The length of the symmetric signature key in bytes
    const SIGNATURE_KEY_LEN: usize;
    /// The length of the symmetric encryption key in bytes
    const ENCRYPTION_KEY_LEN: usize;
    /// The length of the symmetric initialization vector in bytes
    const IV_LEN: usize;

    type AsymEncryption: AsymEncryptionAlgo;
    type AsymSignature: AsymSignatureAlgo;

    type SymEncryption: SymEncryptionAlgo;
    type SymSignature: SymSignatureAlgo;

    fn nonce(&self) -> Vec<u8> {
        let mut nonce = vec![0u8; Self::NONCE_LEN];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut nonce);
        nonce
    }

    fn asym_signature(&self) -> &Self::AsymSignature;
    fn asym_encryption(&self) -> &Self::AsymEncryption;

    fn sym_signature(&self) -> &Self::SymSignature;
    fn sym_encryption(&self) -> &Self::SymEncryption;

    fn local_certificate(&self) -> &[u8];
    fn remote_certificate(&self) -> &[u8];

    /// Perform the key derivation and store the derived keys in the policy
    fn derive_keys(&self, secret: &[u8], seed: &[u8]) -> Vec<u8>;

    fn signing_key<'a>(derived_keys: &'a [u8]) -> &'a [u8] {
        &derived_keys[0..Self::SIGNATURE_KEY_LEN]
    }

    fn encryption_key<'a>(derived_keys: &'a [u8]) -> &'a [u8] {
        &derived_keys[Self::SIGNATURE_KEY_LEN..Self::SIGNATURE_KEY_LEN + Self::ENCRYPTION_KEY_LEN]
    }

    fn iv<'a>(derived_keys: &'a [u8]) -> &'a [u8] {
        &derived_keys[Self::SIGNATURE_KEY_LEN + Self::ENCRYPTION_KEY_LEN..]
    }
}
