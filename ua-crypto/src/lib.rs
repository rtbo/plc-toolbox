mod basic256sha256;
pub mod der;
pub mod pki;
mod rsa;
pub mod x509;

pub use basic256sha256::Basic256Sha256Policy;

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


pub trait EncryptionAlgo {
    const URI: &'static str;

    fn plain_block_len(&self) -> usize;
    fn cipher_block_len(&self) -> usize;
    
    fn encrypt(&self, plaintext: &[u8], ciphertext: &mut [u8]);
    fn decrypt(&self, ciphertext: &[u8], plaintext: &mut [u8]);
}

pub trait SignatureAlgo {
    const URI: &'static str;

    fn sign(&self, message: &[u8], signature: &mut [u8]);
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

pub trait SecurityPolicy : Sized {
    const URI: &'static str;

    type AsymEncryption: EncryptionAlgo;
    type AsymSignature: SignatureAlgo;

    fn asym_signature(&self) -> &Self::AsymSignature;
    fn asym_encryption(&self) -> &Self::AsymEncryption;
}
