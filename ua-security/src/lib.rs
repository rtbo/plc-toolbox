#[cfg(feature = "crypto")]
mod algos;
#[cfg(feature = "crypto")]
pub mod crypto;
mod error;

use ua_core::{encoding::binary, ua};

#[cfg(feature = "crypto")]
use crate::algos::{Algorithms, AsymSignatureAlgo, SymSignatureAlgo};
#[cfg(feature = "crypto")]
use crate::crypto::{AsymSign, AsymVerify};

pub use error::Error;

pub const NONE_POLICY_URI: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

// #[cfg(feature="crypto")]
// pub const AES256_SHA256_POLICY_URI: &str =
//     "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss";

#[cfg(feature = "crypto")]
pub const BASIC256_SHA256_POLICY_URI: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";

// #[cfg(feature="crypto")]
// pub const ECC_P256_AESGSM_POLICY_URI: &str =
//     "http://opcfoundation.org/UA/SecurityPolicy#ECC_nistP256_AesGcm";

pub fn policies_compatible_with_certificate(certificate: &[u8]) -> &'static [&'static str] {
    #[cfg(feature = "crypto")]
    {
        let pubkey_info = crypto::x509::certificate_pubkeyinfo(certificate);
        let Ok(pubkey_info) = pubkey_info else {
            return &[NONE_POLICY_URI];
        };
        match pubkey_info {
            crypto::PubKeyInfo::Rsa(bits) => match bits {
                // 2048..=4096 => &[NONE_POLICY_URI, AES256_SHA256_POLICY_URI, BASIC256_SHA256_POLICY_URI],
                2048..=4096 => &[NONE_POLICY_URI, BASIC256_SHA256_POLICY_URI],
                _ => &[NONE_POLICY_URI],
            },
            crypto::PubKeyInfo::Ecc(bits) => match bits {
                // 256 => &[NONE_POLICY_URI, ECC_P256_AESGSM_POLICY_URI],
                _ => &[NONE_POLICY_URI],
            },
        }
    }
    #[cfg(not(feature = "crypto"))]
    {
        &[NONE_POLICY_URI]
    }
}

/// A simple private key wrapper that can be cloned and debugged without exposing the key material.
#[derive(Clone, PartialEq, Default)]
pub struct PrivKey(Vec<u8>);

impl PrivKey {
    pub fn new(key: Vec<u8>) -> Self {
        Self(key)
    }

    pub fn get(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for PrivKey {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl std::fmt::Debug for PrivKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivKey")
            .field("bits", &(self.0.len() * 8))
            .finish()
    }
}

pub fn certificate_thumbprint(cert: &[u8]) -> [u8; 20] {
    #[cfg(feature = "crypto")]
    {
        let digest = crypto::sha1_digest(cert);
        digest.into()
    }
    #[cfg(not(feature = "crypto"))]
    {
        [0u8; 20]
    }
}

#[derive(Debug, Clone, Default)]
pub enum AsymKeys {
    #[default]
    None,
    #[cfg(feature = "crypto")]
    Rsa {
        priv_key: rsa::PrivateKey,
        remote_pub_key: rsa::PublicKey,
    },
}

#[derive(Debug, Clone, Default)]
pub struct SymKeys {
    derived_keys: Vec<u8>,
    signature_key_len: usize,
    encryption_key_len: usize,
}

/// Security Policy implementation
///
/// This enum represents the security policies supported by the client.
/// It provides methods for generating nonces, asymmetric and symmetric keys,
/// and performing cryptographic operations based on the selected policy.
///
/// By itself, it carries no state and can be copied/cloned without cost.
/// The stateful parts (keys, nonces, etc.) are managed separately and passed to the relevant methods.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub enum SecurityPolicy {
    #[default]
    None,
    #[cfg(feature = "crypto")]
    Basic256Sha256,
}

impl SecurityPolicy {
    pub fn new(uri: &str) -> Result<Self, Error> {
        match uri {
            NONE_POLICY_URI => Ok(SecurityPolicy::None),
            BASIC256_SHA256_POLICY_URI => Ok(SecurityPolicy::Basic256Sha256),
            _ => Err(Error::UnsupportedPolicy(uri.to_string())),
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, SecurityPolicy::None)
    }

    pub fn uri(&self) -> &'static str {
        match self {
            SecurityPolicy::None => NONE_POLICY_URI,
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256 => BASIC256_SHA256_POLICY_URI,
        }
    }

    pub fn asym_signature_uri(&self) -> Option<&'static str> {
        match self {
            SecurityPolicy::None => None,
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256 => {
                Some(<algos::Basic256Sha256 as Algorithms>::AsymSignature::URI)
            }
        }
    }

    /// Returns a nonce for general use (e.g., for session authentication)
    ///
    /// Will be empty for `SecurityPolicy::None`, and a random nonce of specified length for other policies.
    pub fn nonce(&self, len: usize) -> Vec<u8> {
        match self {
            SecurityPolicy::None => Vec::new(),
            #[cfg(feature = "crypto")]
            _ => crypto::nonce(len),
        }
    }

    /// Validate a signature for session authentication.
    pub fn validate_session_data_signature(
        &self,
        asym_keys: &AsymKeys,
        signature: &ua::SignatureData,
        msg_parts: &[&[u8]],
    ) -> Result<bool, Error> {
        match self {
            SecurityPolicy::None => Ok(true),
            #[cfg(feature = "crypto")]
            _ => {
                let algo_uri = if signature.algorithm.is_empty() {
                    self.asym_signature_uri().unwrap_or_default()
                } else {
                    &signature.algorithm
                };
                match algo_uri {
                    crypto::rsa::RSA_PKCS1V15_SHA256_URI => {
                        Ok(Self::validate_session_data_signature_algo::<
                            crypto::rsa::RsaPkcs1v15Verify<sha2::Sha256>,
                        >(
                            asym_keys, &signature.signature, msg_parts
                        ))
                    }
                    _ => Err(Error::UnsupportedAlgorithm(algo_uri.to_string())),
                }
            }
        }
    }

    #[cfg(feature = "crypto")]
    fn validate_session_data_signature_algo<A: AsymVerify>(
        asym_keys: &AsymKeys,
        signature: &[u8],
        msg_parts: &[&[u8]],
    ) -> bool {
        let mut verifier = A::new(asym_keys);
        for part in msg_parts {
            verifier.add_data(part);
        }
        verifier.verify(signature)
    }

    pub fn sign_session_data(
        &self,
        asym_keys: &AsymKeys,
        msg_parts: &[&[u8]],
    ) -> ua::SignatureData {
        match self {
            SecurityPolicy::None => ua::SignatureData {
                algorithm: String::new(),
                signature: Vec::new(),
            },
            #[cfg(feature = "crypto")]
            _ => {
                let algo_uri = self.asym_signature_uri().unwrap_or_default();
                let signature = match algo_uri {
                    crypto::rsa::RSA_PKCS1V15_SHA256_URI => {
                        Self::sign_session_data_algo::<crypto::rsa::RsaPkcs1v15Sign<sha2::Sha256>>(
                            asym_keys, msg_parts,
                        )
                    }
                    _ => {
                        unreachable!("missing signature algorithm")
                    }
                };
                ua::SignatureData {
                    algorithm: algo_uri.to_string(),
                    signature,
                }
            }
        }
    }

    #[cfg(feature = "crypto")]
    fn sign_session_data_algo<A: AsymSign>(asym_keys: &AsymKeys, msg_parts: &[&[u8]]) -> Vec<u8> {
        let mut signer = A::new(asym_keys);
        for part in msg_parts {
            signer.add_data(part);
        }
        signer.sign()
    }

    /// Returns a nonce for secure channel establishment
    pub fn secure_channel_nonce(&self) -> Vec<u8> {
        match self {
            Self::None => Vec::new(),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::secure_channel_nonce(),
        }
    }

    pub fn asym_keys(&self, priv_key: &[u8], remote_certificate: &[u8]) -> Result<AsymKeys, Error> {
        match self {
            SecurityPolicy::None => Ok(AsymKeys::None),
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256 => {
                algos::Basic256Sha256::asym_keys(priv_key, remote_certificate)
            }
        }
    }

    pub fn asym_signature_len(&self) -> usize {
        match self {
            Self::None => 0,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => <algos::Basic256Sha256 as Algorithms>::AsymSignature::LEN,
        }
    }

    pub fn asym_padded_signed_encrypted_len(&self, keys: &AsymKeys, plain_text: usize) -> usize {
        match self {
            Self::None => plain_text,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::asym_padded_signed_encrypted_len(keys, plain_text)
            }
        }
    }

    pub fn asym_sign(&self, keys: &AsymKeys, buf: &mut binary::Buffer) {
        match self {
            Self::None => (),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_sign(keys, buf),
        }
    }

    pub fn asym_verify(
        &self,
        keys: &AsymKeys,
        buf: &mut binary::Buffer,
    ) -> Result<(), ua::StatusCode> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_verify(keys, buf),
        }
    }

    pub fn asym_pad_sign_encrypt(
        &self,
        keys: &AsymKeys,
        plain: &mut binary::Buffer,
        cipher: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        match self {
            Self::None => (),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::asym_pad_sign_encrypt(keys, plain, cipher, encrypt_start)
            }
        }
    }

    pub fn asym_decrypt_verify_unpad(
        &self,
        keys: &AsymKeys,
        cipher_buf: &mut binary::Buffer,
        plain_buf: &mut binary::Buffer,
    ) -> Result<(), ua::StatusCode> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::asym_decrypt_verify_unpad(keys, cipher_buf, plain_buf)
            }
        }
    }

    pub fn sym_keys(&self, secret: &[u8], seed: &[u8]) -> SymKeys {
        match self {
            Self::None => SymKeys {
                derived_keys: Vec::new(),
                signature_key_len: 0,
                encryption_key_len: 0,
            },
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::sym_keys(secret, seed),
        }
    }

    pub fn sym_signature_len(&self) -> usize {
        match self {
            Self::None => 0,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => <algos::Basic256Sha256 as Algorithms>::SymSignature::LEN,
        }
    }

    pub fn sym_signencrypt_max_body_len(
        &self,
        max_send_len: usize,
        plain_headers_len: usize,
        cipher_headers_len: usize,
    ) -> usize {
        match self {
            Self::None => max_send_len - plain_headers_len - cipher_headers_len,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::sym_signencrypt_max_body_len(
                max_send_len,
                plain_headers_len,
                cipher_headers_len,
            ),
        }
    }

    pub fn sym_padded_signed_encrypted_len(&self, plain_len: usize) -> usize {
        match self {
            Self::None => plain_len,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::sym_padded_signed_encrypted_len(plain_len)
            }
        }
    }

    pub fn sym_sign(&self, keys: &SymKeys, buf: &mut binary::Buffer) {
        match self {
            Self::None => (),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::sym_sign(keys, buf),
        }
    }

    pub fn sym_verify(
        &self,
        keys: &SymKeys,
        buf: &mut binary::Buffer,
    ) -> Result<(), ua::StatusCode> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::sym_verify(keys, buf),
        }
    }

    pub fn sym_pad_sign_encrypt(
        &self,
        keys: &SymKeys,
        buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        match self {
            Self::None => (),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::sym_pad_sign_encrypt(keys, buf, encrypt_start)
            }
        }
    }

    pub fn sym_decrypt_verify_unpad(
        &self,
        keys: &SymKeys,
        buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) -> Result<(), ua::StatusCode> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::sym_decrypt_verify_unpad(keys, buf, encrypt_start)
            }
        }
    }
}
