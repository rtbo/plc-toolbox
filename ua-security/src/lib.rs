#![cfg_attr(
    not(feature = "crypto"),
    allow(dead_code, unused_variables, unused_imports)
)]

mod error;

#[cfg(feature = "crypto")]
mod algos;
#[cfg(feature = "crypto")]
pub mod crypto;

#[cfg(not(feature = "crypto"))]
mod stubs;

#[cfg(feature = "crypto")]
pub mod cert;
#[cfg(not(feature = "crypto"))]
pub mod cert {
    pub use super::stubs::cert::*;
}

#[cfg(feature = "crypto")]
pub mod keys;
#[cfg(not(feature = "crypto"))]
pub mod keys {
    pub use super::stubs::keys::*;
}

#[cfg(feature = "crypto")]
pub mod pki;
#[cfg(not(feature = "crypto"))]
pub mod pki {
    pub use super::stubs::pki::*;
}

pub use cert::{Certificate, RevocationList};
pub use error::Error;
pub use keys::{PrivateKey, PrivateKeyRef, PublicKey, PublicKeyRef};
use ua_core::encoding::binary;
use ua_core::ua;

#[cfg(feature = "crypto")]
use crate::algos::{Algorithms, AsymSignatureAlgo, SymSignatureAlgo};
#[cfg(feature = "crypto")]
use crate::crypto::{AsymSign, AsymVerify};

pub type Result<T> = core::result::Result<T, Error>;

pub const NONE_POLICY_URI: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

#[cfg(feature = "crypto")]
pub const BASIC256_SHA256_POLICY_URI: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";

/// A simple wrapper around a DER encoded private key that can be cloned and debugged without exposing the key material.
#[derive(Clone, PartialEq, Default)]
pub struct DerPrivKey(Vec<u8>);

impl DerPrivKey {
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

impl From<Vec<u8>> for DerPrivKey {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl std::fmt::Debug for DerPrivKey {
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

/// A matching pair of a certificate and its corresponding private key.
///
/// It is checked at runtime that the certificate's public key matches with the private key.
/// `OwnCertKey` can only be constructed with the "crypto" feature.
#[derive(Debug, Clone)]
pub struct OwnCertKey {
    pub(crate) cert: Certificate,
    pub(crate) private_key: PrivateKey,
}

impl OwnCertKey {
    pub fn cert(&self) -> &Certificate {
        &self.cert
    }

    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub fn into_parts(self) -> (Certificate, PrivateKey) {
        (self.cert, self.private_key)
    }

    pub fn compatible_policies(&self) -> &'static [&'static str] {
        #[cfg(not(feature = "crypto"))]
        {
            panic!("crypto feature not enabled")
        }
        #[cfg(feature = "crypto")]
        {
            match self.private_key().as_ref().info() {
                crypto::KeyInfo::Rsa(bits) => match bits {
                    2048..=4096 => &[NONE_POLICY_URI, BASIC256_SHA256_POLICY_URI],
                    _ => &[NONE_POLICY_URI],
                },
            }
        }
    }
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
    pub fn new(uri: &str) -> Result<Self> {
        match uri {
            NONE_POLICY_URI => Ok(SecurityPolicy::None),
            #[cfg(feature = "crypto")]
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
        key: PublicKeyRef<'_>,
        signature: &ua::SignatureData,
        msg_parts: &[&[u8]],
    ) -> Result<bool> {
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
                            key, &signature.signature, msg_parts
                        ))
                    }
                    _ => Err(Error::UnsupportedAlgorithm(algo_uri.to_string())),
                }
            }
        }
    }

    #[cfg(feature = "crypto")]
    fn validate_session_data_signature_algo<'a, A: AsymVerify<'a>>(
        key: PublicKeyRef<'a>,
        signature: &[u8],
        msg_parts: &[&[u8]],
    ) -> bool {
        let mut verifier = A::new(key);
        for part in msg_parts {
            verifier.add_data(part);
        }
        verifier.verify(signature)
    }

    pub fn sign_session_data(
        &self,
        key: PrivateKeyRef<'_>,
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
                    crypto::rsa::RSA_PKCS1V15_SHA256_URI => Self::sign_session_data_algo::<
                        crypto::rsa::RsaPkcs1v15Sign<sha2::Sha256>,
                    >(key, msg_parts),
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
    fn sign_session_data_algo<'a, A: AsymSign<'a>>(
        key: PrivateKeyRef<'a>,
        msg_parts: &[&[u8]],
    ) -> Vec<u8> {
        let mut signer = A::new(key);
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

    pub fn parse_certificate(&self, remote_certificate: Vec<u8>) -> Result<Option<Certificate>> {
        match self {
            SecurityPolicy::None => Ok(None),
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256 => {
                let cert = Certificate::from_der(remote_certificate)?;
                Ok(Some(cert))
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

    pub fn asym_padded_signed_encrypted_len(
        &self,
        remote_key: PublicKeyRef<'_>,
        plain_text: usize,
    ) -> usize {
        match self {
            Self::None => plain_text,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_padded_signed_encrypted_len(
                remote_key.size(),
                plain_text,
            ),
        }
    }

    pub fn asym_sign(&self, key: PrivateKeyRef<'_>, buf: &mut binary::Buffer) {
        match self {
            Self::None => (),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_sign(key, buf),
        }
    }

    pub fn asym_verify(
        &self,
        remote_key: PublicKeyRef<'_>,
        buf: &mut binary::Buffer,
    ) -> Result<()> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_verify(remote_key, buf),
        }
    }

    pub fn asym_pad_sign_encrypt(
        &self,
        key: PrivateKeyRef<'_>,
        remote_key: PublicKeyRef<'_>,
        plain: &mut binary::Buffer,
        cipher: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        match self {
            Self::None => (),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_pad_sign_encrypt(
                key,
                remote_key,
                plain,
                cipher,
                encrypt_start,
            ),
        }
    }

    pub fn asym_decrypt_verify_unpad(
        &self,
        key: PrivateKeyRef<'_>,
        remote_key: PublicKeyRef<'_>,
        cipher_buf: &mut binary::Buffer,
        plain_buf: &mut binary::Buffer,
    ) -> Result<()> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_decrypt_verify_unpad(
                key, remote_key, cipher_buf, plain_buf,
            ),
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

    pub fn sym_verify(&self, keys: &SymKeys, buf: &mut binary::Buffer) -> Result<()> {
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
    ) -> Result<()> {
        match self {
            Self::None => Ok(()),
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::sym_decrypt_verify_unpad(keys, buf, encrypt_start)
            }
        }
    }
}
