//! Security policies and the algorithms they are made of

#[cfg(feature = "crypto")]
mod algos;

use ua_core::encoding::binary;
use ua_core::ua;

#[cfg(feature = "crypto")]
use self::algos::Algorithms;
#[cfg(feature = "crypto")]
use crate::crypto::{self, AsymSign, AsymVerify, SymSignature as _};
use crate::pki::CertificateChain;
use crate::{Certificate, Error, PrivateKeyRef, PublicKeyRef, Result};

pub const NONE_POLICY_URI: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

#[cfg(feature = "crypto")]
pub const BASIC256_SHA256_POLICY_URI: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";

/// The symmetric keys of one direction of a secure channel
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
                Some(<<algos::Basic256Sha256 as Algorithms>::AsymSign<'static> as AsymSign>::URI)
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
            SecurityPolicy::Basic256Sha256 => {
                Self::verify_session_data::<algos::Basic256Sha256>(key, signature, msg_parts)
            }
        }
    }

    #[cfg(feature = "crypto")]
    fn verify_session_data<A: Algorithms>(
        key: PublicKeyRef<'_>,
        signature: &ua::SignatureData,
        msg_parts: &[&[u8]],
    ) -> Result<bool> {
        let uri = <A::AsymVerify<'_> as AsymVerify>::URI;
        if !signature.algorithm.is_empty() && signature.algorithm != uri {
            return Err(Error::UnsupportedAlgorithm(signature.algorithm.clone()));
        }
        let mut verifier = A::AsymVerify::new(key);
        for part in msg_parts {
            verifier.add_data(part);
        }
        Ok(verifier.verify(&signature.signature))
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
            SecurityPolicy::Basic256Sha256 => {
                Self::sign_session_data_algo::<algos::Basic256Sha256>(key, msg_parts)
            }
        }
    }

    #[cfg(feature = "crypto")]
    fn sign_session_data_algo<A: Algorithms>(
        key: PrivateKeyRef<'_>,
        msg_parts: &[&[u8]],
    ) -> ua::SignatureData {
        let mut signer = A::AsymSign::new(key);
        for part in msg_parts {
            signer.add_data(part);
        }
        ua::SignatureData {
            algorithm: <A::AsymSign<'_> as AsymSign>::URI.to_string(),
            signature: signer.sign(),
        }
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

    #[cfg(feature = "crypto")]
    pub fn check_certificate_chain(&self, chain: &CertificateChain) -> Result<()> {
        match self {
            SecurityPolicy::None => Ok(()),
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256 => algos::Basic256Sha256::check_certificate_chain(chain),
        }
    }

    /// The length of a signature made with `key`
    pub fn asym_signature_len(&self, key: PrivateKeyRef<'_>) -> usize {
        match self {
            Self::None => 0,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => algos::Basic256Sha256::asym_signature_len(key),
        }
    }

    /// The length of the message once signed with `key` and encrypted with `remote_key`
    pub fn asym_padded_signed_encrypted_len(
        &self,
        key: PrivateKeyRef<'_>,
        remote_key: PublicKeyRef<'_>,
        plain_text: usize,
    ) -> usize {
        match self {
            Self::None => plain_text,
            #[cfg(feature = "crypto")]
            Self::Basic256Sha256 => {
                algos::Basic256Sha256::asym_padded_signed_encrypted_len(key, remote_key, plain_text)
            }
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
