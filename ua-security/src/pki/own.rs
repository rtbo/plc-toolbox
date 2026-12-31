//! The application's own certificate and private key

#[cfg(feature = "crypto")]
use crate::{BASIC256_SHA256_POLICY_URI, NONE_POLICY_URI, crypto};
use crate::{Certificate, PrivateKey};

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
            match self.cert.0 {}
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
