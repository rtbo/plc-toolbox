use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::PublicKeyParts;

use crate::crypto::KeyInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivateKeyRef<'a> {
    Rsa(&'a rsa::PrivateKey),
}

impl PrivateKeyRef<'_> {
    pub fn as_public_key(&self) -> PublicKeyRef<'_> {
        match self {
            PrivateKeyRef::Rsa(key) => {
                let pub_key = key.as_public_key();
                PublicKeyRef::Rsa(pub_key)
            }
        }
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Rsa(key) => key.size(),
        }
    }

    pub fn info(&self) -> KeyInfo {
        match self {
            Self::Rsa(key) => {
                let size = key.size();
                KeyInfo::Rsa(size * 8)
            }
        }
    }
}

impl<'a> PrivateKeyRef<'a> {
    pub(crate) fn as_rsa(&self) -> &'a rsa::PrivateKey {
        match self {
            Self::Rsa(key) => key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateKey {
    Rsa(rsa::PrivateKey),
}

impl PrivateKey {
    pub fn as_ref(&self) -> PrivateKeyRef<'_> {
        match self {
            PrivateKey::Rsa(key) => PrivateKeyRef::Rsa(key),
        }
    }

    /// Parse a DER encoded private key, either PKCS#8 or PKCS#1.
    pub fn from_der(der: &[u8]) -> Result<Self, crate::Error> {
        let key = rsa::PrivateKey::from_pkcs8_der(der)
            .or_else(|err| rsa::PrivateKey::from_pkcs1_der(der).map_err(|_| err))?;
        Ok(PrivateKey::Rsa(key))
    }
}

impl TryFrom<&crate::DerPrivKey> for PrivateKey {
    type Error = crate::Error;

    fn try_from(der_priv_key: &crate::DerPrivKey) -> Result<Self, Self::Error> {
        Self::from_der(der_priv_key.get())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKeyRef<'a> {
    Rsa(&'a rsa::PublicKey),
}

impl PublicKeyRef<'_> {
    pub fn size(&self) -> usize {
        match self {
            Self::Rsa(key) => key.size(),
        }
    }

    pub fn info(&self) -> KeyInfo {
        match self {
            Self::Rsa(key) => {
                let size = key.size();
                KeyInfo::Rsa(size * 8)
            }
        }
    }
}

impl<'a> PublicKeyRef<'a> {
    pub(crate) fn as_rsa(&self) -> &'a rsa::PublicKey {
        match self {
            Self::Rsa(key) => key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Rsa(rsa::PublicKey),
}

impl PublicKey {
    pub fn from_der(der: &[u8]) -> Result<Self, crate::Error> {
        let key = rsa::PublicKey::from_public_key_der(der)?;
        Ok(PublicKey::Rsa(key))
    }

    pub fn as_ref(&self) -> PublicKeyRef<'_> {
        match self {
            PublicKey::Rsa(key) => PublicKeyRef::Rsa(key),
        }
    }
}

impl PartialEq<PublicKey> for PublicKeyRef<'_> {
    fn eq(&self, other: &PublicKey) -> bool {
        match (self, other) {
            (PublicKeyRef::Rsa(a), PublicKey::Rsa(b)) => *a == b,
        }
    }
}

impl PartialEq<PublicKeyRef<'_>> for PublicKey {
    fn eq(&self, other: &PublicKeyRef<'_>) -> bool {
        other == self
    }
}
