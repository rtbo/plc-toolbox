//! Errors of the crate.
//!
//! The variants don't depend on the "crypto" feature, nor on third-party types, so that dependent
//! crates see the same type in both configurations. Only the conversions are feature gated.

use std::path::PathBuf;
use std::sync::Arc;

pub type Result<T> = core::result::Result<T, Error>;

/// Represents the attributes that are mandatory in a OPC/UA certificate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertAttribute {
    CommonName,
    Organization,
    Uri,
    SerialNumber,
    Issuer,
    Validity,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("Unsupported policy: {0}")]
    UnsupportedPolicy(String),

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Block size mismatch: {0}")]
    BlockSizeMismatch(&'static str),

    #[error("Invalid padding length")]
    InvalidPaddingLen,

    #[error("Received buffer is too short")]
    ReceivedBufferTooShort,

    #[error("Key type mismatch with algorithm")]
    KeyTypeMismatch,

    #[error("Signature verification failed")]
    SignatureVerificationFailed,

    #[error("Decryption failed")]
    DecryptionFailed,

    #[error("Incomplete certificate")]
    IncompleteCertificate,

    #[error("Incomplete certificate chain")]
    IncompleteCertificateChain,

    #[error(
        "Signature algorithm mismatch (TBS signature algorithm does not match the signature algorithm)"
    )]
    SignatureAlgorithmMismatch,

    #[error("Inconsistency in certificate chain (expected: \"{expected}\", actual: \"{actual}\")")]
    InconsistentCertificateChain { expected: String, actual: String },

    #[error("Missing certificate attribute: {0:?}")]
    MissingCertificateAttribute(CertAttribute),

    #[error("String attribute not UTF-8")]
    NotUtf8,

    #[error("Failed to parse certificate: {0}")]
    CertificateParse(String),

    #[error("Failed to parse public key: {0}")]
    PublicKeyParse(String),

    #[error("Failed to parse private key: {0}")]
    PrivateKeyParse(String),

    #[error("Failed to parse PEM: {0}")]
    PemParse(String),

    #[error("Folder does not exist or can't be read: {0}")]
    MissingFolder(PathBuf),

    #[error("I/O error: {0}")]
    Io(Arc<std::io::Error>),
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(Arc::new(err))
    }
}

#[cfg(feature = "crypto")]
mod conversions {
    use x509_parser::error::X509Error;
    use x509_parser::nom;

    use super::Error;

    impl From<X509Error> for Error {
        fn from(err: X509Error) -> Self {
            Self::CertificateParse(err.to_string())
        }
    }

    impl From<nom::Err<X509Error>> for Error {
        fn from(err: nom::Err<X509Error>) -> Self {
            match err {
                nom::Err::Incomplete(_) => Self::IncompleteCertificate,
                nom::Err::Error(e) | nom::Err::Failure(e) => e.into(),
            }
        }
    }

    impl From<rsa::pkcs8::spki::Error> for Error {
        fn from(err: rsa::pkcs8::spki::Error) -> Self {
            Self::PublicKeyParse(err.to_string())
        }
    }

    impl From<rsa::pkcs8::Error> for Error {
        fn from(err: rsa::pkcs8::Error) -> Self {
            Self::PrivateKeyParse(err.to_string())
        }
    }
}
