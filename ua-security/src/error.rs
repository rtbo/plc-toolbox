//! Errors of the crate.
//!
//! The variants don't depend on the "crypto" feature, nor on third-party types, so that dependent
//! crates see the same type in both configurations. Only the conversions are feature gated.

use std::path::PathBuf;
use std::sync::Arc;

use crate::pki::KeyUsage;

pub type Result<T> = core::result::Result<T, Error>;

/// Represents the attributes that are mandatory in a OPC/UA certificate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertAttribute {
    CommonName,
    Organization,
    Uri,
    HostName,
    KeyUsage,
    BasicConstraints,
    PathLength,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum InvalidCertificate {
    #[error("not enough bytes to parse the certificate")]
    Incomplete,

    #[error("failed to parse: {0}")]
    Parse(String),

    #[error("string attribute not UTF-8")]
    NotUtf8,

    #[error("invalid IP address")]
    InvalidIpAddress,

    #[error("missing certificate attribute: {0:?}")]
    MissingAttribute(CertAttribute),

    #[error("TBS signature algorithm does not match the signature algorithm")]
    SignatureAlgorithmMismatch,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum CertificateUseNotAllowed {
    #[error("missing key usage - expected: \"{expected}\", actual: \"{actual}\"")]
    KeyUsage {
        expected: KeyUsage,
        actual: KeyUsage,
    },

    #[error("not a CA")]
    NotCA,

    #[error("path to root CA is too long - constraint: {constraint}, actual: {actual}")]
    PathLen { constraint: u32, actual: u32 },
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

    #[error("Invalid certificate ({0})")]
    CertificateInvalid(#[from] InvalidCertificate),

    #[error("Missing certificates to build trust chain")]
    CertificateChainIncomplete,

    #[error("Inconsistency in certificate chain - expected: \"{expected}\", actual: \"{actual}\")")]
    InconsistentCertificateChain { expected: String, actual: String },

    #[error("Certificate policy check failed")]
    CertificatePolicyCheckFailed,

    #[error("Untrusted certificate")]
    CertificateUntrusted,

    #[error("Certificate expired or not yet valid")]
    CertificateTimeInvalid,

    #[error("CA certificate expired or not yet valid")]
    CertificateIssuerTimeInvalid,

    #[error("Certificate hostnames are invalid - expected: \"{expected}\", actual: {actual:?}")]
    CertificateHostNameInvalid {
        expected: String,
        actual: Vec<String>,
    },

    #[error("Certificate URI is invalid")]
    CertificateUriInvalid { expected: String, actual: String },

    #[error("Certificate use is not allowed - {0}")]
    CertificateUseNotAllowed(CertificateUseNotAllowed),

    #[error("Issuer certificate use is not allowed - {0}")]
    CertificateIssuerUseNotAllowed(CertificateUseNotAllowed),

    #[error("Certificate revocation status unknown")]
    CertificateRevocationUnknown,

    #[error("Certificate issuer revocation status unknown")]
    CertificateIssuerRevocationUnknown,

    #[error("Certificate revoked")]
    CertificateRevoked,

    #[error("Certificate issuer revoked")]
    CertificateIssuerRevoked,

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

    #[error("Application URI mismatch")]
    ApplicationUriMismatch,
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
            Self::CertificateInvalid(super::InvalidCertificate::Parse(err.to_string()))
        }
    }

    impl From<nom::Err<X509Error>> for Error {
        fn from(err: nom::Err<X509Error>) -> Self {
            match err {
                nom::Err::Incomplete(_) => {
                    Self::CertificateInvalid(super::InvalidCertificate::Incomplete)
                }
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
