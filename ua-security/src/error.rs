use std::sync::Arc;

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("Unsupported policy: {0}")]
    UnsupportedPolicy(String),

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[cfg(feature = "crypto")]
    #[error("PKI error: {0}")]
    Pki(#[from] crate::pki::Error),

    #[cfg(feature = "crypto")]
    #[error("X509 Certificate related error: {0}")]
    Cert(#[from] crate::cert::Error),

    #[cfg(feature = "crypto")]
    #[error("Failed to parse public key: {0}")]
    PublicKeyParseError(#[from] rsa::pkcs8::spki::Error),

    #[cfg(feature = "crypto")]
    #[error("Failed to parse private key: {0}")]
    PrivateKeyParseError(#[from] rsa::pkcs8::Error),

    /// An I/O failure while accessing a PKI store on the file system.
    #[error(transparent)]
    Io(Arc<std::io::Error>),

    /// The reject channel of a memory PKI store is closed.
    #[error("The rejected certificates channel is closed")]
    RejectChannelClosed,
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(Arc::new(error))
    }
}
