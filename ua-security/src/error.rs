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
}
