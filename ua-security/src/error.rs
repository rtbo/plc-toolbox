#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("Unsupported policy: {0}")]
    UnsupportedPolicy(String),
    
    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    
    #[error("Failed to parse certificate: {0}")]
    CertificateParseError(#[from] x509_parser::nom::Err<x509_parser::error::X509Error>),
    
    #[error("Failed to parse public key: {0}")]
    PublicKeyParseError(#[from] rsa::pkcs8::spki::Error),
    
    #[error("Failed to parse private key: {0}")]
    PrivateKeyParseError(#[from] rsa::pkcs8::Error),
}
