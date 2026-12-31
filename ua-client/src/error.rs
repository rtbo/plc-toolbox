use std::sync::Arc;

use ua_core::encoding::binary;
use ua_core::{transport, ua};

/// An error encountered while communicating with an OPC UA server.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// A configuration error in the client.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    /// A status reported by the server or a protocol validation failure.
    #[error(transparent)]
    Status(#[from] ua::StatusCode),

    /// A failure sending a transport chunk.
    #[error(transparent)]
    Send(Arc<transport::SendError>),

    /// A failure receiving a transport chunk, including a UACP error from the server.
    #[error(transparent)]
    Receive(Arc<transport::RecvError>),

    /// A failure decoding a message.
    #[error(transparent)]
    Decode(Arc<binary::DecodingError>),

    /// An I/O failure outside the transport layer.
    #[error(transparent)]
    Io(Arc<std::io::Error>),

    /// A failure in the security layer.
    #[error(transparent)]
    Security(#[from] ua_security::Error),

    #[error("Could not find a certificate that matches the application URI in the PKI store")]
    NoAppCertificate,

    /// No matching pair of private key and certificate in the PKI store
    #[error("No matching pair of private key and certificate in the PKI store")]
    NoOwnCertKey,

    /// An operation exceeded its configured timeout.
    #[error("Operation timed out")]
    Timeout,

    /// Could not validate the server's signature on the session data.
    #[error("Server signature validation failed")]
    ServerSignatureInvalid,

    /// The client connection has already been closed.
    #[error("Connection is closed")]
    ConnectionClosed,

    /// A client-internal task or channel failed.
    #[error("Client internal error: {0}")]
    Internal(String),
}

impl From<transport::SendError> for Error {
    fn from(error: transport::SendError) -> Self {
        Self::Send(Arc::new(error))
    }
}

impl From<transport::RecvError> for Error {
    fn from(error: transport::RecvError) -> Self {
        Self::Receive(Arc::new(error))
    }
}

impl From<binary::DecodingError> for Error {
    fn from(error: binary::DecodingError) -> Self {
        Self::Decode(Arc::new(error))
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(Arc::new(error))
    }
}

#[cfg(feature = "crypto")]
impl From<ua_security::cert::Error> for Error {
    fn from(error: ua_security::cert::Error) -> Self {
        Self::Security(ua_security::Error::Cert(error))
    }
}
