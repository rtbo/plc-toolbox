use std::collections::HashMap;
use std::path::PathBuf;

use ua_core::ua;

/// Timeout configuration for the OPC UA client.
#[derive(Debug, Clone, Copy)]
pub struct Timeout {
    /// The connection timeout duration in milliseconds.
    /// Set to zero to disable the connection timeout.
    /// The default is 5 seconds.
    pub connection: u32,

    /// The request timeout duration in milliseconds.
    /// Set to zero to disable the request timeout.
    /// The default is 5 seconds.
    pub request: u32,
}

impl Default for Timeout {
    fn default() -> Self {
        Self {
            connection: 5000,
            request: 5000,
        }
    }
}

/// Buffer configuration for the OPC UA client.
///
/// It is used for stack profiles based on UA Secure Conversation and Binary data encoding:
///  - UA-TCP UA-SC UA-Binary (URLs starting with `"opc.tcp://"`)
///  - WSS UA-SC UA-Binary (URLs starting with `"wss://"`)
///
/// The buffer configuration is negotiated between the client and the server during the handshake.
/// Therefore those values may be adjusted by the server during the connection process.
#[derive(Debug, Clone, Copy)]
pub struct Buffer {
    /// The size of the send buffer.
    /// An initial size is set by the client, but it may be adjusted by the server during the handshake.
    /// The default is 64 KiB.
    pub send_size: usize,
    /// The size of the receive buffer.
    /// An initial size is set by the client, but it may be adjusted by the server during the handshake.
    /// The default is 64 KiB
    pub recv_size: usize,
    /// The maximum size of a request message.
    /// If `None`, there is no limit on the message size. (this is the default)
    ///
    /// This field may be set by the server during the handshake if the server imposes a limit on request message size.
    ///
    /// This field can also be set by the client to impose a lower memory limit than the server for request messages.
    /// In all cases, an error is returned when attempting to encode a request that exceeds the allowed size.
    pub max_request_size: Option<usize>,
    /// The maximum size of a response message.
    /// This will determine the maximum number of chunks a response can be split into.
    /// If `None`, there is no limit on the message size (this is the default).
    ///
    /// This field can be set by the client to impose to the server a memory limit for response messages.
    pub max_response_size: Option<usize>,
}

impl Buffer {
    fn chunk_count(msg_size: usize, chunk_size: usize) -> usize {
        (msg_size + chunk_size - 1) / chunk_size
    }

    pub fn max_send_chunks(&self) -> Option<usize> {
        self.max_request_size
            .map(|size| Buffer::chunk_count(size, self.send_size))
    }

    pub fn max_recv_chunks(&self) -> Option<usize> {
        self.max_response_size
            .map(|size| Buffer::chunk_count(size, self.recv_size))
    }
}

impl Default for Buffer {
    fn default() -> Self {
        Self {
            send_size: 65536,
            recv_size: 65536,
            max_request_size: None,
            max_response_size: None,
        }
    }
}

/// The endpoint configuration for the OPC UA client.
///
/// Typically, a client will perform endpoint discovery without security, and open a secure channel with the server using the discovered endpoint description.
#[derive(Debug, Clone)]
pub enum Endpoint {
    /// The endpoint will be discovered at the given URL and cached for future connections.
    /// The URL is used as key for caching the discovery result.
    CachedDiscovery { discovery_url: String },
    /// The endpoint will be discovered at the given URL.
    Discovery { discovery_url: String },
    /// The endpoint description is provided explicitly by the user.
    /// This avoids the discovery process and allows to connect to a server that doesn't support discovery.
    /// It also allows to establish a secure channel right away without having to perform discovery first.
    Explicit(ua::EndpointDescription),
}

impl Default for Endpoint {
    fn default() -> Self {
        Self::Explicit(Default::default())
    }
}

impl From<&str> for Endpoint {
    fn from(url: &str) -> Self {
        Self::CachedDiscovery {
            discovery_url: url.to_string(),
        }
    }
}

impl From<String> for Endpoint {
    fn from(url: String) -> Self {
        Self::CachedDiscovery { discovery_url: url }
    }
}

impl Endpoint {
    /// The URL of the endpoint configuration, either the discovery URL or the explicit endpoint URL.
    pub fn url(&self) -> &str {
        match self {
            Self::CachedDiscovery { discovery_url } => discovery_url,
            Self::Discovery { discovery_url } => discovery_url,
            Self::Explicit(endpoint) => &endpoint.endpoint_url,
        }
    }

    /// The URL scheme of the endpoint configuration, either the discovery URL or the explicit endpoint URL.
    pub fn scheme(&self) -> Option<&str> {
        let url = self.url();
        url.find("://").map(|i| &url[..i])
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    /// The name of the session.
    pub name: Option<String>,

    /// The requested session timeout in milliseconds.
    /// The default is 5 minutes.
    pub timeout: u32,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            name: None,
            timeout: 300000,
        }
    }
}

/// Configuration for a memory-based PKI store for the OPC UA client.
#[derive(Clone, Default)]
pub struct MemPkiStore {
    /// The client application certificate to use for the connection.
    /// Can be empty for connections without security (the default).
    ///
    /// This field is expected to be a DER X.509 encoded certificate.
    /// You may use the `ua_security::crypto::der::from_pem` function for basic PEM to DER conversion.
    ///
    /// When provided, the certificate must be valid and verified by the server during the handshake, otherwise the connection will be rejected.
    /// The URI of the certificate (subject alt name URI) must match the `application_uri` field of the client configuration, otherwise the connection will be rejected.
    /// (this is not checked locally, but expected to be checked by the server during the handshake)
    pub own_cert: Vec<u8>,

    /// The client application private key to use for the connection.
    /// Can be empty for connections without security (the default).
    ///
    /// This field is expected to be a DER encoded private key.
    /// You may use the `ua_security::crypto::der::from_pem` function for basic PEM to DER conversion.
    ///
    /// The key must correspond to the public key of the certificate provided in the `certificate` field.
    pub own_private_key: ua_security::DerPrivKey,

    pub trusted_certs: Vec<Vec<u8>>,
    pub trusted_crls: Vec<Vec<u8>>,
    pub issuer_certs: Vec<Vec<u8>>,
    pub issuer_crls: Vec<Vec<u8>>,
}

impl std::fmt::Debug for MemPkiStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemPkiStore")
            .field("own_cert", &format_args!("[{} bytes]", self.own_cert.len()))
            .field(
                "own_key",
                &format_args!("[{} bytes]", self.own_private_key.get().len()),
            )
            .field(
                "trusted_certs",
                &format_args!("[{} certs]", self.trusted_certs.len()),
            )
            .field(
                "trusted_crls",
                &format_args!("[{} crls]", self.trusted_crls.len()),
            )
            .field(
                "issuer_certs",
                &format_args!("[{} certs]", self.issuer_certs.len()),
            )
            .field(
                "issuer_crls",
                &format_args!("[{} crls]", self.issuer_crls.len()),
            )
            .finish()
    }
}

/// PKI store configuration for the OPC UA client.
///
/// It must at least contain a matching pair of own private key and certificate.
#[derive(Debug, Clone)]
pub enum PkiStore {
    Mem(MemPkiStore),
    Fs(PathBuf),
}

impl From<MemPkiStore> for PkiStore {
    fn from(store: MemPkiStore) -> Self {
        Self::Mem(store)
    }
}

impl From<PathBuf> for PkiStore {
    fn from(path: PathBuf) -> Self {
        Self::Fs(path)
    }
}

/// Determines how the client will validate the server certificate during the handshake.
#[derive(Debug, Clone, Default)]
pub enum CertValidationPolicy {
    /// The client will validate the server certificate against the PKI store.
    /// If the certificate is not trusted, or isn't issued by a trusted CA, or is revoked, the connection will be rejected.
    #[default]
    Validate,

    /// The client will accept any server certificate without validation.
    /// Note that certificate structure and signature will still be checked,
    /// but the certificate will not be validated against a PKI store.
    AcceptAll,
}

/// Security configuration for the client connection.
///
/// By default, the configuration doesn't provide any security.
/// Any other configuration requires the `crypto` feature to be enabled, otherwise it will panic at runtime.
#[derive(Debug, Clone, Default)]
pub struct Security {
    /// An explicit security mode to use for the connection.
    /// If not set, the security mode will be determined by the server's capabilities and the client's configuration.
    /// The preferred mode will be [ua::MessageSecurityMode::SignAndEncrypt](SignAndEncrypt),
    /// then [ua::MessageSecurityMode::Sign](Sign), then [ua::MessageSecurityMode::None](None).
    ///
    /// Note that secure connections require the `crypto` feature to be enabled,
    /// and the `pki_store` field set to a valid configuration.
    ///
    /// By default, no explicit mode is set.
    pub explicit_mode: Option<ua::MessageSecurityMode>,

    /// The Public Key Infracstructure (PKI) store configuration used to initialize the trust chain for certificate validation and revocation checking.
    ///
    /// For secure connections, the store must contain at least an owned certificate and private key.
    pub pki_store: Option<PkiStore>,
}

impl Security {
    /// Returns the explicit security mode to use for the connection.
    /// Forces to Some(ua::MessageSecurityMode::None) if the `crypto` feature is disabled or if the certificate, private key or PKI store are not provided.
    pub fn effective_explicit_mode(&self) -> Option<ua::MessageSecurityMode> {
        #[cfg(not(feature = "crypto"))]
        return Some(ua::MessageSecurityMode::None);

        #[cfg(feature = "crypto")]
        {
            if self.pki_store.is_some() {
                self.explicit_mode
            } else {
                Some(ua::MessageSecurityMode::None)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// The endpoint configuration for the OPC UA client.
    /// The URL scheme will determine the stack profile to use for the connection
    pub endpoint: Endpoint,

    /// The URI of the client application.
    pub application_uri: String,

    /// The security configuration for the connection.
    pub security: Security,

    /// The URI of the server application.
    /// This is used to filter the endpoints returned by the discovery server.
    /// (None by default)
    /// When discovery is set to `Discovery::None`, this field must be set.
    pub server_app_uri: Option<String>,

    /// The timeout configuration for the client.
    pub timeout: Timeout,

    /// The buffer configuration for the client.
    /// Only meaningful for TCP and WSS connections.
    pub buffer: Buffer,

    /// The session configuration for the client.
    /// If `None`, the client will not attempt to create a session automatically.
    /// The default is Some(Session::default())
    pub session: Option<Session>,

    /// A map containing external nodeset URIs and the corresponding decoding function
    /// This can be built by the user by using the `ua_nsc` crate in a build script to generate
    /// the necessary decoding functions for external nodeset.
    ///
    /// By default, this map is empty and the client only decodes the NS0 nodeset.
    pub external_ns: HashMap<String, ua_core::encoding::binary::DecodingFn>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            endpoint: Default::default(),
            application_uri: "urn:unconfigured-client".to_string(),
            security: Security::default(),
            server_app_uri: None,
            timeout: Timeout::default(),
            buffer: Buffer::default(),
            session: Some(Session::default()),
            external_ns: HashMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_max_chunks() {
        let tests = &[
            (1024, 256, 4),
            (1025, 256, 5),
            (1024, 512, 2),
            (1023, 512, 2),
            (1024, 1024, 1),
            (1024, 2048, 1),
        ];
        for &(msg_size, chunk_size, expected) in tests {
            assert_eq!(Buffer::chunk_count(msg_size, chunk_size), expected);
        }
    }
}
