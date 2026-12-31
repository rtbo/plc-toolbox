use std::sync::Arc;

use tokio::net;
use tokio::sync::RwLock;
use ua_core::{ns0, ua};
use ua_security::SecurityPolicy;

use crate::{Config, uasc_binary};

mod connection;
mod discovery;
mod requests;
mod session;

/// An OPC/UA client.
///
/// This client supports connecting to an OPC UA server over TCP using the binary protocol.
///
/// This client manages interior mutability and is cheap to clone, so no need to put it into an `Arc` manually.
/// It can be sent across threads or tasks safely and be used concurrently "as-is".
///
/// Operations return [`crate::Error`], which preserves transport and decoding failures as well
/// as status codes reported by the server.
#[derive(Debug, Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    /// Connect to an OPC UA server using the provided configuration.
    ///
    /// The transport stack is determined at runtime based on the configuration and the server's capabilities.
    ///
    /// This function will also open a session if requested by the configuration,
    /// and read the server's namespace array if external namespace decoding is configured.
    pub async fn connect(config: Config) -> Result<Self, crate::Error> {
        let config = Arc::new(config);
        if config.endpoint.url().is_empty() {
            return Err(crate::Error::InvalidConfig(
                "Endpoint URL is empty".to_string(),
            ));
        }
        if config.endpoint.scheme().is_none() {
            return Err(crate::Error::InvalidConfig(format!(
                "Endpoint URL scheme is missing: {}",
                config.endpoint.url()
            )));
        }

        let connector = Connector::new(config.clone())?;

        let timeout = config.timeout.connection;
        let connect_fut = connector.connect();
        let connect_res = if timeout != 0 {
            tokio::time::timeout(
                std::time::Duration::from_millis(timeout as u64),
                connect_fut,
            )
            .await
            .map_err(|_| crate::Error::Timeout)?
        } else {
            connect_fut.await
        };

        let client = connect_res?;

        if let Some(session) = &client.config().session {
            client.open_session(session).await?;
        }

        if !client.config().external_ns.is_empty() {
            let ns_array = client.read_ns_array().await?;
            match client.stack() {
                ClientStack::TcpUascBinary(stack) => stack.set_ns_array(ns_array).await,
            }
        }

        Ok(client)
    }

    /// Close the connection to the server.
    ///
    /// This will terminate the connection and release any associated resources.
    /// For transport stacks relying on UA Secure Conversation, this will send a CloseSecureChannelRequest to the server before closing the connection.
    pub async fn close(self) -> Result<(), crate::Error> {
        let _conn = self.close_inner().await?;
        Ok(())
    }

    pub fn config(&self) -> &Config {
        &*self.inner.config
    }

    /// Get the endpoint URL of the server this client is connected to.
    ///
    /// Can differ from the configured endpoint URL if the server redirected the client
    /// to a different endpoint during discovery.
    pub fn endpoint_url(&self) -> &str {
        &self.inner.endpoint_url
    }
}

impl Client {
    fn stack(&self) -> &ClientStack {
        &(*self.inner).stack
    }

    async fn read_ns_array(&self) -> Result<Vec<String>, crate::Error> {
        let req = ua::ReadRequest {
            request_header: self.auth_req_header().await?,
            nodes_to_read: vec![ua::ReadValueId {
                node_id: ns0::var::SERVER_NAMESPACE_ARRAY,
                attribute_id: ua::AttributeId::Value as _,
                ..Default::default()
            }],
            ..Default::default()
        };

        let resp = self.send_request(req).await?;
        let ns_array = match resp.results.into_iter().next() {
            Some(ua::DataValue {
                status_code,
                value: ua::Variant::String(ua::variant::Value::Array(ns_array)),
                ..
            }) => {
                status_code.check_good()?;
                ns_array
            }
            Some(_) => return Err(ua::StatusCode::BadNoMatch.into()),
            None => return Err(ua::StatusCode::BadNoData.into()),
        };

        Ok(ns_array)
    }
}

struct Connector {
    config: Arc<Config>,
    _pki_store: Option<ua_security::pki::Store>,
    ock: Option<ua_security::OwnCertKey>,
}

impl Connector {
    fn new(config: Arc<Config>) -> Result<Self, crate::Error> {
        let pki_store = create_pki_store(&config)?;
        let ock: Option<ua_security::OwnCertKey> = pki_store
            .as_ref()
            .map(|store| -> Result<ua_security::OwnCertKey, crate::Error> {
                let local_cert = store
                    .app_own_cert(&config.application_uri)
                    .ok_or(crate::Error::NoAppCertificate)?;
                store
                    .match_cert_key(local_cert)?
                    .ok_or(crate::Error::NoOwnCertKey)
            })
            .transpose()?;

        Ok(Self {
            config,
            _pki_store: pki_store,
            ock,
        })
    }
}

fn create_pki_store(config: &Config) -> Result<Option<ua_security::pki::Store>, crate::Error> {
    #[cfg(not(feature = "crypto"))]
    {
        if !config.security.pki_store.is_none() {
            return Err(crate::Error::InvalidConfig(
                "PKI store is not supported when the \"crypto\" feature is disabled".to_string(),
            ));
        }
        Ok(None)
    }
    #[cfg(feature = "crypto")]
    {
        use crate::config;

        let Some(store) = config.security.pki_store.as_ref() else {
            return Ok(None);
        };

        match store {
            config::PkiStore::Fs(root) => {
                let store = ua_security::pki::FsStore::new(root.clone())?;
                Ok(Some(ua_security::pki::Store::Fs(store)))
            }
            config::PkiStore::Mem(store) => {
                let own_cert = ua_security::Certificate::from_der(store.own_cert.clone())?;
                let own_private_key = (&store.own_private_key).try_into()?;

                let trusted_certs: Result<Vec<_>, _> = store
                    .trusted_certs
                    .iter()
                    .cloned()
                    .map(ua_security::Certificate::from_der)
                    .collect();
                let trusted_certs = trusted_certs?;

                let trusted_crls: Result<Vec<_>, _> = store
                    .trusted_crls
                    .iter()
                    .cloned()
                    .map(ua_security::RevocationList::from_der)
                    .collect();
                let trusted_crls = trusted_crls?;

                let issuer_certs: Result<Vec<_>, _> = store
                    .issuer_certs
                    .iter()
                    .cloned()
                    .map(ua_security::Certificate::from_der)
                    .collect();
                let issuer_certs = issuer_certs?;

                let issuer_crls: Result<Vec<_>, _> = store
                    .issuer_crls
                    .iter()
                    .cloned()
                    .map(ua_security::RevocationList::from_der)
                    .collect();
                let issuer_crls = issuer_crls?;

                let store = ua_security::pki::MemStore {
                    own_certs: vec![own_cert],
                    own_private_keys: vec![own_private_key],
                    trusted_certs,
                    trusted_crls,
                    issuer_certs,
                    issuer_crls,
                };
                Ok(Some(ua_security::pki::Store::Mem(store)))
            }
        }
    }
}

#[derive(Debug, Default)]
struct State {
    session: Option<session::State>,
}

#[derive(Debug)]
struct ClientInner {
    config: Arc<Config>,
    endpoint_url: String,
    state: RwLock<State>,
    stack: ClientStack,
}

#[derive(Debug)]
enum ClientStack {
    TcpUascBinary(uasc_binary::Client<net::tcp::OwnedWriteHalf, net::tcp::OwnedReadHalf>),
}

impl ClientStack {
    fn security_policy(&self) -> SecurityPolicy {
        match self {
            ClientStack::TcpUascBinary(inner) => inner.security_policy(),
        }
    }

    fn local_certificate(&self) -> Option<&ua_security::Certificate> {
        match self {
            ClientStack::TcpUascBinary(inner) => inner.local_certificate(),
        }
    }

    fn remote_certificate(&self) -> Option<&ua_security::Certificate> {
        match self {
            ClientStack::TcpUascBinary(inner) => inner.remote_certificate(),
        }
    }

    fn local_key(&self) -> Option<ua_security::PrivateKeyRef<'_>> {
        match self {
            ClientStack::TcpUascBinary(inner) => inner.local_key(),
        }
    }

    fn remote_key(&self) -> Option<ua_security::PublicKeyRef<'_>> {
        match self {
            ClientStack::TcpUascBinary(inner) => inner.remote_key(),
        }
    }
}
