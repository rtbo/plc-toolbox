use std::sync::Arc;

use tokio::net;
use tokio::sync::RwLock;
use ua_core::{ns0, ua};

use crate::{Config, config, uasc_binary};

mod connection;
mod discovery;
mod requests;

/// An OPC/UA client.
///
/// This client supports connecting to an OPC UA server over TCP using the binary protocol.
///
/// This client manages interior mutability and is cheap to clone, so no need to put it into an `Arc` manually.
/// It can be sent across threads or tasks safely and be used concurrently "as-is".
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
    pub async fn connect(config: Config) -> Result<Self, ua::StatusCode> {
        let config = Arc::new(config);

        let timeout = config.timeout.connection;

        let connect_fut = Self::connect_inner(config);

        let connect_res = if timeout != 0 {
            tokio::time::timeout(
                std::time::Duration::from_millis(timeout as u64),
                connect_fut,
            )
            .await
            .map_err(|_| ua::StatusCode::BadTimeout)?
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
    pub async fn close(self) -> Result<(), ua::StatusCode> {
        let _conn = self.close_inner().await?;
        Ok(())
    }

    pub fn config(&self) -> &Config {
        &*self.inner.config
    }
}

impl Client {
    fn stack(&self) -> &ClientStack {
        &(*self.inner).stack
    }

    async fn open_session(&self, session: &config::Session) -> Result<(), ua::StatusCode> {
        let config = self.config();
        let timeout = config.timeout.request;
        let application_uri = config.application_uri.clone();

        let req = ua::CreateSessionRequest {
            request_header: requests::req_header(timeout),
            session_name: session.name.as_ref().cloned().unwrap_or_default(),
            client_description: ua::ApplicationDescription {
                application_uri,
                application_type: ua::ApplicationType::Client,
                ..Default::default()
            },
            requested_session_timeout: session.timeout as f64,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;

        let auth_token = resp.authentication_token;

        let req = ua::ActivateSessionRequest {
            request_header: requests::auth_req_header(auth_token.clone(), timeout),
            ..Default::default()
        };
        let resp = self.send_request_inner(req).await?;

        let session = SessionState {
            auth_token,
            _timeout: session.timeout,
            _server_nonce: resp.server_nonce,
        };
        let mut state = self.inner.state.write().await;
        state.session = Some(session);
        Ok(())
    }

    async fn read_ns_array(&self) -> Result<Vec<String>, ua::StatusCode> {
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
            Some(_) => return Err(ua::StatusCode::BadNoMatch),
            None => return Err(ua::StatusCode::BadNoData),
        };

        Ok(ns_array)
    }
}

#[derive(Debug, Default)]
struct SessionState {
    auth_token: ua::NodeId,
    _timeout: u32,
    _server_nonce: Vec<u8>,
}

#[derive(Debug, Default)]
struct State {
    session: Option<SessionState>,
}

#[derive(Debug)]
struct ClientInner {
    config: Arc<Config>,
    state: RwLock<State>,
    stack: ClientStack,
}

#[derive(Debug)]
enum ClientStack {
    TcpUascBinary(uasc_binary::Client<net::tcp::OwnedWriteHalf, net::tcp::OwnedReadHalf>),
}
