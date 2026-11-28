use std::sync::Arc;

use tokio::net;
use tokio::sync::RwLock;
use ua_core::encoding::{self, BinaryEncodingId, DataTypeId, Response, binary};
use ua_core::{SecurityPolicyNone, ns0, ua};

use crate::{Config, config, uasc_binary};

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

    pub async fn find_servers(
        &self,
        endpoint_url: String,
    ) -> Result<Vec<ua::ApplicationDescription>, ua::StatusCode> {
        let req = ua::FindServersRequest {
            request_header: self.req_header(),
            endpoint_url,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;

        Ok(resp.servers)
    }

    pub async fn get_endpoints(
        &self,
        endpoint_url: String,
    ) -> Result<Vec<ua::EndpointDescription>, ua::StatusCode> {
        let req = ua::GetEndpointsRequest {
            request_header: self.req_header(),
            endpoint_url,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;
        Ok(resp.endpoints)
    }

    /// Get the server's namespace array.
    ///
    /// The namespace array is cached in the client and a deep copy is returned.
    /// If the cache is empty, it will be read from the server.
    ///
    /// Note: When the client is configured with external namespace decoding function (see [`Config::external_ns`](crate::Config::external_ns)),
    /// the namespace array is cached during the connection establishment.
    pub async fn server_namespace_array(&self) -> Result<Vec<String>, ua::StatusCode> {
        let ns_array = match self.stack() {
            ClientStack::TcpUascBinary(inner) => inner.get_ns_array().await?,
        };
        if !ns_array.is_empty() {
            return Ok(ns_array);
        }

        let ns_array = self.read_ns_array().await?;
        match self.stack() {
            ClientStack::TcpUascBinary(inner) => inner.set_ns_array(ns_array.clone()).await,
        }
        Ok(ns_array)
    }

    /// Read a single attribute from the server.
    ///
    /// Ok(ua::DataValue) is returned if the attribute was successfully read and the status code of the value is good.
    /// It means that the returned [ua::DataValue::status_code] field is always good.
    pub async fn read_attribute(
        &self,
        value_id: ua::ReadValueId,
    ) -> Result<ua::DataValue, ua::StatusCode> {
        let req = ua::ReadRequest {
            request_header: self.auth_req_header().await?,
            nodes_to_read: vec![value_id],
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;
        if let Some(value) = resp.results.into_iter().next() {
            value.status_code.check_good()?;
            Ok(value)
        } else {
            Err(ua::StatusCode::BadUnexpectedError)
        }
    }

    /// Read multiple attributes from the server.
    ///
    /// Returns a vector of [ua::DataValue] corresponding to the requested nodes.
    /// Each value's status code is checked to be good.
    pub async fn read_multiple_attributes(
        &self,
        value_ids: Vec<ua::ReadValueId>,
    ) -> Result<Vec<ua::DataValue>, ua::StatusCode> {
        let req = ua::ReadRequest {
            request_header: self.auth_req_header().await?,
            nodes_to_read: value_ids,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;
        for value in &resp.results {
            value.status_code.check_good()?;
        }
        Ok(resp.results)
    }

    /// Write a single attribute to the server.
    ///
    /// Ok(()) is returned if the attribute was successfully written.
    /// The status code of the write operation is checked to be good.
    pub async fn write_attribute(&self, value: ua::WriteValue) -> Result<(), ua::StatusCode> {
        let req = ua::WriteRequest {
            request_header: self.auth_req_header().await?,
            nodes_to_write: vec![value],
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;
        if let Some(result) = resp.results.into_iter().next() {
            result.check_good()?;
            Ok(())
        } else {
            Err(ua::StatusCode::BadUnexpectedError)
        }
    }

    /// Write multiple attributes to the server.
    ///
    /// Ok(()) is returned if all attributes were successfully written.
    /// Each write operation's status code is checked to be good.
    pub async fn write_multiple_attributes(
        &self,
        values: Vec<ua::WriteValue>,
    ) -> Result<(), ua::StatusCode> {
        let req = ua::WriteRequest {
            request_header: self.auth_req_header().await?,
            nodes_to_write: values,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;
        for result in &resp.results {
            result.check_good()?;
        }
        Ok(())
    }

    /// Browse the server's address space.
    ///
    /// This function allows the client to browse the nodes in the server's address space.
    /// The returned results contain references to the child nodes of the specified node.
    pub async fn browse(
        &self,
        node_id: ua::NodeId,
    ) -> Result<Vec<ua::ReferenceDescription>, ua::StatusCode> {
        let req = ua::BrowseRequest {
            request_header: self.auth_req_header().await?,
            nodes_to_browse: vec![ua::BrowseDescription {
                node_id,
                ..Default::default()
            }],
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;
        for result in &resp.results {
            result.status_code.check_good()?;
        }
        Ok(resp
            .results
            .into_iter()
            .flat_map(|r| r.references)
            .collect())
    }

    /// Send a generic request to the server and await the response.
    /// The request header is set automatically and does not need to be provided by the caller.
    ///
    /// The response's service result is automatically checked for non-bad status before returning.
    pub async fn send_request<R>(&self, request: R) -> Result<R::Response, ua::StatusCode>
    where
        R: encoding::Request + binary::Encode + BinaryEncodingId + DataTypeId,
        R::Response: binary::Decode + BinaryEncodingId,
    {
        let request = request.with_header(self.auth_req_header().await?);
        self.send_request_inner(request).await
    }
}

impl Client {
    fn stack(&self) -> &ClientStack {
        &(*self.inner).stack
    }

    async fn connect_inner(config: Config) -> Result<Self, ua::StatusCode> {
        let endpoint = match &config.discovery {
            config::Discovery::Cached => {
                let cached = Self::discovery_cache_read(&config.endpoint_url).await;
                let endpoints = match cached {
                    Some(endpoints) => endpoints,
                    None => {
                        let endpoints = Self::discover_endpoints(config.clone()).await?;
                        Self::discovery_cache_write(&config.endpoint_url, &endpoints)
                            .await
                            .map_err(|_| ua::StatusCode::BadUnexpectedError)?;
                        endpoints
                    }
                };
                Self::choose_endpoint(&config, endpoints)
            }
            config::Discovery::Always => {
                let endpoints = Self::discover_endpoints(config.clone()).await?;
                Self::choose_endpoint(&config, endpoints)
            }

            config::Discovery::None { server_certificate } => {
                let endpoint = ua::EndpointDescription {
                    endpoint_url: config.endpoint_url.clone(),
                    security_mode: config.security,
                    server: ua::ApplicationDescription {
                        application_uri: config
                            .server_app_uri
                            .clone()
                            .ok_or(ua::StatusCode::BadInvalidArgument)?,
                        ..Default::default()
                    },
                    server_certificate: server_certificate.clone(),
                    ..Default::default()
                };
                Some(endpoint)
            }
        };

        // TODO: handle the case where the cached endpoint is no longer valid
        Self::connect_inner_endpoint(config, endpoint.ok_or(ua::StatusCode::BadNoMatch)?, None)
            .await
    }

    fn choose_endpoint(
        config: &Config,
        endpoints: Vec<ua::EndpointDescription>,
    ) -> Option<ua::EndpointDescription> {
        let scheme = config
            .endpoint_url
            .find("://")
            .map(|i| &config.endpoint_url[..i])?;

        let endpoint = endpoints
            .into_iter()
            .find(|e| e.endpoint_url.starts_with(scheme) && e.security_mode == config.security);
        endpoint
    }

    pub(crate) async fn connect_inner_endpoint(
        config: Config,
        endpoint: ua::EndpointDescription,
        conn: Option<(String, StackConnection)>,
    ) -> Result<Self, ua::StatusCode> {

        if endpoint.security_mode != ua::MessageSecurityMode::None {
            return Err(ua::StatusCode::BadInvalidArgument);
        }
        let security_policy = SecurityPolicyNone;

        if !endpoint.endpoint_url.starts_with("opc.tcp://") {
            return Err(ua::StatusCode::BadInvalidArgument);
        }
        let stream = match conn {
            Some((url, StackConnection::TcpUascBinary(stream))) if url == endpoint.endpoint_url => {
                stream
            }
            _ => {
                let url = &endpoint.endpoint_url["opc.tcp://".len()..];
                tokio::net::TcpStream::connect(url)
                    .await
                    .map_err(|_| ua::StatusCode::BadConnectionRejected)?
            }
        };

        let (read_half, write_half) = stream.into_split();

        let stack = uasc_binary::Client::connect(config, security_policy, write_half, read_half)
            .await
            .map_err(|_| ua::StatusCode::BadConnectionRejected)?;

        Ok(Self {
            inner: Arc::new(ClientInner {
                config: stack.config(),
                state: RwLock::new(Default::default()),
                stack: ClientStack::TcpUascBinary(stack),
            }),
        })
    }

    /// Close the current conversation with the server and return the underlying connection.
    /// This can be used to open a different secure channel on the same connection.
    async fn close_inner(self) -> Result<StackConnection, ua::StatusCode> {
        match self.stack() {
            ClientStack::TcpUascBinary(inner) => {
                let (write_half, read_half) = inner.close().await?;
                let stream = write_half
                    .reunite(read_half)
                    .expect("Two TCP halves should be reunited");
                Ok(StackConnection::TcpUascBinary(stream))
            }
        }
    }

    async fn send_request_inner<R>(&self, request: R) -> Result<R::Response, ua::StatusCode>
    where
        R: encoding::Request + binary::Encode + BinaryEncodingId + DataTypeId,
        R::Response: binary::Decode + BinaryEncodingId,
    {
        let timeout = self.config().timeout.request;

        let request_fut = async {
            match self.stack() {
                ClientStack::TcpUascBinary(inner) => inner.send_request(request).await,
            }
        };

        let resp = if timeout != 0 {
            tokio::time::timeout(
                std::time::Duration::from_millis(timeout as u64),
                request_fut,
            )
            .await
            .map_err(|_| ua::StatusCode::BadTimeout)?
        } else {
            request_fut.await
        };

        if let Ok(resp) = &resp {
            resp.header().service_result.check_not_bad()?;
        }

        resp
    }

    async fn open_session(&self, session: &config::Session) -> Result<(), ua::StatusCode> {
        let timeout = self.config().timeout.request;

        let req = ua::CreateSessionRequest {
            request_header: req_header(timeout),
            session_name: session.name.as_ref().cloned().unwrap_or_default(),
            client_description: ua::ApplicationDescription {
                application_uri: session.application_uri.clone(),
                ..Default::default()
            },
            requested_session_timeout: session.timeout as f64,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;

        let auth_token = resp.authentication_token;

        let req = ua::ActivateSessionRequest {
            request_header: auth_req_header(auth_token.clone(), timeout),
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

    fn req_header(&self) -> ua::RequestHeader {
        let timeout = self.config().timeout.request;
        req_header(timeout)
    }

    /// Generate an authenticated request header for the current session.
    async fn auth_req_header(&self) -> Result<ua::RequestHeader, ua::StatusCode> {
        let state = self.inner.state.read().await;
        let Some(session) = state.session.as_ref() else {
            return Err(ua::StatusCode::BadSessionNotActivated);
        };

        let timeout = self.config().timeout.request;

        Ok(auth_req_header(session.auth_token.clone(), timeout))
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
pub(crate) enum StackConnection {
    TcpUascBinary(net::TcpStream),
}

#[derive(Debug)]
enum ClientStack {
    TcpUascBinary(
        uasc_binary::Client<SecurityPolicyNone, net::tcp::OwnedWriteHalf, net::tcp::OwnedReadHalf>,
    ),
}

pub(crate) fn req_header(timeout: u32) -> ua::RequestHeader {
    ua::RequestHeader {
        timestamp: ua::DateTime::now(),
        timeout_hint: timeout,
        ..Default::default()
    }
}

pub(crate) fn auth_req_header(auth: ua::NodeId, timeout: u32) -> ua::RequestHeader {
    ua::RequestHeader {
        timestamp: ua::DateTime::now(),
        timeout_hint: timeout,
        authentication_token: auth,
        ..Default::default()
    }
}
