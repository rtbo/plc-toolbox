use std::sync::Arc;

use tokio::sync::RwLock;
use ua_core::ua;

use super::{ClientInner, ClientStack};
use crate::{config, uasc_binary};

/// The intermediate state of the connection process,
/// carried from the discovery phase to the connection of the final endpoint.
///
/// The discovery secure channel can be reused if it matches the final endpoint.
#[derive(Debug)]
pub(crate) enum PendingConnection {
    Client(super::Client),
}

/// Returns the authority (host and port) of an `opc.tcp://` endpoint URL.
///
/// This is the part of the URL that is used to open the TCP connection,
/// so two endpoint URLs with the same authority target the same server.
pub(crate) fn tcp_authority(endpoint_url: &str) -> &str {
    endpoint_url
        .strip_prefix("opc.tcp://")
        .unwrap_or(endpoint_url)
}

/// Returns whether the secure channel of the given client matches the final endpoint,
/// so the client can be used as-is to communicate with that endpoint.
///
/// The channel matches when the endpoint URL, the security mode and the security
/// policy are the same as the ones the channel was opened with.
/// Discovery channels are always opened without security
/// (security mode `None` and the `None` security policy).
fn secure_channel_matches(client: &super::Client, endpoint: &ua::EndpointDescription) -> bool {
    if client.endpoint_url() != endpoint.endpoint_url
        || endpoint.security_mode != ua::MessageSecurityMode::None
    {
        return false;
    }
    let Ok(policy) = ua_security::SecurityPolicy::new(&endpoint.security_policy_uri) else {
        return false;
    };
    client.stack().security_policy() == policy
}

impl super::Connector {
    pub(super) async fn connect(&self) -> Result<super::Client, crate::Error> {
        let (endpoint, conn) = match &self.config.endpoint {
            config::Endpoint::CachedDiscovery { discovery_url } => {
                let cached = Self::discovery_cache_read(discovery_url).await;
                match cached {
                    Some(endpoints) => (self.choose_endpoint(endpoints), None),
                    None => {
                        let (endpoints, conn) = self.discover_endpoints(discovery_url).await?;
                        Self::discovery_cache_write(discovery_url, &endpoints).await?;
                        (self.choose_endpoint(endpoints), Some(conn))
                    }
                }
            }

            config::Endpoint::Discovery { discovery_url } => {
                let (endpoints, conn) = self.discover_endpoints(discovery_url).await?;
                (self.choose_endpoint(endpoints), Some(conn))
            }

            config::Endpoint::Explicit(endpoint) => {
                if let Some(explicit_mode) = self.config.security.explicit_mode {
                    if endpoint.security_mode != explicit_mode {
                        return Err(crate::Error::InvalidConfig(format!(
                            "Explicit security mode mismatch: endpoint has {:?}, but config has {:?}",
                            endpoint.security_mode, explicit_mode
                        )));
                    }
                }
                if let Some(server_app_uri) = &self.config.server_app_uri {
                    if endpoint.server.application_uri != *server_app_uri {
                        return Err(crate::Error::InvalidConfig(format!(
                            "Explicit server application URI mismatch: endpoint has {}, but config has {}",
                            endpoint.server.application_uri, server_app_uri
                        )));
                    }
                }
                (Some(endpoint.clone()), None)
            }
        };

        let endpoint = endpoint.ok_or_else(|| {
            crate::Error::InvalidConfig("No compatible endpoint found".to_string())
        })?;

        // TODO: handle the case where the cached endpoint is no longer valid
        self.connect_inner_endpoint(endpoint, conn).await
    }

    fn choose_endpoint(
        &self,
        endpoints: Vec<ua::EndpointDescription>,
    ) -> Option<ua::EndpointDescription> {
        let scheme = self.config.endpoint.scheme()?;

        let explicit_mode = self.config.security.effective_explicit_mode();

        let compatible_security_policies: &[&str] = self
            .ock
            .as_ref()
            .map_or(&[ua_security::NONE_POLICY_URI], |ock| {
                ock.compatible_policies()
            });

        let mut compatible_endpoints = endpoints
            .into_iter()
            .filter(|e| e.endpoint_url.starts_with(scheme))
            .filter(|e| explicit_mode.map_or(true, |mode| e.security_mode == mode))
            .filter(|e| compatible_security_policies.contains(&e.security_policy_uri.as_str()))
            .collect::<Vec<_>>();

        // Sort by security level, descending (more secure modes first)
        // If security_mode is open, advantage is given to SignAndEncrypt, then Sign
        compatible_endpoints.sort_by_key(|e| {
            std::cmp::Reverse(e.security_level as u32 * 10 + e.security_mode as u32)
        });

        compatible_endpoints.into_iter().next()
    }

    /// Connect to the given endpoint.
    ///
    /// If `conn` has a matching secure channel, the client is returned as-is.
    /// Otherwise, close it and establish a new transport connection.
    pub(super) async fn connect_inner_endpoint(
        &self,
        endpoint: ua::EndpointDescription,
        conn: Option<PendingConnection>,
    ) -> Result<super::Client, crate::Error> {
        let endpoint_url = endpoint.endpoint_url.clone();

        if !endpoint_url.starts_with("opc.tcp://") {
            return Err(crate::Error::InvalidConfig(format!(
                "Unsupported endpoint URL scheme: {}",
                endpoint.endpoint_url
            )));
        }
        match conn {
            Some(PendingConnection::Client(client))
                if secure_channel_matches(&client, &endpoint) =>
            {
                return Ok(client);
            }
            Some(PendingConnection::Client(client)) => client.close().await?,
            None => {}
        }

        let stream = tokio::net::TcpStream::connect(tcp_authority(&endpoint_url)).await?;

        let (read_half, write_half) = stream.into_split();

        let stack = uasc_binary::Client::connect(
            self.config.clone(),
            self.ock.as_ref().cloned(),
            write_half,
            read_half,
            endpoint,
        )
        .await?;

        let state = super::State { session: None };

        Ok(super::Client {
            inner: Arc::new(ClientInner {
                config: self.config.clone(),
                endpoint_url,
                state: RwLock::new(state),
                stack: ClientStack::TcpUascBinary(stack),
            }),
        })
    }
}

impl super::Client {
    /// Close the current conversation with the server and drop the connection.
    pub(super) async fn close_inner(self) -> Result<(), crate::Error> {
        match self.stack() {
            ClientStack::TcpUascBinary(inner) => {
                let _ = inner.close().await?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::net::TcpListener;
    use ua_core::encoding::Ns0BinaryEncodingId;
    use ua_core::encoding::binary::{Buffer, Encode};
    use ua_core::transport::{RecvChunk, SendChunk};
    use ua_core::uacp::{self, Msg};
    use ua_core::{ua, uasc};

    use super::super::Connector;
    use super::PendingConnection;

    async fn discovery_server(listener: TcpListener, expect_reconnect: bool) {
        let (stream, _) = listener.accept().await.unwrap();
        let (read, write) = stream.into_split();
        let mut recv = RecvChunk::new(read, 8192);
        let mut send = SendChunk::new(write, 8192);
        let mut buf = Buffer::with_size(8192);

        recv.recv_chunk(&mut buf).await.unwrap();
        assert!(buf.readable().starts_with(b"HELF"));
        buf.clear();
        uacp::Acknowledge {
            protocol_version: 0,
            receive_buffer_size: 8192,
            send_buffer_size: 8192,
            max_message_size: 0,
            max_chunk_count: 0,
        }
        .msg_encode(&mut buf);
        send.send_chunk(&buf).await.unwrap();

        buf.clear();
        recv.recv_chunk(&mut buf).await.unwrap();
        assert!(buf.readable().starts_with(b"OPNF"));
        buf.clear();
        let security_header = uasc::AsymmetricSecurityHeader {
            security_policy_uri: Some(ua_security::NONE_POLICY_URI.to_string()),
            ..Default::default()
        };
        let response = ua::OpenSecureChannelResponse {
            security_token: ua::ChannelSecurityToken {
                channel_id: 1,
                token_id: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let node_id = ua::OpenSecureChannelResponse::BINARY_ENCODING_NODE_ID;
        uasc::Header {
            msg_type: uasc::MsgType::Open,
            is_final: uasc::IsFinal::Final,
            msg_size: uasc::Header::LEN
                + security_header.encoded_len()
                + uasc::SequenceHeader::LEN
                + node_id.encoded_len()
                + response.encoded_len(),
            secure_channel_id: 1,
        }
        .encode(&mut buf);
        security_header.encode(&mut buf);
        uasc::SequenceHeader {
            sequence_number: 1,
            request_id: 1,
        }
        .encode(&mut buf);
        node_id.encode(&mut buf);
        response.encode(&mut buf);
        send.send_chunk(&buf).await.unwrap();

        buf.clear();
        recv.recv_chunk(&mut buf).await.unwrap();
        assert!(buf.readable().starts_with(b"CLOF"));
        drop(recv);
        drop(send);

        if expect_reconnect {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, _write) = stream.into_split();
            let mut recv = RecvChunk::new(read, 8192);
            buf.clear();
            recv.recv_chunk(&mut buf).await.unwrap();
            assert!(buf.readable().starts_with(b"HELF"));
        }
    }

    async fn check_discovery_handoff(expect_reconnect: bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("opc.tcp://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(discovery_server(listener, expect_reconnect));
            let connector = Connector::new(Arc::new(crate::Config::default())).unwrap();
            let endpoint = ua::EndpointDescription {
                endpoint_url: url,
                security_mode: ua::MessageSecurityMode::None,
                security_policy_uri: ua_security::NONE_POLICY_URI.to_string(),
                ..Default::default()
            };
            let client = connector
                .connect_inner_endpoint(endpoint.clone(), None)
                .await
                .unwrap();
            let inner = client.inner.clone();
            let mut final_endpoint = endpoint;
            if expect_reconnect {
                final_endpoint.security_mode = ua::MessageSecurityMode::SignAndEncrypt;
            }
            let result = connector
                .connect_inner_endpoint(final_endpoint, Some(PendingConnection::Client(client)))
                .await;

            if expect_reconnect {
                // The test server closes the new connection after receiving its Hello.
                assert!(matches!(result, Err(crate::Error::Receive(_))));
            } else {
                let client = result.unwrap();
                assert!(Arc::ptr_eq(&inner, &client.inner));
                client.close().await.unwrap();
            }
            server.await.unwrap();
        })
        .await
        .expect("discovery handoff timed out");
    }

    #[tokio::test]
    async fn matching_discovery_channel_is_reused() {
        check_discovery_handoff(false).await;
    }

    #[tokio::test]
    async fn different_discovery_channel_opens_new_connection() {
        check_discovery_handoff(true).await;
    }
}
