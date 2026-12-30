use std::sync::Arc;

use tokio::net;
use tokio::sync::RwLock;
use ua_core::ua;

use super::{ClientInner, ClientStack};
use crate::{config, uasc_binary};

#[derive(Debug)]
pub(crate) enum StackConnection {
    TcpUascBinary(net::TcpStream),
}

impl super::Connector {
    pub(super) async fn connect(&self) -> Result<super::Client, crate::Error> {
        let endpoint = match &self.config.endpoint {
            config::Endpoint::CachedDiscovery { discovery_url } => {
                let cached = Self::discovery_cache_read(discovery_url).await;
                let endpoints = match cached {
                    Some(endpoints) => endpoints,
                    None => {
                        let endpoints = self.discover_endpoints(discovery_url).await?;
                        Self::discovery_cache_write(discovery_url, &endpoints).await?;
                        endpoints
                    }
                };
                self.choose_endpoint(endpoints)
            }

            config::Endpoint::Discovery { discovery_url } => {
                let endpoints = self.discover_endpoints(discovery_url).await?;
                self.choose_endpoint(endpoints)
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
                Some(endpoint.clone())
            }
        };

        let endpoint = endpoint.ok_or_else(|| {
            crate::Error::InvalidConfig("No compatible endpoint found".to_string())
        })?;

        // TODO: handle the case where the cached endpoint is no longer valid
        self.connect_inner_endpoint(endpoint, None).await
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

    pub(super) async fn connect_inner_endpoint(
        &self,
        endpoint: ua::EndpointDescription,
        conn: Option<(String, StackConnection)>,
    ) -> Result<super::Client, crate::Error> {
        if !endpoint.endpoint_url.starts_with("opc.tcp://") {
            return Err(crate::Error::InvalidConfig(format!(
                "Unsupported endpoint URL scheme: {}",
                endpoint.endpoint_url
            )));
        }
        let stream = match conn {
            Some((url, StackConnection::TcpUascBinary(stream))) if url == endpoint.endpoint_url => {
                stream
            }
            _ => {
                let url = &endpoint.endpoint_url["opc.tcp://".len()..];
                tokio::net::TcpStream::connect(url).await?
            }
        };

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
                state: RwLock::new(state),
                stack: ClientStack::TcpUascBinary(stack),
            }),
        })
    }
}

impl super::Client {
    /// Close the current conversation with the server and return the underlying connection.
    /// This can be used to open a different secure channel on the same connection.
    pub(super) async fn close_inner(self) -> Result<StackConnection, crate::Error> {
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
}
