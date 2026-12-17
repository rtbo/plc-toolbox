use std::sync::Arc;

use tokio::net;
use tokio::sync::RwLock;
use ua_core::ua;

use super::{Client, ClientInner, ClientStack};
use crate::{Config, config, uasc_binary};

#[derive(Debug)]
pub(crate) enum StackConnection {
    TcpUascBinary(net::TcpStream),
}

impl Client {
    pub(super) async fn connect_inner(config: Arc<Config>) -> Result<Self, ua::StatusCode> {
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
                    security_mode: config
                        .security
                        .explicit_mode
                        .expect("Explicit security mode must be set when discovery is disabled"),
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

        let explicit_mode = config.security.effective_explicit_mode();

        #[cfg(feature = "crypto")]
        let compatible_security_policies =
            ua_crypto::x509::certificate_pubkeyinfo(&config.security.certificate)
                .map(|pubkeyinfo| pubkeyinfo.compatible_policies())
                .unwrap_or(&[]);

        let compatible_endpoints = endpoints
            .into_iter()
            .filter(|e| e.endpoint_url.starts_with(scheme))
            .filter(|e| explicit_mode.map_or(true, |mode| e.security_mode == mode));

        #[cfg(feature = "crypto")]
        let compatible_endpoints = compatible_endpoints.filter(|e| {
            e.security_mode == ua::MessageSecurityMode::None
                || compatible_security_policies.contains(&e.security_policy_uri.as_str())
        });

        let mut compatible_endpoints = compatible_endpoints.collect::<Vec<_>>();

        // sort by security level, descending (more secure modes first), with advantage to SignAndEncrypt, then Sign
        compatible_endpoints.sort_by_key(|e| {
            std::cmp::Reverse(e.security_level as u32 * 10 + e.security_mode as u32)
        });

        compatible_endpoints.into_iter().next()
    }

    pub(super) async fn connect_inner_endpoint(
        config: Arc<Config>,
        endpoint: ua::EndpointDescription,
        conn: Option<(String, StackConnection)>,
    ) -> Result<Self, ua::StatusCode> {
        #[cfg(feature = "crypto")]
        let (local_certificate, priv_key) = (
            config.security.certificate.clone(),
            config.security.private_key.as_slice(),
        );
        #[cfg(not(feature = "crypto"))]
        let (local_certificate, priv_key) = (Vec::new(), &[]);

        let security_policy = ua_core::SecurityPolicy::new(
            &endpoint.security_policy_uri,
            endpoint.server_certificate.clone(),
            local_certificate,
            priv_key,
        )?;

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

        let stack = uasc_binary::Client::connect(
            config.clone(),
            write_half,
            read_half,
            security_policy,
            endpoint.security_mode,
        )
        .await?;

        Ok(Self {
            inner: Arc::new(ClientInner {
                config,
                state: RwLock::new(Default::default()),
                stack: ClientStack::TcpUascBinary(stack),
            }),
        })
    }

    /// Close the current conversation with the server and return the underlying connection.
    /// This can be used to open a different secure channel on the same connection.
    pub(super) async fn close_inner(self) -> Result<StackConnection, ua::StatusCode> {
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
