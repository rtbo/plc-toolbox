use ua_core::encoding::binary::{self, Encode};
use ua_core::ua;

use super::connection::{PendingConnection, tcp_authority};
use crate::Config;

impl super::Connector {
    /// Discover the endpoints of the server through the given discovery URL.
    ///
    /// Returns the endpoint descriptions together with the client established during discovery.
    /// The client holds an open discovery secure channel:
    /// if the final endpoint matches it, the channel is kept,
    /// otherwise only the transport connection is reused.
    pub(crate) async fn discover_endpoints(
        &self,
        discovery_url: &str,
    ) -> Result<(Vec<ua::EndpointDescription>, PendingConnection), crate::Error> {
        let mut client = self
            .connect_inner_endpoint(discovery_endpoint(discovery_url), None)
            .await?;
        let servers = client
            .find_servers(
                discovery_url.to_string(),
                self.config
                    .server_app_uri
                    .as_ref()
                    .map(|uri| vec![uri.clone()]),
            )
            .await?;
        let server_url = find_server_url(&servers, &discovery_url, &self.config)
            .ok_or(ua::StatusCode::BadNoMatch)?;

        if server_url != discovery_url {
            let (_, cl) = tokio::join!(
                client.close(),
                self.connect_inner_endpoint(discovery_endpoint(server_url), None)
            );
            client = cl?;
        }
        let endpoints = client.get_endpoints(server_url.to_string()).await?;

        // Return the client with its discovery secure channel:
        // if the final endpoint matches it, the channel is kept,
        // otherwise only the transport connection is reused.
        Ok((endpoints, PendingConnection::Client(client)))
    }

    fn discovery_cache_file(discovery_url: &str) -> Option<std::path::PathBuf> {
        let mut path = dirs::cache_dir()?;
        path.push("ua-client");
        path.push("discovery");
        let hash = md5::compute(discovery_url);
        path.push(format!("{:x}.bin", hash));
        Some(path)
    }

    pub(crate) async fn discovery_cache_read(
        discovery_url: &str,
    ) -> Option<Vec<ua::EndpointDescription>> {
        let path = Self::discovery_cache_file(discovery_url)?;
        if !path.exists() {
            return None;
        }
        let data = tokio::fs::read(path).await.ok()?;
        let mut buf = binary::Buffer::from(data);
        let decode_ctx = Default::default();
        ua_core::encoding::binary::Decode::decode(&mut buf, &decode_ctx).ok()
    }

    pub(crate) async fn discovery_cache_write(
        discovery_url: &str,
        endpoints: &[ua::EndpointDescription],
    ) -> Result<(), std::io::Error> {
        let path = Self::discovery_cache_file(discovery_url).ok_or(std::io::ErrorKind::NotFound)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let buf = endpoints.to_buffer();
        tokio::fs::write(path, buf.readable()).await
    }
}

/// Build the endpoint description used to open a discovery secure channel.
///
/// Discovery is always performed without security:
/// security mode `None` and the `None` security policy.
fn discovery_endpoint(url: &str) -> ua::EndpointDescription {
    ua::EndpointDescription {
        endpoint_url: url.to_string(),
        security_mode: ua::MessageSecurityMode::None,
        security_policy_uri: ua_security::NONE_POLICY_URI.to_string(),
        ..Default::default()
    }
}

fn find_server_url<'a>(
    servers: &'a [ua::ApplicationDescription],
    endpoint_url: &'a str,
    config: &Config,
) -> Option<&'a str> {
    let mut compat = usize::MAX;
    for (i, server) in servers.iter().enumerate() {
        if let Some(server_app_uri) = &config.server_app_uri {
            if &server.application_uri != server_app_uri {
                continue;
            }
        }

        if server.application_type != ua::ApplicationType::Server {
            continue;
        }

        if compat == usize::MAX {
            compat = i;
        }

        for endpoint in &server.discovery_urls {
            if endpoint == endpoint_url {
                return Some(endpoint);
            }
        }
    }
    servers
        .get(compat)
        .and_then(|server| server.discovery_urls.get(0).map(|s| s.as_str()))
}
