use std::sync::Arc;

use ua_core::encoding::binary::{self, Encode};
use ua_core::ua;

use crate::{Client, Config};

impl Client {
    pub(crate) async fn discover_endpoints(
        config: Arc<Config>,
    ) -> Result<Vec<ua::EndpointDescription>, ua::StatusCode> {
        let endpoint_url = config.endpoint_url.clone();
        let endpoint = ua::EndpointDescription {
            endpoint_url: endpoint_url.clone(),
            security_mode: ua::MessageSecurityMode::None,
            ..Default::default()
        };
        let mut client = Self::connect_inner_endpoint(config.clone(), endpoint, None).await?;
        let servers = client.find_servers(endpoint_url.clone()).await?;
        let server_url =
            find_server_url(&servers, &endpoint_url, &config).ok_or(ua::StatusCode::BadNoMatch)?;

        if server_url != endpoint_url {
            let endpoint = ua::EndpointDescription {
                endpoint_url: server_url.to_string(),
                security_mode: ua::MessageSecurityMode::None,
                ..Default::default()
            };
            let (_, cl) = tokio::join!(
                client.close(),
                Self::connect_inner_endpoint(config.clone(), endpoint, None)
            );
            client = cl?;
        }
        client.get_endpoints(server_url.to_string()).await
    }

    fn discovery_cache_file(endpoint_url: &str) -> Option<std::path::PathBuf> {
        let mut path = dirs::cache_dir()?;
        path.push("ua-client");
        path.push("discovery");
        let hash = md5::compute(endpoint_url);
        path.push(format!("{:x}.bin", hash));
        Some(path)
    }

    pub(crate) async fn discovery_cache_read(
        endpoint_url: &str,
    ) -> Option<Vec<ua::EndpointDescription>> {
        let path = Self::discovery_cache_file(endpoint_url)?;
        if !path.exists() {
            return None;
        }
        let data = tokio::fs::read(path).await.ok()?;
        let buf = binary::Bytes::from(data);
        let mut buf = binary::BytesMut::from(buf);
        let decode_ctx = Default::default();
        ua_core::encoding::binary::Decode::decode(&mut buf, &decode_ctx).ok()
    }

    pub(crate) async fn discovery_cache_write(
        endpoint_url: &str,
        endpoints: &[ua::EndpointDescription],
    ) -> Result<(), std::io::Error> {
        let path = Self::discovery_cache_file(endpoint_url).ok_or(std::io::ErrorKind::NotFound)?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut buf = ua_core::encoding::binary::BytesMut::new();
        endpoints.encode(&mut buf);
        tokio::fs::write(path, buf.freeze()).await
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
