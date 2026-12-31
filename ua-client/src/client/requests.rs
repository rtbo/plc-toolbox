use ua_core::encoding::{self, BinaryEncodingId, Response, binary};
use ua_core::ua;

use super::{Client, ClientStack};

impl Client {
    pub async fn find_servers(
        &self,
        endpoint_url: String,
        server_uris: Option<Vec<String>>,
    ) -> Result<Vec<ua::ApplicationDescription>, crate::Error> {
        let req = ua::FindServersRequest {
            request_header: self.req_header(),
            endpoint_url,
            server_uris: server_uris.unwrap_or_default(),
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;

        Ok(resp.servers)
    }

    pub async fn get_endpoints(
        &self,
        endpoint_url: String,
    ) -> Result<Vec<ua::EndpointDescription>, crate::Error> {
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
    pub async fn server_namespace_array(&self) -> Result<Vec<String>, crate::Error> {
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
    ) -> Result<ua::DataValue, crate::Error> {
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
            Err(ua::StatusCode::BadUnexpectedError.into())
        }
    }

    /// Read multiple attributes from the server.
    ///
    /// Returns a vector of [ua::DataValue] corresponding to the requested nodes.
    /// Each value's status code is checked to be good.
    pub async fn read_multiple_attributes(
        &self,
        value_ids: Vec<ua::ReadValueId>,
    ) -> Result<Vec<ua::DataValue>, crate::Error> {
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
    pub async fn write_attribute(&self, value: ua::WriteValue) -> Result<(), crate::Error> {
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
            Err(ua::StatusCode::BadUnexpectedError.into())
        }
    }

    /// Write multiple attributes to the server.
    ///
    /// Ok(()) is returned if all attributes were successfully written.
    /// Each write operation's status code is checked to be good.
    pub async fn write_multiple_attributes(
        &self,
        values: Vec<ua::WriteValue>,
    ) -> Result<(), crate::Error> {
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
    ) -> Result<Vec<ua::ReferenceDescription>, crate::Error> {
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
    pub async fn send_request<R>(&self, request: R) -> Result<R::Response, crate::Error>
    where
        R: encoding::Request + binary::Encode + BinaryEncodingId + encoding::DataTypeId,
        R::Response: binary::Decode + BinaryEncodingId,
    {
        let request = request.with_header(self.auth_req_header().await?);
        self.send_request_inner(request).await
    }
}

impl Client {
    pub(super) async fn send_request_inner<R>(
        &self,
        request: R,
    ) -> Result<R::Response, crate::Error>
    where
        R: encoding::Request + binary::Encode + BinaryEncodingId + encoding::DataTypeId,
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
            .map_err(|_| crate::Error::Timeout)?
        } else {
            request_fut.await
        };

        if let Ok(resp) = &resp {
            resp.header().service_result.check_not_bad()?;
        }

        resp
    }

    pub(super) fn req_header(&self) -> ua::RequestHeader {
        let timeout = self.config().timeout.request;
        req_header(timeout)
    }

    /// Generate an authenticated request header for the current session.
    pub(super) async fn auth_req_header(&self) -> Result<ua::RequestHeader, crate::Error> {
        let state = self.inner.state.read().await;
        let Some(session) = state.session.as_ref() else {
            return Err(ua::StatusCode::BadSessionNotActivated.into());
        };

        let timeout = self.config().timeout.request;

        Ok(auth_req_header(session.auth_token.clone(), timeout))
    }
}

pub(super) fn req_header(timeout: u32) -> ua::RequestHeader {
    ua::RequestHeader {
        timestamp: ua::DateTime::now(),
        timeout_hint: timeout,
        ..Default::default()
    }
}

pub(super) fn auth_req_header(auth: ua::NodeId, timeout: u32) -> ua::RequestHeader {
    ua::RequestHeader {
        timestamp: ua::DateTime::now(),
        timeout_hint: timeout,
        authentication_token: auth,
        ..Default::default()
    }
}
