use ua_core::ua;
use ua_security::cert::CertificateParts;

use super::requests;
use crate::config;

#[derive(Debug, Default)]
pub struct State {
    pub auth_token: ua::NodeId,
    _timeout: u32,
    _server_nonce: Vec<u8>,
}

impl super::Client {
    pub(super) async fn open_session(&self, session: &config::Session) -> Result<(), crate::Error> {
        let config = self.config();
        let timeout = config.timeout.request;
        let application_uri = config.application_uri.clone();
        let client_nonce = self.stack().security_policy().secure_channel_nonce();

        let req = ua::CreateSessionRequest {
            request_header: requests::req_header(timeout),
            session_name: session.name.as_ref().cloned().unwrap_or_default(),
            client_description: ua::ApplicationDescription {
                application_uri,
                application_type: ua::ApplicationType::Client,
                ..Default::default()
            },
            client_nonce: client_nonce.clone(),
            client_certificate: self
                .stack()
                .local_certificate()
                .map(|cert| cert.as_der().to_vec())
                .unwrap_or_default(),
            requested_session_timeout: session.timeout as f64,
            ..Default::default()
        };

        let resp = self.send_request_inner(req).await?;

        if !self.stack().security_policy().is_none() {
            self.validate_server_signature(&resp.server_signature, &client_nonce)?;
        }

        let client_signature = if self.stack().security_policy().is_none() {
            Default::default()
        } else {
            self.sign_server_data(&resp.server_nonce)
        };

        let auth_token = resp.authentication_token;

        let req = ua::ActivateSessionRequest {
            request_header: requests::auth_req_header(auth_token.clone(), timeout),
            client_signature,
            ..Default::default()
        };
        let resp = self.send_request_inner(req).await?;

        let session_state = State {
            auth_token,
            _timeout: session.timeout,
            _server_nonce: resp.server_nonce,
        };
        let mut client_state = self.inner.state.write().await;
        client_state.session = Some(session_state);
        Ok(())
    }

    fn validate_server_signature(
        &self,
        signature: &ua::SignatureData,
        client_nonce: &[u8],
    ) -> Result<(), crate::Error> {
        let security_policy = self.stack().security_policy();
        let client_certificate = self
            .stack()
            .local_certificate()
            .expect("local certificate should be present");
        let remote_key = self
            .stack()
            .remote_key()
            .expect("remote key should be present");
        let signature_valid = security_policy.validate_session_data_signature(
            remote_key,
            signature,
            &[client_certificate.as_der(), client_nonce],
        )?;
        if !signature_valid {
            Err(crate::Error::ServerSignatureInvalid)
        } else {
            Ok(())
        }
    }

    fn sign_server_data(&self, server_nonce: &[u8]) -> ua::SignatureData {
        let security_policy = self.stack().security_policy();
        let server_certificate = self
            .stack()
            .remote_certificate()
            .expect("remote certificate should be present");
        let local_key = self
            .stack()
            .local_key()
            .expect("local key should be present");
        security_policy.sign_session_data(local_key, &[server_certificate.as_der(), server_nonce])
    }
}
