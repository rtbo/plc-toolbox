use std::sync::Arc;

use ua_core::encoding::Ns0BinaryEncodingId;
use ua_core::encoding::binary::{self, Decode, Encode};
use ua_core::transport::{self, RecvChunk, SendChunk};
use ua_core::{BufferPool, ua, uasc};
use ua_security::SecurityPolicy;
use ua_security::pki::CertificateParts;

#[derive(Debug, Clone)]
pub(crate) struct AsymContext {
    pub(crate) local_certificate: ua_security::Certificate,
    pub(crate) remote_certificate: ua_security::Certificate,

    pub(crate) local_key: ua_security::PrivateKey,
    pub(crate) remote_key: ua_security::PublicKey,
}

impl AsymContext {
    fn local_key(&self) -> ua_security::PrivateKeyRef<'_> {
        self.local_key.as_ref()
    }

    fn remote_key(&self) -> ua_security::PublicKeyRef<'_> {
        self.remote_key.as_ref()
    }
}

pub async fn open<S, R>(
    send: SendChunk<S>,
    recv: RecvChunk<R>,
    send_pool: Arc<BufferPool>,
    recv_pool: Arc<BufferPool>,
    security_policy: SecurityPolicy,
    security_mode: ua::MessageSecurityMode,
    asym_context: Arc<Option<AsymContext>>,
    request_id: u32,
) -> Result<(SendHalf<S>, RecvHalf<R>), crate::Error>
where
    S: transport::SendData + Send,
    R: transport::RecvData + Send,
{
    assert!(matches!(
        security_mode,
        ua::MessageSecurityMode::None
            | ua::MessageSecurityMode::Sign
            | ua::MessageSecurityMode::SignAndEncrypt
    ));
    assert!(security_mode == ua::MessageSecurityMode::None || asym_context.is_some());

    let mut send_half = SendHalf::new(
        send,
        send_pool,
        security_policy.clone(),
        security_mode,
        asym_context.clone(),
    );
    let mut recv_half = RecvHalf::new(
        recv,
        recv_pool.clone(),
        security_policy.clone(),
        security_mode,
        asym_context,
    );

    let req = ua::OpenSecureChannelRequest {
        request_header: ua::RequestHeader {
            timestamp: ua::DateTime::now(),
            ..Default::default()
        },
        client_protocol_version: 0,
        security_mode,
        request_type: ua::SecurityTokenRequestType::Issue,
        client_nonce: security_policy.secure_channel_nonce(),
        requested_lifetime: 60000,
    };

    send_half.send_open(&req, request_id).await?;

    let rsp = recv_pool
        .with_buffer(async |recv_buf| recv_half.recv_open(recv_buf, request_id).await)
        .await?;

    if rsp.server_protocol_version != 0 {
        return Err(ua::StatusCode::BadProtocolVersionUnsupported.into());
    }

    let send_sym_keys = security_policy.sym_keys(&rsp.server_nonce, &req.client_nonce);
    let recv_sym_keys = security_policy.sym_keys(&req.client_nonce, &rsp.server_nonce);

    send_half.sym_keys = send_sym_keys;
    send_half.channel_id = rsp.security_token.channel_id;
    send_half.token_id = rsp.security_token.token_id;
    recv_half.sym_keys = recv_sym_keys;
    recv_half.channel_id = rsp.security_token.channel_id;
    recv_half.token_id = rsp.security_token.token_id;

    Ok((send_half, recv_half))
}

#[derive(Debug)]
pub struct SendHalf<S> {
    send: SendChunk<S>,
    pool: Arc<BufferPool>,
    security_policy: SecurityPolicy,
    security_mode: ua::MessageSecurityMode,
    asym_context: Arc<Option<AsymContext>>,
    sym_keys: ua_security::SymKeys,
    channel_id: u32,
    token_id: u32,
    sequence_number: u32,
}

impl<S> SendHalf<S>
where
    S: transport::SendData + Send,
{
    pub(super) fn new(
        send: SendChunk<S>,
        pool: Arc<BufferPool>,
        security_policy: SecurityPolicy,
        security_mode: ua::MessageSecurityMode,
        asym_context: Arc<Option<AsymContext>>,
    ) -> Self {
        Self {
            send,
            pool,
            security_policy,
            security_mode,
            asym_context,
            sym_keys: Default::default(),
            channel_id: 0,
            token_id: 0,
            sequence_number: 0,
        }
    }

    async fn send_open(
        &mut self,
        msg: &ua::OpenSecureChannelRequest,
        request_id: u32,
    ) -> Result<(), crate::Error> {
        let encoding_node_id = ua::OpenSecureChannelRequest::BINARY_ENCODING_NODE_ID;
        let body_len = encoding_node_id.encoded_len() + msg.encoded_len();

        let security_header = uasc::AsymmetricSecurityHeader {
            security_policy_uri: Some(self.security_policy.uri().to_string()),
            sender_certificate: self
                .asym_context
                .as_ref()
                .as_ref()
                .map(|ctx| ctx.local_certificate.as_der().to_vec()),
            receiver_certificate_thumbprint: self
                .asym_context
                .as_ref()
                .as_ref()
                .map(|ctx| ctx.remote_certificate.thumbprint().to_vec()),
        };

        let msg_len = uasc::Header::LEN
            + security_header.encoded_len()
            + match self.security_mode {
                ua::MessageSecurityMode::None => uasc::SequenceHeader::LEN + body_len,
                ua::MessageSecurityMode::Sign => {
                    let asym_context = self.asym_context.as_ref().as_ref().unwrap();
                    uasc::SequenceHeader::LEN
                        + body_len
                        + self
                            .security_policy
                            .asym_signature_len(asym_context.local_key())
                            as u32
                }
                ua::MessageSecurityMode::SignAndEncrypt => {
                    let asym_context = self.asym_context.as_ref().as_ref().unwrap();
                    self.security_policy.asym_padded_signed_encrypted_len(
                        asym_context.local_key(),
                        asym_context.remote_key(),
                        (uasc::SequenceHeader::LEN + body_len) as usize,
                    ) as u32
                }
                _ => unreachable!(),
            };

        let header = uasc::Header {
            msg_type: uasc::MsgType::Open,
            is_final: uasc::IsFinal::Final,
            msg_size: msg_len,
            secure_channel_id: self.channel_id,
        };

        let seq_header = uasc::SequenceHeader {
            sequence_number: self.sequence_number,
            request_id,
        };

        self.pool
            .with_buffer(async |buf| {
                header.encode(buf);
                security_header.encode(buf);

                let encrypt_start = buf.write_head();

                seq_header.encode(buf);
                encoding_node_id.encode(buf);
                msg.encode(buf);

                match self.security_mode {
                    ua::MessageSecurityMode::None => {}
                    ua::MessageSecurityMode::Sign => {
                        let asym_context = self.asym_context.as_ref().as_ref().unwrap();
                        self.security_policy
                            .asym_sign(asym_context.local_key(), buf);
                    }
                    ua::MessageSecurityMode::SignAndEncrypt => {
                        let mut cipher_buf = self.pool.acquire().await;
                        let asym_context = self.asym_context.as_ref().as_ref().unwrap();
                        self.security_policy.asym_pad_sign_encrypt(
                            asym_context.local_key(),
                            asym_context.remote_key(),
                            buf,
                            &mut cipher_buf,
                            encrypt_start,
                        );
                        std::mem::swap(buf, &mut cipher_buf);
                        self.pool.release(cipher_buf).await;
                    }
                    _ => unreachable!(),
                }
                self.send.send_chunk(buf).await
            })
            .await?;

        self.sequence_number += 1;

        Ok(())
    }

    pub async fn send_close(
        &mut self,
        request_id: u32,
        msg: ua::CloseSecureChannelRequest,
    ) -> Result<(), crate::Error> {
        let encoding_node_id = ua::CloseSecureChannelRequest::BINARY_ENCODING_NODE_ID;
        let body_len = encoding_node_id.encoded_len() + msg.encoded_len();

        self.send_msg_chunk(
            uasc::MsgType::Close,
            uasc::IsFinal::Final,
            request_id,
            body_len,
            |buf| {
                encoding_node_id.encode(buf);
                msg.encode(buf);
            },
        )
        .await?;

        self.token_id = 0;
        self.sequence_number = 0;
        self.channel_id = 0;

        Ok(())
    }

    pub async fn send_msg<F>(
        &mut self,
        request_id: u32,
        body_len: u32,
        encode_fn: F,
    ) -> Result<(), crate::Error>
    where
        F: FnOnce(&mut binary::Buffer),
    {
        let max_send_len = self.send.remote_buffer_size();
        let plain_headers_len = (uasc::Header::LEN + uasc::SymmetricSecurityHeader::LEN) as usize;
        let cipher_headers_len = uasc::SequenceHeader::LEN as usize;

        let max_body_len = match self.security_mode {
            ua::MessageSecurityMode::None => max_send_len - plain_headers_len - cipher_headers_len,
            ua::MessageSecurityMode::Sign => {
                max_send_len
                    - plain_headers_len
                    - cipher_headers_len
                    - self.security_policy.sym_signature_len()
            }
            ua::MessageSecurityMode::SignAndEncrypt => self
                .security_policy
                .sym_signencrypt_max_body_len(max_send_len, plain_headers_len, cipher_headers_len),
            _ => unreachable!(),
        };

        if body_len as usize <= max_body_len {
            // Single chunk message
            self.send_msg_chunk(
                uasc::MsgType::Msg,
                uasc::IsFinal::Final,
                request_id,
                body_len,
                encode_fn,
            )
            .await?;
        } else {
            // Message chunking logic
            let body_len = body_len as usize;
            let mut msg_buf = binary::Buffer::with_size(body_len);
            encode_fn(&mut msg_buf);

            let mut offset = 0;
            while offset < msg_buf.len() {
                let chunk_size = max_body_len.min(msg_buf.len() - offset);

                let is_final = if offset + chunk_size == msg_buf.len() {
                    uasc::IsFinal::Final
                } else {
                    uasc::IsFinal::Continue
                };

                self.send_msg_chunk(
                    uasc::MsgType::Msg,
                    is_final,
                    request_id,
                    chunk_size as u32,
                    |buf| msg_buf.transfer_bytes_to(buf, chunk_size),
                )
                .await?;

                offset += chunk_size;
            }
        }

        Ok(())
    }

    async fn send_msg_chunk<F>(
        &mut self,
        msg_type: uasc::MsgType,
        is_final: uasc::IsFinal,
        request_id: u32,
        body_len: u32,
        encode_fn: F,
    ) -> Result<(), crate::Error>
    where
        F: FnOnce(&mut binary::Buffer),
    {
        let msg_len = uasc::Header::LEN
            + uasc::SymmetricSecurityHeader::LEN
            + match self.security_mode {
                ua::MessageSecurityMode::None => uasc::SequenceHeader::LEN + body_len,
                ua::MessageSecurityMode::Sign => {
                    uasc::SequenceHeader::LEN
                        + body_len
                        + self.security_policy.sym_signature_len() as u32
                }
                ua::MessageSecurityMode::SignAndEncrypt => {
                    self.security_policy.sym_padded_signed_encrypted_len(
                        (uasc::SequenceHeader::LEN + body_len) as usize,
                    ) as u32
                }
                _ => unreachable!(),
            };

        let header = uasc::Header {
            msg_type,
            is_final,
            msg_size: msg_len,
            secure_channel_id: self.channel_id,
        };

        let security_header = uasc::SymmetricSecurityHeader {
            token_id: self.token_id,
        };

        let seq_header = uasc::SequenceHeader {
            sequence_number: self.sequence_number,
            request_id,
        };

        self.pool
            .with_buffer(async |buf| {
                header.encode(buf);
                security_header.encode(buf);

                let encrypt_start = buf.write_head();

                seq_header.encode(buf);
                encode_fn(buf);

                match self.security_mode {
                    ua::MessageSecurityMode::None => {}
                    ua::MessageSecurityMode::Sign => {
                        self.security_policy.sym_sign(&self.sym_keys, buf);
                    }
                    ua::MessageSecurityMode::SignAndEncrypt => {
                        self.security_policy.sym_pad_sign_encrypt(
                            &self.sym_keys,
                            buf,
                            encrypt_start,
                        );
                    }
                    _ => unreachable!(),
                }

                self.send.send_chunk(buf).await
            })
            .await?;

        self.sequence_number += 1;

        Ok(())
    }

    pub fn into_socket(self) -> S {
        self.send.into_inner()
    }
}

#[derive(Debug)]
pub struct RecvHalf<R> {
    recv: RecvChunk<R>,
    security_policy: SecurityPolicy,
    security_mode: ua::MessageSecurityMode,
    asym_context: Arc<Option<AsymContext>>,
    sym_keys: ua_security::SymKeys,
    pool: Arc<BufferPool>,
    decoding_ctx: binary::DecodingCtx,
    channel_id: u32,
    token_id: u32,
    srv_seq_number: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct RecvChunkInfo {
    pub request_id: u32,
    pub is_final: uasc::IsFinal,
}

impl<R> RecvHalf<R>
where
    R: transport::RecvData + Send,
{
    pub(super) fn new(
        recv: RecvChunk<R>,
        pool: Arc<BufferPool>,
        security_policy: SecurityPolicy,
        security_mode: ua::MessageSecurityMode,
        asym_context: Arc<Option<AsymContext>>,
    ) -> Self {
        Self {
            recv,
            pool,
            security_policy,
            security_mode,
            asym_context,
            sym_keys: ua_security::SymKeys::default(),
            // This structs only decodes headers and can live with an empty decoding context.
            decoding_ctx: binary::DecodingCtx::new(),
            channel_id: 0,
            token_id: 0,
            srv_seq_number: 0,
        }
    }

    pub async fn recv_open(
        &mut self,
        buf: &mut binary::Buffer,
        request_id: u32,
    ) -> Result<ua::OpenSecureChannelResponse, crate::Error> {
        self.recv.recv_chunk(buf).await?;

        let start_signed = buf.read_head();

        let header = uasc::Header::decode(buf, &self.decoding_ctx)?;

        if header.msg_type != uasc::MsgType::Open || header.is_final != uasc::IsFinal::Final {
            return Err(ua::StatusCode::BadTcpMessageTypeInvalid.into());
        }
        self.channel_id = header.secure_channel_id;

        let security_header = uasc::AsymmetricSecurityHeader::decode(buf, &self.decoding_ctx)?;

        // check security policy
        if security_header.security_policy_uri.as_deref() != Some(self.security_policy.uri()) {
            eprintln!(
                "Security policy mismatch: expected {}, got {:?}",
                self.security_policy.uri(),
                security_header.security_policy_uri
            );
            return Err(ua::StatusCode::BadSecurityChecksFailed.into());
        }

        // check receiver certificate thumbprint if needed
        if self.security_mode != ua::MessageSecurityMode::None {
            let Some(thumbprint) = &security_header.receiver_certificate_thumbprint else {
                eprintln!("Missing receiver certificate thumbprint in security header");
                return Err(ua::StatusCode::BadSecurityChecksFailed.into());
            };
            let asym_context = self.asym_context.as_ref().as_ref().unwrap();
            let expected_thumbprint = asym_context.local_certificate.thumbprint();
            if thumbprint != &expected_thumbprint {
                eprintln!(
                    "Receiver certificate thumbprint mismatch: expected {:?}, got {:?}",
                    expected_thumbprint, thumbprint
                );
                return Err(ua::StatusCode::BadCertificateInvalid.into());
            }
        }

        // check sender certificate if needed
        if self.security_mode != ua::MessageSecurityMode::None {
            let Some(sender_cert) = &security_header.sender_certificate else {
                eprintln!("Missing sender certificate in security header");
                return Err(ua::StatusCode::BadSecurityChecksFailed.into());
            };
            // TODO: handle certificate validation (chain, expiration, etc.)
            let asym_context = self.asym_context.as_ref().as_ref().unwrap();
            // the sender certificate may be followed by its chain
            if !sender_cert.starts_with(asym_context.remote_certificate.as_der()) {
                eprintln!("Sender certificate mismatch");
                return Err(ua::StatusCode::BadSecurityChecksFailed.into());
            }
        }

        match self.security_mode {
            ua::MessageSecurityMode::None => {}
            ua::MessageSecurityMode::Sign => {
                let current_pos = buf.read_head();
                buf.reset_read_head(start_signed);
                let asym_context = self.asym_context.as_ref().as_ref().unwrap();
                self.security_policy
                    .asym_verify(asym_context.remote_key(), buf)?;
                buf.reset_read_head(current_pos);
            }
            ua::MessageSecurityMode::SignAndEncrypt => {
                let mut plain_buf = self.pool.acquire().await;

                let encrypt_start = buf.read_head();
                buf.reset_read_head(start_signed);
                buf.transfer_bytes_to(&mut plain_buf, encrypt_start);

                let asym_context = self.asym_context.as_ref().as_ref().unwrap();

                self.security_policy.asym_decrypt_verify_unpad(
                    asym_context.local_key(),
                    asym_context.remote_key(),
                    buf,
                    &mut plain_buf,
                )?;

                plain_buf.advance_read_head(encrypt_start);

                std::mem::swap(&mut plain_buf, buf);
                self.pool.release(plain_buf).await;
            }
            _ => unreachable!(),
        }

        let seq_header = uasc::SequenceHeader::decode(buf, &self.decoding_ctx)?;
        if seq_header.request_id != request_id {
            eprintln!(
                "Request ID mismatch: expected {}, got {}",
                request_id, seq_header.request_id
            );
            return Err(ua::StatusCode::BadDecodingError.into());
        }

        let encoding_node_id = ua::NodeId::decode(buf, &self.decoding_ctx)?;

        let rsp = match encoding_node_id {
            ua::ServiceFault::BINARY_ENCODING_NODE_ID => {
                let resp = ua::ServiceFault::decode(buf, &self.decoding_ctx)?;
                return Err(resp.response_header.service_result.into());
            }
            ua::OpenSecureChannelResponse::BINARY_ENCODING_NODE_ID => {
                ua::OpenSecureChannelResponse::decode(buf, &self.decoding_ctx)?
            }
            _ => {
                return Err(ua::StatusCode::BadNodeIdInvalid.into());
            }
        };

        self.srv_seq_number = seq_header.sequence_number;

        Ok(rsp)
    }

    pub async fn recv_msg_chunk(
        &mut self,
        buf: &mut binary::Buffer,
    ) -> Result<RecvChunkInfo, crate::Error> {
        self.recv.recv_chunk(buf).await?;

        let start_signed = buf.read_head();

        let header = uasc::Header::decode(buf, &self.decoding_ctx)?;

        if header.msg_type != uasc::MsgType::Msg {
            return Err(ua::StatusCode::BadTcpMessageTypeInvalid.into());
        }
        if header.secure_channel_id != self.channel_id {
            return Err(ua::StatusCode::BadSecureChannelIdInvalid.into());
        }
        let security_header = uasc::SymmetricSecurityHeader::decode(buf, &self.decoding_ctx)?;
        if security_header.token_id != self.token_id {
            return Err(ua::StatusCode::BadSecureChannelTokenUnknown.into());
        }

        match self.security_mode {
            ua::MessageSecurityMode::None => {}
            ua::MessageSecurityMode::Sign => {
                let current_pos = buf.read_head();
                buf.reset_read_head(start_signed);
                self.security_policy.sym_verify(&self.sym_keys, buf)?;
                buf.reset_read_head(current_pos);
            }
            ua::MessageSecurityMode::SignAndEncrypt => {
                let encrypt_start = buf.read_head();
                buf.reset_read_head(start_signed);
                self.security_policy.sym_decrypt_verify_unpad(
                    &self.sym_keys,
                    buf,
                    encrypt_start,
                )?;
                buf.reset_read_head(encrypt_start);
            }
            _ => unreachable!(),
        }

        let seq_header = uasc::SequenceHeader::decode(buf, &self.decoding_ctx)?;

        if seq_header.sequence_number != self.srv_seq_number + 1 {
            return Err(ua::StatusCode::BadSequenceNumberInvalid.into());
        }

        self.srv_seq_number = seq_header.sequence_number;
        Ok(RecvChunkInfo {
            request_id: seq_header.request_id,
            is_final: header.is_final,
        })
    }

    pub fn into_socket(self) -> R {
        self.recv.into_inner()
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use ua_core::uacp::{self, Msg};

    use super::*;

    struct MockSendData {
        chunks: Vec<binary::Buffer>,
    }

    impl MockSendData {
        fn new() -> Self {
            Self { chunks: Vec::new() }
        }
    }

    impl transport::SendData for MockSendData {
        async fn send_data(&mut self, data: &binary::Buffer) -> Result<(), io::Error> {
            self.chunks.push(data.clone());
            Ok(())
        }
    }

    struct ErrorRecv(Option<binary::Buffer>);

    impl transport::RecvData for ErrorRecv {
        async fn recv_data(&mut self, buf: &mut binary::Buffer) -> Result<usize, io::Error> {
            Ok(self.0.take().map_or(0, |mut data| data.drain_bytes_to(buf)))
        }
    }

    #[tokio::test]
    async fn uacp_errors_are_preserved_on_open_and_message_receive() {
        let server_error = uacp::Error::new(
            ua::StatusCode::BadTcpInternalError,
            "server transport failure".to_owned(),
        );
        let mut data = binary::Buffer::with_size(server_error.msg_encoded_len() as usize);
        server_error.msg_encode(&mut data);

        for is_open in [true, false] {
            let pool = Arc::new(BufferPool::new(2, 256));
            let mut recv = RecvHalf::new(
                RecvChunk::new(ErrorRecv(Some(data.clone())), 256),
                pool,
                SecurityPolicy::None,
                ua::MessageSecurityMode::None,
                Arc::new(Default::default()),
            );
            let mut buf = binary::Buffer::with_size(256);
            let err = if is_open {
                recv.recv_open(&mut buf, 1).await.unwrap_err()
            } else {
                recv.recv_msg_chunk(&mut buf).await.unwrap_err()
            };
            assert!(matches!(err, crate::Error::Receive(inner)
                    if matches!(inner.as_ref(), transport::RecvError::Uacp(err) if err == &server_error)));
        }
    }

    #[tokio::test]
    async fn open_service_fault_preserves_server_status() {
        let security_header = uasc::AsymmetricSecurityHeader {
            security_policy_uri: Some(SecurityPolicy::None.uri().to_owned()),
            ..Default::default()
        };
        let fault = ua::ServiceFault {
            response_header: ua::ResponseHeader {
                service_result: ua::StatusCode::BadServiceUnsupported,
                ..Default::default()
            },
        };
        let node_id = ua::ServiceFault::BINARY_ENCODING_NODE_ID;
        let len = uasc::Header::LEN
            + security_header.encoded_len()
            + uasc::SequenceHeader::LEN
            + node_id.encoded_len()
            + fault.encoded_len();
        let mut data = binary::Buffer::with_size(len as usize);
        uasc::Header {
            msg_type: uasc::MsgType::Open,
            is_final: uasc::IsFinal::Final,
            msg_size: len,
            secure_channel_id: 0,
        }
        .encode(&mut data);
        security_header.encode(&mut data);
        uasc::SequenceHeader {
            sequence_number: 1,
            request_id: 1,
        }
        .encode(&mut data);
        node_id.encode(&mut data);
        fault.encode(&mut data);

        let pool = Arc::new(BufferPool::new(2, 1024));
        let mut recv = RecvHalf::new(
            RecvChunk::new(ErrorRecv(Some(data)), 1024),
            pool,
            SecurityPolicy::None,
            ua::MessageSecurityMode::None,
            Arc::new(Default::default()),
        );
        let mut buf = binary::Buffer::with_size(1024);
        assert!(matches!(
            recv.recv_open(&mut buf, 1).await,
            Err(crate::Error::Status(ua::StatusCode::BadServiceUnsupported))
        ));
    }

    fn send_half() -> SendHalf<MockSendData> {
        let pool = Arc::new(BufferPool::new(10, 65536));
        let send = SendChunk::new(MockSendData::new(), 65536);
        SendHalf::new(
            send,
            pool,
            SecurityPolicy::None,
            ua::MessageSecurityMode::None,
            Default::default(),
        )
    }

    #[test]
    fn test_send_half_initialization() {
        let send_half = send_half();

        assert_eq!(send_half.channel_id, 0);
        assert_eq!(send_half.token_id, 0);
        assert_eq!(send_half.sequence_number, 0);
    }

    #[tokio::test]
    async fn test_message_fits_in_single_chunk() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        let seq_before = send_half.sequence_number;
        let body_len = 100_u32;

        let result = send_half
            .send_msg(1, body_len, |buf| {
                buf.put_bytes(&[0xAB; 100]);
            })
            .await;

        assert!(result.is_ok());
        assert_eq!(send_half.sequence_number, seq_before + 1);
    }

    #[tokio::test]
    async fn test_message_requires_multiple_chunks() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        let seq_before = send_half.sequence_number;
        let body_len = 120000_u32;

        let result = send_half
            .send_msg(1, body_len, |buf| {
                buf.put_bytes(&[0xCD; 120000]);
            })
            .await;

        if let Err(e) = &result {
            eprintln!("Error: {:?}", e);
        }
        assert!(result.is_ok());
        // Multiple chunks should result in multiple sequence increments
        assert!(send_half.sequence_number > seq_before + 1);
    }

    #[tokio::test]
    async fn test_sequence_number_increments_per_chunk() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        assert_eq!(send_half.sequence_number, 0);

        let result1 = send_half
            .send_msg(1, 100000, |buf| {
                buf.put_bytes(&[0xFF; 100000]);
            })
            .await;

        assert!(result1.is_ok(), "First message failed: {:?}", result1.err());
        let seq_after_first = send_half.sequence_number;
        assert!(seq_after_first > 0);

        let result2 = send_half
            .send_msg(2, 100, |buf| {
                buf.put_bytes(&[0x00; 100]);
            })
            .await;

        assert!(result2.is_ok());
        assert!(send_half.sequence_number > seq_after_first);
    }

    #[tokio::test]
    async fn test_chunking_with_boundary_size() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        let seq_before = send_half.sequence_number;
        let body_len = 2048_u32;

        let result = send_half
            .send_msg(1, body_len, |buf| {
                buf.put_bytes(&[0x55; 2048]);
            })
            .await;

        assert!(result.is_ok());
        let seq_after = send_half.sequence_number;
        assert!(seq_after >= seq_before);
    }

    #[tokio::test]
    async fn test_zero_length_message() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        let seq_before = send_half.sequence_number;

        let result = send_half
            .send_msg(1, 0, |_buf| {
                // Empty message
            })
            .await;

        assert!(result.is_ok());
        assert_eq!(send_half.sequence_number, seq_before + 1);
    }

    #[tokio::test]
    async fn test_multiple_small_messages() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        // Send three small messages
        for i in 0..3 {
            let seq_before = send_half.sequence_number;
            let result = send_half
                .send_msg(i, 50, |buf| {
                    buf.put_bytes(&[i as u8; 50]);
                })
                .await;

            assert!(result.is_ok());
            assert_eq!(send_half.sequence_number, seq_before + 1);
        }

        // Should have incremented by 3
        assert_eq!(send_half.sequence_number, 3);
    }

    #[tokio::test]
    async fn test_chunking_consistency() {
        let mut send_half = send_half();
        send_half.channel_id = 1;
        send_half.token_id = 1;

        // Send a large message
        let test_data = vec![0x42; 200000];
        let seq_before = send_half.sequence_number;

        let result = send_half
            .send_msg(1, 200000, |buf| {
                buf.put_bytes(&test_data);
            })
            .await;

        assert!(result.is_ok());
        // Verify that we got multiple chunks
        // With 65536 buffer and headers, we should have about 3-4 chunks
        let chunks_sent = send_half.sequence_number - seq_before;
        assert!(chunks_sent >= 2);
    }
}
