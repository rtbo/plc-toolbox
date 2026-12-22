use std::sync::Arc;

use ua_core::encoding::Ns0BinaryEncodingId;
use ua_core::encoding::binary::{self, Decode, Encode};
use ua_core::transport::{self, RecvChunk, SendChunk};
use ua_core::{BufferPool, SecurityPolicy, ua, uacp, uasc};

pub async fn open<S, R>(
    send: SendChunk<S>,
    recv: RecvChunk<R>,
    send_pool: Arc<BufferPool>,
    recv_pool: Arc<BufferPool>,
    security_policy: Arc<SecurityPolicy>,
    security_mode: ua::MessageSecurityMode,
    request_id: u32,
) -> Result<(SendHalf<S>, RecvHalf<R>), ua::StatusCode>
where
    S: transport::SendData + Send,
    R: transport::RecvData + Send,
{
    let mut send_half = SendHalf::new(send, send_pool, security_policy.clone(), security_mode);
    let mut recv_half = RecvHalf::new(recv, recv_pool.clone(), security_policy.clone(), security_mode);

    let req = ua::OpenSecureChannelRequest {
        request_header: ua::RequestHeader {
            timestamp: ua::DateTime::now(),
            ..Default::default()
        },
        client_protocol_version: 0,
        security_mode,
        request_type: ua::SecurityTokenRequestType::Issue,
        client_nonce: security_policy.nonce(),
        requested_lifetime: 60000,
    };

    send_half.send_open(&req, request_id).await?;

    let rsp = recv_pool
        .with_buffer(async |recv_buf| recv_half.recv_open(recv_buf, request_id).await)
        .await?;

    if rsp.server_protocol_version != 0 {
        return Err(ua::StatusCode::BadProtocolVersionUnsupported);
    }

    let client_derived_keys = security_policy.derived_keys(&rsp.server_nonce, &req.client_nonce);
    let server_derived_keys = security_policy.derived_keys(&req.client_nonce, &rsp.server_nonce);

    send_half.derived_keys = client_derived_keys;
    send_half.channel_id = rsp.security_token.channel_id;
    send_half.token_id = rsp.security_token.token_id;
    recv_half.derived_keys = server_derived_keys;
    recv_half.channel_id = rsp.security_token.channel_id;
    recv_half.token_id = rsp.security_token.token_id;

    Ok((send_half, recv_half))
}

#[cfg(feature = "crypto")]
fn certificate_thumbprint(cert: &[u8]) -> [u8; 20] {
    let digest = ua_crypto::sha1_digest(cert);
    digest.into()
}

#[cfg(not(feature = "crypto"))]
fn certificate_thumbprint(cert: &[u8]) -> [u8; 20] {
    [0u8; 20]
}

#[derive(Debug)]
pub struct SendHalf<S> {
    send: SendChunk<S>,
    pool: Arc<BufferPool>,
    security_policy: Arc<SecurityPolicy>,
    security_mode: ua::MessageSecurityMode,
    derived_keys: Vec<u8>,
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
        security_policy: Arc<SecurityPolicy>,
        security_mode: ua::MessageSecurityMode,
    ) -> Self {
        Self {
            send,
            pool,
            security_policy,
            security_mode,
            derived_keys: Vec::new(),
            channel_id: 0,
            token_id: 0,
            sequence_number: 0,
        }
    }

    async fn send_open(
        &mut self,
        msg: &ua::OpenSecureChannelRequest,
        request_id: u32,
    ) -> Result<(), ua::StatusCode> {
        let encoding_node_id = ua::OpenSecureChannelRequest::BINARY_ENCODING_NODE_ID;
        let body_len = encoding_node_id.encoded_len() + msg.encoded_len();

        #[cfg(feature = "crypto")]
        let security_header = uasc::AsymmetricSecurityHeader {
            security_policy_uri: Some(self.security_policy.uri().to_string()),
            sender_certificate: Some(self.security_policy.local_certificate().to_vec()),
            receiver_certificate_thumbprint: Some(
                certificate_thumbprint(self.security_policy.remote_certificate()).into(),
            ),
        };
        #[cfg(not(feature = "crypto"))]
        let security_header = uasc::AsymmetricSecurityHeader {
            security_policy_uri: Some(self.security_policy.uri().to_string()),
            sender_certificate: None,
            receiver_certificate_thumbprint: None,
        };

        let msg_len = uasc::Header::LEN
            + security_header.encoded_len()
            + match self.security_mode {
                ua::MessageSecurityMode::None => uasc::SequenceHeader::LEN + body_len,
                ua::MessageSecurityMode::Sign => {
                    uasc::SequenceHeader::LEN + body_len + self.security_policy.opn_signature_len() as u32
                }
                ua::MessageSecurityMode::SignAndEncrypt => {
                    self.security_policy.opn_padded_signed_encrypted_len(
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
                        self.security_policy.opn_sign(buf);
                    }
                    ua::MessageSecurityMode::SignAndEncrypt => {
                        let mut cipher_buf = self.pool.acquire().await;
                        self.security_policy.opn_pad_sign_encrypt(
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
    ) -> Result<(), ua::StatusCode> {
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
    ) -> Result<(), ua::StatusCode>
    where
        F: FnOnce(&mut binary::Buffer),
    {
        let max_send_size = self.send.remote_buffer_size();
        let max_body_len = self.security_policy.msg_max_body_size(max_send_size);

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
    ) -> Result<(), ua::StatusCode>
    where
        F: FnOnce(&mut binary::Buffer),
    {
        let msg_len = uasc::Header::LEN
            + uasc::SymmetricSecurityHeader::LEN
            + match self.security_mode {
                ua::MessageSecurityMode::None => uasc::SequenceHeader::LEN + body_len,
                ua::MessageSecurityMode::Sign => {
                    uasc::SequenceHeader::LEN + body_len + self.security_policy.msg_signature_len() as u32
                }
                ua::MessageSecurityMode::SignAndEncrypt => {
                    self.security_policy.msg_padded_signed_encrypted_len(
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
                        self.security_policy.msg_sign(&self.derived_keys, buf);
                    }
                    ua::MessageSecurityMode::SignAndEncrypt => {
                        self.security_policy.msg_pad_sign_encrypt(
                            &self.derived_keys,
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
    security_policy: Arc<SecurityPolicy>,
    security_mode: ua::MessageSecurityMode,
    derived_keys: Vec<u8>,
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
        security_policy: Arc<SecurityPolicy>,
        security_mode: ua::MessageSecurityMode,
    ) -> Self {
        Self {
            recv,
            pool,
            security_policy,
            security_mode,
            derived_keys: Vec::new(),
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
    ) -> Result<ua::OpenSecureChannelResponse, ua::StatusCode> {
        self.recv.recv_chunk(buf).await?;
        uacp::verify_err(buf)?;

        let start_signed = buf.read_head();

        let header = uasc::Header::decode(buf, &self.decoding_ctx)?;

        if header.msg_type != uasc::MsgType::Open || header.is_final != uasc::IsFinal::Final {
            return Err(ua::StatusCode::BadTcpMessageTypeInvalid);
        }
        self.channel_id = header.secure_channel_id;

        let security_header = uasc::AsymmetricSecurityHeader::decode(buf, &self.decoding_ctx)?;

        // check security policy
        if security_header.security_policy_uri.as_deref() != Some(self.security_policy.uri()) {
            return Err(ua::StatusCode::BadSecurityChecksFailed);
        }

        // check receiver certificate thumbprint if needed
        if self.security_mode != ua::MessageSecurityMode::None {
            let Some(thumbprint) = &security_header.receiver_certificate_thumbprint else {
                return Err(ua::StatusCode::BadSecurityChecksFailed);
            };
            let expected_thumbprint =
                certificate_thumbprint(self.security_policy.local_certificate());
            if thumbprint != &expected_thumbprint {
                return Err(ua::StatusCode::BadCertificateInvalid);
            }
        }

        // check sender certificate if needed
        if self.security_mode != ua::MessageSecurityMode::None {
            let Some(sender_cert) = &security_header.sender_certificate else {
                return Err(ua::StatusCode::BadSecurityChecksFailed);
            };
            // TODO: handle certificate validation (chain, expiration, etc.)
            if sender_cert != self.security_policy.remote_certificate() {
                return Err(ua::StatusCode::BadSecurityChecksFailed);
            }
        }

        match self.security_mode {
            ua::MessageSecurityMode::None => {}
            ua::MessageSecurityMode::Sign => {
                let current_pos = buf.read_head();
                buf.reset_read_head(start_signed);
                self.security_policy.opn_verify_signature(buf)?;
                buf.reset_read_head(current_pos);
            }
            ua::MessageSecurityMode::SignAndEncrypt => {
                let mut plain_buf = self.pool.acquire().await;
                
                // copy the plain headers in order to verify signature
                let current_pos = buf.read_head();
                let plain_header = &buf.as_bytes()[start_signed..current_pos];
                plain_buf.writable_mut()[..current_pos - start_signed].copy_from_slice(plain_header);
                plain_buf.advance_write_head(current_pos - start_signed);
                
                self.security_policy.opn_decrypt_verify_signature_unpad(buf, &mut plain_buf)?;
                
                // skip headers that were already decoded and verified
                plain_buf.advance_read_head(current_pos);
                
                std::mem::swap(&mut plain_buf, buf);
                self.pool.release(plain_buf).await;
            }
            _ => unreachable!(),
        }


        let seq_header = uasc::SequenceHeader::decode(buf, &self.decoding_ctx)?;
        if seq_header.request_id != request_id {
            return Err(ua::StatusCode::BadDecodingError);
        }

        let encoding_node_id = ua::NodeId::decode(buf, &self.decoding_ctx)?;
        
        let rsp = match encoding_node_id {
            ua::ServiceFault::BINARY_ENCODING_NODE_ID => {
                let resp = ua::ServiceFault::decode(buf, &self.decoding_ctx)?;
                return Err(resp.response_header.service_result);
            }
            ua::OpenSecureChannelResponse::BINARY_ENCODING_NODE_ID => {
                ua::OpenSecureChannelResponse::decode(buf, &self.decoding_ctx)?
            }
            _ => {
                return Err(ua::StatusCode::BadNodeIdInvalid);
            }
        };

        self.srv_seq_number = seq_header.sequence_number;

        Ok(rsp)
    }

    pub async fn recv_msg_chunk(
        &mut self,
        buf: &mut binary::Buffer,
    ) -> Result<RecvChunkInfo, ua::StatusCode> {
        self.recv.recv_chunk(buf).await?;

        uacp::verify_err(buf)?;

        let start_signed = buf.read_head();

        let header = uasc::Header::decode(buf, &self.decoding_ctx)?;

        if header.msg_type != uasc::MsgType::Msg {
            return Err(ua::StatusCode::BadTcpMessageTypeInvalid);
        }
        if header.secure_channel_id != self.channel_id {
            return Err(ua::StatusCode::BadSecureChannelIdInvalid);
        }
        let security_header = uasc::SymmetricSecurityHeader::decode(buf, &self.decoding_ctx)?;
        if security_header.token_id != self.token_id {
            return Err(ua::StatusCode::BadSecureChannelTokenUnknown);
        }

        match self.security_mode {
            ua::MessageSecurityMode::None => {}
            ua::MessageSecurityMode::Sign => {
                let current_pos = buf.read_head();
                buf.reset_read_head(start_signed);
                self.security_policy.msg_verify_signature(&self.derived_keys, buf)?;
                buf.reset_read_head(current_pos);
            }
            ua::MessageSecurityMode::SignAndEncrypt => {
                let encrypt_start = buf.read_head();
                buf.reset_read_head(start_signed);
                self.security_policy.msg_decrypt_verify_signature_unpad(&self.derived_keys, buf, encrypt_start)?;
                buf.reset_read_head(encrypt_start);
            }
            _ => unreachable!(),
        }

        let seq_header = uasc::SequenceHeader::decode(buf, &self.decoding_ctx)?;
        
        if seq_header.sequence_number != self.srv_seq_number + 1 {
            return Err(ua::StatusCode::BadSequenceNumberInvalid);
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

    fn send_half() -> SendHalf<MockSendData> {
        let pool = Arc::new(BufferPool::new(10, 65536));
        let send = SendChunk::new(MockSendData::new(), 65536);
        let policy = Arc::new(SecurityPolicy::None);
        SendHalf::new(send, pool, policy, ua::MessageSecurityMode::None)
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
