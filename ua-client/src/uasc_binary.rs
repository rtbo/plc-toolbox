//! Client implementation for the stack profiles based on UA Secure Conversation and Binary data encoding.
//!  - UA-TCP UA-SC UA-Binary
//!  - WSS UA-SC UA-Binary (TODO)
use std::sync::Arc;

use tokio::sync::{Mutex, RwLock, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use ua_core::encoding::binary::{self, Decode, Encode};
use ua_core::encoding::{self, BinaryEncodingId, Ns0BinaryEncodingId};
use ua_core::transport::{self, RecvChunk, SendChunk};
use ua_core::uacp::{self, Msg};
use ua_core::{BufferPool, ua, uasc};
use ua_security::SecurityPolicy;
use ua_security::cert::CertificateParts;

use crate::smallmap::SmallMap;
use crate::{Config, config, secure_channel};

impl config::Buffer {
    async fn hello_ack<S: transport::SendData, R: transport::RecvData>(
        &self,
        endpoint_url: String,
        send: &mut SendChunk<S>,
        recv: &mut RecvChunk<R>,
        decoding_ctx: &binary::DecodingCtx,
    ) -> Result<Self, crate::Error> {
        let mut buf = binary::Buffer::with_size(8192);

        let hello = uacp::Hello {
            protocol_version: 0,
            receive_buffer_size: self.recv_size as u32,
            send_buffer_size: self.send_size as u32,
            max_message_size: self.max_response_size.unwrap_or(0) as u32,
            max_chunk_count: self.max_recv_chunks().unwrap_or(0) as u32,
            endpoint_url,
        };
        hello.msg_encode(&mut buf);

        send.send_chunk(&mut buf).await?;

        buf.clear();
        recv.recv_chunk(&mut buf).await?;

        let srv_ack = uacp::Acknowledge::msg_decode(&mut buf, decoding_ctx)?;

        if srv_ack.protocol_version != 0 {
            return Err(ua::StatusCode::BadProtocolVersionUnsupported.into());
        }

        Ok(Self {
            send_size: srv_ack.receive_buffer_size as usize,
            recv_size: srv_ack.send_buffer_size as usize,
            max_response_size: self.max_response_size,
            max_request_size: if srv_ack.max_message_size > 0 {
                Some(srv_ack.max_message_size as usize)
            } else {
                None
            },
        })
    }
}

#[derive(Debug)]
struct Conn<S, R> {
    req_id: u32,
    sc_send: secure_channel::SendHalf<S>,
    sc_recv_join: JoinHandle<secure_channel::RecvHalf<R>>,
}

#[derive(Debug)]
pub struct Client<S, R> {
    conn: Mutex<Option<Conn<S, R>>>,
    _config: Arc<Config>,
    security_policy: SecurityPolicy,
    asym_context: Arc<Option<secure_channel::AsymContext>>,
    decoding_ctx: RwLock<binary::DecodingCtx>,
    ns_array: RwLock<Vec<String>>,
    tx: mpsc::UnboundedSender<RecvCommand>,
    recv_error: watch::Receiver<Option<crate::Error>>,
    recv_pool: Arc<BufferPool>,
}

#[derive(Debug, PartialEq)]
pub struct RecvResponse {
    buf: binary::Buffer,
    multi_chunks: bool,
    is_ok: bool,
}

#[derive(Debug)]
enum RecvCommand {
    GetResponse(u32, oneshot::Sender<Result<RecvResponse, crate::Error>>),
    Close(oneshot::Sender<()>),
}

impl<S, R> Client<S, R>
where
    S: transport::SendData + Send,
    R: transport::RecvData + Send + 'static,
{
    pub async fn connect(
        config: Arc<Config>,
        ock: Option<ua_security::OwnCertKey>,
        send: S,
        recv: R,
        endpoint: ua::EndpointDescription,
    ) -> Result<Self, crate::Error> {
        let decoding_ctx = binary::DecodingCtx::default();
        let mut send = SendChunk::new(send, 8192);
        let mut recv = RecvChunk::new(recv, 8192);

        let negotiated_buffer_config = config
            .buffer
            .hello_ack(
                endpoint.endpoint_url.clone(),
                &mut send,
                &mut recv,
                &decoding_ctx,
            )
            .await?;

        send.adjust_remote_buffer_size(negotiated_buffer_config.send_size);
        recv.adjust_buffer_size(negotiated_buffer_config.recv_size);

        let security_policy = ua_security::SecurityPolicy::new(&endpoint.security_policy_uri)?;

        let server_certificate = security_policy.parse_certificate(endpoint.server_certificate)?;
        let asym_context = match (server_certificate, ock) {
            (Some(remote_certificate), Some(ock)) => {
                let remote_key = remote_certificate.parse_public_key()?;
                let (local_certificate, local_key) = ock.into_parts();
                Some(secure_channel::AsymContext {
                    local_certificate,
                    remote_certificate,
                    local_key,
                    remote_key,
                })
            }
            _ => None,
        };
        let asym_context = Arc::new(asym_context);

        let (send_pool, recv_pool) =
            if negotiated_buffer_config.send_size == negotiated_buffer_config.recv_size {
                let pool = Arc::new(BufferPool::new(10, negotiated_buffer_config.send_size));
                (pool.clone(), pool)
            } else {
                let send_pool = Arc::new(BufferPool::new(2, negotiated_buffer_config.send_size));
                let recv_pool = Arc::new(BufferPool::new(8, negotiated_buffer_config.recv_size));
                (send_pool, recv_pool)
            };

        let (sc_send, sc_recv) = secure_channel::open(
            send,
            recv,
            send_pool,
            recv_pool.clone(),
            security_policy.clone(),
            endpoint.security_mode,
            asym_context.clone(),
            1,
        )
        .await?;

        let (tx, rx) = mpsc::unbounded_channel();
        let (error_tx, recv_error) = watch::channel(None);

        let sc_recv_join = tokio::spawn(run_secure_channel_recv(
            sc_recv,
            recv_pool.clone(),
            rx,
            error_tx,
        ));

        let conn = Conn {
            req_id: 2,
            sc_send,
            sc_recv_join,
        };

        Ok(Self {
            conn: Mutex::new(Some(conn)),
            _config: config,
            security_policy,
            asym_context,
            decoding_ctx: RwLock::new(decoding_ctx),
            ns_array: RwLock::new(Vec::new()),
            tx,
            recv_error,
            recv_pool,
        })
    }

    pub fn security_policy(&self) -> SecurityPolicy {
        self.security_policy
    }

    pub fn local_certificate(&self) -> Option<&ua_security::Certificate> {
        self.asym_context
            .as_ref()
            .as_ref()
            .map(|ctx| &ctx.local_certificate)
    }

    pub fn remote_certificate(&self) -> Option<&ua_security::Certificate> {
        self.asym_context
            .as_ref()
            .as_ref()
            .map(|ctx| &ctx.remote_certificate)
    }

    pub fn local_key(&self) -> Option<ua_security::PrivateKeyRef<'_>> {
        self.asym_context
            .as_ref()
            .as_ref()
            .map(|ctx| ctx.local_key.as_ref())
    }

    pub fn remote_key(&self) -> Option<ua_security::PublicKeyRef<'_>> {
        self.asym_context
            .as_ref()
            .as_ref()
            .map(|ctx| ctx.remote_key.as_ref())
    }

    /// Send the CloseSecureChannel request to the server,
    /// and return the two halves of the TCP socket.
    pub async fn close(&self) -> Result<(S, R), crate::Error> {
        if let Some(err) = self.recv_error.borrow().clone() {
            return Err(err);
        }

        let mut conn = self.conn.lock().await;

        let mut conn = conn.take().ok_or(crate::Error::ConnectionClosed)?;

        let request_id = conn.req_id;

        conn.sc_send
            .send_close(
                request_id,
                ua::CloseSecureChannelRequest {
                    request_header: ua::RequestHeader {
                        timestamp: ua::DateTime::now(),
                        ..Default::default()
                    },
                },
            )
            .await?;

        let (close_tx, close_rx) = oneshot::channel();
        let _ = self.tx.send(RecvCommand::Close(close_tx));
        let _ = close_rx.await;

        let sc_recv = conn.sc_recv_join.await.map_err(|err| {
            crate::Error::Internal(format!("Failed to join secure channel receive task: {err}"))
        })?;

        let send = conn.sc_send.into_socket();
        let recv = sc_recv.into_socket();
        Ok((send, recv))
    }

    pub async fn get_ns_array(&self) -> Result<Vec<String>, crate::Error> {
        Ok(self.ns_array.read().await.clone())
    }

    pub async fn set_ns_array(&self, ns_array: Vec<String>) {
        *self.ns_array.write().await = ns_array;
    }

    pub async fn send_request<Q>(&self, request: Q) -> Result<Q::Response, crate::Error>
    where
        Q: encoding::Request + binary::Encode + encoding::BinaryEncodingId + encoding::DataTypeId,
        Q::Response: binary::Decode + encoding::BinaryEncodingId,
    {
        let ns_index = self
            .ns_index::<Q>()
            .await
            .expect("Namespace index not found for the request type");
        let encoding = Q::binary_encoding_node_id(ns_index);
        let body_len = encoding.encoded_len() + request.encoded_len();

        let req_id = {
            let mut conn = self.conn.lock().await;

            if let Some(err) = self.recv_error.borrow().clone() {
                return Err(err);
            }

            let conn = conn.as_mut().ok_or(crate::Error::ConnectionClosed)?;

            let req_id = conn.req_id;

            conn.sc_send
                .send_msg(req_id, body_len, |buf| {
                    encoding.encode(buf);
                    request.encode(buf);
                })
                .await?;
            conn.req_id += 1;
            req_id
        };

        let (resp_tx, resp_rx) = oneshot::channel();
        self.tx
            .send(RecvCommand::GetResponse(req_id, resp_tx))
            .map_err(|err| {
                if let Some(status) = self.recv_error.borrow().clone() {
                    status
                } else {
                    crate::Error::Internal(format!("Failed to register response: {err}"))
                }
            })?;

        let resp = resp_rx.await.map_err(|err| {
            if let Some(status) = self.recv_error.borrow().clone() {
                status
            } else {
                crate::Error::Internal(format!("Failed to receive response: {err}"))
            }
        })??;

        let decoding_ctx = self.decoding_ctx.read().await;

        if resp.is_ok {
            let mut buf = resp.buf;

            let encoding = ua::NodeId::decode(&mut buf, &decoding_ctx)?;

            let result = match encoding {
                ua::ServiceFault::BINARY_ENCODING_NODE_ID => {
                    let resp = ua::ServiceFault::decode(&mut buf, &decoding_ctx)?;
                    Err(resp.response_header.service_result.into())
                }
                _ if encoding == Q::Response::binary_encoding_node_id(ns_index) => {
                    Ok(Q::Response::decode(&mut buf, &decoding_ctx)?)
                }
                _ => Err(ua::StatusCode::BadNodeIdInvalid.into()),
            };

            // We don't recycle buffers for multi-chunk responses because they are quite rare
            // and will potentially permanently consume large amount of memory if recycled.
            if !resp.multi_chunks {
                self.recv_pool.release(buf).await;
            }

            result
        } else {
            let mut buf = resp.buf;
            let error_msg = uasc::ErrorMsg::decode(&mut buf, &decoding_ctx)?;
            self.recv_pool.release(buf).await;
            Err(error_msg.error_code.into())
        }
    }

    async fn ns_index<M: encoding::DataTypeId>(&self) -> Option<u16> {
        if M::NS_INDEX.is_some() {
            return M::NS_INDEX;
        }
        self.ns_array
            .read()
            .await
            .iter()
            .skip(1) // NS0 has always NS_INDEX set
            .position(|s| s == M::NS_URI)
            .map(|i| (i + 1) as u16)
    }
}

async fn run_secure_channel_recv<R>(
    mut recv_half: secure_channel::RecvHalf<R>,
    recv_pool: Arc<BufferPool>,
    mut rx: mpsc::UnboundedReceiver<RecvCommand>,
    error_tx: watch::Sender<Option<crate::Error>>,
) -> secure_channel::RecvHalf<R>
where
    R: transport::RecvData + Send + 'static,
{
    let mut response_cache: SmallMap<u32, Result<RecvResponse, crate::Error>> =
        SmallMap::with_capacity(8);
    let mut partial_responses: SmallMap<u32, binary::Buffer> = SmallMap::with_capacity(2);
    let mut pending_requests: SmallMap<u32, oneshot::Sender<Result<RecvResponse, crate::Error>>> =
        SmallMap::with_capacity(8);

    'outer: loop {
        // Keep partial reads alive while processing response registrations.
        let recv = async {
            let mut buf = recv_pool.acquire().await;
            let recv_res = recv_half.recv_msg_chunk(&mut buf).await;
            (recv_res, buf)
        };
        tokio::pin!(recv);

        let (recv_res, mut buf) = loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(RecvCommand::GetResponse(req_id, tx)) => {
                            if let Some(result) = response_cache.remove(&req_id) {
                                let _ = tx.send(result);
                            } else {
                                pending_requests.insert(req_id, tx);
                            }
                        }
                        Some(RecvCommand::Close(tx)) => {
                            let _ = tx.send(());
                            break 'outer;
                        }
                        None => {
                            break 'outer;
                        }
                    }
                }
                result = &mut recv => break result,
            }
        };

        match recv_res {
            Ok(info) if info.is_final == uasc::IsFinal::Abort => {
                if let Some(partial) = partial_responses.remove(&info.request_id) {
                    if partial.len() == recv_pool.buffer_size() {
                        recv_pool.release(partial.into()).await;
                    }
                }
                let resp = RecvResponse {
                    buf,
                    multi_chunks: false,
                    is_ok: false,
                };
                if let Some(tx) = pending_requests.remove(&info.request_id) {
                    let _ = tx.send(Ok(resp));
                } else {
                    response_cache.insert(info.request_id, Ok(resp));
                }
            }
            Ok(info) if info.is_final == uasc::IsFinal::Continue => {
                if let Some(partial) = partial_responses.get_mut(&info.request_id) {
                    partial.reserve(buf.len());
                    buf.drain_bytes_to(partial);
                    recv_pool.release(buf).await;
                } else {
                    partial_responses.insert(info.request_id, buf);
                }
            }
            Ok(info) => {
                debug_assert!(info.is_final == uasc::IsFinal::Final);
                let multi_chunks =
                    if let Some(mut partial) = partial_responses.remove(&info.request_id) {
                        partial.reserve(buf.readable_len());
                        buf.drain_bytes_to(&mut partial);
                        recv_pool.release(buf).await;
                        buf = partial;
                        true
                    } else {
                        false
                    };

                let resp = RecvResponse {
                    buf,
                    multi_chunks,
                    is_ok: true,
                };
                if let Some(tx) = pending_requests.remove(&info.request_id) {
                    let _ = tx.send(Ok(resp));
                } else {
                    response_cache.insert(info.request_id, Ok(resp));
                }
            }
            Err(err) => {
                error_tx.send_replace(Some(err.clone()));
                rx.close();
                for tx in pending_requests.into_values() {
                    let _ = tx.send(Err(err.clone()));
                }
                while let Ok(RecvCommand::GetResponse(req_id, tx)) = rx.try_recv() {
                    let result = response_cache.remove(&req_id).unwrap_or(Err(err.clone()));
                    let _ = tx.send(result);
                }
                recv_pool.release(buf).await;
                break 'outer;
            }
        }
    }
    recv_half
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ua_core::transport::RecvData;
    use ua_core::uasc;
    use ua_security::SecurityPolicy;

    use super::*;

    struct ControlledRecv {
        data: mpsc::UnboundedReceiver<binary::Buffer>,
        consumed: mpsc::UnboundedSender<()>,
    }

    impl RecvData for ControlledRecv {
        async fn recv_data(&mut self, buf: &mut binary::Buffer) -> Result<usize, tokio::io::Error> {
            match self.data.recv().await {
                Some(data) => {
                    let len = data.len();
                    buf.put_bytes(data.readable());
                    self.consumed.send(()).unwrap();
                    Ok(len)
                }
                None => Ok(0),
            }
        }
    }

    struct NeverSend;

    struct HandshakeSend {
        fail: bool,
    }

    impl transport::SendData for HandshakeSend {
        async fn send_data(&mut self, _data: &binary::Buffer) -> Result<(), tokio::io::Error> {
            if self.fail {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "send failed",
                ))
            } else {
                Ok(())
            }
        }
    }

    struct HandshakeRecv(Option<binary::Buffer>);

    impl RecvData for HandshakeRecv {
        async fn recv_data(&mut self, buf: &mut binary::Buffer) -> Result<usize, tokio::io::Error> {
            Ok(self.0.take().map_or(0, |mut data| data.drain_bytes_to(buf)))
        }
    }

    async fn handshake(
        send_fails: bool,
        response: Option<binary::Buffer>,
    ) -> Result<config::Buffer, crate::Error> {
        config::Buffer::default()
            .hello_ack(
                "opc.tcp://localhost:4840".to_owned(),
                &mut SendChunk::new(HandshakeSend { fail: send_fails }, 8192),
                &mut RecvChunk::new(HandshakeRecv(response), 8192),
                &binary::DecodingCtx::default(),
            )
            .await
    }

    #[tokio::test]
    async fn handshake_preserves_send_receive_and_decode_errors() {
        let err = handshake(true, None).await.unwrap_err();
        assert!(matches!(err, crate::Error::Send(inner)
            if matches!(inner.as_ref(), transport::SendError::Io(err)
                if err.kind() == std::io::ErrorKind::BrokenPipe)));

        let server_error = uacp::Error::new(
            ua::StatusCode::BadTcpEndpointUrlInvalid,
            "unknown endpoint".to_owned(),
        );
        let mut buf = binary::Buffer::with_size(server_error.msg_encoded_len() as usize);
        server_error.msg_encode(&mut buf);
        let err = handshake(false, Some(buf)).await.unwrap_err();
        assert!(matches!(err, crate::Error::Receive(inner)
            if matches!(inner.as_ref(), transport::RecvError::Uacp(err) if err == &server_error)));

        let mut buf = binary::Buffer::with_size(8);
        buf.put_bytes(b"ACKF");
        buf.put_u32(8);
        let err = handshake(false, Some(buf)).await.unwrap_err();
        assert!(matches!(err, crate::Error::Decode(inner)
            if matches!(inner.as_ref(), binary::DecodingError::UnexpectedEof)));
    }

    fn is_unexpected_eof(error: &crate::Error) -> bool {
        matches!(
            error,
            crate::Error::Receive(inner)
                if matches!(inner.as_ref(), transport::RecvError::Io(err)
                    if err.kind() == std::io::ErrorKind::UnexpectedEof)
        )
    }

    impl transport::SendData for NeverSend {
        async fn send_data(&mut self, _data: &binary::Buffer) -> Result<(), tokio::io::Error> {
            panic!("request was sent after receive failure");
        }
    }

    struct FailWithQueuedRequests {
        commands: mpsc::UnboundedSender<RecvCommand>,
        first_response: Option<binary::Buffer>,
        responses: Vec<(u32, oneshot::Sender<Result<RecvResponse, crate::Error>>)>,
    }

    impl RecvData for FailWithQueuedRequests {
        async fn recv_data(&mut self, buf: &mut binary::Buffer) -> Result<usize, tokio::io::Error> {
            if let Some(mut data) = self.first_response.take() {
                return Ok(data.drain_bytes_to(buf));
            }
            for (id, tx) in self.responses.drain(..) {
                self.commands
                    .send(RecvCommand::GetResponse(id, tx))
                    .unwrap();
            }
            Ok(0)
        }
    }

    fn response(request_id: u32, sequence_number: u32, body: &[u8]) -> binary::Buffer {
        response_chunk(request_id, sequence_number, uasc::IsFinal::Final, body)
    }

    fn response_chunk(
        request_id: u32,
        sequence_number: u32,
        is_final: uasc::IsFinal,
        body: &[u8],
    ) -> binary::Buffer {
        let header = uasc::Header {
            msg_type: uasc::MsgType::Msg,
            is_final,
            msg_size: uasc::Header::LEN
                + uasc::SymmetricSecurityHeader::LEN
                + uasc::SequenceHeader::LEN
                + body.len() as u32,
            secure_channel_id: 0,
        };

        let mut buf = binary::Buffer::with_size(header.msg_size as usize);

        header.encode(&mut buf);
        uasc::SymmetricSecurityHeader { token_id: 0 }.encode(&mut buf);
        uasc::SequenceHeader {
            sequence_number,
            request_id,
        }
        .encode(&mut buf);
        buf.put_bytes(body);
        buf
    }

    #[tokio::test]
    async fn reassembles_interleaved_responses_only_after_final_chunks() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (data_tx, data_rx) = mpsc::unbounded_channel();
            let (consumed_tx, _consumed_rx) = mpsc::unbounded_channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (error_tx, _error_rx) = watch::channel(None);
            let pool = Arc::new(BufferPool::new(2, 256));
            let recv = secure_channel::RecvHalf::new(
                RecvChunk::new(
                    ControlledRecv {
                        data: data_rx,
                        consumed: consumed_tx,
                    },
                    256,
                ),
                pool.clone(),
                SecurityPolicy::None,
                ua::MessageSecurityMode::None,
                Arc::new(Default::default()),
            );
            let task = tokio::spawn(run_secure_channel_recv(recv, pool, cmd_rx, error_tx));
            let (first_tx, mut first_rx) = oneshot::channel();
            let (second_tx, mut second_rx) = oneshot::channel();
            let (barrier_tx, barrier_rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(1, first_tx)).unwrap();
            cmd_tx.send(RecvCommand::GetResponse(2, second_tx)).unwrap();
            cmd_tx
                .send(RecvCommand::GetResponse(3, barrier_tx))
                .unwrap();

            let mut chunks = response_chunk(1, 1, uasc::IsFinal::Continue, b"first ");
            chunks.concat(&response_chunk(2, 2, uasc::IsFinal::Continue, b"other "));
            chunks.concat(&response_chunk(1, 3, uasc::IsFinal::Continue, b"middle "));
            chunks.concat(&response(3, 4, b"barrier"));
            data_tx.send(chunks).unwrap();
            assert_eq!(
                &barrier_rx.await.unwrap().unwrap().buf.readable(),
                b"barrier"
            );
            assert!(matches!(
                first_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                second_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));

            let mut chunks = response(2, 5, b"end");
            chunks.concat(&response(1, 6, b"end"));
            data_tx.send(chunks).unwrap();
            let first = first_rx.await.unwrap().unwrap();
            let second = second_rx.await.unwrap().unwrap();
            assert!(first.is_ok);
            assert_eq!(first.buf.readable(), b"first middle end");
            assert!(second.is_ok);
            assert_eq!(second.buf.readable(), b"other end");

            let (barrier_tx, barrier_rx) = oneshot::channel();
            cmd_tx
                .send(RecvCommand::GetResponse(3, barrier_tx))
                .unwrap();
            let mut chunks = response_chunk(4, 7, uasc::IsFinal::Continue, b"cached ");
            chunks.concat(&response(4, 8, b"response"));
            chunks.concat(&response(3, 9, b"barrier"));
            data_tx.send(chunks).unwrap();
            barrier_rx.await.unwrap().unwrap();
            let (tx, rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(4, tx)).unwrap();
            let cached = rx.await.unwrap().unwrap();
            assert!(cached.is_ok);
            assert_eq!(cached.buf.readable(), b"cached response");

            drop(cmd_tx);
            task.await.unwrap();
        })
        .await
        .expect("chunked responses were not reassembled");
    }

    #[tokio::test]
    async fn abort_discards_partial_chunks_and_preserves_other_responses() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (data_tx, data_rx) = mpsc::unbounded_channel();
            let (consumed_tx, _consumed_rx) = mpsc::unbounded_channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (error_tx, _error_rx) = watch::channel(None);
            let pool = Arc::new(BufferPool::new(2, 256));
            let recv = secure_channel::RecvHalf::new(
                RecvChunk::new(
                    ControlledRecv {
                        data: data_rx,
                        consumed: consumed_tx,
                    },
                    256,
                ),
                pool.clone(),
                SecurityPolicy::None,
                ua::MessageSecurityMode::None,
                Arc::new(Default::default()),
            );
            let task = tokio::spawn(run_secure_channel_recv(recv, pool, cmd_rx, error_tx));

            let error = uasc::ErrorMsg {
                error_code: ua::StatusCode::BadInternalError,
                reason: Some("aborted".to_owned()),
            };
            let error_body = error.to_buffer();

            let (other_tx, other_rx) = oneshot::channel();
            let (barrier_tx, barrier_rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(2, other_tx)).unwrap();
            cmd_tx
                .send(RecvCommand::GetResponse(3, barrier_tx))
                .unwrap();
            let mut chunks = response_chunk(1, 1, uasc::IsFinal::Continue, b"discard ");
            chunks.concat(&response_chunk(2, 2, uasc::IsFinal::Continue, b"keep "));
            chunks.concat(&response_chunk(1, 3, uasc::IsFinal::Continue, b"this"));
            chunks.concat(&response_chunk(
                1,
                4,
                uasc::IsFinal::Abort,
                error_body.readable(),
            ));
            chunks.concat(&response_chunk(
                4,
                5,
                uasc::IsFinal::Abort,
                error_body.readable(),
            ));
            chunks.concat(&response(2, 6, b"this"));
            chunks.concat(&response(3, 7, b"barrier"));
            data_tx.send(chunks).unwrap();
            assert_eq!(
                barrier_rx.await.unwrap().unwrap().buf.readable(),
                b"barrier"
            );

            for id in [1, 4] {
                let (tx, rx) = oneshot::channel();
                cmd_tx.send(RecvCommand::GetResponse(id, tx)).unwrap();
                let mut aborted = rx.await.unwrap().unwrap();
                assert!(!aborted.is_ok);
                assert_eq!(aborted.buf.readable(), error_body.readable());
                assert_eq!(
                    uasc::ErrorMsg::decode(&mut aborted.buf, &binary::DecodingCtx::new()).unwrap(),
                    error
                );
                assert!(aborted.buf.is_empty());
            }
            let other = other_rx.await.unwrap().unwrap();
            assert!(other.is_ok);
            assert_eq!(other.buf.readable(), b"keep this");

            let (tx, rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(1, tx)).unwrap();
            data_tx.send(response(1, 8, b"fresh")).unwrap();
            let fresh = rx.await.unwrap().unwrap();
            assert!(fresh.is_ok);
            assert_eq!(fresh.buf.readable(), b"fresh");

            let (pending_tx, pending_rx) = oneshot::channel();
            let (barrier_tx, barrier_rx) = oneshot::channel();
            cmd_tx
                .send(RecvCommand::GetResponse(5, pending_tx))
                .unwrap();
            cmd_tx
                .send(RecvCommand::GetResponse(6, barrier_tx))
                .unwrap();
            data_tx.send(response(6, 9, b"barrier")).unwrap();
            assert_eq!(
                barrier_rx.await.unwrap().unwrap().buf.readable(),
                b"barrier"
            );
            let mut chunks = response_chunk(5, 10, uasc::IsFinal::Continue, b"discard");
            chunks.concat(&response_chunk(
                5,
                11,
                uasc::IsFinal::Abort,
                error_body.readable(),
            ));
            data_tx.send(chunks).unwrap();
            let mut aborted = pending_rx.await.unwrap().unwrap();
            assert!(!aborted.is_ok);
            assert_eq!(aborted.buf.readable(), error_body.readable());
            assert_eq!(
                uasc::ErrorMsg::decode(&mut aborted.buf, &binary::DecodingCtx::new()).unwrap(),
                error
            );

            drop(cmd_tx);
            task.await.unwrap();
        })
        .await
        .expect("abort responses were not handled");
    }

    #[tokio::test]
    async fn registration_does_not_cancel_a_partially_received_response() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (data_tx, data_rx) = mpsc::unbounded_channel();
            let (consumed_tx, mut consumed_rx) = mpsc::unbounded_channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (error_tx, _error_rx) = watch::channel(None);
            let pool = Arc::new(BufferPool::new(2, 128));
            let recv = secure_channel::RecvHalf::new(
                RecvChunk::new(
                    ControlledRecv {
                        data: data_rx,
                        consumed: consumed_tx,
                    },
                    128,
                ),
                pool.clone(),
                SecurityPolicy::None,
                ua::MessageSecurityMode::None,
                Arc::new(Default::default()),
            );
            let task = tokio::spawn(run_secure_channel_recv(recv, pool, cmd_rx, error_tx));

            data_tx.send(response(1, 1, b"first")).unwrap();
            consumed_rx.recv().await.unwrap();
            let second = response(2, 2, b"second");
            let (second_left, second_right) = second.readable().split_at(10);

            data_tx.send(second_left.into()).unwrap();
            consumed_rx.recv().await.unwrap();

            let (first_tx, first_rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(1, first_tx)).unwrap();
            let resp = first_rx.await.unwrap().unwrap();
            assert_eq!(resp.buf.readable(), b"first");
            assert!(resp.is_ok);

            let (second_tx, second_rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(2, second_tx)).unwrap();
            data_tx.send(second_right.into()).unwrap();
            let resp = second_rx.await.unwrap().unwrap();
            assert_eq!(resp.buf.readable(), b"second");
            assert!(resp.is_ok);

            drop(cmd_tx);
            task.await.unwrap();
        })
        .await
        .expect("receive task did not complete");
    }

    #[tokio::test]
    async fn routes_coalesced_out_of_order_responses() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (data_tx, data_rx) = mpsc::unbounded_channel();
            let (consumed_tx, _consumed_rx) = mpsc::unbounded_channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (error_tx, _error_rx) = watch::channel(None);
            let pool = Arc::new(BufferPool::new(2, 128));
            let recv = secure_channel::RecvHalf::new(
                RecvChunk::new(
                    ControlledRecv {
                        data: data_rx,
                        consumed: consumed_tx,
                    },
                    128,
                ),
                pool.clone(),
                SecurityPolicy::None,
                ua::MessageSecurityMode::None,
                Arc::new(Default::default()),
            );
            let task = tokio::spawn(run_secure_channel_recv(recv, pool, cmd_rx, error_tx));
            let (first_tx, first_rx) = oneshot::channel();
            let (second_tx, second_rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(1, first_tx)).unwrap();
            cmd_tx.send(RecvCommand::GetResponse(2, second_tx)).unwrap();

            let mut messages = response(2, 1, b"second");
            messages.concat(&response(1, 2, b"first"));
            data_tx.send(messages).unwrap();

            let resp = first_rx.await.unwrap().unwrap();
            assert_eq!(resp.buf.readable(), b"first");
            assert!(resp.is_ok);
            let resp = second_rx.await.unwrap().unwrap();
            assert_eq!(resp.buf.readable(), b"second");
            assert!(resp.is_ok);

            drop(cmd_tx);
            task.await.unwrap();
        })
        .await
        .expect("responses were not routed");
    }

    #[tokio::test]
    async fn receive_failure_is_reported_to_pending_and_future_requests() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (data_tx, data_rx) = mpsc::unbounded_channel();
            let (consumed_tx, mut consumed_rx) = mpsc::unbounded_channel();
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let (error_tx, error_rx) = watch::channel(None);
            let pool = Arc::new(BufferPool::new(2, 128));
            let recv = secure_channel::RecvHalf::new(
                RecvChunk::new(
                    ControlledRecv {
                        data: data_rx,
                        consumed: consumed_tx,
                    },
                    128,
                ),
                pool.clone(),
                SecurityPolicy::None,
                ua::MessageSecurityMode::None,
                Arc::new(Default::default()),
            );
            let task = tokio::spawn(run_secure_channel_recv(recv, pool, cmd_rx, error_tx));

            data_tx.send(response(1, 1, b"first")).unwrap();
            consumed_rx.recv().await.unwrap();
            let (pending_tx, pending_rx) = oneshot::channel();
            cmd_tx
                .send(RecvCommand::GetResponse(2, pending_tx))
                .unwrap();
            let (first_tx, first_rx) = oneshot::channel();
            cmd_tx.send(RecvCommand::GetResponse(1, first_tx)).unwrap();

            let resp = first_rx.await.unwrap().unwrap();
            assert_eq!(resp.buf.readable(), b"first");
            assert!(resp.is_ok);

            drop(data_tx);
            let err = pending_rx.await.unwrap().unwrap_err();
            assert!(is_unexpected_eof(&err));
            task.await.unwrap();
            let shared = error_rx.borrow().clone().unwrap();
            assert!(is_unexpected_eof(&shared));
            assert!(matches!((&err, &shared),
                (crate::Error::Receive(a), crate::Error::Receive(b)) if Arc::ptr_eq(a, b)
            ));
            assert!(cmd_tx.is_closed());
        })
        .await
        .expect("receive task did not report failure");
    }

    #[tokio::test]
    async fn receive_failure_preserves_cached_and_fails_other_queued_requests() {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (response_tx1, response_rx1) = oneshot::channel();
        let (response_tx2, response_rx2) = oneshot::channel();
        let (error_tx, _error_rx) = watch::channel(None);
        let pool = Arc::new(BufferPool::new(2, 128));
        let recv = secure_channel::RecvHalf::new(
            RecvChunk::new(
                FailWithQueuedRequests {
                    commands: cmd_tx,
                    first_response: Some(response(1, 1, b"cached")),
                    responses: vec![(1, response_tx1), (2, response_tx2)],
                },
                128,
            ),
            pool.clone(),
            SecurityPolicy::None,
            ua::MessageSecurityMode::None,
            Arc::new(Default::default()),
        );

        run_secure_channel_recv(recv, pool, cmd_rx, error_tx).await;
        let resp = response_rx1.await.unwrap().unwrap();
        assert_eq!(resp.buf.readable(), b"cached");
        assert!(resp.is_ok);
        assert!(is_unexpected_eof(&response_rx2.await.unwrap().unwrap_err()));
    }

    #[tokio::test]
    async fn subsequent_request_returns_receive_failure_without_sending() {
        let error = crate::Error::from(transport::RecvError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "connection lost",
        )));
        let (error_tx, recv_error) = watch::channel(Some(error));
        let pool = Arc::new(BufferPool::new(2, 128));
        let _config = Arc::new(crate::Config::default());

        let (_data_tx, data_rx) = mpsc::unbounded_channel();
        let (_consumed_tx, _consumed_rx) = mpsc::unbounded_channel();

        let recv = secure_channel::RecvHalf::new(
            RecvChunk::new(
                ControlledRecv {
                    data: data_rx,
                    consumed: _consumed_tx,
                },
                128,
            ),
            pool.clone(),
            SecurityPolicy::None,
            ua::MessageSecurityMode::None,
            Arc::new(Default::default()),
        );
        let sc_send = secure_channel::SendHalf::new(
            SendChunk::new(NeverSend, 128),
            pool.clone(),
            SecurityPolicy::None,
            ua::MessageSecurityMode::None,
            Arc::new(Default::default()),
        );

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let client = Client {
            conn: Mutex::new(Some(Conn {
                req_id: 1,
                sc_send,
                sc_recv_join: tokio::spawn(run_secure_channel_recv(
                    recv,
                    pool.clone(),
                    cmd_rx,
                    error_tx,
                )),
            })),
            _config,
            security_policy: ua_security::SecurityPolicy::None,
            asym_context: Arc::new(Default::default()),
            decoding_ctx: RwLock::new(binary::DecodingCtx::default()),
            ns_array: RwLock::new(Vec::new()),
            tx: cmd_tx,
            recv_error,
            recv_pool: pool,
        };

        let result = client.send_request(ua::FindServersRequest::default()).await;
        assert!(is_unexpected_eof(&result.unwrap_err()));
    }
}
