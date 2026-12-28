use tokio::io;

use crate::{encoding::binary, uacp};

pub mod tcp;

/// An error that can occur during reception of data
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// An I/O error (e.g. remote socket closed).
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    
    /// A mismatch between buffer length and chunk length encoded in the message
    #[error("Data length mismatch (buffer: {buffer} bytes, encoded in msg: {encoded} bytes)")]
    LengthMismatch { buffer: usize, encoded: usize },
    
    /// The message is too short
    #[error("Message too short ({0} bytes)")]
    MessageTooShort(usize),
    
    /// The message is too large
    #[error(
        "Message too large for remote application (message has {msg_len} bytes, remote app accepts {remote_buf_len} bytes)"
    )]
    MessageTooLarge {
        msg_len: usize,
        remote_buf_len: usize,
    },
}

/// An error that can occur during reception of data
#[derive(Debug, thiserror::Error)]
pub enum RecvError {
    /// An I/O error (e.g. remote socket closed).
    #[error(transparent)]
    Io(#[from] io::Error),
    
    /// A transport level error issued by the remote application.
    #[error("Transport error from remote application: {} ({})", .0.code, uacp_reason(.0))]
    Uacp(#[from] uacp::Error),
    
    /// Error during decoding of UACP error
    #[error("Error duing decoding of transport error ({0})")]
    UacpDecode(binary::DecodingError),
    
    /// The message is too short
    #[error("The received message is too short ({0} bytes)")]
    MessageTooShort(usize),
    
    /// The message is too large
    #[error(
        "Received message chunk is too large for allowed size (encoded length: {msg_len}, buffer length: {buf_len})"
    )]
    MessageTooLarge { msg_len: usize, buf_len: usize },
}

fn uacp_reason(err: &uacp::Error) -> &str {
    if err.reason.is_empty() {
        err.code.explanation()
    } else {
        err.reason.as_str()
    }
}

pub trait SendData {
    fn send_data(
        &mut self,
        data: &binary::Buffer,
    ) -> impl Future<Output = Result<(), io::Error>> + Send;
}

pub trait RecvData {
    fn recv_data(
        &mut self,
        data: &mut binary::Buffer,
    ) -> impl Future<Output = Result<usize, io::Error>> + Send;
}

pub trait SplitTransport {
    type Send: SendData;
    type Recv: RecvData;
}

#[derive(Debug)]
pub struct SendChunk<S> {
    inner: S,
    remote_buffer_size: usize,
}

impl<S: SendData> SendChunk<S> {
    pub fn new(inner: S, remote_buffer_size: usize) -> Self {
        Self {
            inner,
            remote_buffer_size,
        }
    }

    pub fn adjust_remote_buffer_size(&mut self, new_buffer_size: usize) {
        self.remote_buffer_size = new_buffer_size;
    }

    pub fn remote_buffer_size(&self) -> usize {
        self.remote_buffer_size
    }

    pub async fn send_chunk(&mut self, buf: &binary::Buffer) -> Result<(), SendError> {
        self.check_size(buf)?;
        self.inner.send_data(buf).await?;
        Ok(())
    }

    fn check_size(&self, buf: &binary::Buffer) -> Result<(), SendError> {
        if buf.readable_len() < 8 {
            return Err(SendError::MessageTooShort(buf.readable_len()));
        }
        let bytes = buf.readable();
        let encoded = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        if encoded != bytes.len() {
            return Err(SendError::LengthMismatch {
                buffer: bytes.len(),
                encoded,
            });
        }
        if encoded as usize > self.remote_buffer_size {
            return Err(SendError::MessageTooLarge {
                msg_len: encoded,
                remote_buf_len: self.remote_buffer_size,
            });
        }
        Ok(())
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

#[derive(Debug)]
pub struct RecvChunk<R> {
    inner: R,
    buf: binary::Buffer,
}

impl<R: RecvData> RecvChunk<R> {
    pub fn new(inner: R, buffer_size: usize) -> Self {
        Self {
            inner,
            buf: binary::Buffer::with_size(buffer_size),
        }
    }

    pub fn adjust_buffer_size(&mut self, new_buffer_size: usize) {
        self.buf.resize(new_buffer_size)
    }

    pub fn buffer_size(&self) -> usize {
        self.buf.size()
    }

    pub async fn recv_chunk(&mut self, buf: &mut binary::Buffer) -> Result<(), RecvError> {
        debug_assert!(buf.write_head() == 0);
        debug_assert!(buf.writable_len() >= self.buffer_size());

        self.fill_up_to(buf, 8).await?;

        let msg_len = u32::from_le_bytes(buf.readable()[4..8].try_into().unwrap()) as usize;
        if msg_len > self.buf.size() {
            return Err(RecvError::MessageTooLarge {
                msg_len,
                buf_len: self.buf.size(),
            });
        }

        self.fill_up_to(buf, msg_len as usize).await?;

        if buf.len() > msg_len as usize {
            let excess = buf.len() - msg_len as usize;
            buf.transfer_last_bytes_to(&mut self.buf, excess);
        }

        if buf.readable().starts_with(b"ERR") {
            // move after header
            buf.advance_read_head(8);

            use binary::Decode;
            let err = uacp::Error::decode(buf, &Default::default())
                .map_err(|err| RecvError::UacpDecode(err))?;
            return Err(RecvError::Uacp(err));
        }

        Ok(())
    }

    async fn fill_up_to(&mut self, buf: &mut binary::Buffer, n: usize) -> Result<(), RecvError> {
        if !self.buf.is_empty() {
            let copied_len = self
                .buf
                .readable_len()
                .min(n.saturating_sub(buf.readable_len()));
            self.buf.transfer_bytes_to(buf, copied_len);
        }

        while buf.readable_len() < n {
            let m = self.inner.recv_data(buf).await?;
            if m == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Unexpected EOF during data reception",
                )
                .into());
            }
        }
        Ok(())
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    struct ScriptedRecv(VecDeque<binary::Buffer>);

    impl RecvData for ScriptedRecv {
        async fn recv_data(&mut self, buf: &mut binary::Buffer) -> Result<usize, io::Error> {
            let data = self.0.pop_front().unwrap_or_default();
            buf.put_bytes(data.readable());
            Ok(data.len())
        }
    }

    fn chunk(body: &[u8]) -> binary::Buffer {
        let mut chunk = binary::Buffer::with_size(8 + body.len());
        chunk.put_bytes(b"MSGF");
        chunk.put_u32(8 + body.len() as u32);
        chunk.put_bytes(body);
        chunk
    }

    #[tokio::test]
    async fn receives_coalesced_chunks_without_reusing_buffered_bytes() {
        let chunks = [
            chunk(b"one!"),
            chunk(b"two!"),
            chunk(b"three"),
            chunk(b"four"),
        ];
        let mut combined = binary::Buffer::with_size(1024);
        for chunk in &chunks[..3] {
            combined.put_bytes(chunk.readable());
        }
        let mut recv = RecvChunk::new(
            ScriptedRecv(VecDeque::from([combined, chunks[3].clone()])),
            128,
        );
        let mut buf = binary::Buffer::with_size(128);

        for expected in chunks {
            recv.recv_chunk(&mut buf).await.unwrap();
            assert_eq!(buf.as_bytes(), expected.as_bytes());
            buf.clear();
        }
        assert!(recv.buf.is_empty());
    }
}
