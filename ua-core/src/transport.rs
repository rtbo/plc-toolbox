use tokio::io;

use crate::{encoding::binary, ua};

pub mod tcp;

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

    pub async fn send_chunk(&mut self, buf: &binary::Buffer) -> Result<(), ua::StatusCode> {
        self.check_size(buf)?;
        self.inner
            .send_data(buf)
            .await
            .map_err(|_| ua::StatusCode::BadCommunicationError)
    }

    fn check_size(&self, buf: &binary::Buffer) -> Result<(), ua::StatusCode> {
        if buf.read_head() != 0 || buf.readable_len() < 8 {
            eprintln!("Invalid buffer state: read_head={}, readable_len={}", buf.read_head(), buf.readable_len());
            return Err(ua::StatusCode::BadInternalError);
        }
        let bytes = buf.readable();
        let msg_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if msg_len != bytes.len() as u32 {
            eprintln!("Message length mismatch: msg_len={}, buffer_len={}", msg_len, bytes.len());
            return Err(ua::StatusCode::BadEncodingError);
        }
        if msg_len as usize > self.remote_buffer_size {
            return Err(ua::StatusCode::BadTcpMessageTooLarge);
        }
        Ok(())
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

#[derive(Debug)]
pub struct RecvChunk<S> {
    inner: S,
    buf: binary::Buffer,
}

impl<S: RecvData> RecvChunk<S> {
    pub fn new(inner: S, buffer_size: usize) -> Self {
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

    pub async fn recv_chunk(&mut self, buf: &mut binary::Buffer) -> Result<(), ua::StatusCode> {
        debug_assert!(buf.write_head() == 0);
        debug_assert!(buf.writable_len() >= self.buffer_size());

        self.fill_up_to(buf, 8).await?;

        let msg_len = u32::from_le_bytes(buf.readable()[4..8].try_into().unwrap());
        if msg_len as usize > self.buf.size() {
            return Err(ua::StatusCode::BadTcpMessageTooLarge);
        }

        self.fill_up_to(buf, msg_len as usize).await?;

        if buf.len() > msg_len as usize {
            let excess = buf.len() - msg_len as usize;
            buf.transfer_last_bytes_to(&mut self.buf, excess);
        }

        Ok(())
    }

    async fn fill_up_to(
        &mut self,
        buf: &mut binary::Buffer,
        n: usize,
    ) -> Result<(), ua::StatusCode> {
        if !self.buf.is_empty() {
            let copied_len = self.buf.readable_len().min(n.saturating_sub(buf.readable_len()));
            self.buf.transfer_bytes_to(buf, copied_len);
        }

        while buf.readable_len() < n {
            let m = self
                .inner
                .recv_data(buf)
                .await
                .map_err(|_| ua::StatusCode::BadConnectionClosed)?;
            if m == 0 {
                return Err(ua::StatusCode::BadConnectionClosed);
            }
        }
        Ok(())
    }

    pub fn into_inner(self) -> S {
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
