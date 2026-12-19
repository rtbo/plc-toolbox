use tokio::{io, net};

use crate::encoding::binary;

use super::{RecvData, SendData};

pub type SendChunk = super::SendChunk<net::tcp::OwnedWriteHalf>;
pub type RecvChunk = super::RecvChunk<net::tcp::OwnedReadHalf>;

impl SendData for net::tcp::OwnedWriteHalf {
    async fn send_data(&mut self, buf: &binary::Buffer) -> Result<(), io::Error> {
        use io::AsyncWriteExt;
        self.write_all(buf.readable()).await?;
        Ok(())
    }
}

impl RecvData for net::tcp::OwnedReadHalf {
    async fn recv_data(&mut self, buf: &mut binary::Buffer) -> Result<usize, io::Error> {
        use io::AsyncReadExt;
        let sz = self.read(buf.writable_mut()).await?;
        buf.advance_write_head(sz);
        Ok(sz)
    }
}
