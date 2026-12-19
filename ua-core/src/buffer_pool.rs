use tokio::sync::Mutex;

use crate::encoding::binary;

#[derive(Debug)]
pub struct BufferPool {
    pool: Mutex<Vec<binary::Buffer>>,
    max_pool_size: usize,
    buffer_size: usize,
}

impl BufferPool {
    /// Creates a new buffer pool with the specified maximum pool size and buffer size.
    /// The pool is initially empty and will grow up to the maximum pool size as buffers are released.
    pub fn new(max_pool_size: usize, buffer_size: usize) -> Self {
        let pool = Vec::with_capacity(max_pool_size);
        Self {
            pool: Mutex::new(pool),
            buffer_size,
            max_pool_size,
        }
    }

    /// Returns the buffer size used by the pool.
    pub fn buffer_size(&self) -> usize {
        self.buffer_size
    }

    /// Acquires a buffer from the pool. If the pool is empty, a new buffer with the specified capacity is created.
    pub async fn acquire(&self) -> binary::Buffer {
        let mut pool = self.pool.lock().await;
        if let Some(buffer) = pool.pop() {
            buffer
        } else {
            binary::Buffer::with_size(self.buffer_size)
        }
    }

    /// Releases a buffer back to the pool.
    /// The buffer is dropped if the pool has reached its maximum size or if it does not have the desired size.
    pub async fn release(&self, mut buffer: binary::Buffer) {
        let mut pool = self.pool.lock().await;
        if pool.len() < self.max_pool_size && buffer.size() == self.buffer_size {
            buffer.clear();
            pool.push(buffer);
        }
    }

    pub async fn with_buffer<F, R>(&self, f: F) -> R
    where
        F: AsyncFnOnce(&mut binary::Buffer) -> R,
    {
        let mut buffer = self.acquire().await;
        let result = f(&mut buffer).await;
        self.release(buffer).await;
        result
    }
}
