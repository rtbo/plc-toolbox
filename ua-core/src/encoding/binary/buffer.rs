/// A simple buffer where bytes that can be written to and read from.
/// Similar to `BytesMut` but with a simpler API, without implicit resize and no reference counting.
/// 
/// The buffer has a write head and a read head.
/// The write head advances when bytes are written to the buffer, and the read head advances when bytes are read from the buffer.
/// 
/// All numeric values are put and read in little-endian format.
/// 
/// # Safety and soundness
/// It is asserted in debug builds that the write head never exceeds the buffer size, and that the read head never exceeds the write head.
/// Althrough there is no such check in release builds, invalid use of this type will not lead to memory unsafety.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Buffer {
    inner: Vec<u8>,
    read_head: usize,
    write_head: usize,
}

impl std::fmt::Debug for Buffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chunk")
            .field("size", &self.size())
            .field("read_head", &self.read_head)
            .field("write_head", &self.write_head)
            .finish()
    }
}

impl Buffer {
    /// Creates a new buffer with the given size.
    /// The memory is initialized to zero.
    pub fn with_size(size: usize) -> Self {
        Self {
            inner: vec![0; size],
            read_head: 0,
            write_head: 0,
        }
    }

    /// Resize the buffer to the given size.
    /// Read and write heads are adjusted to fit within the new size.
    pub fn resize(&mut self, new_size: usize) {
        self.inner.resize(new_size, 0);
        self.read_head = self.read_head.min(new_size);
        self.write_head = self.write_head.min(new_size);
    }

    /// Reserve additional capacity for the buffer.
    /// The buffer will be resized if necessary. The read and write heads are not changed.
    pub fn reserve(&mut self, additional: usize) {
        let new_size = self.write_head + additional;
        let additional = new_size.saturating_sub(self.inner.len());
        self.inner.reserve(additional);
    }

    /// Extend the buffer with the given bytes.
    /// The buffer will be resized if necessary, and the write head is advanced by the number of bytes copied.
    pub fn extend_with_bytes(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        self.inner.extend_from_slice(bytes);
        self.write_head += bytes.len();
    }

    /// Concat the readable bytes of another buffer to this buffer.
    /// This buffer is grown if necessary, and the write head is advanced by the number of bytes copied.
    pub fn concat(&mut self, other: &Buffer) {
        self.extend_with_bytes(other.readable());
    }

    /// Consume the buffer and return the inner vector.
    pub fn into_inner(self) -> Vec<u8> {
        self.inner
    }

    /// Returns the total size of the buffer.
    pub fn size(&self) -> usize {
        self.inner.len()
    }

    /// Return the length of valid bytes in the buffer.
    /// This is regardless of the read_head
    pub fn len(&self) -> usize {
        self.write_head
    }

    /// Returns a slice of the valid bytes in the buffer.
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner[0..self.write_head]
    }

    /// Get the current read head position
    pub fn read_head(&self) -> usize {
        self.read_head
    }

    /// Get the current write head position
    pub fn write_head(&self) -> usize {
        self.write_head
    }

    /// Reset the read head at given position
    pub fn reset_read_head(&mut self, position: usize) {
        debug_assert!(position <= self.write_head);
        self.read_head = position;
    }

    /// Get a slice of the readable bytes in the buffer, from the read head to the write head.
    pub fn readable(&self) -> &[u8] {
        &self.inner[self.read_head..self.write_head]
    }

    /// Get a mutable slice of the readable bytes in the buffer, from the read head to the write head.
    /// This is useful for in-place encryption
    pub fn readable_mut(&mut self) -> &mut [u8] {
        &mut self.inner[self.read_head..self.write_head]
    }

    /// Get the length of the readable bytes in the buffer, from the read head to the write head.
    pub fn readable_len(&self) -> usize {
        self.write_head - self.read_head
    }

    /// Advance the read head by the given distance.
    pub fn advance_read_head(&mut self, distance: usize) {
        debug_assert!(self.readable_len() >= distance);
        self.read_head += distance;
    }

    /// Check if the buffer is empty, i.e. if the read head is equal to the write head.
    pub fn is_empty(&self) -> bool {
        self.write_head == self.read_head
    }

    /// Get the length of the writable bytes in the buffer, from the write head to the end of the buffer.
    pub fn writable_len(&self) -> usize {
        self.size() - self.write_head
    }

    /// Get a mutable slice of the writable bytes in the buffer, from the write head to the end of the buffer.
    /// This function may be used to write bytes directly into the buffer, and then advance the write head using `advance_write_head`.
    /// Useful for reading data from a socket or file directly into the buffer without intermediate copies.
    pub fn writable_mut(&mut self) -> &mut [u8] {
        &mut self.inner[self.write_head..]
    }

    /// Advance the write head by the given distance.
    pub fn advance_write_head(&mut self, distance: usize) {
        debug_assert!(self.writable_len() >= distance);
        self.write_head += distance;
    }

    /// Reset the write head at the given position.
    pub fn reset_write_head(&mut self, position: usize) {
        debug_assert!(position <= self.len());
        debug_assert!(position >= self.readable_len());
        self.write_head = position;
    }

    /// Split the buffer and return `(readable, writable)`.
    /// This is useful for encoding signature in place.
    /// The user is responsible to advance the write head by the amount of bytes written.
    pub fn split_readable_writable(&mut self) -> (&[u8], &mut [u8]) {
        let (read, write) = self.inner.split_at_mut(self.write_head);
        let read = &read[self.read_head..];
        (read, write)
    }

    /// Split the readable part of the buffer at the given position and return `(before, after)`.
    /// After the call, the write head is moved at position.
    /// This is useful for verifying a signature and removing it from the buffer.
    pub fn split_readable_at(&mut self, position: usize) -> (&[u8], &[u8]) {
        let start = self.read_head;
        let mid = self.read_head + position;
        let end = self.write_head;
        debug_assert!(mid <= end);
        self.write_head = mid;
        self.inner[start..end].split_at(position)
    }

    /// Clear the buffer by resetting the read and write heads to zero.
    /// The underlying memory is not cleared, and the buffer retains its capacity.
    pub fn clear(&mut self) {
        self.read_head = 0;
        self.write_head = 0;
    }

    /// Put a single byte into the buffer at the write head, and advance the write head by one.
    pub fn put_u8(&mut self, value: u8) {
        debug_assert!(self.writable_len() >= 1);
        self.inner[self.write_head] = value;
        self.write_head += 1;
    }

    /// Put a 16-bit unsigned integer into the buffer at the write head, and advance the write head by two.
    pub fn put_u16(&mut self, value: u16) {
        debug_assert!(self.writable_len() >= 2);
        self.inner[self.write_head..self.write_head + 2].copy_from_slice(&value.to_le_bytes());
        self.write_head += 2;
    }

    /// Put a 32-bit unsigned integer into the buffer at the write head, and advance the write head by four.
    pub fn put_u32(&mut self, value: u32) {
        debug_assert!(self.writable_len() >= 4);
        self.inner[self.write_head..self.write_head + 4].copy_from_slice(&value.to_le_bytes());
        self.write_head += 4;
    }

    /// Put a 64-bit unsigned integer into the buffer at the write head, and advance the write head by eight.
    pub fn put_u64(&mut self, value: u64) {
        debug_assert!(self.writable_len() >= 8);
        self.inner[self.write_head..self.write_head + 8].copy_from_slice(&value.to_le_bytes());
        self.write_head += 8;
    }

    /// Put a single signed byte into the buffer at the write head, and advance the write head by one.
    pub fn put_i8(&mut self, value: i8) {
        debug_assert!(self.writable_len() >= 1);
        self.inner[self.write_head] = value as _;
        self.write_head += 1;
    }

    /// Put a 16-bit signed integer into the buffer at the write head, and advance the write head by two.
    pub fn put_i16(&mut self, value: i16) {
        debug_assert!(self.writable_len() >= 2);
        self.inner[self.write_head..self.write_head + 2].copy_from_slice(&value.to_le_bytes());
        self.write_head += 2;
    }

    /// Put a 32-bit signed integer into the buffer at the write head, and advance the write head by four.
    pub fn put_i32(&mut self, value: i32) {
        debug_assert!(self.writable_len() >= 4);
        self.inner[self.write_head..self.write_head + 4].copy_from_slice(&value.to_le_bytes());
        self.write_head += 4;
    }

    /// Put a 64-bit signed integer into the buffer at the write head, and advance the write head by eight.
    pub fn put_i64(&mut self, value: i64) {
        debug_assert!(self.writable_len() >= 8);
        self.inner[self.write_head..self.write_head + 8].copy_from_slice(&value.to_le_bytes());
        self.write_head += 8;
    }

    /// Put a 32-bit floating point number into the buffer at the write head, and advance the write head by four.
    pub fn put_f32(&mut self, value: f32) {
        debug_assert!(self.writable_len() >= 4);
        self.inner[self.write_head..self.write_head + 4].copy_from_slice(&value.to_le_bytes());
        self.write_head += 4;
    }

    /// Put a 64-bit floating point number into the buffer at the write head, and advance the write head by eight.
    pub fn put_f64(&mut self, value: f64) {
        debug_assert!(self.writable_len() >= 8);
        self.inner[self.write_head..self.write_head + 8].copy_from_slice(&value.to_le_bytes());
        self.write_head += 8;
    }

    /// Put a slice of bytes into the buffer at the write head, and advance the write head by the length of the slice.
    pub fn put_bytes(&mut self, src: &[u8]) {
        debug_assert!(self.writable_len() >= src.len());
        let len = src.len();
        self.inner[self.write_head..self.write_head + len].copy_from_slice(src);
        self.write_head += len;
    }

    /// Put `n` times the byte `b` in the writable part.
    /// This method compiles down to an optimized memset.
    /// The write head is advanced by `n`.
    pub fn fill_n(&mut self, n: usize, b: u8) {
        let next = self.write_head + n;
        self.inner[self.write_head .. next].fill(b);
        self.write_head = next;
    }

    /// Get a single byte from the buffer and move the read head by one.
    pub fn get_u8(&mut self) -> u8 {
        debug_assert!(self.readable_len() >= 1);
        let value = self.inner[self.read_head];
        self.read_head += 1;
        value
    }

    /// Get a 16-bit unsigned integer from the buffer and move the read head by two.
    pub fn get_u16(&mut self) -> u16 {
        debug_assert!(self.readable_len() >= 2);
        let bytes: [u8; 2] = self.inner[self.read_head..self.read_head + 2]
            .try_into()
            .unwrap();
        let value = u16::from_le_bytes(bytes);
        self.read_head += 2;
        value
    }

    /// Get a 32-bit unsigned integer from the buffer and move the read head by four.
    pub fn get_u32(&mut self) -> u32 {
        debug_assert!(self.readable_len() >= 4);
        let bytes: [u8; 4] = self.inner[self.read_head..self.read_head + 4]
            .try_into()
            .unwrap();
        let value = u32::from_le_bytes(bytes);
        self.read_head += 4;
        value
    }

    /// Get a 64-bit unsigned integer from the buffer and move the read head by eight.
    pub fn get_u64(&mut self) -> u64 {
        debug_assert!(self.readable_len() >= 8);
        let bytes: [u8; 8] = self.inner[self.read_head..self.read_head + 8]
            .try_into()
            .unwrap();
        let value = u64::from_le_bytes(bytes);
        self.read_head += 8;
        value
    }

    /// Get a single signed byte from the buffer and move the read head by one.
    pub fn get_i8(&mut self) -> i8 {
        debug_assert!(self.readable_len() >= 1);
        let value = self.inner[self.read_head] as _;
        self.read_head += 1;
        value
    }

    /// Get a 16-bit signed integer from the buffer and move the read head by two.
    pub fn get_i16(&mut self) -> i16 {
        debug_assert!(self.readable_len() >= 2);
        let bytes: [u8; 2] = self.inner[self.read_head..self.read_head + 2]
            .try_into()
            .unwrap();
        let value = i16::from_le_bytes(bytes);
        self.read_head += 2;
        value
    }

    /// Get a 32-bit signed integer from the buffer and move the read head by four.
    pub fn get_i32(&mut self) -> i32 {
        debug_assert!(self.readable_len() >= 4);
        let bytes: [u8; 4] = self.inner[self.read_head..self.read_head + 4]
            .try_into()
            .unwrap();
        let value = i32::from_le_bytes(bytes);
        self.read_head += 4;
        value
    }

    /// Get a 64-bit signed integer from the buffer and move the read head by eight.
    pub fn get_i64(&mut self) -> i64 {
        debug_assert!(self.readable_len() >= 8);
        let bytes: [u8; 8] = self.inner[self.read_head..self.read_head + 8]
            .try_into()
            .unwrap();
        let value = i64::from_le_bytes(bytes);
        self.read_head += 8;
        value
    }

    /// Get a 32-bit floating point number from the buffer and move the read head by four.
    pub fn get_f32(&mut self) -> f32 {
        debug_assert!(self.readable_len() >= 4);
        let bytes: [u8; 4] = self.inner[self.read_head..self.read_head + 4]
            .try_into()
            .unwrap();
        let value = f32::from_le_bytes(bytes);
        self.read_head += 4;
        value
    }

    /// Get a 64-bit floating point number from the buffer and move the read head by eight.
    pub fn get_f64(&mut self) -> f64 {
        debug_assert!(self.readable_len() >= 8);
        let bytes: [u8; 8] = self.inner[self.read_head..self.read_head + 8]
            .try_into()
            .unwrap();
        let value = f64::from_le_bytes(bytes);
        self.read_head += 8;
        value
    }

    /// Get a slice of bytes from the buffer and move the read head by the length of the slice.
    pub fn get_bytes(&mut self, dst: &mut [u8]) {
        debug_assert!(self.readable_len() >= dst.len());
        let len = dst.len();
        dst.copy_from_slice(&self.inner[self.read_head..self.read_head + len]);
        self.read_head += len;
    }

    /// Transfer the given number of bytes from this buffer to the destination buffer.
    /// This buffer's read head is advanced by the number of bytes transferred, and the destination buffer's write head is advanced by the same amount.
    pub fn transfer_bytes_to(&mut self, dst: &mut Buffer, len: usize) {
        debug_assert!(self.readable_len() >= len);
        debug_assert!(dst.writable_len() >= len);
        dst.writable_mut()[..len].copy_from_slice(&self.readable()[..len]);
        dst.write_head += len;
        self.read_head += len;
    }

    /// Transfer all readable bytes from this buffer to the destination buffer.
    pub fn drain_bytes_to(&mut self, dst: &mut Buffer) -> usize {
        debug_assert!(dst.writable_len() >= self.readable_len());
        let len = self.readable_len();
        dst.writable_mut()[..len].copy_from_slice(&self.readable());
        dst.write_head += len;
        self.read_head += len;
        len
    }

    /// Transfer the last `len` bytes from this buffer to the destination buffer.
    /// This buffer's write head is decreased by `len`, and the destination buffer's write head is advanced by `len`.
    pub fn transfer_last_bytes_to(&mut self, dst: &mut Buffer, len: usize) {
        debug_assert!(self.len() >= len);
        debug_assert!(dst.writable_len() >= len);
        let bytes = self.as_bytes();
        dst.writable_mut()[..len].copy_from_slice(&bytes[bytes.len() - len..]);
        dst.write_head += len;
        self.write_head -= len;
    }
}

impl From<&[u8]> for Buffer {
    fn from(value: &[u8]) -> Self {
        Self {
            inner: Vec::from(value),
            read_head: 0,
            write_head: value.len(),
        }
    }
}

impl From<Vec<u8>> for Buffer {
    fn from(value: Vec<u8>) -> Self {
        let write_head = value.len();
        Self {
            inner: value,
            read_head: 0,
            write_head,
        }
    }
}
