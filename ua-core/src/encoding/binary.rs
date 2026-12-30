mod buffer;

use std::string::FromUtf8Error;

pub use buffer::Buffer;

#[derive(Debug, thiserror::Error)]
pub enum DecodingError {
    #[error("Header length too large")]
    LenTooLarge,
    #[error("Invalid message type")]
    InvalidMsgType,
    #[error("Expected another message type (expected {expected}, received {received}")]
    UnexpectedMsgType {
        expected: uacp::MsgType,
        received: uacp::MsgType,
    },
    #[error("Invalid data in the stream{}", reason_str(.0))]
    InvalidData(Option<String>),
    #[error("Namespace index not registered in decoding context ({0})")]
    UnregisteredNsIndex(u16),
    #[error("Non-numeric type-id in extension object ({0})")]
    NonNumericId(ua::NodeId),
    #[error("Unexpected end of buffer")]
    UnexpectedEof,
    #[error("This feature is not supported: {0}")]
    UnsupportedFeature(&'static str),
    #[error("A string is not UTF-8 ({0})")]
    Utf8(#[from] FromUtf8Error),
}

fn reason_str(reason: &Option<String>) -> String {
    reason
        .as_ref()
        .map(|r| format!(" ({})", r))
        .unwrap_or_default()
}

pub trait Encode {
    fn encoded_len(&self) -> u32;
    fn encode(&self, buf: &mut Buffer);

    fn to_buffer(&self) -> Buffer {
        let mut buf = Buffer::with_size(self.encoded_len() as usize);
        self.encode(&mut buf);
        buf
    }

    /// Encoded length of a slice body (without the length prefix).
    /// Types implementing `ReprEncoded` override this with a constant-time computation.
    fn slice_encoded_len(items: &[Self]) -> u32
    where
        Self: Sized,
    {
        items.iter().map(Encode::encoded_len).sum()
    }

    /// Encodes a slice body (without the length prefix).
    /// Types implementing `ReprEncoded` override this with a raw byte copy.
    fn encode_slice(items: &[Self], buf: &mut Buffer)
    where
        Self: Sized,
    {
        for item in items {
            item.encode(buf);
        }
    }
}

#[derive(Debug)]
pub struct DecodingCtx {
    ns_type_lookups: Vec<Option<DecodingFn>>,
}

impl Default for DecodingCtx {
    fn default() -> Self {
        let mut ctx = Self::new();
        ctx.register_ns(0, ua::decode_binary_value);
        ctx
    }
}

impl DecodingCtx {
    pub fn new() -> Self {
        Self {
            ns_type_lookups: Vec::new(),
        }
    }

    pub fn register_ns(&mut self, ns_index: u16, lookup_fn: DecodingFn) {
        if ns_index as usize >= self.ns_type_lookups.len() {
            self.ns_type_lookups.resize(ns_index as usize + 1, None);
        }
        self.ns_type_lookups[ns_index as usize] = Some(lookup_fn);
    }

    pub fn get_decoding_fn(&self, ns_index: u16) -> Option<&DecodingFn> {
        self.ns_type_lookups
            .get(ns_index as usize)
            .and_then(|opt| opt.as_ref())
    }
}

pub type DecodingFn = fn(
    buf: &mut Buffer,
    type_numeric_id: u32,
    ctx: &DecodingCtx,
) -> Result<Option<Box<dyn super::Value>>, DecodingError>;

/// Generic decoding function for the body of an extension object of type `T`.
/// Can be registered in the `DecodingCtx` type table.
pub fn decode_value<T>(
    buf: &mut Buffer,
    _type_numeric_id: u32,
    ctx: &DecodingCtx,
) -> Result<Option<Box<dyn super::Value>>, DecodingError>
where
    T: Decode + super::Value,
{
    let value = T::decode(buf, ctx)?;
    Ok(Some(Box::new(value)))
}

pub trait Decode: Sized {
    fn decode(buf: &mut Buffer, ctx: &DecodingCtx) -> Result<Self, DecodingError>;

    /// Decodes `len` consecutive items (without the length prefix).
    /// Types implementing `ReprEncoded` override this with a raw byte copy.
    fn decode_vec(
        buf: &mut Buffer,
        len: usize,
        ctx: &DecodingCtx,
    ) -> Result<Vec<Self>, DecodingError> {
        // Do not trust `len` for the allocation: it comes from the wire.
        // This assumes a one byte length size, which is often incorrect.
        // It is only a preflight check though.
        if len > buf.readable_len() {
            return Err(DecodingError::LenTooLarge);
        }
        let mut items = Vec::new();
        items
            .try_reserve(len)
            .expect("Failed to reserve memory for decoding items");
        for _ in 0..len {
            items.push(Self::decode(buf, ctx)?);
        }
        Ok(items)
    }
}

/// Marker trait for types that are encoded by their own binary representation.
/// This is used to optimize the encoding of arrays of such types,
/// as they can be copied directly from the source buffer to the destination buffer without decoding and re-encoding each element.
///
/// # Safety
/// The type must have no padding and its in-memory layout must be identical to its
/// little-endian wire encoding (so implementations must be limited to little-endian targets).
/// Zeroed memory must also be a valid value, and every bit pattern must be valid.
pub(crate) unsafe trait ReprEncoded: Sized {}

pub(crate) fn repr_decode_vec<T: ReprEncoded>(
    buf: &mut Buffer,
    len: usize,
) -> Result<Vec<T>, DecodingError> {
    let bytes = len
        .checked_mul(std::mem::size_of::<T>())
        .ok_or(DecodingError::LenTooLarge)?;
    check_remaining(buf, bytes)?;
    let mut items: Vec<T> = Vec::with_capacity(len);
    // SAFETY: `ReprEncoded` guarantees zeroed memory is a valid `T`, capacity is `len`,
    // and the bytes view covers exactly the initialized `len` items.
    unsafe {
        std::ptr::write_bytes(items.as_mut_ptr(), 0, len);
        items.set_len(len);
        let dst = std::slice::from_raw_parts_mut(items.as_mut_ptr().cast::<u8>(), bytes);
        buf.get_bytes(dst);
    }
    Ok(items)
}

pub(crate) fn repr_slice_bytes<T: ReprEncoded>(items: &[T]) -> &[u8] {
    // SAFETY: `ReprEncoded` guarantees the layout matches the wire format and has no padding.
    unsafe { std::slice::from_raw_parts(items.as_ptr().cast::<u8>(), std::mem::size_of_val(items)) }
}

/// Overrides the slice methods of `Encode` with a raw byte copy.
/// Must be used inside the `Encode` impl of a type implementing `ReprEncoded`.
macro_rules! repr_slice_methods {
    () => {
        #[cfg(target_endian = "little")]
        fn slice_encoded_len(items: &[Self]) -> u32 {
            std::mem::size_of_val(items) as u32
        }

        #[cfg(target_endian = "little")]
        fn encode_slice(items: &[Self], buf: &mut $crate::encoding::binary::Buffer) {
            buf.put_bytes($crate::encoding::binary::repr_slice_bytes(items));
        }
    };
}
pub(crate) use repr_slice_methods;

pub(crate) fn check_remaining(buf: &mut Buffer, required: usize) -> Result<(), DecodingError> {
    if buf.readable().len() < required {
        return Err(DecodingError::UnexpectedEof);
    }
    Ok(())
}

/// Overrides the slice methods of `Decode` with a raw byte copy.
/// Must be used inside the `Decode` impl of a type implementing `ReprEncoded`.
macro_rules! repr_decode_methods {
    () => {
        #[cfg(target_endian = "little")]
        fn decode_vec(
            buf: &mut crate::encoding::binary::Buffer,
            len: usize,
            _ctx: &$crate::encoding::binary::DecodingCtx,
        ) -> Result<Vec<Self>, $crate::encoding::binary::DecodingError> {
            $crate::encoding::binary::repr_decode_vec(buf, len)
        }
    };
}
pub(crate) use repr_decode_methods;

use crate::{ua, uacp};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ua;

    #[derive(Debug, Clone, Copy, PartialEq, ua_macros::EncodeBinary, ua_macros::DecodeBinary)]
    #[repr(u8)]
    enum SmallCode {
        Value = 0xab,
    }

    #[derive(Debug, Clone, Copy, PartialEq, ua_macros::EncodeBinary, ua_macros::DecodeBinary)]
    #[repr(u16)]
    enum MediumCode {
        Value = 0xcdef,
    }

    fn assert_roundtrip<T>(value: &T)
    where
        T: Encode + Decode + PartialEq + std::fmt::Debug,
    {
        let mut encoded = Buffer::with_size(value.encoded_len() as usize);
        value.encode(&mut encoded);
        assert!(encoded.is_empty() == false);

        let mut buf = encoded.clone();
        let decoded =
            T::decode(&mut buf, &Default::default()).expect("encoded value should decode");
        assert!(buf.is_empty());
        assert_eq!(&decoded, value);

        let mut reencoded = Buffer::with_size(decoded.encoded_len() as usize);
        decoded.encode(&mut reencoded);
        assert_eq!(reencoded.readable(), encoded.readable());
    }

    #[test]
    fn repr_enums_encode_their_discriminants() {
        let small = SmallCode::Value;
        assert_eq!(small.encoded_len(), 1);
        let mut buf = Buffer::with_size(1);
        small.encode(&mut buf);
        assert_eq!(buf.readable(), &[0xab]);
        let mut decoded_buf = buf.clone();
        assert!(matches!(
            SmallCode::decode(&mut decoded_buf, &Default::default()),
            Ok(SmallCode::Value)
        ));

        let medium = MediumCode::Value;
        assert_eq!(medium.encoded_len(), 2);
        let mut buf = Buffer::with_size(2);
        medium.encode(&mut buf);
        assert_eq!(buf.readable(), &[0xef, 0xcd]);
        let mut decoded_buf = buf.clone();
        assert!(matches!(
            MediumCode::decode(&mut decoded_buf, &Default::default()),
            Ok(MediumCode::Value)
        ));

        let large = ua::StatusCode::BadTcpServerTooBusy;
        assert_eq!(large.encoded_len(), 4);
        let mut buf = Buffer::with_size(4);
        large.encode(&mut buf);
        assert_eq!(buf.readable(), &0x807d0000u32.to_le_bytes());
    }

    #[test]
    fn repr_enums_roundtrip() {
        assert_roundtrip(&SmallCode::Value);
        assert_roundtrip(&MediumCode::Value);
        assert_roundtrip(&ua::StatusCode::BadTcpServerTooBusy);
    }

    #[test]
    fn repr_enum_decodes_through_try_from() {
        let mut buf = Buffer::from(&0x807d0000u32.to_le_bytes()[..]);

        assert!(matches!(
            ua::StatusCode::decode(&mut buf, &Default::default()),
            Ok(ua::StatusCode::BadTcpServerTooBusy)
        ));

        let mut buf = Buffer::from(&0x12345678u32.to_le_bytes()[..]);
        assert!(matches!(
            ua::StatusCode::decode(&mut buf, &Default::default()),
            Err(DecodingError::InvalidData(_))
        ));
    }
}
