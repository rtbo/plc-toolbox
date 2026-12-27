
use crate::encoding::binary;

pub type Byte = u8;

impl binary::Encode for Byte {
    binary::repr_slice_methods!();

    fn encoded_len(&self) -> u32 {
        1
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        buf.put_u8(*self)
    }
}

impl binary::Decode for Byte {
    binary::repr_decode_methods!();

    fn decode(
        buf: &mut binary::Buffer,
        _ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 1)?;
        let val = buf.get_u8();
        Ok(val)
    }
}
