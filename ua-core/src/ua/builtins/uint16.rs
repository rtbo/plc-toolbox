use crate::encoding::binary;

pub type UInt16 = u16;

impl binary::Encode for UInt16 {
    binary::repr_slice_methods!();

    fn encoded_len(&self) -> u32 {
        2
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        buf.put_u16(*self)
    }
}

impl binary::Decode for UInt16 {
    binary::repr_decode_methods!();

    fn decode(
        buf: &mut crate::encoding::binary::Buffer,
        _ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 2)?;
        let val = buf.get_u16();
        Ok(val)
    }
}
