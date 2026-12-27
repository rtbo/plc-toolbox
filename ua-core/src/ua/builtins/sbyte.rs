use crate::encoding::binary;

pub type SByte = i8;

impl binary::Encode for SByte {
    binary::repr_slice_methods!();

    fn encoded_len(&self) -> u32 {
        1
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        buf.put_i8(*self)
    }
}

impl binary::Decode for SByte {
    binary::repr_decode_methods!();

    fn decode(
        buf: &mut crate::encoding::binary::Buffer,
        _ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 1)?;
        let val = buf.get_i8();
        Ok(val)
    }
}
