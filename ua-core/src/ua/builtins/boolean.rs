use crate::encoding::binary;

/// Boolean data type, representing a true or false value.
/// Type node Id: `i=1`
pub type Boolean = bool;

impl binary::Encode for Boolean {
    fn encoded_len(&self) -> u32 {
        1
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        buf.put_u8(if *self { 1 } else { 0 })
    }
}

impl binary::Decode for Boolean {
    fn decode(
        buf: &mut binary::Buffer,
        _ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 1)?;
        let val = buf.get_u8();
        Ok(val != 0)
    }
}
