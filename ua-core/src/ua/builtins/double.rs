
use crate::encoding::binary;

pub type Double = f64;

impl binary::Encode for Double {
    binary::repr_slice_methods!();

    fn encoded_len(&self) -> u32 {
        8
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        buf.put_f64(*self)
    }
}

impl binary::Decode for Double {
    binary::repr_decode_methods!();

    fn decode(
        buf: &mut binary::Buffer,
        _ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 8)?;
        let val = buf.get_f64();
        Ok(val)
    }
}
