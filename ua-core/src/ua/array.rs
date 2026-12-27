use crate::encoding::binary;

impl<T> binary::Encode for &[T]
where
    T: binary::Encode,
{
    fn encoded_len(&self) -> u32 {
        4 + T::slice_encoded_len(self) // length prefix + body
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        buf.put_i32(self.len() as i32);
        T::encode_slice(self, buf);
    }
}

impl<T> binary::Encode for Option<&[T]>
where
    T: binary::Encode,
{
    fn encoded_len(&self) -> u32 {
        match self {
            Some(s) => s.encoded_len(),
            None => 4,
        }
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        match self {
            Some(s) => {
                s.encode(buf);
            }
            None => {
                buf.put_i32(-1);
            }
        }
    }
}

impl<T> binary::Encode for Vec<T>
where
    T: binary::Encode,
{
    fn encoded_len(&self) -> u32 {
        self.as_slice().encoded_len()
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        self.as_slice().encode(buf);
    }
}

impl<T> binary::Encode for Option<Vec<T>>
where
    T: binary::Encode,
{
    fn encoded_len(&self) -> u32 {
        match self {
            Some(s) => s.encoded_len(),
            None => 4,
        }
    }

    fn encode(&self, buf: &mut binary::Buffer) {
        match self {
            Some(s) => {
                s.encode(buf);
            }
            None => {
                buf.put_i32(-1);
            }
        }
    }
}

fn check_len(len: i32) -> Result<(), binary::DecodingError> {
    if len < -1 {
        Err(binary::DecodingError::InvalidData(Some(format!(
            "array length of {} bytes",
            len
        ))))
    } else {
        Ok(())
    }
}

impl<T> binary::Decode for Vec<T>
where
    T: binary::Decode,
{
    fn decode(
        buf: &mut crate::encoding::binary::Buffer,
        ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 4)?;
        let len = buf.get_i32();
        if len == -1 {
            return Ok(Vec::new());
        }
        check_len(len)?;
        T::decode_vec(buf, len as usize, ctx)
    }
}

impl<T> binary::Decode for Option<Vec<T>>
where
    T: binary::Decode,
{
    fn decode(
        buf: &mut crate::encoding::binary::Buffer,
        ctx: &binary::DecodingCtx,
    ) -> Result<Self, binary::DecodingError> {
        binary::check_remaining(buf, 4)?;
        let len = buf.get_i32();
        if len == -1 {
            return Ok(None);
        }
        check_len(len)?;
        let vec = T::decode_vec(buf, len as usize, ctx)?;
        Ok(Some(vec))
    }
}
