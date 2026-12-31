use hmac::{KeyInit, Mac};

#[derive(Debug)]
pub struct HmacSha256(hmac::Hmac<sha2::Sha256>);

impl super::SymSignature for HmacSha256 {
    const URI: &'static str = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
    const LEN: usize = 32;

    fn new(key: &[u8]) -> Self {
        Self(hmac::Hmac::new_from_slice(key).expect("HMAC accepts any key length"))
    }

    fn add_data(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn sign(self) -> Vec<u8> {
        self.0.finalize().into_bytes().to_vec()
    }

    fn verify(self, signature: &[u8]) -> bool {
        self.0.verify_slice(signature).is_ok()
    }
}
