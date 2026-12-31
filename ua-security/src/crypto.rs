use rand::Rng;

pub mod der;
pub mod prf;
pub mod rsa;

pub enum KeyInfo {
    Rsa(usize),
}

pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;

    let result = sha1::Sha1::digest(data);
    result.into()
}

pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;

    let result = sha2::Sha256::digest(data);
    result.into()
}

pub fn nonce(len: usize) -> Vec<u8> {
    let mut nonce = vec![0u8; len];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut nonce);
    nonce
}

pub trait AsymVerify<'a> : Sized {
    fn new(key: crate::PublicKeyRef<'a>) -> Self;
    fn add_data(&mut self, data: &[u8]);
    fn verify(self, signature: &[u8]) -> bool;

    fn verify_msg(mut self, message: &[u8], signature: &[u8]) -> bool {
        self.add_data(message);
        self.verify(signature)
    }
}

pub trait AsymSign<'a> {
    fn new(key: crate::PrivateKeyRef<'a>) -> Self;
    fn add_data(&mut self, data: &[u8]);
    fn sign(self) -> Vec<u8>;
}
