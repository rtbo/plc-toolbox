pub mod der;
pub mod pki;
pub mod prf;
pub mod rsa;
pub mod x509;

pub enum PubKeyInfo {
    Rsa(usize),
    Ecc(usize),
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
