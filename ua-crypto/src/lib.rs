pub mod der;
pub mod pki;
// pub mod x509;

pub trait EncryptionAlgo {
    const URI: &'static str;

    fn block_len(&self) -> usize;
    fn encrypt(&self, plaintext: &[u8], ciphertext: &mut [u8]);
    fn decrypt(&self, ciphertext: &[u8], plaintext: &mut [u8]);
}

pub trait SignatureAlgo {
    const URI: &'static str;

    fn sign(&self, message: &[u8], signature: &mut [u8]);
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
}

pub trait SecurityPolicy : Sized {
    const URI: &'static str;

    type Encryption: EncryptionAlgo;
    type Signature: SignatureAlgo;

    const NONCE_LENGTH: usize;
 
    fn sym_signature(&self) -> &Self::Signature;
    fn sym_encryption(&self) -> &Self::Encryption;

    fn asym_signature(&self) -> &Self::Signature;
    fn asym_encryption(&self) -> &Self::Encryption;
}
