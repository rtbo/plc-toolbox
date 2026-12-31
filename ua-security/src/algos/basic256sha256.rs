use sha2::Sha256;

use crate::crypto::{self, aes, hmac, rsa};

#[derive(Debug)]
pub struct Basic256Sha256;

impl super::Algorithms for Basic256Sha256 {
    const URI: &'static str = crate::BASIC256_SHA256_POLICY_URI;

    const SECURE_CHANNEL_NONCE_LEN: usize = 32;

    type AsymSign<'a> = rsa::RsaPkcs1v15Sign<'a, Sha256>;
    type AsymVerify<'a> = rsa::RsaPkcs1v15Verify<'a, Sha256>;
    type AsymEncrypt<'a> = rsa::RsaOaepEncrypt<'a>;
    type AsymDecrypt<'a> = rsa::RsaOaepDecrypt<'a>;

    const SIGNATURE_KEY_LEN: usize = 32;
    const ENCRYPTION_KEY_LEN: usize = 32;
    const IV_LEN: usize = 16;

    type SymCipher = aes::Aes256Cbc;
    type SymSignature = hmac::HmacSha256;

    fn derive_keys(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let mut derived_keys = vec![0u8; len];
        crypto::prf::p_sha256(secret, seed, &mut derived_keys);
        derived_keys
    }
}
