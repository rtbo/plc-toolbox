use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{KeyInit, Mac};
use rsa::sha2::{self, Sha256};
use sha1::Sha1;

use crate::{PrivateKeyRef, PublicKeyRef, SymKeys, crypto};

#[derive(Debug)]
pub struct RsaOaep;

impl super::AsymEncryptionAlgo for RsaOaep {
    const URI: &'static str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep";

    fn plain_block_len(key_size: usize) -> usize {
        key_size - 2 * 20 - 2
    }

    fn cipher_block_len(key_size: usize) -> usize {
        key_size
    }

    fn encrypt_block(
        remote_key: PublicKeyRef<'_>,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> usize {
        debug_assert!(plaintext.len() <= Self::plain_block_len(remote_key.size()));
        debug_assert!(ciphertext.len() >= Self::cipher_block_len(remote_key.size()));

        let cipher = remote_key.as_rsa().oaep_encrypt::<Sha1>(plaintext).unwrap();
        ciphertext[..cipher.len()].copy_from_slice(&cipher);
        cipher.len()
    }

    fn decrypt_block(key: PrivateKeyRef<'_>, ciphertext: &[u8], plaintext: &mut [u8]) -> usize {
        debug_assert!(ciphertext.len() == Self::cipher_block_len(key.size()));

        let plain = key.as_rsa().oaep_decrypt::<Sha1>(ciphertext).unwrap();
        debug_assert!(plaintext.len() >= plain.len());

        plaintext[..plain.len()].copy_from_slice(&plain);
        plain.len()
    }
}

#[derive(Debug)]
pub struct RsaSha256;

impl super::AsymSignatureAlgo for RsaSha256 {
    const URI: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    const LEN: usize = 256;

    fn sign_msg(key: PrivateKeyRef<'_>, message: &[u8], buffer: &mut [u8]) -> usize {
        let sign = key.as_rsa().pkcs1v15_sign::<Sha256>(message).unwrap();
        debug_assert!(buffer.len() >= sign.len());
        debug_assert!(sign.len() == Self::LEN);
        buffer[..sign.len()].copy_from_slice(&sign);
        sign.len()
    }

    fn verify_msg(key: PublicKeyRef<'_>, message: &[u8], signature: &[u8]) -> bool {
        key.as_rsa()
            .pkcs1v15_verify::<Sha256>(message, signature)
            .is_ok()
    }
}

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug)]
pub struct Aes256Cbc;

impl super::SymEncryptionAlgo for Aes256Cbc {
    const URI: &'static str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

    const BLOCK_LEN: usize = 16;

    fn encrypt_msg(keys: &SymKeys, message: &mut [u8]) {
        let key = keys.encryption_key();
        let iv = keys.iv();
        debug_assert_eq!(key.len(), 32);
        debug_assert_eq!(iv.len(), Self::BLOCK_LEN);
        debug_assert_eq!(message.len() % Self::BLOCK_LEN, 0);

        let cipher = Aes256CbcEnc::new_from_slices(key, iv)
            .expect("AES256-CBC key and IV must have valid lengths");
        cipher
            .encrypt_padded::<aes::cipher::block_padding::NoPadding>(message, message.len())
            .expect("AES256-CBC encryption must not fail");
    }

    fn decrypt_msg(keys: &SymKeys, message: &mut [u8]) {
        let key = keys.encryption_key();
        let iv = keys.iv();
        debug_assert_eq!(key.len(), 32);
        debug_assert_eq!(iv.len(), Self::BLOCK_LEN);
        debug_assert_eq!(message.len() % Self::BLOCK_LEN, 0);

        let cipher = Aes256CbcDec::new_from_slices(key, iv)
            .expect("AES256-CBC key and IV must have valid lengths");
        cipher
            .decrypt_padded::<aes::cipher::block_padding::NoPadding>(message)
            .expect("AES256-CBC decryption must not fail");
    }
}

#[derive(Debug)]
pub struct HmacSha256;

impl super::SymSignatureAlgo for HmacSha256 {
    const URI: &'static str = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";

    const LEN: usize = 32;

    fn sign_msg(keys: &SymKeys, message: &[u8], signature: &mut [u8]) -> usize {
        let key = keys.signing_key();
        debug_assert_eq!(key.len(), 32);
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        let result = mac.finalize().into_bytes();
        debug_assert!(signature.len() >= result.len());
        debug_assert_eq!(result.len(), Self::LEN);
        signature[..result.len()].copy_from_slice(&result);
        result.len()
    }

    fn verify_msg(keys: &SymKeys, message: &[u8], signature: &[u8]) -> bool {
        let key = keys.signing_key();
        debug_assert_eq!(key.len(), 32);
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        mac.verify_slice(signature).is_ok()
    }
}

#[derive(Debug)]
pub struct Basic256Sha256;

impl super::Algorithms for Basic256Sha256 {
    const URI: &'static str = crate::BASIC256_SHA256_POLICY_URI;

    const SECURE_CHANNEL_NONCE_LEN: usize = 32;

    type AsymEncryption = RsaOaep;
    type AsymSignature = RsaSha256;

    const SIGNATURE_KEY_LEN: usize = 32;
    const ENCRYPTION_KEY_LEN: usize = 32;
    const IV_LEN: usize = 16;

    type SymEncryption = Aes256Cbc;
    type SymSignature = HmacSha256;

    fn derive_keys(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let mut derived_keys = vec![0u8; len];
        crypto::prf::p_sha256(secret, seed, &mut derived_keys);
        derived_keys
    }
}
