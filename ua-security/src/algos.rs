#![allow(dead_code)]

mod basic256sha256;

pub use basic256sha256::Basic256Sha256;
use ua_core::encoding::binary;

use super::SymKeys;
use crate::{PrivateKeyRef, PublicKeyRef, crypto};

impl SymKeys {
    fn signing_key(&self) -> &[u8] {
        &self.derived_keys[0..self.signature_key_len]
    }
    fn encryption_key(&self) -> &[u8] {
        &self.derived_keys[self.signature_key_len..self.signature_key_len + self.encryption_key_len]
    }
    fn iv(&self) -> &[u8] {
        &self.derived_keys[self.signature_key_len + self.encryption_key_len..]
    }
}

pub trait AsymSignatureAlgo {
    const URI: &'static str;

    /// The length of the signature in bytes
    const LEN: usize;

    fn sign_msg(key: PrivateKeyRef<'_>, message: &[u8], buffer: &mut [u8]) -> usize;
    fn verify_msg(remote_key: PublicKeyRef<'_>, message: &[u8], signature: &[u8]) -> bool;
}

pub trait AsymEncryptionAlgo {
    const URI: &'static str;

    fn plain_block_len(key_size: usize) -> usize;
    fn cipher_block_len(key_size: usize) -> usize;

    fn encrypt_block(
        remote_key: PublicKeyRef<'_>,
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> usize;
    fn decrypt_block(key: PrivateKeyRef<'_>, ciphertext: &[u8], plaintext: &mut [u8]) -> usize;
}

pub trait SymSignatureAlgo {
    const URI: &'static str;

    /// The length of the signature in bytes
    const LEN: usize;

    fn sign_msg(keys: &SymKeys, message: &[u8], buffer: &mut [u8]) -> usize;
    fn verify_msg(keys: &SymKeys, message: &[u8], signature: &[u8]) -> bool;
}

pub trait SymEncryptionAlgo {
    const URI: &'static str;

    const BLOCK_LEN: usize;

    fn encrypt_msg(keys: &SymKeys, message: &mut [u8]);
    fn decrypt_msg(keys: &SymKeys, message: &mut [u8]);
}

pub trait Algorithms: Sized {
    const URI: &'static str;

    /// The length of the secure channel nonce in bytes
    const SECURE_CHANNEL_NONCE_LEN: usize;

    type AsymEncryption: AsymEncryptionAlgo;
    type AsymSignature: AsymSignatureAlgo;

    /// The length of the symmetric signature key in bytes
    const SIGNATURE_KEY_LEN: usize;
    /// The length of the symmetric encryption key in bytes
    const ENCRYPTION_KEY_LEN: usize;
    /// The length of the symmetric initialization vector in bytes
    const IV_LEN: usize = Self::SymEncryption::BLOCK_LEN;

    type SymEncryption: SymEncryptionAlgo;
    type SymSignature: SymSignatureAlgo;

    /// Perform the key derivation and store the derived keys in the policy
    fn derive_keys(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8>;

    // PROVIDED FUNCTIONS //

    fn secure_channel_nonce() -> Vec<u8> {
        crypto::nonce(Self::SECURE_CHANNEL_NONCE_LEN)
    }

    fn sym_keys(secret: &[u8], seed: &[u8]) -> SymKeys {
        let derived_keys = Self::derive_keys(
            secret,
            seed,
            Self::SIGNATURE_KEY_LEN + Self::ENCRYPTION_KEY_LEN + Self::IV_LEN,
        );
        SymKeys {
            derived_keys,
            signature_key_len: Self::SIGNATURE_KEY_LEN,
            encryption_key_len: Self::ENCRYPTION_KEY_LEN,
        }
    }

    fn asym_padding_len(key_size: usize, plain_len: usize) -> usize {
        let plain_block_len = Self::AsymEncryption::plain_block_len(key_size);
        let signature_len = Self::AsymSignature::LEN;
        plain_block_len - (plain_len + signature_len + 1) % plain_block_len
    }

    fn asym_padded_signed_encrypted_len(remote_key_size: usize, plain_len: usize) -> usize {
        let plain_block_len = Self::AsymEncryption::plain_block_len(remote_key_size);
        let cipher_block_len = Self::AsymEncryption::cipher_block_len(remote_key_size);
        let signature_len = Self::AsymSignature::LEN;

        padded_signed_encrypt_len(plain_len, plain_block_len, cipher_block_len, signature_len)
    }

    fn asym_sign(key: PrivateKeyRef<'_>, buf: &mut binary::Buffer) {
        let (message, buffer) = buf.split_readable_writable();
        let len = Self::AsymSignature::sign_msg(key, message, buffer);
        buf.advance_write_head(len);
    }

    fn asym_verify(
        remote_key: PublicKeyRef<'_>,
        buf: &mut binary::Buffer,
    ) -> Result<(), crate::Error> {
        let signature_len = Self::AsymSignature::LEN;
        if buf.readable_len() <= signature_len {
            eprintln!(
                "Buffer too short for signature verification: readable_len={}, signature_len={}",
                buf.readable_len(),
                signature_len
            );
            return Err(todo!());
        }
        let message_len = buf.readable_len() - signature_len;
        let (message, signature) = buf.split_readable_at(message_len);
        if Self::AsymSignature::verify_msg(remote_key, message, signature) {
            Ok(())
        } else {
            eprintln!(
                "Signature verification failed: message_len={}, signature_len={}",
                message_len, signature_len
            );
            Err(todo!())
        }
    }

    fn asym_pad_sign_encrypt(
        key: PrivateKeyRef<'_>,
        remote_key: PublicKeyRef<'_>,
        plain: &mut binary::Buffer,
        cipher: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        debug_assert!(encrypt_start <= plain.readable_len());

        let remote_key_size = remote_key.size();

        // Fill the footer: padding_len byte + padding_len bytes of pad_byte
        let padding_len =
            Self::asym_padding_len(remote_key_size, plain.readable_len() - encrypt_start);
        debug_assert!(padding_len < 255);
        let pad_byte = padding_len as u8;
        plain.fill_n(padding_len + 1, pad_byte);

        // Write signature after padding
        Self::asym_sign(key, plain);

        // copy the clear headers to the cipher buffer
        plain.transfer_bytes_to(cipher, encrypt_start);

        // then encrypt the rest of the buffer block by block
        let plain_block_len = Self::AsymEncryption::plain_block_len(remote_key_size);
        let cipher_block_len = Self::AsymEncryption::cipher_block_len(remote_key_size);

        debug_assert_eq!(plain.readable_len() % plain_block_len, 0);

        for block in plain.readable().chunks(plain_block_len) {
            let sz = Self::AsymEncryption::encrypt_block(remote_key, block, cipher.writable_mut());
            debug_assert_eq!(sz, cipher_block_len);
            cipher.advance_write_head(sz);
        }
    }

    fn asym_decrypt_verify_unpad(
        key: PrivateKeyRef<'_>,
        remote_key: PublicKeyRef<'_>,
        cipher_buf: &mut binary::Buffer,
        plain_buf: &mut binary::Buffer,
    ) -> Result<(), crate::Error> {
        let local_key_size = key.size();
        let plain_block_len = Self::AsymEncryption::plain_block_len(local_key_size);
        let cipher_block_len = Self::AsymEncryption::cipher_block_len(local_key_size);

        if (cipher_buf.readable_len() % cipher_block_len) != 0 {
            eprintln!(
                "Cipher buffer length is not a multiple of cipher block length: readable_len={}, cipher_block_len={}",
                cipher_buf.readable_len(),
                cipher_block_len
            );
            return Err(todo!());
        }

        for block in cipher_buf.readable().chunks(cipher_block_len) {
            let sz = Self::AsymEncryption::decrypt_block(key, block, plain_buf.writable_mut());
            debug_assert_eq!(sz, plain_block_len);
            plain_buf.advance_write_head(sz);
        }

        Self::asym_verify(remote_key, plain_buf)?;

        let padding_len = plain_buf.readable()[plain_buf.readable_len() - 1] as usize;
        if padding_len >= plain_block_len {
            eprintln!(
                "Padding length is greater than or equal to the block length: padding_len={}, block_len={}",
                padding_len, plain_block_len
            );
            return Err(todo!());
        }
        plain_buf.split_readable_at(plain_buf.readable_len() - 1 - padding_len);

        Ok(())
    }

    fn sym_signencrypt_max_body_len(
        max_send_len: usize,
        plain_headers_len: usize,
        cipher_headers_len: usize,
    ) -> usize {
        let block_len = Self::SymEncryption::BLOCK_LEN;
        let signature_len = Self::SymSignature::LEN;
        signencrypt_max_body_len(
            max_send_len,
            plain_headers_len,
            cipher_headers_len,
            block_len,
            block_len,
            signature_len,
        )
    }

    fn sym_padded_signed_encrypted_len(plain_len: usize) -> usize {
        let block_len = Self::SymEncryption::BLOCK_LEN;
        let signature_len = Self::SymSignature::LEN;

        padded_signed_encrypt_len(plain_len, block_len, block_len, signature_len)
    }

    fn sym_sign(keys: &SymKeys, buf: &mut binary::Buffer) {
        let (message, buffer) = buf.split_readable_writable();
        let len = Self::SymSignature::sign_msg(keys, message, buffer);
        buf.advance_write_head(len);
    }

    fn sym_verify(keys: &SymKeys, buf: &mut binary::Buffer) -> Result<(), crate::Error> {
        let signature_len = Self::SymSignature::LEN;
        if buf.readable_len() < signature_len {
            eprintln!(
                "Buffer too short for symmetric signature verification: readable_len={}, signature_len={}",
                buf.readable_len(),
                signature_len
            );
            return Err(todo!());
        }
        let message_len = buf.readable_len() - signature_len;
        let (message, signature) = buf.split_readable_at(message_len);
        if Self::SymSignature::verify_msg(keys, message, signature) {
            Ok(())
        } else {
            eprintln!(
                "Symmetric signature verification failed: message_len={}, signature_len={}",
                message_len, signature_len
            );
            Err(todo!())
        }
    }

    fn sym_pad_sign_encrypt(keys: &SymKeys, buf: &mut binary::Buffer, encrypt_start: usize) {
        let block_len = Self::SymEncryption::BLOCK_LEN;
        let signature_len = Self::SymSignature::LEN;

        // Fill the footer: padding_len byte + padding_len bytes of pad_byte
        let padding_len = padding_len(buf.readable_len() - encrypt_start, block_len, signature_len);
        debug_assert!(padding_len < 255);
        let pad_byte = padding_len as u8;
        buf.fill_n(padding_len + 1, pad_byte);

        Self::sym_sign(keys, buf);

        let message = &mut buf.readable_mut()[encrypt_start..];
        Self::SymEncryption::encrypt_msg(keys, message);
    }

    fn sym_decrypt_verify_unpad(
        keys: &SymKeys,
        buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) -> Result<(), crate::Error> {
        let block_len = Self::SymEncryption::BLOCK_LEN;

        let encrypted = &mut buf.readable_mut()[encrypt_start..];
        if (encrypted.len() % block_len) != 0 {
            eprintln!(
                "Encrypted buffer length is not a multiple of block length: encrypted_len={}, block_len={}",
                encrypted.len(),
                block_len
            );
            return Err(todo!());
        }
        Self::SymEncryption::decrypt_msg(keys, encrypted);

        Self::sym_verify(keys, buf)?;

        let padding_len = buf.readable()[buf.readable_len() - 1] as usize;
        buf.split_readable_at(buf.readable_len() - 1 - padding_len);

        Ok(())
    }
}

fn signencrypt_max_body_len(
    max_send_len: usize,
    plain_headers_len: usize,
    cipher_headers_len: usize,
    plain_block_len: usize,
    cipher_block_len: usize,
    signature_len: usize,
) -> usize {
    plain_block_len
        * (max_send_len - plain_headers_len - signature_len - 1).div_euclid(cipher_block_len)
        - cipher_headers_len
}

fn padding_len(plain_len: usize, plain_block_len: usize, signature_len: usize) -> usize {
    plain_block_len - (plain_len + signature_len + 1) % plain_block_len
}

fn padded_signed_encrypt_len(
    plain_len: usize,
    plain_block_len: usize,
    cipher_block_len: usize,
    signature_len: usize,
) -> usize {
    let padding_len = padding_len(plain_len, plain_block_len, signature_len);
    let total_plain_len = plain_len + padding_len + 1 + signature_len;
    debug_assert_eq!(total_plain_len % plain_block_len, 0);
    let num_blocks = total_plain_len / plain_block_len;

    num_blocks * cipher_block_len
}
