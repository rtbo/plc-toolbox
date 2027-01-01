mod basic256sha256;

pub use basic256sha256::Basic256Sha256;
use ua_core::encoding::binary;

use super::SymKeys;
use crate::crypto::{
    self, AsymDecrypt as _, AsymEncrypt as _, AsymSign as _, AsymVerify as _, SymCipher as _,
    SymSignature as _,
};
use crate::pki::{CertificateChain, CertificateParts};
use crate::{PrivateKeyRef, PublicKeyRef, pki};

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

/// The set of algorithms of a security policy
pub trait Algorithms: Sized {
    /// The length of the secure channel nonce in bytes
    const SECURE_CHANNEL_NONCE_LEN: usize;

    type AsymSign<'a>: crypto::AsymSign<'a>;
    type AsymVerify<'a>: crypto::AsymVerify<'a>;
    type AsymEncrypt<'a>: crypto::AsymEncrypt<'a>;
    type AsymDecrypt<'a>: crypto::AsymDecrypt<'a>;

    /// The length of the symmetric signature key in bytes
    const SIGNATURE_KEY_LEN: usize;
    /// The length of the symmetric encryption key in bytes
    const ENCRYPTION_KEY_LEN: usize;
    /// The length of the symmetric initialization vector in bytes
    const IV_LEN: usize = Self::SymCipher::BLOCK_LEN;

    const CERT_SIGNATURE_ALGO: pki::SignatureAlgorithm;
    /// Minimum asymmetric key size in bits
    const MIN_ASYM_KEY_SIZE: usize;
    /// Maximum asymmetric key size in bits
    const MAX_ASYM_KEY_SIZE: usize;

    type SymCipher: crypto::SymCipher;
    type SymSignature: crypto::SymSignature;

    /// Perform the key derivation and store the derived keys in the policy
    fn derive_keys(secret: &[u8], seed: &[u8], len: usize) -> Vec<u8>;

    // PROVIDED FUNCTIONS //

    fn check_certificate_chain(chain: &CertificateChain) -> crate::Result<()> {
        let mut min_keysize = Self::MIN_ASYM_KEY_SIZE;
        let max_keysize = Self::MAX_ASYM_KEY_SIZE;
        for cert in chain.certs() {
            if cert.signature_algorithm() != Self::CERT_SIGNATURE_ALGO {
                return Err(crate::Error::CertificatePolicyCheckFailed);
            }
            let keysize = cert.parse_public_key()?.as_ref().size();
            if keysize < min_keysize || keysize > max_keysize {
                return Err(crate::Error::CertificatePolicyCheckFailed);
            }
            min_keysize = keysize;
        }

        Ok(())
    }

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

    fn asym_signature_len(key: PrivateKeyRef<'_>) -> usize {
        Self::AsymSign::new(key).signature_len()
    }

    fn asym_padded_signed_encrypted_len(
        key: PrivateKeyRef<'_>,
        remote_key: PublicKeyRef<'_>,
        plain_len: usize,
    ) -> usize {
        let encrypt = Self::AsymEncrypt::new(remote_key);
        let cipher_block_len = encrypt.cipher_block_len();

        padded_signed_encrypt_len(
            plain_len,
            encrypt.plain_block_len(),
            cipher_block_len,
            Self::asym_signature_len(key),
            asym_footer_len(cipher_block_len),
        )
    }

    fn asym_sign(key: PrivateKeyRef<'_>, buf: &mut binary::Buffer) {
        let (message, buffer) = buf.split_readable_writable();
        let signature = Self::AsymSign::new(key).sign_msg(message);
        buffer[..signature.len()].copy_from_slice(&signature);
        buf.advance_write_head(signature.len());
    }

    fn asym_verify(
        remote_key: PublicKeyRef<'_>,
        buf: &mut binary::Buffer,
    ) -> Result<(), crate::Error> {
        let verifier = Self::AsymVerify::new(remote_key);
        let signature_len = verifier.signature_len();
        if buf.readable_len() <= signature_len {
            return Err(crate::Error::ReceivedBufferTooShort);
        }
        let message_len = buf.readable_len() - signature_len;
        let (message, signature) = buf.split_readable_at(message_len);
        if verifier.verify_msg(message, signature) {
            Ok(())
        } else {
            Err(crate::Error::SignatureVerificationFailed)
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

        let encrypt = Self::AsymEncrypt::new(remote_key);
        let plain_block_len = encrypt.plain_block_len();
        let cipher_block_len = encrypt.cipher_block_len();

        // Fill the footer (OPC UA Part 6, 6.7.2): PaddingSize byte, padding_len bytes of padding,
        // and ExtraPaddingSize (the high byte of the padding length) for large keys
        let footer_len = asym_footer_len(cipher_block_len);
        let padding_len = padding_len(
            plain.readable_len() - encrypt_start,
            plain_block_len,
            Self::asym_signature_len(key),
            footer_len,
        );
        let [low, high] = (padding_len as u16).to_le_bytes();
        plain.fill_n(padding_len + 1, low);
        if footer_len == 2 {
            plain.fill_n(1, high);
        }

        // Write signature after padding
        Self::asym_sign(key, plain);

        // copy the clear headers to the cipher buffer
        plain.transfer_bytes_to(cipher, encrypt_start);

        // then encrypt the rest of the buffer block by block
        debug_assert_eq!(plain.readable_len() % plain_block_len, 0);

        for block in plain.readable().chunks(plain_block_len) {
            let sz = encrypt.encrypt_block(block, cipher.writable_mut());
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
        let decrypt = Self::AsymDecrypt::new(key);
        let plain_block_len = decrypt.plain_block_len();
        let cipher_block_len = decrypt.cipher_block_len();

        if (cipher_buf.readable_len() % cipher_block_len) != 0 {
            return Err(crate::Error::BlockSizeMismatch(
                "Received buffer length is not a multiple of asymmetric cipher block length",
            ));
        }

        for block in cipher_buf.readable().chunks(cipher_block_len) {
            let sz = decrypt.decrypt_block(block, plain_buf.writable_mut())?;
            plain_buf.advance_write_head(sz);
        }

        Self::asym_verify(remote_key, plain_buf)?;

        strip_padding(
            plain_buf,
            asym_footer_len(cipher_block_len),
            plain_block_len,
        )
    }

    fn sym_signencrypt_max_body_len(
        max_send_len: usize,
        plain_headers_len: usize,
        cipher_headers_len: usize,
    ) -> usize {
        let block_len = Self::SymCipher::BLOCK_LEN;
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
        let block_len = Self::SymCipher::BLOCK_LEN;
        let signature_len = Self::SymSignature::LEN;

        padded_signed_encrypt_len(plain_len, block_len, block_len, signature_len, 1)
    }

    fn sym_sign(keys: &SymKeys, buf: &mut binary::Buffer) {
        let (message, buffer) = buf.split_readable_writable();
        let signature = Self::SymSignature::new(keys.signing_key()).sign_msg(message);
        buffer[..signature.len()].copy_from_slice(&signature);
        buf.advance_write_head(signature.len());
    }

    fn sym_verify(keys: &SymKeys, buf: &mut binary::Buffer) -> Result<(), crate::Error> {
        let signature_len = Self::SymSignature::LEN;
        if buf.readable_len() < signature_len {
            return Err(crate::Error::ReceivedBufferTooShort);
        }
        let message_len = buf.readable_len() - signature_len;
        let (message, signature) = buf.split_readable_at(message_len);
        if Self::SymSignature::new(keys.signing_key()).verify_msg(message, signature) {
            Ok(())
        } else {
            Err(crate::Error::SignatureVerificationFailed)
        }
    }

    fn sym_pad_sign_encrypt(keys: &SymKeys, buf: &mut binary::Buffer, encrypt_start: usize) {
        let block_len = Self::SymCipher::BLOCK_LEN;
        let signature_len = Self::SymSignature::LEN;

        // Fill the footer: padding_len byte + padding_len bytes of pad_byte
        let padding_len = padding_len(
            buf.readable_len() - encrypt_start,
            block_len,
            signature_len,
            1,
        );
        debug_assert!(padding_len <= u8::MAX as usize);
        let pad_byte = padding_len as u8;
        buf.fill_n(padding_len + 1, pad_byte);

        Self::sym_sign(keys, buf);

        let message = &mut buf.readable_mut()[encrypt_start..];
        Self::SymCipher::new(keys.encryption_key(), keys.iv()).encrypt(message);
    }

    fn sym_decrypt_verify_unpad(
        keys: &SymKeys,
        buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) -> Result<(), crate::Error> {
        let block_len = Self::SymCipher::BLOCK_LEN;

        let encrypted = &mut buf.readable_mut()[encrypt_start..];
        if (encrypted.len() % block_len) != 0 {
            return Err(crate::Error::BlockSizeMismatch(
                "Received buffer length is not a multiple of symmetric cipher block length",
            ));
        }
        Self::SymCipher::new(keys.encryption_key(), keys.iv()).decrypt(encrypted);

        Self::sym_verify(keys, buf)?;

        strip_padding(buf, 1, block_len)
    }
}

/// Number of footer bytes besides the padding: PaddingSize, and ExtraPaddingSize
/// when the encryption key is larger than 2048 bits.
fn asym_footer_len(cipher_block_len: usize) -> usize {
    if cipher_block_len > 256 { 2 } else { 1 }
}

/// Remove the padding and its size from the end of the buffer
fn strip_padding(
    buf: &mut binary::Buffer,
    footer_len: usize,
    plain_block_len: usize,
) -> Result<(), crate::Error> {
    let data = buf.readable();
    let Some(footer_start) = data.len().checked_sub(footer_len) else {
        return Err(crate::Error::InvalidPaddingLen);
    };
    // With an ExtraPaddingSize, the preceding byte is either a padding byte or PaddingSize,
    // both hold the low byte of the padding length.
    let padding_len = if footer_len == 2 {
        u16::from_le_bytes([data[footer_start], data[footer_start + 1]]) as usize
    } else {
        data[footer_start] as usize
    };

    match data.len().checked_sub(padding_len + footer_len) {
        Some(len) if padding_len <= plain_block_len => {
            buf.split_readable_at(len);
            Ok(())
        }
        _ => Err(crate::Error::InvalidPaddingLen),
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

fn padding_len(
    plain_len: usize,
    plain_block_len: usize,
    signature_len: usize,
    footer_len: usize,
) -> usize {
    plain_block_len - (plain_len + signature_len + footer_len) % plain_block_len
}

fn padded_signed_encrypt_len(
    plain_len: usize,
    plain_block_len: usize,
    cipher_block_len: usize,
    signature_len: usize,
    footer_len: usize,
) -> usize {
    let padding_len = padding_len(plain_len, plain_block_len, signature_len, footer_len);
    let total_plain_len = plain_len + padding_len + footer_len + signature_len;
    debug_assert_eq!(total_plain_len % plain_block_len, 0);
    let num_blocks = total_plain_len / plain_block_len;

    num_blocks * cipher_block_len
}
