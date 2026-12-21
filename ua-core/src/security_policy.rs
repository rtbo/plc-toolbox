use crate::encoding::binary;
use crate::ua;
use crate::uasc::{self, SymmetricSecurityHeader};

#[cfg(feature = "crypto")]
use ua_crypto::{EncryptionAlgo, SecurityPolicy as _, SignatureAlgo};

#[derive(Debug)]
pub enum SecurityPolicy {
    None,
    #[cfg(feature = "crypto")]
    Basic256Sha256(ua_crypto::Basic256Sha256Policy),
}

impl SecurityPolicy {
    pub fn new(
        uri: &str,
        remote_certificate_der: Vec<u8>,
        local_certificate_der: Vec<u8>,
        priv_key_der: &[u8],
    ) -> Result<Self, ua::StatusCode> {
        match uri {
            "" | "http://opcfoundation.org/UA/SecurityPolicy#None" => Ok(SecurityPolicy::None),

            #[cfg(feature = "crypto")]
            ua_crypto::BASIC256_SHA256_POLICY_URI => Ok(SecurityPolicy::Basic256Sha256(
                ua_crypto::Basic256Sha256Policy::new(
                    remote_certificate_der,
                    local_certificate_der,
                    priv_key_der,
                ),
            )),
            _ => {
                println!("Unsupported security policy URI: {}", uri);
                Err(ua::StatusCode::BadUnexpectedError)
            }
        }
    }

    pub fn uri(&self) -> &'static str {
        match self {
            SecurityPolicy::None => "http://opcfoundation.org/UA/SecurityPolicy#None",
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(_policy) => ua_crypto::BASIC256_SHA256_POLICY_URI,
        }
    }

    pub fn local_certificate(&self) -> &[u8] {
        match self {
            SecurityPolicy::None => &[],
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => policy.local_certificate(),
        }
    }

    pub fn remote_certificate(&self) -> &[u8] {
        match self {
            SecurityPolicy::None => &[],
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => policy.remote_certificate(),
        }
    }

    pub fn opn_signature_len(&self) -> usize {
        match self {
            SecurityPolicy::None => 0,
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => Self::asym_signature_len(policy),
        }
    }

    pub fn opn_padded_signed_encrypted_len(&self, plain_body_len: usize) -> usize {
        match self {
            SecurityPolicy::None => 0,
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => {
                Self::asym_padded_signed_encrypted_len(policy, plain_body_len)
            }
        }
    }

    pub fn opn_sign(&self, buf: &mut binary::Buffer) {
        match self {
            SecurityPolicy::None => {}
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => Self::asym_sign(policy, buf),
        }
    }

    pub fn opn_verify_signature(&self, buf: &mut binary::Buffer) -> Result<(), ua::StatusCode> {
        match self {
            SecurityPolicy::None => Ok(()),
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => Self::asym_verify_signature(policy, buf),
        }
    }

    pub fn opn_pad_sign_encrypt(
        &self,
        plain_buf: &mut binary::Buffer,
        cipher_buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        match self {
            SecurityPolicy::None => {}
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => {
                Self::asym_pad_sign_encrypt(policy, plain_buf, cipher_buf, encrypt_start)
            }
        }
    }

    pub fn opn_decrypt_verify_signature_unpad(
        &self,
        cipher_buf: &mut binary::Buffer,
        plain_buf: &mut binary::Buffer,
    ) -> Result<(), ua::StatusCode> {
        match self {
            SecurityPolicy::None => Ok(()),
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => {
                Self::asym_decrypt_verify_signature_unpad(policy, cipher_buf, plain_buf)
            }
        }
    }

    pub fn max_body_size(&self, max_send_size: usize) -> usize {
        match self {
            SecurityPolicy::None => {
                max_send_size
                    - uasc::Header::LEN as usize
                    - SymmetricSecurityHeader::LEN as usize
                    - uasc::SequenceHeader::LEN as usize
            }
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => Self::sym_max_body_len(policy, max_send_size),
        }
    }
}

#[cfg(feature = "crypto")]
impl SecurityPolicy {
    fn asym_signature_len<P: ua_crypto::SecurityPolicy>(_policy: &P) -> usize {
        P::AsymSignature::LEN
    }

    fn asym_padded_signed_encrypted_len<P: ua_crypto::SecurityPolicy>(
        policy: &P,
        plain_body_len: usize,
    ) -> usize {
        let encryption = policy.asym_encryption();
        let plain_block_len = encryption.plain_block_len();
        let cipher_block_len = encryption.cipher_block_len();

        let padding_len = Self::asym_padding_len(policy, plain_body_len);
        let signature_len = P::AsymSignature::LEN;
        let total_plain_len = plain_body_len + padding_len + 1 + signature_len;
        debug_assert_eq!(total_plain_len % plain_block_len, 0);
        let num_blocks = total_plain_len / plain_block_len;

        num_blocks * cipher_block_len
    }

    fn asym_padding_len<P: ua_crypto::SecurityPolicy>(policy: &P, bytes_to_send: usize) -> usize {
        let plain_block_len = policy.asym_encryption().plain_block_len();
        let signature_len = P::AsymSignature::LEN;
        plain_block_len - (bytes_to_send + signature_len + 1) % plain_block_len
    }

    fn asym_sign<P: ua_crypto::SecurityPolicy>(policy: &P, buf: &mut binary::Buffer) {
        use ua_crypto::SignatureAlgo;

        let (message, buffer) = buf.split_readable_writable();
        policy.asym_signature().sign(message, buffer);
        buf.advance_write_head(P::AsymSignature::LEN);
    }

    fn asym_verify_signature<P: ua_crypto::SecurityPolicy>(
        policy: &P,
        buf: &mut binary::Buffer,
    ) -> Result<(), ua::StatusCode> {
        let signature_len = P::AsymSignature::LEN;
        if buf.readable_len() < signature_len {
            return Err(ua::StatusCode::BadDecodingError);
        }
        let message_len = buf.readable_len() - signature_len;
        let (message, signature) = buf.split_readable_at(message_len);
        if policy.asym_signature().verify(message, signature) {
            Ok(())
        } else {
            Err(ua::StatusCode::BadApplicationSignatureInvalid)
        }
    }

    fn asym_pad_sign_encrypt<P: ua_crypto::SecurityPolicy>(
        policy: &P,
        plain_buf: &mut binary::Buffer,
        cipher_buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        // Fill the footer: padding_len byte + padding_len bytes of pad_byte
        let padding_len = Self::asym_padding_len(policy, plain_buf.readable_len() - encrypt_start);
        debug_assert!(padding_len < 255);
        let pad_byte = padding_len as u8;
        plain_buf.fill_n(padding_len + 1, pad_byte);

        Self::asym_sign(policy, plain_buf);

        let encryption = policy.asym_encryption();
        let plain_block_len = encryption.plain_block_len();
        let cipher_block_len = encryption.cipher_block_len();

        // Copy the clear text header
        plain_buf.transfer_bytes_to(cipher_buf, encrypt_start);

        debug_assert_eq!(plain_buf.readable_len() % plain_block_len, 0);

        for block in plain_buf.readable().chunks(plain_block_len) {
            let sz = encryption.encrypt(block, cipher_buf.writable_mut());
            debug_assert_eq!(sz, cipher_block_len);
            cipher_buf.advance_write_head(sz);
        }
    }

    fn asym_decrypt_verify_signature_unpad<P: ua_crypto::SecurityPolicy>(
        policy: &P,
        cipher_buf: &mut binary::Buffer,
        plain_buf: &mut binary::Buffer,
    ) -> Result<(), ua::StatusCode> {
        let encryption = policy.asym_encryption();
        let plain_block_len = encryption.plain_block_len();
        let cipher_block_len = encryption.cipher_block_len();

        if (cipher_buf.readable_len() % cipher_block_len) != 0 {
            return Err(ua::StatusCode::BadSecurityChecksFailed);
        }

        for block in cipher_buf.readable().chunks(cipher_block_len) {
            let sz = encryption.decrypt(block, plain_buf.writable_mut());
            debug_assert_eq!(sz, plain_block_len);
            plain_buf.advance_write_head(sz);
        }

        Self::asym_verify_signature(policy, plain_buf)?;
        
        let padding_len = plain_buf.readable()[plain_buf.readable_len() - 1] as usize;
        plain_buf.split_readable_at(plain_buf.readable_len() - 1 - padding_len);

        Ok(())
    }

    fn sym_max_body_len<P: ua_crypto::SecurityPolicy>(policy: &P, max_send_size: usize) -> usize {
        let plain_block_len = policy.asym_encryption().plain_block_len();
        let cipher_block_len = policy.asym_encryption().cipher_block_len();
        let security_header_len = uasc::SymmetricSecurityHeader::LEN as usize;
        let seq_header_len = uasc::SequenceHeader::LEN as usize;
        let msg_header_len = uasc::Header::LEN as usize;
        let signature_len = P::AsymSignature::LEN;

        plain_block_len * (max_send_size - msg_header_len - security_header_len - signature_len - 1)
            / cipher_block_len
            - seq_header_len
    }
}
