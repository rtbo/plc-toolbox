use crate::encoding::binary;
use crate::ua;
use crate::uasc::{self, AsymmetricSecurityHeader, SymmetricSecurityHeader};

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

    pub fn opn_security_header(&self) -> AsymmetricSecurityHeader {
        match self {
            SecurityPolicy::None => AsymmetricSecurityHeader {
                security_policy_uri: Some(
                    "http://opcfoundation.org/UA/SecurityPolicy#None".to_string(),
                ),
                sender_certificate: None,
                receiver_certificate_thumbprint: None,
            },
            #[cfg(feature = "crypto")]
            SecurityPolicy::Basic256Sha256(policy) => Self::asym_security_header(policy),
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

impl SecurityPolicy {
    #[cfg(feature = "crypto")]
    fn asym_security_header<P: ua_crypto::SecurityPolicy>(policy: &P) -> AsymmetricSecurityHeader {
        AsymmetricSecurityHeader {
            security_policy_uri: Some(P::URI.into()),
            sender_certificate: Some(policy.local_certificate().into()),
            receiver_certificate_thumbprint: Some(policy.remote_certificate_sha1().into()),
        }
    }

    #[cfg(feature = "crypto")]
    fn asym_signature_len<P: ua_crypto::SecurityPolicy>(_policy: &P) -> usize {
        use ua_crypto::SignatureAlgo;

        P::AsymSignature::LEN
    }

    #[cfg(feature = "crypto")]
    fn asym_padded_signed_encrypted_len<P: ua_crypto::SecurityPolicy>(
        policy: &P,
        plain_body_len: usize,
    ) -> usize {
        use ua_crypto::EncryptionAlgo;
        use ua_crypto::SignatureAlgo;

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

    #[cfg(feature = "crypto")]
    fn asym_padding_len<P: ua_crypto::SecurityPolicy>(policy: &P, bytes_to_send: usize) -> usize {
        use ua_crypto::EncryptionAlgo;
        use ua_crypto::SignatureAlgo;

        let plain_block_len = policy.asym_encryption().plain_block_len();
        let signature_len = P::AsymSignature::LEN;
        plain_block_len - (bytes_to_send + signature_len + 1) % plain_block_len
    }

    #[cfg(feature = "crypto")]
    fn asym_sign<P: ua_crypto::SecurityPolicy>(policy: &P, buf: &mut binary::Buffer) {
        use ua_crypto::SignatureAlgo;

        let (message, buffer) = buf.split_readable_writable();
        policy.asym_signature().sign(message, buffer);
        buf.advance_write_head(P::AsymSignature::LEN);
    }

    #[cfg(feature = "crypto")]
    fn asym_pad_sign_encrypt<P: ua_crypto::SecurityPolicy>(
        policy: &P,
        plain_buf: &mut binary::Buffer,
        cipher_buf: &mut binary::Buffer,
        encrypt_start: usize,
    ) {
        use ua_crypto::EncryptionAlgo;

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

        for block in plain_buf.readable().chunks(plain_block_len) {
            debug_assert_eq!(block.len(), plain_block_len);
            let sz = encryption.encrypt(block, cipher_buf.writable_mut());
            debug_assert_eq!(sz, cipher_block_len);
            cipher_buf.advance_write_head(sz);
        }
    }

    #[cfg(feature = "crypto")]
    fn sym_max_body_len<P: ua_crypto::SecurityPolicy>(policy: &P, max_send_size: usize) -> usize {
        use ua_crypto::EncryptionAlgo;
        use ua_crypto::SignatureAlgo;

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
