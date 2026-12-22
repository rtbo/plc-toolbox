use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{KeyInit, Mac};
use rsa::{
    sha2::{self, Sha256},
    traits::PublicKeyParts,
};
use sha1::Sha1;

#[derive(Debug)]
pub struct AsymAlgo {
    priv_key: rsa::PrivateKey,
    remote_pub_key: rsa::PublicKey,
}

impl crate::AsymEncryptionAlgo for AsymAlgo {
    const URI: &'static str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep";

    fn plain_block_len(&self) -> usize {
        self.remote_pub_key.size() - 2 * 20 - 2
    }

    fn cipher_block_len(&self) -> usize {
        self.remote_pub_key.size()
    }

    fn encrypt_block(&self, plaintext: &[u8], ciphertext: &mut [u8]) -> usize {
        debug_assert!(plaintext.len() <= self.plain_block_len());
        debug_assert!(ciphertext.len() >= self.cipher_block_len());

        let cipher = self.remote_pub_key.oaep_encrypt::<Sha1>(plaintext).unwrap();
        ciphertext[..cipher.len()].copy_from_slice(&cipher);
        cipher.len()
    }

    fn decrypt_block(&self, ciphertext: &[u8], plaintext: &mut [u8]) -> usize {
        debug_assert!(ciphertext.len() == self.cipher_block_len());

        let plain = self.priv_key.oaep_decrypt::<Sha1>(ciphertext).unwrap();
        debug_assert!(plaintext.len() >= plain.len());

        plaintext[..plain.len()].copy_from_slice(&plain);
        plain.len()
    }
}

impl crate::AsymSignatureAlgo for AsymAlgo {
    const URI: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    const LEN: usize = 256;

    fn sign_msg(&self, message: &[u8], buffer: &mut [u8]) {
        let sign = self.priv_key.pkcs1v15_sign::<Sha256>(message).unwrap();
        debug_assert!(buffer.len() >= sign.len());
        debug_assert!(sign.len() == Self::LEN);
        buffer[..sign.len()].copy_from_slice(&sign);
    }

    fn verify_msg(&self, message: &[u8], signature: &[u8]) -> bool {
        self.remote_pub_key
            .pkcs1v15_verify::<Sha256>(message, signature)
            .is_ok()
    }
}

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug)]
pub struct Aes256CbcAlgo;

impl crate::SymEncryptionAlgo for Aes256CbcAlgo {
    const URI: &'static str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

    const BLOCK_LEN: usize = 16;

    fn encrypt_msg(&self, key: &[u8], iv: &[u8], message: &mut [u8]) {
        debug_assert_eq!(key.len(), 32);
        debug_assert_eq!(iv.len(), Self::BLOCK_LEN);
        debug_assert_eq!(message.len() % Self::BLOCK_LEN, 0);

        let cipher = Aes256CbcEnc::new_from_slices(key, iv)
            .expect("AES256-CBC key and IV must have valid lengths");
        cipher
            .encrypt_padded::<aes::cipher::block_padding::NoPadding>(message, message.len())
            .expect("AES256-CBC encryption must not fail");
    }

    fn decrypt_msg(&self, key: &[u8], iv: &[u8], message: &mut [u8]) {
        let cipher = Aes256CbcDec::new_from_slices(key, iv)
            .expect("AES256-CBC key and IV must have valid lengths");
        cipher
            .decrypt_padded::<aes::cipher::block_padding::NoPadding>(message)
            .expect("AES256-CBC decryption must not fail");
    }
}

#[derive(Debug)]
pub struct Hmac256CbcAlgo;

impl crate::SymSignatureAlgo for Hmac256CbcAlgo {
    const URI: &'static str = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";

    const LEN: usize = 32;

    fn sign_msg(&self, key: &[u8], message: &[u8], signature: &mut [u8]) {
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        let result = mac.finalize().into_bytes();
        debug_assert!(signature.len() >= result.len());
        debug_assert_eq!(result.len(), Self::LEN);
        signature[..result.len()].copy_from_slice(&result);
    }

    fn verify_msg(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        mac.verify_slice(signature).is_ok()
    }
}

#[derive(Debug)]
pub struct Basic256Sha256Policy {
    local_certificate: Vec<u8>,
    remote_certificate: Vec<u8>,
    asym_algo: AsymAlgo,
    sym_encryption_algo: Aes256CbcAlgo,
    sym_signature_algo: Hmac256CbcAlgo,
}

impl Basic256Sha256Policy {
    pub fn new(remote_certificate: Vec<u8>, local_certificate: Vec<u8>, priv_key: &[u8]) -> Self {
        let remote_pub_key = crate::rsa::public_key_from_der_cert(&remote_certificate).unwrap();
        let priv_key = crate::rsa::private_key_from_der(&priv_key).unwrap();
        Self {
            local_certificate,
            remote_certificate,
            asym_algo: AsymAlgo {
                priv_key,
                remote_pub_key,
            },
            sym_encryption_algo: Aes256CbcAlgo,
            sym_signature_algo: Hmac256CbcAlgo,
        }
    }
}

impl crate::SecurityPolicy for Basic256Sha256Policy {
    const URI: &'static str = crate::BASIC256_SHA256_POLICY_URI;

    const NONCE_LEN: usize = 32;
    const SIGNATURE_KEY_LEN: usize = 32;
    const ENCRYPTION_KEY_LEN: usize = 32;
    const IV_LEN: usize = 16;

    type AsymEncryption = AsymAlgo;
    type AsymSignature = AsymAlgo;

    type SymEncryption = Aes256CbcAlgo;
    type SymSignature = Hmac256CbcAlgo;

    fn local_certificate(&self) -> &[u8] {
        &self.local_certificate
    }

    fn remote_certificate(&self) -> &[u8] {
        &self.remote_certificate
    }

    fn asym_signature(&self) -> &Self::AsymSignature {
        &self.asym_algo
    }

    fn asym_encryption(&self) -> &Self::AsymEncryption {
        &self.asym_algo
    }

    fn sym_encryption(&self) -> &Self::SymEncryption {
        &self.sym_encryption_algo
    }

    fn sym_signature(&self) -> &Self::SymSignature {
        &self.sym_signature_algo
    }

    fn derive_keys(&self, secret: &[u8], seed: &[u8]) -> Vec<u8> {
        let mut derived_keys =
            vec![0u8; Self::SIGNATURE_KEY_LEN + Self::ENCRYPTION_KEY_LEN + Self::IV_LEN];
        crate::prf::p_sha256(secret, seed, &mut derived_keys);
        derived_keys
    }
}
