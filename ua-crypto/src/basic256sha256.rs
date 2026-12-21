use rsa::{sha2::Sha256, traits::PublicKeyParts};
use sha1::Sha1;

#[derive(Debug)]
pub struct AsymAlgo {
    priv_key: rsa::PrivateKey,
    remote_pub_key: rsa::PublicKey,
}

impl crate::EncryptionAlgo for AsymAlgo {
    const URI: &'static str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep";

    fn plain_block_len(&self) -> usize {
        self.remote_pub_key.size() - 2 * 20 - 2
    }

    fn cipher_block_len(&self) -> usize {
        self.remote_pub_key.size()
    }

    fn encrypt(&self, plaintext: &[u8], ciphertext: &mut [u8]) -> usize {
        debug_assert!(plaintext.len() <= self.plain_block_len());
        debug_assert!(ciphertext.len() >= self.cipher_block_len());

        let cipher = self.remote_pub_key.oaep_encrypt::<Sha1>(plaintext).unwrap();
        ciphertext[..cipher.len()].copy_from_slice(&cipher);
        cipher.len()
    }

    fn decrypt(&self, ciphertext: &[u8], plaintext: &mut [u8]) -> usize {
        debug_assert!(ciphertext.len() == self.cipher_block_len());

        let plain = self.priv_key.oaep_decrypt::<Sha1>(ciphertext).unwrap();
        debug_assert!(plaintext.len() >= plain.len());

        plaintext[..plain.len()].copy_from_slice(&plain);
        plain.len()
    }
}

impl crate::SignatureAlgo for AsymAlgo {
    const URI: &'static str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    const LEN: usize = 256;

    fn sign(&self, message: &[u8], buffer: &mut [u8]) {
        let sign = self.priv_key.pkcs1v15_sign::<Sha256>(message).unwrap();
        debug_assert!(buffer.len() >= sign.len());
        debug_assert!(sign.len() == Self::LEN);
        buffer[..sign.len()].copy_from_slice(&sign);
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.remote_pub_key
            .pkcs1v15_verify::<Sha256>(message, signature)
            .is_ok()
    }
}

#[derive(Debug)]
pub struct Basic256Sha256Policy {
    local_certificate: Vec<u8>,
    remote_certificate: Vec<u8>,
    asym_algo: AsymAlgo,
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
        }
    }
}

impl crate::SecurityPolicy for Basic256Sha256Policy {
    const URI: &'static str = crate::BASIC256_SHA256_POLICY_URI;

    type AsymEncryption = AsymAlgo;
    type AsymSignature = AsymAlgo;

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
}
