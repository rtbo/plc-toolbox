use hmac::digest;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};

use crate::AsymKeys;

pub fn public_key_from_der_cert(der: &[u8]) -> Result<rsa::PublicKey, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("Failed to parse certificate: {:?}", e))?;

    rsa::PublicKey::from_public_key_der(cert.tbs_certificate.subject_pki.raw)
        .map_err(|e| format!("Failed to parse RSA public key: {:?}", e))
}

pub fn private_key_from_der(der: &[u8]) -> Result<rsa::PrivateKey, String> {
    rsa::PrivateKey::from_pkcs8_der(der)
        .map_err(|e| format!("Failed to parse RSA private key: {:?}", e))
}

pub const RSA_PKCS1V15_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

#[derive(Debug)]
pub struct RsaPkcs1v15Verify<D> {
    key: rsa::PublicKey,
    hasher: D,
}

impl<D: digest::Digest + rsa::pkcs8::AssociatedOid> super::AsymVerify for RsaPkcs1v15Verify<D> {
    fn new(asym_keys: &AsymKeys) -> Self {
        let AsymKeys::Rsa { remote_pub_key, .. } = asym_keys else {
            panic!("RsaPkcs1v15Verify can only be used with RSA keys");
        };
        
        Self {
            key: remote_pub_key.clone(),
            hasher: D::new(),
        }
    }

    fn add_data(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn verify(self, signature: &[u8]) -> bool {
        let hash = self.hasher.finalize();
        self.key
            .pkcs1v15_verify_prehash::<D>(&hash, signature)
            .is_ok()
    }
}


#[derive(Debug)]
pub struct RsaPkcs1v15Sign<D> {
    key: rsa::PrivateKey,
    hasher: D,
}

impl<D: digest::Digest + rsa::pkcs8::AssociatedOid> super::AsymSign for RsaPkcs1v15Sign<D> {
    fn new(asym_keys: &AsymKeys) -> Self {
        let AsymKeys::Rsa { priv_key, .. } = asym_keys else {
            panic!("RsaPkcs1v15Sign can only be used with RSA keys");
        };

        Self {
            key: priv_key.clone(),
            hasher: D::new(),
        }
    }

    fn add_data(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    fn sign(self) -> Vec<u8> {
        let hash = self.hasher.finalize();
        self.key
            .pkcs1v15_sign_prehash::<D>(&hash)
            .expect("Failed to sign data")
    }
}
