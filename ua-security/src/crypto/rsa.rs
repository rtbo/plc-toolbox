use hmac::digest;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};

pub fn public_key_from_der_cert(der: &[u8]) -> Result<rsa::PublicKey, crate::Error> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| crate::Error::Cert(e.into()))?;
    let key = rsa::PublicKey::from_public_key_der(cert.tbs_certificate.subject_pki.raw)?;
    Ok(key)
}

pub fn private_key_from_der(der: &[u8]) -> Result<rsa::PrivateKey, crate::Error> {
    let key = rsa::PrivateKey::from_pkcs8_der(der)?;
    Ok(key)
}

pub const RSA_PKCS1V15_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

#[derive(Debug)]
pub struct RsaPkcs1v15Verify<D> {
    key: rsa::PublicKey,
    hasher: D,
}

impl<D: digest::Digest + rsa::pkcs8::AssociatedOid> super::AsymVerify for RsaPkcs1v15Verify<D> {
    fn new(key: crate::PublicKeyRef<'_>) -> Self {
        let key = match key {
            crate::PublicKeyRef::Rsa(key) => key.clone(),
        };

        Self {
            key,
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
    fn new(key: crate::PrivateKeyRef<'_>) -> Self {
        let key = match key {
            crate::PrivateKeyRef::Rsa(key) => key.clone(),
        };
        Self {
            key,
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
