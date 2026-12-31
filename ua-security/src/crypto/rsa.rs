use hmac::digest;

pub const RSA_PKCS1V15_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

#[derive(Debug)]
pub struct RsaPkcs1v15Verify<'a, D> {
    key: &'a rsa::PublicKey,
    hasher: D,
}

impl<'a, D: digest::Digest + rsa::pkcs8::AssociatedOid> super::AsymVerify<'a>
    for RsaPkcs1v15Verify<'a, D>
{
    fn new(key: crate::PublicKeyRef<'a>) -> Self {
        let key = key.as_rsa();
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

impl <'a, D: digest::Digest + rsa::pkcs8::AssociatedOid> RsaPkcs1v15Verify<'a, D> {
    pub fn try_new(key: crate::PublicKeyRef<'a>) -> Option<Self> {
        match key {
            crate::PublicKeyRef::Rsa(rsa_key) => Some(Self {
                key: rsa_key,
                hasher: D::new(),
            }),
        }
    }
}

#[derive(Debug)]
pub struct RsaPkcs1v15Sign<'a, D> {
    key: &'a rsa::PrivateKey,
    hasher: D,
}

impl<'a, D: digest::Digest + rsa::pkcs8::AssociatedOid> super::AsymSign<'a>
    for RsaPkcs1v15Sign<'a, D>
{
    fn new(key: crate::PrivateKeyRef<'a>) -> Self {
        let key = key.as_rsa();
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
