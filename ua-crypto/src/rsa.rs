use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};

pub fn public_key_from_der_cert(der: &[u8]) -> Result<rsa::PublicKey, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("Failed to parse certificate: {:?}", e))?;

    let spki = cert.tbs_certificate.subject_pki;
    let spki_der = spki.raw; // bits encodés du SubjectPublicKeyInfo
    let key = rsa::pkcs8::SubjectPublicKeyInfoRef::try_from(spki_der).map_or(
        Err("Failed to parse SubjectPublicKeyInfo".to_string()),
        |spki| Ok(spki.subject_public_key),
    )?;
    rsa::PublicKey::from_public_key_der(key.raw_bytes())
        .map_err(|e| format!("Failed to parse RSA public key: {:?}", e))
}

pub fn private_key_from_der(der: &[u8]) -> Result<rsa::PrivateKey, String> {
    rsa::PrivateKey::from_pkcs8_der(der)
        .map_err(|e| format!("Failed to parse RSA private key: {:?}", e))
}
