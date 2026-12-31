use x509_parser::pem;

use crate::{Error, Result};

pub fn from_pem(pem: &[u8]) -> Result<Vec<u8>> {
    let res = pem::parse_x509_pem(pem);
    let pem = res.map_err(|e| Error::PemParse(e.to_string()))?;

    Ok(pem.1.contents)
}

pub fn from_pem_or_der(pem_or_der: Vec<u8>) -> Result<Vec<u8>> {
    if pem_or_der.starts_with(b"-----BEGIN") {
        from_pem(&pem_or_der)
    } else {
        Ok(pem_or_der)
    }
}
