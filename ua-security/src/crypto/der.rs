use std::fmt;

use x509_parser::pem;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemParseError(String);

impl fmt::Display for PemParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for PemParseError {}

pub fn from_pem(pem: &[u8]) -> Result<Vec<u8>, PemParseError> {
    let res = pem::parse_x509_pem(pem);
    let pem = res.map_err(|e| PemParseError(format!("{}", e)))?;

    Ok(pem.1.contents)
}

pub fn from_pem_or_der(pem_or_der: Vec<u8>) -> Result<Vec<u8>, PemParseError> {
    if pem_or_der.starts_with(b"-----BEGIN") {
        from_pem(&pem_or_der)
    } else {
        Ok(pem_or_der)
    }
}
