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

pub fn from_pem(pem: &str) -> Result<Vec<u8>, PemParseError> {
    let res = pem::parse_x509_pem(pem.as_bytes());
    let pem = res.map_err(|e| PemParseError(format!("{}", e)))?;

    Ok(pem.0.to_vec())
}
