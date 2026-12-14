// use std::fmt;
// use std::ops::Range;
// 
// use ua_core::ua;
// 
// use x509_parser::x509::X509Name;

use x509_parser::public_key::PublicKey;
use crate::PubKeyInfo;

/// Retrieve the public key info from the certificate
pub fn certificate_pubkeyinfo(cert: &[u8]) -> Result<PubKeyInfo, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert)
        .map_err(|e| format!("Failed to parse certificate: {:?}", e))?;

    let pubkey = cert.public_key().parsed().map_err(|e| format!("Failed to parse public key: {:?}", e))?;
    match pubkey {
        PublicKey::RSA(rsa) => Ok(PubKeyInfo::Rsa(rsa.key_size())),
        PublicKey::EC(ec) => Ok(PubKeyInfo::Ecc(ec.key_size())),
        _ => Err("Unsupported public key type".to_string()),
    }
}

// /// A distinguished name (DN) in a certificate
// ///
// /// Is represented as a string in the format "CN=Common Name, O=Organization, C=Country, ...".
// /// The order of the attributes is preserved. This makes it suitable for display and comparison.
// /// The common name (CN) is mandatory, and its position in the string is tracked for easy access.
// #[derive(Debug, Clone, PartialEq, Eq)]
// pub struct DistinguishedName {
//     repr: String,
//     cn_range: Range<usize>,
// }
// 
// impl DistinguishedName {
//     /// Get the common name (CN) of the distinguished name.
//     pub fn common_name(&self) -> &str {
//         &self.repr[self.cn_range.clone()]
//     }
// }
// 
// impl TryFrom<X509Name<'_>> for DistinguishedName {
//     type Error = String;
//     fn try_from(x509_name: X509Name<'_>) -> Result<Self, Self::Error> {
//         let mut repr = String::new();
//         let mut cn_range = None;
// 
//         for attr in x509_name.iter_attributes() {
//             match attr.attr_type().to_string().as_str() {
//                 "CN" => {
//                     if !repr.is_empty() {
//                         repr.push_str(", ");
//                     }
//                     repr.push_str("CN=");
//                     let st = repr.len();
//                     repr.push_str(attr.as_str().unwrap_or_default());
//                     cn_range = Some(st..repr.len());
//                 }
//                 _ => {
//                     if !repr.is_empty() {
//                         repr.push_str(", ");
//                     }
//                     repr.push_str(attr.attr_type().to_string().as_str());
//                     repr.push_str("=");
//                     repr.push_str(attr.as_str().unwrap_or_default());
//                 }
//             }
//         }
// 
//         let cn_range =
//             cn_range.ok_or_else(|| "No common name (CN) in distinguished name".to_string())?;
// 
//         Ok(Self { repr, cn_range })
//     }
// }
// 
// impl fmt::Display for DistinguishedName {
//     fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
//         self.repr.fmt(f)
//     }
// }
// 
// /// A parsed certificate
// #[derive(Debug, Clone)]
// pub struct Certificate {
//     subject: DistinguishedName,
//     issuer: Option<DistinguishedName>,
//     serial: Vec<u8>,
//     validity: (ua::DateTime, ua::DateTime),
//     uri: Option<String>,
// }
// 
// /// A parsed certificate revocation list (CRL)
// #[derive(Debug, Clone)]
// pub struct CertificateRevocationList {
//     issuer: DistinguishedName,
//     this_update: ua::DateTime,
//     next_update: Option<ua::DateTime>,
//     revoked_serials: Vec<Vec<u8>>,
//     signature: String,
// }
