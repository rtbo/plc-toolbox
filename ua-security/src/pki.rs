//! Certificates, revocation lists and certificate stores.
//!
//! Without the "crypto" feature, only the plain data types are real, the others are stubs.

use std::fmt;
use std::net::IpAddr;

use ua_core::ua;

#[cfg(feature = "crypto")]
mod cert;
#[cfg(feature = "crypto")]
mod chain;
#[cfg(feature = "crypto")]
mod crl;
#[cfg(feature = "crypto")]
mod name;
#[cfg(feature = "crypto")]
mod store;

#[cfg(feature = "crypto")]
pub use cert::{CertParts, Certificate, CertificateParts, CertificateRef};
#[cfg(feature = "crypto")]
pub use chain::CertificateChain;
#[cfg(feature = "crypto")]
pub use crl::RevocationList;
#[cfg(feature = "crypto")]
pub use name::DistinguishedName;
#[cfg(feature = "crypto")]
pub use store::{FsStore, MemStore, Store};

#[cfg(not(feature = "crypto"))]
pub use crate::stubs::pki::*;

mod keyusage;
mod own;
pub mod validation;

pub use keyusage::KeyUsage;
pub use own::{DerPrivKey, OwnCertKey};
pub use validation::validate_remote_certificate;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// RSA with SHA-256
    /// OID: 1.2.840.113549.1.1.11
    /// OPC/UA URI: http://www.w3.org/2001/04/xmldsig-more#rsa-sha256
    RsaSha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostName<'a> {
    Ip(IpAddr),
    Dns(&'a str),
}

impl fmt::Display for HostName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Dns(dns) => dns.fmt(f),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertificate<'a> {
    pub serial: &'a [u8],
    pub revocation_date: ua::DateTime,
}
