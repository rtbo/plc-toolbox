use std::range::Range;

use ua_core::ua;

use super::DistinguishedName;
use super::cert::asn1_time_to_ua;
use crate::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertificate<'a> {
    pub serial: &'a [u8],
    pub revocation_date: ua::DateTime,
}

/// A parsed revocation list
///
/// The "crypto" feature is necessary to actually parse and construct `RevocationList`.
#[derive(Debug, Clone)]
pub struct RevocationList {
    raw: Vec<u8>,
    issuer: DistinguishedName,
    last_update: ua::DateTime,
    next_update: Option<ua::DateTime>,
    revoked_certificates: Vec<(ua::DateTime, Range<usize>)>,
}

impl RevocationList {
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        parse_crl(der)
    }

    pub fn as_der(&self) -> &[u8] {
        &self.raw
    }

    pub fn issuer(&self) -> &DistinguishedName {
        &self.issuer
    }

    pub fn last_update(&self) -> ua::DateTime {
        self.last_update
    }

    pub fn next_update(&self) -> Option<ua::DateTime> {
        self.next_update
    }

    pub fn revoked_certificates(&self) -> impl Iterator<Item = RevokedCertificate<'_>> {
        self.revoked_certificates
            .iter()
            .map(|(revocation_date, serial_range)| RevokedCertificate {
                serial: &self.raw[*serial_range],
                revocation_date: *revocation_date,
            })
    }

    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        self.revoked_certificates().any(|rc| rc.serial == serial)
    }
}

fn parse_crl(der: Vec<u8>) -> Result<RevocationList, Error> {
    let (_, crl) = x509_parser::parse_x509_crl(&der)?;

    let issuer = crl.issuer().try_into()?;
    let last_update = asn1_time_to_ua(&crl.last_update());
    let next_update = crl.next_update().as_ref().map(asn1_time_to_ua);
    let revoked_certificates = crl
        .iter_revoked_certificates()
        .map(|revoked| {
            let serial = der
                .subslice_range(revoked.raw_serial())
                .expect("serial number range should be valid");
            let revocation_date = asn1_time_to_ua(&revoked.revocation_date);
            (revocation_date, serial)
        })
        .collect();

    Ok(RevocationList {
        raw: der,
        issuer,
        last_update,
        next_update,
        revoked_certificates,
    })
}
