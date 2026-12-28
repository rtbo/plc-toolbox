use std::{fmt, ops::Range};
use ua_core::ua;
use x509_parser::{asn1_rs, error::X509Error, extensions::GeneralName, x509::X509Name};

use crate::crypto;
/// 
/// Represents the attributes that are mandatory in a OPC/UA certificate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertAttribute {
    CommonName,
    Organization,
    Uri,
    SerialNumber,
    Issuer,
    Validity,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("Incomplete certificate")]
    IncompleteCertificate,

    #[error("Parse error: {0}")]
    Parse(#[from] x509_parser::error::X509Error),

    #[error("Missing certificate attribute: {0:?}")]
    MissingAttribute(CertAttribute),

    #[error("String attribute not UTF-8")]
    NotUtf8,
}

impl From<x509_parser::nom::Err<x509_parser::error::X509Error>> for Error {
    fn from(err: x509_parser::nom::Err<x509_parser::error::X509Error>) -> Self {
        match err {
            x509_parser::nom::Err::Incomplete(_) => Error::IncompleteCertificate,
            x509_parser::nom::Err::Error(e) | x509_parser::nom::Err::Failure(e) => Error::Parse(e),
        }
    }
}

/// A distinguished name (DN) in a certificate
///
/// Is represented as a string in the format "CN=Common Name, O=Organization, C=Country, ...".
/// The order of the attributes is preserved. This makes it suitable for display and comparison.
/// The common name (CN) is mandatory, and its position in the string is tracked for easy access.
///
/// The "crypto" feature is necessary to actually parse and construct `DistinguishedName`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinguishedName {
    pub(crate) repr: String,
    pub(crate) cn_range: Range<usize>,
    pub(crate) o_range: Option<Range<usize>>,
}

impl DistinguishedName {
    /// Get the full string representation of the distinguished name.
    pub fn as_str(&self) -> &str {
        &self.repr
    }

    /// Get the common name (CN) of the distinguished name.
    pub fn common_name(&self) -> &str {
        &self.repr[self.cn_range.clone()]
    }

    /// Get the organization (O) of the distinguished name.
    pub fn organization(&self) -> Option<&str> {
        self.o_range.clone().map(|r| &self.repr[r])
    }
}

impl fmt::Display for DistinguishedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.repr.fmt(f)
    }
}

fn attribute_value_to_string(attr: &asn1_rs::Any) -> Result<String, X509Error> {
    // TODO: replace this with helper function, when it is added to asn1-rs
    match attr.tag() {
        asn1_rs::Tag::NumericString
        | asn1_rs::Tag::VisibleString
        | asn1_rs::Tag::PrintableString
        | asn1_rs::Tag::GeneralString
        | asn1_rs::Tag::ObjectDescriptor
        | asn1_rs::Tag::GraphicString
        | asn1_rs::Tag::T61String
        | asn1_rs::Tag::VideotexString
        | asn1_rs::Tag::Utf8String
        | asn1_rs::Tag::Ia5String => {
            let s = core::str::from_utf8(attr.data).map_err(|_| X509Error::InvalidAttributes)?;
            Ok(s.to_owned())
        }
        asn1_rs::Tag::BmpString => {
            // TODO: remove this when a new release of asn1-rs removes the need to consume attr in try_from
            let any = attr.clone();
            let s = asn1_rs::BmpString::try_from(any).map_err(|_| X509Error::InvalidAttributes)?;
            Ok(s.string())
        }
        _ => {
            // type is not a string, get slice and convert it to base64
            Ok(hex::encode(attr.data))
        }
    }
}

impl TryFrom<&X509Name<'_>> for DistinguishedName {
    type Error = Error;
    fn try_from(x509_name: &X509Name<'_>) -> Result<Self, Self::Error> {
        let mut repr = String::new();
        let mut cn_range = None;
        let mut o_range = None;

        let reg = x509_parser::objects::oid_registry();

        for attr in x509_name.iter_attributes() {
            let abbrev = match x509_parser::objects::oid2abbrev(attr.attr_type(), reg) {
                Ok(s) => String::from(s),
                _ => format!("{:?}", attr.attr_type()),
            };

            let attr_value =
                attribute_value_to_string(attr.attr_value()).map_err(|_| Error::NotUtf8)?;

            if !repr.is_empty() {
                repr.push_str(", ");
            }
            repr.push_str(&abbrev);
            repr.push_str("=");
            let st = repr.len();
            repr.push_str(&attr_value);
            let end = repr.len();

            match abbrev.as_str() {
                "CN" => {
                    cn_range = Some(st..end);
                }
                "O" => {
                    o_range = Some(st..end);
                }
                _ => {}
            }
        }

        let cn_range =
            cn_range.ok_or_else(|| Error::MissingAttribute(CertAttribute::CommonName))?;

        Ok(Self {
            repr,
            cn_range,
            o_range,
        })
    }
}

/// A parsed certificate
///
/// The "crypto" feature is necessary to actually parse and construct `Certificate`.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub(crate) raw: Vec<u8>,
    pub(crate) subject: DistinguishedName,
    pub(crate) serial: Range<usize>,
    pub(crate) validity: (ua::DateTime, ua::DateTime),
    pub(crate) uri: Option<Range<usize>>,
    pub(crate) issuer: DistinguishedName,
    pub(crate) dns_names: Vec<Range<usize>>,
    pub(crate) ips: Vec<Range<usize>>,
    pub(crate) spki: Range<usize>,
}

impl PartialEq for Certificate {
    fn eq(&self, rhs: &Self) -> bool {
        self.raw == rhs.raw
    }
}

impl Eq for Certificate {}

impl Certificate {
    pub fn from_der(der: Vec<u8>) -> Result<Self, crate::Error> {
        parse_certificate(der)
    }
    
    /// Get the raw DER-encoded bytes of the certificate.
    pub fn as_der(&self) -> &[u8] {
        &self.raw
    }

    pub fn subject(&self) -> &DistinguishedName {
        &self.subject
    }

    pub fn serial(&self) -> &[u8] {
        &self.raw[self.serial.clone()]
    }

    pub fn validity(&self) -> (ua::DateTime, ua::DateTime) {
        self.validity
    }

    pub fn uri(&self) -> Option<&str> {
        self.uri
            .as_ref()
            .map(|r| std::str::from_utf8(&self.raw[r.clone()]).unwrap())
    }

    pub fn issuer(&self) -> &DistinguishedName {
        &self.issuer
    }

    pub fn dns_names(&self) -> impl Iterator<Item = &str> {
        self.dns_names
            .iter()
            .map(move |r| std::str::from_utf8(&self.raw[r.clone()]).unwrap())
    }

    pub fn ips(&self) -> impl Iterator<Item = &str> {
        self.ips
            .iter()
            .map(move |r| std::str::from_utf8(&self.raw[r.clone()]).unwrap())
    }

    pub fn spki(&self) -> &[u8] {
        &self.raw[self.spki.clone()]
    }

    /// Panics if the "crypto" feature is not enabled.
    pub fn parse_public_key(&self) -> Result<crate::PublicKey, crate::Error> {
        crate::PublicKey::from_der(self.spki())
    }

    pub fn thumbprint(&self) -> [u8; 20] {
        crypto::sha1_digest(&self.raw).into()
    }
}

fn asn1_time_to_ua(time: &x509_parser::time::ASN1Time) -> ua::DateTime {
    let timestamp = time.timestamp();
    ua::DateTime::from_unix_timestamp(timestamp)
}

fn parse_certificate(der: Vec<u8>) -> Result<Certificate, crate::Error> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|e| crate::Error::Cert(e.into()))?;

    let subject: DistinguishedName = cert.subject().try_into()?;
    let issuer: DistinguishedName = cert.issuer().try_into()?;

    let serial_start = cert.raw_serial().as_ptr() as usize - der.as_ptr() as usize;
    let serial_end = serial_start + cert.raw_serial().len();
    let serial = serial_start..serial_end;

    let not_before = asn1_time_to_ua(&cert.validity.not_before);
    let not_after = asn1_time_to_ua(&cert.validity.not_after);
    let validity = (not_before, not_after);

    let spki = cert.public_key().raw;
    let spki_start = spki.as_ptr() as usize - der.as_ptr() as usize;
    let spki_end = spki_start + spki.len();
    let spki = spki_start..spki_end;

    let mut uri = None;
    let mut ips = Vec::new();
    let mut dns_names = Vec::new();

    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|e| crate::Error::Cert(e.into()))?
    {
        for name in &san.value.general_names {
            match name {
                GeneralName::URI(val) => {
                    let start = val.as_ptr() as usize - der.as_ptr() as usize;
                    let end = start + val.len();
                    uri = Some(start..end);
                }
                GeneralName::DNSName(dns) => {
                    let start = dns.as_ptr() as usize - der.as_ptr() as usize;
                    let end = start + dns.len();
                    dns_names.push(start..end);
                }
                GeneralName::IPAddress(bytes) => {
                    let start = bytes.as_ptr() as usize - der.as_ptr() as usize;
                    let end = start + bytes.len();
                    ips.push(start..end);
                }
                _ => {}
            }
        }
    }

    Ok(Certificate {
        raw: der,
        subject,
        issuer,
        serial,
        spki,
        ips,
        dns_names,
        validity,
        uri,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedCertificate<'a> {
    pub(crate) serial: &'a [u8],
    pub(crate) revocation_date: ua::DateTime,
}

/// A parsed revocation list
///
/// The "crypto" feature is necessary to actually parse and construct `RevocationList`.
#[derive(Debug, Clone)]
pub struct RevocationList {
    pub(crate) raw: Vec<u8>,
    pub(crate) issuer: DistinguishedName,
    pub(crate) last_update: ua::DateTime,
    pub(crate) next_update: Option<ua::DateTime>,
    pub(crate) revoked_certificates: Vec<(ua::DateTime, Range<usize>)>,
}

impl RevocationList {
    pub fn from_der(der: Vec<u8>) -> Result<Self, crate::Error> {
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
                serial: &self.raw[serial_range.clone()],
                revocation_date: *revocation_date,
            })
    }
}


fn parse_crl(der: Vec<u8>) -> Result<RevocationList, crate::Error> {
    let (_, crl) = x509_parser::parse_x509_crl(&der).map_err(|e| crate::Error::Cert(e.into()))?;

    let issuer = crl.issuer().try_into()?;
    let last_update = asn1_time_to_ua(&crl.last_update());
    let next_update = crl.next_update().as_ref().map(asn1_time_to_ua);
    let revoked_certificates = crl
        .iter_revoked_certificates()
        .map(|revoked| {
            let serial_start = revoked.raw_serial().as_ptr() as usize - der.as_ptr() as usize;
            let serial_end = serial_start + revoked.raw_serial().len();
            let serial_range = serial_start..serial_end;
            let revocation_date = asn1_time_to_ua(&revoked.revocation_date);
            (revocation_date, serial_range)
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
