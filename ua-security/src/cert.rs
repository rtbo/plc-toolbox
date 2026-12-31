use std::fmt;
use std::range::Range;

use ua_core::ua;
use x509_parser::asn1_rs;
use x509_parser::error::X509Error;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA;
use x509_parser::x509::X509Name;

use crate::crypto::{self, AsymVerify};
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

    #[error("Incomplete certificate chain")]
    IncompleteCertificateChain,

    #[error("Unsupported signature algorithm: {0:?}")]
    UnsupportedSignatureAlgorithm(String),

    #[error(
        "Signature algorithm mismatch (TBS signature algorithm does not match the signature algorithm)"
    )]
    SignatureAlgorithmMismatch,

    #[error("Inconsitency in certificate chain (expected: \"{expected}\", actual: \"{actual}\")")]
    InconsitentCertificateChain {
        expected: DistinguishedName,
        actual: DistinguishedName,
    },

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// RSA with SHA-256
    /// OID: 1.2.840.113549.1.1.11
    /// OPC/UA URI: http://www.w3.org/2001/04/xmldsig-more#rsa-sha256
    RsaSha256,
}

impl TryFrom<&asn1_rs::Oid<'_>> for SignatureAlgorithm {
    type Error = Error;

    fn try_from(oid: &asn1_rs::Oid<'_>) -> Result<Self, Self::Error> {
        if oid == &OID_PKCS1_SHA256WITHRSA {
            Ok(SignatureAlgorithm::RsaSha256)
        } else {
            Err(Error::UnsupportedSignatureAlgorithm(oid.to_id_string()))
        }
    }
}

/// A distinguished name (DN) in a certificate
///
/// Is represented as a string in the format "CN=Common Name, O=Organization, C=Country, ...".
/// The order of the attributes is preserved. This makes it suitable for display and comparison.
/// The common name (CN) is mandatory, and its position in the string is tracked for easy access.
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinguishedName {
    repr: String,
    cn_range: Range<usize>,
    o_range: Option<Range<usize>>,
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
                    cn_range = Some(Range::from(st..end));
                }
                "O" => {
                    o_range = Some(Range::from(st..end));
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

fn asn1_time_to_ua(time: &x509_parser::time::ASN1Time) -> ua::DateTime {
    let timestamp = time.timestamp();
    ua::DateTime::from_unix_timestamp(timestamp)
}

#[derive(Debug, Clone)]
enum HostNameRange {
    Ip(Range<usize>),
    Dns(Range<usize>),
}

#[derive(Debug, Clone)]
pub enum HostName<'a> {
    Ip(&'a [u8]),
    Dns(&'a str),
}

#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct CertParts {
    subject: DistinguishedName,
    serial: Range<usize>,
    validity: (ua::DateTime, ua::DateTime),
    uri: Option<Range<usize>>,
    issuer: DistinguishedName,
    host_names: Vec<HostNameRange>,
    spki: Range<usize>,
    tbs: Range<usize>,
    signature_algorithm: SignatureAlgorithm,
    signature: Range<usize>,
}

impl CertParts {
    fn parse_parts(der: &[u8]) -> Result<(&[u8], Self), Error> {
        let (rem, cert) = x509_parser::parse_x509_certificate(der)?;

        if cert.tbs_certificate.signature.algorithm != cert.signature_algorithm.algorithm {
            return Err(Error::SignatureAlgorithmMismatch);
        }

        let tbs_cert: &x509_parser::certificate::TbsCertificate = &cert;
        let tbs = der
            .subslice_range(tbs_cert.as_ref())
            .expect("tbs range should be valid");

        let signature_algorithm =
            SignatureAlgorithm::try_from(&cert.signature_algorithm.algorithm)?;

        let signature = der
            .subslice_range(cert.signature_value.as_ref())
            .expect("signature range should be valid");

        let subject: DistinguishedName = cert.subject().try_into()?;
        let issuer: DistinguishedName = cert.issuer().try_into()?;

        let serial = der
            .subslice_range(cert.raw_serial())
            .expect("serial number range should be valid");

        let not_before = asn1_time_to_ua(&cert.validity.not_before);
        let not_after = asn1_time_to_ua(&cert.validity.not_after);
        let validity = (not_before, not_after);

        let spki = der
            .subslice_range(cert.public_key().raw)
            .expect("spki range should be valid");

        let mut uri = None;
        let mut host_names = Vec::new();

        if let Some(san) = cert.subject_alternative_name()? {
            for name in &san.value.general_names {
                match name {
                    GeneralName::URI(val) => {
                        uri = Some(
                            der.subslice_range(val.as_bytes())
                                .expect("uri range should be valid"),
                        );
                    }
                    GeneralName::IPAddress(bytes) => {
                        let range = der
                            .subslice_range(bytes)
                            .expect("dns name range should be valid");
                        host_names.push(HostNameRange::Ip(range));
                    }
                    GeneralName::DNSName(dns) => {
                        let range = der
                            .subslice_range(dns.as_bytes())
                            .expect("dns name range should be valid");
                        host_names.push(HostNameRange::Dns(range));
                    }
                    _ => {}
                }
            }
        }

        Ok((
            rem,
            Self {
                subject,
                serial,
                validity,
                uri,
                issuer,
                host_names,
                spki,
                tbs,
                signature_algorithm,
                signature,
            },
        ))
    }
}

pub trait CertificateParts {
    /// Get the raw DER-encoded bytes of the certificate.
    fn as_der(&self) -> &[u8];

    #[doc(hidden)]
    fn parts(&self) -> &CertParts;

    fn subject(&self) -> &DistinguishedName {
        &self.parts().subject
    }

    fn serial(&self) -> &[u8] {
        &self.as_der()[self.parts().serial]
    }

    /// Returns the validity period of the certificate as a tuple of (not_before, not_after).
    fn validity(&self) -> (ua::DateTime, ua::DateTime) {
        self.parts().validity
    }

    /// Check if the certificate is currently valid based on its validity period.
    fn is_valid(&self) -> bool {
        let (not_before, not_after) = self.validity();
        let now = ua::DateTime::now();
        now >= not_before && now <= not_after
    }

    fn uri(&self) -> Option<&str> {
        self.parts()
            .uri
            .as_ref()
            .map(|r| std::str::from_utf8(&self.as_der()[*r]).expect("URI should be valid UTF-8"))
    }

    fn issuer(&self) -> &DistinguishedName {
        &self.parts().issuer
    }

    fn is_self_signed(&self) -> bool {
        self.subject() == self.issuer()
    }

    fn host_names(&self) -> impl Iterator<Item = HostName<'_>> {
        self.parts().host_names.iter().map(move |r| match r {
            HostNameRange::Ip(r) => HostName::Ip(&self.as_der()[*r]),
            HostNameRange::Dns(r) => {
                let dns_str = std::str::from_utf8(&self.as_der()[*r])
                    .expect("DNS name should be valid UTF-8");
                HostName::Dns(dns_str)
            }
        })
    }

    fn spki(&self) -> &[u8] {
        &self.as_der()[self.parts().spki]
    }

    fn parse_public_key(&self) -> Result<crate::PublicKey, crate::Error> {
        crate::PublicKey::from_der(self.spki())
    }

    fn thumbprint(&self) -> [u8; 20] {
        crypto::sha1_digest(self.as_der()).into()
    }

    /// Get the TBS (to-be-signed) portion of the certificate.
    fn tbs(&self) -> &[u8] {
        &self.as_der()[self.parts().tbs]
    }

    /// Get the signature algorithm of the certificate.
    fn signature_algorithm(&self) -> SignatureAlgorithm {
        self.parts().signature_algorithm
    }

    /// Get the signature of the certificate.
    fn signature(&self) -> &[u8] {
        &self.as_der()[self.parts().signature]
    }

    fn verify_signature(&self, public_key: crate::PublicKeyRef<'_>) -> Result<(), crate::Error> {
        let signature_algorithm = self.signature_algorithm();
        let tbs = self.tbs();
        let signature = self.signature();

        match signature_algorithm {
            SignatureAlgorithm::RsaSha256 => {
                let verifier = crypto::rsa::RsaPkcs1v15Verify::<sha2::Sha256>::try_new(public_key)
                    .ok_or(crate::Error::KeyTypeMismatch)?;
                if !verifier.verify_msg(tbs, signature) {
                    return Err(crate::Error::SignatureVerificationFailed);
                }
            }
        }
        Ok(())
    }
}

/// A parsed certificate
///
/// The "crypto" feature is necessary to actually parse and construct `Certificate`.
#[derive(Debug, Clone)]
pub struct Certificate {
    raw: Vec<u8>,
    parts: CertParts,
}

impl Certificate {
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        let (rem, parts) = CertParts::parse_parts(&der)?;

        if !rem.is_empty() {
            eprintln!("warning, probably parsing a certificate chain as single certificate");
        }

        Ok(Self { raw: der, parts })
    }

    pub fn as_ref(&self) -> CertificateRef<'_> {
        CertificateRef {
            raw: &self.raw,
            parts: &self.parts,
        }
    }
}

impl CertificateParts for Certificate {
    fn as_der(&self) -> &[u8] {
        &self.raw
    }

    fn parts(&self) -> &CertParts {
        &self.parts
    }
}

/// A parsed certificate
///
/// The "crypto" feature is necessary to actually parse and construct `Certificate`.
#[derive(Debug, Clone, Copy)]
pub struct CertificateRef<'a> {
    raw: &'a [u8],
    parts: &'a CertParts,
}

impl CertificateRef<'_> {
    pub fn to_owned(&self) -> Certificate {
        Certificate {
            raw: self.raw.to_vec(),
            parts: self.parts.clone(),
        }
    }
}

impl CertificateParts for CertificateRef<'_> {
    fn as_der(&self) -> &[u8] {
        self.raw
    }

    fn parts(&self) -> &CertParts {
        self.parts
    }
}

impl PartialEq for Certificate {
    fn eq(&self, rhs: &Self) -> bool {
        self.raw == rhs.raw
    }
}

impl Eq for Certificate {}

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

#[derive(Debug, Clone)]
pub struct CertificateChain {
    der: Vec<u8>,
    certs: Vec<(usize, CertParts)>,
}

impl CertificateChain {
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        if der.is_empty() {
            return Err(Error::IncompleteCertificate);
        }
        let mut parsed_certs = Vec::new();
        let mut remain = der.as_slice();
        while !remain.is_empty() {
            let (rem, parts) = CertParts::parse_parts(remain)?;
            let start = der.len() - remain.len();
            parsed_certs.push((start, parts));
            remain = rem;
        }
        let chain = Self {
            der,
            certs: parsed_certs,
        };
        chain.check_consistency()?;
        Ok(chain)
    }

    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    pub fn len(&self) -> usize {
        self.certs.len()
    }

    pub fn certs(&self) -> impl Iterator<Item = CertificateRef<'_>> {
        (0..self.len()).map(|i| self.cert(i))
    }

    pub fn cert(&self, index: usize) -> CertificateRef<'_> {
        let (offset, parts) = &self.certs[index];
        let end = self
            .certs
            .get(index + 1)
            .map_or(self.der.len(), |(next, _)| *next);
        CertificateRef {
            raw: &self.der[*offset..end],
            parts,
        }
    }

    pub fn check_consistency(&self) -> Result<(), Error> {
        let mut prev_cert: Option<CertificateRef<'_>> = None;
        for cert in self.certs() {
            if let Some(prev) = prev_cert {
                if prev.issuer() != cert.subject() {
                    return Err(Error::InconsitentCertificateChain {
                        expected: prev.issuer().clone(),
                        actual: cert.subject().clone(),
                    });
                }
            }
            prev_cert = Some(cert);
        }
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.cert(self.len() - 1).is_self_signed()
    }

    pub fn push(&mut self, cert: CertificateRef<'_>) {
        let offset = self.der.len();
        self.der.extend_from_slice(cert.as_der());
        self.certs.push((offset, cert.parts().clone()));
    }

    /// Remove the last certificate from the chain and return it.
    /// This method will not remove the last certificate as this type
    /// guarantee to contain at least one certificate.
    pub fn pop(&mut self) -> Option<Certificate> {
        if self.len() <= 1 {
            return None;
        }
        let (offset, parts) = self.certs.pop().unwrap();
        let cert_der = self.der.split_off(offset);
        Some(Certificate {
            raw: cert_der,
            parts,
        })
    }

    pub fn drain(self) -> impl Iterator<Item = Certificate> {
        let mut der = self.der;
        // split from the end, so that the remaining offsets stay valid
        let certs: Vec<_> = self
            .certs
            .into_iter()
            .rev()
            .map(|(offset, parts)| Certificate {
                raw: der.split_off(offset),
                parts,
            })
            .collect();
        certs.into_iter().rev()
    }

    pub fn verify_signatures(&self) -> Result<(), crate::Error> {
        if !self.is_complete() {
            return Err(Error::IncompleteCertificateChain.into());
        }
        for i in 0..self.len() {
            let cert = self.cert(i);
            let issuer_cert = if i == self.len() - 1 {
                debug_assert!(cert.is_self_signed());
                cert
            } else {
                self.cert(i + 1)
            };
            let issuer_pub_key = issuer_cert.parse_public_key()?;
            cert.verify_signature(issuer_pub_key.as_ref())?;
        }
        Ok(())
    }
}
