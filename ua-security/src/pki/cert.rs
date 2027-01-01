use std::net::IpAddr;
use std::range::Range;

use ua_core::ua;
use x509_parser::asn1_rs;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::OID_PKCS1_SHA256WITHRSA;

use super::{DistinguishedName, HostName, SignatureAlgorithm};
use crate::crypto::{self, AsymVerify};
use crate::pki::{KeyUsage, keyusage};
use crate::{Error, error};

impl TryFrom<&asn1_rs::Oid<'_>> for SignatureAlgorithm {
    type Error = Error;

    fn try_from(oid: &asn1_rs::Oid<'_>) -> Result<Self, Self::Error> {
        if oid == &OID_PKCS1_SHA256WITHRSA {
            Ok(SignatureAlgorithm::RsaSha256)
        } else {
            Err(Error::UnsupportedAlgorithm(oid.to_id_string()))
        }
    }
}

pub(super) fn asn1_time_to_ua(time: &x509_parser::time::ASN1Time) -> ua::DateTime {
    let timestamp = time.timestamp();
    ua::DateTime::from_unix_timestamp(timestamp)
}

#[derive(Debug, Clone)]
enum HostNameRange {
    Ip(IpAddr),
    Dns(Range<usize>),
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
    key_usage: Option<KeyUsage>,
    is_ca: bool,
    path_len_constraint: Option<u32>,
    tbs: Range<usize>,
    signature_algorithm: SignatureAlgorithm,
    signature: Range<usize>,
}

impl CertParts {
    pub(super) fn parse_parts(der: &[u8]) -> Result<(&[u8], Self), Error> {
        let (rem, cert) = x509_parser::parse_x509_certificate(der)?;

        if cert.tbs_certificate.signature.algorithm != cert.signature_algorithm.algorithm {
            return Err(error::InvalidCertificate::SignatureAlgorithmMismatch.into());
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
                        let ip = match bytes.len() {
                            4 => IpAddr::from(
                                <[u8; 4]>::try_from(*bytes)
                                    .map_err(|_| error::InvalidCertificate::InvalidIpAddress)?,
                            ),
                            16 => IpAddr::from(
                                <[u8; 16]>::try_from(*bytes)
                                    .map_err(|_| error::InvalidCertificate::InvalidIpAddress)?,
                            ),
                            _ => {
                                return Err(error::InvalidCertificate::InvalidIpAddress.into());
                            }
                        };
                        host_names.push(HostNameRange::Ip(ip));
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

        let key_usage = cert.key_usage()?.map(|ku| {
            let mut key_usage = KeyUsage::default();
            if ku.value.digital_signature() {
                key_usage.set_flags(keyusage::DIGITAL_SIGNATURE);
            }
            if ku.value.non_repudiation() {
                key_usage.set_flags(keyusage::NON_REPUDIATION);
            }
            if ku.value.key_encipherment() {
                key_usage.set_flags(keyusage::KEY_ENCIPHERMENT);
            }
            if ku.value.data_encipherment() {
                key_usage.set_flags(keyusage::DATA_ENCIPHERMENT);
            }
            if ku.value.key_cert_sign() {
                key_usage.set_flags(keyusage::KEY_CERT_SIGN);
            }
            key_usage
        });
        let ext_key_usage = cert.extended_key_usage()?.map(|eku| {
            let mut key_usage = KeyUsage::default();
            if eku.value.server_auth {
                key_usage.set_flags(keyusage::SERVER_AUTH);
            }
            if eku.value.client_auth {
                key_usage.set_flags(keyusage::CLIENT_AUTH);
            }
            key_usage
        });
        let key_usage = match (key_usage, ext_key_usage) {
            (Some(ku), Some(eku)) => Some(ku | eku),
            (Some(ku), None) => Some(ku),
            (None, Some(eku)) => Some(eku),
            (None, None) => None,
        };

        let Some(bc) = cert.basic_constraints()? else {
            return Err(error::InvalidCertificate::MissingAttribute(
                error::CertAttribute::BasicConstraints,
            )
            .into());
        };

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
                key_usage,
                is_ca: bc.value.ca,
                path_len_constraint: bc.value.path_len_constraint,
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
    fn is_currently_valid(&self) -> bool {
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
            HostNameRange::Ip(ip) => HostName::Ip(*ip),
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

    fn key_usage(&self) -> Option<KeyUsage> {
        self.parts().key_usage
    }

    fn is_ca(&self) -> bool {
        self.parts().is_ca
    }

    fn path_len_constraint(&self) -> Option<u32> {
        self.parts().path_len_constraint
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
    pub(super) raw: Vec<u8>,
    pub(super) parts: CertParts,
}

impl Certificate {
    /// Parse a DER encoded certificate.
    ///
    /// If `der` contains a chain, only the first (leaf) certificate is kept.
    /// Use [`CertificateChain`](super::CertificateChain) to keep the whole chain.
    pub fn from_der(mut der: Vec<u8>) -> Result<Self, Error> {
        let (rem, parts) = CertParts::parse_parts(&der)?;

        let len = der.len() - rem.len();
        der.truncate(len);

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
    pub(super) raw: &'a [u8],
    pub(super) parts: &'a CertParts,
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
