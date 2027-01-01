use std::fmt;
use std::range::Range;

use x509_parser::asn1_rs;
use x509_parser::error::X509Error;
use x509_parser::x509::X509Name;

use crate::{CertAttribute, Error, error};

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

            let attr_value = attribute_value_to_string(attr.attr_value())
                .map_err(|_| error::InvalidCertificate::NotUtf8)?;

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

        let cn_range = cn_range.ok_or(error::InvalidCertificate::MissingAttribute(
            CertAttribute::CommonName,
        ))?;

        Ok(Self {
            repr,
            cn_range,
            o_range,
        })
    }
}
