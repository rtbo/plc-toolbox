use super::cert::{CertParts, Certificate, CertificateParts, CertificateRef};
use crate::{Error, error};

#[derive(Debug, Clone)]
pub struct CertificateChain {
    der: Vec<u8>,
    certs: Vec<(usize, CertParts)>,
}

impl CertificateChain {
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        if der.is_empty() {
            return Err(error::InvalidCertificate::Incomplete.into());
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

    pub fn app_cert(&self) -> CertificateRef<'_> {
        self.cert(0)
    }

    pub fn ca_certs(&self) -> impl Iterator<Item = CertificateRef<'_>> {
        (1..self.len()).map(|i| self.cert(i))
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
                    return Err(Error::InconsistentCertificateChain {
                        expected: prev.issuer().to_string(),
                        actual: cert.subject().to_string(),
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
            return Err(Error::CertificateChainIncomplete);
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
