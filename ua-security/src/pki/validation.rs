use crate::pki::{CertificateChain, CertificateParts, HostName, KeyUsage, keyusage};
use crate::{Error, error};

#[derive(Debug)]
pub enum RemoteAppType<'a> {
    Server(HostName<'a>),
    Client,
}

#[derive(Debug)]
pub struct Params<'a> {
    pub security_policy: crate::SecurityPolicy,
    pub store: &'a super::Store,
    pub remote_app_uri: &'a str,
    pub remote_app_type: RemoteAppType<'a>,
    pub check_ca_revocation: bool,
}

#[cfg(not(feature = "crypto"))]
#[allow(unreachable_code)]
/// Stub certificate validation function
pub fn validate_remote_certificate(
    remote_certificate: Vec<u8>,
    params: Params<'_>,
) -> crate::Result<CertificateChain> {
    match params.store.never() {}
}

#[cfg(feature = "crypto")]
/// Verify a remote certificate according to OPC UA Part 4 §6.1.3
pub fn validate_remote_certificate(
    remote_certificate: Vec<u8>,
    params: Params<'_>,
) -> crate::Result<CertificateChain> {
    // step 1: check the certificate structure
    let mut remote_chain = CertificateChain::from_der(remote_certificate)?;
    {
        let app_cert = remote_chain.cert(0);
        if app_cert.subject().organization().is_none() {
            return Err(error::InvalidCertificate::MissingAttribute(
                error::CertAttribute::Organization,
            )
            .into());
        }
        if app_cert.uri().is_none() {
            return Err(
                error::InvalidCertificate::MissingAttribute(error::CertAttribute::Uri).into(),
            );
        }
        if matches!(params.remote_app_type, RemoteAppType::Server(_))
            && app_cert.host_names().next().is_none()
        {
            return Err(error::InvalidCertificate::MissingAttribute(
                error::CertAttribute::HostName,
            )
            .into());
        }
    }

    // step 2: build the trust chain and verify completeness
    // check that the chain is a proper linked list of certificates
    remote_chain.check_consistency()?;
    params.store.complete_chain(&mut remote_chain);
    // verify that the chain is complete, i.e. ends with a self-signed certificate
    if !remote_chain.is_complete() {
        return Err(Error::CertificateChainIncomplete);
    }

    // step 3: verify the signatures of the chain
    remote_chain.verify_signatures()?;

    // step 4: verify compliance with security policy
    params
        .security_policy
        .check_certificate_chain(&remote_chain)?;

    // step 5: verify that at least one certificate in the chain is trusted
    remote_chain
        .certs()
        .any(|cert| params.store.is_trusted(cert))
        .ok_or(Error::CertificateUntrusted)?;

    // step 6: check the validity period of the certificates in the chain
    for i in 0..remote_chain.len() {
        let cert = remote_chain.cert(i);
        if !cert.is_currently_valid() {
            if i == 0 {
                return Err(Error::CertificateTimeInvalid);
            } else {
                return Err(Error::CertificateIssuerTimeInvalid);
            }
        }
    }

    let app_cert = remote_chain.cert(0);

    // step 7: check hostname for server certificates
    match &params.remote_app_type {
        RemoteAppType::Server(hostname) => {
            if !app_cert.host_names().any(|hn| hn == *hostname) {
                return Err(Error::CertificateHostNameInvalid {
                    expected: hostname.to_string(),
                    actual: app_cert.host_names().map(|hn| hn.to_string()).collect(),
                });
            }
        }
        _ => {}
    }

    // step 8: check that the application URI in the certificate matches the expected URI
    let cert_uri = app_cert
        .uri()
        .expect("Certificate URI presence should have been checked in step 1");
    if cert_uri != params.remote_app_uri {
        return Err(crate::Error::CertificateUriInvalid {
            expected: params.remote_app_uri.to_string(),
            actual: cert_uri.to_string(),
        });
    }

    // step 9: check the certificate usages
    check_usage(&remote_chain)?;

    // steps 10 and 11
    for i in 0..remote_chain.len() {
        let cert = remote_chain.cert(i);
        match params.store.find_issuer_crl(cert.issuer()) {
            // step 10: find revocation lists
            None if i == 0 => {
                return Err(Error::CertificateRevocationUnknown);
            }
            None if params.check_ca_revocation => {
                return Err(Error::CertificateIssuerRevocationUnknown);
            }
            None => {}
            // step 11: check revocation status of the certificates in the chain
            Some(crl) => {
                if crl.is_revoked(cert.serial()) {
                    return Err(if i == 0 {
                        Error::CertificateRevoked
                    } else {
                        Error::CertificateIssuerRevoked
                    });
                }
            }
        }
    }

    Ok(remote_chain)
}

#[cfg(feature = "crypto")]
fn check_usage(chain: &CertificateChain) -> crate::Result<()> {
    let app_cert = chain.app_cert();

    let mut required_usage = match app_cert.signature_algorithm() {
        super::SignatureAlgorithm::RsaSha256 => {
            keyusage::DIGITAL_SIGNATURE
                | keyusage::NON_REPUDIATION
                | keyusage::KEY_ENCIPHERMENT
                | keyusage::DATA_ENCIPHERMENT
        }
    };
    if app_cert.is_self_signed() {
        required_usage |= keyusage::KEY_CERT_SIGN;
    }
    let Some(key_usage) = app_cert.key_usage() else {
        return Err(
            error::InvalidCertificate::MissingAttribute(error::CertAttribute::KeyUsage).into(),
        );
    };
    if !key_usage.has_all_flags(required_usage) {
        return Err(Error::CertificateUseNotAllowed(
            error::CertificateUseNotAllowed::KeyUsage {
                expected: KeyUsage {
                    flags: required_usage,
                },
                actual: key_usage,
            },
        ));
    }

    if chain.ca_certs().any(|cert| !cert.is_ca()) {
        return Err(Error::CertificateIssuerUseNotAllowed(
            error::CertificateUseNotAllowed::NotCA,
        ));
    }

    for (i, cert) in chain.certs().enumerate() {
        if let Some(constraint) = cert.path_len_constraint() {
            let actual = (chain.len() - i - 1) as u32;
            if actual > constraint {
                let err = error::CertificateUseNotAllowed::PathLen { constraint, actual };
                return Err(if i == 0 {
                    Error::CertificateUseNotAllowed(err)
                } else {
                    Error::CertificateIssuerUseNotAllowed(err)
                });
            }
        }
    }

    Ok(())
}
