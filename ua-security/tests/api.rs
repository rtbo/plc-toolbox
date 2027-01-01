//! The API which dependents can use without any `#[cfg]` guard.
//!
//! Nothing runs here: this file only has to compile, with and without the "crypto" feature.
#![allow(dead_code)]

use std::path::Path;

use ua_core::ua;
use ua_security::pki::{
    CertificateChain, CertificateParts, CertificateRef, DistinguishedName, FsStore, HostName,
    MemStore, RevokedCertificate, SignatureAlgorithm, Store,
};
use ua_security::{
    Certificate, OwnCertKey, PrivateKey, PrivateKeyRef, PublicKey, PublicKeyRef, Result,
    RevocationList,
};

fn certificate_parts(cert: &impl CertificateParts, key: PublicKeyRef<'_>) -> Result<()> {
    let _: &[u8] = cert.as_der();
    let _: &DistinguishedName = cert.subject();
    let _: &[u8] = cert.serial();
    let _: (ua::DateTime, ua::DateTime) = cert.validity();
    let _: bool = cert.is_currently_valid();
    let _: Option<&str> = cert.uri();
    let _: &DistinguishedName = cert.issuer();
    let _: bool = cert.is_self_signed();
    let _: Option<HostName<'_>> = cert.host_names().next();
    let _: &[u8] = cert.spki();
    let _: PublicKey = cert.parse_public_key()?;
    let _: [u8; 20] = cert.thumbprint();
    let _: &[u8] = cert.tbs();
    let _: SignatureAlgorithm = cert.signature_algorithm();
    let _: &[u8] = cert.signature();
    cert.verify_signature(key)
}

fn certificate(cert: &Certificate, key: PublicKeyRef<'_>) -> Result<()> {
    let reference: CertificateRef<'_> = cert.as_ref();
    let _: Certificate = reference.to_owned();
    let _: bool = *cert == cert.clone();
    certificate_parts(&reference, key)?;
    certificate_parts(cert, key)
}

fn distinguished_name(name: &DistinguishedName) {
    let _: &str = name.as_str();
    let _: &str = name.common_name();
    let _: Option<&str> = name.organization();
    let _: String = name.to_string();
}

fn chain(mut chain: CertificateChain) -> Result<()> {
    let _: &[u8] = chain.as_der();
    let _: usize = chain.len();
    let _: Option<CertificateRef<'_>> = chain.certs().next();
    let cert: Certificate = chain.cert(0).to_owned();
    chain.check_consistency()?;
    let _: bool = chain.is_complete();
    chain.push(cert.as_ref());
    let _: Option<Certificate> = chain.pop();
    chain.verify_signatures()?;
    let _: Option<Certificate> = chain.drain().next();
    Ok(())
}

fn revocation_list(crl: &RevocationList) {
    let _: &[u8] = crl.as_der();
    let _: &DistinguishedName = crl.issuer();
    let _: ua::DateTime = crl.last_update();
    let _: Option<ua::DateTime> = crl.next_update();
    let _: Option<RevokedCertificate<'_>> = crl.revoked_certificates().next();
    let _: bool = crl.is_revoked(&[]);
}

fn store(store: &Store, cert: &Certificate, chain: &mut CertificateChain) -> Result<()> {
    let _: &[Certificate] = store.own_certs();
    let _: &[PrivateKey] = store.own_keys();
    let _: &[Certificate] = store.trusted_certs();
    let _: &[RevocationList] = store.trusted_crls();
    let _: &[Certificate] = store.issuer_certs();
    let _: &[RevocationList] = store.issuer_crls();
    let _: Option<&Certificate> = store.app_own_cert("urn:app");
    let _: Option<OwnCertKey> = store.match_cert_key(cert)?;
    store.complete_chain(chain);
    let _: bool = store.is_trusted(cert.as_ref());
    match store {
        Store::Mem(store) => mem_store(store),
        Store::Fs(_) => (),
    }
    Ok(())
}

fn mem_store(store: &MemStore) {
    let _: &Vec<Certificate> = &store.own_certs;
    let _: &Vec<PrivateKey> = &store.own_private_keys;
    let _: &Vec<Certificate> = &store.trusted_certs;
    let _: &Vec<RevocationList> = &store.trusted_crls;
    let _: &Vec<Certificate> = &store.issuer_certs;
    let _: &Vec<RevocationList> = &store.issuer_crls;
}

fn fs_store(store: &mut FsStore, cert: Certificate) -> Result<()> {
    let _: &Path = store.root();
    store.reload_cache()?;
    store.reject_cert(cert)
}

fn keys(private: &PrivateKey, public: &PublicKey) {
    let reference: PrivateKeyRef<'_> = private.as_ref();
    let _: usize = reference.size();
    let _: bool = reference.as_public_key() == *public;
    let _: bool = *public == public.as_ref();
    let _: usize = public.as_ref().size();
}

fn own_cert_key(ock: OwnCertKey) {
    let _: &Certificate = ock.cert();
    let _: &PrivateKey = ock.private_key();
    let _: &[&str] = ock.compatible_policies();
    let _: (Certificate, PrivateKey) = ock.into_parts();
}
