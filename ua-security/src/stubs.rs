//! `stub` module provides type stubs for the `ua-security` crate when the "crypto" feature is disabled.
//! This allows to limit the use of `#[cfg(feature = "crypto")]` compilation guards in crates that use `ua-security`.
//!
//! Every stub holds a [`Never`](self::Never), so that none of them can be constructed.
//! Dependents can name them, e.g. in an `Option` which is always `None`, and call their methods,
//! which are statically known to be unreachable.
//!
//! Signatures must be kept in line with the real ones, which is checked by `tests/api.rs`.

// code following a value of type `Never` is meant to be unreachable
#![allow(unreachable_code)]

#[doc(hidden)]
/// A type without any value
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Never {}

pub mod pki {
    use std::convert::Infallible;
    use std::marker::PhantomData;
    use std::path::Path;
    use std::{fmt, iter};

    use ua_core::ua;

    use super::Never;
    use crate::pki::{HostName, RevokedCertificate, SignatureAlgorithm};
    use crate::{OwnCertKey, PrivateKey, PublicKey, PublicKeyRef, Result};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DistinguishedName(pub(crate) Never);

    impl DistinguishedName {
        pub fn as_str(&self) -> &str {
            match self.0 {}
        }

        pub fn common_name(&self) -> &str {
            match self.0 {}
        }

        pub fn organization(&self) -> Option<&str> {
            match self.0 {}
        }
    }

    impl fmt::Display for DistinguishedName {
        fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.0 {}
        }
    }

    pub trait CertificateParts {
        #[doc(hidden)]
        fn never(&self) -> Never;

        fn as_der(&self) -> &[u8] {
            match self.never() {}
        }

        fn subject(&self) -> &DistinguishedName {
            match self.never() {}
        }

        fn serial(&self) -> &[u8] {
            match self.never() {}
        }

        fn validity(&self) -> (ua::DateTime, ua::DateTime) {
            match self.never() {}
        }

        fn is_currently_valid(&self) -> bool {
            match self.never() {}
        }

        fn uri(&self) -> Option<&str> {
            match self.never() {}
        }

        fn issuer(&self) -> &DistinguishedName {
            match self.never() {}
        }

        fn is_self_signed(&self) -> bool {
            match self.never() {}
        }

        fn host_names(&self) -> impl Iterator<Item = HostName<'_>> {
            let names: iter::Empty<_> = match self.never() {};
            names
        }

        fn spki(&self) -> &[u8] {
            match self.never() {}
        }

        fn parse_public_key(&self) -> Result<PublicKey> {
            match self.never() {}
        }

        fn thumbprint(&self) -> [u8; 20] {
            match self.never() {}
        }

        fn tbs(&self) -> &[u8] {
            match self.never() {}
        }

        fn signature_algorithm(&self) -> SignatureAlgorithm {
            match self.never() {}
        }

        fn signature(&self) -> &[u8] {
            match self.never() {}
        }

        fn verify_signature(&self, public_key: PublicKeyRef<'_>) -> Result<()> {
            match self.never() {}
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Certificate(pub(crate) Never);

    impl Certificate {
        pub fn as_ref(&self) -> CertificateRef<'_> {
            match self.0 {}
        }
    }

    impl CertificateParts for Certificate {
        fn never(&self) -> Never {
            self.0
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct CertificateRef<'a>(Never, PhantomData<&'a Infallible>);

    impl CertificateRef<'_> {
        pub fn to_owned(&self) -> Certificate {
            match self.0 {}
        }
    }

    impl CertificateParts for CertificateRef<'_> {
        fn never(&self) -> Never {
            self.0
        }
    }

    #[derive(Debug, Clone)]
    pub struct CertificateChain(Never);

    impl CertificateChain {
        pub fn as_der(&self) -> &[u8] {
            match self.0 {}
        }

        pub fn len(&self) -> usize {
            match self.0 {}
        }

        pub fn certs(&self) -> impl Iterator<Item = CertificateRef<'_>> {
            let certs: iter::Empty<_> = match self.0 {};
            certs
        }

        pub fn cert(&self, index: usize) -> CertificateRef<'_> {
            match self.0 {}
        }

        pub fn check_consistency(&self) -> Result<()> {
            match self.0 {}
        }

        pub fn is_complete(&self) -> bool {
            match self.0 {}
        }

        pub fn push(&mut self, cert: CertificateRef<'_>) {
            match self.0 {}
        }

        pub fn pop(&mut self) -> Option<Certificate> {
            match self.0 {}
        }

        pub fn drain(self) -> impl Iterator<Item = Certificate> {
            let certs: iter::Empty<_> = match self.0 {};
            certs
        }

        pub fn verify_signatures(&self) -> Result<()> {
            match self.0 {}
        }
    }

    #[derive(Debug, Clone)]
    pub struct RevocationList(Never);

    impl RevocationList {
        pub fn as_der(&self) -> &[u8] {
            match self.0 {}
        }

        pub fn issuer(&self) -> &DistinguishedName {
            match self.0 {}
        }

        pub fn last_update(&self) -> ua::DateTime {
            match self.0 {}
        }

        pub fn next_update(&self) -> Option<ua::DateTime> {
            match self.0 {}
        }

        pub fn revoked_certificates(&self) -> impl Iterator<Item = RevokedCertificate<'_>> {
            let revoked: iter::Empty<_> = match self.0 {};
            revoked
        }

        pub fn is_revoked(&self, serial: &[u8]) -> bool {
            match self.0 {}
        }
    }

    #[derive(Debug)]
    pub enum Store {
        Mem(MemStore),
        Fs(FsStore),
    }

    impl Store {
        pub(crate) fn never(&self) -> Never {
            match self {
                Store::Mem(store) => store.never,
                Store::Fs(store) => store.0,
            }
        }

        pub fn own_certs(&self) -> &[Certificate] {
            match self.never() {}
        }

        pub fn own_keys(&self) -> &[PrivateKey] {
            match self.never() {}
        }

        pub fn trusted_certs(&self) -> &[Certificate] {
            match self.never() {}
        }

        pub fn trusted_crls(&self) -> &[RevocationList] {
            match self.never() {}
        }

        pub fn issuer_certs(&self) -> &[Certificate] {
            match self.never() {}
        }

        pub fn issuer_crls(&self) -> &[RevocationList] {
            match self.never() {}
        }

        pub fn app_own_cert(&self, app_uri: &str) -> Option<&Certificate> {
            match self.never() {}
        }

        pub fn match_cert_key(&self, cert: &Certificate) -> Result<Option<OwnCertKey>> {
            match self.never() {}
        }

        pub fn complete_chain(&self, chain: &mut CertificateChain) {
            match self.never() {}
        }

        pub fn is_trusted(&self, cert: CertificateRef<'_>) -> bool {
            match self.never() {}
        }
    }

    #[derive(Debug)]
    pub struct MemStore {
        pub own_certs: Vec<Certificate>,
        pub own_private_keys: Vec<PrivateKey>,
        pub trusted_certs: Vec<Certificate>,
        pub trusted_crls: Vec<RevocationList>,
        pub issuer_certs: Vec<Certificate>,
        pub issuer_crls: Vec<RevocationList>,
        never: Never,
    }

    #[derive(Debug)]
    pub struct FsStore(Never);

    impl FsStore {
        pub fn root(&self) -> &Path {
            match self.0 {}
        }

        pub fn reload_cache(&mut self) -> Result<()> {
            match self.0 {}
        }

        pub fn reject_cert(&self, cert: Certificate) -> Result<()> {
            match self.0 {}
        }
    }
}

pub mod keys {
    use std::convert::Infallible;
    use std::marker::PhantomData;

    use super::Never;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PrivateKey(pub(crate) Never);

    impl PrivateKey {
        pub fn as_ref(&self) -> PrivateKeyRef<'_> {
            match self.0 {}
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PrivateKeyRef<'a>(Never, PhantomData<&'a Infallible>);

    impl PrivateKeyRef<'_> {
        pub fn as_public_key(&self) -> PublicKeyRef<'_> {
            match self.0 {}
        }

        pub fn size(&self) -> usize {
            match self.0 {}
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PublicKey(Never);

    impl PublicKey {
        pub fn as_ref(&self) -> PublicKeyRef<'_> {
            match self.0 {}
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PublicKeyRef<'a>(Never, PhantomData<&'a Infallible>);

    impl PublicKeyRef<'_> {
        pub fn size(&self) -> usize {
            match self.0 {}
        }
    }

    impl PartialEq<PublicKey> for PublicKeyRef<'_> {
        fn eq(&self, _: &PublicKey) -> bool {
            match self.0 {}
        }
    }

    impl PartialEq<PublicKeyRef<'_>> for PublicKey {
        fn eq(&self, _: &PublicKeyRef<'_>) -> bool {
            match self.0 {}
        }
    }
}
