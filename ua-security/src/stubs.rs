//! `stub` module provides type stubs for the `ua-security` crate when the "crypto" feature is disabled.
//! This allows to limit the use of `#[cfg(feature = "crypto")]` compilation guards in crates that use `ua-security`.

pub mod pki {
    use crate::OwnCertKey;
    use crate::cert::Certificate;

    /// Stub PKI store struct when the "crypto" feature is disabled.
    ///
    /// Cannot be constructed
    pub struct Store(());

    impl Store {
        pub fn app_own_cert(&self, app_uri: &str) -> Option<&Certificate> {
            panic!("PKI store is not available when the \"crypto\" feature is disabled");
        }

        pub fn match_cert_key(&self, cert: &Certificate) -> crate::Result<Option<OwnCertKey>> {
            panic!("PKI store is not available when the \"crypto\" feature is disabled");
        }
    }
}

pub mod cert {
    use ua_core::ua;

    /// Stub implementation of the certificate type when the "crypto" feature is disabled.
    #[derive(Debug, Clone)]
    pub struct Certificate(());

    #[derive(Debug, Clone)]
    pub struct CertParts(());

    impl CertificateParts for Certificate {}

    pub trait CertificateParts {
        /// Get the raw DER-encoded bytes of the certificate.
        fn as_der(&self) -> &[u8] {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn parts(&self) -> &CertParts {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn serial(&self) -> &[u8] {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn validity(&self) -> (ua::DateTime, ua::DateTime) {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn uri(&self) -> Option<&str> {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn dns_names(&self) -> impl Iterator<Item = &str> {
            None.into_iter().chain(std::iter::empty())
        }

        fn ips(&self) -> impl Iterator<Item = &str> {
            None.into_iter().chain(std::iter::empty())
        }

        fn spki(&self) -> &[u8] {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn parse_public_key(&self) -> Result<crate::PublicKey, crate::Error> {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }

        fn thumbprint(&self) -> [u8; 20] {
            panic!("Certificate parts are not available when the \"crypto\" feature is disabled");
        }
    }

    #[derive(Debug, Clone)]
    pub struct RevocationList(());
}

pub mod keys {
    /// Stub implementation of the keys module when the "crypto" feature is disabled.
    #[derive(Debug, Clone)]
    pub struct PrivateKey(());

    impl PrivateKey {
        pub fn as_ref(&self) -> PrivateKeyRef<'_> {
            panic!("Private keys are not available when the \"crypto\" feature is disabled");
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PrivateKeyRef<'a>(std::marker::PhantomData<&'a ()>);

    #[derive(Debug, Clone)]
    pub struct PublicKey(());

    impl PublicKey {
        pub fn as_ref(&self) -> PublicKeyRef<'_> {
            panic!("Public keys are not available when the \"crypto\" feature is disabled");
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub struct PublicKeyRef<'a>(std::marker::PhantomData<&'a ()>);
}
