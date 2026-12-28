//! `stub` module provides type stubs for the `ua-security` crate when the "crypto" feature is disabled.
//! This allows to limit the use of `#[cfg(feature = "crypto")]` compilation guards in crates that use `ua-security`.

pub mod pki {
    /// Stub PKI store struct when the "crypto" feature is disabled.
    ///
    /// Cannot be constructed
    pub struct Store(());
}

pub mod cert {
    /// Stub implementation of the certificate type when the "crypto" feature is disabled.
    pub struct Certificate(());
    pub struct RevocationList(());
}

pub mod keys {
    /// Stub implementation of the keys module when the "crypto" feature is disabled.
    pub struct PrivateKey(());
    pub struct PrivateKeyRef<'a>(std::marker::PhantomData<&'a ()>);
    
    pub struct PublicKey(());
    pub struct PublicKeyRef<'a>(std::marker::PhantomData<&'a ()>);
}
