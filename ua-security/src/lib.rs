//! OPC UA security: security policies, keys and certificates.
//!
//! Cryptography is enabled by the "crypto" feature. Without it, the `None` security policy is the
//! only one available, and the key and certificate types are stubs that can be named (e.g. in an
//! `Option`) but never constructed, so that dependent crates don't need to be feature gated.

#![cfg_attr(
    not(feature = "crypto"),
    allow(dead_code, unused_variables, unused_imports)
)]

mod error;
mod policy;

#[cfg(feature = "crypto")]
pub mod crypto;

#[cfg(not(feature = "crypto"))]
mod stubs;

#[cfg(feature = "crypto")]
pub mod keys;
#[cfg(not(feature = "crypto"))]
pub mod keys {
    pub use super::stubs::keys::*;
}

pub mod pki;

pub use error::{CertAttribute, Error, Result};
pub use keys::{PrivateKey, PrivateKeyRef, PublicKey, PublicKeyRef};
pub use pki::{Certificate, DerPrivKey, OwnCertKey, RevocationList};
#[cfg(feature = "crypto")]
pub use policy::BASIC256_SHA256_POLICY_URI;
pub use policy::{NONE_POLICY_URI, SecurityPolicy, SymKeys};
