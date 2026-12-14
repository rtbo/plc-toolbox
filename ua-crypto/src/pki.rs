use std::path::PathBuf;

/// A Public Key Infrastructure (PKI) store configuration for the OPC UA client.
/// It is used to initialize the PKI store for certificate validation and revocation checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreConfig {
    /// A filesystem-based PKI store.
    ///
    /// Load a PKI store system store. `Store::path` is a directory containing PEM or DER encoded certificates and CRLs.
    /// It is used to build the trust chain for certificate validation and revocation checking.
    ///
    /// The following directory structure assumed:
    /// - [path]/trusted/certs/ : contains trusted CA certificates or self-signed certificates.
    /// - [path]/trusted/crls/  : contains CRLs corresponding to the trusted CA certificates.
    /// - [path]/issuers/certs/ : contains intermediate CA certificates.
    /// - [path]/issuers/crls/  : contains CRLs corresponding to the intermediate CA certificates.
    /// - [path]/rejected/      : rejected certificates will be placed here at runtime (optional).
    ///
    /// No assumption is made about the file names, except that *.der and *.pem files are considered to be certificates or CRLs of the corresponding format.
    /// Other files in the directories will be attempted to be parsed as DER or PEM encoded certificates or CRLs, and will be ignored if they cannot be parsed.
    Fs(PathBuf),
    /// The PKI store is loaded directly from memory. It can be constructed manually by adding certificates and CRLs to the store.
    Mem {
        /// List of trusted CA certificates or self-signed certificates in DER format.
        trusted_certs: Vec<Vec<u8>>,
        /// List of trusted CRLs corresponding to the trusted CA certificates in DER format.
        trusted_crls: Vec<Vec<u8>>,
        /// List of intermediate CA certificates in DER format.
        issuer_certs: Vec<Vec<u8>>,
        /// List of CRLs corresponding to the intermediate CA certificates in DER format.
        issuer_crls: Vec<Vec<u8>>,
        /// Optional directory to store rejected certificates at runtime.
        rejected_dir: Option<PathBuf>,
    },
}
