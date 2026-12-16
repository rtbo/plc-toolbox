use std::path::PathBuf;

/// A Public Key Infrastructure (PKI) store configuration for the OPC UA client.
/// It is used to initialize the PKI store for certificate validation and revocation checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreConfig {
    /// A filesystem-based PKI store.
    ///
    /// Load a PKI store from file-system. 
    /// The path is a directory containing PEM or DER encoded certificates and CRLs.
    ///
    /// The following directory structure is assumed:
    /// - [path]/trusted/  : contains trusted CA certificates or self-signed certificates.
    /// - [path]/issuers/  : contains intermediate CA certificates.
    /// - [path]/crls/     : contains revocation lists issued by the various CA.
    /// - [path]/rejected/ : rejected certificates will be placed here at runtime (optional).
    ///
    /// No assumption is made about the file names, except that *.der and *.pem files are considered to be certificates or CRLs of the corresponding format.
    /// Other files in the directories will be attempted to be parsed as DER or PEM encoded certificates or CRLs, and will be ignored if they cannot be parsed.
    Fs(PathBuf),
    /// The PKI store is loaded directly from memory. It can be constructed manually by adding certificates and CRLs to the store.
    Mem {
        /// List of trusted CA certificates or self-signed certificates in DER format.
        trusted: Vec<Vec<u8>>,
        /// List of intermediate CA certificates in DER format.
        issuers: Vec<Vec<u8>>,
        /// List of CRLs corresponding to the trusted and issuers CA certificates in DER format.
        revocations: Vec<Vec<u8>>,
        /// Optional directory to store rejected certificates at runtime.
        rejected_dir: Option<PathBuf>,
    },
}
