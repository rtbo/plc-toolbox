use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cert::{CertificateChain, CertificateParts, RevocationList};
use crate::crypto::der;
use crate::{Certificate, OwnCertKey, PrivateKey, cert};

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("Folder does not exist or can't be read: {0}")]
    MissingFolder(PathBuf),

    #[error("I/O error: {0}")]
    Io(Arc<std::io::Error>),

    #[error("Mismatched certificate and private key: {0}")]
    MismatchedCertAndKey(String),

    #[error("Failed to parse certificate: {0}")]
    CertificateParseError(#[from] x509_parser::nom::Err<x509_parser::error::X509Error>),

    #[error("Failed to parse PEM certificate: {0}")]
    PemParseError(String),
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(Arc::new(err))
    }
}

#[derive(Debug)]
pub enum Store {
    Mem(MemStore),
    Fs(FsStore),
}

impl Store {
    fn cache(&self) -> &MemStore {
        match self {
            Store::Mem(store) => store,
            Store::Fs(store) => store.cache(),
        }
    }

    pub fn own_certs(&self) -> &[Certificate] {
        &self.cache().own_certs
    }

    pub fn own_keys(&self) -> &[crate::PrivateKey] {
        &self.cache().own_private_keys
    }

    pub fn trusted_certs(&self) -> &[Certificate] {
        &self.cache().trusted_certs
    }

    pub fn trusted_crls(&self) -> &[RevocationList] {
        &self.cache().trusted_crls
    }

    pub fn issuer_certs(&self) -> &[Certificate] {
        &self.cache().issuer_certs
    }

    pub fn issuer_crls(&self) -> &[RevocationList] {
        &self.cache().issuer_crls
    }

    pub fn app_own_cert(&self, app_uri: &str) -> Option<&Certificate> {
        self.cache()
            .own_certs
            .iter()
            .find(|cert| cert.uri().map(|uri| uri == app_uri).unwrap_or(false))
    }

    pub fn match_cert_key(&self, cert: &Certificate) -> crate::Result<Option<OwnCertKey>> {
        let pub_key = cert.parse_public_key()?;
        let private_key = self
            .cache()
            .own_private_keys
            .iter()
            .find(|key| key.as_ref().as_public_key() == pub_key);
        Ok(private_key.map(|key| OwnCertKey {
            cert: cert.clone(),
            private_key: key.clone(),
        }))
    }

    pub fn complete_chain(&self, chain: &mut CertificateChain) {
        if chain.is_complete() {
            return;
        }

        let mut last_cert = chain.cert(chain.len() - 1);

        while !last_cert.is_self_signed() {
            let issuer_cert = self
                .cache()
                .issuer_certs
                .iter()
                .find(|cert| cert.subject() == last_cert.issuer());

            match issuer_cert {
                Some(cert) => {
                    chain.push(cert.as_ref());
                    last_cert = cert.as_ref();
                }
                None => return,
            }
        }
    }

    pub fn is_trusted(&self, cert: &Certificate) -> crate::Result<bool> {
        let thumbprint = cert.thumbprint();
        for trusted_cert in self.cache().trusted_certs.iter() {
            if trusted_cert.thumbprint() == thumbprint {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[derive(Debug, Default)]
pub struct MemStore {
    pub own_certs: Vec<Certificate>,
    pub own_private_keys: Vec<PrivateKey>,
    pub trusted_certs: Vec<Certificate>,
    pub trusted_crls: Vec<RevocationList>,
    pub issuer_certs: Vec<Certificate>,
    pub issuer_crls: Vec<RevocationList>,
}

#[derive(Debug)]
pub struct FsStore {
    root: PathBuf,
    cache: MemStore,
}

impl FsStore {
    pub fn new(root: PathBuf) -> Result<Self, crate::Error> {
        if !root.exists() {
            return Err(Error::MissingFolder(root).into());
        }
        let cache = load_fs_store_cache(&root)?;
        Ok(Self { root, cache })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn reload_cache(&mut self) -> Result<(), crate::Error> {
        self.cache = Default::default();
        self.cache = load_fs_store_cache(self.root())?;
        Ok(())
    }

    fn rejected_certs_dir(&self) -> PathBuf {
        self.root.join("rejected/certs")
    }
}

fn cert_file_name(cert: &Certificate) -> String {
    let common_name = cert.subject().common_name().replace(" ", "_");
    let serial_hex = hex::encode(cert.serial());
    format!("{}-{}.der", common_name, serial_hex)
}

fn file_entries(dir: PathBuf) -> crate::Result<impl Iterator<Item = PathBuf>> {
    let read_dir = fs::read_dir(&dir).map_err(|_| Error::MissingFolder(dir.to_path_buf()))?;
    let iter = read_dir.filter_map(|entry| entry.ok()).filter_map(|entry| {
        match entry.file_type() {
            Ok(file_type) if file_type.is_file() => (),
            _ => return None,
        }
        Some(entry.path())
    });
    Ok(iter)
}

fn certificate_entries(
    dir: PathBuf,
) -> crate::Result<impl Iterator<Item = crate::Result<Certificate>>> {
    let certs = file_entries(dir)?.map(|path| {
        let content = fs::read(&path).map_err(self::Error::from)?;
        let ext = path.extension().and_then(|e| e.to_str());
        let der = match ext {
            Some("pem") => {
                der::from_pem(&content).map_err(|e| Error::PemParseError(e.to_string()))?
            }
            Some("der") => content,
            _ => der::from_pem_or_der(content).map_err(|e| Error::PemParseError(e.to_string()))?,
        };
        let cert = Certificate::from_der(der)?;
        Ok(cert)
    });
    Ok(certs)
}

fn crl_entries(
    dir: PathBuf,
) -> crate::Result<impl Iterator<Item = crate::Result<cert::RevocationList>>> {
    let certs = file_entries(dir)?.map(|path| {
        let content = fs::read(&path).map_err(self::Error::from)?;
        let ext = path.extension().and_then(|e| e.to_str());
        let der = match ext {
            Some("pem") => {
                der::from_pem(&content).map_err(|e| Error::PemParseError(e.to_string()))?
            }
            Some("der") => content,
            _ => der::from_pem_or_der(content).map_err(|e| Error::PemParseError(e.to_string()))?,
        };
        let cert = RevocationList::from_der(der)?;
        Ok(cert)
    });
    Ok(certs)
}

fn load_fs_store_cache(root: &Path) -> crate::Result<MemStore> {
    let own_certs = certificate_entries(root.join("own/certs"))?.collect::<Result<Vec<_>, _>>()?;
    let own_keys = file_entries(root.join("own/private"))?
        .map(|path| {
            let content = fs::read(&path).map_err(self::Error::from)?;
            let ext = path.extension().and_then(|e| e.to_str());
            let der = match ext {
                Some("pem") => {
                    der::from_pem(&content).map_err(|e| Error::PemParseError(e.to_string()))?
                }
                Some("der") => content,
                _ => der::from_pem_or_der(content)
                    .map_err(|e| Error::PemParseError(e.to_string()))?,
            };
            Ok::<_, crate::Error>(PrivateKey::from_der(&der)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let trusted_certs =
        certificate_entries(root.join("trusted/certs"))?.collect::<Result<Vec<_>, _>>()?;
    let trusted_crls = crl_entries(root.join("trusted/crl"))?.collect::<Result<Vec<_>, _>>()?;
    let issuer_certs =
        certificate_entries(root.join("issuer/certs"))?.collect::<Result<Vec<_>, _>>()?;
    let issuer_crls = crl_entries(root.join("issuer/crl"))?.collect::<Result<Vec<_>, _>>()?;

    Ok(MemStore {
        own_certs,
        own_private_keys: own_keys,
        trusted_certs,
        trusted_crls,
        issuer_certs,
        issuer_crls,
    })
}

impl FsStore {
    fn cache(&self) -> &MemStore {
        &self.cache
    }

    pub fn reject_cert(&self, cert: Certificate) -> crate::Result<()> {
        let rejected_dir = self.rejected_certs_dir();
        if !rejected_dir.exists() {
            fs::create_dir_all(&rejected_dir)
                .map_err(|_| Error::MissingFolder(rejected_dir.clone()))?;
        }
        let file_name = cert_file_name(&cert);
        let file_path = rejected_dir.join(file_name);
        fs::write(file_path, cert.as_der()).map_err(self::Error::from)?;
        Ok(())
    }
}
