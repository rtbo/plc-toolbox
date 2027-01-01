use std::fmt;

pub(crate) const DIGITAL_SIGNATURE: u8 = 1 << 0;
pub(crate) const NON_REPUDIATION: u8 = 1 << 1;
pub(crate) const KEY_ENCIPHERMENT: u8 = 1 << 2;
pub(crate) const DATA_ENCIPHERMENT: u8 = 1 << 3;
pub(crate) const KEY_CERT_SIGN: u8 = 1 << 4;
pub(crate) const SERVER_AUTH: u8 = 1 << 5;
pub(crate) const CLIENT_AUTH: u8 = 1 << 6;

/// Gather the key usage and extended key usage flags from a certificate.
/// Flags not relevant for OPC/UA are intentionally ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct KeyUsage {
    pub(crate) flags: u8,
}

impl KeyUsage {
    pub(crate) fn has_all_flags(&self, flags: u8) -> bool {
        (self.flags & flags) == flags
    }

    pub(crate) fn set_flags(&mut self, flags: u8) {
        self.flags |= flags;
    }

    pub fn digital_signature(&self) -> bool {
        self.has_all_flags(DIGITAL_SIGNATURE)
    }

    pub fn non_repudiation(&self) -> bool {
        self.has_all_flags(NON_REPUDIATION)
    }

    pub fn key_encipherment(&self) -> bool {
        self.has_all_flags(KEY_ENCIPHERMENT)
    }

    pub fn data_encipherment(&self) -> bool {
        self.has_all_flags(DATA_ENCIPHERMENT)
    }

    pub fn key_cert_sign(&self) -> bool {
        self.has_all_flags(KEY_CERT_SIGN)
    }

    pub fn server_auth(&self) -> bool {
        self.has_all_flags(SERVER_AUTH)
    }

    pub fn client_auth(&self) -> bool {
        self.has_all_flags(CLIENT_AUTH)
    }
}

impl std::ops::BitOr for KeyUsage {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self {
            flags: self.flags | rhs.flags,
        }
    }
}

const KEY_USAGE_FLAGS: &[&str] = &[
    "Digital Signature",
    "Non Repudiation",
    "Key Encipherment",
    "Data Encipherment",
    "Key Cert Sign",
    "Server Auth",
    "Client Auth",
];

impl fmt::Display for KeyUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut empty = true;
        for (i, s) in KEY_USAGE_FLAGS.iter().enumerate() {
            if (self.flags >> i) & 1 != 0 {
                if !empty {
                    f.write_str(", ")?;
                }
                f.write_str(s)?;
                empty = false;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::pki::keyusage::{DIGITAL_SIGNATURE, SERVER_AUTH};

    #[test]
    fn keyusage_display() {
        let mut ku = super::KeyUsage::default();
        ku.set_flags(DIGITAL_SIGNATURE);
        ku.set_flags(SERVER_AUTH);
        assert_eq!(ku.to_string(), "Digital Signature, Server Auth");
    }
}
