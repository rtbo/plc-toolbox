use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

#[derive(Debug)]
pub struct Aes256Cbc {
    key: [u8; 32],
    iv: [u8; 16],
}

impl super::SymCipher for Aes256Cbc {
    const URI: &'static str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
    const BLOCK_LEN: usize = 16;

    fn new(key: &[u8], iv: &[u8]) -> Self {
        Self {
            key: key.try_into().expect("AES256-CBC key must be 32 bytes"),
            iv: iv.try_into().expect("AES256-CBC IV must be 16 bytes"),
        }
    }

    fn encrypt(self, data: &mut [u8]) {
        debug_assert_eq!(data.len() % Self::BLOCK_LEN, 0);

        cbc::Encryptor::<aes::Aes256>::new(&self.key.into(), &self.iv.into())
            .encrypt_padded::<NoPadding>(data, data.len())
            .expect("AES256-CBC encryption must not fail");
    }

    fn decrypt(self, data: &mut [u8]) {
        debug_assert_eq!(data.len() % Self::BLOCK_LEN, 0);

        cbc::Decryptor::<aes::Aes256>::new(&self.key.into(), &self.iv.into())
            .decrypt_padded::<NoPadding>(data)
            .expect("AES256-CBC decryption must not fail");
    }
}
