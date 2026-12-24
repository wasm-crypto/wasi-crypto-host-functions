use std::convert::TryInto;

use ::aegis::{
    aegis128l::Aegis128L, aegis128x2::Aegis128X2, aegis128x4::Aegis128X4, aegis256::Aegis256,
    aegis256x2::Aegis256X2, aegis256x4::Aegis256X4,
};
use state::*;
use zeroize::{zeroize_flat_type, Zeroizing};

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AegisVariant {
    Aegis128L,
    Aegis128X2,
    Aegis128X4,
    Aegis256,
    Aegis256X2,
    Aegis256X4,
}

#[derive(Clone)]
pub struct AegisSymmetricState {
    alg: SymmetricAlgorithm,
    options: SymmetricOptions,
    size_limit: Option<usize>,
    key: Zeroizing<Vec<u8>>,
    ad: Vec<u8>,
    nonce: Nonce,
}

pub struct AegisSymmetricKey {
    alg: SymmetricAlgorithm,
    raw: Zeroizing<Vec<u8>>,
}

impl SymmetricKeyLike for AegisSymmetricKey {
    fn alg(&self) -> SymmetricAlgorithm {
        self.alg
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_raw(&self) -> Result<&[u8], CryptoError> {
        Ok(&self.raw)
    }
}

pub struct AegisSymmetricKeyBuilder {
    alg: SymmetricAlgorithm,
}

impl AegisSymmetricKeyBuilder {
    pub fn new(alg: SymmetricAlgorithm) -> Box<dyn SymmetricKeyBuilder> {
        Box::new(Self { alg })
    }
}

impl SymmetricKeyBuilder for AegisSymmetricKeyBuilder {
    fn import(&self, raw: &[u8]) -> Result<SymmetricKey, CryptoError> {
        ensure!(raw.len() == self.key_len()?, CryptoError::InvalidKey);
        Ok(SymmetricKey::new(Box::new(AegisSymmetricKey {
            alg: self.alg,
            raw: raw.to_vec().into(),
        })))
    }

    fn key_len(&self) -> Result<usize, CryptoError> {
        match self.alg {
            SymmetricAlgorithm::Aegis(
                AegisVariant::Aegis128L | AegisVariant::Aegis128X2 | AegisVariant::Aegis128X4,
                _,
            ) => Ok(16),
            SymmetricAlgorithm::Aegis(..) => Ok(32),
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        }
    }
}

impl AegisSymmetricState {
    pub fn new(
        alg: SymmetricAlgorithm,
        key: Option<SymmetricKey>,
        options: Option<SymmetricOptions>,
        size_limit: Option<usize>,
    ) -> Result<Self, CryptoError> {
        let key = key.ok_or(CryptoError::KeyRequired)?;
        let key = key
            .inner()
            .as_any()
            .downcast_ref::<AegisSymmetricKey>()
            .ok_or(CryptoError::InvalidKey)?
            .raw
            .clone();
        let options = options.unwrap_or_default();
        let nonce = options.nonce(key.len())?; // nonces are as long as keys
        Ok(AegisSymmetricState {
            alg,
            options,
            size_limit,
            key,
            ad: vec![],
            nonce,
        })
    }
}

macro_rules! with_cipher {
    ($state:expr, $nonce:expr, $init:ident $args:tt, $stream:ident => $op:expr) => {
        with_cipher!($state, $nonce, $init $args, $stream => $op;
            Aegis128L 16, Aegis128L 32, Aegis128X2 16, Aegis128X2 32, Aegis128X4 16, Aegis128X4 32,
            Aegis256 16, Aegis256 32, Aegis256X2 16, Aegis256X2 32, Aegis256X4 16, Aegis256X4 32)
    };
    ($state:expr, $nonce:expr, $init:ident $args:tt, $stream:ident => $op:expr; $($variant:ident $tag_len:literal),+) => {
        match $state.alg {
            $(SymmetricAlgorithm::Aegis(AegisVariant::$variant, $tag_len) => {
                let key = $state.key[..].try_into().map_err(|_| CryptoError::InvalidKey)?;
                let nonce = $nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?;
                let mut cipher = $variant::<$tag_len>::new(key, nonce);
                let mut $stream = cipher.$init $args;
                unsafe { zeroize_flat_type(&mut cipher) }; // it keeps a copy of the key
                $op
            })+
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        }
    };
}

impl SymmetricStateLike for AegisSymmetricState {
    fn alg(&self) -> SymmetricAlgorithm {
        self.alg
    }

    fn options_get(&self, name: &str) -> Result<Vec<u8>, CryptoError> {
        self.options.get(name)
    }

    fn options_get_u64(&self, name: &str) -> Result<u64, CryptoError> {
        self.options.get_u64(name)
    }

    fn size_limit(&self) -> Option<usize> {
        self.size_limit
    }

    fn buffer(&mut self) -> Option<&mut Vec<u8>> {
        Some(&mut self.ad)
    }

    fn max_tag_len(&mut self) -> Result<usize, CryptoError> {
        match self.alg {
            SymmetricAlgorithm::Aegis(_, tag_len) => Ok(tag_len),
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        }
    }

    fn encrypt_detached_unchecked(
        &mut self,
        out: &mut [u8],
        data: &[u8],
    ) -> Result<SymmetricTag, CryptoError> {
        let nonce = self.nonce.for_encryption()?;
        let raw_tag = with_cipher!(self, nonce, encryptor(&self.ad), encryptor => {
            encryptor.update(data, out);
            encryptor.finalize().to_vec()
        });
        Ok(SymmetricTag::new(self.alg, raw_tag))
    }

    fn decrypt_detached_unchecked(
        &mut self,
        out: &mut [u8],
        data: &[u8],
        raw_tag: &[u8],
    ) -> Result<usize, CryptoError> {
        let nonce = self.nonce.for_decryption()?;
        with_cipher!(self, nonce, decryptor(&self.ad, out), decryptor => {
            let tag = raw_tag.try_into().map_err(|_| CryptoError::InvalidTag)?;
            decryptor.update(data).map_err(|_| CryptoError::InvalidLength)?;
            decryptor.finalize(tag).map_err(|_| CryptoError::InvalidTag)?;
        });
        Ok(data.len())
    }
}
