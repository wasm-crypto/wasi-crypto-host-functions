use std::convert::TryInto;
use std::sync::atomic::{AtomicBool, Ordering};

use ::chacha20poly1305::aead::{AeadInOut, KeyInit};
use ::chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use byteorder::{ByteOrder, LittleEndian};
use state::*;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::*;
use crate::rand::SecureRandom;

pub const TAG_LEN: usize = 16;

#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum ChaChaPolyVariant {
    ChaCha(ChaCha20Poly1305),
    XChaCha(XChaCha20Poly1305),
}

#[derive(Derivative, Clone)]
#[derivative(Debug)]
pub struct ChaChaPolySymmetricState {
    pub alg: SymmetricAlgorithm,
    options: SymmetricOptions,
    size_limit: Option<usize>,
    #[derivative(Debug = "ignore")]
    ctx: ChaChaPolyVariant,
    ad: Vec<u8>,
    nonce: Vec<u8>,
    encrypted: Arc<AtomicBool>, // shared with clones, so that the nonce is only used once
}

#[derive(Clone, Debug, Eq)]
pub struct ChaChaPolySymmetricKey {
    alg: SymmetricAlgorithm,
    raw: Vec<u8>,
}

impl PartialEq for ChaChaPolySymmetricKey {
    fn eq(&self, other: &Self) -> bool {
        self.alg == other.alg && self.raw.ct_eq(&other.raw).unwrap_u8() == 1
    }
}

impl Drop for ChaChaPolySymmetricKey {
    fn drop(&mut self) {
        self.raw.zeroize();
    }
}

impl SymmetricKeyLike for ChaChaPolySymmetricKey {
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

impl ChaChaPolySymmetricKey {
    fn new(alg: SymmetricAlgorithm, raw: &[u8]) -> Result<Self, CryptoError> {
        Ok(ChaChaPolySymmetricKey {
            alg,
            raw: raw.to_vec(),
        })
    }
}

pub struct ChaChaPolySymmetricKeyBuilder {
    alg: SymmetricAlgorithm,
}

impl ChaChaPolySymmetricKeyBuilder {
    pub fn new(alg: SymmetricAlgorithm) -> Box<dyn SymmetricKeyBuilder> {
        Box::new(Self { alg })
    }
}

impl SymmetricKeyBuilder for ChaChaPolySymmetricKeyBuilder {
    fn generate(&self, _options: Option<SymmetricOptions>) -> Result<SymmetricKey, CryptoError> {
        let mut rng = SecureRandom::new();
        let mut raw = vec![0u8; self.key_len()?];
        rng.fill(&mut raw)?;
        self.import(&raw)
    }

    fn import(&self, raw: &[u8]) -> Result<SymmetricKey, CryptoError> {
        let key = ChaChaPolySymmetricKey::new(self.alg, raw)?;
        Ok(SymmetricKey::new(Box::new(key)))
    }

    fn key_len(&self) -> Result<usize, CryptoError> {
        match self.alg {
            SymmetricAlgorithm::ChaCha20Poly1305 | SymmetricAlgorithm::XChaCha20Poly1305 => Ok(32),
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        }
    }
}

impl ChaChaPolySymmetricState {
    pub fn new(
        alg: SymmetricAlgorithm,
        key: Option<SymmetricKey>,
        options: Option<SymmetricOptions>,
        size_limits: Option<usize>,
    ) -> Result<Self, CryptoError> {
        let key = key.ok_or(CryptoError::KeyRequired)?;
        let key = key.inner();
        let key = key
            .as_any()
            .downcast_ref::<ChaChaPolySymmetricKey>()
            .ok_or(CryptoError::InvalidKey)?;
        let expected_nonce_len = match alg {
            SymmetricAlgorithm::ChaCha20Poly1305 => 12,
            SymmetricAlgorithm::XChaCha20Poly1305 => 24,
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        };
        let options = options.unwrap_or_default();
        let mut inner = options.inner.lock().unwrap();
        if inner.nonce.is_none() && expected_nonce_len >= 16 {
            let mut nonce = vec![0u8; expected_nonce_len];
            SecureRandom::new().fill(&mut nonce)?;
            inner.nonce = Some(nonce);
        }
        let nonce = inner.nonce.clone().ok_or(CryptoError::NonceRequired)?;
        drop(inner);
        ensure!(nonce.len() == expected_nonce_len, CryptoError::InvalidNonce);
        let chapoly_impl = match alg {
            SymmetricAlgorithm::ChaCha20Poly1305 => ChaChaPolyVariant::ChaCha(
                ChaCha20Poly1305::new_from_slice(key.as_raw()?)
                    .map_err(|_| CryptoError::InvalidKey)?,
            ),
            SymmetricAlgorithm::XChaCha20Poly1305 => ChaChaPolyVariant::XChaCha(
                XChaCha20Poly1305::new_from_slice(key.as_raw()?)
                    .map_err(|_| CryptoError::InvalidKey)?,
            ),
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        };
        let state = ChaChaPolySymmetricState {
            alg,
            options,
            size_limit: size_limits,
            ctx: chapoly_impl,
            ad: vec![],
            nonce,
            encrypted: Arc::default(),
        };
        Ok(state)
    }
}

impl SymmetricStateLike for ChaChaPolySymmetricState {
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

    fn absorb_unchecked(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        self.ad.extend_from_slice(data);
        Ok(())
    }

    fn max_tag_len(&mut self) -> Result<usize, CryptoError> {
        Ok(TAG_LEN)
    }

    fn encrypt_unchecked(&mut self, out: &mut [u8], data: &[u8]) -> Result<usize, CryptoError> {
        let tag = self.encrypt_detached_unchecked(&mut out[..data.len()], data)?;
        out[data.len()..].copy_from_slice(tag.as_ref());
        Ok(out.len())
    }

    fn encrypt_detached_unchecked(
        &mut self,
        out: &mut [u8],
        data: &[u8],
    ) -> Result<SymmetricTag, CryptoError> {
        ensure!(
            !self.encrypted.swap(true, Ordering::Relaxed),
            CryptoError::NonceRequired
        );
        let nonce = self.nonce.as_slice();
        let data_len = data.len();
        if out.len() != data_len {
            bail!(CryptoError::InvalidLength)
        }
        if out.as_ptr() != data.as_ptr() {
            out.copy_from_slice(data);
        }

        let raw_tag = match &self.ctx {
            ChaChaPolyVariant::ChaCha(x) => x.encrypt_inout_detached(
                nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?,
                &self.ad,
                out.into(),
            ),
            ChaChaPolyVariant::XChaCha(x) => x.encrypt_inout_detached(
                nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?,
                &self.ad,
                out.into(),
            ),
        }
        .map_err(|_| CryptoError::InternalError)?
        .to_vec();

        Ok(SymmetricTag::new(self.alg, raw_tag))
    }

    fn decrypt_unchecked(&mut self, out: &mut [u8], data: &[u8]) -> Result<usize, CryptoError> {
        let raw_tag = &data[out.len()..].to_vec();
        self.decrypt_detached_unchecked(out, &data[..out.len()], raw_tag)
    }

    fn decrypt_detached_unchecked(
        &mut self,
        out: &mut [u8],
        data: &[u8],
        raw_tag: &[u8],
    ) -> Result<usize, CryptoError> {
        ensure!(
            !self.encrypted.load(Ordering::Relaxed),
            CryptoError::NonceRequired
        );
        let nonce = self.nonce.as_slice();
        let tag = raw_tag.try_into().map_err(|_| CryptoError::InvalidTag)?;
        if out.as_ptr() != data.as_ptr() {
            out[..data.len()].copy_from_slice(data);
        }
        match &self.ctx {
            ChaChaPolyVariant::ChaCha(x) => x.decrypt_inout_detached(
                nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?,
                &self.ad,
                out.into(),
                tag,
            ),
            ChaChaPolyVariant::XChaCha(x) => x.decrypt_inout_detached(
                nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?,
                &self.ad,
                out.into(),
                tag,
            ),
        }
        .map_err(|_| CryptoError::InvalidTag)?;
        Ok(data.len())
    }
}
