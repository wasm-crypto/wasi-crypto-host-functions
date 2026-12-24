use std::sync::Arc;

use boring_sys as ffi;
use zeroize::{zeroize_flat_type, Zeroizing};

use super::*;
use crate::asymmetric_common::*;
use crate::error::*;
use crate::rand::SecureRandom;

const MAX_BUFFERED_LEN: usize = 1024 * 1024;

/// Returns the public key and signature lengths.
fn lengths(alg: SignatureAlgorithm) -> Result<(usize, usize), CryptoError> {
    let (pk_len, signature_len) = match alg {
        SignatureAlgorithm::ML_DSA_44 => {
            (ffi::MLDSA44_PUBLIC_KEY_BYTES, ffi::MLDSA44_SIGNATURE_BYTES)
        }
        SignatureAlgorithm::ML_DSA_65 => {
            (ffi::MLDSA65_PUBLIC_KEY_BYTES, ffi::MLDSA65_SIGNATURE_BYTES)
        }
        SignatureAlgorithm::ML_DSA_87 => {
            (ffi::MLDSA87_PUBLIC_KEY_BYTES, ffi::MLDSA87_SIGNATURE_BYTES)
        }
        SignatureAlgorithm::SLH_DSA_SHA2_128S => (
            ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES,
            ffi::SLHDSA_SHA2_128S_SIGNATURE_BYTES,
        ),
        SignatureAlgorithm::SLH_DSA_SHAKE_256F => (
            ffi::SLHDSA_SHAKE_256F_PUBLIC_KEY_BYTES,
            ffi::SLHDSA_SHAKE_256F_SIGNATURE_BYTES,
        ),
        _ => bail!(CryptoError::UnsupportedAlgorithm),
    };
    Ok((pk_len as usize, signature_len as usize))
}

fn seed_len(alg: SignatureAlgorithm) -> usize {
    let len = match alg {
        SignatureAlgorithm::SLH_DSA_SHA2_128S => ffi::SLHDSA_SHA2_128S_SEED_BYTES,
        SignatureAlgorithm::SLH_DSA_SHAKE_256F => ffi::SLHDSA_SHAKE_256F_SEED_BYTES,
        _ => ffi::MLDSA_SEED_BYTES,
    };
    len as usize
}

#[derive(Clone)]
pub struct PqSignatureKeyPair {
    alg: SignatureAlgorithm,
    raw: Zeroizing<Vec<u8>>,
    raw_pk: Vec<u8>,
    mldsa: Option<Arc<dyn MlDsaKeyPair>>, // expanding the seed is slow, so only do it once
}

impl PqSignatureKeyPair {
    pub fn generate(alg: SignatureAlgorithm) -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new(vec![0u8; seed_len(alg)]);
        SecureRandom::new().fill(&mut seed)?;
        Self::from_seed(alg, &seed)
    }

    fn from_seed(alg: SignatureAlgorithm, seed: &[u8]) -> Result<Self, CryptoError> {
        let generate = match alg {
            SignatureAlgorithm::ML_DSA_44 => return mldsa44::expand(seed),
            SignatureAlgorithm::ML_DSA_65 => return mldsa65::expand(seed),
            SignatureAlgorithm::ML_DSA_87 => return mldsa87::expand(seed),
            SignatureAlgorithm::SLH_DSA_SHA2_128S => ffi::SLHDSA_SHA2_128S_generate_key_from_seed,
            SignatureAlgorithm::SLH_DSA_SHAKE_256F => ffi::SLHDSA_SHAKE_256F_generate_key_from_seed,
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        };
        let mut raw_pk = vec![0u8; lengths(alg)?.0];
        let mut raw = Zeroizing::new(vec![0u8; 2 * raw_pk.len()]);
        unsafe { generate(raw_pk.as_mut_ptr(), raw.as_mut_ptr(), seed.as_ptr()) };
        Ok(PqSignatureKeyPair {
            alg,
            raw,
            raw_pk,
            mldsa: None,
        })
    }

    pub fn import(
        alg: SignatureAlgorithm,
        encoded: &[u8],
        encoding: KeyPairEncoding,
    ) -> Result<Self, CryptoError> {
        ensure!(
            encoding == KeyPairEncoding::Raw,
            CryptoError::UnsupportedEncoding
        );
        let seed = encoded
            .get(..seed_len(alg))
            .ok_or(CryptoError::InvalidKey)?;
        let kp = Self::from_seed(alg, seed)?;
        ensure!(kp.raw.as_slice() == encoded, CryptoError::InvalidKey); // SLH-DSA key pairs also include a part of the public key
        Ok(kp)
    }

    pub fn export(&self, encoding: KeyPairEncoding) -> Result<Vec<u8>, CryptoError> {
        match encoding {
            KeyPairEncoding::Raw => Ok(self.raw.to_vec()),
            _ => bail!(CryptoError::UnsupportedEncoding),
        }
    }

    pub fn public_key(&self) -> PqSignaturePublicKey {
        PqSignaturePublicKey {
            alg: self.alg,
            raw: self.raw_pk.clone(),
        }
    }

    pub fn open(&self, context: Vec<u8>) -> Result<Box<dyn SignatureStateLike>, CryptoError> {
        match &self.mldsa {
            Some(kp) => kp.clone().open(&context),
            None => Ok(Box::new(SlhDsaState::new(self.alg, &self.raw, context)?)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct PqSignaturePublicKey {
    pub alg: SignatureAlgorithm,
    raw: Vec<u8>,
}

impl PqSignaturePublicKey {
    pub fn import(
        alg: SignatureAlgorithm,
        encoded: &[u8],
        encoding: PublicKeyEncoding,
    ) -> Result<Self, CryptoError> {
        ensure!(
            encoding == PublicKeyEncoding::Raw,
            CryptoError::UnsupportedEncoding
        );
        ensure!(encoded.len() == lengths(alg)?.0, CryptoError::InvalidKey);
        Ok(PqSignaturePublicKey {
            alg,
            raw: encoded.to_vec(),
        })
    }

    pub fn export(&self, encoding: PublicKeyEncoding) -> Result<Vec<u8>, CryptoError> {
        match encoding {
            PublicKeyEncoding::Raw => Ok(self.raw.clone()),
            _ => bail!(CryptoError::UnsupportedEncoding),
        }
    }

    pub fn open(
        &self,
        context: Vec<u8>,
    ) -> Result<Box<dyn SignatureVerificationStateLike>, CryptoError> {
        match self.alg {
            SignatureAlgorithm::ML_DSA_44 => mldsa44::verifier(&self.raw, &context),
            SignatureAlgorithm::ML_DSA_65 => mldsa65::verifier(&self.raw, &context),
            SignatureAlgorithm::ML_DSA_87 => mldsa87::verifier(&self.raw, &context),
            _ => Ok(Box::new(SlhDsaState::new(self.alg, &self.raw, context)?)),
        }
    }
}

pub struct PqSignature {
    raw: Vec<u8>,
}

impl PqSignature {
    pub fn from_raw(alg: SignatureAlgorithm, raw: &[u8]) -> Result<Self, CryptoError> {
        ensure!(raw.len() == lengths(alg)?.1, CryptoError::InvalidSignature);
        Ok(PqSignature { raw: raw.to_vec() })
    }
}

impl SignatureLike for PqSignature {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_ref(&self) -> &[u8] {
        &self.raw
    }
}

trait MlDsaKeyPair: Send + Sync {
    fn open(self: Arc<Self>, context: &[u8]) -> Result<Box<dyn SignatureStateLike>, CryptoError>;
}

/// BoringSSL has a different set of types and functions for each ML-DSA parameter set.
macro_rules! mldsa {
    ($module:ident, $alg:ident, $($item:ident as $name:ident),+) => {
        mod $module {
            use boring_sys::{$($item as $name),+};

            use super::*;

            #[derive(Default)]
            struct KeyPair {
                sk: PrivateKey,
                pk: PublicKey,
            }

            impl Drop for KeyPair {
                fn drop(&mut self) {
                    unsafe { zeroize_flat_type(&mut self.sk) };
                }
            }

            pub fn expand(seed: &[u8]) -> Result<PqSignatureKeyPair, CryptoError> {
                let alg = SignatureAlgorithm::$alg;
                let mut raw_pk = vec![0u8; lengths(alg)?.0];
                let mut kp = Arc::<KeyPair>::default();
                let KeyPair { sk, pk } = Arc::get_mut(&mut kp).unwrap(); // written in place, to not leave another copy of the key in memory
                let expanded = unsafe {
                    let mut cbb = ffi::CBB::default();
                    private_key_from_seed(sk, seed.as_ptr(), seed.len()) == 1
                        && public_from_private(pk, sk) == 1
                        && ffi::CBB_init_fixed(&mut cbb, raw_pk.as_mut_ptr(), raw_pk.len()) == 1
                        && marshal_public_key(&mut cbb, pk) == 1
                };
                ensure!(expanded, CryptoError::InvalidKey);
                Ok(PqSignatureKeyPair {
                    alg,
                    raw: seed.to_vec().into(),
                    raw_pk,
                    mldsa: Some(kp),
                })
            }

            fn start_hash(pk: &PublicKey, context: &[u8]) -> Result<Prehash, CryptoError> {
                let mut hash = Prehash::default();
                let res = unsafe { prehash_init(&mut hash, pk, context.as_ptr(), context.len()) };
                ensure!(res == 1, CryptoError::InvalidLength);
                Ok(hash)
            }

            fn finish_hash(mut hash: Prehash) -> [u8; ffi::MLDSA_MU_BYTES as usize] {
                let mut mu = [0u8; ffi::MLDSA_MU_BYTES as usize];
                unsafe { prehash_finalize(mu.as_mut_ptr(), &mut hash) };
                mu
            }

            struct State {
                kp: Arc<KeyPair>,
                hash: Prehash,
            }

            impl MlDsaKeyPair for KeyPair {
                fn open(
                    self: Arc<Self>,
                    context: &[u8],
                ) -> Result<Box<dyn SignatureStateLike>, CryptoError> {
                    let hash = start_hash(&self.pk, context)?;
                    Ok(Box::new(State { kp: self, hash }))
                }
            }

            impl SignatureStateLike for State {
                fn update(&mut self, input: &[u8]) -> Result<(), CryptoError> {
                    unsafe { prehash_update(&mut self.hash, input.as_ptr(), input.len()) };
                    Ok(())
                }

                fn sign(&mut self) -> Result<Signature, CryptoError> {
                    let alg = SignatureAlgorithm::$alg;
                    let mu = finish_hash(self.hash);
                    let mut raw = vec![0u8; lengths(alg)?.1];
                    let res = unsafe { sign_mu(raw.as_mut_ptr(), &self.kp.sk, mu.as_ptr()) };
                    ensure!(res == 1, CryptoError::InternalError);
                    Ok(Signature::new(alg, Box::new(PqSignature { raw })))
                }
            }

            struct VerificationState {
                pk: PublicKey,
                hash: Prehash,
            }

            pub fn verifier(
                raw_pk: &[u8],
                context: &[u8],
            ) -> Result<Box<dyn SignatureVerificationStateLike>, CryptoError> {
                let mut pk = PublicKey::default();
                let res = unsafe { parse_public_key(&mut pk, &mut ffi::cbs_init(raw_pk)) };
                ensure!(res == 1, CryptoError::InvalidKey);
                let hash = start_hash(&pk, context)?;
                Ok(Box::new(VerificationState { pk, hash }))
            }

            impl SignatureVerificationStateLike for VerificationState {
                fn update(&mut self, input: &[u8]) -> Result<(), CryptoError> {
                    unsafe { prehash_update(&mut self.hash, input.as_ptr(), input.len()) };
                    Ok(())
                }

                fn verify(&self, signature: &Signature) -> Result<(), CryptoError> {
                    let signature = signature.inner();
                    let raw = signature.as_ref().as_ref();
                    let mu = finish_hash(self.hash);
                    let res = unsafe { verify_mu(&self.pk, raw.as_ptr(), raw.len(), mu.as_ptr()) };
                    ensure!(res == 1, CryptoError::VerificationFailed);
                    Ok(())
                }
            }
        }
    };
}

mldsa!(
    mldsa44,
    ML_DSA_44,
    MLDSA44_private_key as PrivateKey,
    MLDSA44_public_key as PublicKey,
    MLDSA44_prehash as Prehash,
    MLDSA44_private_key_from_seed as private_key_from_seed,
    MLDSA44_public_from_private as public_from_private,
    MLDSA44_marshal_public_key as marshal_public_key,
    MLDSA44_parse_public_key as parse_public_key,
    MLDSA44_prehash_init as prehash_init,
    MLDSA44_prehash_update as prehash_update,
    MLDSA44_prehash_finalize as prehash_finalize,
    MLDSA44_sign_message_representative as sign_mu,
    MLDSA44_verify_message_representative as verify_mu
);
mldsa!(
    mldsa65,
    ML_DSA_65,
    MLDSA65_private_key as PrivateKey,
    MLDSA65_public_key as PublicKey,
    MLDSA65_prehash as Prehash,
    MLDSA65_private_key_from_seed as private_key_from_seed,
    MLDSA65_public_from_private as public_from_private,
    MLDSA65_marshal_public_key as marshal_public_key,
    MLDSA65_parse_public_key as parse_public_key,
    MLDSA65_prehash_init as prehash_init,
    MLDSA65_prehash_update as prehash_update,
    MLDSA65_prehash_finalize as prehash_finalize,
    MLDSA65_sign_message_representative as sign_mu,
    MLDSA65_verify_message_representative as verify_mu
);
mldsa!(
    mldsa87,
    ML_DSA_87,
    MLDSA87_private_key as PrivateKey,
    MLDSA87_public_key as PublicKey,
    MLDSA87_prehash as Prehash,
    MLDSA87_private_key_from_seed as private_key_from_seed,
    MLDSA87_public_from_private as public_from_private,
    MLDSA87_marshal_public_key as marshal_public_key,
    MLDSA87_parse_public_key as parse_public_key,
    MLDSA87_prehash_init as prehash_init,
    MLDSA87_prehash_update as prehash_update,
    MLDSA87_prehash_finalize as prehash_finalize,
    MLDSA87_sign_message_representative as sign_mu,
    MLDSA87_verify_message_representative as verify_mu
);

/// Signs or verifies, depending on the key.
///
/// The message is buffered because SLH-DSA has to read it twice.
struct SlhDsaState {
    alg: SignatureAlgorithm,
    key: Zeroizing<Vec<u8>>,
    context: Vec<u8>,
    input: Vec<u8>,
}

impl SlhDsaState {
    fn new(alg: SignatureAlgorithm, key: &[u8], context: Vec<u8>) -> Result<Self, CryptoError> {
        ensure!(context.len() <= 255, CryptoError::InvalidLength);
        Ok(SlhDsaState {
            alg,
            key: key.to_vec().into(),
            context,
            input: vec![],
        })
    }

    fn buffer(&mut self, input: &[u8]) -> Result<(), CryptoError> {
        ensure!(
            input.len() <= MAX_BUFFERED_LEN - self.input.len(),
            CryptoError::Overflow
        );
        self.input.extend_from_slice(input);
        Ok(())
    }
}

impl SignatureStateLike for SlhDsaState {
    fn update(&mut self, input: &[u8]) -> Result<(), CryptoError> {
        self.buffer(input)
    }

    fn sign(&mut self) -> Result<Signature, CryptoError> {
        let sign = match self.alg {
            SignatureAlgorithm::SLH_DSA_SHA2_128S => ffi::SLHDSA_SHA2_128S_sign,
            SignatureAlgorithm::SLH_DSA_SHAKE_256F => ffi::SLHDSA_SHAKE_256F_sign,
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        };
        let mut raw = vec![0u8; lengths(self.alg)?.1];
        let res = unsafe {
            sign(
                raw.as_mut_ptr(),
                self.key.as_ptr(),
                self.input.as_ptr(),
                self.input.len(),
                self.context.as_ptr(),
                self.context.len(),
            )
        };
        ensure!(res == 1, CryptoError::InternalError);
        Ok(Signature::new(self.alg, Box::new(PqSignature { raw })))
    }
}

impl SignatureVerificationStateLike for SlhDsaState {
    fn update(&mut self, input: &[u8]) -> Result<(), CryptoError> {
        self.buffer(input)
    }

    fn verify(&self, signature: &Signature) -> Result<(), CryptoError> {
        let verify = match self.alg {
            SignatureAlgorithm::SLH_DSA_SHA2_128S => ffi::SLHDSA_SHA2_128S_verify,
            SignatureAlgorithm::SLH_DSA_SHAKE_256F => ffi::SLHDSA_SHAKE_256F_verify,
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        };
        let signature = signature.inner();
        let raw = signature.as_ref().as_ref();
        let res = unsafe {
            verify(
                raw.as_ptr(),
                raw.len(),
                self.key.as_ptr(),
                self.input.as_ptr(),
                self.input.len(),
                self.context.as_ptr(),
                self.context.len(),
            )
        };
        ensure!(res == 1, CryptoError::VerificationFailed);
        Ok(())
    }
}
