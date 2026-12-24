mod aegis;
mod aes_gcm;
mod chacha_poly;
mod hkdf;
mod hmac_sha2;
mod key;
mod managed_key;
mod sha2;
mod state;
mod tag;
mod xoodyak;

use std::any::Any;
use std::convert::TryFrom;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use self::aegis::*;
use self::aes_gcm::*;
use self::chacha_poly::*;
use self::hkdf::*;
use self::hmac_sha2::*;
pub use self::key::SymmetricKey;
use self::key::*;
use self::sha2::*;
pub use self::state::SymmetricState;
pub use self::tag::SymmetricTag;
use self::xoodyak::*;
use crate::error::*;
use crate::handles::*;
use crate::options::*;
use crate::rand::SecureRandom;

#[derive(Clone, Debug, Default)]
pub struct SymmetricOptionsInner {
    context: Option<Vec<u8>>,
    salt: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
    memory_limit: Option<u64>,
    ops_limit: Option<u64>,
    parallelism: Option<u64>,
    guest_buffer: Option<Arc<Mutex<&'static mut [u8]>>>,
}

#[derive(Clone, Debug, Default)]
pub struct SymmetricOptions {
    inner: Arc<Mutex<SymmetricOptionsInner>>,
}

impl SymmetricOptions {
    /// Returns the nonce, or picks a random one if it isn't set and is long enough for that to be safe.
    fn nonce(&self, len: usize) -> Result<Nonce, CryptoError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.nonce.is_none() && len >= 16 {
            let mut raw = vec![0u8; len];
            SecureRandom::new().fill(&mut raw)?;
            inner.nonce = Some(raw);
        }
        let raw = inner.nonce.clone().ok_or(CryptoError::NonceRequired)?;
        ensure!(raw.len() == len, CryptoError::InvalidNonce);
        Ok(Nonce {
            raw,
            encrypted: Arc::default(),
        })
    }
}

/// A nonce that can only encrypt once, even if the state it belongs to is cloned.
#[derive(Clone, Debug)]
struct Nonce {
    raw: Vec<u8>,
    encrypted: Arc<AtomicBool>,
}

impl Nonce {
    fn for_encryption(&self) -> Result<&[u8], CryptoError> {
        ensure!(
            !self.encrypted.swap(true, Ordering::Relaxed),
            CryptoError::NonceRequired
        );
        Ok(&self.raw)
    }

    fn for_decryption(&self) -> Result<&[u8], CryptoError> {
        ensure!(
            !self.encrypted.load(Ordering::Relaxed),
            CryptoError::NonceRequired
        );
        Ok(&self.raw)
    }
}

impl OptionsLike for SymmetricOptions {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn set_guest_buffer(
        &mut self,
        name: &str,
        guest_buffer: &'static mut [u8],
    ) -> Result<(), CryptoError> {
        let mut inner = self.inner.lock().unwrap();
        let option = match name.to_lowercase().as_str() {
            "buffer" => &mut inner.guest_buffer,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        *option = Some(Arc::new(Mutex::new(guest_buffer)));
        Ok(())
    }

    fn set(&mut self, name: &str, value: &[u8]) -> Result<(), CryptoError> {
        let mut inner = self.inner.lock().unwrap();
        let option = match name.to_lowercase().as_str() {
            "context" => &mut inner.context,
            "salt" => &mut inner.salt,
            "nonce" => &mut inner.nonce,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        *option = Some(value.to_vec());
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Vec<u8>, CryptoError> {
        let inner = self.inner.lock().unwrap();
        let value = match name.to_lowercase().as_str() {
            "context" => &inner.context,
            "salt" => &inner.salt,
            "nonce" => &inner.nonce,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        value.as_ref().cloned().ok_or(CryptoError::OptionNotSet)
    }

    fn set_u64(&mut self, name: &str, value: u64) -> Result<(), CryptoError> {
        let mut inner = self.inner.lock().unwrap();
        let option = match name.to_lowercase().as_str() {
            "memory_limit" => &mut inner.memory_limit,
            "ops_limit" => &mut inner.ops_limit,
            "parallelism" => &mut inner.parallelism,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        *option = Some(value);
        Ok(())
    }

    fn get_u64(&self, name: &str) -> Result<u64, CryptoError> {
        let inner = self.inner.lock().unwrap();
        let value = match name.to_lowercase().as_str() {
            "memory_limit" => &inner.memory_limit,
            "ops_limit" => &inner.ops_limit,
            "parallelism" => &inner.parallelism,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        value.ok_or(CryptoError::OptionNotSet)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SymmetricAlgorithm {
    None,
    HmacSha256,
    HmacSha512,
    HkdfSha256Extract,
    HkdfSha512Extract,
    HkdfSha256Expand,
    HkdfSha512Expand,
    Sha256,
    Sha384,
    Sha512,
    Sha512_256,
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
    Aegis(AegisVariant, usize), // tag length in bytes
    Xoodyak128,
    Xoodyak160,
}

impl TryFrom<&str> for SymmetricAlgorithm {
    type Error = CryptoError;

    fn try_from(alg_str: &str) -> Result<Self, CryptoError> {
        match alg_str.to_uppercase().as_str() {
            "HKDF-EXTRACT/SHA-256" => Ok(SymmetricAlgorithm::HkdfSha256Extract),
            "HKDF-EXTRACT/SHA-512" => Ok(SymmetricAlgorithm::HkdfSha512Extract),
            "HKDF-EXPAND/SHA-256" => Ok(SymmetricAlgorithm::HkdfSha256Expand),
            "HKDF-EXPAND/SHA-512" => Ok(SymmetricAlgorithm::HkdfSha512Expand),
            "HMAC/SHA-256" => Ok(SymmetricAlgorithm::HmacSha256),
            "HMAC/SHA-512" => Ok(SymmetricAlgorithm::HmacSha512),
            "SHA-256" => Ok(SymmetricAlgorithm::Sha256),
            "SHA-384" => Ok(SymmetricAlgorithm::Sha384),
            "SHA-512" => Ok(SymmetricAlgorithm::Sha512),
            "SHA-512/256" => Ok(SymmetricAlgorithm::Sha512_256),
            "AES-128-GCM" => Ok(SymmetricAlgorithm::Aes128Gcm),
            "AES-256-GCM" => Ok(SymmetricAlgorithm::Aes256Gcm),
            "CHACHA20-POLY1305" => Ok(SymmetricAlgorithm::ChaCha20Poly1305),
            "XCHACHA20-POLY1305" => Ok(SymmetricAlgorithm::XChaCha20Poly1305),
            "AEGIS-128L" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis128L, 16)),
            "AEGIS-128L-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis128L, 32)),
            "AEGIS-128X2" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis128X2, 16)),
            "AEGIS-128X2-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis128X2, 32)),
            "AEGIS-128X4" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis128X4, 16)),
            "AEGIS-128X4-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis128X4, 32)),
            "AEGIS-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis256, 16)),
            "AEGIS-256-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis256, 32)),
            "AEGIS-256X2" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis256X2, 16)),
            "AEGIS-256X2-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis256X2, 32)),
            "AEGIS-256X4" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis256X4, 16)),
            "AEGIS-256X4-256" => Ok(SymmetricAlgorithm::Aegis(AegisVariant::Aegis256X4, 32)),
            "XOODYAK-128" => Ok(SymmetricAlgorithm::Xoodyak128),
            "XOODYAK-160" => Ok(SymmetricAlgorithm::Xoodyak160),
            _ => bail!(CryptoError::UnsupportedAlgorithm),
        }
    }
}

#[test]
fn test_hash_sha512_256() {
    use crate::CryptoCtx;

    // Per the WASI-crypto spec, "SHA-512/256" is the FIPS 180-4 hash function
    // with its own distinct initial values (NOT plain SHA-512 truncated). For
    // "abc" that is 53048e26...:
    let expected = hex_to_bytes("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    // Plain SHA-512 truncated to its first 32 bytes would instead be ddaf35...,
    // which we must NOT produce here.
    let truncated =
        hex_to_bytes("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a");

    let ctx = CryptoCtx::new();
    let state_handle = ctx.symmetric_state_open("SHA-512/256", None, None).unwrap();
    ctx.symmetric_state_absorb(state_handle, b"abc").unwrap();
    let mut out = [0u8; 32];
    ctx.symmetric_state_squeeze(state_handle, &mut out).unwrap();
    ctx.symmetric_state_close(state_handle).unwrap();

    assert_eq!(
        out.to_vec(),
        expected,
        "SHA-512/256 must be the FIPS 180-4 variant"
    );
    assert_ne!(
        out.to_vec(),
        truncated,
        "SHA-512/256 must not be plain truncated SHA-512"
    );
}

#[cfg(test)]
fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn test_hash() {
    use crate::CryptoCtx;

    let ctx = CryptoCtx::new();

    let state_handle = ctx.symmetric_state_open("SHA-256", None, None).unwrap();
    ctx.symmetric_state_absorb(state_handle, b"data").unwrap();
    let clone_handle = ctx.symmetric_state_clone(state_handle).unwrap();
    let expected = [
        19, 196, 14, 236, 34, 84, 26, 21, 94, 23, 32, 16, 199, 253, 110, 246, 84, 228, 225, 56,
        160, 194, 9, 35, 249, 169, 16, 98, 162, 127, 87, 182,
    ];
    for handle in [state_handle, clone_handle] {
        ctx.symmetric_state_absorb(handle, b"more_data").unwrap();
        let mut out = [0u8; 32];
        ctx.symmetric_state_squeeze(handle, &mut out).unwrap();
        assert_eq!(out, expected);
        ctx.symmetric_state_close(handle).unwrap();
    }
}

#[test]
fn test_hmac() {
    use crate::CryptoCtx;

    let ctx = CryptoCtx::new();

    let key_handle = ctx.symmetric_key_generate("HMAC/SHA-512", None).unwrap();
    let state_handle = ctx
        .symmetric_state_open("HMAC/SHA-512", Some(key_handle), None)
        .unwrap();
    ctx.symmetric_state_absorb(state_handle, b"data").unwrap();
    ctx.symmetric_state_absorb(state_handle, b"more_data")
        .unwrap();

    let tag_handle = ctx.symmetric_state_squeeze_tag(state_handle).unwrap();
    let raw_tag = tag_to_vec(&ctx, tag_handle).unwrap();

    let tag_handle = ctx.symmetric_state_squeeze_tag(state_handle).unwrap();
    ctx.symmetric_tag_verify(tag_handle, &raw_tag).unwrap();

    ctx.symmetric_state_close(state_handle).unwrap();
    ctx.symmetric_key_close(key_handle).unwrap();
    ctx.symmetric_tag_close(tag_handle).unwrap();
}

#[test]
fn test_hkdf() {
    use crate::CryptoCtx;

    let ctx = CryptoCtx::new();

    let mut out = vec![0u8; 32];

    let key_handle = ctx
        .symmetric_key_import("HKDF-EXTRACT/SHA-512", b"IKM")
        .unwrap();
    let state_handle = ctx
        .symmetric_state_open("HKDF-EXTRACT/SHA-512", Some(key_handle), None)
        .unwrap();
    ctx.symmetric_state_absorb(state_handle, b"salt").unwrap();
    let prk_handle = ctx
        .symmetric_state_squeeze_key(state_handle, "HKDF-EXPAND/SHA-512")
        .unwrap();
    ctx.symmetric_state_close(state_handle).unwrap();
    ctx.symmetric_key_close(key_handle).unwrap();

    let state_handle = ctx
        .symmetric_state_open("HKDF-EXPAND/SHA-512", Some(prk_handle), None)
        .unwrap();
    ctx.symmetric_state_absorb(state_handle, b"info").unwrap();
    ctx.symmetric_state_squeeze(state_handle, &mut out).unwrap();

    ctx.symmetric_state_close(state_handle).unwrap();
}

#[test]
fn test_size_limits() {
    use crate::{AlgorithmType, CryptoCtx, Limits};

    let alg = "HKDF-EXPAND/SHA-256";
    let mut limits = Limits::new();
    limits.set(alg, 4);
    limits.set("AES-128-GCM", 4);
    let ctx = CryptoCtx::new_with_limits(limits);
    let key = ctx.symmetric_key_generate(alg, None).unwrap();
    let state = ctx
        .symmetric_state_open(&alg.to_lowercase(), Some(key), None) // names are case-insensitive
        .unwrap();

    ctx.symmetric_state_absorb(state, &[0u8; 4]).unwrap();
    assert!(matches!(
        ctx.symmetric_state_absorb(state, &[0u8; 1]),
        Err(CryptoError::Overflow)
    ));
    ctx.symmetric_state_squeeze(state, &mut [0u8; 4]).unwrap();
    assert!(matches!(
        ctx.symmetric_state_squeeze(state, &mut [0u8; 5]),
        Err(CryptoError::Overflow)
    ));

    let key = ctx.symmetric_key_generate("AES-128-GCM", None).unwrap();
    let options = ctx.options_open(AlgorithmType::Symmetric).unwrap();
    ctx.options_set(options, "nonce", &[0u8; 12]).unwrap();
    let open = || {
        let state = ctx
            .symmetric_state_open("AES-128-GCM", Some(key), Some(options))
            .unwrap();
        ctx.symmetric_state_absorb(state, &[0u8; 4]).unwrap();
        state
    };
    let mut ciphertext = [0u8; 20];
    ctx.symmetric_state_encrypt(open(), &mut ciphertext, b"test")
        .unwrap();
    ctx.symmetric_state_decrypt(open(), &mut [0u8; 4], &ciphertext)
        .unwrap();
}

#[test]
fn test_encryption() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    let msg = b"test";
    for (alg, key_len, nonce_len) in [
        ("AES-128-GCM", 16, 12),
        ("AES-256-GCM", 32, 12),
        ("CHACHA20-POLY1305", 32, 12),
        ("XCHACHA20-POLY1305", 32, 24),
        ("AEGIS-128L", 16, 16),
        ("AEGIS-256-256", 32, 32),
    ] {
        let nonce = vec![42u8; nonce_len];
        let options = ctx.options_open(AlgorithmType::Symmetric).unwrap();
        ctx.options_set(options, "nonce", &nonce).unwrap();

        for invalid_len in [0, key_len - 1, key_len + 1] {
            assert!(matches!(
                ctx.symmetric_key_import(alg, &vec![0u8; invalid_len]),
                Err(CryptoError::InvalidKey)
            ));
        }

        let key = ctx.symmetric_key_generate(alg, None).unwrap();
        let exported_key = ctx.symmetric_key_export(key).unwrap();
        assert_eq!(ctx.array_output_len(exported_key).unwrap(), key_len);
        let open = || {
            ctx.symmetric_state_open(alg, Some(key), Some(options))
                .unwrap()
        };

        let state = open();
        ctx.options_set(options, "nonce", b"another nonce").unwrap();
        let mut observed_nonce = vec![0u8; nonce_len];
        ctx.symmetric_state_options_get(state, "nonce", &mut observed_nonce)
            .unwrap();
        assert_eq!(nonce, observed_nonce);
        ctx.options_set(options, "nonce", &nonce).unwrap();

        let mut ciphertext_with_tag =
            vec![0u8; msg.len() + ctx.symmetric_state_max_tag_len(state).unwrap()];
        let clone = ctx.symmetric_state_clone(state).unwrap();
        ctx.symmetric_state_encrypt(state, &mut ciphertext_with_tag, msg)
            .unwrap();
        for state in [state, clone] {
            assert!(matches!(
                ctx.symmetric_state_encrypt(state, &mut ciphertext_with_tag, msg),
                Err(CryptoError::NonceRequired)
            ));
            ctx.symmetric_state_close(state).unwrap();
        }

        let mut decrypted = [0u8; 4];
        ctx.symmetric_state_decrypt(open(), &mut decrypted, &ciphertext_with_tag)
            .unwrap();
        assert_eq!(msg, &decrypted);

        let mut ciphertext = [0u8; 4];
        let tag = ctx
            .symmetric_state_encrypt_detached(open(), &mut ciphertext, msg)
            .unwrap();
        let raw_tag = tag_to_vec(&ctx, tag).unwrap();

        let mut decrypted = [0u8; 4];
        ctx.symmetric_state_decrypt_detached(open(), &mut decrypted, &ciphertext, &raw_tag)
            .unwrap();
        assert_eq!(msg, &decrypted);

        for invalid_tag in [&[][..], &raw_tag[1..], &[&raw_tag[..], &[0]].concat()] {
            assert!(matches!(
                ctx.symmetric_state_decrypt_detached(
                    open(),
                    &mut decrypted,
                    &ciphertext,
                    invalid_tag
                ),
                Err(CryptoError::InvalidTag)
            ));
        }
    }
}

#[test]
fn test_encryption_generated_nonce() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    for (alg, nonce_len) in [("XCHACHA20-POLY1305", 24), ("AEGIS-128L", 16)] {
        let key = ctx.symmetric_key_generate(alg, None).unwrap();
        let options = ctx.options_open(AlgorithmType::Symmetric).unwrap();
        let encrypt = |options| {
            let state = ctx.symmetric_state_open(alg, Some(key), options).unwrap();
            let mut ciphertext = [0u8; 20];
            ctx.symmetric_state_encrypt(state, &mut ciphertext, b"test")
                .unwrap();
            let mut nonce = vec![0u8; nonce_len];
            ctx.symmetric_state_options_get(state, "nonce", &mut nonce)
                .unwrap();
            (nonce, ciphertext)
        };
        assert_ne!(encrypt(Some(options)).0, encrypt(Some(options)).0);

        let (nonce, ciphertext) = encrypt(None);
        ctx.options_set(options, "nonce", &nonce).unwrap();
        let state = ctx
            .symmetric_state_open(alg, Some(key), Some(options))
            .unwrap();
        let mut decrypted = [0u8; 4];
        ctx.symmetric_state_decrypt(state, &mut decrypted, &ciphertext)
            .unwrap();
        assert_eq!(&decrypted, b"test");
    }

    for alg in ["AES-256-GCM", "CHACHA20-POLY1305"] {
        let key = ctx.symmetric_key_generate(alg, None).unwrap();
        assert!(matches!(
            ctx.symmetric_state_open(alg, Some(key), None),
            Err(CryptoError::NonceRequired)
        ));
    }
}

#[test]
fn test_encryption_aegis_rfc10032() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    for (alg, ciphertext, tag128, tag256) in [
        (
            "AEGIS-128L",
            "79d94593d8c2119d7e8fd9b8fc77",
            "5c04b3dba849b2701effbe32c7f0fab7",
            "86f1b80bfb463aba711d15405d094baf4a55a15dbfec81a76f35ed0b9c8b04ac",
        ),
        (
            "AEGIS-128X2",
            "",
            "63117dc57756e402819a82e13eca8379",
            "b92c71fdbd358b8a4de70b27631ace90cffd9b9cfba82028412bac41b4f53759",
        ),
        (
            "AEGIS-128X4",
            "",
            "5bef762d0947c00455b97bb3af30dfa3",
            "a4b25437f4be93cfa856a2f27e4416b42cac79fd4698f2cdbe6af25673e10a68",
        ),
        (
            "AEGIS-256",
            "f373079ed84b2709faee37358458",
            "c60b9c2d33ceb058f96e6dd03c215652",
            "8c1cc703c81281bee3f6d9966e14948b4a175b2efbdc31e61a98b4465235c2d9",
        ),
        (
            "AEGIS-256X2",
            "",
            "62cdbab084c83dacdb945bb446f049c8",
            "25d7e799b49a80354c3f881ac2f1027f471a5d293052bd9997abd3ae84014bb7",
        ),
        (
            "AEGIS-256X4",
            "",
            "3b7fee6cee7bf17888ad11ed2397beb4",
            "6093a1a8aab20ec635dc1ca71745b01b5bec4fc444c9ffbebd710d4a34d20eaf",
        ),
    ] {
        let (key, nonce, ad, msg) = if alg.contains('X') {
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
                "",
                "",
            )
        } else {
            (
                "1001000000000000000000000000000000000000000000000000000000000000",
                "1000020000000000000000000000000000000000000000000000000000000000",
                "0001020304050607",
                "000102030405060708090a0b0c0d",
            )
        };
        let key_len = if alg.starts_with("AEGIS-128") { 16 } else { 32 };
        let msg = hex_to_bytes(msg);
        for (suffix, tag) in [("", tag128), ("-256", tag256)] {
            let alg = &format!("{}{}", alg, suffix);
            let key = ctx
                .symmetric_key_import(alg, &hex_to_bytes(key)[..key_len])
                .unwrap();
            let options = ctx.options_open(AlgorithmType::Symmetric).unwrap();
            ctx.options_set(options, "nonce", &hex_to_bytes(nonce)[..key_len])
                .unwrap();
            let open = || {
                let state = ctx
                    .symmetric_state_open(alg, Some(key), Some(options))
                    .unwrap();
                ctx.symmetric_state_absorb(state, &hex_to_bytes(ad))
                    .unwrap();
                state
            };

            let expected = hex_to_bytes(&[ciphertext, tag].concat());
            let mut encrypted = vec![0u8; expected.len()];
            ctx.symmetric_state_encrypt(open(), &mut encrypted, &msg)
                .unwrap();
            assert_eq!(encrypted, expected, "{}", alg);

            let mut decrypted = vec![0u8; msg.len()];
            ctx.symmetric_state_decrypt(open(), &mut decrypted, &encrypted)
                .unwrap();
            assert_eq!(decrypted, msg, "{}", alg);
        }
    }
}

#[cfg(test)]
fn tag_to_vec(ctx: &crate::CryptoCtx, symmetric_tag: Handle) -> Result<Vec<u8>, CryptoError> {
    let mut bytes = vec![0u8; ctx.symmetric_tag_len(symmetric_tag)?];
    ctx.symmetric_tag_pull(symmetric_tag, &mut bytes)?;
    Ok(bytes)
}

#[test]
fn test_session() {
    use crate::CryptoCtx;

    let ctx = CryptoCtx::new();

    let msg = b"test";
    let mut msg2 = vec![0u8; msg.len()];
    let mut squeezed = [0u8; 32];
    let mut squeezed_2 = [0u8; 32];
    for invalid_len in [0, 15, 17] {
        assert!(matches!(
            ctx.symmetric_key_import("XOODYAK-128", &vec![0u8; invalid_len]),
            Err(CryptoError::InvalidKey)
        ));
    }
    let key_handle = ctx.symmetric_key_generate("XOODYAK-128", None).unwrap();

    let symmetric_state = ctx
        .symmetric_state_open("XOODYAK-128", Some(key_handle), None)
        .unwrap();

    ctx.symmetric_state_absorb(symmetric_state, b"data")
        .unwrap();
    ctx.symmetric_state_squeeze(symmetric_state, &mut squeezed)
        .unwrap();

    let mut ciphertext_with_tag =
        vec![0u8; msg.len() + ctx.symmetric_state_max_tag_len(symmetric_state).unwrap()];
    ctx.symmetric_state_encrypt(symmetric_state, &mut ciphertext_with_tag, msg)
        .unwrap();

    ctx.symmetric_state_absorb(symmetric_state, b"more_data")
        .unwrap();

    ctx.symmetric_state_ratchet(symmetric_state).unwrap();

    ctx.symmetric_state_squeeze(symmetric_state, &mut squeezed)
        .unwrap();
    ctx.symmetric_state_close(symmetric_state).unwrap();

    //

    let symmetric_state = ctx
        .symmetric_state_open("XOODYAK-128", Some(key_handle), None)
        .unwrap();
    ctx.symmetric_state_absorb(symmetric_state, b"data")
        .unwrap();
    ctx.symmetric_state_squeeze(symmetric_state, &mut squeezed_2)
        .unwrap();

    ctx.symmetric_state_decrypt(symmetric_state, &mut msg2, &ciphertext_with_tag)
        .unwrap();

    ctx.symmetric_state_absorb(symmetric_state, b"more_data")
        .unwrap();

    ctx.symmetric_state_ratchet(symmetric_state).unwrap();

    ctx.symmetric_state_squeeze(symmetric_state, &mut squeezed_2)
        .unwrap();
    assert_eq!(squeezed, squeezed_2);

    assert!(matches!(
        ctx.symmetric_state_decrypt(symmetric_state, &mut msg2, &ciphertext_with_tag),
        Err(CryptoError::InvalidTag)
    ));
    ctx.symmetric_state_close(symmetric_state).unwrap();
}
