mod ecdsa;
mod eddsa;
mod keypair;
mod pq;
mod publickey;
mod rsa;
mod secretkey;
mod signature;

use std::any::Any;
use std::convert::TryFrom;
use std::sync::{Arc, Mutex};

pub use keypair::*;
pub use publickey::*;
pub use secretkey::*;
pub use signature::*;

use crate::options::*;
use crate::{asymmetric_common, error::*};

#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    ECDSA_P256_SHA256,
    ECDSA_K256_SHA256,
    ECDSA_P384_SHA384,
    Ed25519,
    RSA_PKCS1_2048_SHA256,
    RSA_PKCS1_2048_SHA384,
    RSA_PKCS1_2048_SHA512,
    RSA_PKCS1_3072_SHA384,
    RSA_PKCS1_3072_SHA512,
    RSA_PKCS1_4096_SHA512,
    RSA_PSS_2048_SHA256,
    RSA_PSS_2048_SHA384,
    RSA_PSS_2048_SHA512,
    RSA_PSS_3072_SHA384,
    RSA_PSS_3072_SHA512,
    RSA_PSS_4096_SHA512,
    ML_DSA_44,
    ML_DSA_65,
    ML_DSA_87,
    SLH_DSA_SHA2_128S,
    SLH_DSA_SHAKE_256F,
}

pub enum SignatureAlgorithmFamily {
    ECDSA,
    EdDSA,
    RSA,
    PostQuantum,
}

impl SignatureAlgorithm {
    pub fn family(&self) -> SignatureAlgorithmFamily {
        match self {
            SignatureAlgorithm::ECDSA_P256_SHA256
            | SignatureAlgorithm::ECDSA_K256_SHA256
            | SignatureAlgorithm::ECDSA_P384_SHA384 => SignatureAlgorithmFamily::ECDSA,
            SignatureAlgorithm::Ed25519 => SignatureAlgorithmFamily::EdDSA,
            SignatureAlgorithm::RSA_PKCS1_2048_SHA256
            | SignatureAlgorithm::RSA_PKCS1_2048_SHA384
            | SignatureAlgorithm::RSA_PKCS1_2048_SHA512
            | SignatureAlgorithm::RSA_PKCS1_3072_SHA384
            | SignatureAlgorithm::RSA_PKCS1_3072_SHA512
            | SignatureAlgorithm::RSA_PKCS1_4096_SHA512
            | SignatureAlgorithm::RSA_PSS_2048_SHA256
            | SignatureAlgorithm::RSA_PSS_2048_SHA384
            | SignatureAlgorithm::RSA_PSS_2048_SHA512
            | SignatureAlgorithm::RSA_PSS_3072_SHA384
            | SignatureAlgorithm::RSA_PSS_3072_SHA512
            | SignatureAlgorithm::RSA_PSS_4096_SHA512 => SignatureAlgorithmFamily::RSA,
            SignatureAlgorithm::ML_DSA_44
            | SignatureAlgorithm::ML_DSA_65
            | SignatureAlgorithm::ML_DSA_87
            | SignatureAlgorithm::SLH_DSA_SHA2_128S
            | SignatureAlgorithm::SLH_DSA_SHAKE_256F => SignatureAlgorithmFamily::PostQuantum,
        }
    }
}

impl TryFrom<&str> for SignatureAlgorithm {
    type Error = CryptoError;

    fn try_from(alg_str: &str) -> Result<Self, CryptoError> {
        match alg_str.to_uppercase().as_str() {
            "ECDSA_P256_SHA256" => Ok(SignatureAlgorithm::ECDSA_P256_SHA256),
            "ECDSA_K256_SHA256" => Ok(SignatureAlgorithm::ECDSA_K256_SHA256),
            "ECDSA_P384_SHA384" => Ok(SignatureAlgorithm::ECDSA_P384_SHA384),

            "ED25519" => Ok(SignatureAlgorithm::Ed25519),

            "RSA_PKCS1_2048_SHA256" => Ok(SignatureAlgorithm::RSA_PKCS1_2048_SHA256),
            "RSA_PKCS1_2048_SHA384" => Ok(SignatureAlgorithm::RSA_PKCS1_2048_SHA384),
            "RSA_PKCS1_2048_SHA512" => Ok(SignatureAlgorithm::RSA_PKCS1_2048_SHA512),
            "RSA_PKCS1_3072_SHA384" => Ok(SignatureAlgorithm::RSA_PKCS1_3072_SHA384),
            "RSA_PKCS1_3072_SHA512" => Ok(SignatureAlgorithm::RSA_PKCS1_3072_SHA512),
            "RSA_PKCS1_4096_SHA512" => Ok(SignatureAlgorithm::RSA_PKCS1_4096_SHA512),

            "RSA_PSS_2048_SHA256" => Ok(SignatureAlgorithm::RSA_PSS_2048_SHA256),
            "RSA_PSS_2048_SHA384" => Ok(SignatureAlgorithm::RSA_PSS_2048_SHA384),
            "RSA_PSS_2048_SHA512" => Ok(SignatureAlgorithm::RSA_PSS_2048_SHA512),
            "RSA_PSS_3072_SHA384" => Ok(SignatureAlgorithm::RSA_PSS_3072_SHA384),
            "RSA_PSS_3072_SHA512" => Ok(SignatureAlgorithm::RSA_PSS_3072_SHA512),
            "RSA_PSS_4096_SHA512" => Ok(SignatureAlgorithm::RSA_PSS_4096_SHA512),

            "ML-DSA-44" => Ok(SignatureAlgorithm::ML_DSA_44),
            "ML-DSA-65" => Ok(SignatureAlgorithm::ML_DSA_65),
            "ML-DSA-87" => Ok(SignatureAlgorithm::ML_DSA_87),

            "SLH-DSA-SHA2-128S" => Ok(SignatureAlgorithm::SLH_DSA_SHA2_128S),
            "SLH-DSA-SHAKE-256F" => Ok(SignatureAlgorithm::SLH_DSA_SHAKE_256F),

            _ => bail!(CryptoError::UnsupportedAlgorithm),
        }
    }
}

#[derive(Debug, Default)]
pub struct SignatureOptionsInner {
    context: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default)]
pub struct SignatureOptions {
    inner: Arc<Mutex<SignatureOptionsInner>>,
}

impl SignatureOptions {
    pub(crate) fn context(&self) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().context.clone()
    }
}

impl OptionsLike for SignatureOptions {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn set(&mut self, name: &str, value: &[u8]) -> Result<(), CryptoError> {
        let mut inner = self.inner.lock().unwrap();
        let option = match name.to_lowercase().as_str() {
            "context" => &mut inner.context,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        *option = Some(value.to_vec());
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Vec<u8>, CryptoError> {
        let inner = self.inner.lock().unwrap();
        let value = match name.to_lowercase().as_str() {
            "context" => &inner.context,
            _ => bail!(CryptoError::UnsupportedOption),
        };
        value.as_ref().cloned().ok_or(CryptoError::OptionNotSet)
    }
}

#[test]
fn test_signatures_ecdsa() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    let alg = "ECDSA_P256_SHA256";

    let kp_handle = ctx
        .keypair_generate(AlgorithmType::Signatures, alg, None)
        .unwrap();
    let pk_handle = ctx.keypair_publickey(kp_handle).unwrap();

    let pk_serialized = ctx
        .publickey_export(pk_handle, asymmetric_common::PublicKeyEncoding::Raw)
        .unwrap();
    let mut raw = vec![0u8; ctx.array_output_len(pk_serialized).unwrap()];
    ctx.array_output_pull(pk_serialized, &mut raw).unwrap();
    let pk_handle = ctx
        .publickey_import(
            AlgorithmType::Signatures,
            alg,
            &raw,
            asymmetric_common::PublicKeyEncoding::Raw,
        )
        .unwrap();

    let kp_serialized = ctx
        .keypair_export(kp_handle, asymmetric_common::KeyPairEncoding::Raw)
        .unwrap();
    let mut raw = vec![0u8; ctx.array_output_len(kp_serialized).unwrap()];
    ctx.array_output_pull(kp_serialized, &mut raw).unwrap();
    let kp2_handle = ctx
        .keypair_import(
            AlgorithmType::Signatures,
            alg,
            &raw,
            asymmetric_common::KeyPairEncoding::Raw,
        )
        .unwrap();
    let kp_handle = kp2_handle;

    let state_handle = ctx.signature_state_open(kp_handle).unwrap();
    ctx.signature_state_update(state_handle, b"test").unwrap();
    let signature_handle = ctx.signature_state_sign(state_handle).unwrap();

    let verification_state_handle = ctx.signature_verification_state_open(pk_handle).unwrap();
    ctx.signature_verification_state_update(verification_state_handle, b"test")
        .unwrap();
    ctx.signature_verification_state_verify(verification_state_handle, signature_handle)
        .unwrap();

    ctx.signature_verification_state_close(verification_state_handle)
        .unwrap();
    ctx.signature_state_close(state_handle).unwrap();
    ctx.keypair_close(kp_handle).unwrap();
    ctx.publickey_close(pk_handle).unwrap();
    ctx.signature_close(signature_handle).unwrap();
}

#[test]
fn test_signatures_ecdsa_k256() {
    use crate::{AlgorithmType, CryptoCtx};
    use signature::SignatureEncoding;

    let ctx = CryptoCtx::new();
    let alg = "ECDSA_K256_SHA256";

    let kp_handle = ctx
        .keypair_generate(AlgorithmType::Signatures, alg, None)
        .unwrap();
    let pk_handle = ctx.keypair_publickey(kp_handle).unwrap();

    let state_handle = ctx.signature_state_open(kp_handle).unwrap();
    ctx.signature_state_update(state_handle, b"test").unwrap();
    let signature_handle = ctx.signature_state_sign(state_handle).unwrap();

    // A secp256k1 raw signature is r||s = 64 bytes; export then re-import to
    // exercise EcdsaSignature::from_raw, which used to reject the genuine length.
    let sig_serialized = ctx
        .signature_export(signature_handle, SignatureEncoding::Raw)
        .unwrap();
    let mut raw = vec![0u8; ctx.array_output_len(sig_serialized).unwrap()];
    ctx.array_output_pull(sig_serialized, &mut raw).unwrap();
    assert_eq!(raw.len(), 64);
    let signature_handle = ctx
        .signature_import(alg, &raw, SignatureEncoding::Raw)
        .unwrap();

    let verification_state_handle = ctx.signature_verification_state_open(pk_handle).unwrap();
    ctx.signature_verification_state_update(verification_state_handle, b"test")
        .unwrap();
    ctx.signature_verification_state_verify(verification_state_handle, signature_handle)
        .unwrap();

    ctx.signature_verification_state_close(verification_state_handle)
        .unwrap();
    ctx.signature_state_close(state_handle).unwrap();
    ctx.keypair_close(kp_handle).unwrap();
    ctx.publickey_close(pk_handle).unwrap();
    ctx.signature_close(signature_handle).unwrap();
}

#[test]
fn test_signatures_ecdsa_invalid_key_length() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    for (alg, key_len) in [
        ("ECDSA_P256_SHA256", 32),
        ("ECDSA_K256_SHA256", 32),
        ("ECDSA_P384_SHA384", 48),
    ] {
        let import = |key_len| {
            ctx.keypair_import(
                AlgorithmType::Signatures,
                alg,
                &vec![1u8; key_len],
                asymmetric_common::KeyPairEncoding::Raw,
            )
        };
        import(key_len).unwrap();
        for invalid_key_len in [0, key_len - 1, key_len + 1] {
            assert!(matches!(
                import(invalid_key_len),
                Err(CryptoError::InvalidKey)
            ));
        }
    }
}

#[test]
fn test_signatures_rsa() {
    use crate::{AlgorithmType, CryptoCtx};

    let alg = "RSA_PKCS1_2048_SHA256";
    let ctx = CryptoCtx::new();

    let kp_handle = ctx
        .keypair_generate(AlgorithmType::Signatures, alg, None)
        .unwrap();
    let pk_handle = ctx.keypair_publickey(kp_handle).unwrap();

    let pk_serialized = ctx
        .publickey_export(pk_handle, asymmetric_common::PublicKeyEncoding::Local)
        .unwrap();
    let mut raw = vec![0u8; ctx.array_output_len(pk_serialized).unwrap()];
    ctx.array_output_pull(pk_serialized, &mut raw).unwrap();
    let pk_handle = ctx
        .publickey_import(
            AlgorithmType::Signatures,
            alg,
            &raw,
            asymmetric_common::PublicKeyEncoding::Local,
        )
        .unwrap();

    let kp_serialized = ctx
        .keypair_export(kp_handle, asymmetric_common::KeyPairEncoding::Local)
        .unwrap();
    let mut raw = vec![0u8; ctx.array_output_len(kp_serialized).unwrap()];
    ctx.array_output_pull(kp_serialized, &mut raw).unwrap();
    let kp2_handle = ctx
        .keypair_import(
            AlgorithmType::Signatures,
            alg,
            &raw,
            asymmetric_common::KeyPairEncoding::Local,
        )
        .unwrap();
    let kp_handle = kp2_handle;

    let state_handle = ctx.signature_state_open(kp_handle).unwrap();
    ctx.signature_state_update(state_handle, b"test").unwrap();
    let signature_handle = ctx.signature_state_sign(state_handle).unwrap();

    let verification_state_handle = ctx.signature_verification_state_open(pk_handle).unwrap();
    ctx.signature_verification_state_update(verification_state_handle, b"test")
        .unwrap();
    ctx.signature_verification_state_verify(verification_state_handle, signature_handle)
        .unwrap();

    ctx.signature_verification_state_close(verification_state_handle)
        .unwrap();
    ctx.signature_state_close(state_handle).unwrap();
    ctx.keypair_close(kp_handle).unwrap();
    ctx.publickey_close(pk_handle).unwrap();
    ctx.signature_close(signature_handle).unwrap();
}

#[test]
fn test_signatures_options() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    let kp = ctx
        .keypair_generate(AlgorithmType::Signatures, "Ed25519", None)
        .unwrap();
    let pk = ctx.keypair_publickey(kp).unwrap();
    let options = ctx.options_open(AlgorithmType::Signatures).unwrap();

    // Options without a context behave like no options at all.
    let state = ctx.signature_state_open_with_options(kp, options).unwrap();
    ctx.signature_state_update(state, b"test").unwrap();
    let signature = ctx.signature_state_sign(state).unwrap();
    for verification_state in [
        ctx.signature_verification_state_open(pk).unwrap(),
        ctx.signature_verification_state_open_with_options(pk, options)
            .unwrap(),
    ] {
        ctx.signature_verification_state_update(verification_state, b"test")
            .unwrap();
        ctx.signature_verification_state_verify(verification_state, signature)
            .unwrap();
    }

    assert!(matches!(
        ctx.options_set(options, "no-such-option", b"value"),
        Err(CryptoError::UnsupportedOption)
    ));

    // Ed25519 has no context, so one has to be refused, even when it is empty.
    for context in [&b"a context"[..], b""] {
        ctx.options_set(options, "context", context).unwrap();
        let mut stored = [0u8; 16];
        let stored_len = ctx.options_get(options, "context", &mut stored).unwrap();
        assert_eq!(&stored[..stored_len], context);

        assert!(matches!(
            ctx.signature_state_open_with_options(kp, options),
            Err(CryptoError::UnsupportedOption)
        ));
        assert!(matches!(
            ctx.signature_verification_state_open_with_options(pk, options),
            Err(CryptoError::UnsupportedOption)
        ));
        assert!(matches!(
            ctx.keypair_generate(AlgorithmType::Signatures, "Ed25519", Some(options)),
            Err(CryptoError::UnsupportedOption)
        ));
    }

    let symmetric_options = ctx.options_open(AlgorithmType::Symmetric).unwrap();
    assert!(matches!(
        ctx.signature_state_open_with_options(kp, symmetric_options),
        Err(CryptoError::InvalidHandle)
    ));
    assert!(matches!(
        ctx.signature_verification_state_open_with_options(pk, symmetric_options),
        Err(CryptoError::InvalidHandle)
    ));
}

#[test]
fn test_signatures_update_after_sign() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    for alg in [
        "Ed25519",
        "ECDSA_P256_SHA256",
        "ECDSA_K256_SHA256",
        "ECDSA_P384_SHA384",
        "RSA_PSS_2048_SHA256",
        "ML-DSA-44",
        "SLH-DSA-SHA2-128S",
    ] {
        let kp = ctx
            .keypair_generate(AlgorithmType::Signatures, alg, None)
            .unwrap();
        let pk = ctx.keypair_publickey(kp).unwrap();
        let state = ctx.signature_state_open(kp).unwrap();
        let sign_and_verify = |msg: &[u8]| {
            let signature = ctx.signature_state_sign(state).unwrap();
            let verification_state = ctx.signature_verification_state_open(pk).unwrap();
            ctx.signature_verification_state_update(verification_state, msg)
                .unwrap();
            ctx.signature_verification_state_verify(verification_state, signature)
                .unwrap();
        };

        ctx.signature_state_update(state, b"test").unwrap();
        sign_and_verify(b"test");

        let updated = ctx.signature_state_update(state, b" more");
        if alg == "Ed25519" {
            assert!(matches!(updated, Err(CryptoError::UnsupportedFeature)));
            sign_and_verify(b"test");
        } else {
            updated.unwrap();
            sign_and_verify(b"test more");
        }
    }
}

#[test]
fn test_signatures_verification_errors() {
    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    let sign = |alg: &str| {
        let kp = ctx
            .keypair_generate(AlgorithmType::Signatures, alg, None)
            .unwrap();
        let state = ctx.signature_state_open(kp).unwrap();
        ctx.signature_state_update(state, b"test").unwrap();
        (
            ctx.keypair_publickey(kp).unwrap(),
            ctx.signature_state_sign(state).unwrap(),
        )
    };
    let verify = |pk, msg: &[u8], signature| {
        let state = ctx.signature_verification_state_open(pk).unwrap();
        ctx.signature_verification_state_update(state, msg).unwrap();
        ctx.signature_verification_state_verify(state, signature)
    };

    // Each algorithm comes with one whose signatures have the same size, if there is one.
    for (alg, lookalike_alg) in [
        ("Ed25519", None),
        ("ECDSA_P256_SHA256", Some("ECDSA_K256_SHA256")),
        ("RSA_PSS_2048_SHA256", Some("RSA_PKCS1_2048_SHA256")),
        ("ML-DSA-44", None),
        ("SLH-DSA-SHA2-128S", None),
    ] {
        let (pk, signature) = sign(alg);
        verify(pk, b"test", signature).unwrap();
        assert!(matches!(
            verify(pk, b"another message", signature),
            Err(CryptoError::VerificationFailed)
        ));

        // A signature that can't be valid for any message is not a mere verification failure.
        assert!(matches!(
            ctx.signature_import(alg, b"too short", SignatureEncoding::Raw),
            Err(CryptoError::InvalidSignature)
        ));
        let other_alg = if alg == "Ed25519" {
            "ECDSA_P256_SHA256"
        } else {
            "Ed25519"
        };
        let (_, other_signature) = sign(other_alg);
        assert!(matches!(
            verify(pk, b"test", other_signature),
            Err(CryptoError::InvalidSignature)
        ));

        // The same goes for a good signature imported as another algorithm, even though its bytes would verify.
        if let Some(lookalike_alg) = lookalike_alg {
            let exported = ctx
                .signature_export(signature, SignatureEncoding::Raw)
                .unwrap();
            let mut raw = vec![0u8; ctx.array_output_len(exported).unwrap()];
            ctx.array_output_pull(exported, &mut raw).unwrap();
            let relabeled = ctx
                .signature_import(lookalike_alg, &raw, SignatureEncoding::Raw)
                .unwrap();
            assert!(matches!(
                verify(pk, b"test", relabeled),
                Err(CryptoError::InvalidSignature)
            ));
        }
    }
}

#[test]
fn test_signatures_post_quantum() {
    use asymmetric_common::{KeyPairEncoding, PublicKeyEncoding};

    use crate::{AlgorithmType, CryptoCtx};

    let ctx = CryptoCtx::new();
    let to_vec = |array_output| {
        let mut bytes = vec![0u8; ctx.array_output_len(array_output).unwrap()];
        ctx.array_output_pull(array_output, &mut bytes).unwrap();
        bytes
    };
    let with_context = |context: &[u8]| {
        let options = ctx.options_open(AlgorithmType::Signatures).unwrap();
        ctx.options_set(options, "context", context).unwrap();
        options
    };

    for (alg, kp_len, pk_len, signature_len) in [
        ("ML-DSA-44", 32, 1312, 2420),
        ("ML-DSA-65", 32, 1952, 3309),
        ("ML-DSA-87", 32, 2592, 4627),
        ("SLH-DSA-SHA2-128S", 64, 32, 7856),
        ("SLH-DSA-SHAKE-256F", 128, 64, 49856),
    ] {
        let import_kp = |raw: &[u8]| {
            ctx.keypair_import(AlgorithmType::Signatures, alg, raw, KeyPairEncoding::Raw)
        };
        let import_pk = |raw: &[u8]| {
            ctx.publickey_import(AlgorithmType::Signatures, alg, raw, PublicKeyEncoding::Raw)
        };
        for (kp_len, pk_len) in [(kp_len - 1, pk_len - 1), (kp_len + 1, pk_len + 1)] {
            assert!(matches!(
                import_kp(&vec![0u8; kp_len]),
                Err(CryptoError::InvalidKey)
            ));
            assert!(matches!(
                import_pk(&vec![0u8; pk_len]),
                Err(CryptoError::InvalidKey)
            ));
        }

        let kp = ctx
            .keypair_generate(AlgorithmType::Signatures, alg, None)
            .unwrap();
        let pk = ctx.keypair_publickey(kp).unwrap();
        let mut raw_kp = to_vec(ctx.keypair_export(kp, KeyPairEncoding::Raw).unwrap());
        let kp = import_kp(&raw_kp).unwrap();
        if alg.starts_with("SLH-DSA") {
            raw_kp[kp_len - 1] ^= 1; // the end is the public key
            assert!(matches!(import_kp(&raw_kp), Err(CryptoError::InvalidKey)));
        }
        let pk = import_pk(&to_vec(
            ctx.publickey_export(pk, PublicKeyEncoding::Raw).unwrap(),
        ))
        .unwrap();

        let sign = |state| {
            ctx.signature_state_update(state, b"te").unwrap();
            ctx.signature_state_update(state, b"st").unwrap();
            let signature = ctx.signature_state_sign(state).unwrap();
            let raw = to_vec(
                ctx.signature_export(signature, SignatureEncoding::Raw)
                    .unwrap(),
            );
            assert_eq!(raw.len(), signature_len);
            ctx.signature_import(alg, &raw, SignatureEncoding::Raw)
                .unwrap()
        };
        let verify = |state, signature| {
            ctx.signature_verification_state_update(state, b"test")
                .unwrap();
            ctx.signature_verification_state_verify(state, signature)
        };
        let open_verification = |context| {
            ctx.signature_verification_state_open_with_options(pk, with_context(context))
                .unwrap()
        };

        let state = ctx
            .signature_state_open_with_options(kp, with_context(&[1u8; 255]))
            .unwrap();
        let signature = sign(state);
        verify(open_verification(&[1u8; 255]), signature).unwrap();
        assert!(matches!(
            verify(open_verification(b"another context"), signature),
            Err(CryptoError::VerificationFailed)
        ));

        let signature = sign(ctx.signature_state_open(kp).unwrap());
        verify(open_verification(b""), signature).unwrap();

        let too_long = with_context(&[1u8; 256]);
        assert!(matches!(
            ctx.signature_state_open_with_options(kp, too_long),
            Err(CryptoError::InvalidLength)
        ));
        assert!(matches!(
            ctx.signature_verification_state_open_with_options(pk, too_long),
            Err(CryptoError::InvalidLength)
        ));

        let state = ctx.signature_state_open(kp).unwrap();
        ctx.signature_state_update(state, &[0u8; 1024 * 1024])
            .unwrap();
        let updated = ctx.signature_state_update(state, b"x");
        if alg.starts_with("SLH-DSA") {
            assert!(matches!(updated, Err(CryptoError::Overflow)));
        } else {
            updated.unwrap();
        }
    }
}
