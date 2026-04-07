//! Wallet-side ML-DSA signing — matches the v2 lock-script digest pipeline.
//!
//! Key derivation chain:
//!
//! ```text
//! master_seed
//!   → HKDF-SHA256(info = "ckb/quantum-purse/ml-dsa/{variant}/{index}")
//!   → 32-byte ξ
//!   → ml_dsa_N::KeyGen.keygen_from_seed(ξ)
//!   → (pubkey, secret_key)
//! ```
//!
//! Signing pipeline (must match the on-chain verifier exactly):
//!
//! 1. Caller provides the CighashAll byte-stream bytes (produced host-side from
//!    a resolved mock tx via the CCC `get_ckb_tx_message_all` path).
//! 2. Stream them into `Hasher::message_hasher()` and finalise to a 32-byte digest.
//! 3. Wrap with `build_fips204_final_message(None, digest, Some(DOMAIN))`.
//! 4. Sign via `ml_dsa_N.try_sign_with_seed(&seed, &final_msg, &[])`.
//!
//! The FIPS-204 ctx parameter is always empty at the library call boundary —
//! context is already baked into `final_msg`.
//!
//! # Compatibility notes
//!
//! The v1 path (`blake2b("CKB-MLDSA-LOCK" || tx_hash)`) is gone. Existing v1
//! accounts remain spendable via the *old C lock* which stays deployed under
//! its original type_id. v2 accounts live under the new Rust lock binaries.

use fips204::traits::{KeyGen, SerDes, Signer as _};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::message::{build_fips204_final_message, HashAlgorithm};
use crate::verifying;
use crate::{
    kdf_variant_suffix, lengths, lock_args, Error, Hasher, ParamId, DOMAIN, KDF_PATH_PREFIX_MLDSA,
    LOCK_ARGS_LEN,
};

/// Holds the raw secret-key bytes for any ML-DSA variant. The largest is
/// ML-DSA-87 at 4896 bytes.
#[derive(ZeroizeOnDrop)]
struct SecretKeyBytes(Vec<u8>);

fn derive_seed(master_seed: &[u8], param_id: ParamId, index: u32) -> Result<[u8; 32], String> {
    let info = format!(
        "{}{}{}",
        KDF_PATH_PREFIX_MLDSA,
        kdf_variant_suffix(param_id),
        index
    );
    let hkdf = Hkdf::<Sha256>::new(None, master_seed);
    let mut seed = [0u8; 32];
    hkdf.expand(info.as_bytes(), &mut seed)
        .map_err(|e| format!("HKDF expand error: {:?}", e))?;
    Ok(seed)
}

/// Derive `(pubkey_bytes, lock_args)` for a v2 ML-DSA account.
///
/// Secret key is computed then immediately dropped — this is the read-only
/// account-creation / batch-scanning path.
pub fn derive_lock_args(
    master_seed: &[u8],
    param_id: ParamId,
    index: u32,
) -> Result<(Vec<u8>, [u8; LOCK_ARGS_LEN]), String> {
    let (pk_bytes, _) = derive_keypair_raw(master_seed, param_id, index)?;
    let args = lock_args(param_id, &pk_bytes);
    Ok((pk_bytes, args))
}

/// Derive raw `(pubkey_bytes, secret_key_bytes)`. The SK bytes are returned
/// in a `ZeroizeOnDrop` wrapper so the caller must explicitly destructure to
/// reach them; the wrapper scrubs on drop.
fn derive_keypair_raw(
    master_seed: &[u8],
    param_id: ParamId,
    index: u32,
) -> Result<(Vec<u8>, SecretKeyBytes), String> {
    let mut seed = derive_seed(master_seed, param_id, index)?;

    let (pk_bytes, sk_bytes) = match param_id {
        ParamId::Mldsa44 => {
            use fips204::ml_dsa_44 as ml;
            let (pk, sk) = ml::KG::keygen_from_seed(&seed);
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
        ParamId::Mldsa65 => {
            use fips204::ml_dsa_65 as ml;
            let (pk, sk) = ml::KG::keygen_from_seed(&seed);
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
        ParamId::Mldsa87 => {
            use fips204::ml_dsa_87 as ml;
            let (pk, sk) = ml::KG::keygen_from_seed(&seed);
            (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
        }
        // Falcon keygen is not routed through this ML-DSA keypair helper —
        // it requires hardware FP and lives in `falcon_signing.rs` behind
        // the `falcon-signing` feature. Reaching here is a caller bug.
        ParamId::Falcon512 | ParamId::Falcon1024 => {
            seed.zeroize();
            return Err(
                "derive_keypair_raw: Falcon variants must use falcon_signing::derive_keypair_raw instead"
                    .to_string(),
            );
        }
    };
    seed.zeroize();

    let (expected_pk, _, expected_sk) = lengths(param_id);
    if pk_bytes.len() != expected_pk || sk_bytes.len() != expected_sk {
        return Err(format!(
            "key length mismatch: pk={}/{}, sk={}/{}",
            pk_bytes.len(),
            expected_pk,
            sk_bytes.len(),
            expected_sk
        ));
    }

    Ok((pk_bytes, SecretKeyBytes(sk_bytes)))
}

/// Compute the v2 signing digest from a pre-built CighashAll byte stream.
///
/// In production the caller builds the stream via a resolved mock tx (CCC
/// `get_ckb_tx_message_all`); in tests the stream can be any bytes.
///
/// Returns `final_msg` — the 32-byte hash wrapped via `build_fips204_final_message`.
pub fn build_final_message(ckb_tx_message_all_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut h = Hasher::message_hasher();
    h.update(ckb_tx_message_all_bytes);
    let digest = h.hash();
    build_fips204_final_message(HashAlgorithm::None, &digest, Some(DOMAIN))
}

/// Sign a pre-built CighashAll byte stream and return the witness lock bytes
/// `[flag, pubkey, signature]` ready to drop into `WitnessArgs.lock`.
pub fn sign(
    master_seed: &[u8],
    param_id: ParamId,
    index: u32,
    ckb_tx_message_all_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    let (pk_bytes, sk_wrap) = derive_keypair_raw(master_seed, param_id, index)?;

    let final_msg = build_final_message(ckb_tx_message_all_bytes)
        .map_err(|e| format!("build final message: {:?}", e))?;

    let sig_bytes = match param_id {
        ParamId::Mldsa44 => {
            use fips204::ml_dsa_44 as ml;
            let mut sk_buf = [0u8; 2560];
            sk_buf.copy_from_slice(&sk_wrap.0);
            let sk = ml::PrivateKey::try_from_bytes(sk_buf)
                .map_err(|e| format!("sk parse: {:?}", e))?;
            sk.try_sign_with_seed(&[0u8; 32], &final_msg, &[])
                .map_err(|e| format!("sign: {:?}", e))?
                .to_vec()
        }
        ParamId::Mldsa65 => {
            use fips204::ml_dsa_65 as ml;
            let mut sk_buf = [0u8; 4032];
            sk_buf.copy_from_slice(&sk_wrap.0);
            let sk = ml::PrivateKey::try_from_bytes(sk_buf)
                .map_err(|e| format!("sk parse: {:?}", e))?;
            sk.try_sign_with_seed(&[0u8; 32], &final_msg, &[])
                .map_err(|e| format!("sign: {:?}", e))?
                .to_vec()
        }
        ParamId::Mldsa87 => {
            use fips204::ml_dsa_87 as ml;
            let mut sk_buf = [0u8; 4896];
            sk_buf.copy_from_slice(&sk_wrap.0);
            let sk = ml::PrivateKey::try_from_bytes(sk_buf)
                .map_err(|e| format!("sk parse: {:?}", e))?;
            sk.try_sign_with_seed(&[0u8; 32], &final_msg, &[])
                .map_err(|e| format!("sign: {:?}", e))?
                .to_vec()
        }
        // Falcon signing lives in `falcon_signing::sign` — it uses a
        // different message pipeline (no FIPS-204 M' wrapping) and a
        // different signer crate. `derive_keypair_raw` already errors on
        // Falcon variants above, so reaching this arm is unreachable in
        // practice, but the exhaustiveness check still needs the branch.
        ParamId::Falcon512 | ParamId::Falcon1024 => {
            return Err(
                "sign: Falcon variants must use falcon_signing::sign instead".to_string(),
            );
        }
    };

    // witness lock = [flag, pk, sig]
    let flag = crate::construct_flag(param_id, true);
    let mut witness = Vec::with_capacity(1 + pk_bytes.len() + sig_bytes.len());
    witness.push(flag);
    witness.extend_from_slice(&pk_bytes);
    witness.extend_from_slice(&sig_bytes);

    // Self-verify as a sanity check before returning — catches digest or
    // sk-serialisation mismatches locally rather than on-chain.
    verifying::verify(param_id, &pk_bytes, &sig_bytes, &final_msg)
        .map_err(|e| format!("self-verify failed: {:?}", e))?;

    Ok(witness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_sign_then_verify_mldsa65() {
        let master_seed = [0x11u8; 32];
        let tx_bytes = b"some-ckb-tx-message-all-bytes".to_vec();

        let witness = sign(&master_seed, ParamId::Mldsa65, 0, &tx_bytes).unwrap();
        let (pk_len, sig_len, _) = lengths(ParamId::Mldsa65);
        assert_eq!(witness.len(), 1 + pk_len + sig_len);

        let (flag, rest) = witness.split_first().unwrap();
        let (pid, has_sig) = crate::destruct_flag(*flag).unwrap();
        assert_eq!(pid, ParamId::Mldsa65);
        assert!(has_sig);

        let (pk, sig) = rest.split_at(pk_len);
        let final_msg = build_final_message(&tx_bytes).unwrap();
        verifying::verify(ParamId::Mldsa65, pk, sig, &final_msg).unwrap();
    }

    #[test]
    fn deterministic_keygen_same_seed_same_pubkey() {
        let master_seed = [0x22u8; 32];
        let (pk_a, _) = derive_lock_args(&master_seed, ParamId::Mldsa44, 7).unwrap();
        let (pk_b, _) = derive_lock_args(&master_seed, ParamId::Mldsa44, 7).unwrap();
        assert_eq!(pk_a, pk_b);
    }

    #[test]
    fn variant_suffix_separates_key_space() {
        let master_seed = [0x33u8; 32];
        let (pk44, _) = derive_lock_args(&master_seed, ParamId::Mldsa44, 0).unwrap();
        let (pk65, _) = derive_lock_args(&master_seed, ParamId::Mldsa65, 0).unwrap();
        // Different variants at same index must not accidentally share bytes —
        // different lengths are the first sanity check.
        assert_ne!(pk44.len(), pk65.len());
    }
}
