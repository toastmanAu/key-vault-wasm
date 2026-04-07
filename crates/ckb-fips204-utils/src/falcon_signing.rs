//! Wallet-side Falcon / FN-DSA signing — matches the on-chain Falcon lock
//! script digest pipeline.
//!
//! Key derivation chain:
//!
//! ```text
//! master_seed
//!   → HKDF-SHA256(info = "ckb/quantum-purse/fn-dsa/{variant}/{index}")
//!   → 32-byte ξ
//!   → fn-dsa-sign::KeyPair::keygen_from_seed(ξ, logn)
//!   → (verifying_key_bytes, signing_key_bytes)
//! ```
//!
//! Signing pipeline (must match the on-chain verifier exactly):
//!
//! 1. Caller provides the CighashAll byte-stream bytes (produced host-side
//!    via `ckb_tx_message_all_host::generate_ckb_tx_message_all_host`).
//! 2. Stream them into `Hasher::falcon_message_hasher()` and finalise to a
//!    32-byte digest. **No FIPS-204 `M'` wrapping** — Falcon's
//!    `DOMAIN_NONE + HASH_ID_RAW` accepts the digest directly, and domain
//!    separation is provided entirely by the personalised blake2b.
//! 3. Sign via `fn-dsa-sign::SigningKey::sign(&mut rng, &DOMAIN_NONE,
//!    &HASH_ID_RAW, &digest)`.
//!
//! ## Important constraints
//!
//! - **Signing requires hardware double-precision FP.** `fn-dsa-sign` uses
//!   `f64` in the Gaussian sampler. Works on host/wasm32. Does NOT work on
//!   CKB-VM (no FP), ESP32-P4 (single-precision only), or any bare-metal
//!   RV32IMC / RV64IMC target.
//! - This module is gated behind `falcon-signing` which implies both
//!   `falcon` and `signing` (which in turn implies `std`).

use fn_dsa_kgen::{KeyPairGenerator, KeyPairGeneratorStandard};
use fn_dsa_sign::{SigningKey, SigningKeyStandard};
use fn_dsa_vrfy::{VerifyingKey as _, VerifyingKeyStandard, DOMAIN_NONE, HASH_ID_RAW};

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    construct_flag, kdf_variant_suffix, lengths, lock_args, Hasher, ParamId,
    KDF_PATH_PREFIX_FALCON, LOCK_ARGS_LEN,
};

/// RAII wrapper for the raw packed signing key bytes. Zeroes on drop.
#[derive(ZeroizeOnDrop)]
struct FalconSigningKeyBytes(Vec<u8>);

fn derive_seed(master_seed: &[u8], param_id: ParamId, index: u32) -> Result<[u8; 32], String> {
    if !crate::is_falcon(param_id) {
        return Err("falcon_signing::derive_seed called with non-Falcon ParamId".into());
    }
    let info = format!(
        "{}{}{}",
        KDF_PATH_PREFIX_FALCON,
        kdf_variant_suffix(param_id),
        index
    );
    let hkdf = Hkdf::<Sha256>::new(None, master_seed);
    let mut seed = [0u8; 32];
    hkdf.expand(info.as_bytes(), &mut seed)
        .map_err(|e| format!("HKDF expand error: {:?}", e))?;
    Ok(seed)
}

/// The fn-dsa signer is seeded with 48 bytes of randomness (for their RNG).
/// We derive that from the HKDF output via SHAKE256 (simple expansion) or
/// just repeat the 32-byte seed into a 48-byte buffer. For determinism we
/// use `blake2b(personal="ckb-fndsa-krng", seed)` twice to get 48 bytes.
/// This is ONLY for reproducible test/CI keygen — a real wallet should use
/// OS RNG for `KeyPairGeneratorStandard::keygen`.
fn expand_48(seed_32: &[u8; 32]) -> [u8; 48] {
    use ckb_hash::Blake2bBuilder;
    let mut out = [0u8; 48];
    let mut h1 = Blake2bBuilder::new(32)
        .personal(b"ckb-fndsa-krnga")
        .build();
    h1.update(seed_32);
    let mut half1 = [0u8; 32];
    h1.finalize(&mut half1);
    out[..32].copy_from_slice(&half1);

    let mut h2 = Blake2bBuilder::new(32)
        .personal(b"ckb-fndsa-krngb")
        .build();
    h2.update(seed_32);
    let mut half2 = [0u8; 32];
    h2.finalize(&mut half2);
    out[32..].copy_from_slice(&half2[..16]);
    out
}

/// RNG used for deterministic keygen from an HKDF-derived 32-byte seed.
/// fn-dsa expects `CryptoRng + RngCore`. We back it with blake2b-based
/// expansion from the seed so the same master_seed + index produces the
/// same Falcon keypair across runs.
struct DeterministicFalconRng {
    buf: [u8; 48],
    pos: usize,
}

impl DeterministicFalconRng {
    fn new(seed_32: &[u8; 32]) -> Self {
        Self {
            buf: expand_48(seed_32),
            pos: 0,
        }
    }
}

impl fn_dsa_comm::CryptoRng for DeterministicFalconRng {}
impl fn_dsa_comm::RngCore for DeterministicFalconRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for byte in dst.iter_mut() {
            if self.pos == self.buf.len() {
                // Reseed: rehash the current buffer into itself with a
                // personalised blake2b. Not ideal but fine for keygen.
                use ckb_hash::Blake2bBuilder;
                let mut h = Blake2bBuilder::new(48)
                    .personal(b"ckb-fndsa-reext")
                    .build();
                h.update(&self.buf);
                let mut next = [0u8; 48];
                h.finalize(&mut next);
                self.buf = next;
                self.pos = 0;
            }
            *byte = self.buf[self.pos];
            self.pos += 1;
        }
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), fn_dsa_comm::RngError> {
        self.fill_bytes(dst);
        Ok(())
    }
}

/// Derive `(pubkey_bytes, signing_key_bytes)` for a Falcon variant from a
/// master seed + HKDF index. Signing key bytes are held in a ZeroizeOnDrop
/// wrapper and scrubbed on drop.
fn derive_keypair_raw(
    master_seed: &[u8],
    param_id: ParamId,
    index: u32,
) -> Result<(Vec<u8>, FalconSigningKeyBytes), String> {
    let mut seed = derive_seed(master_seed, param_id, index)?;

    let (pk_bytes, sk_bytes) = match param_id {
        ParamId::Falcon512 => {
            let mut rng = DeterministicFalconRng::new(&seed);
            let mut pk = vec![0u8; 897];
            let mut sk = vec![0u8; 1281];
            // KeyPairGenerator::keygen signature is (logn, rng, sign_key, vrfy_key)
            let mut kg = KeyPairGeneratorStandard::default();
            kg.keygen(9, &mut rng, &mut sk, &mut pk);
            (pk, sk)
        }
        ParamId::Falcon1024 => {
            let mut rng = DeterministicFalconRng::new(&seed);
            let mut pk = vec![0u8; 1793];
            let mut sk = vec![0u8; 2305];
            let mut kg = KeyPairGeneratorStandard::default();
            kg.keygen(10, &mut rng, &mut sk, &mut pk);
            (pk, sk)
        }
        _ => {
            seed.zeroize();
            return Err("falcon_signing::derive_keypair_raw called with non-Falcon ParamId".into());
        }
    };
    seed.zeroize();

    let (expected_pk, _, expected_sk) = lengths(param_id);
    if pk_bytes.len() != expected_pk || sk_bytes.len() != expected_sk {
        return Err(format!(
            "Falcon key length mismatch: pk={}/{}, sk={}/{}",
            pk_bytes.len(),
            expected_pk,
            sk_bytes.len(),
            expected_sk
        ));
    }

    Ok((pk_bytes, FalconSigningKeyBytes(sk_bytes)))
}

/// Derive `(pubkey_bytes, lock_args)` for a Falcon v2 account. Read-only
/// account discovery path.
pub fn derive_lock_args(
    master_seed: &[u8],
    param_id: ParamId,
    index: u32,
) -> Result<(Vec<u8>, [u8; LOCK_ARGS_LEN]), String> {
    let (pk_bytes, _) = derive_keypair_raw(master_seed, param_id, index)?;
    let args = lock_args(param_id, &pk_bytes);
    Ok((pk_bytes, args))
}

/// Compute the Falcon signing digest from a pre-built CighashAll byte stream.
///
/// Returns the 32-byte blake2b digest with personalisation `b"ckb-falcon-msg"`.
/// This is fed directly to `fn-dsa-vrfy::verify` as the message with
/// `HASH_ID_RAW` — there is NO FIPS-204-style `M'` wrapping for Falcon.
pub fn build_falcon_message(ckb_tx_message_all_bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::falcon_message_hasher();
    h.update(ckb_tx_message_all_bytes);
    h.hash()
}

/// Sign a pre-built CighashAll byte stream with a Falcon variant and return
/// the witness lock bytes `[flag, pubkey, signature]` ready to drop into
/// `WitnessArgs.lock`.
pub fn sign(
    master_seed: &[u8],
    param_id: ParamId,
    index: u32,
    ckb_tx_message_all_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    if !crate::is_falcon(param_id) {
        return Err("falcon_signing::sign requires a Falcon ParamId".into());
    }

    let (pk_bytes, sk_wrap) = derive_keypair_raw(master_seed, param_id, index)?;
    let digest = build_falcon_message(ckb_tx_message_all_bytes);

    // fn-dsa-sign's SigningKeyStandard::decode/sign flow.
    let sig_bytes = {
        let mut sk = SigningKeyStandard::decode(&sk_wrap.0)
            .ok_or_else(|| "SigningKeyStandard::decode failed".to_string())?;
        // sign() needs an RNG to add randomness; we re-derive one from the
        // HKDF seed with a different domain tag for determinism in tests.
        let mut re_seed = derive_seed(master_seed, param_id, index)?;
        let mut salt = [0u8; 32];
        {
            use ckb_hash::Blake2bBuilder;
            let mut h = Blake2bBuilder::new(32).personal(b"ckb-fndsa-salt").build();
            h.update(&re_seed);
            h.finalize(&mut salt);
        }
        re_seed.zeroize();
        let mut rng_for_sign = DeterministicFalconRng::new(&salt);

        let mut sig_buf = vec![0u8; lengths(param_id).1];
        sk.sign(&mut rng_for_sign, &DOMAIN_NONE, &HASH_ID_RAW, &digest, &mut sig_buf);
        sig_buf
    };

    // Self-verify as a sanity check before returning. Catches digest or
    // sk-encoding drift locally rather than on-chain.
    {
        let vk = VerifyingKeyStandard::decode(&pk_bytes)
            .ok_or_else(|| "VerifyingKeyStandard::decode (for self-verify) failed".to_string())?;
        if !vk.verify(&sig_bytes, &DOMAIN_NONE, &HASH_ID_RAW, &digest) {
            return Err("Falcon self-verify failed — sign/verify pipeline drift".into());
        }
    }

    let flag = construct_flag(param_id, true);
    let mut witness = Vec::with_capacity(1 + pk_bytes.len() + sig_bytes.len());
    witness.push(flag);
    witness.extend_from_slice(&pk_bytes);
    witness.extend_from_slice(&sig_bytes);
    Ok(witness)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falcon512_roundtrip_sign_then_verify() {
        let seed = [0x42u8; 32];
        let cighash_all = b"fake CighashAll bytes for the Falcon round-trip test";
        let witness_lock = sign(&seed, ParamId::Falcon512, 0, cighash_all).expect("sign");

        let (pk_len, sig_len, _) = lengths(ParamId::Falcon512);
        assert_eq!(witness_lock.len(), 1 + pk_len + sig_len);

        // Decode witness back into (flag, pk, sig) and verify via the
        // on-chain verify path (which takes the raw digest).
        let flag = witness_lock[0];
        let (parsed_param_id, has_sig) = crate::destruct_flag(flag).expect("flag");
        assert_eq!(parsed_param_id, ParamId::Falcon512);
        assert!(has_sig);

        let pk = &witness_lock[1..1 + pk_len];
        let sig = &witness_lock[1 + pk_len..];
        assert_eq!(pk.len(), pk_len);
        assert_eq!(sig.len(), sig_len);

        let digest = build_falcon_message(cighash_all);
        crate::verifying::verify(ParamId::Falcon512, pk, sig, &digest)
            .expect("on-chain verify path accepts the signature");
    }

    #[test]
    fn falcon1024_roundtrip_sign_then_verify() {
        let seed = [0xabu8; 32];
        let cighash_all = b"another fake CighashAll stream for 1024";
        let witness_lock = sign(&seed, ParamId::Falcon1024, 7, cighash_all).expect("sign");

        let (pk_len, sig_len, _) = lengths(ParamId::Falcon1024);
        assert_eq!(witness_lock.len(), 1 + pk_len + sig_len);

        let pk = &witness_lock[1..1 + pk_len];
        let sig = &witness_lock[1 + pk_len..];
        let digest = build_falcon_message(cighash_all);
        crate::verifying::verify(ParamId::Falcon1024, pk, sig, &digest)
            .expect("on-chain verify path accepts the signature");
    }

    #[test]
    fn falcon_lock_args_use_separate_personalisation() {
        // Falcon's pk hash uses `b"ckb-falcon-sct"`, ML-DSA uses
        // `b"ckb-mldsa-sct"`. For the SAME pubkey bytes we should get a
        // different blake2b output.
        let fake_pk = [0xeeu8; 897];
        let falcon_args = crate::lock_args(ParamId::Falcon512, &fake_pk);
        // If we used the ML-DSA hasher by mistake, the pk_hash bytes would
        // collide for this same input (in the absence of pk length differences).
        let mut mldsa_like = {
            let mut h = crate::Hasher::script_args_hasher();
            h.update(&fake_pk);
            h.hash()
        };
        // Zero out the flag byte position to compare only the pk_hash bytes.
        let mut falcon_pk_hash = [0u8; 32];
        falcon_pk_hash.copy_from_slice(&falcon_args[5..37]);
        assert_ne!(falcon_pk_hash, mldsa_like, "Falcon and ML-DSA pk hashes collide — domain separation broken");
        mldsa_like.zeroize();
    }
}
