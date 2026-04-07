//! CKB ML-DSA (FIPS 204) utilities — SPHINCS+ structural parallel.
//!
//! This crate mirrors the module layout of `ckb-fips205-utils` so the same
//! transaction-digest pipeline (`ckb_tx_message_all` → personalised blake2b →
//! FIPS-204 final-message wrapper → signature verify) can be reused unchanged
//! across signer, verifier, and on-chain lock script.
//!
//! ## Module layout
//!
//! - `lib.rs` — `ParamId`, `Hasher` (personalised blake2b), flag packing,
//!   single-sig layout helpers.
//! - `verifying.rs` — `ParamId` → `fips204::ml_dsa_{44,65,87}::verify`.
//! - `message.rs` — `build_fips204_final_message(algo, msg, ctx)` per FIPS-204 §5.4.
//! - `ckb_tx_message_all_in_ckb_vm.rs` — streamed CighashAll, copied verbatim
//!   from `ckb-fips205-utils` (algorithm-agnostic).
//! - `signing.rs` — wallet-side signer using the same digest pipeline.
//!
//! ## Lock args layout (37 bytes, single-sig v2)
//!
//! ```text
//! [0]    0x80              multisig header marker (extension point for k-of-n)
//! [1]    0x01              require_first_n
//! [2]    0x01              threshold
//! [3]    0x01              pubkey count
//! [4]    flag              (param_id << 1) | 0    // 0 = no embedded sig in args
//! [5..37] blake2b_256(pk)  32-byte public key hash
//! ```
//!
//! The first five bytes match the SPHINCS+ single-sign prefix exactly, so a
//! future unified multisig walker can parse both algorithms without branching
//! on the args prefix itself.
//!
//! ## Witness lock layout (single-sig v2)
//!
//! ```text
//! [0]             flag              (param_id << 1) | 1  // 1 = has signature
//! [1..1+PK]       pubkey            param-id-dependent length
//! [1+PK..]        signature         param-id-dependent length
//! ```
//!
//! ## Signing message pipeline
//!
//! ```text
//! digest = blake2b_personal("ckb-mldsa-msg", ckb_tx_message_all(tx))
//! final  = build_fips204_final_message(HashAlgorithm::None, digest, Some(DOMAIN))
//! verify = ml_dsa_N::verify(pk, final, sig, &[])   // ctx empty: baked into final
//! ```

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

pub mod message;
pub mod verifying;

#[cfg(feature = "signing")]
pub mod signing;

#[cfg(feature = "falcon-signing")]
pub mod falcon_signing;

// CighashAll streamer — only meaningful in a CKB VM context. Gated so the
// `signing` feature build (targeting wasm32 / host) doesn't try to link it.
#[cfg(feature = "ckb-vm")]
pub mod ckb_tx_message_all_in_ckb_vm;

// Host-side CighashAll streamer — byte-identical mirror of the on-chain
// version above, taking a resolved tx + witnesses instead of CKB-VM syscalls.
// Gated behind `host-hashing` so no_std contract builds don't link ckb-types.
#[cfg(feature = "host-hashing")]
pub mod ckb_tx_message_all_host;

use ckb_hash::{Blake2b, Blake2bBuilder};

// ── parameter ids ─────────────────────────────────────────────────────────────
//
// Chosen to sit immediately after the SPHINCS+ param ids (48..=59) so a future
// unified ParamId enum can absorb both without renumbering. ML-DSA gets 60..=62,
// Falcon gets 63..=64.

/// Post-quantum signature scheme parameter identifiers.
///
/// Encoded as a single byte and packed into the lock flag via
/// `construct_flag` / `destruct_flag`.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ParamId {
    Mldsa44 = 60,
    Mldsa65 = 61,
    Mldsa87 = 62,
    /// Falcon-512 / FN-DSA logn=9. FIPS 206 (draft). 897-byte pk, 666-byte sig.
    Falcon512 = 63,
    /// Falcon-1024 / FN-DSA logn=10. FIPS 206 (draft). 1793-byte pk, 1280-byte sig.
    Falcon1024 = 64,
}

impl ParamId {
    pub fn from_u8(v: u8) -> Result<Self, Error> {
        match v {
            60 => Ok(ParamId::Mldsa44),
            61 => Ok(ParamId::Mldsa65),
            62 => Ok(ParamId::Mldsa87),
            63 => Ok(ParamId::Falcon512),
            64 => Ok(ParamId::Falcon1024),
            _ => Err(Error::InvalidParamId),
        }
    }
}

// ── flag packing ──────────────────────────────────────────────────────────────

/// Pack `(param_id, has_signature)` into a single byte.
///
/// Layout: `[7..1] = param_id`, `[0] = has_signature`.
/// Mirrors `ckb-fips205-utils::construct_flag` exactly so an eventual unified
/// walker can handle both SPHINCS+ and ML-DSA without branching.
pub fn construct_flag(param_id: ParamId, has_signature: bool) -> u8 {
    let value = param_id as u8;
    (value << 1) | if has_signature { 1 } else { 0 }
}

/// Unpack a flag byte. Returns `Err(InvalidParamId)` for unknown param ids.
pub fn destruct_flag(flag: u8) -> Result<(ParamId, bool), Error> {
    let has_signature = flag & 1 != 0;
    let param_id = ParamId::from_u8(flag >> 1)?;
    Ok((param_id, has_signature))
}

// ── personalised blake2b hashers ──────────────────────────────────────────────

/// Blake2b wrapper with domain-separated personalisation. Finalises to 32 bytes.
pub struct Hasher(Blake2b);

impl Hasher {
    /// Personalised hasher for script args derivation.
    /// Personalisation: `b"ckb-mldsa-sct"`.
    pub fn script_args_hasher() -> Self {
        Hasher(
            Blake2bBuilder::new(32)
                .personal(b"ckb-mldsa-sct")
                .build(),
        )
    }

    /// Personalised hasher for the ML-DSA signing digest. Feed the CighashAll
    /// stream into this and finalise → the 32-byte message wrapped by
    /// `build_fips204_final_message`.
    /// Personalisation: `b"ckb-mldsa-msg"`.
    pub fn message_hasher() -> Self {
        Hasher(
            Blake2bBuilder::new(32)
                .personal(b"ckb-mldsa-msg")
                .build(),
        )
    }

    /// Personalised hasher for the Falcon / FN-DSA signing digest. Falcon
    /// does NOT use the FIPS-204 `M'` wrapping — `fn-dsa-vrfy` accepts the
    /// raw blake2b digest directly with `DOMAIN_NONE + HASH_ID_RAW`. Domain
    /// separation is provided entirely by this personalisation.
    /// Personalisation: `b"ckb-falcon-msg"`.
    pub fn falcon_message_hasher() -> Self {
        Hasher(
            Blake2bBuilder::new(32)
                .personal(b"ckb-falcon-msg")
                .build(),
        )
    }

    /// Personalised hasher for Falcon / FN-DSA script args (pubkey hash).
    /// Mirrors `script_args_hasher` but with a Falcon domain.
    /// Personalisation: `b"ckb-falcon-sct"`.
    pub fn falcon_script_args_hasher() -> Self {
        Hasher(
            Blake2bBuilder::new(32)
                .personal(b"ckb-falcon-sct")
                .build(),
        )
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn hash(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.0.finalize(&mut out);
        out
    }
}

// ── io::Write impls for streaming CighashAll into the hasher ─────────────────

#[cfg(feature = "ckb-vm")]
impl ckb_rust_std::io::Write for Hasher {
    fn write(&mut self, data: &[u8]) -> Result<usize, ckb_rust_std::io::Error> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<(), ckb_rust_std::io::Error> {
        Ok(())
    }
}

#[cfg(feature = "signing")]
impl std::io::Write for Hasher {
    fn write(&mut self, data: &[u8]) -> Result<usize, std::io::Error> {
        self.0.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

// ── domain separator ──────────────────────────────────────────────────────────

/// FIPS-204 context string passed through `build_fips204_final_message`.
pub const DOMAIN: &[u8] = b"CKB-MLDSA-LOCK";

// ── KDF path ─────────────────────────────────────────────────────────────────

/// HKDF info prefix for ML-DSA child key derivation.
/// Full info: `"ckb/quantum-purse/ml-dsa/{variant}/{index}"`.
pub const KDF_PATH_PREFIX_MLDSA: &str = "ckb/quantum-purse/ml-dsa";

/// HKDF info prefix for Falcon / FN-DSA child key derivation.
/// Full info: `"ckb/quantum-purse/fn-dsa/{variant}/{index}"`.
pub const KDF_PATH_PREFIX_FALCON: &str = "ckb/quantum-purse/fn-dsa";

/// Variant suffix used in the full HKDF info string, e.g. `"/65/"`.
/// For Falcon the suffix is `/512/` or `/1024/`.
pub fn kdf_variant_suffix(param_id: ParamId) -> &'static str {
    match param_id {
        ParamId::Mldsa44 => "/44/",
        ParamId::Mldsa65 => "/65/",
        ParamId::Mldsa87 => "/87/",
        ParamId::Falcon512 => "/512/",
        ParamId::Falcon1024 => "/1024/",
    }
}

/// Returns true for Falcon variants. Used by the signer to pick the right
/// HKDF path prefix (`KDF_PATH_PREFIX_FALCON` vs `KDF_PATH_PREFIX_MLDSA`).
pub fn is_falcon(param_id: ParamId) -> bool {
    matches!(param_id, ParamId::Falcon512 | ParamId::Falcon1024)
}

// ── ML-DSA parameter sizes ────────────────────────────────────────────────────
//
// Sourced from FIPS 204 §4 (Table 1). Centralised here so verifying.rs and
// the on-chain lock don't drift.

/// `(pubkey_len, signature_len, secret_key_len)` for a given variant.
///
/// Sources:
/// - ML-DSA: FIPS 204 §4 Table 1
/// - Falcon: FIPS 206 (draft) / fn-dsa v0.3.0 README. `sk` sizes are the raw
///   seed-derived packed form returned by `fn-dsa-sign`; they are 1281 / 2305
///   per the draft spec.
pub const fn lengths(param_id: ParamId) -> (usize, usize, usize) {
    match param_id {
        ParamId::Mldsa44 => (1312, 2420, 2560),
        ParamId::Mldsa65 => (1952, 3309, 4032),
        ParamId::Mldsa87 => (2592, 4627, 4896),
        ParamId::Falcon512 => (897, 666, 1281),
        ParamId::Falcon1024 => (1793, 1280, 2305),
    }
}

// ── lock args ─────────────────────────────────────────────────────────────────

/// Length of a single-sig v2 lock args field:
/// `[0x80, 0x01, 0x01, 0x01, flag, blake2b_256(pk)]` = 5 + 32 = 37.
pub const LOCK_ARGS_LEN: usize = 37;

/// Construct the 37-byte v2 lock args from a pubkey.
///
/// The pubkey is hashed with a domain-separated blake2b:
/// - For ML-DSA variants: `Hasher::script_args_hasher` (personalisation
///   `b"ckb-mldsa-sct"`)
/// - For Falcon variants: `Hasher::falcon_script_args_hasher`
///   (personalisation `b"ckb-falcon-sct"`)
///
/// The on-chain lock script must re-compute the same hash during
/// verification — any divergence between signer-side `lock_args()` and the
/// on-chain hasher would silently surface as a
/// [`Error::PubkeyHashMismatch`] at spend time (exactly the bug we caught
/// during session 3 of the ML-DSA implementation).
pub fn lock_args(param_id: ParamId, pubkey: &[u8]) -> [u8; LOCK_ARGS_LEN] {
    let pk_hash = {
        let mut h = if is_falcon(param_id) {
            Hasher::falcon_script_args_hasher()
        } else {
            Hasher::script_args_hasher()
        };
        h.update(pubkey);
        h.hash()
    };
    let mut args = [0u8; LOCK_ARGS_LEN];
    args[0] = 0x80; // multisig header marker
    args[1] = 0x01; // require_first_n
    args[2] = 0x01; // threshold
    args[3] = 0x01; // pubkey count (single-sig)
    args[4] = construct_flag(param_id, false);
    args[5..].copy_from_slice(&pk_hash);
    args
}

// ── errors ────────────────────────────────────────────────────────────────────

/// Error codes returned by on-chain verifying. Values chosen to sit above the
/// CKB / ckb-std reserved range.
#[repr(i8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidParamId = 40,
    InvalidPubkeyLength = 41,
    InvalidSignatureLength = 42,
    InvalidLockLength = 43,
    InvalidLockArgsLength = 44,
    PubkeyHashMismatch = 45,
    SignatureVerifyFailed = 46,
    ContextTooLong = 47,
}

impl From<Error> for i8 {
    fn from(e: Error) -> i8 {
        e as i8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_roundtrip() {
        for pid in [ParamId::Mldsa44, ParamId::Mldsa65, ParamId::Mldsa87] {
            let f_no_sig = construct_flag(pid, false);
            let f_sig = construct_flag(pid, true);
            assert_eq!(destruct_flag(f_no_sig).unwrap(), (pid, false));
            assert_eq!(destruct_flag(f_sig).unwrap(), (pid, true));
        }
    }

    #[test]
    fn lock_args_layout_is_37_bytes_and_starts_with_multisig_header() {
        let pk = [0xABu8; 1952];
        let args = lock_args(ParamId::Mldsa65, &pk);
        assert_eq!(args.len(), 37);
        assert_eq!(&args[0..4], &[0x80, 0x01, 0x01, 0x01]);
        let (pid, has_sig) = destruct_flag(args[4]).unwrap();
        assert_eq!(pid, ParamId::Mldsa65);
        assert!(!has_sig);
    }

    #[test]
    fn lengths_match_fips204_table_1() {
        assert_eq!(lengths(ParamId::Mldsa44), (1312, 2420, 2560));
        assert_eq!(lengths(ParamId::Mldsa65), (1952, 3309, 4032));
        assert_eq!(lengths(ParamId::Mldsa87), (2592, 4627, 4896));
    }

    #[test]
    fn hashers_have_distinct_personalisation() {
        let mut a = Hasher::script_args_hasher();
        let mut b = Hasher::message_hasher();
        a.update(b"same input");
        b.update(b"same input");
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn domain_separator_is_ckb_mldsa_lock() {
        assert_eq!(DOMAIN, b"CKB-MLDSA-LOCK");
    }
}
