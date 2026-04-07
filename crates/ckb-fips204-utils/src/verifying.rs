//! ML-DSA signature verification, dispatched on `ParamId`.
//!
//! Mirrors `ckb-fips205-utils::verifying` exactly: each match arm enforces
//! pk/sig length at the boundary, then delegates to the appropriate
//! `fips204::ml_dsa_*` module.
//!
//! The `ctx` parameter passed to `verify` is always empty here — the caller
//! is expected to have already wrapped its message through
//! `message::build_fips204_final_message` with its chosen context.

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use fips204::traits::{SerDes, Verifier};

use crate::{lengths, Error, ParamId};

/// Verify an ML-DSA signature.
///
/// `pk` and `sig` must be exactly the lengths for `param_id` (see `lengths`).
/// `message` is the already-wrapped final message (FIPS-204 M' byte string);
/// the empty slice is passed as FIPS-204 `ctx` because context is baked in.
///
/// Returns `Ok(())` on success, or a specific `Error` on length mismatch or
/// cryptographic verification failure.
pub fn verify(
    param_id: ParamId,
    public_key: &[u8],
    signature: &[u8],
    message: &[u8],
) -> Result<(), Error> {
    let (pk_len, sig_len, _sk_len) = lengths(param_id);
    if public_key.len() != pk_len {
        return Err(Error::InvalidPubkeyLength);
    }
    if signature.len() != sig_len {
        return Err(Error::InvalidSignatureLength);
    }

    let ok = match param_id {
        ParamId::Mldsa44 => {
            use fips204::ml_dsa_44 as ml;
            let mut pk_buf = [0u8; 1312];
            pk_buf.copy_from_slice(public_key);
            let pk = ml::PublicKey::try_from_bytes(pk_buf)
                .map_err(|_| Error::InvalidPubkeyLength)?;
            let mut sig_buf = [0u8; 2420];
            sig_buf.copy_from_slice(signature);
            pk.verify(message, &sig_buf, &[])
        }
        ParamId::Mldsa65 => {
            use fips204::ml_dsa_65 as ml;
            let mut pk_buf = [0u8; 1952];
            pk_buf.copy_from_slice(public_key);
            let pk = ml::PublicKey::try_from_bytes(pk_buf)
                .map_err(|_| Error::InvalidPubkeyLength)?;
            let mut sig_buf = [0u8; 3309];
            sig_buf.copy_from_slice(signature);
            pk.verify(message, &sig_buf, &[])
        }
        ParamId::Mldsa87 => {
            use fips204::ml_dsa_87 as ml;
            let mut pk_buf = [0u8; 2592];
            pk_buf.copy_from_slice(public_key);
            let pk = ml::PublicKey::try_from_bytes(pk_buf)
                .map_err(|_| Error::InvalidPubkeyLength)?;
            let mut sig_buf = [0u8; 4627];
            sig_buf.copy_from_slice(signature);
            pk.verify(message, &sig_buf, &[])
        }
    };

    if ok {
        Ok(())
    } else {
        Err(Error::SignatureVerifyFailed)
    }
}

// Silence unused-import warning when std feature is off. Vec is only
// referenced in no_std pre-imports for type availability of downstream
// callers; not actually used here.
#[cfg(not(feature = "std"))]
#[allow(dead_code)]
fn _keep_vec_in_scope(_: Vec<u8>) {}
