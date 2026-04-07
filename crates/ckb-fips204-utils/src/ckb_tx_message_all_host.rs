//! Host-side CighashAll byte-stream generator.
//!
//! Produces the **exact same byte stream** as
//! [`crate::ckb_tx_message_all_in_ckb_vm::generate_ckb_tx_message_all_with_witness`]
//! produces from CKB-VM syscalls — but takes the tx and its resolved inputs as
//! function arguments instead of calling CKB-VM `load_cell` / `load_witness`
//! etc. Used by wallet-side signers and by host-side round-trip tests that
//! want to run the signer without a ckb-testtool VM instance.
//!
//! The streams must match byte-for-byte: any drift between the on-chain
//! version and this host version would produce a signature the contract
//! rejects with `Error::SignatureVerifyFailed` and there would be no way
//! to diagnose it apart from manual diffing of two opaque byte logs.
//!
//! Gated behind the `host-hashing` feature.
//!
//! # Algorithm (mirrors `ckb_tx_message_all_in_ckb_vm`)
//!
//! ```text
//! stream = tx_hash
//!        || for each input in tx.inputs():
//!              cell_output.as_slice() || u32_le(cell_data.len()) || cell_data
//!        || first witness of current group, split:
//!              u32_le(input_type.as_slice().len()) || input_type.as_slice()
//!              u32_le(output_type.as_slice().len()) || output_type.as_slice()
//!              (lock field deliberately excluded — it is the signature)
//!        || for each remaining group-input witness (skip 1):
//!              u32_le(len) || full witness bytes
//!        || for each witness at index >= input count:
//!              u32_le(len) || full witness bytes
//! ```

use std::io::{self, Write};

use ckb_types::{
    bytes::Bytes,
    core::TransactionView,
    packed::{CellOutput, WitnessArgsReader},
    prelude::*,
};

/// Errors returned by [`generate_ckb_tx_message_all_host`].
///
/// Distinct from `CkbTxMessageAllError` in the on-chain module because the
/// failure modes differ — no syscalls here, but we *can* fail on malformed
/// molecule data or io writer errors.
#[derive(Debug)]
pub enum HostHashError {
    /// Caller did not provide a resolved `CellOutput`/`Bytes` pair for every
    /// input in `tx.inputs()`. Returned as `(tx_input_count, provided)`.
    MissingResolvedInput {
        tx_input_count: usize,
        provided: usize,
    },
    /// `group_input_indices` was empty — every script execution is against a
    /// non-empty group. The on-chain streamer relies on there being a first
    /// group witness; a caller that gives us zero indices would produce an
    /// incomplete stream, so we reject it up front.
    EmptyGroupInput,
    /// `group_input_indices` contained a value outside `0..witnesses.len()`.
    GroupIndexOutOfRange { index: usize, witness_count: usize },
    /// First group witness did not parse as a `WitnessArgs` molecule.
    WitnessArgsParse,
    /// Writer returned an I/O error mid-stream.
    Io(io::Error),
}

impl From<io::Error> for HostHashError {
    fn from(e: io::Error) -> Self {
        HostHashError::Io(e)
    }
}

/// Generate the CighashAll byte stream from a resolved transaction, writing
/// into `writer`. Mirrors
/// [`crate::ckb_tx_message_all_in_ckb_vm::generate_ckb_tx_message_all_with_witness`]
/// byte-for-byte.
///
/// # Arguments
///
/// * `writer` — typically [`crate::Hasher::message_hasher`], which implements
///   `std::io::Write` when the `signing` (or `std`) feature is on.
/// * `tx` — the transaction being signed, already built via
///   `TransactionBuilder` (host-side) or pulled from the network. The *lock*
///   field of `witnesses[group_input_indices[0]]` is **not** inspected — it
///   does not have to be filled yet (and typically isn't, since this function
///   produces the very digest the signer will sign before filling it in).
/// * `resolved_inputs` — one entry per `tx.inputs()` entry, in the same order,
///   giving the `CellOutput` + cell data that each input references. These
///   are what CKB-VM would normally load via `load_cell` / `load_cell_data`.
/// * `group_input_indices` — indices into `tx.inputs()` (equivalently into
///   `tx.witnesses()`) for the inputs in the current script group. The script
///   runs once per group; for a single-group test these are typically
///   `[0, 1, ..., tx.inputs().len()-1]`.
pub fn generate_ckb_tx_message_all_host<W: Write>(
    writer: &mut W,
    tx: &TransactionView,
    resolved_inputs: &[(CellOutput, Bytes)],
    group_input_indices: &[usize],
) -> Result<(), HostHashError> {
    // ── Sanity checks at the boundary ────────────────────────────────────
    let input_count = tx.inputs().len();
    if resolved_inputs.len() != input_count {
        return Err(HostHashError::MissingResolvedInput {
            tx_input_count: input_count,
            provided: resolved_inputs.len(),
        });
    }
    if group_input_indices.is_empty() {
        return Err(HostHashError::EmptyGroupInput);
    }
    let witness_count = tx.witnesses().len();
    for &idx in group_input_indices {
        if idx >= witness_count {
            return Err(HostHashError::GroupIndexOutOfRange {
                index: idx,
                witness_count,
            });
        }
    }

    // ── 1. tx_hash (32 bytes) ────────────────────────────────────────────
    writer.write_all(tx.hash().as_slice())?;

    // ── 2. Input cells: CellOutput bytes + length-prefixed cell_data ─────
    //
    // On-chain loads `load_cell` and `load_cell_data` for each `Source::Input`.
    // Host equivalent: iterate the caller-supplied resolved inputs in the
    // same order tx.inputs() returns them. `CellOutput::as_slice()` returns
    // the molecule-packed bytes, matching what `load_cell` delivers.
    for (cell_output, cell_data) in resolved_inputs {
        writer.write_all(cell_output.as_slice())?;
        write_length(writer, cell_data.len())?;
        writer.write_all(cell_data)?;
    }

    // ── 3. First group-input witness, SPLIT ─────────────────────────────
    //
    // The on-chain version extracts `input_type` and `output_type` slice-form
    // (molecule BytesOpt bytes including any header) and writes each with a
    // 4-byte LE length prefix. The `lock` field is deliberately excluded —
    // that's what we're signing.
    let first_group_idx = group_input_indices[0];
    let first_witness_bytes: Bytes = tx.witnesses().get(first_group_idx).unwrap().unpack();
    let first_witness = WitnessArgsReader::from_slice(&first_witness_bytes)
        .map_err(|_| HostHashError::WitnessArgsParse)?;

    let input_type_slice = first_witness.input_type().as_slice();
    write_length(writer, input_type_slice.len())?;
    writer.write_all(input_type_slice)?;

    let output_type_slice = first_witness.output_type().as_slice();
    write_length(writer, output_type_slice.len())?;
    writer.write_all(output_type_slice)?;

    // ── 4. Rest of the group-input witnesses (skip the first one) ───────
    //
    // On-chain: `QueryIter::new(..., Source::GroupInput).skip(1)`. Each
    // witness is hashed as: `u32_le(full_length) || full_bytes`.
    for &idx in group_input_indices.iter().skip(1) {
        let wit_bytes: Bytes = tx.witnesses().get(idx).unwrap().unpack();
        write_length(writer, wit_bytes.len())?;
        writer.write_all(&wit_bytes)?;
    }

    // ── 5. Witnesses with no matching input cell ────────────────────────
    //
    // On-chain: iterate Source::Input witnesses, skip the first `input_count`
    // (those correspond to real inputs), hash the rest. These are "extra"
    // witnesses at tx.witnesses()[input_count..].
    for i in input_count..witness_count {
        let wit_bytes: Bytes = tx.witnesses().get(i).unwrap().unpack();
        write_length(writer, wit_bytes.len())?;
        writer.write_all(&wit_bytes)?;
    }

    writer.flush()?;
    Ok(())
}

/// Write a 4-byte little-endian length prefix. Matches the on-chain
/// `write_length` helper.
#[inline]
fn write_length<W: Write>(writer: &mut W, length: usize) -> Result<(), HostHashError> {
    let length: u32 = length
        .try_into()
        .expect("CighashAll segment length exceeds u32");
    writer.write_all(&length.to_le_bytes())?;
    Ok(())
}
