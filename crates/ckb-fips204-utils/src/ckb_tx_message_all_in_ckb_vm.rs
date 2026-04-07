//! Streamed CighashAll digest for on-chain ML-DSA verification.
//!
//! **Copied verbatim** from `ckb-fips205-utils::ckb_tx_message_all_in_ckb_vm`
//! (originally from `xxuejie/ckb-tx-message-all-test-vector-utils` commit
//! `07495da75d4c048cbf8e08e630cbb27b8d3b5702`). The algorithm is
//! signature-scheme-agnostic — the only local adaptation is the error type.
//!
//! # Why streamed
//!
//! CKB-VM instances have only 4 MB total memory, shared by code and data.
//! A single witness can be as large as a block (~600 KB), so loading any
//! piece of transaction data fully into memory is a non-starter. Every
//! input cell, cell data, and non-group-input witness is loaded in
//! 32 KB batches and hashed incrementally via `load_and_hash`.
//!
//! The exception is the **first witness of the current script group**:
//! we must validate its `WitnessArgs` structure before extracting the
//! lock field, which requires a single contiguous buffer. The helper
//! `generate_ckb_tx_message_all` loads it once via `load_witness` and
//! then delegates to `generate_ckb_tx_message_all_with_witness` for the
//! streaming pass over everything else.
//!
//! # Hashing into a personalised blake2b
//!
//! The caller provides a `&mut W: io::Write` writer. In practice this
//! is `crate::Hasher::message_hasher()`, which is a blake2b personalised
//! with `b"ckb-mldsa-msg"` and also implements `io::Write` (update on
//! write, no-op on flush).

use ckb_gen_types::{packed::WitnessArgsReader, prelude::*};
use ckb_rust_std::io;
use ckb_std::{
    ckb_constants::Source,
    error::SysError,
    high_level::{self, QueryIter},
    syscalls,
};
use molecule::error::VerificationError;

#[derive(Debug)]
#[allow(dead_code)]
pub enum CkbTxMessageAllError {
    Witness(VerificationError),
    Syscall(SysError),
    Io(io::Error),
}

impl From<VerificationError> for CkbTxMessageAllError {
    fn from(e: VerificationError) -> Self {
        CkbTxMessageAllError::Witness(e)
    }
}

impl From<SysError> for CkbTxMessageAllError {
    fn from(e: SysError) -> Self {
        CkbTxMessageAllError::Syscall(e)
    }
}

impl From<io::Error> for CkbTxMessageAllError {
    fn from(e: io::Error) -> Self {
        CkbTxMessageAllError::Io(e)
    }
}

/// Generate the CighashAll message for the current script-group's first witness.
/// Loads the first witness of `GroupInput` as a contiguous buffer (required to
/// validate the `WitnessArgs` structure) then streams the rest.
pub fn generate_ckb_tx_message_all<W: io::Write>(
    writer: &mut W,
) -> Result<(), CkbTxMessageAllError> {
    let first_witness_data = high_level::load_witness(0, Source::GroupInput)?;
    generate_ckb_tx_message_all_with_witness(writer, &first_witness_data)
}

/// Streaming variant that takes the already-loaded first witness as a slice.
/// Useful for host-side tests and for callers that load the witness themselves.
pub fn generate_ckb_tx_message_all_with_witness<W: io::Write>(
    writer: &mut W,
    first_witness_data: &[u8],
) -> Result<(), CkbTxMessageAllError> {
    // Validates that the first witness is of WitnessArgs structure
    let first_witness = WitnessArgsReader::from_slice(first_witness_data)?;

    // Hash tx hash
    writer.write_all(&high_level::load_tx_hash()?)?;

    // Hash contents of all input cells
    let cell_output_iter = QueryIter::new(
        |index, source| load_initial(syscalls::load_cell, index, source),
        Source::Input,
    );
    let cell_data_iter = QueryIter::new(
        |index, source| load_initial(syscalls::load_cell_data, index, source),
        Source::Input,
    );
    let mut input_cell_count = 0;
    for (initial_cell_output, initial_cell_data) in cell_output_iter.zip(cell_data_iter) {
        input_cell_count += 1;

        load_and_hash(initial_cell_output, syscalls::load_cell, writer)?;

        write_length(initial_cell_data.full_length, writer)?;
        load_and_hash(initial_cell_data, syscalls::load_cell_data, writer)?;
    }

    // Hash the first witness of current script group
    write_length(first_witness.input_type().as_slice().len(), writer)?;
    writer.write_all(first_witness.input_type().as_slice())?;
    write_length(first_witness.output_type().as_slice().len(), writer)?;
    writer.write_all(first_witness.output_type().as_slice())?;

    // Hash the remaining witnesses in current script group
    for initial_witness in QueryIter::new(
        |index, source| load_initial(syscalls::load_witness, index, source),
        Source::GroupInput,
    )
    .skip(1)
    {
        write_length(initial_witness.full_length, writer)?;
        load_and_hash(initial_witness, syscalls::load_witness, writer)?;
    }

    // Hash witnesses which do not have input cells of matching indices
    for initial_witness in QueryIter::new(
        |index, source| load_initial(syscalls::load_witness, index, source),
        Source::Input,
    )
    .skip(input_cell_count)
    {
        write_length(initial_witness.full_length, writer)?;
        load_and_hash(initial_witness, syscalls::load_witness, writer)?;
    }

    writer.flush()?;
    Ok(())
}

const LOAD_BATCH_LENGTH: usize = 32 * 1024;

struct InitialLoadData {
    index: usize,
    source: Source,
    full_length: usize,
    buffer: [u8; LOAD_BATCH_LENGTH],
}

fn load_initial<F>(load_fn: F, index: usize, source: Source) -> Result<InitialLoadData, SysError>
where
    F: Fn(&mut [u8], usize, usize, Source) -> Result<usize, SysError>,
{
    let mut buffer = [0u8; LOAD_BATCH_LENGTH];
    let full_length = match load_fn(&mut buffer, 0, index, source) {
        Ok(actual_length) => actual_length,
        Err(SysError::LengthNotEnough(actual_length)) => actual_length,
        Err(e) => return Err(e),
    };
    Ok(InitialLoadData {
        index,
        source,
        full_length,
        buffer,
    })
}

fn load_and_hash<W, F>(
    initial: InitialLoadData,
    load_fn: F,
    writer: &mut W,
) -> Result<(), CkbTxMessageAllError>
where
    W: io::Write,
    F: Fn(&mut [u8], usize, usize, Source) -> Result<usize, SysError>,
{
    let InitialLoadData {
        full_length,
        index,
        source,
        mut buffer,
    } = initial;
    let mut loaded = if full_length > LOAD_BATCH_LENGTH {
        LOAD_BATCH_LENGTH
    } else {
        full_length
    };
    writer.write_all(&buffer[0..loaded])?;

    while loaded < full_length {
        match load_fn(&mut buffer, loaded, index, source) {
            Ok(current_loaded) => {
                assert!(loaded.checked_add(current_loaded).expect("overflow") == full_length);
                writer.write_all(&buffer[0..current_loaded])?;
                loaded += current_loaded;
            }
            Err(SysError::LengthNotEnough(_)) => {
                assert!(loaded.checked_add(LOAD_BATCH_LENGTH).expect("overflow") < full_length);
                writer.write_all(&buffer)?;
                loaded += LOAD_BATCH_LENGTH;
            }
            Err(e) => return Err(e.into()),
        }
    }

    Ok(())
}

#[inline]
fn write_length<W>(length: usize, writer: &mut W) -> Result<(), CkbTxMessageAllError>
where
    W: io::Write,
{
    let length: u32 = length.try_into().expect("convert to u32");
    writer.write_all(&length.to_le_bytes())?;
    Ok(())
}
