//! Runs one DON state step in the RISC Zero executor for the Sepolia block in
//! don-state-proof's test fixtures, checks the guest's journal against the
//! same step run natively, and reports what the step costs.

use std::time::Instant;

use alloy_primitives::{Address, Bytes, address};
use anyhow::{Context, Result};
use don_state_methods::DON_STATE_GUEST_ELF;
use don_state_proof::{
    BlobWithProof, BlockMetadata,
    execution::SignedExecutionPayloadEnvelope,
    state::{
        ChainState, derive_block_state,
        payload::ProofPayloadParser,
        step::{StepInput, StepOutput},
        witness::RecordingDb,
    },
};
use pod2::middleware::db::mem::MemDB;
use risc0_zkvm::{ExecutorEnv, default_executor};
use serde::Deserialize;

const ENVELOPE_JSON: &str = include_str!("../../../tests/fixtures/sepolia-11620960-envelope.json");
const BLOB: &[u8] = include_bytes!("../../../tests/fixtures/sepolia-11620960-blob-4343.bin");
const DESTINATION: Address = address!("4343434343434343434343434343434343434343");

#[derive(Deserialize)]
struct Response<T> {
    data: T,
}

/// Runs a step natively against the full trees in `database`, recording the
/// witness the guest needs.
fn native_step(
    previous: Option<ChainState>,
    block: BlockMetadata,
    database: &MemDB,
) -> Result<(StepInput, StepOutput)> {
    let recording = RecordingDb::new(Box::new(database.clone()));
    let (state, outcomes) = derive_block_state(
        previous.as_ref(),
        &block,
        DESTINATION,
        &ProofPayloadParser::new(),
        &recording,
    )?;
    let input = StepInput {
        previous,
        block,
        destination: DESTINATION,
        witness: recording.witness(),
    };
    let expected = StepOutput {
        previous,
        destination: DESTINATION,
        state,
        outcomes,
    };
    Ok((input, expected))
}

/// Proves `input` in the executor and checks the journal is `expected`.
fn guest_step(input: &StepInput, expected: &StepOutput) -> Result<()> {
    let input_bytes = bincode::serialize(input)?;
    println!(
        "step at block {}: input {} bytes ({} transactions, {} blobs, {} witness nodes, {} witness values)",
        input.block.block_number,
        input_bytes.len(),
        input.block.transactions.len(),
        input.block.blobs.len(),
        input.witness.nodes.len(),
        input.witness.values.len(),
    );
    let env = ExecutorEnv::builder().write_frame(&input_bytes).build()?;
    let started = Instant::now();
    let session = default_executor().execute(env, DON_STATE_GUEST_ELF)?;
    let output: StepOutput = bincode::deserialize(&session.journal.bytes)?;
    anyhow::ensure!(
        &output == expected,
        "the guest's journal differs from the native step"
    );
    println!(
        "  {} cycles, executed in {:?}; journal matches the native step",
        session.cycles(),
        started.elapsed()
    );
    println!("  block hash {}", output.state.block_hash);
    println!("  state root {:?}", output.state.state_root.0);
    println!("  blob outcomes {:?}", output.outcomes);
    Ok(())
}

fn main() -> Result<()> {
    let envelope = serde_json::from_str::<Response<SignedExecutionPayloadEnvelope>>(ENVELOPE_JSON)?
        .data
        .message;
    let blob = BlobWithProof::new(Bytes::from_static(BLOB)).context("blob commitment")?;
    let first_block = BlockMetadata::from_envelope(&envelope, vec![blob]);

    // A made-up child with no transactions, so the second step reads the
    // first state's trees through its witness.
    let mut child = first_block.clone();
    child.parent_hash = envelope.payload.block_hash;
    child.block_number += 1;
    child.timestamp += 12;
    child.transactions.clear();
    child.blobs.clear();

    let database = MemDB::new();
    let (first_input, first_output) = native_step(None, first_block, &database)?;
    guest_step(&first_input, &first_output)?;
    let (child_input, child_output) = native_step(Some(first_output.state), child, &database)?;
    anyhow::ensure!(child_input.previous == Some(first_output.state));
    guest_step(&child_input, &child_output)?;
    Ok(())
}
