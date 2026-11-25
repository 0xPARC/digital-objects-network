//! One zkVM step: the DON state at one execution block, derived from the
//! previous state and the block's witness.

use alloy_primitives::Address;
use serde::{Deserialize, Serialize};

use super::{
    BlobOutcome, ChainState, DeriveError, derive_block_state, payload::ProofPayloadParser,
    witness::BlockWitness,
};
use crate::BlockMetadata;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepInput {
    /// `None` for the first block the chain of states starts at.
    pub previous: Option<ChainState>,
    pub block: BlockMetadata,
    /// The address DON transactions are sent to.
    pub destination: Address,
    pub witness: BlockWitness,
}

/// What a step proves: `state` follows from `previous` at the block whose hash
/// `state` holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepOutput {
    pub previous: Option<ChainState>,
    pub destination: Address,
    pub state: ChainState,
    pub outcomes: Vec<BlobOutcome>,
}

#[derive(Debug, thiserror::Error)]
pub enum StepError {
    #[error("witness: {0}")]
    Witness(anyhow::Error),
    #[error(transparent)]
    Derive(#[from] DeriveError),
}

pub fn run_step(input: StepInput) -> Result<StepOutput, StepError> {
    let database = input.witness.into_db().map_err(StepError::Witness)?;
    let (state, outcomes) = derive_block_state(
        input.previous.as_ref(),
        &input.block,
        input.destination,
        &ProofPayloadParser::new(),
        &database,
    )?;
    Ok(StepOutput {
        previous: input.previous,
        destination: input.destination,
        state,
        outcomes,
    })
}
