//! The DON state an execution block produces, derived as the synchronizer
//! derives it, so that a zkVM can link the block's hash to the state's root.

pub mod constants;
pub mod payload;
pub mod shrunk;
pub mod step;
pub mod witness;

use std::collections::HashSet;

use alloy_primitives::{Address, B256};
use plonky2::field::types::{Field, PrimeField64};
use pod2::middleware::{
    EMPTY_HASH, F, Hash, StrKey, Value,
    containers::{Array, ContainerKind, Dictionary, Set},
    db,
};
use serde::{Deserialize, Serialize};

use crate::{BlobsError, BlockMetadata, blobs_sent_to};
use payload::{DonPayload, PayloadParser};
use witness::declare_kind;

/// How many blocks old a state may be for a transaction to be grounded on it.
pub const MAX_STATE_ROOT_AGE_BLOCKS: i64 = 50400;

/// The DON state after one execution block, with what deriving the next one
/// needs beyond the state's root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainState {
    /// The execution block's own hash. The state header holds it reduced into
    /// field elements, which can collide, so blocks chain on this one.
    pub block_hash: B256,
    pub block_number: u64,
    pub block_timestamp: u64,
    /// Hash of this state's header.
    pub state_root: Hash,
    pub created_root: Hash,
    pub nullifiers_root: Hash,
    /// The history the header commits to: every earlier state's root.
    pub prior_state_history_root: Hash,
    /// The history including this state's root.
    pub state_history_root: Hash,
    /// Every created commitment, keyed by itself: the created array is keyed
    /// by position, which cannot answer whether a commitment exists.
    pub created_by_value_root: Hash,
    /// Each state root's block number, keyed by the root, for grounding.
    pub state_blocks_root: Hash,
    pub created_count: u64,
    pub nullifier_count: u64,
    pub state_root_count: u64,
}

/// The execution block fields a state is derived at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionBlock {
    pub number: u64,
    pub timestamp: u64,
    pub hash: B256,
    pub parent_hash: B256,
}

/// Why a well-formed payload was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rejection {
    UnknownGroundingState,
    GroundingStateTooOld { age: i64 },
    CreatedTwiceInPayload,
    AlreadyCreated,
    NullifiedTwiceInPayload,
    AlreadyNullified,
}

/// What became of one DON blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobOutcome {
    Applied,
    /// Not a well-formed payload with a valid proof.
    Unparsed,
    Rejected(Rejection),
}

#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
    #[error("block {block} does not follow block {previous}")]
    NotAChild { block: B256, previous: B256 },
    #[error(transparent)]
    Blobs(#[from] BlobsError),
    #[error("state tree: {0}")]
    Tree(String),
}

fn tree_error(error: impl std::fmt::Display) -> DeriveError {
    DeriveError::Tree(error.to_string())
}

/// The execution block hash as the state header holds it: four little-endian
/// limbs, each reduced into the field.
pub fn block_hash_field(block_hash: B256) -> Hash {
    Hash(std::array::from_fn(|limb| {
        F::from_noncanonical_u64(u64::from_le_bytes(
            block_hash[limb * 8..limb * 8 + 8]
                .try_into()
                .expect("eight bytes"),
        ))
    }))
}

/// Hash of the state header with these fields.
pub fn state_header_hash(
    block: &ExecutionBlock,
    created_root: Hash,
    nullifiers_root: Hash,
    prior_state_history_root: Hash,
) -> Hash {
    Array::new(vec![
        Value::from(block.number as i64),
        Value::from(block.timestamp as i64),
        Value::from(block_hash_field(block.hash)),
        Value::from(created_root),
        Value::from(nullifiers_root),
        Value::from(prior_state_history_root),
    ])
    .commitment()
}

fn state_key(state_root: Hash) -> StrKey {
    let limbs = state_root.0.map(|limb| limb.to_canonical_u64());
    StrKey::new(format!(
        "{:016x}{:016x}{:016x}{:016x}",
        limbs[0], limbs[1], limbs[2], limbs[3]
    ))
}

fn kind(set: fn(&mut ContainerKind) -> &mut ContainerKind) -> ContainerKind {
    *set(&mut ContainerKind::default())
}

struct Trees {
    created: Array,
    created_by_value: Set,
    nullifiers: Set,
    state_history: Array,
    state_blocks: Dictionary,
}

impl Trees {
    fn open(state: &ChainState, database: &dyn db::DB) -> Result<Self, DeriveError> {
        let array = kind(ContainerKind::set_array);
        let set = kind(ContainerKind::set_set);
        let dictionary = kind(ContainerKind::set_dictionary);
        for (root, kind) in [
            (state.created_root, array),
            (state.created_by_value_root, set),
            (state.nullifiers_root, set),
            (state.state_history_root, array),
            (state.state_blocks_root, dictionary),
        ] {
            declare_kind(database, root, kind).map_err(tree_error)?;
        }
        Ok(Self {
            created: Array::from_db(state.created_root, database.clone_box())
                .map_err(tree_error)?,
            created_by_value: Set::from_db(state.created_by_value_root, database.clone_box())
                .map_err(tree_error)?,
            nullifiers: Set::from_db(state.nullifiers_root, database.clone_box())
                .map_err(tree_error)?,
            state_history: Array::from_db(state.state_history_root, database.clone_box())
                .map_err(tree_error)?,
            state_blocks: Dictionary::from_db(state.state_blocks_root, database.clone_box())
                .map_err(tree_error)?,
        })
    }
}

/// The state before the first block: empty trees, no history.
fn genesis_base() -> ChainState {
    ChainState {
        block_hash: B256::ZERO,
        block_number: 0,
        block_timestamp: 0,
        state_root: EMPTY_HASH,
        created_root: EMPTY_HASH,
        nullifiers_root: EMPTY_HASH,
        prior_state_history_root: EMPTY_HASH,
        state_history_root: EMPTY_HASH,
        created_by_value_root: EMPTY_HASH,
        state_blocks_root: EMPTY_HASH,
        created_count: 0,
        nullifier_count: 0,
        state_root_count: 0,
    }
}

struct Counts {
    created: u64,
    nullifiers: u64,
}

/// Checks a payload against the state so far and, if nothing rejects it,
/// applies it. A rejected payload leaves the trees untouched.
fn apply_payload(
    trees: &mut Trees,
    counts: &mut Counts,
    block_number: u64,
    payload: &DonPayload,
) -> Result<Option<Rejection>, DeriveError> {
    let grounding = trees
        .state_blocks
        .get(&state_key(payload.state_root))
        .map_err(tree_error)?;
    let Some(grounding_block) = grounding.as_ref().and_then(Value::as_int) else {
        return Ok(Some(Rejection::UnknownGroundingState));
    };
    let age = block_number as i64 - grounding_block;
    if age > MAX_STATE_ROOT_AGE_BLOCKS {
        return Ok(Some(Rejection::GroundingStateTooOld { age }));
    }

    let mut created_in_payload = HashSet::with_capacity(payload.created.len());
    for commitment in &payload.created {
        if !created_in_payload.insert(*commitment) {
            return Ok(Some(Rejection::CreatedTwiceInPayload));
        }
        if trees
            .created_by_value
            .contains(&Value::from(*commitment))
            .map_err(tree_error)?
        {
            return Ok(Some(Rejection::AlreadyCreated));
        }
    }
    let mut nullified_in_payload = HashSet::with_capacity(payload.nullifiers.len());
    for nullifier in &payload.nullifiers {
        if !nullified_in_payload.insert(*nullifier) {
            return Ok(Some(Rejection::NullifiedTwiceInPayload));
        }
        if trees
            .nullifiers
            .contains(&Value::from(*nullifier))
            .map_err(tree_error)?
        {
            return Ok(Some(Rejection::AlreadyNullified));
        }
    }

    for commitment in &payload.created {
        trees
            .created
            .insert(counts.created as usize, Value::from(*commitment))
            .map_err(tree_error)?;
        trees
            .created_by_value
            .insert(&Value::from(*commitment))
            .map_err(tree_error)?;
        counts.created += 1;
    }
    for nullifier in &payload.nullifiers {
        trees
            .nullifiers
            .insert(&Value::from(*nullifier))
            .map_err(tree_error)?;
        counts.nullifiers += 1;
    }
    Ok(None)
}

/// Derives the state at `block` from `previous` (`None` for the first block)
/// by applying the block's DON payloads in order. `payloads` holds `None` for
/// a blob that did not parse.
pub fn apply_block(
    previous: Option<&ChainState>,
    block: &ExecutionBlock,
    payloads: impl IntoIterator<Item = Option<DonPayload>>,
    database: &dyn db::DB,
) -> Result<(ChainState, Vec<BlobOutcome>), DeriveError> {
    let base = match previous {
        Some(previous) if previous.block_hash != block.parent_hash => {
            return Err(DeriveError::NotAChild {
                block: block.hash,
                previous: previous.block_hash,
            });
        }
        Some(previous) => *previous,
        None => genesis_base(),
    };
    let mut trees = Trees::open(&base, database)?;
    let mut counts = Counts {
        created: base.created_count,
        nullifiers: base.nullifier_count,
    };

    let mut outcomes = Vec::new();
    for payload in payloads {
        outcomes.push(match payload {
            None => BlobOutcome::Unparsed,
            Some(payload) => {
                match apply_payload(&mut trees, &mut counts, block.number, &payload)? {
                    None => BlobOutcome::Applied,
                    Some(rejection) => BlobOutcome::Rejected(rejection),
                }
            }
        });
    }

    let created_root = trees.created.commitment();
    let nullifiers_root = trees.nullifiers.commitment();
    let prior_state_history_root = base.state_history_root;
    let state_root = state_header_hash(
        block,
        created_root,
        nullifiers_root,
        prior_state_history_root,
    );
    trees
        .state_history
        .insert(base.state_root_count as usize, Value::from(state_root))
        .map_err(tree_error)?;
    trees
        .state_blocks
        .insert(&state_key(state_root), &Value::from(block.number as i64))
        .map_err(tree_error)?;

    let state = ChainState {
        block_hash: block.hash,
        block_number: block.number,
        block_timestamp: block.timestamp,
        state_root,
        created_root,
        nullifiers_root,
        prior_state_history_root,
        state_history_root: trees.state_history.commitment(),
        created_by_value_root: trees.created_by_value.commitment(),
        state_blocks_root: trees.state_blocks.commitment(),
        created_count: counts.created,
        nullifier_count: counts.nullifiers,
        state_root_count: base.state_root_count + 1,
    };
    Ok((state, outcomes))
}

/// Derives the state at the block `metadata` describes: computes the block's
/// hash, takes the blobs of its transactions to `destination` (checked
/// against their versioned hashes), parses each with `parser`, and applies
/// them to `previous`.
pub fn derive_block_state(
    previous: Option<&ChainState>,
    metadata: &BlockMetadata,
    destination: Address,
    parser: &dyn PayloadParser,
    database: &dyn db::DB,
) -> Result<(ChainState, Vec<BlobOutcome>), DeriveError> {
    let block_blobs = blobs_sent_to(metadata, destination)?;
    let block = ExecutionBlock {
        number: metadata.block_number,
        timestamp: metadata.timestamp,
        hash: block_blobs.block_hash,
        parent_hash: metadata.parent_hash,
    };
    let payloads = metadata.blobs.iter().map(|blob| parser.parse(&blob.blob));
    apply_block(previous, &block, payloads, database)
}
