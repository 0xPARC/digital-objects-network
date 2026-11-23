//! Proofs that an execution payload is canonical as of a Gloas beacon block,
//! and of the destinations and blob versioned hashes of its transactions.
//!
//! A Gloas beacon block's bid names two execution block hashes: the payload
//! the block proposes, which may yet be withheld, and the parent execution
//! block it builds on. The state transition only accepts a bid whose parent
//! hash is the latest payload the chain has applied, so that parent is the
//! execution head of the beacon block's chain. The proof therefore goes
//! beacon block root -> bid parent block hash (SSZ branch) -> execution
//! header (keccak preimage) -> transactions root (trie). Nothing on chain
//! commits to a payload's SSZ root, so the header is the only way in.

use alloy_primitives::{B256, Bytes, keccak256};
use serde::{Deserialize, Serialize};

use crate::beacon::{BeaconBlock, BeaconBlockBody, ExecutionPayloadBid, SignedExecutionPayloadBid};
use crate::execution::{
    DecodeError, ExecutionPayload, ExecutionPayloadEnvelope, TxSummary, header_transactions_root,
    ordered_trie_root, tx_summary,
};
use crate::ssz::{
    concat_gindices, container_field_gindex, merkle_branch, progressive_container_field_branch,
    progressive_container_field_gindex, verify_branch,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("payload hashes to {computed}, but the bid builds on {parent}")]
    NotBuiltUpon { computed: B256, parent: B256 },
    #[error("bid parent block hash is not in beacon block {0}")]
    NotInBeaconBlock(B256),
    #[error("transactions hash to {computed}, but the header commits to {committed}")]
    TransactionsRootMismatch { computed: B256, committed: B256 },
    #[error("transaction {index}: {source}")]
    Transaction { index: usize, source: DecodeError },
    #[error("execution header: {0}")]
    Header(DecodeError),
}

/// Generalized index of the bid's parent block hash below the beacon block
/// root.
pub fn bid_parent_block_hash_gindex() -> u64 {
    concat_gindices(&[
        container_field_gindex(5, BeaconBlock::BODY_FIELD_INDEX),
        progressive_container_field_gindex(
            BeaconBlockBody::SIGNED_EXECUTION_PAYLOAD_BID_FIELD_INDEX,
        ),
        container_field_gindex(2, SignedExecutionPayloadBid::MESSAGE_FIELD_INDEX),
        progressive_container_field_gindex(ExecutionPayloadBid::PARENT_BLOCK_HASH_FIELD_INDEX),
    ])
}

/// Proves that an execution payload, identified by its execution block
/// header, is the execution head a beacon block builds on, and so is
/// canonical wherever that beacon block is.
///
/// The payload need not come from the beacon block's parent: when the
/// payloads of the slots in between were withheld, the bid builds on the
/// last one the chain applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPayloadProof {
    /// RLP-encoded execution block header.
    pub execution_header: Bytes,
    /// Siblings from the bid's parent block hash up to the beacon block root.
    pub branch: Vec<B256>,
}

/// What a verified [`CanonicalPayloadProof`] establishes about the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedExecutionHeader {
    pub block_hash: B256,
    pub transactions_root: B256,
}

impl CanonicalPayloadProof {
    /// `block` is the beacon block that builds on `envelope`'s payload, not
    /// the one whose bid proposed it.
    pub fn new(
        block: &BeaconBlock,
        envelope: &ExecutionPayloadEnvelope,
    ) -> Result<Self, ProofError> {
        let execution_header = envelope.execution_header_rlp();
        let signed_bid = &block.body.signed_execution_payload_bid;
        let computed = keccak256(&execution_header);
        if computed != signed_bid.message.parent_block_hash {
            return Err(ProofError::NotBuiltUpon {
                computed,
                parent: signed_bid.message.parent_block_hash,
            });
        }

        let mut branch = progressive_container_field_branch(
            &signed_bid.message.field_roots(),
            ExecutionPayloadBid::PARENT_BLOCK_HASH_FIELD_INDEX,
        );
        branch.extend(merkle_branch(
            &signed_bid.field_roots(),
            2,
            SignedExecutionPayloadBid::MESSAGE_FIELD_INDEX,
        ));
        branch.extend(progressive_container_field_branch(
            &block.body.field_roots(),
            BeaconBlockBody::SIGNED_EXECUTION_PAYLOAD_BID_FIELD_INDEX,
        ));
        branch.extend(merkle_branch(
            &block.field_roots(),
            8,
            BeaconBlock::BODY_FIELD_INDEX,
        ));
        Ok(Self {
            execution_header,
            branch,
        })
    }

    /// Checks the payload against the root of the beacon block that builds
    /// on it. The payload is only as canonical as that block.
    pub fn verify(&self, beacon_block_root: B256) -> Result<VerifiedExecutionHeader, ProofError> {
        let block_hash = keccak256(&self.execution_header);
        if !verify_branch(
            block_hash,
            &self.branch,
            bid_parent_block_hash_gindex(),
            beacon_block_root,
        ) {
            return Err(ProofError::NotInBeaconBlock(beacon_block_root));
        }
        let transactions_root =
            header_transactions_root(&self.execution_header).map_err(ProofError::Header)?;
        Ok(VerifiedExecutionHeader {
            block_hash,
            transactions_root,
        })
    }
}

/// Proves the complete, ordered list of a payload's transactions, from
/// which their destinations and blob versioned hashes are read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionsProof {
    /// EIP-2718 encoded transactions, in block order.
    pub transactions: Vec<Bytes>,
}

impl TransactionsProof {
    pub fn new(payload: &ExecutionPayload) -> Self {
        Self {
            transactions: payload.transactions.clone(),
        }
    }

    /// Summaries of every transaction under `transactions_root`, in block
    /// order.
    pub fn verify(&self, transactions_root: B256) -> Result<Vec<TxSummary>, ProofError> {
        let computed = ordered_trie_root(&self.transactions);
        if computed != transactions_root {
            return Err(ProofError::TransactionsRootMismatch {
                computed,
                committed: transactions_root,
            });
        }
        self.transactions
            .iter()
            .enumerate()
            .map(|(index, transaction)| {
                tx_summary(transaction).map_err(|source| ProofError::Transaction { index, source })
            })
            .collect()
    }
}
