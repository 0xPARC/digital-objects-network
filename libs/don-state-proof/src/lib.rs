//! Proofs that an execution payload is canonical as of a Gloas beacon block,
//! and that the payload holds a given list of transactions.

pub mod beacon;
pub mod execution;
mod json;
pub mod proof;
pub mod ssz;

pub use proof::{CanonicalPayloadProof, ProofError, TransactionsProof, VerifiedExecutionHeader};
