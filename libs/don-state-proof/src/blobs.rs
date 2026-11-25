//! The blobs an execution block sends to an address, together with the
//! block hash that commits to them.

use alloy_primitives::{Address, B256, Bytes, FixedBytes, keccak256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::execution::{BlockMetadata, DecodeError, TxDestination, ordered_trie_root, tx_summary};
use crate::kzg::{KzgError, verify_blob_kzg_proof};

const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

pub type KzgCommitment = FixedBytes<48>;
pub type KzgProof = FixedBytes<48>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BlobsError {
    #[error("transaction {index}: {source}")]
    Transaction { index: usize, source: DecodeError },
    #[error("transactions to the destination carry {expected} blobs, but {provided} were given")]
    BlobCountMismatch { expected: usize, provided: usize },
    #[error("blob {index} has versioned hash {computed}, but its transaction names {expected}")]
    WrongVersionedHash {
        index: usize,
        expected: B256,
        computed: B256,
    },
    #[error("blob {index} does not match its KZG commitment")]
    InvalidBlobProof { index: usize },
    #[error("blob {index}: {source}")]
    Kzg { index: usize, source: KzgError },
}

/// A blob with its KZG commitment and the blob proof that binds the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobWithProof {
    pub blob: Bytes,
    pub commitment: KzgCommitment,
    pub proof: KzgProof,
}

impl BlobWithProof {
    /// Computes the commitment and blob proof of `blob`, which costs far more
    /// than checking them.
    #[cfg(feature = "prover")]
    pub fn new(blob: Bytes) -> Result<Self, c_kzg::Error> {
        let settings = c_kzg::ethereum_kzg_settings(0);
        let kzg_blob = c_kzg::Blob::from_bytes(&blob)?;
        let commitment = settings.blob_to_kzg_commitment(&kzg_blob)?.to_bytes();
        let proof = settings
            .compute_blob_kzg_proof(&kzg_blob, &commitment)?
            .to_bytes();
        Ok(Self {
            blob,
            commitment: KzgCommitment::from(*commitment),
            proof: KzgProof::from(*proof),
        })
    }

    pub fn versioned_hash(&self) -> B256 {
        let mut hash: [u8; 32] = Sha256::digest(self.commitment).into();
        hash[0] = VERSIONED_HASH_VERSION_KZG;
        B256::from(hash)
    }

    fn verify(&self, index: usize) -> Result<(), BlobsError> {
        let matches = verify_blob_kzg_proof(&self.blob, &self.commitment.0, &self.proof.0)
            .map_err(|source| BlobsError::Kzg { index, source })?;
        if !matches {
            return Err(BlobsError::InvalidBlobProof { index });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockBlobs {
    /// Hash of the block whose transactions were scanned.
    pub block_hash: B256,
    /// Versioned hashes of the blobs carried by transactions to the
    /// destination, in block order. The block's blobs match them one to one.
    pub blob_versioned_hashes: Vec<B256>,
}

/// Computes the hash of `block` from its metadata and a transactions trie
/// rebuilt from its transactions, collects the versioned hashes of every
/// transaction that calls `destination`, and checks that the block's blobs
/// are the blobs behind those hashes.
pub fn blobs_sent_to(
    block: &BlockMetadata,
    destination: Address,
) -> Result<BlockBlobs, BlobsError> {
    let transactions_root = ordered_trie_root(&block.transactions);
    let block_hash = keccak256(block.header_rlp(transactions_root));

    let mut blob_versioned_hashes = Vec::new();
    for (index, transaction) in block.transactions.iter().enumerate() {
        let summary =
            tx_summary(transaction).map_err(|source| BlobsError::Transaction { index, source })?;
        if summary.destination == TxDestination::Call(destination) {
            blob_versioned_hashes.extend(summary.blob_versioned_hashes);
        }
    }

    if block.blobs.len() != blob_versioned_hashes.len() {
        return Err(BlobsError::BlobCountMismatch {
            expected: blob_versioned_hashes.len(),
            provided: block.blobs.len(),
        });
    }
    for (index, (blob, expected)) in block.blobs.iter().zip(&blob_versioned_hashes).enumerate() {
        let computed = blob.versioned_hash();
        if computed != *expected {
            return Err(BlobsError::WrongVersionedHash {
                index,
                expected: *expected,
                computed,
            });
        }
        blob.verify(index)?;
    }

    Ok(BlockBlobs {
        block_hash,
        blob_versioned_hashes,
    })
}
