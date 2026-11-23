//! Gloas beacon block types, deserialized from the Beacon API JSON encoding,
//! with their SSZ hash tree roots (mainnet preset).

use alloy_primitives::{Address, B256, Bytes, FixedBytes};
use serde::{Deserialize, Serialize};

use crate::json::{quoted_u64, quoted_u64_vec};
use crate::ssz::{
    self, bitvector_root, bool_chunk, byte_vector_root, container_root, progressive_bitlist_root,
    progressive_container_root, progressive_list_root, progressive_u64_list_root, uint_chunk,
};

pub type BlsPubkey = FixedBytes<48>;
pub type BlsSignature = FixedBytes<96>;
pub type KzgCommitment = FixedBytes<48>;

const DEPOSIT_PROOF_LENGTH: usize = 33;
const MAX_COMMITTEES_PER_SLOT: usize = 64;
const SYNC_COMMITTEE_SIZE: usize = 512;
const PTC_SIZE: usize = 512;

pub trait HashTreeRoot {
    fn hash_tree_root(&self) -> B256;
}

impl HashTreeRoot for Address {
    fn hash_tree_root(&self) -> B256 {
        byte_vector_root(self.as_slice())
    }
}

impl<const N: usize> HashTreeRoot for FixedBytes<N> {
    fn hash_tree_root(&self) -> B256 {
        byte_vector_root(self.as_slice())
    }
}

fn list_root<T: HashTreeRoot>(elements: &[T]) -> B256 {
    let roots: Vec<B256> = elements.iter().map(HashTreeRoot::hash_tree_root).collect();
    progressive_list_root(&roots)
}

/// A progressive bitlist in its serialized form: the bits followed by one
/// set bit marking the length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Bytes", into = "Bytes")]
pub struct ProgressiveBitlist(Bytes);

impl TryFrom<Bytes> for ProgressiveBitlist {
    type Error = ssz::BitlistError;

    fn try_from(serialized: Bytes) -> Result<Self, Self::Error> {
        progressive_bitlist_root(&serialized)?;
        Ok(Self(serialized))
    }
}

impl From<ProgressiveBitlist> for Bytes {
    fn from(bitlist: ProgressiveBitlist) -> Self {
        bitlist.0
    }
}

impl HashTreeRoot for ProgressiveBitlist {
    fn hash_tree_root(&self) -> B256 {
        progressive_bitlist_root(&self.0).expect("validated on construction")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBeaconBlock {
    pub message: BeaconBlock,
    pub signature: BlsSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlock {
    #[serde(with = "quoted_u64")]
    pub slot: u64,
    #[serde(with = "quoted_u64")]
    pub proposer_index: u64,
    pub parent_root: B256,
    pub state_root: B256,
    pub body: BeaconBlockBody,
}

impl BeaconBlock {
    pub const BODY_FIELD_INDEX: usize = 4;

    pub fn field_roots(&self) -> [B256; 5] {
        [
            uint_chunk(self.slot),
            uint_chunk(self.proposer_index),
            self.parent_root,
            self.state_root,
            self.body.hash_tree_root(),
        ]
    }
}

impl HashTreeRoot for BeaconBlock {
    fn hash_tree_root(&self) -> B256 {
        container_root(&self.field_roots())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockBody {
    pub randao_reveal: BlsSignature,
    pub eth1_data: Eth1Data,
    pub graffiti: B256,
    pub proposer_slashings: Vec<ProposerSlashing>,
    pub attester_slashings: Vec<AttesterSlashing>,
    pub attestations: Vec<Attestation>,
    pub deposits: Vec<Deposit>,
    pub voluntary_exits: Vec<SignedVoluntaryExit>,
    pub sync_aggregate: SyncAggregate,
    pub bls_to_execution_changes: Vec<SignedBlsToExecutionChange>,
    pub signed_execution_payload_bid: SignedExecutionPayloadBid,
    pub payload_attestations: Vec<PayloadAttestation>,
    pub parent_execution_requests: ExecutionRequests,
}

impl BeaconBlockBody {
    pub const SIGNED_EXECUTION_PAYLOAD_BID_FIELD_INDEX: usize = 10;

    pub fn field_roots(&self) -> [B256; 13] {
        [
            self.randao_reveal.hash_tree_root(),
            self.eth1_data.hash_tree_root(),
            self.graffiti,
            list_root(&self.proposer_slashings),
            list_root(&self.attester_slashings),
            list_root(&self.attestations),
            list_root(&self.deposits),
            list_root(&self.voluntary_exits),
            self.sync_aggregate.hash_tree_root(),
            list_root(&self.bls_to_execution_changes),
            self.signed_execution_payload_bid.hash_tree_root(),
            list_root(&self.payload_attestations),
            self.parent_execution_requests.hash_tree_root(),
        ]
    }
}

impl HashTreeRoot for BeaconBlockBody {
    fn hash_tree_root(&self) -> B256 {
        progressive_container_root(&self.field_roots())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eth1Data {
    pub deposit_root: B256,
    #[serde(with = "quoted_u64")]
    pub deposit_count: u64,
    pub block_hash: B256,
}

impl HashTreeRoot for Eth1Data {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.deposit_root,
            uint_chunk(self.deposit_count),
            self.block_hash,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconBlockHeader {
    #[serde(with = "quoted_u64")]
    pub slot: u64,
    #[serde(with = "quoted_u64")]
    pub proposer_index: u64,
    pub parent_root: B256,
    pub state_root: B256,
    pub body_root: B256,
}

impl HashTreeRoot for BeaconBlockHeader {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            uint_chunk(self.slot),
            uint_chunk(self.proposer_index),
            self.parent_root,
            self.state_root,
            self.body_root,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBeaconBlockHeader {
    pub message: BeaconBlockHeader,
    pub signature: BlsSignature,
}

impl HashTreeRoot for SignedBeaconBlockHeader {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.message.hash_tree_root(),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposerSlashing {
    pub signed_header_1: SignedBeaconBlockHeader,
    pub signed_header_2: SignedBeaconBlockHeader,
}

impl HashTreeRoot for ProposerSlashing {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.signed_header_1.hash_tree_root(),
            self.signed_header_2.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    #[serde(with = "quoted_u64")]
    pub epoch: u64,
    pub root: B256,
}

impl HashTreeRoot for Checkpoint {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[uint_chunk(self.epoch), self.root])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationData {
    #[serde(with = "quoted_u64")]
    pub slot: u64,
    #[serde(with = "quoted_u64")]
    pub index: u64,
    pub beacon_block_root: B256,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

impl HashTreeRoot for AttestationData {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            uint_chunk(self.slot),
            uint_chunk(self.index),
            self.beacon_block_root,
            self.source.hash_tree_root(),
            self.target.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedAttestation {
    #[serde(with = "quoted_u64_vec")]
    pub attesting_indices: Vec<u64>,
    pub data: AttestationData,
    pub signature: BlsSignature,
}

impl HashTreeRoot for IndexedAttestation {
    fn hash_tree_root(&self) -> B256 {
        progressive_container_root(&[
            progressive_u64_list_root(&self.attesting_indices),
            self.data.hash_tree_root(),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttesterSlashing {
    pub attestation_1: IndexedAttestation,
    pub attestation_2: IndexedAttestation,
}

impl HashTreeRoot for AttesterSlashing {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.attestation_1.hash_tree_root(),
            self.attestation_2.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    pub aggregation_bits: ProgressiveBitlist,
    pub data: AttestationData,
    pub signature: BlsSignature,
    /// Bitvector of `MAX_COMMITTEES_PER_SLOT` bits.
    pub committee_bits: Bytes,
}

impl HashTreeRoot for Attestation {
    fn hash_tree_root(&self) -> B256 {
        progressive_container_root(&[
            self.aggregation_bits.hash_tree_root(),
            self.data.hash_tree_root(),
            self.signature.hash_tree_root(),
            bitvector_root(&self.committee_bits, MAX_COMMITTEES_PER_SLOT),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositData {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: B256,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
    pub signature: BlsSignature,
}

impl HashTreeRoot for DepositData {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.pubkey.hash_tree_root(),
            self.withdrawal_credentials,
            uint_chunk(self.amount),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    /// `DEPOSIT_CONTRACT_TREE_DEPTH + 1` hashes.
    pub proof: Vec<B256>,
    pub data: DepositData,
}

impl HashTreeRoot for Deposit {
    fn hash_tree_root(&self) -> B256 {
        let proof_root = ssz::merkleize(&self.proof, DEPOSIT_PROOF_LENGTH.next_power_of_two());
        container_root(&[proof_root, self.data.hash_tree_root()])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoluntaryExit {
    #[serde(with = "quoted_u64")]
    pub epoch: u64,
    #[serde(with = "quoted_u64")]
    pub validator_index: u64,
}

impl HashTreeRoot for VoluntaryExit {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[uint_chunk(self.epoch), uint_chunk(self.validator_index)])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedVoluntaryExit {
    pub message: VoluntaryExit,
    pub signature: BlsSignature,
}

impl HashTreeRoot for SignedVoluntaryExit {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.message.hash_tree_root(),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAggregate {
    /// Bitvector of `SYNC_COMMITTEE_SIZE` bits.
    pub sync_committee_bits: Bytes,
    pub sync_committee_signature: BlsSignature,
}

impl HashTreeRoot for SyncAggregate {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            bitvector_root(&self.sync_committee_bits, SYNC_COMMITTEE_SIZE),
            self.sync_committee_signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsToExecutionChange {
    #[serde(with = "quoted_u64")]
    pub validator_index: u64,
    pub from_bls_pubkey: BlsPubkey,
    pub to_execution_address: Address,
}

impl HashTreeRoot for BlsToExecutionChange {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            uint_chunk(self.validator_index),
            self.from_bls_pubkey.hash_tree_root(),
            self.to_execution_address.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBlsToExecutionChange {
    pub message: BlsToExecutionChange,
    pub signature: BlsSignature,
}

impl HashTreeRoot for SignedBlsToExecutionChange {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.message.hash_tree_root(),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadBid {
    pub parent_block_hash: B256,
    pub parent_block_root: B256,
    pub block_hash: B256,
    pub prev_randao: B256,
    pub fee_recipient: Address,
    #[serde(with = "quoted_u64")]
    pub gas_limit: u64,
    #[serde(with = "quoted_u64")]
    pub builder_index: u64,
    #[serde(with = "quoted_u64")]
    pub slot: u64,
    #[serde(with = "quoted_u64")]
    pub value: u64,
    #[serde(with = "quoted_u64")]
    pub execution_payment: u64,
    pub blob_kzg_commitments: Vec<KzgCommitment>,
    pub execution_requests_root: B256,
}

impl ExecutionPayloadBid {
    pub const PARENT_BLOCK_HASH_FIELD_INDEX: usize = 0;

    pub fn field_roots(&self) -> [B256; 12] {
        [
            self.parent_block_hash,
            self.parent_block_root,
            self.block_hash,
            self.prev_randao,
            self.fee_recipient.hash_tree_root(),
            uint_chunk(self.gas_limit),
            uint_chunk(self.builder_index),
            uint_chunk(self.slot),
            uint_chunk(self.value),
            uint_chunk(self.execution_payment),
            list_root(&self.blob_kzg_commitments),
            self.execution_requests_root,
        ]
    }
}

impl HashTreeRoot for ExecutionPayloadBid {
    fn hash_tree_root(&self) -> B256 {
        progressive_container_root(&self.field_roots())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedExecutionPayloadBid {
    pub message: ExecutionPayloadBid,
    pub signature: BlsSignature,
}

impl SignedExecutionPayloadBid {
    pub const MESSAGE_FIELD_INDEX: usize = 0;

    pub fn field_roots(&self) -> [B256; 2] {
        [
            self.message.hash_tree_root(),
            self.signature.hash_tree_root(),
        ]
    }
}

impl HashTreeRoot for SignedExecutionPayloadBid {
    fn hash_tree_root(&self) -> B256 {
        container_root(&self.field_roots())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadAttestationData {
    pub beacon_block_root: B256,
    #[serde(with = "quoted_u64")]
    pub slot: u64,
    pub payload_present: bool,
    pub blob_data_available: bool,
}

impl HashTreeRoot for PayloadAttestationData {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.beacon_block_root,
            uint_chunk(self.slot),
            bool_chunk(self.payload_present),
            bool_chunk(self.blob_data_available),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadAttestation {
    /// Bitvector of `PTC_SIZE` bits.
    pub aggregation_bits: Bytes,
    pub data: PayloadAttestationData,
    pub signature: BlsSignature,
}

impl HashTreeRoot for PayloadAttestation {
    fn hash_tree_root(&self) -> B256 {
        progressive_container_root(&[
            bitvector_root(&self.aggregation_bits, PTC_SIZE),
            self.data.hash_tree_root(),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequests {
    pub deposits: Vec<DepositRequest>,
    pub withdrawals: Vec<WithdrawalRequest>,
    pub consolidations: Vec<ConsolidationRequest>,
    pub builder_deposits: Vec<BuilderDepositRequest>,
    pub builder_exits: Vec<BuilderExitRequest>,
}

impl HashTreeRoot for ExecutionRequests {
    fn hash_tree_root(&self) -> B256 {
        progressive_container_root(&[
            list_root(&self.deposits),
            list_root(&self.withdrawals),
            list_root(&self.consolidations),
            list_root(&self.builder_deposits),
            list_root(&self.builder_exits),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositRequest {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: B256,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
    pub signature: BlsSignature,
    #[serde(with = "quoted_u64")]
    pub index: u64,
}

impl HashTreeRoot for DepositRequest {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.pubkey.hash_tree_root(),
            self.withdrawal_credentials,
            uint_chunk(self.amount),
            self.signature.hash_tree_root(),
            uint_chunk(self.index),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalRequest {
    pub source_address: Address,
    pub validator_pubkey: BlsPubkey,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
}

impl HashTreeRoot for WithdrawalRequest {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.source_address.hash_tree_root(),
            self.validator_pubkey.hash_tree_root(),
            uint_chunk(self.amount),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationRequest {
    pub source_address: Address,
    pub source_pubkey: BlsPubkey,
    pub target_pubkey: BlsPubkey,
}

impl HashTreeRoot for ConsolidationRequest {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.source_address.hash_tree_root(),
            self.source_pubkey.hash_tree_root(),
            self.target_pubkey.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderDepositRequest {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: B256,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
    pub signature: BlsSignature,
}

impl HashTreeRoot for BuilderDepositRequest {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.pubkey.hash_tree_root(),
            self.withdrawal_credentials,
            uint_chunk(self.amount),
            self.signature.hash_tree_root(),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderExitRequest {
    pub source_address: Address,
    pub pubkey: BlsPubkey,
}

impl HashTreeRoot for BuilderExitRequest {
    fn hash_tree_root(&self) -> B256 {
        container_root(&[
            self.source_address.hash_tree_root(),
            self.pubkey.hash_tree_root(),
        ])
    }
}
