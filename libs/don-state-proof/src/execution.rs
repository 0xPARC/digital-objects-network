//! Gloas execution payload envelopes, deserialized from the Beacon API JSON
//! encoding, the execution block metadata they carry, and the transaction
//! fields read from that block.

use alloy_primitives::{Address, B256, Bytes, FixedBytes, U256, b256, keccak256};
use alloy_rlp::{Encodable, Header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::blobs::BlobWithProof;
use crate::json::{decimal_u256, quoted_u64};

/// Keccak-256 of the RLP encoding of an empty list.
const EMPTY_OMMERS_HASH: B256 =
    b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");

const DEPOSIT_REQUEST_TYPE: u8 = 0x00;
const WITHDRAWAL_REQUEST_TYPE: u8 = 0x01;
const CONSOLIDATION_REQUEST_TYPE: u8 = 0x02;
const BUILDER_DEPOSIT_REQUEST_TYPE: u8 = 0x03;
const BUILDER_EXIT_REQUEST_TYPE: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedExecutionPayloadEnvelope {
    pub message: ExecutionPayloadEnvelope,
    pub signature: BlsSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayloadEnvelope {
    pub payload: ExecutionPayload,
    pub execution_requests: ExecutionRequests,
    #[serde(with = "quoted_u64")]
    pub builder_index: u64,
    pub beacon_block_root: B256,
    pub parent_beacon_block_root: B256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPayload {
    pub parent_hash: B256,
    pub fee_recipient: Address,
    pub state_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: FixedBytes<256>,
    pub prev_randao: B256,
    #[serde(with = "quoted_u64")]
    pub block_number: u64,
    #[serde(with = "quoted_u64")]
    pub gas_limit: u64,
    #[serde(with = "quoted_u64")]
    pub gas_used: u64,
    #[serde(with = "quoted_u64")]
    pub timestamp: u64,
    pub extra_data: Bytes,
    #[serde(with = "decimal_u256")]
    pub base_fee_per_gas: U256,
    pub block_hash: B256,
    /// EIP-2718 encoded transactions.
    pub transactions: Vec<Bytes>,
    pub withdrawals: Vec<Withdrawal>,
    #[serde(with = "quoted_u64")]
    pub blob_gas_used: u64,
    #[serde(with = "quoted_u64")]
    pub excess_blob_gas: u64,
    /// RLP encoded block access list.
    pub block_access_list: Bytes,
    #[serde(with = "quoted_u64")]
    pub slot_number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withdrawal {
    #[serde(with = "quoted_u64")]
    pub index: u64,
    #[serde(with = "quoted_u64")]
    pub validator_index: u64,
    pub address: Address,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
}

pub type BlsPubkey = FixedBytes<48>;
pub type BlsSignature = FixedBytes<96>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRequests {
    pub deposits: Vec<DepositRequest>,
    pub withdrawals: Vec<WithdrawalRequest>,
    pub consolidations: Vec<ConsolidationRequest>,
    pub builder_deposits: Vec<BuilderDepositRequest>,
    pub builder_exits: Vec<BuilderExitRequest>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalRequest {
    pub source_address: Address,
    pub validator_pubkey: BlsPubkey,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationRequest {
    pub source_address: Address,
    pub source_pubkey: BlsPubkey,
    pub target_pubkey: BlsPubkey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderDepositRequest {
    pub pubkey: BlsPubkey,
    pub withdrawal_credentials: B256,
    #[serde(with = "quoted_u64")]
    pub amount: u64,
    pub signature: BlsSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderExitRequest {
    pub source_address: Address,
    pub pubkey: BlsPubkey,
}

impl Withdrawal {
    fn rlp_encode(&self, out: &mut Vec<u8>) {
        encode_list(
            &[
                &self.index,
                &self.validator_index,
                &self.address,
                &self.amount,
            ],
            out,
        );
    }
}

fn encode_list(fields: &[&dyn Encodable], out: &mut Vec<u8>) {
    let payload_length = fields.iter().map(|field| field.length()).sum();
    Header {
        list: true,
        payload_length,
    }
    .encode(out);
    for field in fields {
        field.encode(out);
    }
}

/// Root of the Merkle Patricia trie keyed by RLP-encoded position, holding
/// the given already-encoded values.
pub fn ordered_trie_root(encoded_values: &[Bytes]) -> B256 {
    alloy_trie::root::ordered_trie_root_encoded(encoded_values)
}

/// The EIP-7685 commitment to an envelope's execution requests.
pub fn requests_hash(requests: &ExecutionRequests) -> B256 {
    let mut typed_requests: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut push = |request_type: u8, serialized: Vec<u8>| {
        if !serialized.is_empty() {
            typed_requests.push((request_type, serialized));
        }
    };
    push(
        DEPOSIT_REQUEST_TYPE,
        requests
            .deposits
            .iter()
            .flat_map(|request| {
                [
                    request.pubkey.as_slice(),
                    request.withdrawal_credentials.as_slice(),
                    &request.amount.to_le_bytes(),
                    request.signature.as_slice(),
                    &request.index.to_le_bytes(),
                ]
                .concat()
            })
            .collect(),
    );
    push(
        WITHDRAWAL_REQUEST_TYPE,
        requests
            .withdrawals
            .iter()
            .flat_map(|request| {
                [
                    request.source_address.as_slice(),
                    request.validator_pubkey.as_slice(),
                    &request.amount.to_le_bytes(),
                ]
                .concat()
            })
            .collect(),
    );
    push(
        CONSOLIDATION_REQUEST_TYPE,
        requests
            .consolidations
            .iter()
            .flat_map(|request| {
                [
                    request.source_address.as_slice(),
                    request.source_pubkey.as_slice(),
                    request.target_pubkey.as_slice(),
                ]
                .concat()
            })
            .collect(),
    );
    push(
        BUILDER_DEPOSIT_REQUEST_TYPE,
        requests
            .builder_deposits
            .iter()
            .flat_map(|request| {
                [
                    request.pubkey.as_slice(),
                    request.withdrawal_credentials.as_slice(),
                    &request.amount.to_le_bytes(),
                    request.signature.as_slice(),
                ]
                .concat()
            })
            .collect(),
    );
    push(
        BUILDER_EXIT_REQUEST_TYPE,
        requests
            .builder_exits
            .iter()
            .flat_map(|request| {
                [request.source_address.as_slice(), request.pubkey.as_slice()].concat()
            })
            .collect(),
    );

    let mut outer = Sha256::new();
    for (request_type, serialized) in typed_requests {
        let mut inner = Sha256::new();
        inner.update([request_type]);
        inner.update(&serialized);
        outer.update(inner.finalize());
    }
    B256::from_slice(&outer.finalize())
}

/// The fields of an execution block header, with the block's transactions
/// in place of their trie root. Fields that every post-merge header fixes
/// (ommers hash, difficulty, nonce) are left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMetadata {
    pub parent_hash: B256,
    pub fee_recipient: Address,
    pub state_root: B256,
    pub receipts_root: B256,
    pub logs_bloom: FixedBytes<256>,
    pub block_number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub prev_randao: B256,
    pub base_fee_per_gas: U256,
    pub withdrawals_root: B256,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    pub parent_beacon_block_root: B256,
    pub requests_hash: B256,
    pub block_access_list_hash: B256,
    pub slot_number: u64,
    /// EIP-2718 encoded transactions, in block order.
    pub transactions: Vec<Bytes>,
    /// The blobs of the transactions to one destination, in the order their
    /// versioned hashes appear across those transactions.
    pub blobs: Vec<BlobWithProof>,
}

impl BlockMetadata {
    /// RLP encoding of the block header, whose keccak-256 is the block hash.
    pub fn header_rlp(&self, transactions_root: B256) -> Bytes {
        let difficulty = U256::ZERO;
        let nonce = FixedBytes::<8>::ZERO;
        let mut out = Vec::new();
        encode_list(
            &[
                &self.parent_hash,
                &EMPTY_OMMERS_HASH,
                &self.fee_recipient,
                &self.state_root,
                &transactions_root,
                &self.receipts_root,
                &self.logs_bloom,
                &difficulty,
                &self.block_number,
                &self.gas_limit,
                &self.gas_used,
                &self.timestamp,
                &self.extra_data,
                &self.prev_randao,
                &nonce,
                &self.base_fee_per_gas,
                &self.withdrawals_root,
                &self.blob_gas_used,
                &self.excess_blob_gas,
                &self.parent_beacon_block_root,
                &self.requests_hash,
                &self.block_access_list_hash,
                &self.slot_number,
            ],
            &mut out,
        );
        out.into()
    }
}

impl BlockMetadata {
    pub fn from_envelope(envelope: &ExecutionPayloadEnvelope, blobs: Vec<BlobWithProof>) -> Self {
        let payload = &envelope.payload;
        let withdrawals_root = ordered_trie_root(
            &payload
                .withdrawals
                .iter()
                .map(|withdrawal| {
                    let mut encoded = Vec::new();
                    withdrawal.rlp_encode(&mut encoded);
                    Bytes::from(encoded)
                })
                .collect::<Vec<_>>(),
        );
        Self {
            parent_hash: payload.parent_hash,
            fee_recipient: payload.fee_recipient,
            state_root: payload.state_root,
            receipts_root: payload.receipts_root,
            logs_bloom: payload.logs_bloom,
            block_number: payload.block_number,
            gas_limit: payload.gas_limit,
            gas_used: payload.gas_used,
            timestamp: payload.timestamp,
            extra_data: payload.extra_data.clone(),
            prev_randao: payload.prev_randao,
            base_fee_per_gas: payload.base_fee_per_gas,
            withdrawals_root,
            blob_gas_used: payload.blob_gas_used,
            excess_blob_gas: payload.excess_blob_gas,
            parent_beacon_block_root: envelope.parent_beacon_block_root,
            requests_hash: requests_hash(&envelope.execution_requests),
            block_access_list_hash: keccak256(&payload.block_access_list),
            slot_number: payload.slot_number,
            transactions: payload.transactions.clone(),
            blobs,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("malformed RLP: {0}")]
    Rlp(alloy_rlp::Error),
    #[error("expected an RLP list")]
    NotAList,
    #[error("expected an RLP string, found a list")]
    UnexpectedList,
    #[error("RLP list has {found} items, expected at least {needed}")]
    TooFewItems { needed: usize, found: usize },
    #[error("field is {found} bytes, expected {expected}")]
    WrongFieldLength { expected: usize, found: usize },
    #[error("empty transaction")]
    EmptyTransaction,
}

impl From<alloy_rlp::Error> for DecodeError {
    fn from(error: alloy_rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

/// One item of an RLP list: a byte string's payload, or a nested list
/// whose payload is itself a sequence of encoded items.
#[derive(Clone, Copy)]
enum RlpItem<'a> {
    String(&'a [u8]),
    List(&'a [u8]),
}

impl<'a> RlpItem<'a> {
    fn string(self) -> Result<&'a [u8], DecodeError> {
        match self {
            Self::String(payload) => Ok(payload),
            Self::List(_) => Err(DecodeError::UnexpectedList),
        }
    }

    fn fixed_string(self, expected: usize) -> Result<&'a [u8], DecodeError> {
        let payload = self.string()?;
        if payload.len() != expected {
            return Err(DecodeError::WrongFieldLength {
                expected,
                found: payload.len(),
            });
        }
        Ok(payload)
    }

    fn list(self) -> Result<Vec<RlpItem<'a>>, DecodeError> {
        match self {
            Self::List(payload) => rlp_items(payload, usize::MAX),
            Self::String(_) => Err(DecodeError::NotAList),
        }
    }
}

/// Up to `max_items` items from the start of an RLP list's payload.
fn rlp_items(mut payload: &[u8], max_items: usize) -> Result<Vec<RlpItem<'_>>, DecodeError> {
    let mut items = Vec::new();
    while items.len() < max_items && !payload.is_empty() {
        let item_header = Header::decode(&mut payload)?;
        if payload.len() < item_header.payload_length {
            return Err(alloy_rlp::Error::InputTooShort.into());
        }
        let (item_payload, rest) = payload.split_at(item_header.payload_length);
        items.push(if item_header.list {
            RlpItem::List(item_payload)
        } else {
            RlpItem::String(item_payload)
        });
        payload = rest;
    }
    Ok(items)
}

/// The first `count` items of the RLP list `encoded`, which must span the
/// whole input.
fn rlp_list_prefix(encoded: &[u8], count: usize) -> Result<Vec<RlpItem<'_>>, DecodeError> {
    let mut payload = encoded;
    let header = Header::decode(&mut payload)?;
    if !header.list {
        return Err(DecodeError::NotAList);
    }
    if payload.len() != header.payload_length {
        return Err(alloy_rlp::Error::UnexpectedLength.into());
    }
    let items = rlp_items(payload, count)?;
    if items.len() < count {
        return Err(DecodeError::TooFewItems {
            needed: count,
            found: items.len(),
        });
    }
    Ok(items)
}

/// Where a transaction sends its call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxDestination {
    Call(Address),
    ContractCreation,
    /// A typed transaction whose layout this crate does not know.
    UnknownType(u8),
}

/// The fields of a transaction that its proof exposes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxSummary {
    pub destination: TxDestination,
    /// Empty for every transaction but an EIP-4844 blob transaction.
    pub blob_versioned_hashes: Vec<B256>,
}

const LEGACY_TO_INDEX: usize = 3;
const ACCESS_LIST_TO_INDEX: usize = 4;
const FEE_MARKET_TO_INDEX: usize = 5;
const BLOB_VERSIONED_HASHES_INDEX: usize = 10;
const ACCESS_LIST_TX_TYPE: u8 = 0x01;
const FEE_MARKET_TX_TYPE: u8 = 0x02;
const BLOB_TX_TYPE: u8 = 0x03;
const SET_CODE_TX_TYPE: u8 = 0x04;

/// Reads the destination and blob versioned hashes out of an EIP-2718
/// encoded transaction, in the form a block carries it (blob transactions
/// without their sidecar).
pub fn tx_summary(encoded: &[u8]) -> Result<TxSummary, DecodeError> {
    let first = *encoded.first().ok_or(DecodeError::EmptyTransaction)?;
    let (body, to_index) = match first {
        // A legacy transaction is a bare RLP list.
        0xc0.. => (encoded, LEGACY_TO_INDEX),
        ACCESS_LIST_TX_TYPE => (&encoded[1..], ACCESS_LIST_TO_INDEX),
        FEE_MARKET_TX_TYPE | BLOB_TX_TYPE | SET_CODE_TX_TYPE => {
            (&encoded[1..], FEE_MARKET_TO_INDEX)
        }
        other => {
            return Ok(TxSummary {
                destination: TxDestination::UnknownType(other),
                blob_versioned_hashes: Vec::new(),
            });
        }
    };
    let needed_items = if first == BLOB_TX_TYPE {
        BLOB_VERSIONED_HASHES_INDEX + 1
    } else {
        to_index + 1
    };
    let items = rlp_list_prefix(body, needed_items)?;
    let destination = match items[to_index].string()? {
        [] => TxDestination::ContractCreation,
        _ => TxDestination::Call(Address::from_slice(items[to_index].fixed_string(20)?)),
    };
    let blob_versioned_hashes = if first == BLOB_TX_TYPE {
        items[BLOB_VERSIONED_HASHES_INDEX]
            .list()?
            .into_iter()
            .map(|hash| Ok(B256::from_slice(hash.fixed_string(32)?)))
            .collect::<Result<_, DecodeError>>()?
    } else {
        Vec::new()
    };
    Ok(TxSummary {
        destination,
        blob_versioned_hashes,
    })
}
