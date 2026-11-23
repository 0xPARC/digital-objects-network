use alloy_primitives::{B256, b256, keccak256};
use don_state_proof::beacon::{HashTreeRoot, SignedBeaconBlock};
use don_state_proof::execution::{
    SignedExecutionPayloadEnvelope, TxDestination, ordered_trie_root,
};
use don_state_proof::{CanonicalPayloadProof, ProofError, TransactionsProof};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

// Sepolia slots 11620960 and 11620961 as served by `/eth/v2/beacon/blocks/{id}`,
// and the payload slot 11620960 proposed, as served by
// `/eth/v1/beacon/execution_payload_envelopes/{id}`. Slot 11620961 builds on
// that payload.
const PROPOSING_BLOCK_JSON: &str = include_str!("fixtures/sepolia-11620960-block.json");
const BUILDING_BLOCK_JSON: &str = include_str!("fixtures/sepolia-11620961-block.json");
const ENVELOPE_JSON: &str = include_str!("fixtures/sepolia-11620960-envelope.json");

const PROPOSING_BLOCK_ROOT: B256 =
    b256!("65423b2efbc3b8642d3d6365a92809fd3d2a8cd6f2229352c738c5e3ae03b71a");
const PROPOSING_BODY_ROOT: B256 =
    b256!("bd6f8dfcb0a1f2a31be5bc13f1996ba0fce3db9edb86f0c2bdfc87f703016fcb");
const BUILDING_BLOCK_ROOT: B256 =
    b256!("c152253f4e634335af789ca6b5ddb1b85041ccadec18be26e56bdeb1c6d0294b");
const BUILDING_BODY_ROOT: B256 =
    b256!("93fce7dd56bbfce181cfdc1fbdceaffbbe888966bf472616edba4b2c7f1782d6");

#[derive(Deserialize)]
struct Response<T> {
    data: T,
}

fn block(json: &str) -> SignedBeaconBlock {
    serde_json::from_str::<Response<SignedBeaconBlock>>(json)
        .unwrap()
        .data
}

fn envelope() -> SignedExecutionPayloadEnvelope {
    serde_json::from_str::<Response<SignedExecutionPayloadEnvelope>>(ENVELOPE_JSON)
        .unwrap()
        .data
}

#[test]
fn beacon_blocks_hash_to_their_roots() {
    let proposing = block(PROPOSING_BLOCK_JSON).message;
    assert_eq!(proposing.body.hash_tree_root(), PROPOSING_BODY_ROOT);
    assert_eq!(proposing.hash_tree_root(), PROPOSING_BLOCK_ROOT);

    let building = block(BUILDING_BLOCK_JSON).message;
    assert_eq!(building.body.hash_tree_root(), BUILDING_BODY_ROOT);
    assert_eq!(building.hash_tree_root(), BUILDING_BLOCK_ROOT);
}

#[test]
fn envelope_hashes_to_its_block_hash() {
    let envelope = envelope().message;
    let header = envelope.execution_header_rlp();
    assert_eq!(keccak256(&header), envelope.payload.block_hash);
}

#[test]
fn canonical_payload_and_transactions_prove_against_building_block() {
    let building = block(BUILDING_BLOCK_JSON).message;
    let envelope = envelope().message;
    let payload_proof = CanonicalPayloadProof::new(&building, &envelope).unwrap();
    let header = payload_proof.verify(BUILDING_BLOCK_ROOT).unwrap();
    assert_eq!(header.block_hash, envelope.payload.block_hash);

    let transactions_proof = TransactionsProof::new(&envelope.payload);
    let summaries = transactions_proof.verify(header.transactions_root).unwrap();
    assert_eq!(summaries.len(), envelope.payload.transactions.len());
    assert!(
        summaries
            .iter()
            .all(|summary| !matches!(summary.destination, TxDestination::UnknownType(_)))
    );
}

/// The versioned hashes in a payload's blob transactions are the ones the
/// proposing bid's KZG commitments hash to, in the same order.
#[test]
fn blob_versioned_hashes_match_bid_commitments() {
    let proposing = block(PROPOSING_BLOCK_JSON).message;
    let envelope = envelope().message;
    let summaries = TransactionsProof::new(&envelope.payload)
        .verify(ordered_trie_root(&envelope.payload.transactions))
        .unwrap();

    let from_transactions: Vec<B256> = summaries
        .iter()
        .flat_map(|summary| summary.blob_versioned_hashes.iter().copied())
        .collect();
    let from_bid: Vec<B256> = proposing
        .body
        .signed_execution_payload_bid
        .message
        .blob_kzg_commitments
        .iter()
        .map(|commitment| {
            let mut hash: [u8; 32] = Sha256::digest(commitment).into();
            hash[0] = VERSIONED_HASH_VERSION_KZG;
            B256::from(hash)
        })
        .collect();
    assert!(!from_bid.is_empty());
    assert_eq!(from_transactions, from_bid);
}

#[test]
fn proposing_block_alone_does_not_make_payload_canonical() {
    let proposing = block(PROPOSING_BLOCK_JSON).message;
    let envelope = envelope().message;
    assert!(matches!(
        CanonicalPayloadProof::new(&proposing, &envelope),
        Err(ProofError::NotBuiltUpon { .. })
    ));

    let building = block(BUILDING_BLOCK_JSON).message;
    let payload_proof = CanonicalPayloadProof::new(&building, &envelope).unwrap();
    assert_eq!(
        payload_proof.verify(PROPOSING_BLOCK_ROOT),
        Err(ProofError::NotInBeaconBlock(PROPOSING_BLOCK_ROOT))
    );
}

#[test]
fn tampered_proofs_are_rejected() {
    let building = block(BUILDING_BLOCK_JSON).message;
    let envelope = envelope().message;
    let payload_proof = CanonicalPayloadProof::new(&building, &envelope).unwrap();
    let header = payload_proof.verify(BUILDING_BLOCK_ROOT).unwrap();

    let mut wrong_header = payload_proof.clone();
    let mut header_bytes = wrong_header.execution_header.to_vec();
    *header_bytes.last_mut().unwrap() ^= 1;
    wrong_header.execution_header = header_bytes.into();
    assert!(wrong_header.verify(BUILDING_BLOCK_ROOT).is_err());

    let mut missing_one = TransactionsProof::new(&envelope.payload);
    missing_one.transactions.pop();
    assert!(matches!(
        missing_one.verify(header.transactions_root),
        Err(ProofError::TransactionsRootMismatch { .. })
    ));
}
