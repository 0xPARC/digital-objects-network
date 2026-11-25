use alloy_primitives::{Address, B256, Bytes, FixedBytes, address, b256, fixed_bytes};
use don_state_proof::execution::SignedExecutionPayloadEnvelope;
use don_state_proof::{
    BlobWithProof, BlobsError, BlockMetadata, blobs_sent_to,
    state::{
        BlobOutcome, ExecutionBlock, Rejection, derive_block_state,
        payload::{PayloadParser, ProofPayloadParser},
        state_header_hash,
        witness::RecordingDb,
    },
};
use pod2::middleware::{EMPTY_HASH, db::mem::MemDB};
use serde::Deserialize;

// The payload Sepolia slot 11620960 proposed, as served by
// `/eth/v1/beacon/execution_payload_envelopes/{id}`.
const ENVELOPE_JSON: &str = include_str!("fixtures/sepolia-11620960-envelope.json");

const BLOCK_HASH: B256 = b256!("458c6f1cc478b28be0918da90e125e4e9f443f53376001aba31abdeb7cb94920");

/// Each blob transaction of the block: its destination and the versioned
/// hash of the one blob it carries, in block order.
const BLOB_TRANSACTIONS: [(Address, B256); 8] = [
    (
        address!("00909f50d83752271415a7080c7be1a914954311"),
        b256!("012c33178a36e0a7a0798eaa6ceb0758b6b8cda7c20cb2673c88831f78727f0f"),
    ),
    (
        address!("0041d889909865a507502817bd43063a826e230d"),
        b256!("0155f7d0c79bf292999d40f069fd7221e8e8b4699dd0392fe04eb9df38f191bc"),
    ),
    (
        address!("00b85df7acfa3f08b8b789650d49f24530329831"),
        b256!("01eb7947143b029d0f1d7b6119b56ab0e75c128c120b0dae866613ccbd746938"),
    ),
    (
        address!("00e6facf2ce1ea80d9aa08e999411c1658157342"),
        b256!("01b39f339f6eab4f29aaa2acefc3c457de6f3d2c41758de9a987ff135713535e"),
    ),
    (
        address!("00a6f95717111bda93450644625cb3aa9abb315c"),
        b256!("0103b08ae940c838adfdb0e9a7b666a36948d29e4f41021fe9e2b15770f102e7"),
    ),
    (
        address!("ca11bde05977b3631167028862be2a173976ca11"),
        b256!("01c7dabf81f8ff638260a1aa6367888f4c017a4dbd98b1608678204b89c00d54"),
    ),
    (
        address!("ffeeddccbbaa0000000000000000000000000000"),
        b256!("01176a15f3ec49989022c0c3cdcf795382cb68ef966e893c589137111c699e28"),
    ),
    (
        address!("4343434343434343434343434343434343434343"),
        b256!("01f5fc3ff71447ffe2229cf87f542769c7e269476b512795a2737ccf244504ac"),
    ),
];

/// The blob of the last blob transaction above, as served by
/// `/eth/v1/beacon/blobs/{id}`, with its KZG commitment and blob proof.
const BLOB: &[u8] = include_bytes!("fixtures/sepolia-11620960-blob-4343.bin");
const BLOB_COMMITMENT: FixedBytes<48> = fixed_bytes!(
    "990873295bae60defe267ced499e37650678afc0f83ff19ff00b5552081879bbe833b0ea0630758ef8ab571fb40474eb"
);
const BLOB_PROOF: FixedBytes<48> = fixed_bytes!(
    "ab0c8725fc0f3c53e0d85257f61f482e52ee1fb2cbc893d6388c41f4545a1624bf60b2d82d1db7602f59f863c8342253"
);

#[derive(Deserialize)]
struct Response<T> {
    data: T,
}

fn block_metadata(blobs: Vec<BlobWithProof>) -> BlockMetadata {
    let envelope = serde_json::from_str::<Response<SignedExecutionPayloadEnvelope>>(ENVELOPE_JSON)
        .unwrap()
        .data
        .message;
    assert_eq!(envelope.payload.block_hash, BLOCK_HASH);
    BlockMetadata::from_envelope(&envelope, blobs)
}

fn real_blob() -> BlobWithProof {
    BlobWithProof {
        blob: Bytes::from_static(BLOB),
        commitment: BLOB_COMMITMENT,
        proof: BLOB_PROOF,
    }
}

#[cfg(feature = "prover")]
#[test]
fn prover_computes_the_published_commitment() {
    let computed = BlobWithProof::new(Bytes::from_static(BLOB)).unwrap();
    assert_eq!(computed.commitment, BLOB_COMMITMENT);
    assert_eq!(computed.proof, BLOB_PROOF);
}

#[test]
fn blob_comes_with_the_block_hash_and_its_versioned_hash() {
    let (destination, versioned_hash) = BLOB_TRANSACTIONS[7];
    let blob = real_blob();
    assert_eq!(blob.versioned_hash(), versioned_hash);

    let blobs = blobs_sent_to(&block_metadata(vec![blob]), destination).unwrap();
    assert_eq!(blobs.block_hash, BLOCK_HASH);
    assert_eq!(blobs.blob_versioned_hashes, [versioned_hash]);
}

#[test]
fn each_blob_transaction_needs_its_blob() {
    let block = block_metadata(Vec::new());
    for (destination, _) in BLOB_TRANSACTIONS {
        assert_eq!(
            blobs_sent_to(&block, destination),
            Err(BlobsError::BlobCountMismatch {
                expected: 1,
                provided: 0
            })
        );
    }
}

#[test]
fn destination_without_blob_transactions_has_no_blobs() {
    let blobs = blobs_sent_to(&block_metadata(Vec::new()), Address::ZERO).unwrap();
    assert_eq!(blobs.block_hash, BLOCK_HASH);
    assert!(blobs.blob_versioned_hashes.is_empty());
}

#[test]
fn blob_must_match_its_commitment() {
    let (destination, _) = BLOB_TRANSACTIONS[7];
    let mut blob = real_blob();
    let mut altered = blob.blob.to_vec();
    altered[31] ^= 1;
    blob.blob = altered.into();
    assert_eq!(
        blobs_sent_to(&block_metadata(vec![blob]), destination),
        Err(BlobsError::InvalidBlobProof { index: 0 })
    );
}

#[cfg(feature = "prover")]
#[test]
fn blob_must_be_the_one_the_transaction_names() {
    let (destination, versioned_hash) = BLOB_TRANSACTIONS[7];
    let mut altered = BLOB.to_vec();
    altered[31] ^= 1;
    let other_blob = BlobWithProof::new(Bytes::from(altered)).unwrap();
    let computed = other_blob.versioned_hash();
    assert_eq!(
        blobs_sent_to(&block_metadata(vec![other_blob]), destination),
        Err(BlobsError::WrongVersionedHash {
            index: 0,
            expected: versioned_hash,
            computed,
        })
    );
}

#[test]
fn changing_the_transactions_changes_the_block_hash() {
    let mut block = block_metadata(Vec::new());
    block.transactions.pop();
    assert_ne!(
        blobs_sent_to(&block, Address::ZERO).unwrap().block_hash,
        BLOCK_HASH
    );
}

/// The last blob transaction is a real DON transaction: its payload's proof
/// verifies against txlib's `TxFinalized`. As the first state the block has no
/// history to ground it on, so it is rejected and the trees stay empty.
#[test]
fn derives_the_don_state_at_the_block() {
    let block = block_metadata(vec![real_blob()]);
    let (destination, _) = BLOB_TRANSACTIONS[7];
    let parser = ProofPayloadParser::new();
    let recording = RecordingDb::new(Box::new(MemDB::new()));
    let (state, outcomes) =
        derive_block_state(None, &block, destination, &parser, &recording).unwrap();

    assert_eq!(state.block_hash, BLOCK_HASH);
    assert!(parser.parse(BLOB).is_some());
    assert_eq!(
        outcomes,
        [BlobOutcome::Rejected(Rejection::UnknownGroundingState)]
    );
    let execution_block = ExecutionBlock {
        number: block.block_number,
        timestamp: block.timestamp,
        hash: BLOCK_HASH,
        parent_hash: block.parent_hash,
    };
    assert_eq!(
        state.state_root,
        state_header_hash(&execution_block, EMPTY_HASH, EMPTY_HASH, EMPTY_HASH)
    );

    let from_witness = recording.witness().into_db().unwrap();
    let replayed = derive_block_state(None, &block, destination, &parser, &from_witness).unwrap();
    assert_eq!(replayed, (state, outcomes));
}
