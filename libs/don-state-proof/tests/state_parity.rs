//! The state derivation's copies of host-only code, checked against the
//! originals, and the payload parser against a real shrunk MainPod.

use std::collections::HashSet;

use alloy_primitives::B256;
use don_state_proof::state::{
    ExecutionBlock, MAX_STATE_ROOT_AGE_BLOCKS, block_hash_field,
    payload::{DonPayload, PayloadParser, ProofPayloadParser, decode_simple_blob},
    state_header_hash,
};
use payload::{
    blob::encode_simple_blob,
    payload::{Payload, PayloadProof},
    shrink::{ShrunkMainPodSetup, shrink_compress_pod},
};
use pod2::{
    backends::plonky2::{basetypes::DEFAULT_VD_SET, mainpod::Prover},
    frontend::{MainPodBuilder, Operation},
    middleware::{Hash, Params, Value, containers::Set},
};
use txlib::StateHeader;

fn hash_of(number: i64) -> Hash {
    pod2::middleware::hash_values(&[Value::from(number)])
}

#[test]
fn block_hash_field_matches_pod2utils() {
    for block_hash in [
        B256::ZERO,
        B256::repeat_byte(0xff),
        B256::from_slice(&(0u8..32).collect::<Vec<_>>()),
    ] {
        assert_eq!(
            block_hash_field(block_hash),
            pod2utils::b256_to_hash(block_hash)
        );
    }
}

#[test]
fn state_header_hash_matches_txlib() {
    let block = ExecutionBlock {
        number: 12_175_780,
        timestamp: 1_795_185_120,
        hash: B256::repeat_byte(0x45),
        parent_hash: B256::ZERO,
    };
    let (created, nullifiers, history) = (hash_of(1), hash_of(2), hash_of(3));
    let header = StateHeader::new(
        block.number as i64,
        block.timestamp as i64,
        pod2utils::b256_to_hash(block.hash),
        created,
        nullifiers,
        history,
    );
    assert_eq!(
        state_header_hash(&block, created, nullifiers, history),
        header.hash()
    );
}

#[test]
fn grounding_age_limit_matches_txlib() {
    assert_eq!(MAX_STATE_ROOT_AGE_BLOCKS, txlib::MAX_STATE_ROOT_AGE_BLOCKS);
}

#[test]
fn blob_decoding_matches_the_payload_crate() {
    for data in [
        vec![],
        vec![7u8; 31],
        (0..=255u8).cycle().take(5000).collect(),
    ] {
        let blob = encode_simple_blob(&data).unwrap();
        assert_eq!(
            decode_simple_blob(&blob),
            payload::blob::decode_simple_blob(&blob).ok()
        );
        assert_eq!(decode_simple_blob(&blob).unwrap(), data);
    }
    let mut too_long = encode_simple_blob(&[1, 2, 3]).unwrap();
    too_long[1..9].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(decode_simple_blob(&too_long), None);
    assert!(payload::blob::decode_simple_blob(&too_long).is_err());
    assert_eq!(decode_simple_blob(&[0; 31]), None);
}

/// Proves a payload whose statement has `TxFinalized`'s shape, as the relayer
/// would post it, and returns the blob with the predicate it proves.
fn real_payload_blob() -> (Vec<u8>, pod2::middleware::CustomPredicateRef, DonPayload) {
    let params = Params::default();
    let module = pod2::lang::load_module(
        "StandInFinalized(state_root, tx_final, nullifiers, created) = AND(\n Equal(0, 0)\n)",
        "stand_in",
        &params,
        &[],
    )
    .unwrap();
    let predicate = module.predicate_ref_by_name("StandInFinalized").unwrap();
    let don_payload = DonPayload {
        tx_final: hash_of(10),
        state_root: hash_of(11),
        nullifiers: vec![hash_of(12), hash_of(13)],
        created: vec![hash_of(14)],
    };
    let set_of = |hashes: &[Hash]| {
        Value::from(Set::new(
            hashes
                .iter()
                .map(|hash| Value::from(*hash))
                .collect::<HashSet<_>>(),
        ))
    };
    let mut builder = MainPodBuilder::new(&params, &DEFAULT_VD_SET);
    let equality = builder.priv_op(Operation::eq(0, 0)).unwrap();
    builder
        .op(
            true,
            vec![
                (0, Value::from(don_payload.state_root)),
                (1, Value::from(don_payload.tx_final)),
                (2, set_of(&don_payload.nullifiers)),
                (3, set_of(&don_payload.created)),
            ],
            Operation::custom(predicate.clone(), [equality]),
        )
        .unwrap();
    let pod = builder.prove(&Prover {}).unwrap();
    let shrunk = ShrunkMainPodSetup::new(&params).build().unwrap();
    let proof = shrink_compress_pod(&shrunk, pod).unwrap();
    let payload = Payload {
        proof: PayloadProof::Plonky2(Box::new(proof)),
        tx_final: don_payload.tx_final,
        state_root: don_payload.state_root,
        nullifiers: don_payload.nullifiers.clone(),
        created: don_payload.created.clone(),
    };
    let blob = encode_simple_blob(&payload.to_bytes()).unwrap().to_vec();
    (blob, predicate, don_payload)
}

#[test]
fn parser_accepts_a_real_proof_and_rejects_tampering() {
    let (blob, predicate, expected) = real_payload_blob();
    let parser = ProofPayloadParser::with_predicate(predicate);
    assert_eq!(parser.parse(&blob), Some(expected));

    // The last created commitment is the payload's last bytes before padding;
    // changing it changes the statement, so the proof no longer matches.
    let data = decode_simple_blob(&blob).unwrap();
    let mut altered = data.clone();
    *altered.last_mut().unwrap() ^= 1;
    let altered_blob = encode_simple_blob(&altered).unwrap();
    assert_eq!(parser.parse(&altered_blob), None);

    // txlib's own predicate is not what this proof proves.
    assert_eq!(ProofPayloadParser::new().parse(&blob), None);
    assert_eq!(
        parser.parse(&encode_simple_blob(b"not a payload").unwrap()),
        None
    );
}
