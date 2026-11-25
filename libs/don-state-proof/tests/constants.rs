//! Checks the constants the guest embeds against the code they come from.
//! Run `cargo test --release -p don-state-proof --test constants -- --ignored`
//! to print fresh values and rewrite the verifier data file after a pod2,
//! txlib or shrink-circuit change.

use don_state_proof::state::{
    constants::{
        SHRUNK_MAIN_POD_VERIFIER_DATA, TX_FINALIZED_BATCH_NAME, TX_FINALIZED_INDEX,
        tx_finalized_batch_id, vds_root,
    },
    payload::{DonPayload, ProofPayloadParser},
};
use plonky2::field::types::PrimeField64;
use pod2::{
    backends::plonky2::{basetypes::DEFAULT_VD_SET, serialization::Pod2GateSerializer},
    middleware::{CustomPredicateRef, Hash, Params, Statement, Value, containers::Set},
};

fn tx_finalized() -> CustomPredicateRef {
    txlib::predicates::module()
        .predicate_ref_by_name("TxFinalized")
        .expect("txlib declares TxFinalized")
}

fn shrunk_verifier_data_bytes() -> Vec<u8> {
    let (_, verifier_data) =
        &*payload::shrink::cache_get_shrunk_main_pod_circuit_data(&Params::default());
    verifier_data
        .to_bytes(&Pod2GateSerializer)
        .expect("verifier data serializes")
}

fn limbs(hash: Hash) -> [u64; 4] {
    hash.0.map(|limb| limb.to_canonical_u64())
}

#[test]
#[ignore = "rewrites the embedded constants"]
fn regenerate() {
    let predicate = tx_finalized();
    println!("TX_FINALIZED_BATCH_NAME = {:?}", predicate.batch.name);
    println!(
        "TX_FINALIZED_BATCH_ID = {:#x?}",
        limbs(predicate.batch.id())
    );
    println!("TX_FINALIZED_INDEX = {}", predicate.index);
    println!("VDS_ROOT = {:#x?}", limbs(DEFAULT_VD_SET.root()));
    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/state/constants/shrunk_main_pod_verifier_data.bin"
        ),
        shrunk_verifier_data_bytes(),
    )
    .unwrap();
}

#[test]
fn tx_finalized_matches_txlib() {
    let predicate = tx_finalized();
    assert_eq!(predicate.batch.name, TX_FINALIZED_BATCH_NAME);
    assert_eq!(predicate.batch.id(), tx_finalized_batch_id());
    assert_eq!(predicate.index, TX_FINALIZED_INDEX);
}

#[test]
fn vds_root_matches_pod2() {
    assert_eq!(DEFAULT_VD_SET.root(), vds_root());
}

#[test]
fn verifier_data_matches_the_shrink_circuit() {
    assert_eq!(SHRUNK_MAIN_POD_VERIFIER_DATA, shrunk_verifier_data_bytes());
}

/// The parser names `TxFinalized` by batch id and index alone; the statement
/// it builds must hash like one built from txlib's full predicate.
#[test]
fn statement_matches_the_full_predicate() {
    let payload = DonPayload {
        tx_final: Hash::from(Value::from(1).raw()),
        state_root: Hash::from(Value::from(2).raw()),
        nullifiers: vec![Hash::from(Value::from(3).raw())],
        created: vec![
            Hash::from(Value::from(4).raw()),
            Hash::from(Value::from(5).raw()),
        ],
    };
    let set_of = |hashes: &[Hash]| {
        Value::from(Set::new(
            hashes.iter().map(|hash| Value::from(*hash)).collect(),
        ))
    };
    let full = Statement::Custom(
        tx_finalized(),
        vec![
            Value::from(payload.state_root).into(),
            Value::from(payload.tx_final).into(),
            set_of(&payload.nullifiers).into(),
            set_of(&payload.created).into(),
        ],
    );
    let parser = ProofPayloadParser::new();
    assert_eq!(parser.finalized_statement(&payload).hash(), full.hash());
}
