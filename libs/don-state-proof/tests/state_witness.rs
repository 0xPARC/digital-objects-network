//! Deriving a block from its recorded witness alone gives the state the
//! complete trees give, and a witness that is wrong or incomplete gives no
//! state at all.

use alloy_primitives::B256;
use don_state_proof::state::{
    BlobOutcome, ChainState, DeriveError, ExecutionBlock, MAX_STATE_ROOT_AGE_BLOCKS, Rejection,
    apply_block,
    payload::DonPayload,
    witness::{BlockWitness, RecordingDb, WitnessNode},
};
use pod2::middleware::{Hash, Value, db::mem::MemDB};

fn hash_of(number: i64) -> Hash {
    pod2::middleware::hash_values(&[Value::from(number)])
}

fn block(number: u64, parent: Option<&ChainState>) -> ExecutionBlock {
    ExecutionBlock {
        number,
        timestamp: number * 12,
        hash: B256::from(hash_bytes(number)),
        parent_hash: parent.map_or(B256::ZERO, |state| state.block_hash),
    }
}

fn hash_bytes(number: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&number.to_be_bytes());
    bytes[31] = 1;
    bytes
}

fn payload(state_root: Hash, nullifiers: &[i64], created: &[i64]) -> Option<DonPayload> {
    Some(DonPayload {
        tx_final: hash_of(-1),
        state_root,
        nullifiers: nullifiers.iter().copied().map(hash_of).collect(),
        created: created.iter().copied().map(hash_of).collect(),
    })
}

/// Derives against the complete trees, then again from the witness that run
/// recorded, and checks the two agree.
fn derive(
    full: &MemDB,
    previous: Option<&ChainState>,
    block: &ExecutionBlock,
    payloads: Vec<Option<DonPayload>>,
) -> (ChainState, Vec<BlobOutcome>, BlockWitness) {
    let recording = RecordingDb::new(Box::new(full.clone()));
    let host = apply_block(previous, block, payloads.clone(), &recording).unwrap();
    let witness = recording.witness();
    let guest_db = witness.clone().into_db().unwrap();
    let guest = apply_block(previous, block, payloads, &guest_db).unwrap();
    assert_eq!(host, guest);
    (host.0, host.1, witness)
}

#[test]
fn witness_reproduces_every_outcome() {
    let full = MemDB::new();

    let block0 = block(100, None);
    let (state0, outcomes, _) = derive(
        &full,
        None,
        &block0,
        vec![payload(hash_of(0), &[1], &[2]), None],
    );
    assert_eq!(
        outcomes,
        [
            BlobOutcome::Rejected(Rejection::UnknownGroundingState),
            BlobOutcome::Unparsed
        ]
    );
    assert_eq!(state0.state_root_count, 1);

    let root0 = state0.state_root;
    let block1 = block(101, Some(&state0));
    let (state1, outcomes, _) = derive(
        &full,
        Some(&state0),
        &block1,
        vec![
            payload(root0, &[1, 2], &[10, 11]),
            payload(root0, &[3], &[10]),
            payload(root0, &[1], &[12]),
            payload(root0, &[4, 4], &[13]),
            payload(root0, &[5], &[14, 14]),
            payload(root0, &[6], &[15]),
        ],
    );
    assert_eq!(
        outcomes,
        [
            BlobOutcome::Applied,
            BlobOutcome::Rejected(Rejection::AlreadyCreated),
            BlobOutcome::Rejected(Rejection::AlreadyNullified),
            BlobOutcome::Rejected(Rejection::NullifiedTwiceInPayload),
            BlobOutcome::Rejected(Rejection::CreatedTwiceInPayload),
            BlobOutcome::Applied,
        ]
    );
    assert_eq!(
        (
            state1.created_count,
            state1.nullifier_count,
            state1.state_root_count
        ),
        (3, 3, 2)
    );

    let too_late = block(101 + MAX_STATE_ROOT_AGE_BLOCKS as u64, Some(&state1));
    let (state2, outcomes, _) = derive(
        &full,
        Some(&state1),
        &too_late,
        vec![
            payload(root0, &[7], &[16]),
            payload(state1.state_root, &[7], &[16]),
        ],
    );
    assert_eq!(
        outcomes,
        [
            BlobOutcome::Rejected(Rejection::GroundingStateTooOld {
                age: MAX_STATE_ROOT_AGE_BLOCKS + 1
            }),
            BlobOutcome::Applied,
        ]
    );
    assert_eq!(state2.prior_state_history_root, state1.state_history_root);
}

#[test]
fn block_must_follow_the_previous_state() {
    let full = MemDB::new();
    let (state0, _, _) = derive(&full, None, &block(1, None), vec![]);
    let orphan = block(2, None);
    assert!(matches!(
        apply_block(Some(&state0), &orphan, vec![], &full),
        Err(DeriveError::NotAChild { .. })
    ));
}

#[test]
fn wrong_or_missing_witness_entries_give_no_state() {
    let full = MemDB::new();
    let (state0, _, _) = derive(&full, None, &block(1, None), vec![]);
    let block1 = block(2, Some(&state0));
    let payloads = vec![payload(state0.state_root, &[1], &[2])];
    let (_, _, witness) = derive(&full, Some(&state0), &block1, payloads.clone());
    assert!(!witness.nodes.is_empty());

    let mut missing = witness.clone();
    missing.nodes.pop();
    let database = missing.into_db().unwrap();
    assert!(apply_block(Some(&state0), &block1, payloads.clone(), &database).is_err());

    let mut forged = witness;
    let position = forged
        .nodes
        .iter()
        .position(|node| matches!(node, WitnessNode::Leaf { .. }))
        .expect("the witness holds a leaf");
    if let WitnessNode::Leaf { value, .. } = &mut forged.nodes[position] {
        *value = Value::from(999).raw();
    }
    let database = forged.into_db().unwrap();
    assert!(apply_block(Some(&state0), &block1, payloads, &database).is_err());
}
