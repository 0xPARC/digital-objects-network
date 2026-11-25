//! Checks one DON blob as the relayer posts it: undoes the blob encoding,
//! decodes the payload, decompresses its shrunk MainPod proof and verifies it
//! against txlib's `TxFinalized`. Returns the payload's `tx_final`, or `None`
//! when the blob is not a valid DON payload.
//!
//! A nonzero `poseidon_iterations` replaces the check with that many Poseidon
//! permutations, the verifier's dominant operation, so the same program yields
//! traces of a chosen length for measuring how proving scales.

use don_state_proof::state::payload::{PayloadParser, ProofPayloadParser};
use plonky2::{
    field::types::{Field, PrimeField64},
    hash::poseidon::PoseidonHash,
    plonk::config::Hasher,
};

#[jolt::provable(
    heap_size = 67108864,
    stack_size = 8388608,
    max_input_size = 262144,
    max_output_size = 4096,
    max_trace_length = 1073741824
)]
fn check_payload(blob: Vec<u8>, poseidon_iterations: u32) -> Option<[u64; 4]> {
    if poseidon_iterations > 0 {
        let mut state = [plonky2::field::goldilocks_field::GoldilocksField::ONE; 4];
        for _ in 0..poseidon_iterations {
            state = PoseidonHash::hash_no_pad(&state).elements;
        }
        return Some(state.map(|element| element.to_canonical_u64()));
    }
    ProofPayloadParser::new()
        .parse(&blob)
        .map(|payload| payload.tx_final.0.map(|limb| limb.to_canonical_u64()))
}
