//! Checks one DON blob as the relayer posts it: undoes the blob encoding,
//! decodes the payload, decompresses its shrunk MainPod proof and verifies it
//! against txlib's `TxFinalized`. Commits the payload's `tx_final`, or `None`
//! when the blob is not a valid DON payload.
//!
//! A nonzero Poseidon iteration count replaces the check with that many
//! Poseidon permutations, the verifier's dominant operation, so the same
//! program yields runs of a chosen length for measuring how proving scales.

#![no_main]
ziskos::entrypoint!(main);

use don_state_proof::state::payload::{PayloadParser, ProofPayloadParser};
use plonky2::{
    field::{
        goldilocks_field::GoldilocksField,
        types::{Field, PrimeField64},
    },
    hash::poseidon::PoseidonHash,
    plonk::config::Hasher,
};

fn main() {
    let blob = ziskos::io::read_slice();
    let poseidon_iterations: u32 = ziskos::io::read();
    let result: Option<[u64; 4]> = if poseidon_iterations > 0 {
        let mut state = [GoldilocksField::ONE; 4];
        for _ in 0..poseidon_iterations {
            state = PoseidonHash::hash_no_pad(&state).elements;
        }
        Some(state.map(|element| element.to_canonical_u64()))
    } else {
        ProofPayloadParser::new()
            .parse(&blob)
            .map(|payload| payload.tx_final.0.map(|limb| limb.to_canonical_u64()))
    };
    ziskos::io::commit(&result);
}
