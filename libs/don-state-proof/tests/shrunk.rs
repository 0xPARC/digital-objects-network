//! The compressed shrunk proofs in `fixtures/shrunk`, one per shrink
//! configuration, verify against their statement and nothing else. Written by
//! the payload crate's `writes_shrink_fixtures` test.

use std::{path::Path, time::Instant};

use don_state_proof::state::shrunk::{ShrinkConfig, ShrunkProofInput, verify_shrunk_proof};

fn limbs(bytes: &[u8]) -> [u64; 4] {
    std::array::from_fn(|index| {
        u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap())
    })
}

fn input(config: ShrinkConfig) -> ShrunkProofInput {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/shrunk")
        .join(match config {
            ShrinkConfig::Poseidon => "poseidon",
            ShrinkConfig::SmallKeccak => "small-keccak",
        });
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    ShrunkProofInput {
        config,
        verifier_data: read("verifier.bin"),
        proof: read("proof.bin"),
        statement_hash: limbs(&read("statement_hash.bin")),
        vds_root: limbs(&read("vds_root.bin")),
    }
}

#[test]
fn both_configs_verify_their_statement_only() {
    for config in [ShrinkConfig::Poseidon, ShrinkConfig::SmallKeccak] {
        let input = input(config);
        let started = Instant::now();
        verify_shrunk_proof(&input).unwrap();
        println!("{config:?}: verified natively in {:?}", started.elapsed());

        let mut other_statement = input.clone();
        other_statement.statement_hash[0] ^= 1;
        assert!(verify_shrunk_proof(&other_statement).is_err());

        let mut corrupted = input;
        let middle = corrupted.proof.len() / 2;
        corrupted.proof[middle] ^= 1;
        assert!(verify_shrunk_proof(&corrupted).is_err());
    }
}
