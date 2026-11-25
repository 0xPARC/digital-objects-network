//! Executes, without proving, the verification of a compressed shrunk proof
//! for each shrink configuration, with and without RISC Zero's Keccak
//! accelerator, and reports the cycles each takes.
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc \
//!     cargo test --release -p don-state-host --test shrunk_cycles -- --ignored --nocapture
//! ```

use std::path::Path;

use don_state_methods::{SHRUNK_GUEST_ELF, SHRUNK_GUEST_PLAIN_ELF};
use don_state_proof::state::shrunk::{ShrinkConfig, ShrunkProofInput};
use risc0_zkvm::{ExecutorEnv, default_executor};

fn limbs(bytes: &[u8]) -> [u64; 4] {
    std::array::from_fn(|index| {
        u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().unwrap())
    })
}

pub fn shrunk_input(config: ShrinkConfig) -> ShrunkProofInput {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/shrunk")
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
#[ignore = "executes about a billion cycles"]
fn reports_verification_cycles() {
    println!("| guest | config | cycles | segments |");
    println!("|---|---|---|---|");
    for (guest, elf) in [
        ("accelerated Keccak", SHRUNK_GUEST_ELF),
        ("software Keccak", SHRUNK_GUEST_PLAIN_ELF),
    ] {
        for config in [ShrinkConfig::Poseidon, ShrinkConfig::SmallKeccak] {
            let input = bincode::serialize(&shrunk_input(config)).unwrap();
            let env = ExecutorEnv::builder().write_frame(&input).build().unwrap();
            let session = default_executor().execute(env, elf).unwrap();
            assert_eq!(
                session.journal.bytes,
                [1],
                "{guest} {config:?} rejected the proof"
            );
            println!(
                "| {guest} | {config:?} | {} | {} |",
                session.cycles(),
                session.segments.len()
            );
        }
    }
}
