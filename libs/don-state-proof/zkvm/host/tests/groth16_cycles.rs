//! Executes, without proving, the verification of a Groth16 proof over BN254,
//! with and without RISC Zero's BN254 acceleration, and reports the cycles.
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc \
//!     cargo test --release -p don-state-host --test groth16_cycles -- --ignored --nocapture
//! ```

use std::path::Path;

use don_state_methods::{GROTH16_GUEST_ELF, GROTH16_GUEST_PLAIN_ELF};
use risc0_zkvm::{ExecutorEnv, default_executor};

#[test]
#[ignore = "executes the guests"]
fn reports_groth16_cycles() {
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../groth16-check/tests/fixtures");
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    println!("| guest | cycles | segments |");
    println!("|---|---|---|");
    for (guest, elf) in [
        ("accelerated BN254", GROTH16_GUEST_ELF),
        ("software BN254", GROTH16_GUEST_PLAIN_ELF),
    ] {
        let env = ExecutorEnv::builder()
            .write_frame(&read("verifying_key.bin"))
            .write_frame(&read("proof.bin"))
            .write_frame(&read("public_inputs.bin"))
            .build()
            .unwrap();
        let session = default_executor().execute(env, elf).unwrap();
        assert_eq!(session.journal.bytes, [1], "{guest} rejected the proof");
        println!(
            "| {guest} | {} | {} |",
            session.cycles(),
            session.segments.len()
        );
    }
}
