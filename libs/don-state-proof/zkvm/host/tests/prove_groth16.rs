//! Proves, with RISC Zero and its BN254 acceleration, the verification of a
//! Groth16 proof over BN254, and reports the time of each stage as it ends:
//! the composite receipt of all segments, then its recursion into one succinct
//! receipt.
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc \
//!     cargo test --release -p don-state-host --test prove_groth16 -- --ignored --nocapture
//! ```

use std::{path::Path, time::Instant};

use don_state_methods::{GROTH16_GUEST_ELF, GROTH16_GUEST_ID};
use risc0_zkvm::{ExecutorEnv, InnerReceipt, ProverOpts, default_prover};

#[test]
#[ignore = "proves about 43 million cycles; takes many minutes on a CPU"]
fn proves_groth16_verification() {
    assert!(
        std::env::var_os("RISC0_DEV_MODE").is_none(),
        "dev mode would skip proving"
    );
    let directory =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../groth16-check/tests/fixtures");
    let read = |name: &str| std::fs::read(directory.join(name)).unwrap();
    let env = ExecutorEnv::builder()
        .write_frame(&read("verifying_key.bin"))
        .write_frame(&read("proof.bin"))
        .write_frame(&read("public_inputs.bin"))
        .build()
        .unwrap();
    let prover = default_prover();

    let started = Instant::now();
    let prove_info = prover.prove(env, GROTH16_GUEST_ELF).unwrap();
    let composite = prove_info.receipt;
    assert!(matches!(composite.inner, InnerReceipt::Composite(_)));
    let stats = prove_info.stats;
    println!(
        "composite: {:?}, {} bytes; {} total cycles ({} user) in {} segments",
        started.elapsed(),
        composite.seal_size(),
        stats.total_cycles,
        stats.user_cycles,
        stats.segments
    );

    let started = Instant::now();
    let succinct = prover
        .compress(&ProverOpts::succinct(), &composite)
        .unwrap();
    assert!(matches!(succinct.inner, InnerReceipt::Succinct(_)));
    println!(
        "succinct recursion: {:?}, {} bytes",
        started.elapsed(),
        succinct.seal_size()
    );

    succinct.verify(GROTH16_GUEST_ID).unwrap();
    assert_eq!(succinct.journal.bytes, [1]);
}
