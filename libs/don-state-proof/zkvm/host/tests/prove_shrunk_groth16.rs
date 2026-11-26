//! Proves, with RISC Zero and its Keccak accelerator, the verification of the
//! compressed small-keccak shrunk proof down to a Groth16 receipt, and reports
//! the time of each stage as it ends: the composite receipt of all segments,
//! its recursion into one succinct receipt, and the Groth16 wrap.
//!
//! The Groth16 wrap needs either the `cuda` feature and the `risc0-groth16`
//! rzup component, or docker.
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc \
//!     cargo test --release -p don-state-host --test prove_shrunk_groth16 -- --ignored --nocapture
//! ```

#[path = "shrunk_cycles.rs"]
#[allow(dead_code)]
mod shrunk_cycles;

use std::time::Instant;

use don_state_methods::{SHRUNK_GUEST_ELF, SHRUNK_GUEST_ID};
use don_state_proof::state::shrunk::ShrinkConfig;
use risc0_zkvm::{ExecutorEnv, InnerReceipt, ProverOpts, default_prover};
use shrunk_cycles::shrunk_input;

#[test]
#[ignore = "proves about 24 million cycles and wraps them in Groth16; needs a GPU or docker"]
fn proves_small_keccak_verification_in_groth16() {
    assert!(
        std::env::var_os("RISC0_DEV_MODE").is_none(),
        "dev mode would skip proving"
    );
    let input = bincode::serialize(&shrunk_input(ShrinkConfig::SmallKeccak)).unwrap();
    let env = ExecutorEnv::builder().write_frame(&input).build().unwrap();
    let prover = default_prover();

    let started = Instant::now();
    let composite = prover.prove(env, SHRUNK_GUEST_ELF).unwrap().receipt;
    assert!(matches!(composite.inner, InnerReceipt::Composite(_)));
    println!(
        "composite: {:?}, {} bytes",
        started.elapsed(),
        composite.seal_size()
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

    let started = Instant::now();
    let groth16 = prover.compress(&ProverOpts::groth16(), &succinct).unwrap();
    assert!(matches!(groth16.inner, InnerReceipt::Groth16(_)));
    println!(
        "groth16 wrap: {:?}, {} bytes",
        started.elapsed(),
        groth16.seal_size()
    );

    groth16.verify(SHRUNK_GUEST_ID).unwrap();
    assert_eq!(groth16.journal.bytes, [1]);
}
