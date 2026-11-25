//! Proves, with RISC Zero and its Keccak accelerator, the verification of the
//! compressed small-keccak shrunk proof, and reports the proving time.
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc \
//!     cargo test --release -p don-state-host --test prove_shrunk -- --ignored --nocapture
//! ```

#[path = "shrunk_cycles.rs"]
#[allow(dead_code)]
mod shrunk_cycles;

use std::time::Instant;

use don_state_methods::{SHRUNK_GUEST_ELF, SHRUNK_GUEST_ID};
use don_state_proof::state::shrunk::ShrinkConfig;
use risc0_zkvm::{ExecutorEnv, InnerReceipt, default_prover};
use shrunk_cycles::shrunk_input;

#[test]
#[ignore = "proves about 24 million cycles; takes many minutes on a CPU"]
fn proves_small_keccak_verification() {
    assert!(
        std::env::var_os("RISC0_DEV_MODE").is_none(),
        "dev mode would skip proving"
    );
    let input = bincode::serialize(&shrunk_input(ShrinkConfig::SmallKeccak)).unwrap();
    let env = ExecutorEnv::builder().write_frame(&input).build().unwrap();

    let started = Instant::now();
    let prove_info = default_prover().prove(env, SHRUNK_GUEST_ELF).unwrap();
    let proving_time = started.elapsed();

    let receipt = prove_info.receipt;
    receipt.verify(SHRUNK_GUEST_ID).unwrap();
    assert!(matches!(receipt.inner, InnerReceipt::Composite(_)));
    assert_eq!(receipt.journal.bytes, [1]);
    let stats = prove_info.stats;
    println!(
        "proved: {} total cycles ({} user) in {} segments",
        stats.total_cycles, stats.user_cycles, stats.segments
    );
    println!("proving time: {proving_time:?}");
    println!("receipt seal size: {} bytes", receipt.seal_size());
}
