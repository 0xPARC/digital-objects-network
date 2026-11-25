//! Proves, with RISC Zero, the check of one DON blob in the form the relayer
//! posts it: blob decoding, payload decoding, proof decompression and
//! verification.
//!
//! Proving takes many minutes on a CPU, so the test is ignored by default:
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc \
//!     cargo test --release -p don-state-host --test prove_payload -- --ignored --nocapture
//! ```

use std::time::Instant;

use don_state_methods::{PAYLOAD_GUEST_ELF, PAYLOAD_GUEST_ID};
use don_state_proof::state::payload::{DonPayload, PayloadParser, ProofPayloadParser};
use risc0_zkvm::{ExecutorEnv, InnerReceipt, default_executor, default_prover};

/// A blob a DON transaction carried on Sepolia (slot 11620960): the payload's
/// shrunk MainPod proof, compressed, with its public data, in the simple blob
/// encoding.
const SUBMITTED_BLOB: &[u8] =
    include_bytes!("../../../tests/fixtures/sepolia-11620960-blob-4343.bin");

fn input_env() -> ExecutorEnv<'static> {
    ExecutorEnv::builder()
        .write_frame(SUBMITTED_BLOB)
        .build()
        .expect("executor env")
}

#[test]
#[ignore = "proves about half a billion cycles; takes many minutes on a CPU"]
fn proves_the_check_of_a_submitted_payload() {
    assert!(
        std::env::var_os("RISC0_DEV_MODE").is_none(),
        "dev mode would skip proving"
    );
    let expected = ProofPayloadParser::new().parse(SUBMITTED_BLOB);
    assert!(expected.is_some(), "the fixture is a valid DON payload");

    let session = default_executor()
        .execute(input_env(), PAYLOAD_GUEST_ELF)
        .expect("execution");
    println!(
        "executed: {} cycles in {} segments",
        session.cycles(),
        session.segments.len()
    );

    let started = Instant::now();
    let prove_info = default_prover()
        .prove(input_env(), PAYLOAD_GUEST_ELF)
        .expect("proving");
    let proving_time = started.elapsed();

    let receipt = prove_info.receipt;
    receipt.verify(PAYLOAD_GUEST_ID).expect("receipt verifies");
    assert!(matches!(receipt.inner, InnerReceipt::Composite(_)));
    let journal: Option<DonPayload> =
        bincode::deserialize(&receipt.journal.bytes).expect("journal");
    assert_eq!(journal, expected);

    let stats = prove_info.stats;
    println!(
        "proved: {} total cycles ({} user, {} paging) in {} segments",
        stats.total_cycles, stats.user_cycles, stats.paging_cycles, stats.segments
    );
    println!("proving time: {proving_time:?}");
    println!("receipt size: {} bytes", receipt.seal_size());
}
