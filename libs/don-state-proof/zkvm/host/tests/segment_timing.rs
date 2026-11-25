//! Times proving the check of a submitted DON blob segment by segment, and
//! extrapolates the time to prove all of its segments.
//!
//! Every segment is padded to the same size, so each takes about as long to
//! prove; proving a few gives the total. `SEGMENTS_TO_PROVE` sets how many
//! (16 by default):
//!
//! ```text
//! RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc SEGMENTS_TO_PROVE=16 \
//!     cargo test --release -p don-state-host --test segment_timing -- --ignored --nocapture
//! ```

use std::time::{Duration, Instant};

use don_state_methods::PAYLOAD_GUEST_ELF;
use risc0_zkvm::{ExecutorEnv, ExecutorImpl, ProverOpts, VerifierContext, get_prover_server};

const SUBMITTED_BLOB: &[u8] =
    include_bytes!("../../../tests/fixtures/sepolia-11620960-blob-4343.bin");
const DEFAULT_SEGMENTS_TO_PROVE: usize = 16;

#[test]
#[ignore = "proves segments of about half a billion cycles; takes minutes"]
fn times_segment_proving() {
    assert!(
        std::env::var_os("RISC0_DEV_MODE").is_none(),
        "dev mode would skip proving"
    );
    let segments_to_prove = std::env::var("SEGMENTS_TO_PROVE")
        .map(|count| count.parse().expect("SEGMENTS_TO_PROVE is a number"))
        .unwrap_or(DEFAULT_SEGMENTS_TO_PROVE);

    let env = ExecutorEnv::builder()
        .write_frame(SUBMITTED_BLOB)
        .build()
        .expect("executor env");
    let started = Instant::now();
    let session = ExecutorImpl::from_elf(env, PAYLOAD_GUEST_ELF)
        .expect("guest loads")
        .run()
        .expect("guest runs");
    let total_segments = session.segments.len();
    println!(
        "executed {} user cycles in {total_segments} segments in {:?}",
        session.user_cycles,
        started.elapsed()
    );

    let prover = get_prover_server(&ProverOpts::default()).expect("prover");
    let context = VerifierContext::default();
    let mut proving_times = Vec::new();
    for (index, segment_ref) in session.segments.iter().take(segments_to_prove).enumerate() {
        let segment = segment_ref.resolve().expect("segment");
        let po2 = segment.po2();
        let started = Instant::now();
        let receipt = prover
            .prove_segment(&context, &segment)
            .expect("segment proves");
        let proving_time = started.elapsed();
        receipt
            .verify_integrity_with_context(&context)
            .expect("segment receipt verifies");
        proving_times.push(proving_time);

        let mean = proving_times.iter().sum::<Duration>() / proving_times.len() as u32;
        println!(
            "segment {index:>3} (po2 {po2}): {proving_time:>10.2?}   mean {mean:>10.2?}   \
             extrapolated to {total_segments} segments: {:.1?}",
            mean * total_segments as u32
        );
    }
}
