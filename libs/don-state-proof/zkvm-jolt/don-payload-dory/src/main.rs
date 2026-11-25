//! Proves with Jolt and the Dory (BN254) commitment scheme the same check as
//! the Akita host in `examples/don-payload`, through the SDK's host API, with
//! the trace bound set to each run's padded trace length.
//!
//! `don-payload-dory trace` executes the check and reports its trace length;
//! `prove` proves it; `prove-iterations <n>` proves `n` Poseidon permutations
//! with the same program, input and memory layout instead.

use std::{fs, time::Instant};

use jolt_sdk::{
    host::{JoltProgramSource, Program},
    jolt_verifier, preprocess_program, prove_program, verifier_preprocessing_from_prover,
    ExecutionBackend, MemoryConfig, ProgramPreprocessingMode, TraceInputs, TracerBackend,
    VerifierField, VerifierPCS, VerifierTranscript, VerifierVC,
};

#[path = "../../don-shrunk/shrunk_input.rs"]
mod shrunk_input;
use jolt_inlines_keccak256 as _;
use shrunk_input::shrunk_input;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const BLOB: &str =
    "/home/user/git/digital-objects-network/libs/don-state-proof/tests/fixtures/sepolia-11620960-blob-4343.bin";

/// Must match the `#[jolt::provable]` attributes of `check_payload`.
fn memory() -> MemoryConfig {
    MemoryConfig {
        heap_size: 1 << 26,
        stack_size: 1 << 23,
        max_input_size: 1 << 18,
        max_output_size: 1 << 12,
        ..Default::default()
    }
}

fn source(guest: &str, function: &str) -> Program {
    let mut source = Program::new(guest);
    source.set_std(true);
    source.set_func(function);
    source.set_memory_config(memory());
    source
}

/// The trace length of the guest on `input`, checking its output with `accepts`.
fn trace_length(
    source: &mut Program,
    input: &[u8],
    accepts: fn(&[u8]) -> Result<bool>,
) -> Result<usize> {
    let (_, _, program_size, _) = source.decode();
    let mut memory = memory();
    memory.program_size = Some(program_size);
    let program = source.build_jolt_program()?;
    let started = Instant::now();
    let trace = TracerBackend::new().trace(
        &program,
        TraceInputs::new(input.to_vec(), Vec::new(), Vec::new(), memory),
    )?;
    let accepted = !trace.device.panic && accepts(&trace.device.outputs)?;
    println!(
        "traced {} cycles in {:.1} s; panic = {}; accepted = {accepted}",
        trace.dimensions.trace_length,
        started.elapsed().as_secs_f64(),
        trace.device.panic
    );
    if !accepted {
        return Err("the guest did not accept its input".into());
    }
    Ok(trace.dimensions.trace_length)
}

fn prove(source: &mut Program, input: &[u8], trace_length: usize) -> Result<()> {
    let bound = trace_length.next_power_of_two();
    let started = Instant::now();
    let preprocessing =
        preprocess_program(source, memory(), bound, ProgramPreprocessingMode::Full)?;
    let verifier_preprocessing = verifier_preprocessing_from_prover(&preprocessing);
    println!(
        "padded trace {bound} (2^{}); preprocessing {:.1} s",
        bound.ilog2(),
        started.elapsed().as_secs_f64()
    );

    let started = Instant::now();
    let (proof, io) = prove_program(source, &preprocessing, input, &[], &[], None, None, None)?;
    println!(
        "proved in {:.1} s (including re-tracing)",
        started.elapsed().as_secs_f64()
    );

    let started = Instant::now();
    jolt_verifier::verify::<VerifierField, VerifierPCS, VerifierVC, VerifierTranscript<'_>>(
        &verifier_preprocessing,
        &io,
        &proof,
        None,
    )?;
    println!(
        "verified in {:.3} s; proof size {} bytes",
        started.elapsed().as_secs_f64(),
        bincode::serde::encode_to_vec(&proof, bincode::config::standard())?.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let payload_input = |iterations: u32| -> Result<Vec<u8>> {
        let blob = fs::read(BLOB)?;
        Ok([postcard::to_stdvec(&blob)?, postcard::to_stdvec(&iterations)?].concat())
    };
    let payload_accepts: fn(&[u8]) -> Result<bool> =
        |output| Ok(postcard::from_bytes::<Option<[u64; 4]>>(output)?.is_some());
    let shrunk_accepts: fn(&[u8]) -> Result<bool> = |output| Ok(postcard::from_bytes(output)?);
    let (prove_too, mut source, input, accepts) = match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["trace"] => (false, source("don-payload-guest", "check_payload"), payload_input(0)?, payload_accepts),
        ["prove"] => (true, source("don-payload-guest", "check_payload"), payload_input(0)?, payload_accepts),
        ["prove-iterations", iterations] => (
            true,
            source("don-payload-guest", "check_payload"),
            payload_input(iterations.parse()?)?,
            payload_accepts,
        ),
        ["shrunk", config, mode @ ("trace" | "prove")] => (
            *mode == "prove",
            source("don-shrunk-guest", "verify_shrunk"),
            shrunk_input(config)?,
            shrunk_accepts,
        ),
        _ => {
            return Err("usage: don-payload-dory trace | prove | prove-iterations <n> | \
                        shrunk <poseidon|small-keccak> <trace|prove>"
                .into())
        }
    };
    let length = trace_length(&mut source, &input, accepts)?;
    if prove_too {
        prove(&mut source, &input, length)?;
    }
    Ok(())
}
