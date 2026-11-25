//! Proves with Jolt and the Akita lattice commitment scheme the check of one
//! DON blob as the relayer posts it: the `check_payload` guest decodes the blob
//! and payload, decompresses the payload's shrunk MainPod proof and verifies it.
//!
//! `don-payload trace` only executes the guest and reports the trace length;
//! `don-payload prove` also proves and verifies, timing each phase.

use std::{fs, path::Path, sync::Arc, time::Instant};

use common::jolt_device::MemoryConfig;
use jolt_akita::{
    AkitaChunkProfile, AkitaField, AkitaProverTranscript, AkitaScheduleArtifacts, AkitaScheme,
    AkitaVerifierTranscript,
};
use jolt_crypto::NoVectorCommitment;
use jolt_host::{JoltProgramSource, Program};
use jolt_inlines_keccak256 as _;
use jolt_inlines_sha2 as _;
use jolt_openings::CommitmentScheme;
use jolt_program::execution::{ExecutionBackend, TraceInputs};
use jolt_program::preprocess::JoltProgramPreprocessing;
use jolt_prover::{
    akita::{self, preprocessing},
    JoltBackend, ProverConfig,
};
use jolt_witness::{JoltVmWitnessConfig, JoltVmWitnessInputs, TraceBackend};
use tracer::execution_backend::TracerBackend;

#[path = "../../don-shrunk/shrunk_input.rs"]
mod shrunk_input;
use shrunk_input::shrunk_input;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Vc = NoVectorCommitment<AkitaField>;

const BLOB: &str =
    "/home/user/git/digital-objects-network/libs/don-state-proof/tests/fixtures/sepolia-11620960-blob-4343.bin";
const SCHEDULES: &str = "crates/jolt-akita/schedules";
const CATALOGS: &str = "target/don-payload-catalogs";
const GROTH16_FIXTURES: &str =
    "/home/user/git/digital-objects-network/libs/don-state-proof/groth16-check/tests/fixtures";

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

/// The one-hot catalog the planner derives for this program's shape, with the
/// dense catalogs shipped in the schedules directory.
fn artifacts(
    config: &ProverConfig,
    program: &JoltProgramPreprocessing,
) -> Result<Arc<AkitaScheduleArtifacts>> {
    use akita_params::PolynomialGroupLayout;
    use akita_planner::emit::{
        publish_artifact_outputs, render_schedule_artifact_outputs_with_validation,
        MaterializationDiagnostics,
    };
    use jolt_akita::{schedules::emit::family_specs, AkitaOneHotScheduleArtifact};
    let (shape, _, k) = akita::one_hot_trace_setup_shape(config, program.bytecode.code_size)?;
    let directory = Path::new(CATALOGS);
    fs::create_dir_all(directory)?;
    let filename = format!("jolt-fp128-onehot-k{k}.aks");
    let mut fixture = family_specs(directory.to_path_buf())?
        .into_iter()
        .find(|fixture| {
            fixture
                .spec
                .output_path
                .file_name()
                .is_some_and(|name| name == filename.as_str())
        })
        .ok_or("missing one-hot family")?;
    fixture.spec.keys = vec![PolynomialGroupLayout::new(shape.num_vars, shape.num_polys)];
    let spec = fixture.prepare_direct()?;
    println!(
        "planning {}x{} one-hot catalog (k = {k})",
        shape.num_vars, shape.num_polys
    );
    let outputs = render_schedule_artifact_outputs_with_validation(
        &[spec],
        MaterializationDiagnostics::default(),
        |_, _| Ok(()),
    )?;
    publish_artifact_outputs(outputs)?;
    let schedules = Path::new(SCHEDULES);
    Ok(Arc::new(AkitaScheduleArtifacts::new(
        AkitaChunkProfile::new(8, 2),
        fs::read(schedules.join("jolt-fp128-dense-bounded.aks"))?,
        fs::read(schedules.join("jolt-fp128-dense-full.aks"))?,
        vec![AkitaOneHotScheduleArtifact {
            k,
            profile: config.akita_chunk_profile,
            bytes: fs::read(directory.join(filename))?,
        }],
    )?))
}

struct Traced {
    program: Arc<jolt_program::execution::JoltProgram>,
    source: Program,
    trace: jolt_program::execution::TraceOutput,
}

/// Builds and traces `function` of the `guest` package on `input`.
fn run_guest(guest: &str, function: &str, input: Vec<u8>) -> Result<Traced> {
    let mut source = Program::new(guest);
    source.set_std(true);
    source.set_func(function);
    let memory = memory();
    source.set_memory_config(memory);
    let (_, _, program_size, _) = source.decode();
    let mut memory = memory;
    memory.program_size = Some(program_size);
    let program = Arc::new(source.build_jolt_program()?);
    let started = Instant::now();
    let trace = TracerBackend::new().trace(
        &program,
        TraceInputs::new(input, Vec::new(), Vec::new(), memory),
    )?;
    println!(
        "traced {function}: {} cycles in {:.1} s; panic = {}",
        trace.dimensions.trace_length,
        started.elapsed().as_secs_f64(),
        trace.device.panic
    );
    if trace.device.panic {
        return Err("the guest panicked".into());
    }
    Ok(Traced {
        program,
        source,
        trace,
    })
}

fn trace(blob: &[u8], poseidon_iterations: u32) -> Result<Traced> {
    let input = [
        postcard::to_stdvec(blob)?,
        postcard::to_stdvec(&poseidon_iterations)?,
    ]
    .concat();
    let traced = run_guest("don-payload-guest", "check_payload", input)?;
    let output: Option<[u64; 4]> = postcard::from_bytes(&traced.trace.device.outputs)?;
    println!("{poseidon_iterations} Poseidon iterations; output = {output:x?}");
    if output.is_none() {
        return Err("the guest did not accept its input".into());
    }
    Ok(traced)
}

/// Traces the verification of the Groth16 fixture of `groth16-check`.
fn trace_groth16() -> Result<Traced> {
    let directory = std::path::Path::new(GROTH16_FIXTURES);
    let read = |name: &str| fs::read(directory.join(name));
    let input = [
        postcard::to_stdvec(&read("verifying_key.bin")?)?,
        postcard::to_stdvec(&read("proof.bin")?)?,
        postcard::to_stdvec(&read("public_inputs.bin")?)?,
    ]
    .concat();
    let traced = run_guest("don-groth16-guest", "verify_groth16", input)?;
    let verified: bool = postcard::from_bytes(&traced.trace.device.outputs)?;
    println!("Groth16 proof verified in the guest: {verified}");
    if !verified {
        return Err("the guest rejected the proof".into());
    }
    Ok(traced)
}

/// Traces the verification of the compressed shrunk proof of `config`.
fn trace_shrunk(config: &str) -> Result<Traced> {
    let traced = run_guest("don-shrunk-guest", "verify_shrunk", shrunk_input(config)?)?;
    let verified: bool = postcard::from_bytes(&traced.trace.device.outputs)?;
    println!("{config} proof verified in the guest: {verified}");
    if !verified {
        return Err("the guest rejected the proof".into());
    }
    Ok(traced)
}

/// The Poseidon iteration count whose trace fills about 90% of `2^trace_log`.
fn calibrate(blob: &[u8], trace_log: u32) -> Result<u32> {
    let small = trace(blob, 1000)?.trace.dimensions.trace_length as f64;
    let large = trace(blob, 2000)?.trace.dimensions.trace_length as f64;
    let per_iteration = (large - small) / 1000.0;
    let fixed = small - 1000.0 * per_iteration;
    let target = 0.9 * (1u64 << trace_log) as f64;
    Ok(((target - fixed) / per_iteration).max(1.0) as u32)
}

fn prove(traced: Traced) -> Result<()> {
    let Traced {
        program,
        source,
        trace,
    } = traced;
    let bound = trace.dimensions.trace_length.next_power_of_two();
    let started = Instant::now();
    let program_preprocessing = JoltProgramPreprocessing::new(
        program.expanded_bytecode.clone(),
        program.memory_init.clone(),
        trace.device.memory_layout.clone(),
        program.entry_address,
        bound,
        source.instruction_profile(),
    )?;
    let config = ProverConfig::derive_from_dimensions::<AkitaField>(
        trace.dimensions,
        &trace.device.memory_layout,
        program_preprocessing.ram.min_bytecode_address,
        program_preprocessing.ram.bytecode_words.len(),
        bound,
    )?;
    let catalogs = artifacts(&config, &program_preprocessing)?;
    let mut prepared =
        preprocessing::preprocess_committed(&catalogs, program_preprocessing, &config)?;
    let domain_len = prepared.pcs_setup.required_setup_domain_len()?;
    prepared.pcs_setup = prepared.pcs_setup.with_setup_domain(domain_len)?;
    prepared.verifier.pcs_setup = AkitaScheme::verifier_setup(&prepared.pcs_setup);
    println!(
        "padded trace {} (2^{}); ram_K {}; preprocessing {:.1} s",
        config.trace_length,
        config.trace_length.ilog2(),
        config.ram_K,
        started.elapsed().as_secs_f64()
    );

    let io = trace.device.clone();
    let witness = TraceBackend::new(
        JoltVmWitnessConfig::new(
            config.trace_length.ilog2() as usize,
            config.ram_K,
            config.one_hot_config,
        ),
        JoltVmWitnessInputs::new(
            &program,
            &prepared.program_arc().ok_or("full preprocessing required")?,
            trace,
        ),
    );
    let started = Instant::now();
    let proof = akita::prove::<AkitaField, AkitaScheme, Vc, AkitaProverTranscript>(
        JoltBackend::optimized().with_witness(&witness),
        &prepared,
        &config,
        None,
        &io,
    )?;
    println!("proved in {:.1} s", started.elapsed().as_secs_f64());

    let started = Instant::now();
    jolt_verifier::verify::<AkitaField, AkitaScheme, Vc, AkitaVerifierTranscript<'_>>(
        &prepared.verifier,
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
    let blob = fs::read(BLOB)?;
    match arguments.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["trace"] => trace(&blob, 0).map(|_| ()),
        ["prove"] => prove(trace(&blob, 0)?),
        ["prove-iterations", iterations] => prove(trace(&blob, iterations.parse()?)?),
        ["shrunk", config, "trace"] => trace_shrunk(config).map(|_| ()),
        ["groth16", "trace"] => trace_groth16().map(|_| ()),
        ["groth16", "prove"] => prove(trace_groth16()?),
        ["shrunk", config, "prove"] => prove(trace_shrunk(config)?),
        ["prove-log", trace_log] => {
            let trace_log: u32 = trace_log.parse()?;
            let iterations = calibrate(&blob, trace_log)?;
            let traced = trace(&blob, iterations)?;
            let padded = traced.trace.dimensions.trace_length.next_power_of_two();
            if padded != 1 << trace_log {
                return Err(format!("trace pads to {padded}, not 2^{trace_log}").into());
            }
            prove(traced)
        }
        _ => Err("usage: don-payload trace | prove | prove-iterations <n> | prove-log <log2 trace length> | shrunk <poseidon|small-keccak> <trace|prove> | groth16 <trace|prove>".into()),
    }
}
