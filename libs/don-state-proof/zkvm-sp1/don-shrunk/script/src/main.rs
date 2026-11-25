//! Runs, in SP1, the verification of a compressed shrunk proof from
//! don-state-proof's `tests/fixtures/shrunk`.
//!
//! `don-shrunk-script execute <poseidon|small-keccak>` executes it with and
//! without SP1's Keccak precompile and reports cycles and precompile calls;
//! `don-shrunk-script prove <poseidon|small-keccak>` proves it (core proof)
//! with the precompile and reports the proving time.

use std::{path::Path, time::Instant};

use don_state_proof::state::shrunk::{ShrinkConfig, ShrunkProofInput};
use sp1_sdk::{prelude::*, ProverClient};

const ELF: Elf = include_elf!("don-shrunk-program");
const ELF_PLAIN: Elf = include_elf!("don-shrunk-program-plain");
const FIXTURES: &str =
    "/home/user/git/digital-objects-network/libs/don-state-proof/tests/fixtures/shrunk";

fn limbs(bytes: &[u8]) -> [u64; 4] {
    std::array::from_fn(|index| {
        u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().expect("eight bytes"))
    })
}

fn stdin(name: &str) -> SP1Stdin {
    let config = match name {
        "poseidon" => ShrinkConfig::Poseidon,
        "small-keccak" => ShrinkConfig::SmallKeccak,
        other => panic!("unknown shrink config {other}"),
    };
    let directory = Path::new(FIXTURES).join(name);
    let read = |file: &str| std::fs::read(directory.join(file)).expect("fixture");
    let input = ShrunkProofInput {
        config,
        verifier_data: read("verifier.bin"),
        proof: read("proof.bin"),
        statement_hash: limbs(&read("statement_hash.bin")),
        vds_root: limbs(&read("vds_root.bin")),
    };
    let mut stdin = SP1Stdin::new();
    stdin.write(&input);
    stdin
}

#[tokio::main]
async fn main() {
    sp1_sdk::utils::setup_logger();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (mode, config) = match arguments.as_slice() {
        [mode, config] => (mode.as_str(), config.as_str()),
        _ => panic!("usage: don-shrunk-script <execute|prove> <poseidon|small-keccak>"),
    };
    let client = ProverClient::from_env().await;
    match mode {
        "execute" => {
            for (guest, elf) in [("accelerated Keccak", ELF), ("software Keccak", ELF_PLAIN)] {
                let (mut output, report) = client.execute(elf, stdin(config)).await.unwrap();
                assert!(output.read::<bool>(), "{guest} rejected the proof");
                println!(
                    "{guest}, {config}: {} instructions; report {report:?}",
                    report.total_instruction_count()
                );
            }
        }
        "prove" => {
            let started = Instant::now();
            let proving_key = client.setup(ELF).await.unwrap();
            println!("setup in {:?}", started.elapsed());
            let started = Instant::now();
            let mut proof = client.prove(&proving_key, stdin(config)).core().await.unwrap();
            println!("proved (core) in {:?}", started.elapsed());
            assert!(proof.public_values.read::<bool>());
            client.verify(&proof, proving_key.verifying_key(), None).unwrap();
            println!("proof verified");
        }
        other => panic!("unknown mode {other}"),
    }
}
