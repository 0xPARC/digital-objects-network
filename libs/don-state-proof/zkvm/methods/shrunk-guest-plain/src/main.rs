//! Decompresses and verifies a compressed shrunk MainPod proof against its
//! statement. The journal is one byte: 1 if the proof verifies.

use don_state_proof::state::shrunk::{ShrunkProofInput, verify_shrunk_proof};
use risc0_zkvm::guest::env;

fn main() {
    let input: ShrunkProofInput = bincode::deserialize(&env::read_frame()).expect("input");
    env::commit_slice(&[verify_shrunk_proof(&input).is_ok() as u8]);
}
