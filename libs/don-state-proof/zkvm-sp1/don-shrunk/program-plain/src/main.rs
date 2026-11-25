//! Decompresses and verifies a compressed shrunk MainPod proof against its
//! statement. Commits whether it verifies.

#![no_main]
sp1_zkvm::entrypoint!(main);

use don_state_proof::state::shrunk::{ShrunkProofInput, verify_shrunk_proof};

pub fn main() {
    let input = sp1_zkvm::io::read::<ShrunkProofInput>();
    sp1_zkvm::io::commit(&verify_shrunk_proof(&input).is_ok());
}
