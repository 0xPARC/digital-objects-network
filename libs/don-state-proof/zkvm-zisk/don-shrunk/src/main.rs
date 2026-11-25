//! Decompresses and verifies a compressed shrunk MainPod proof against its
//! statement, read as one bincode-encoded input frame. Commits whether it
//! verifies.

#![no_main]
ziskos::entrypoint!(main);

use don_state_proof::state::shrunk::{ShrunkProofInput, verify_shrunk_proof};

fn main() {
    let input: ShrunkProofInput =
        bincode::deserialize(&ziskos::io::read_slice()).expect("input");
    ziskos::io::commit(&verify_shrunk_proof(&input).is_ok());
}
