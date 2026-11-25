//! Checks one DON blob as the relayer posts it: undoes the blob encoding,
//! decodes the payload, decompresses its shrunk MainPod proof and verifies it
//! against txlib's `TxFinalized`. The journal is the bincode-encoded payload,
//! or `None` when the blob is not a valid DON payload.

use don_state_proof::state::payload::{PayloadParser, ProofPayloadParser};
use risc0_zkvm::guest::env;

fn main() {
    let blob = env::read_frame();
    let payload = ProofPayloadParser::new().parse(&blob);
    env::commit_slice(&bincode::serialize(&payload).expect("payload"));
}
