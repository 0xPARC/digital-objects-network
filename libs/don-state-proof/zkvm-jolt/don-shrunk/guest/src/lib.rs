//! Decompresses and verifies a compressed shrunk MainPod proof against its
//! statement. Returns whether the proof verifies.

use don_state_proof::state::shrunk::{ShrunkProofInput, verify_shrunk_proof};

#[jolt::provable(
    heap_size = 67108864,
    stack_size = 8388608,
    max_input_size = 262144,
    max_output_size = 4096,
    max_trace_length = 1073741824
)]
fn verify_shrunk(input: ShrunkProofInput) -> bool {
    verify_shrunk_proof(&input).is_ok()
}
