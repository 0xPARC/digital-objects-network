//! Verifies a Groth16 proof over BN254. Returns whether it verifies.

#[jolt::provable(
    heap_size = 67108864,
    stack_size = 8388608,
    max_input_size = 262144,
    max_output_size = 4096,
    max_trace_length = 1073741824
)]
fn verify_groth16(verifying_key: Vec<u8>, proof: Vec<u8>, public_inputs: Vec<u8>) -> bool {
    groth16_check::verify(&verifying_key, &proof, &public_inputs)
}
