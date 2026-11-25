//! Verifies a Groth16 proof over BN254, read as three frames: the verifying
//! key, the proof and the public inputs. The journal is one byte: 1 if the
//! proof verifies.

use risc0_zkvm::guest::env;

fn main() {
    let verifying_key = env::read_frame();
    let proof = env::read_frame();
    let public_inputs = env::read_frame();
    env::commit_slice(&[groth16_check::verify(&verifying_key, &proof, &public_inputs) as u8]);
}
