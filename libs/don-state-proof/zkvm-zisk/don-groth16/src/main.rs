//! Verifies a Groth16 proof over BN254, read as three input frames: the
//! verifying key, the proof and the public inputs. Commits whether it verifies.

#![no_main]
ziskos::entrypoint!(main);

fn main() {
    let verifying_key = ziskos::io::read_slice().to_vec();
    let proof = ziskos::io::read_slice().to_vec();
    let public_inputs = ziskos::io::read_slice().to_vec();
    ziskos::io::commit(&groth16_check::verify(&verifying_key, &proof, &public_inputs));
}
