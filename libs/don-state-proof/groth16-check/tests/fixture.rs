//! A Groth16 proof over BN254 with two public inputs, the shape of a wrapper
//! exposing a packed statement, generated with arkworks and checked with
//! this crate.

use std::path::{Path, PathBuf};

use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::Groth16;
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
};
use ark_snark::SNARK;
use ark_std::rand::{SeedableRng, rngs::StdRng};

/// Proves knowledge of `a` and `b` with `a * b = c` and `a + b = d`, for public
/// `c` and `d`.
#[derive(Clone)]
struct ProductAndSum {
    a: Fr,
    b: Fr,
}

impl ConstraintSynthesizer<Fr> for ProductAndSum {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let c = cs.new_input_variable(|| Ok(self.a * self.b))?;
        let d = cs.new_input_variable(|| Ok(self.a + self.b))?;
        let a = cs.new_witness_variable(|| Ok(self.a))?;
        let b = cs.new_witness_variable(|| Ok(self.b))?;
        cs.enforce_constraint(lc!() + a, lc!() + b, lc!() + c)?;
        cs.enforce_constraint(lc!() + a + b, lc!() + Variable::One, lc!() + d)?;
        Ok(())
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn be<F: PrimeField>(element: F) -> Vec<u8> {
    element.into_bigint().to_bytes_be()
}

fn g1(point: &G1Affine) -> Vec<u8> {
    [be(point.x), be(point.y)].concat()
}

fn g2(point: &G2Affine) -> Vec<u8> {
    [
        be(point.x.c0),
        be(point.x.c1),
        be(point.y.c0),
        be(point.y.c1),
    ]
    .concat()
}

#[test]
#[ignore = "rewrites the fixture"]
fn generate() {
    let mut rng = StdRng::seed_from_u64(20261123);
    let circuit = ProductAndSum {
        a: Fr::from(1234567u64),
        b: Fr::from(7654321u64),
    };
    let (proving_key, verifying_key) =
        Groth16::<Bn254>::circuit_specific_setup(circuit.clone(), &mut rng).unwrap();
    let public_inputs = [circuit.a * circuit.b, circuit.a + circuit.b];
    let proof = Groth16::<Bn254>::prove(&proving_key, circuit, &mut rng).unwrap();
    assert!(Groth16::<Bn254>::verify(&verifying_key, &public_inputs, &proof).unwrap());

    let mut key = [
        g1(&verifying_key.alpha_g1),
        g2(&verifying_key.beta_g2),
        g2(&verifying_key.gamma_g2),
        g2(&verifying_key.delta_g2),
        (verifying_key.gamma_abc_g1.len() as u32)
            .to_le_bytes()
            .to_vec(),
    ]
    .concat();
    for point in &verifying_key.gamma_abc_g1 {
        key.extend(g1(point));
    }
    std::fs::create_dir_all(fixtures()).unwrap();
    std::fs::write(fixtures().join("verifying_key.bin"), key).unwrap();
    std::fs::write(
        fixtures().join("proof.bin"),
        [g1(&proof.a), g2(&proof.b), g1(&proof.c)].concat(),
    )
    .unwrap();
    std::fs::write(
        fixtures().join("public_inputs.bin"),
        public_inputs
            .iter()
            .flat_map(|input| be(*input))
            .collect::<Vec<u8>>(),
    )
    .unwrap();
}

#[test]
fn fixture_verifies_for_its_public_inputs_only() {
    let read = |name: &str| std::fs::read(fixtures().join(name)).unwrap();
    let (key, proof, public_inputs) = (
        read("verifying_key.bin"),
        read("proof.bin"),
        read("public_inputs.bin"),
    );
    let started = std::time::Instant::now();
    assert!(groth16_check::verify(&key, &proof, &public_inputs));
    println!("verified natively in {:?}", started.elapsed());

    let mut other_inputs = public_inputs.clone();
    *other_inputs.last_mut().unwrap() ^= 1;
    assert!(!groth16_check::verify(&key, &proof, &other_inputs));

    let mut other_proof = proof;
    let c_start = other_proof.len() - 64;
    other_proof.swap(c_start, c_start + 32);
    assert!(!groth16_check::verify(&key, &other_proof, &public_inputs));
}
