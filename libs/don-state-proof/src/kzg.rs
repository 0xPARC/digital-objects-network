//! EIP-4844 blob KZG proof verification in pure Rust on zkcrypto's
//! `bls12_381`, so that a zkVM guest can patch in its accelerated build of
//! that crate.
//!
//! Follows `verify_blob_kzg_proof` from the Deneb polynomial commitments
//! spec: derive the Fiat-Shamir challenge from the blob and commitment,
//! evaluate the blob's polynomial at it, and check the proof with one
//! pairing equation. Of the trusted setup only the second G2 point is used.

use bls12_381::{G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt, Scalar};
use sha2::{Digest, Sha256};

pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
pub const BYTES_PER_FIELD_ELEMENT: usize = 32;
pub const BYTES_PER_BLOB: usize = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT;

const FIAT_SHAMIR_PROTOCOL_DOMAIN: &[u8; 16] = b"FSBLOBVERIFY_V1_";

/// `(BLS_MODULUS - 1) / FIELD_ELEMENTS_PER_BLOB` as little-endian limbs:
/// raising the spec's primitive root 7 to it gives a root of unity of order
/// `FIELD_ELEMENTS_PER_BLOB`.
const ROOT_OF_UNITY_EXPONENT: [u64; 4] = [
    0x0bfeffffffff00000,
    0x80553bda402fffe5,
    0xd483339d80809a1d,
    0x00073eda753299d7,
];
const PRIMITIVE_ROOT_OF_UNITY: u64 = 7;

/// `[tau]G2` from the Ethereum KZG ceremony, compressed.
const TAU_G2: [u8; 96] = hex_literal(
    b"b5bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d\
      2914e5870cb452d2afaaab24f3499f72185cbfee53492714734429b7b38608e2\
      3926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2",
);

const fn hex_literal<const N: usize>(hex: &[u8]) -> [u8; N] {
    const fn nibble(digit: u8) -> u8 {
        match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            _ => panic!("not a lowercase hex digit"),
        }
    }
    assert!(hex.len() == 2 * N, "hex length does not match the array");
    let mut bytes = [0u8; N];
    let mut byte_index = 0;
    while byte_index < N {
        bytes[byte_index] = nibble(hex[2 * byte_index]) << 4 | nibble(hex[2 * byte_index + 1]);
        byte_index += 1;
    }
    bytes
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KzgError {
    #[error("blob is {0} bytes, expected {BYTES_PER_BLOB}")]
    WrongBlobLength(usize),
    #[error("blob field element {0} is not below the BLS12-381 scalar modulus")]
    NonCanonicalFieldElement(usize),
    #[error("commitment is not a compressed G1 point in the prime-order subgroup")]
    InvalidCommitment,
    #[error("proof is not a compressed G1 point in the prime-order subgroup")]
    InvalidProof,
}

/// Whether `proof` shows that `commitment` is the KZG commitment to `blob`.
/// Malformed inputs are errors rather than a failed check.
pub fn verify_blob_kzg_proof(
    blob: &[u8],
    commitment: &[u8; 48],
    proof: &[u8; 48],
) -> Result<bool, KzgError> {
    let polynomial = blob_to_polynomial(blob)?;
    let commitment_point = Option::<G1Affine>::from(G1Affine::from_compressed(commitment))
        .ok_or(KzgError::InvalidCommitment)?;
    let proof_point =
        Option::<G1Affine>::from(G1Affine::from_compressed(proof)).ok_or(KzgError::InvalidProof)?;

    let challenge = compute_challenge(blob, commitment);
    let evaluation = evaluate_in_evaluation_form(&polynomial, &challenge);
    Ok(verify_kzg_proof(
        &commitment_point,
        &challenge,
        &evaluation,
        &proof_point,
    ))
}

fn blob_to_polynomial(blob: &[u8]) -> Result<Vec<Scalar>, KzgError> {
    if blob.len() != BYTES_PER_BLOB {
        return Err(KzgError::WrongBlobLength(blob.len()));
    }
    blob.as_chunks::<BYTES_PER_FIELD_ELEMENT>()
        .0
        .iter()
        .enumerate()
        .map(|(index, big_endian)| {
            let mut little_endian = *big_endian;
            little_endian.reverse();
            Option::from(Scalar::from_bytes(&little_endian))
                .ok_or(KzgError::NonCanonicalFieldElement(index))
        })
        .collect()
}

fn compute_challenge(blob: &[u8], commitment: &[u8; 48]) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(FIAT_SHAMIR_PROTOCOL_DOMAIN);
    hasher.update((FIELD_ELEMENTS_PER_BLOB as u128).to_be_bytes());
    hasher.update(blob);
    hasher.update(commitment);
    let digest: [u8; 32] = hasher.finalize().into();

    let mut wide_little_endian = [0u8; 64];
    wide_little_endian[..32].copy_from_slice(&digest);
    wide_little_endian[..32].reverse();
    Scalar::from_bytes_wide(&wide_little_endian)
}

/// The roots of unity of order `FIELD_ELEMENTS_PER_BLOB` in bit-reversed
/// order, the domain on which a blob lists its polynomial's evaluations.
fn bit_reversed_roots_of_unity() -> Vec<Scalar> {
    let root = Scalar::from(PRIMITIVE_ROOT_OF_UNITY).pow_vartime(&ROOT_OF_UNITY_EXPONENT);
    let mut roots = Vec::with_capacity(FIELD_ELEMENTS_PER_BLOB);
    let mut power = Scalar::one();
    for _ in 0..FIELD_ELEMENTS_PER_BLOB {
        roots.push(power);
        power *= root;
    }
    let index_bits = FIELD_ELEMENTS_PER_BLOB.trailing_zeros();
    (0..FIELD_ELEMENTS_PER_BLOB)
        .map(|index| roots[(index as u32).reverse_bits() as usize >> (32 - index_bits)])
        .collect()
}

/// Evaluates at `point` the polynomial whose values on the bit-reversed
/// roots of unity are `evaluations`, by the barycentric formula.
fn evaluate_in_evaluation_form(evaluations: &[Scalar], point: &Scalar) -> Scalar {
    let roots = bit_reversed_roots_of_unity();
    if let Some(index) = roots.iter().position(|root| root == point) {
        return evaluations[index];
    }

    let mut inverse_differences: Vec<Scalar> = roots.iter().map(|root| point - root).collect();
    batch_invert(&mut inverse_differences);
    let sum = evaluations
        .iter()
        .zip(&roots)
        .zip(&inverse_differences)
        .fold(Scalar::zero(), |sum, ((evaluation, root), inverse)| {
            sum + evaluation * root * inverse
        });

    let mut point_to_width = *point;
    for _ in 0..FIELD_ELEMENTS_PER_BLOB.trailing_zeros() {
        point_to_width = point_to_width.square();
    }
    let inverse_width = Scalar::from(FIELD_ELEMENTS_PER_BLOB as u64)
        .invert()
        .expect("the width is nonzero");
    sum * (point_to_width - Scalar::one()) * inverse_width
}

/// Replaces each element with its inverse using a single field inversion.
/// Every element must be nonzero.
fn batch_invert(values: &mut [Scalar]) {
    let mut prefix_products = Vec::with_capacity(values.len());
    let mut product = Scalar::one();
    for value in values.iter() {
        prefix_products.push(product);
        product *= value;
    }
    let mut inverse = product.invert().expect("all values are nonzero");
    for (value, prefix_product) in values.iter_mut().zip(prefix_products).rev() {
        let original = *value;
        *value = inverse * prefix_product;
        inverse *= original;
    }
}

/// Checks `e(commitment - [evaluation]G1, -G2) * e(proof, [tau]G2 - [point]G2) == 1`.
fn verify_kzg_proof(
    commitment: &G1Affine,
    point: &Scalar,
    evaluation: &Scalar,
    proof: &G1Affine,
) -> bool {
    let tau_g2 = G2Affine::from_compressed(&TAU_G2).expect("the ceremony point is valid");
    let tau_minus_point =
        G2Affine::from(G2Projective::from(tau_g2) - G2Affine::generator() * point);
    let commitment_minus_evaluation =
        G1Affine::from(G1Projective::from(commitment) - G1Affine::generator() * evaluation);
    let product = bls12_381::multi_miller_loop(&[
        (
            &commitment_minus_evaluation,
            &G2Prepared::from(-G2Affine::generator()),
        ),
        (proof, &G2Prepared::from(tau_minus_point)),
    ])
    .final_exponentiation();
    product == Gt::identity()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_of_unity_has_the_blob_width_as_order() {
        let roots = bit_reversed_roots_of_unity();
        let root = roots[FIELD_ELEMENTS_PER_BLOB / 2];
        let mut power = root;
        for _ in 1..FIELD_ELEMENTS_PER_BLOB.trailing_zeros() {
            power = power.square();
        }
        assert_ne!(power, Scalar::one());
        assert_eq!(power.square(), Scalar::one());
        assert_eq!(roots[0], Scalar::one());
    }

    #[test]
    fn evaluation_at_a_domain_point_is_the_listed_value() {
        let evaluations: Vec<Scalar> = (0..FIELD_ELEMENTS_PER_BLOB as u64)
            .map(Scalar::from)
            .collect();
        let roots = bit_reversed_roots_of_unity();
        assert_eq!(
            evaluate_in_evaluation_form(&evaluations, &roots[5]),
            evaluations[5]
        );
    }

    #[test]
    fn constant_polynomial_evaluates_to_its_constant_everywhere() {
        let constant = Scalar::from(42);
        let evaluations = vec![constant; FIELD_ELEMENTS_PER_BLOB];
        assert_eq!(
            evaluate_in_evaluation_form(&evaluations, &Scalar::from(123_456_789)),
            constant
        );
    }

    #[test]
    fn batch_invert_matches_single_inversions() {
        let mut values: Vec<Scalar> = (1..20u64).map(Scalar::from).collect();
        let expected: Vec<Scalar> = values.iter().map(|value| value.invert().unwrap()).collect();
        batch_invert(&mut values);
        assert_eq!(values, expected);
    }
}
