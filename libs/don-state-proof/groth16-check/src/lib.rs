//! Groth16 verification over BN254 with `substrate-bn`, the crate the zkVMs
//! ship accelerated forks of.
//!
//! Byte layout, all field elements big-endian 32 bytes: a G1 point is `x || y`,
//! a G2 point is `x.c0 || x.c1 || y.c0 || y.c1`. A verifying key is
//! `alpha_g1 || beta_g2 || gamma_g2 || delta_g2 || ic_count (u32 LE) || ic...`;
//! a proof is `a (G1) || b (G2) || c (G1)`; public inputs are concatenated
//! scalars.

use substrate_bn::{AffineG1, AffineG2, Fq, Fq2, Fr, G1, G2, Gt, pairing_batch};

const SCALAR: usize = 32;

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Option<&[u8]> {
        if self.0.len() < count {
            return None;
        }
        let (taken, rest) = self.0.split_at(count);
        self.0 = rest;
        Some(taken)
    }

    fn fq(&mut self) -> Option<Fq> {
        Fq::from_slice(self.take(SCALAR)?).ok()
    }

    fn g1(&mut self) -> Option<G1> {
        let (x, y) = (self.fq()?, self.fq()?);
        AffineG1::new(x, y).ok().map(Into::into)
    }

    fn g2(&mut self) -> Option<G2> {
        let x = Fq2::new(self.fq()?, self.fq()?);
        let y = Fq2::new(self.fq()?, self.fq()?);
        AffineG2::new(x, y).ok().map(Into::into)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
}

/// Whether `proof` is a valid Groth16 proof for `public_inputs` under
/// `verifying_key`. Malformed bytes, including points off their curve or
/// subgroup, do not verify.
pub fn verify(verifying_key: &[u8], proof: &[u8], public_inputs: &[u8]) -> bool {
    check(verifying_key, proof, public_inputs).unwrap_or(false)
}

fn check(verifying_key: &[u8], proof: &[u8], public_inputs: &[u8]) -> Option<bool> {
    let mut key = Reader(verifying_key);
    let alpha = key.g1()?;
    let beta = key.g2()?;
    let gamma = key.g2()?;
    let delta = key.g2()?;
    let ic_count = key.u32()? as usize;
    let ic = (0..ic_count)
        .map(|_| key.g1())
        .collect::<Option<Vec<G1>>>()?;
    if !key.0.is_empty() || public_inputs.len() != (ic_count.checked_sub(1)?) * SCALAR {
        return None;
    }

    let mut proof = Reader(proof);
    let (a, b, c) = (proof.g1()?, proof.g2()?, proof.g1()?);
    if !proof.0.is_empty() {
        return None;
    }

    let mut public_combination = ic[0];
    for (input, point) in public_inputs.as_chunks::<SCALAR>().0.iter().zip(&ic[1..]) {
        public_combination = public_combination + *point * Fr::from_slice(input).ok()?;
    }
    // e(a, b) = e(alpha, beta) e(public, gamma) e(c, delta), as one product.
    let product = pairing_batch(&[
        (-a, b),
        (alpha, beta),
        (public_combination, gamma),
        (c, delta),
    ]);
    Some(product == Gt::one())
}

#[cfg(test)]
mod tests {
    use super::*;

    const G1_BYTES: usize = 2 * SCALAR;
    const G2_BYTES: usize = 4 * SCALAR;

    #[test]
    fn malformed_bytes_do_not_verify() {
        assert!(!verify(&[], &[], &[]));
        assert!(!verify(
            &[0; G1_BYTES + 3 * G2_BYTES + 4],
            &[0; 2 * G1_BYTES + G2_BYTES],
            &[]
        ));
    }
}
