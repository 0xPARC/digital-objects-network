//! Verification of a compressed shrunk MainPod proof against the statement it
//! proves, generic over the shrink circuit's outer configuration: the current
//! Poseidon one or the small-keccak one (Keccak, rate 1/64, 22 bits of
//! grinding, 13 queries).

use anyhow::{Result, anyhow, ensure};
use plonky2::{
    field::types::Field,
    plonk::{
        circuit_data::VerifierCircuitData,
        config::{GenericConfig, KeccakGoldilocksConfig},
        proof::CompressedProofWithPublicInputs,
    },
};
use pod2::{
    backends::plonky2::{mainpod::public_inputs, serialization::Pod2GateSerializer},
    middleware::{C, D, F, Hash, Value, containers::Array},
};
use serde::{Deserialize, Serialize};

/// The outer configuration a shrunk proof was made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShrinkConfig {
    Poseidon,
    SmallKeccak,
}

/// Inputs to [`verify_shrunk_proof`], as bytes that cross into a zkVM guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShrunkProofInput {
    pub config: ShrinkConfig,
    /// Verifier circuit data, serialized with pod2's gate serializer.
    pub verifier_data: Vec<u8>,
    /// The compressed proof with its public inputs, as plonky2 serializes it.
    pub proof: Vec<u8>,
    /// Hash of the one public statement the MainPod proves.
    pub statement_hash: [u64; 4],
    pub vds_root: [u64; 4],
}

fn hash(limbs: [u64; 4]) -> Hash {
    Hash(limbs.map(F::from_canonical_u64))
}

fn verify<OuterC: GenericConfig<D, F = F>>(input: &ShrunkProofInput) -> Result<()> {
    let verifier_data =
        VerifierCircuitData::<F, OuterC, D>::from_bytes(&input.verifier_data, &Pod2GateSerializer)
            .map_err(|error| anyhow!("verifier data: {error:?}"))?;
    let compressed = CompressedProofWithPublicInputs::<F, OuterC, D>::from_bytes(
        input.proof.clone(),
        &verifier_data.common,
    )?;
    let statements_root = Array::new(vec![Value::from(hash(input.statement_hash))]).commitment();
    ensure!(
        compressed.public_inputs == public_inputs(statements_root, hash(input.vds_root), true),
        "the proof is not of the given statement"
    );
    let proof = compressed.decompress(
        &verifier_data.verifier_only.circuit_digest,
        &verifier_data.common,
    )?;
    verifier_data.verify(proof)
}

/// Decompresses and verifies the proof, checking that its public inputs commit
/// to the given statement.
pub fn verify_shrunk_proof(input: &ShrunkProofInput) -> Result<()> {
    match input.config {
        ShrinkConfig::Poseidon => verify::<C>(input),
        ShrinkConfig::SmallKeccak => verify::<KeccakGoldilocksConfig>(input),
    }
}
