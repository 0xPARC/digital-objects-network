//! The DON payloads blobs carry: their decoding and the check of their
//! `TxFinalized` proof. Mirrors the synchronizer's blob parser byte for byte,
//! without its host-only dependencies.

use plonky2::{
    field::types::{Field, Field64},
    plonk::proof::{CompressedProof, CompressedProofWithPublicInputs},
    util::serialization::{Buffer, Read as _},
};
use pod2::{
    backends::plonky2::{mainpod::public_inputs, serialization::Pod2GateSerializer},
    middleware::{
        C, CustomPredicateBatch, CustomPredicateRef, D, F, Hash, Statement, Value,
        VerifierCircuitData,
        containers::{Array, Set},
    },
};

use super::constants;

const FIELD_ELEMENT_BYTES: usize = 32;
const BLOB_LENGTH_PREFIX_BYTES: usize = 8;
const PAYLOAD_MAGIC: u16 = 0xd10b;
const PLONKY2_PROOF_TYPE: u8 = 0;

/// What a DON payload changes, once its proof has been checked.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DonPayload {
    pub tx_final: Hash,
    /// The state the transaction was proved against.
    pub state_root: Hash,
    pub nullifiers: Vec<Hash>,
    pub created: Vec<Hash>,
}

/// Turns a blob into the payload it carries, or `None` when the blob is not a
/// well-formed DON payload with a valid proof.
pub trait PayloadParser {
    fn parse(&self, blob: &[u8]) -> Option<DonPayload>;
}

/// Undoes the "simple" blob encoding: a first field element holding the data
/// length, then 31 data bytes in each following field element.
pub fn decode_simple_blob(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 1 + BLOB_LENGTH_PREFIX_BYTES || !blob.len().is_multiple_of(FIELD_ELEMENT_BYTES)
    {
        return None;
    }
    let data_length = u64::from_be_bytes(
        blob[1..1 + BLOB_LENGTH_PREFIX_BYTES]
            .try_into()
            .expect("eight bytes"),
    ) as usize;
    let capacity = (blob.len() / FIELD_ELEMENT_BYTES - 1) * (FIELD_ELEMENT_BYTES - 1);
    if data_length > capacity {
        return None;
    }
    Some(
        blob.chunks(FIELD_ELEMENT_BYTES)
            .skip(1)
            .flat_map(|field_element| &field_element[1..])
            .copied()
            .take(data_length)
            .collect(),
    )
}

struct EncodedPayload {
    proof: CompressedProof<F, C, D>,
    payload: DonPayload,
}

fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    if bytes.len() < count {
        return None;
    }
    let (taken, rest) = bytes.split_at(count);
    *bytes = rest;
    Some(taken)
}

fn read_hash(bytes: &mut &[u8]) -> Option<Hash> {
    let mut elements = [F::ZERO; 4];
    for element in &mut elements {
        let value = u64::from_le_bytes(take(bytes, 8)?.try_into().expect("eight bytes"));
        if value >= F::ORDER {
            return None;
        }
        *element = F::from_canonical_u64(value);
    }
    Some(Hash(elements))
}

fn read_hashes(bytes: &mut &[u8]) -> Option<Vec<Hash>> {
    let count = take(bytes, 1)?[0];
    (0..count).map(|_| read_hash(bytes)).collect()
}

/// Decodes a payload. Bytes after the created list are ignored.
fn decode_payload(
    mut bytes: &[u8],
    common_data: &pod2::middleware::CommonCircuitData,
) -> Option<EncodedPayload> {
    let magic = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().expect("two bytes"));
    if magic != PAYLOAD_MAGIC || take(&mut bytes, 1)?[0] != PLONKY2_PROOF_TYPE {
        return None;
    }
    let mut buffer = Buffer::new(bytes);
    let proof = buffer.read_compressed_proof(common_data).ok()?;
    bytes = &bytes[buffer.pos()..];
    let tx_final = read_hash(&mut bytes)?;
    let state_root = read_hash(&mut bytes)?;
    let nullifiers = read_hashes(&mut bytes)?;
    let created = read_hashes(&mut bytes)?;
    Some(EncodedPayload {
        proof,
        payload: DonPayload {
            tx_final,
            state_root,
            nullifiers,
            created,
        },
    })
}

/// Parses blobs whose payload carries a shrunk MainPod proving `TxFinalized`.
pub struct ProofPayloadParser {
    verifier_data: VerifierCircuitData,
    tx_finalized: CustomPredicateRef,
    vds_root: Hash,
}

impl ProofPayloadParser {
    pub fn new() -> Self {
        let batch = CustomPredicateBatch::new_opaque(
            constants::TX_FINALIZED_BATCH_NAME.to_string(),
            constants::tx_finalized_batch_id(),
        );
        Self::with_predicate(CustomPredicateRef::new(
            batch,
            constants::TX_FINALIZED_INDEX,
        ))
    }

    /// A parser whose proofs must prove `tx_finalized` in place of txlib's
    /// predicate.
    pub fn with_predicate(tx_finalized: CustomPredicateRef) -> Self {
        let verifier_data = VerifierCircuitData::from_bytes(
            constants::SHRUNK_MAIN_POD_VERIFIER_DATA,
            &Pod2GateSerializer,
        )
        .expect("the embedded verifier data deserializes");
        Self {
            verifier_data,
            tx_finalized,
            vds_root: constants::vds_root(),
        }
    }

    /// The public statement a payload's proof must prove.
    pub fn finalized_statement(&self, payload: &DonPayload) -> Statement {
        let set_of = |hashes: &[Hash]| {
            Value::from(Set::new(
                hashes.iter().map(|hash| Value::from(*hash)).collect(),
            ))
        };
        Statement::Custom(
            self.tx_finalized.clone(),
            vec![
                Value::from(payload.state_root).into(),
                Value::from(payload.tx_final).into(),
                set_of(&payload.nullifiers).into(),
                set_of(&payload.created).into(),
            ],
        )
    }

    fn verifies(&self, proof: CompressedProof<F, C, D>, statement: &Statement) -> bool {
        let statements_root = Array::new(vec![Value::from(statement.hash())]).commitment();
        let proof_with_public_inputs = CompressedProofWithPublicInputs {
            proof,
            public_inputs: public_inputs(statements_root, self.vds_root, true),
        };
        let common = &self.verifier_data.common;
        let Ok(proof) = proof_with_public_inputs
            .decompress(&self.verifier_data.verifier_only.circuit_digest, common)
        else {
            return false;
        };
        self.verifier_data.verify(proof).is_ok()
    }
}

impl Default for ProofPayloadParser {
    fn default() -> Self {
        Self::new()
    }
}

impl PayloadParser for ProofPayloadParser {
    fn parse(&self, blob: &[u8]) -> Option<DonPayload> {
        let bytes = decode_simple_blob(blob)?;
        let EncodedPayload { proof, payload } = decode_payload(&bytes, &self.verifier_data.common)?;
        let statement = self.finalized_statement(&payload);
        self.verifies(proof, &statement).then_some(payload)
    }
}
