//! The input of the `don-shrunk-guest` guest, encoded as the guest decodes it:
//! these mirror `don_state_proof::state::shrunk::{ShrinkConfig,
//! ShrunkProofInput}` field for field, so their postcard bytes are the same.

use serde::Serialize;

#[derive(Serialize, Clone, Copy)]
pub enum ShrinkConfig {
    Poseidon,
    SmallKeccak,
}

#[derive(Serialize)]
pub struct ShrunkProofInput {
    pub config: ShrinkConfig,
    pub verifier_data: Vec<u8>,
    pub proof: Vec<u8>,
    pub statement_hash: [u64; 4],
    pub vds_root: [u64; 4],
}

const FIXTURES: &str =
    "/home/user/git/digital-objects-network/libs/don-state-proof/tests/fixtures/shrunk";

fn limbs(bytes: &[u8]) -> [u64; 4] {
    std::array::from_fn(|index| {
        u64::from_le_bytes(bytes[index * 8..index * 8 + 8].try_into().expect("eight bytes"))
    })
}

/// The postcard-encoded guest input for the fixture of `name`
/// (`poseidon` or `small-keccak`).
pub fn shrunk_input(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let config = match name {
        "poseidon" => ShrinkConfig::Poseidon,
        "small-keccak" => ShrinkConfig::SmallKeccak,
        other => return Err(format!("unknown shrink config {other}").into()),
    };
    let directory = std::path::Path::new(FIXTURES).join(name);
    let read = |file: &str| std::fs::read(directory.join(file));
    let input = ShrunkProofInput {
        config,
        verifier_data: read("verifier.bin")?,
        proof: read("proof.bin")?,
        statement_hash: limbs(&read("statement_hash.bin")?),
        vds_root: limbs(&read("vds_root.bin")?),
    };
    Ok(postcard::to_stdvec(&input)?)
}
