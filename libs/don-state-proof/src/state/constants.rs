//! Values fixed by the pod2 and txlib versions this crate verifies against.
//! A test checks each against its source.

use plonky2::field::types::Field;
use pod2::middleware::{F, Hash};

/// The shrunk MainPod circuit's verifier data, serialized with pod2's gate
/// serializer.
pub const SHRUNK_MAIN_POD_VERIFIER_DATA: &[u8] =
    include_bytes!("constants/shrunk_main_pod_verifier_data.bin");

pub const TX_FINALIZED_BATCH_NAME: &str = "tx";
const TX_FINALIZED_BATCH_ID: [u64; 4] = [
    0xdb3d59181598b1e1,
    0x95c6ae4048cb7b01,
    0x479c463b246d7bc3,
    0xe29173739c68240b,
];
pub const TX_FINALIZED_INDEX: usize = 21;
const VDS_ROOT: [u64; 4] = [
    0xf73ff0bfdd56ec93,
    0x7bdc094c05fd234b,
    0x54500c80c37418f1,
    0xb168b0ea1f41e35c,
];

fn hash(limbs: [u64; 4]) -> Hash {
    Hash(limbs.map(F::from_canonical_u64))
}

pub fn tx_finalized_batch_id() -> Hash {
    hash(TX_FINALIZED_BATCH_ID)
}

/// Root of the set of verifier data a MainPod may recursively verify.
pub fn vds_root() -> Hash {
    hash(VDS_ROOT)
}
