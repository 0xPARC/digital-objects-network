//! SSZ merkleization (SHA-256), including the progressive trees of EIP-7916
//! and EIP-7495, plus single-leaf branches and generalized indices.
//!
//! Branches are sibling lists ordered from the leaf up to the root, and
//! generalized indices follow the consensus-specs convention: the root is 1
//! and the children of node `g` are `2g` and `2g + 1`.

use std::sync::OnceLock;

use alloy_primitives::B256;
use sha2::{Digest, Sha256};

pub const BYTES_PER_CHUNK: usize = 32;

const MAX_ZERO_DEPTH: usize = 64;

pub fn hash_pair(left: &B256, right: &B256) -> B256 {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    B256::from_slice(&hasher.finalize())
}

/// Root of a full binary tree of the given depth whose leaves are all zero.
pub fn zero_hash(depth: usize) -> B256 {
    static ZERO_HASHES: OnceLock<Vec<B256>> = OnceLock::new();
    ZERO_HASHES.get_or_init(|| {
        let mut hashes = vec![B256::ZERO];
        for depth in 1..=MAX_ZERO_DEPTH {
            let below = hashes[depth - 1];
            hashes.push(hash_pair(&below, &below));
        }
        hashes
    })[depth]
}

fn depth_for_leaves(num_leaves: usize) -> usize {
    assert!(
        num_leaves.is_power_of_two(),
        "leaf count must be a power of two"
    );
    num_leaves.trailing_zeros() as usize
}

/// Root of the binary tree with `num_leaves` leaves (a power of two), the
/// first of which are `chunks` and the rest zero.
pub fn merkleize(chunks: &[B256], num_leaves: usize) -> B256 {
    assert!(chunks.len() <= num_leaves, "more chunks than leaves");
    let depth = depth_for_leaves(num_leaves);
    if chunks.is_empty() {
        return zero_hash(depth);
    }
    let mut layer = chunks.to_vec();
    for level in 0..depth {
        layer = layer
            .chunks(2)
            .map(|pair| hash_pair(&pair[0], pair.get(1).unwrap_or(&zero_hash(level))))
            .collect();
    }
    layer[0]
}

/// Siblings of leaf `index` in the tree that `merkleize(chunks, num_leaves)`
/// builds.
pub fn merkle_branch(chunks: &[B256], num_leaves: usize, index: usize) -> Vec<B256> {
    assert!(index < num_leaves, "leaf index out of range");
    let depth = depth_for_leaves(num_leaves);
    let mut branch = Vec::with_capacity(depth);
    let mut layer = chunks.to_vec();
    let mut position = index;
    for level in 0..depth {
        branch.push(layer.get(position ^ 1).copied().unwrap_or(zero_hash(level)));
        layer = layer
            .chunks(2)
            .map(|pair| hash_pair(&pair[0], pair.get(1).unwrap_or(&zero_hash(level))))
            .collect();
        position /= 2;
    }
    branch
}

/// Where a chunk sits in a progressive tree: which subtree, the subtree's
/// leaf count, and the first chunk index the subtree holds.
struct ProgressiveSlot {
    subtree: usize,
    subtree_leaves: usize,
    subtree_start: usize,
}

fn progressive_slot(index: usize) -> ProgressiveSlot {
    let mut subtree = 0;
    let mut subtree_leaves = 1;
    let mut subtree_start = 0;
    while index >= subtree_start + subtree_leaves {
        subtree += 1;
        subtree_start += subtree_leaves;
        subtree_leaves *= 4;
    }
    ProgressiveSlot {
        subtree,
        subtree_leaves,
        subtree_start,
    }
}

pub fn merkleize_progressive(chunks: &[B256]) -> B256 {
    merkleize_progressive_from(chunks, 1)
}

fn merkleize_progressive_from(chunks: &[B256], num_leaves: usize) -> B256 {
    if chunks.is_empty() {
        return B256::ZERO;
    }
    let split = chunks.len().min(num_leaves);
    let head = merkleize(&chunks[..split], num_leaves);
    let tail = merkleize_progressive_from(&chunks[split..], num_leaves * 4);
    hash_pair(&head, &tail)
}

/// Siblings of chunk `index` in the tree that `merkleize_progressive(chunks)`
/// builds.
pub fn progressive_branch(chunks: &[B256], index: usize) -> Vec<B256> {
    assert!(index < chunks.len(), "chunk index out of range");
    let slot = progressive_slot(index);
    let subtree_end = (slot.subtree_start + slot.subtree_leaves).min(chunks.len());
    let mut branch = merkle_branch(
        &chunks[slot.subtree_start..subtree_end],
        slot.subtree_leaves,
        index - slot.subtree_start,
    );
    branch.push(merkleize_progressive_from(
        &chunks[subtree_end..],
        slot.subtree_leaves * 4,
    ));
    let mut earlier_subtrees = Vec::with_capacity(slot.subtree);
    let mut start = 0;
    let mut leaves = 1;
    for _ in 0..slot.subtree {
        earlier_subtrees.push(merkleize(&chunks[start..start + leaves], leaves));
        start += leaves;
        leaves *= 4;
    }
    branch.extend(earlier_subtrees.into_iter().rev());
    branch
}

/// Generalized index of chunk `index` below the root of a progressive tree.
pub fn progressive_gindex(index: usize) -> u64 {
    let slot = progressive_slot(index);
    let mut gindex: u64 = 1;
    for _ in 0..slot.subtree {
        gindex = gindex * 2 + 1;
    }
    gindex *= 2;
    gindex * slot.subtree_leaves as u64 + (index - slot.subtree_start) as u64
}

/// Generalized index of a path that descends through `gindices` in order,
/// each relative to the node the previous one reached.
pub fn concat_gindices(gindices: &[u64]) -> u64 {
    gindices.iter().fold(1, |path, &step| {
        let step_depth = gindex_depth(step);
        assert!(
            gindex_depth(path) + step_depth < 64,
            "generalized index overflows u64"
        );
        (path << step_depth) | (step ^ (1 << step_depth))
    })
}

pub fn gindex_depth(gindex: u64) -> u32 {
    assert!(gindex > 0, "generalized index is never zero");
    63 - gindex.leading_zeros()
}

/// Recomputes the root above `leaf` and compares it with `root`.
pub fn verify_branch(leaf: B256, branch: &[B256], gindex: u64, root: B256) -> bool {
    if gindex == 0 || branch.len() != gindex_depth(gindex) as usize {
        return false;
    }
    let computed = branch
        .iter()
        .enumerate()
        .fold(leaf, |node, (level, sibling)| {
            if (gindex >> level) & 1 == 1 {
                hash_pair(sibling, &node)
            } else {
                hash_pair(&node, sibling)
            }
        });
    computed == root
}

pub fn mix_in_length(root: B256, length: usize) -> B256 {
    hash_pair(&root, &uint_chunk(length as u64))
}

/// The chunk mixed into a progressive container root, with the first
/// `num_fields` bits set.
pub fn active_fields_chunk(num_fields: usize) -> B256 {
    assert!(
        (1..=256).contains(&num_fields),
        "progressive containers have 1 to 256 fields"
    );
    let mut chunk = [0u8; BYTES_PER_CHUNK];
    for bit in 0..num_fields {
        chunk[bit / 8] |= 1 << (bit % 8);
    }
    B256::from(chunk)
}

pub fn uint_chunk(value: u64) -> B256 {
    let mut chunk = [0u8; BYTES_PER_CHUNK];
    chunk[..8].copy_from_slice(&value.to_le_bytes());
    B256::from(chunk)
}

pub fn bool_chunk(value: bool) -> B256 {
    let mut chunk = [0u8; BYTES_PER_CHUNK];
    chunk[0] = value as u8;
    B256::from(chunk)
}

/// Splits bytes into chunks, zero-padding the last one.
pub fn pack_bytes(bytes: &[u8]) -> Vec<B256> {
    bytes
        .chunks(BYTES_PER_CHUNK)
        .map(|piece| {
            let mut chunk = [0u8; BYTES_PER_CHUNK];
            chunk[..piece.len()].copy_from_slice(piece);
            B256::from(chunk)
        })
        .collect()
}

/// Root of a fixed-length byte vector.
pub fn byte_vector_root(bytes: &[u8]) -> B256 {
    let chunks = pack_bytes(bytes);
    merkleize(&chunks, chunks.len().max(1).next_power_of_two())
}

/// Root of a bitvector of `num_bits` bits, given its serialized bytes.
pub fn bitvector_root(bytes: &[u8], num_bits: usize) -> B256 {
    let num_chunks = num_bits.div_ceil(256);
    merkleize(&pack_bytes(bytes), num_chunks.next_power_of_two())
}

pub fn container_root(field_roots: &[B256]) -> B256 {
    merkleize(field_roots, field_roots.len().next_power_of_two())
}

pub fn container_field_gindex(num_fields: usize, index: usize) -> u64 {
    (num_fields.next_power_of_two() + index) as u64
}

/// Root of a progressive container whose fields are all active.
pub fn progressive_container_root(field_roots: &[B256]) -> B256 {
    hash_pair(
        &merkleize_progressive(field_roots),
        &active_fields_chunk(field_roots.len()),
    )
}

/// Branch for field `index` of a progressive container whose fields are all
/// active.
pub fn progressive_container_field_branch(field_roots: &[B256], index: usize) -> Vec<B256> {
    let mut branch = progressive_branch(field_roots, index);
    branch.push(active_fields_chunk(field_roots.len()));
    branch
}

pub fn progressive_container_field_gindex(index: usize) -> u64 {
    concat_gindices(&[2, progressive_gindex(index)])
}

pub fn progressive_list_root(element_roots: &[B256]) -> B256 {
    mix_in_length(merkleize_progressive(element_roots), element_roots.len())
}

pub fn progressive_u64_list_root(values: &[u64]) -> B256 {
    let bytes: Vec<u8> = values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect();
    mix_in_length(merkleize_progressive(&pack_bytes(&bytes)), values.len())
}

/// Root of a progressive bitlist given its serialized bytes, which end with
/// the length-delimiting bit.
pub fn progressive_bitlist_root(serialized: &[u8]) -> Result<B256, BitlistError> {
    let last = *serialized.last().ok_or(BitlistError::Empty)?;
    if last == 0 {
        return Err(BitlistError::MissingDelimiter);
    }
    let delimiter_bit = 7 - last.leading_zeros() as usize;
    let num_bits = (serialized.len() - 1) * 8 + delimiter_bit;
    let mut bits = serialized.to_vec();
    *bits.last_mut().expect("checked non-empty") ^= 1 << delimiter_bit;
    bits.truncate(num_bits.div_ceil(8));
    Ok(mix_in_length(
        merkleize_progressive(&pack_bytes(&bits)),
        num_bits,
    ))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BitlistError {
    #[error("serialized bitlist is empty")]
    Empty,
    #[error("serialized bitlist does not end with a delimiting bit")]
    MissingDelimiter,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(count: usize) -> Vec<B256> {
        (0..count)
            .map(|value| uint_chunk(value as u64 + 1))
            .collect()
    }

    #[test]
    fn binary_branches_verify() {
        for count in [1, 2, 3, 5, 8] {
            let leaves = chunks(count);
            let num_leaves = 8;
            let root = merkleize(&leaves, num_leaves);
            for (index, leaf) in leaves.iter().enumerate() {
                let branch = merkle_branch(&leaves, num_leaves, index);
                let gindex = (num_leaves + index) as u64;
                assert!(verify_branch(*leaf, &branch, gindex, root));
                assert!(!verify_branch(B256::ZERO, &branch, gindex, root));
            }
        }
    }

    #[test]
    fn progressive_matches_spec_layout() {
        let leaves = chunks(6);
        let expected = hash_pair(
            &leaves[0],
            &hash_pair(
                &merkleize(&leaves[1..5], 4),
                &hash_pair(&merkleize(&leaves[5..6], 16), &B256::ZERO),
            ),
        );
        assert_eq!(merkleize_progressive(&leaves), expected);
    }

    #[test]
    fn progressive_branches_verify() {
        for count in [1, 2, 5, 6, 21, 22, 100] {
            let leaves = chunks(count);
            let root = merkleize_progressive(&leaves);
            for (index, leaf) in leaves.iter().enumerate() {
                let branch = progressive_branch(&leaves, index);
                assert!(verify_branch(
                    *leaf,
                    &branch,
                    progressive_gindex(index),
                    root
                ));
            }
        }
    }

    #[test]
    fn bitlist_strips_delimiter() {
        // Bits [1, 0, 1] followed by the delimiter at position 3.
        let root = progressive_bitlist_root(&[0b1101]).unwrap();
        let expected = mix_in_length(merkleize_progressive(&pack_bytes(&[0b101])), 3);
        assert_eq!(root, expected);
        // An empty bitlist is just the delimiter.
        let empty = progressive_bitlist_root(&[1]).unwrap();
        assert_eq!(empty, mix_in_length(B256::ZERO, 0));
        assert_eq!(
            progressive_bitlist_root(&[0]),
            Err(BitlistError::MissingDelimiter)
        );
    }
}
