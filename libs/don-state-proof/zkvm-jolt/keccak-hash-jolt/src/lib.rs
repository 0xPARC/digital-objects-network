//! The part of `keccak-hash` plonky2 uses, computed with Jolt's Keccak-256
//! inline so a guest's Keccak hashing is proved as inline sequences.

#![no_std]

pub use primitive_types::H256;

pub fn keccak<T: AsRef<[u8]>>(input: T) -> H256 {
    H256(jolt_inlines_keccak256::Keccak256::digest(input.as_ref()))
}
