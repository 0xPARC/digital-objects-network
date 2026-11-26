# Proving the DON state of an Ethereum block in a zkVM

Status: implemented. The step runs in the RISC Zero executor; proving and chaining receipts are not done yet. See
"Implementation" and "Measurements" at the end.

## Goal

Link an Ethereum execution block, identified by its `block_hash`, to the DON state it produces, identified by the
hash of its `StateHeader` (`libs/txlib/src/lib.rs`). The link is a zkVM proof of a pure function. The function
recomputes everything the synchronizer computes when it derives that state, including verifying each DON payload's
plonky2 proof.

The crate already has the first part: `blobs_sent_to` (`src/blobs.rs`) rebuilds the block hash from `BlockMetadata`
over a recomputed transactions trie. It collects the blob versioned hashes of the transactions sent to the DON
address, and checks each supplied blob against its hash with a pure-Rust KZG verifier (`src/kzg.rs`).

## What has to be reproduced

The reference is `StateMachine::derive_slot_state` and `apply_payload` in `services/synchronizer/src/state_machine.rs`.

### One state per canonical EL block

Every canonical execution block produces one state, even one with no DON blobs. The new header is:

```
StateHeader {
    block_number, block_timestamp,          // from the EL header
    block_hash: b256_to_hash(el_block_hash), // libs/pod2utils/src/lib.rs
    created_root, nullifiers_root,           // after applying this block's payloads
    prior_state_history_root,                // history before this state
}
```

Its hash is the commitment of a pod2 `Array` over those six fields (`StateHeader::hash`): a Poseidon/Goldilocks
sparse Merkle tree. After the header is built, its hash is appended to the state history `Array` at index
`state_root_count`. The next block's `prior_state_history_root` is that new history root.

### Blobs

The DON's blobs come from type-3 transactions whose `to` is the DON address. They are taken in block order, and
within a transaction in the order of its versioned hashes. This is the same selection `blobs_sent_to` makes.

### Per blob

Any failure below skips the whole blob and leaves the state untouched. The block is never rejected because of a blob.

1. Decode the blob (`decode_simple_blob`, `libs/payload/src/blob.rs`), then the payload (`Payload::from_bytes`,
   `libs/payload/src/payload.rs`). The payload holds: proof, `tx_final`, grounding `state_root`, nullifiers,
   created commitments.
2. Verify the payload's shrunk MainPod against the statement
   `TxFinalized(state_root, tx_final, Set(nullifiers), Set(created))` (`verify_shrunk_main_pod`,
   `libs/payload/src/proof.rs`).
3. Check grounding: `state_root` must be the root of an earlier state, with
   `block_number - grounding_block_number <= MAX_STATE_ROOT_AGE_BLOCKS`.
4. Check that no created commitment repeats within the payload or already exists in `created`.
5. Check that no nullifier repeats within the payload or already exists in `nullifiers`.
6. Apply: append each created commitment to the `created` Array at index `created_count`, and insert each nullifier
   into the `nullifiers` Set.

## Design

### Step function

One guest execution proves one EL block:

```rust
fn derive_block_state(
    prev: &ChainState,
    block: &BlockMetadata,   // header fields, transactions, blobs with KZG proofs
    destination: Address,    // the DON address
    witness: &BlockWitness,  // partial Merkle trees, see below
) -> Result<ChainState, Error>
```

**Public outputs:**
- the commitment of `prev`;
- the commitment of the new `ChainState`;
- the raw EL `block_hash`;
- its `parent_hash`.

**Chaining:** the step checks `block.parent_hash == prev.block_hash`, so consecutive steps follow the EL chain.
Steps are chained by recursion or aggregation in the zkVM.

**Genesis:** the first step has no `prev` and starts from empty roots. It sits at the block the synchronizer starts
from (`INIT_START_SLOT`).

### Carried state

`ChainState` is what the guest carries from block to block. It holds more than the `StateHeader`:

| Field | Why |
|---|---|
| `header: StateHeader` | The state being proved. |
| `block_hash: B256` | `b256_to_hash` reduces each limb mod p, so the header's copy is not injective. Chain on the raw hash. |
| `created_count`, `nullifier_count`, `state_root_count` | Appending to an `Array` needs the next index, and the roots don't commit to counts. |
| `history_root` | The state history including this state; the next header's `prior_state_history_root`. |
| `created_by_value_root` | A pod2 `Set` of every created commitment. |
| `history_by_root_root` | A pod2 `Dictionary` from state root to its block number. |

**Why the last two exist.** The protocol's `created` and history containers are `Array`s keyed by index, but two
checks look things up by value:
- whether a commitment was already created;
- which block a grounding root belongs to.

The synchronizer answers both from Postgres indices that aren't part of the committed state. The two value-keyed
trees answer them from committed state. They exist only in the guest's chain, so neither the `StateHeader` nor any
protocol container changes. Each is updated whenever its index-keyed twin is.

### Witness: partial Merkle trees

The guest runs the real derivation on ordinary pod2 containers: `Array`/`Set`/`Dictionary::from_db`, then
`contains`, `get`, `insert` and `commitment`. The containers' database holds only the parts of each tree that this
block touches. Inserts write their new nodes into the same in-memory database, and the normal pod2 code recomputes
every root.

**Why not one Merkle proof per check:**
- **No censorship.** Every outcome, accepted or rejected, is computed, so the prover never supplies a "reason".
  With per-check proofs, each rejection would need its own proof, and any missing case is a censorship hole.
- **No duplicated hashing.** Nodes shared between accesses (the upper levels of each tree) are supplied and hashed
  once.
- **Same code as the synchronizer.** The guest runs the same container code, which keeps the two easy to compare.

**The `PartialDb` type.** pod2 reads its trees through two trait layers:
- `merkletree::db::{Read, TX, DB}` for tree nodes;
- `middleware::db::{Read, TX, DB}` for value preimages and container kinds.

The synchronizer implements both for RocksDB (`services/synchronizer/src/container_db.rs`). The guest's
`PartialDb` implements both over in-memory maps. pod2 trusts whatever its database returns, so `PartialDb` must
authenticate everything it loads:

- **Nodes are keyed by the hash the guest computes.** `load_node` returns stored nodes as-is, and `Node::hash()`
  returns a cached field rather than rehashing. So the witness carries only node contents: `(key, value)` for a
  leaf, `(left, right)` for an intermediate. The guest rebuilds each node with `Leaf::new` or `Intermediate::new`,
  which compute the Poseidon hash, and stores it under that hash.
  - A forged node can't be reached from a genuine root.
  - A missing node makes the step fail, which affects liveness only and never produces a wrong root.
- **Values are checked against their raw form.** A value preimage is accepted only if `value.raw()` equals the key
  it is stored under. Every value in the DON's containers is flat (an int or a hash), so no nested container is
  ever loaded through a value.
- **Container kinds come from the guest, never the witness.** A root doesn't commit to its container kind. The guest
  sets the kinds itself:
  - `created` and the history: `Array`;
  - `nullifiers` and `created_by_value`: `Set`;
  - `history_by_root`: `Dictionary`.

**Building the witness on the host.** Run the same derivation against the synchronizer's RocksDB, through a wrapper
that records every node and value the code reads. The recording is the witness. Two reasons to prefer this over
predicting which leaves will be touched:
- It can't miss a node. For example, when an insert's path diverges from an existing leaf, pod2 reads that leaf.
- It stays correct if pod2's tree internals change.

### Plonky2 verification inside the guest

For each payload the guest builds the statement
`Statement::Custom(TxFinalized, [state_root, tx_final, Set(nullifiers), Set(created)])` (`payload.rs`). It computes
the public inputs `public_inputs(Array[statement.hash()].commitment(), DEFAULT_VD_SET.root(), true)` (`proof.rs`)
and verifies the compressed proof.

These are fixed when the guest image is built:
- the shrunk circuit's `VerifierOnlyCircuitData` and `CommonCircuitData`, taken from
  `cache_get_shrunk_main_pod_circuit_data`;
- the `TxFinalized` predicate, from `txlib::predicates::module()`;
- `DEFAULT_VD_SET.root()`.

Changing pod2, txlib or the shrink circuit changes the guest image.

**Main risk: cost.** This needs pod2's middleware, its Merkle tree and Poseidon, and the plonky2 verifier, all
building for a RISC-V guest without `disk_cache`, `rayon` or other host-only features. No zkVM has Goldilocks or
Poseidon precompiles. A single plonky2 verification is expected to cost on the order of 1e8 cycles, and has to be
measured.

### Computed, not checked

The guest computes everything it can and outputs it: the block hash, the transactions trie, the list of DON blobs,
each payload's decoding, statement and proof verification, every container update and the new header hash. The only
inputs it accepts on trust are the witness nodes and values, and each of those is authenticated by its hash.

## Out of scope and known gaps

- **Canonicity of the EL chain.** A proof chain shows "these states follow from these blocks". Whether the last
  block is canonical must be established separately, for example with a beacon light client.
- **Blob order.** The synchronizer fetches blobs from the archiver or beacon and assumes they come back in commitment
  order. The guest takes them in transaction order, which agrees by construction, and verifies each one with KZG.
  The synchronizer trusts the archiver here.
- **Blob padding.** `decode_simple_blob` doesn't check that each field element's leading byte is zero. The guest
  must decode exactly like the synchronizer, or both must change together.

## Milestones

1. **Spike.** Build pod2's Merkle tree, Poseidon and the plonky2 verifier for a RISC-V zkVM guest. Measure the
   cycles for one shrunk-MainPod verification.
2. **Host-side `derive_block_state`.** Includes `PartialDb`, the auxiliary trees and the recording witness builder.
   Test it against `StateMachine::derive_slot_state`: `MockBlobParser` cases for speed, plus one `#[ignore]`d
   real-proof case.
3. **Guest wrapper and chaining.** The guest program, the chaining of steps, and the genesis step.

## Implementation

| Part | Where |
|---|---|
| Step function and carried state (`ChainState`, `apply_block`, `derive_block_state`) | `src/state/mod.rs` |
| Blob and payload decoding, and the `TxFinalized` proof check | `src/state/payload.rs` |
| Constants embedded in the guest, plus a test that checks each against its source | `src/state/constants.rs`, `tests/constants.rs` |
| Witness, partial DB (`BlockWitness::into_db`), recording DB (`RecordingDb`) | `src/state/witness.rs` |
| Guest entry point (`run_step`) | `src/state/step.rs` |
| RISC Zero guest and host | `zkvm/` (its own workspace; see its README) |

**Departures from the design above:**
- **State root to block number** is a pod2 `Dictionary`, `state_blocks`, keyed by the root's 64-hex-digit string.
  pod2's generic `Container::insert` is private, and a raw `MerkleTree` can't commit through the middleware DB.
- **Witness values** use a small enum (int, string, untyped). pod2's `Value` serializes as an untagged enum, which
  binary formats can't read back.
- **The `TxFinalized` predicate** is rebuilt in the guest from an opaque batch (batch id and index). A test confirms
  that statements built this way hash the same as statements built from txlib's full predicate. So the guest never
  compiles podlang.

**Checks:**
- `tests/state_parity.rs` pins the copied code to the originals: the block-hash conversion, the header hash, the
  grounding age, and blob decoding. It also checks the parser against a real shrunk MainPod.
- `tests/state_witness.rs`: derivation from the recorded witness alone matches the full-tree derivation for every
  outcome. A missing or forged witness node makes the step fail.
- `tests/sepolia.rs`: a real Sepolia DON payload, sent to `0x4343...4343`, decodes and verifies against txlib's
  `TxFinalized`.
- `services/synchronizer/src/state_machine.rs` `matches_the_don_state_proof_derivation` compares this derivation
  with `StateMachine::derive_slot_state` block by block: state root, every container root and count, and each blob's
  outcome. It has not been run yet: the synchronizer doesn't build on a machine whose only OpenSSL is 4.0, which
  `openssl-sys` 0.9.111 rejects.

## Measurements

RISC Zero executor (r0vm 3.1.0), cycles:

| Work | Cycles |
|---|---|
| Decompress one shrunk MainPod proof | 217 M |
| Verify it | 214 M |
| Insert into a pod2 `Set` | ~0.5 M |
| Step for Sepolia block 12175780 (126 transactions, one real DON payload with its proof verified) | 744 M |
| Step for a child block with no blobs | 2.8 M |

**Proving one payload's check.** This proves `ProofPayloadParser::parse` on the Sepolia DON blob, run by
`zkvm/host/tests/segment_timing.rs`:
- **Size:** 436 M cycles in 447 segments of 2^20 cycles.
- **Speed:** on a Ryzen 9 9950X3D (CPU only, 32 threads), each segment takes **36.2 s** (16 measured, spread under
  2%). That is about 29 kHz.
- **Total:** **about 4.5 hours** (447 x 36.2 s = 16,160 s) for the composite receipt, before any compression to
  succinct or Groth16.

**The same check on Jolt (Akita lattice commitments, RV64IMAC)**, with `zkvm-jolt/` on the same CPU:
- **Size:** 161 M cycles, 2.7x fewer than RV32, padded to a single 2^28 trace.
- **Memory:** proving that trace needs more than the ~20 GB this machine has free; the prover was stopped at
  18.6 GB and still growing.
- **Scaling:** proving the same program at smaller trace lengths (Poseidon permutations replacing the check) took
  6.9 s, 8.2 s, 9.8 s and 15.4 s at 2^22 to 2^25, with ~17-18 GB peak memory throughout. Each proof is ~100-110
  KB and verifies in ~15 ms.
- **Extrapolation:** about 1.5-2 minutes to prove the full check, given enough memory.

**The same check on classic Jolt (Dory over BN254)**, with `zkvm-jolt/don-payload-dory`, same program and machine:
- **Scaling:** proving took 9.3 s, 14.3 s, 26.0 s, 56.7 s and 99.7 s at 2^22 to 2^26, roughly doubling per
  doubling.
- **Memory:** grew linearly, from 1.6 GB to 15.6 GB peak. 2^27 exceeded the ~20 GB available.
- **Proofs:** ~95-100 KB, verifying in ~80 ms.
- **Extrapolation to the full check's 2^28 trace:** about 6.5-7 minutes of proving plus ~2 minutes of
  preprocessing, needing ~60 GB of memory.

**The same check on ZisK v1.4.0-alpha (RV64IMA)**, with `zkvm-zisk/`:
- **Execution:** the check runs in 147,329,834 steps (1.3 s in `ziskemu`) and commits the payload's real `tx_final`.
- **Proving:** not possible on this machine. The per-program setup loads the 19 GB proving key and allocates fixed
  trace buffers (7.3 GB basic, 2.7 GB recursive). The kernel killed it at 20.2 GB, so a smaller program can't be
  proven here either.

**Verifying the compressed shrunk proof: current vs small-keccak.** Small-keccak is Keccak, rate 1/64, 22 bits of
proof-of-work and 13 queries; see `keccak_shrink_config` in `libs/payload/src/shrink.rs`. The guest is
`state::shrunk::verify_shrunk_proof` on the fixtures in `tests/fixtures/shrunk`, and Keccak is accelerated in
every zkVM:
- **RISC Zero:** the `risc0/tiny-keccak` patch.
- **Jolt:** a `keccak-hash` shim on the `jolt-inlines-keccak256` inline.

| zkVM | Current: cycles | Small-keccak: cycles | Small-keccak: proving | Peak RAM |
|---|---|---|---|---|
| RISC Zero 3.1 | 433.1 M (444 segments) | 23.9 M (26 segments) | 17 min 28 s, full composite receipt | 9.7 GB |
| Lattice Jolt (Akita) | 156.6 M | 29.3 M (2^25) | 17.8 s, full | 17.7 GB |
| Classic Jolt (Dory) | 156.6 M | 29.3 M (2^25) | 55.8 s + 28.3 s preprocessing, full | 8.4 GB |

Without acceleration, small-keccak takes 74.3 M cycles in RISC Zero and 43.6 M in Jolt.

**On ZisK v1.4.0-alpha** (`zkvm-zisk/don-shrunk`, Keccak on its `keccakf` precompile through ZisK's `tiny-keccak`
patch), the verification takes:
- current config: 145.0 M steps;
- small-keccak: 8.5 M steps (23.2 M without the precompile).

Proving didn't fit on this machine. Prover initialization reaches 27.7 GB before executing anything (19 GB key,
7.3 GB basic and 2.7 GB recursive trace buffers), and neither `--minimal-memory` nor fewer streams and witness
threads reduce it.

**Verifying a Groth16 proof over BN254 instead.** The guest runs `groth16-check::verify`, which checks the pairing
equation with `substrate-bn`. The fixture is a 256-byte proof with two public inputs, generated with arkworks
(`groth16-check/tests/fixtures`). Cycles (steps for ZisK):

| zkVM | BN254 acceleration | Groth16, accelerated | Groth16, software | Small-keccak, accelerated |
|---|---|---|---|---|
| RISC Zero 3.1 | `risc0/paritytech-bn` (`risc0_bigint2` for Fp and Fq2 multiplication) | 43.3 M (45 segments) | 258.9 M | 23.9 M |
| Jolt | none (no BN254 inline) | -- | 67.6 M (2^27) | 29.3 M |
| ZisK 1.4.0-alpha | `zisk-patch-bn` (BN254 precompiles) | 0.80 M | 65.4 M | 8.5 M |

**ZisK steps understate precompile work.** Each precompile call is one step, but it is proven in its own AIR.
`ziskemu -X` reports ZisK's cost model, which includes them:

| ZisK | Steps | Main | Opcodes | Precompiles | Memory | Fixed base | Total cost |
|---|---|---|---|---|---|---|---|
| Current shrunk proof | 145.0 M | 8,988 M | 5,644 M | 12 M | 226 M | 285 M | 15,155 M |
| Small-keccak | 8.5 M | 528 M | 205 M | 149 M (Keccak-f 136 M) | 75 M | 285 M | 1,242 M |
| Groth16 | 0.80 M | 49 M | 3 M | 88 M (BN254 Fq2 53 M, DMA 34 M) | 55 M | 285 M | 481 M |

By cost, Groth16 is 2.6x cheaper than small-keccak, not the 10.7x its steps suggest, and small-keccak is 12x
cheaper than the current config, not 17x. RISC Zero's Keccak accelerator is likewise a separate circuit, and its
cost is inside the measured 17.5 min. RISC Zero's `bigint2` calls and Jolt's inlines are already counted in
cycles.

**On SP1 v6.10.0 (RV64IM)** (`zkvm-sp1/don-shrunk`, Keccak on its `KECCAK_PERMUTE` precompile through
`sp1-patches/tiny-keccak`):

| Config | Instructions, precompile | Instructions, software | `KECCAK_PERMUTE` calls |
|---|---|---|---|
| Current shrunk proof | 153.8 M | 153.8 M | 0 |
| Small-keccak | 15.8 M | 37.4 M | 3,282 |

The precompile's own table rows are not in the instruction count. Core proving didn't fit on this machine: the
prover reached 22.9 GB with SP1's default worker pools and 24.0 GB with every `SP1_WORKER_*` pool set to 1, within
30 s, before finishing a shard.

**Small-keccak on a GPU.** The machine was a RunPod pod with a 2g.48gb MIG slice of an RTX PRO 6000 Blackwell
(sm_120, 48 GB VRAM), CUDA 13.2, 94 GB RAM and about 14 CPUs. The guests and inputs are the same as above:

| zkVM | Output | Proving | Proof size | Host peak RAM | One-time cost |
|---|---|---|---|---|---|
| RISC Zero 3.1 (`cuda` feature) | composite receipt, 26 segments | 37.9 s (CPU: 17 min 28 s) | 7,533,348 B | 0.9 GB | -- |
| ZisK 1.4.0-alpha (`cargo-zisk-gpu prove -g`) | aggregated `vadcop_final` STARK | 13.0 s | 412,800 B | 21.0 GB | 18.5 min setup (43.9 GB RAM); 6.2 min prover start |
| SP1 6.10.0 (`cuda` feature, `sp1-gpu-server`) | core (shards) | 3.7 s | 5,971,176 B | 16.4 GB | 9 s setup |
| SP1 6.10.0 | compressed (one proof) | 5.8 s | 1,272,570 B | 17.2 GB | 9 s setup |

Details for each row:
- **ZisK's 13.0 s:**
  - execution: 0.2 s;
  - 16 inner proofs: 9.9 s;
  - final aggregation: 2.0 s.
- **ZisK's setup** builds the guest-independent constant trees of the proving key, which add more than 30 GB on
  disk. Prover start loads them and rebuilds them on the GPU.
- **SP1's RAM** is that of `sp1-gpu-server`. This is a prebuilt release binary that the SDK downloads; it needs
  the CUDA 12 runtime.

**Groth16 verification on the same GPU.** Each zkVM proves the verification of the Groth16 fixture
(`groth16-check`), with its own BN254 acceleration and no final SNARK wrap. SP1's guest uses
`sp1-patches/bn` (tag `patch-0.6.0-sp1-6.10.0-substrate-bn-r1`); it takes 4.26 M instructions and 133 K BN254
precompile calls, against 70.8 M instructions in software.

| zkVM | Trace | Proving | Proof size | Host peak RAM |
|---|---|---|---|---|
| RISC Zero 3.1 | 46.3 M cycles, 45 segments | composite 55.1 s, then succinct recursion 27.3 s (82.3 s total) | 12,615,916 B, then 222,668 B | 0.8 GB |
| ZisK 1.4.0-alpha | 0.80 M steps (cost 481 M) | 10.4 s, aggregated `vadcop_final` | 412,800 B | 20.4 GB |
| SP1 6.10.0 | 4.26 M instructions | core 4.0 s; compressed 4.7 s | 7,215,498 B; 1,272,570 B | 14.0 GB; 14.5 GB |

Comparing single-proof outputs with the small-keccak workload: SP1 compressed goes from 5.8 s to 4.7 s, ZisK from
13.0 s to 10.4 s, and RISC Zero's composite plus recursion from 54.9 s to 82.3 s.

None of these outputs is a SNARK. Wrapping them into one, on the same pod:

| zkVM | SNARK | Result |
|---|---|---|
| SP1 6.10.0 | Groth16 | 91.8 s in total, 1,695 B. Of that, 60.7 s is the gnark proof (on the CPU, `acceleration=none`) and 19 s is loading the circuit (16.0 M constraints). The GPU server peaks at 37.5 GB. |
| SP1 6.10.0 | PLONK | 695.6 s in total, including the first download of the circuit; the gnark proof alone is 597.6 s for 27.6 M constraints. 4,071 B. The GPU server peaks at 75.9 GB. |
| RISC Zero 3.1 | Groth16 | Recursion into one succinct receipt: 16.4 s, 222,668 B, after a 38.5 s composite. The CUDA Groth16 wrap (`risc0-groth16` 0.2.0, sppark built with CUDA 13.2) then aborts with `cudaStreamSynchronize ... an illegal memory access`, every time. Its other path needs docker. |
| ZisK 1.4.0-alpha | pilfflonk | Not obtained. `prove --pilfflonk` and `wrap -g` segfault in `cudaMemcpy` while loading the SNARK key's `recursivef` setup onto the GPU. `wrap` on the CPU gets past that, then refuses: `the final SNARK's key is not of the recursivef this run proves`. This happens with the published key (`zisk-provingkey-pilfflonk-1.4.0-alpha`). |

The plonky2 verifier dominates. Decompressing the proof costs as much as verifying it, so supplying the decompressed
proof would roughly halve that, as long as the guest still binds it to the blob's bytes. The rest of the 744 M is
mostly the software pairing in the KZG check and the SHA-256 and keccak hashing, none of which uses RISC Zero's
accelerated crates yet.

## Open issues

- **Proving and chaining.** The step runs in the executor only. Proving it, and chaining steps by recursion
  (receipt composition) or aggregation, are still to do.
- **Synchronizer parser panic.** `PayloadProof::from_bytes` (`libs/payload/src/payload.rs`) indexes the proof-type
  byte without a length check, so a payload that ends right after its magic number panics the synchronizer's parser.
  This crate treats such a payload as unparsed.
