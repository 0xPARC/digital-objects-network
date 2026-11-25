# don-state-proof on SP1

`don-shrunk/` verifies a compressed shrunk proof from `../tests/fixtures/shrunk` in SP1 v6.10.0 (RV64IM):

- `program/`: the guest, with `sp1-patches/tiny-keccak` (`patch-2.0.2-sp1-6.10.0`), which routes plonky2's
  Keccak to SP1's `KECCAK_PERMUTE` precompile.
- `program-plain/`: the same guest without the patch.
- `script/`:
  - `execute <poseidon|small-keccak>` reports instruction and precompile counts for both guests;
  - `prove <poseidon|small-keccak>` makes a core proof, times it and verifies it.

## Running

Install SP1 with `sp1up --version v6.10.0`. Then, from `don-shrunk/`:

```bash
export PATH=$HOME/.sp1/bin:$PATH PROTOC_INCLUDE=<dir containing google/protobuf/empty.proto>
cargo build --release
./target/release/don-shrunk-script execute small-keccak
```

`sp1-prover-types` compiles protobuf definitions that import `google/protobuf/empty.proto`. On Fedora that file
is in `protobuf-devel`; `PROTOC_INCLUDE` can instead point at a directory holding just that well-known type. The
`don-state-proof` path in the program manifests and the fixtures path in `script/src/main.rs` are absolute and need
adjusting.

The CPU prover needs more than 24 GB of RAM for one shard, even with every `SP1_WORKER_*` pool set to 1.
