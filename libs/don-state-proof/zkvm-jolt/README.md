# don-state-proof on Jolt (Akita and Dory)

The check of one DON blob as the relayer posts it (`ProofPayloadParser::parse`: blob decoding, payload decoding,
proof decompression and plonky2 verification), proved with Jolt and its Akita lattice commitment scheme.
`don-payload/` is a Jolt example: the guest is the check, and the host traces, preprocesses, plans the Akita
catalog, proves and verifies by hand, following Jolt's `akita-recursion` example. The default `#[jolt::provable]`
flow proves with Dory instead. `don-payload-dory/` proves the same guest with Dory (BN254), the elliptic-curve
commitment scheme of "classic" Jolt, through the SDK's host API with the trace bound set per run. It is a separate
package because the Akita host's features compile Dory out.

## Running

It builds inside a Jolt checkout at commit `6d800d22dfe66968f520e95eed3dfdf52e87d562`, whose lockfile pins Akita:

1. Copy `don-payload/`, `don-payload-dory/`, `don-shrunk/` and `keccak-hash-jolt/` to `examples/`. Add
   `examples/don-payload`, `examples/don-payload/guest`, `examples/don-payload-dory`,
   `examples/don-shrunk/guest` and `examples/keccak-hash-jolt` to the workspace members. Under
   `[patch.crates-io]`, add `keccak-hash = { path = "examples/keccak-hash-jolt" }`, which routes plonky2's Keccak
   to Jolt's Keccak-256 inline.
2. Build the CLI: `cargo build --release --bin jolt`.
3. Install the ZeroOS musl toolchain into `~/.zeroos` (see Jolt's `jolt-eval/bin/run_baseline_x86.sh`) and run
   `rustup component add rust-src` for Jolt's toolchain.
4. Run:

   ```bash
   RUSTC_BOOTSTRAP=1 JOLT_PATH=$PWD/target/release/jolt cargo run --release -p don-payload -- <mode>
   RUSTC_BOOTSTRAP=1 JOLT_PATH=$PWD/target/release/jolt cargo run --release -p don-payload-dory -- <mode>
   ```

`RUSTC_BOOTSTRAP=1` is needed because `plonky2_field` uses a nightly feature on Jolt's stable toolchain. The
blob path in `src/main.rs` and the `don-state-proof` path in `guest/Cargo.toml` are absolute and need adjusting.

## Modes

- `trace` (both hosts) executes the check and reports its trace length.
- `prove` (both hosts) proves the check.
- `shrunk <poseidon|small-keccak> <trace|prove>` (both hosts) verifies a compressed shrunk proof from
  `../tests/fixtures/shrunk` with the `don-shrunk-guest` guest.
- `groth16 <trace|prove>` (Akita host) verifies the Groth16 fixture of `../groth16-check` with the
  `don-groth16` guest. Add `examples/don-groth16/guest` to the workspace members.
- `prove-iterations <n>` (both hosts) replaces the check with `n` Poseidon permutations, keeping the same program, input and
  memory layout, to measure how proving scales.
