# don-state-proof zkVM step

A RISC Zero guest that proves one DON state step: the DON state at one execution block, derived from the previous
state and the block's witness by `don_state_proof::state::step::run_step`. See `../DESIGN.md` for the design.

This is its own Cargo workspace, excluded from the repository's root workspace. The guest is built for the RISC Zero
target by `risc0-build` when the `methods` crate builds.

## Running

```bash
cd libs/don-state-proof/zkvm
RUSTC_BOOTSTRAP=1 CC_x86_64_unknown_linux_gnu=gcc cargo run --release -p don-state-host
```

The host runs two steps natively and in the RISC Zero executor (without proving), and checks that each guest journal
equals the native result:

1. **Sepolia block 12175780** from `../tests/fixtures`, as the first state of a chain. Its blob to
   `0x4343...4343` is a real DON payload, so this step decodes it and verifies its `TxFinalized` proof inside the
   guest.
2. **A made-up child of that block** with no transactions. It reads the first state's trees through its witness.

## Build environment

Each variable works around one specific problem:

- **`RUSTC_BOOTSTRAP=1`:** `plonky2_field` uses `#![feature(specialization)]`, but the RISC Zero guest toolchain is
  a stable compiler.
- **`CC_x86_64_unknown_linux_gnu=gcc`:** `risc0-build` points `CC` at the RISC-V gcc for the whole guest build. But
  pest's `psm` dependency also compiles C for the build machine, which needs the system compiler.
- **`RISC0_SKIP_BUILD=1`:** for `cargo clippy` only, which otherwise rebuilds the guest under clippy's wrapper.

The guest depends on `don-state-proof` with `default-features = false, features = ["guest"]`. That combination
leaves out `c-kzg` (C code) and selects pod2's in-memory cache instead of its disk cache.
