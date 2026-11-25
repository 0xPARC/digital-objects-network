# don-state-proof on ZisK

The check of one DON blob as the relayer posts it (`ProofPayloadParser::parse`), as a ZisK v1.4.0-alpha guest
(RV64IMA). With a nonzero Poseidon iteration count it runs that many Poseidon permutations instead, matching the
Jolt guest in `../zkvm-jolt`.

## Running

ZisK's prebuilt binaries are built on Ubuntu. On Fedora they need `libsodium`, `openmpi` and `libomp`, plus
symlinks under the sonames they expect, kept outside `~/.zisk`: `cargo-zisk toolchain install` deletes unknown
entries there.

```bash
mkdir -p ~/.zisk-compat
ln -sf /usr/lib64/libsodium.so.26 ~/.zisk-compat/libsodium.so.23
ln -sf /usr/lib64/libomp.so ~/.zisk-compat/libomp.so.5
export LD_LIBRARY_PATH=$HOME/.zisk-compat:/usr/lib64/openmpi/lib PATH=$HOME/.zisk/bin:$PATH

cd guest && RUSTC_BOOTSTRAP=1 cargo-zisk build --release && cd ..
python3 make_inputs.py 0
ziskemu -e guest/target/elf/riscv64ima-zisk-zkvm-elf/release/don-payload-guest -i iterations-0.bin -m
```

`RUSTC_BOOTSTRAP=1` is needed because `plonky2_field` uses a nightly feature. The `don-state-proof` path in
`guest/Cargo.toml` is absolute and needs adjusting.

`don-shrunk/` verifies a compressed shrunk proof from `../tests/fixtures/shrunk` (inputs from
`make_shrunk_inputs.py`). Its `[patch]` of `tiny-keccak` routes plonky2's Keccak to ZisK's `keccakf` precompile.

`don-groth16/` verifies the Groth16 fixture of `../groth16-check` (three input frames: verifying key, proof,
public inputs), with ZisK's `substrate-bn` patch for its BN254 precompiles.

Proving (`cargo-zisk setup -e <elf>`, then `cargo-zisk prove`) needs the 19 GB proving key (6.1 GiB download) and
more than 28 GB of RAM: prover initialization alone reached 27.7 GB, with or without `--minimal-memory`.
