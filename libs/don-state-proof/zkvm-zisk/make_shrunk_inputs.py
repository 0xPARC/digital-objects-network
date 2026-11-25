"""Writes ZisK input files for the don-shrunk guest, one per shrink configuration.

Each file is one input frame (an 8-byte little-endian length, the data, and zero
padding to a multiple of 8 bytes) holding `ShrunkProofInput` encoded with
bincode 1: a u32 variant index for the config, the verifier data and the proof
as u64-length-prefixed byte vectors, then the statement hash and the
verifier-set root as four little-endian u64 limbs each.
"""

import struct

FIXTURES = "../tests/fixtures/shrunk"


def frame(data):
    framed = struct.pack("<Q", len(data)) + data
    return framed + b"\0" * ((8 - len(framed) % 8) % 8)


for index, name in enumerate(["poseidon", "small-keccak"]):
    def read(file):
        return open(f"{FIXTURES}/{name}/{file}", "rb").read()

    verifier_data, proof = read("verifier.bin"), read("proof.bin")
    encoded = (
        struct.pack("<I", index)
        + struct.pack("<Q", len(verifier_data)) + verifier_data
        + struct.pack("<Q", len(proof)) + proof
        + read("statement_hash.bin")
        + read("vds_root.bin")
    )
    with open(f"shrunk-{name}.bin", "wb") as output:
        output.write(frame(encoded))
