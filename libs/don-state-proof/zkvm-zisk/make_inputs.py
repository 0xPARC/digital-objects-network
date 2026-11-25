"""Writes ZisK input files for the guest: the blob, then the Poseidon iteration count.

Each value is one input frame: an 8-byte little-endian length, the data, and zero
padding to a multiple of 8 bytes. The count is bincode-encoded (standard config).
"""

import struct
import sys

BLOB = "../tests/fixtures/sepolia-11620960-blob-4343.bin"


def frame(data):
    framed = struct.pack("<Q", len(data)) + data
    return framed + b"\0" * ((8 - len(framed) % 8) % 8)


def bincode_u32(value):
    if value < 251:
        return bytes([value])
    if value < 2**16:
        return bytes([251]) + struct.pack("<H", value)
    return bytes([252]) + struct.pack("<I", value)


blob = open(BLOB, "rb").read()
for iterations in map(int, sys.argv[1:] or ["0"]):
    with open(f"iterations-{iterations}.bin", "wb") as output:
        output.write(frame(blob) + frame(bincode_u32(iterations)))
