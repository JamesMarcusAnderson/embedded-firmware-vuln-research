#!/usr/bin/env python3
"""Generate the seed corpus and the minimized crashing input.

Writes:
  fuzz/corpus/seed1_config.bin    valid config frame, 4-byte payload
  fuzz/corpus/seed2_telemetry.bin valid telemetry frame, 16-byte payload
  fuzz/corpus/seed3_diag.bin      valid diag frame, maximum 64-byte payload
  poc/crash_min.bin               oversized frame (payload_len=128) that
                                  triggers the heap overflow in the
                                  vulnerable parser; cleanly rejected by
                                  the patched parser
Checksums are computed correctly for the valid seeds. The PoC's
trailing checksum is deliberately zero: the vulnerable parser copies
the payload before validating the checksum, so it crashes anyway -
which is itself part of the finding (see docs/crash-triage.md).
"""
import os
import struct

ROOT = os.path.join(os.path.dirname(__file__), "..")


def frame(msg_type: int, payload: bytes, declared_len: int = None) -> bytes:
    if declared_len is None:
        declared_len = len(payload)
    hdr = b"TLM1" + bytes([1, msg_type]) + struct.pack("<H", declared_len)
    body = hdr + payload
    csum = struct.pack("<H", sum(body) & 0xFFFF)
    return body + csum


def write(rel: str, data: bytes) -> None:
    path = os.path.normpath(os.path.join(ROOT, rel))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    print(f"{rel}: {len(data)} bytes")


def main() -> None:
    write("fuzz/corpus/seed1_config.bin",
          frame(0x01, bytes([0x10, 0x00, 0x02, 0x01])))
    write("fuzz/corpus/seed2_telemetry.bin",
          frame(0x02, bytes(range(16))))
    write("fuzz/corpus/seed3_diag.bin",
          frame(0x03, bytes([0xAA] * 64)))
    # Minimized trigger: header + 128 payload bytes + dummy checksum.
    poc = (b"TLM1" + bytes([1, 0x01]) + struct.pack("<H", 128)
           + b"A" * 128 + b"\x00\x00")
    write("poc/crash_min.bin", poc)


if __name__ == "__main__":
    main()
