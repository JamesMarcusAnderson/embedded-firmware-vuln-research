#!/usr/bin/env python3
"""Simple mutational fuzzer for the telemetry frame parser.

Loads seed frames from a corpus directory, applies random mutations
(byte flips, length-field inflation, truncation, extension with
repeated bytes), writes each case to a temp file, and runs the
target driver binary against it. A case is a crash if the process
dies by signal or exits with AddressSanitizer output on stderr;
crashing inputs are saved to the output directory.

Usage:
    python3 tools/mutational_fuzzer.py --target ./build/parser_vuln_asan \
        --corpus fuzz/corpus --iterations 500 --out crashes
Deterministic with --seed (default 1).
"""
import argparse
import os
import random
import subprocess
import sys
import tempfile


def mutate(data: bytearray, rng: random.Random) -> bytearray:
    data = bytearray(data)
    choice = rng.randrange(4)
    if choice == 0 and data:  # random byte flips
        for _ in range(rng.randrange(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
    elif choice == 1 and len(data) >= 8:  # inflate the length field
        declared = rng.choice([65, 128, 256, 512, 1024])
        data[6] = declared & 0xFF
        data[7] = (declared >> 8) & 0xFF
        # Actually supply the claimed bytes so the parser proceeds
        # past its "frame too short" check to the copy.
        body = bytes(rng.randrange(256) for _ in range(declared))
        data = bytearray(data[:8]) + bytearray(body) + bytearray(b"\x00\x00")
    elif choice == 2 and len(data) > 1:  # truncate
        data = data[: rng.randrange(1, len(data))]
    else:  # extend with a repeated byte
        data.extend(bytes([rng.randrange(256)]) * rng.randrange(1, 512))
    return data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--iterations", type=int, default=500)
    ap.add_argument("--out", default="crashes")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()

    seeds = []
    for name in sorted(os.listdir(args.corpus)):
        with open(os.path.join(args.corpus, name), "rb") as f:
            seeds.append(f.read())
    if not seeds:
        print("empty corpus", file=sys.stderr)
        return 2

    os.makedirs(args.out, exist_ok=True)
    rng = random.Random(args.seed)
    crashes = 0
    for i in range(args.iterations):
        case = mutate(bytearray(rng.choice(seeds)), rng)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
            tf.write(case)
            path = tf.name
        try:
            p = subprocess.run([args.target, path], capture_output=True,
                               timeout=5)
            crashed = p.returncode < 0 or b"AddressSanitizer" in p.stderr
            if crashed:
                crashes += 1
                dest = os.path.join(args.out, f"crash-{crashes:03d}.bin")
                with open(dest, "wb") as f:
                    f.write(case)
                print(f"[{i}] CRASH returncode={p.returncode} saved {dest}")
        except subprocess.TimeoutExpired:
            print(f"[{i}] TIMEOUT (treated as hang, not saved)")
        finally:
            os.unlink(path)
    print(f"done: {args.iterations} iterations, {crashes} crash(es)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
