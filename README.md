# Embedded Firmware Vulnerability Research

Independent security research by **James Marcus Anderson** (Houston, TX) —
a self-contained demonstration of firmware vulnerability research
end to end: an embedded-style frame parser with an intentionally
planted bug, fuzzing harnesses that find it, a triaged and minimized
crash, a root-cause analysis, and a verified fix.

> The vulnerable code in this repository is **intentionally vulnerable
> by design**, for research and training. Do not ship
> `src/parser_vuln.c` anywhere.

## What this demonstrates

| Skill area | Where it shows up here |
|---|---|
| Firmware / embedded C review | Length-prefixed binary protocol parser in the style of resource-constrained firmware: fixed buffers, explicit header layout, checksum field, no dynamic protocol machinery (`include/telemetry.h`, `src/`) |
| Vulnerability research | A realistic CWE-122 heap overflow: an untrusted 16-bit length field used as a `memcpy` length into a 64-byte heap staging buffer, copied before checksum validation (`src/parser_vuln.c`) |
| Fuzzing | libFuzzer-style harness (`fuzz/fuzz_target.c`), a standalone driver for the same harness entry point (`fuzz/standalone_driver.c`), a deterministic mutational fuzzer in Python (`tools/mutational_fuzzer.py`), and a seed corpus of valid frames (`fuzz/corpus/`) |
| Crash triage | Minimized 138-byte reproducer (`poc/crash_min.bin`), genuine AddressSanitizer report, bug classification, and the reasoning that separated the heap write from look-alike bug classes (`docs/crash-triage.md`) |
| Root-cause analysis | Why the frame-length check looks sufficient but does not bound the write; validation-order defect; allocation-size mismatch (`docs/vulnerability-analysis.md`) |
| Exploitation reasoning | Controlled-length, controlled-content heap write with no integrity barrier — primitives stated precisely, impact ceiling left explicitly deployment-dependent (`docs/vulnerability-analysis.md`) |
| Mitigation / secure coding | Patched parser: length validated at the trust boundary, checksum verified before any copy, mismatched heap staging removed, distinct fail-closed error (`src/parser_patched.c`) |
| Regression testing | Same PoC and corpus run against both builds; `make test`; fuzz results compared vulnerable vs. patched |

These map to the core of firmware-security roles such as Apple SEAR
and NSA TAO-style work: auditing parsers of untrusted input in C,
building fuzzing infrastructure around them, triaging sanitizer
crashes to a root cause, reasoning about exploitation primitives and
platform mitigations, and landing a fix that is verified, not assumed.

## The protocol

`TLM1` frames (little-endian), fully specified in `include/telemetry.h`:

```
offset 0: magic "TLM1" (4) | 4: version (1) | 5: msg_type (1)
offset 6: payload_len (2)  | 8: payload (payload_len bytes)
offset 8+payload_len: checksum (2) = sum of preceding bytes mod 65536
```

Designed maximum payload: 64 bytes. The vulnerable parser never
enforces that maximum — see the docs.

## Repository layout

```
include/telemetry.h        Frame format, API, error codes
src/parser_vuln.c          VULNERABLE-BY-DESIGN parser (research target)
src/parser_patched.c       Fixed parser, same API
src/main.c                 File/stdin driver for manual repro & fuzzing
fuzz/fuzz_target.c         libFuzzer harness (LLVMFuzzerTestOneInput)
fuzz/standalone_driver.c   File-feeding driver for the same harness
fuzz/corpus/               3 valid seed frames (14 / 26 / 74 bytes)
tools/mutational_fuzzer.py Deterministic mutational fuzzer (Python)
tools/make_corpus.py       Generates the seeds and poc/crash_min.bin
poc/crash_min.bin          Minimized crashing input (payload_len=128)
docs/crash-triage.md       Discovery, minimization, ASan report, classification
docs/vulnerability-analysis.md  Root cause, primitives, severity, fix
Makefile                   Builds, fuzz targets, regression test
```

## Build and run

Requires Linux with gcc, Python 3, and (for the libFuzzer target
only) clang with compiler-rt's fuzzer runtime.

```sh
make                    # plain + ASan/UBSan builds, vulnerable & patched
python3 tools/make_corpus.py   # regenerate seeds + PoC (already committed)

# Manual reproduction
./build/parser_vuln_asan poc/crash_min.bin      # ASan heap-overflow abort
./build/parser_patched_asan poc/crash_min.bin   # rejected: parse error -5

# Valid input still works on both builds
./build/parser_patched fuzz/corpus/seed2_telemetry.bin
# parsed ok: version=1 type=0x02 payload_len=16

# Mutational fuzzing (deterministic with --seed)
python3 tools/mutational_fuzzer.py --target ./build/parser_vuln_asan \
    --corpus fuzz/corpus --iterations 500 --out crashes

# libFuzzer (where clang's fuzzer runtime is installed)
make fuzz-vuln && ./build/fuzz_vuln fuzz/corpus -max_total_time=60

# Same harness without libFuzzer
make build/fuzz_standalone_vuln build/fuzz_standalone_patched
./build/fuzz_standalone_vuln fuzz/corpus poc/crash_min.bin

make test               # seed/PoC regression checks
```

## Testing

All results below are from actual builds and runs on the development
system (gcc 13.3.0, clang 23.1.8, Python 3.12.3, Ubuntu 24.04 x86-64),
performed when this repository was created:

- **Build:** `make` — all four binaries (`parser_vuln`,
  `parser_patched`, `parser_vuln_asan`, `parser_patched_asan`)
  compiled cleanly with `-Wall -Wextra`, no warnings.
- **Valid corpus:** all 3 seed frames parsed successfully (exit 0)
  on both the vulnerable and patched builds, with identical output.
- **Crash confirmation:** `./build/parser_vuln_asan poc/crash_min.bin`
  aborted under AddressSanitizer (exit 1): a WRITE of size 128 into a
  64-byte heap region, at `memcpy` in `parse_telemetry_frame`,
  `src/parser_vuln.c:53`, allocation at `src/parser_vuln.c:46`.
  Full report excerpt in `docs/crash-triage.md`.
- **Fix confirmation:** `./build/parser_patched_asan poc/crash_min.bin`
  printed `rejected: parse error -5 (input 138 bytes)`
  (`PARSE_ERR_PAYLOAD_TOO_LARGE`), exit 1, no sanitizer report.
- **Harness confirmation:** the standalone driver running
  `fuzz/fuzz_target.c`'s `LLVMFuzzerTestOneInput` processed the corpus
  cleanly on the vulnerable build (exit 0), aborted with the same ASan
  report once `poc/crash_min.bin` was added (exit 1), and processed
  corpus + PoC cleanly on the patched build (exit 0).
- **Mutational fuzzing:** 500 iterations, seed 1 —
  vulnerable ASan build: **128 crashes**; patched ASan build:
  **0 crashes**.
- **libFuzzer build note:** `make fuzz-vuln` was attempted on the test
  system, but its clang 23 installation lacks compiler-rt's fuzzer
  runtime (`libclang_rt.fuzzer.a` not present), so the libFuzzer
  binary could not be linked there. The harness source is standard
  libFuzzer and was fully exercised on that system through
  `fuzz/standalone_driver.c`, which calls the identical entry point.

## Author

James Marcus Anderson — independent security researcher, Houston, TX.
Research interests: embedded/firmware security, binary protocol
parsing, fuzzing, and crash analysis.
