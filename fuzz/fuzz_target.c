/* fuzz_target.c - libFuzzer harness for the telemetry parser.
 *
 * Build (vulnerable parser, ASan):
 *   clang -g -O1 -fsanitize=fuzzer,address -Iinclude \
 *         fuzz/fuzz_target.c src/parser_vuln.c -o build/fuzz_vuln
 * Run:
 *   ./build/fuzz_vuln fuzz/corpus -max_total_time=60
 *
 * Swap src/parser_vuln.c for src/parser_patched.c to fuzz the fix;
 * the same corpus and harness apply unchanged.
 */
#include "telemetry.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    telemetry_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    (void)parse_telemetry_frame(data, size, &frame);
    return 0;
}
