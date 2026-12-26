/* main.c - Standalone driver: read one frame from a file (or stdin
 * with "-"), parse it, print the result. Used by the mutational
 * fuzzer (tools/mutational_fuzzer.py) and for manual reproduction.
 * Exit codes: 0 = parsed OK, 1 = parse error (clean rejection),
 * 2 = usage / I/O error. A memory error under ASan aborts with
 * ASan's own exit code, which is how the fuzzer detects crashes.
 */
#include "telemetry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUT 4096

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <frame-file | ->\n", argv[0]);
        return 2;
    }

    uint8_t buf[MAX_INPUT];
    size_t len;

    if (strcmp(argv[1], "-") == 0) {
        len = fread(buf, 1, sizeof(buf), stdin);
    } else {
        FILE *f = fopen(argv[1], "rb");
        if (f == NULL) {
            perror("fopen");
            return 2;
        }
        len = fread(buf, 1, sizeof(buf), f);
        fclose(f);
    }

    telemetry_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    parse_result_t r = parse_telemetry_frame(buf, len, &frame);
    if (r != PARSE_OK) {
        printf("rejected: parse error %d (input %zu bytes)\n", (int)r, len);
        return 1;
    }
    printf("parsed ok: version=%u type=0x%02x payload_len=%u\n",
           frame.version, frame.msg_type, frame.payload_len);
    return 0;
}
