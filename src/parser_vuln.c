/* parser_vuln.c - INTENTIONALLY VULNERABLE parser. VULNERABLE-BY-DESIGN.
 *
 * DO NOT SHIP THIS CODE. It exists solely as a research / training
 * target for fuzzing, crash triage, and root-cause analysis in this
 * repository (see docs/vulnerability-analysis.md).
 *
 * Bug (CWE-122: Heap-based Buffer Overflow):
 *   payload_len is read from the untrusted frame header and used as
 *   the memcpy() length into a heap buffer sized for
 *   TELEMETRY_MAX_PAYLOAD (64) bytes, with no upper-bound check.
 *   A frame declaring payload_len > 64 - while actually supplying
 *   that many bytes - overflows the allocation. The copy also runs
 *   BEFORE checksum validation, so an attacker does not need a valid
 *   checksum to reach it.
 *
 * The patched implementation is src/parser_patched.c.
 */
#include "telemetry.h"

#include <stdlib.h>
#include <string.h>

uint16_t telemetry_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++)
        sum += data[i];
    return (uint16_t)(sum & 0xFFFFu);
}

parse_result_t parse_telemetry_frame(const uint8_t *data, size_t len,
                                     telemetry_frame_t *out) {
    if (data == NULL || out == NULL || len < TELEMETRY_MIN_FRAME)
        return PARSE_ERR_TOO_SHORT;
    if (memcmp(data, TELEMETRY_MAGIC, 4) != 0)
        return PARSE_ERR_MAGIC;
    if (data[4] != 1)
        return PARSE_ERR_VERSION;

    uint16_t payload_len = (uint16_t)(data[6] | ((uint16_t)data[7] << 8));

    /* The frame must at least contain the bytes its header claims. */
    if (len < TELEMETRY_HEADER_LEN + (size_t)payload_len + TELEMETRY_CHECKSUM_LEN)
        return PARSE_ERR_TOO_SHORT;

    /* Staging buffer sized for the designed maximum payload. */
    uint8_t *staging = malloc(TELEMETRY_MAX_PAYLOAD);
    if (staging == NULL)
        return PARSE_ERR_TOO_SHORT;

    /* VULNERABLE-BY-DESIGN: payload_len is attacker-controlled and is
     * never checked against TELEMETRY_MAX_PAYLOAD / the allocation
     * size before this copy. payload_len > 64 overflows `staging`. */
    memcpy(staging, data + TELEMETRY_HEADER_LEN, payload_len);

    /* Checksum is validated only AFTER the overflowing copy above,
     * so it provides no protection against reaching the bug. */
    uint16_t expected = telemetry_checksum(
        data, TELEMETRY_HEADER_LEN + (size_t)payload_len);
    uint16_t got = (uint16_t)(data[TELEMETRY_HEADER_LEN + payload_len] |
                              ((uint16_t)data[TELEMETRY_HEADER_LEN + payload_len + 1] << 8));
    if (expected != got) {
        free(staging);
        return PARSE_ERR_CHECKSUM;
    }

    out->version = data[4];
    out->msg_type = data[5];
    out->payload_len = payload_len;
    /* For in-spec frames this copy is in bounds; the damage above has
     * already happened for oversized ones. Clamp the struct copy so
     * the demonstration stays focused on the heap overflow. */
    memcpy(out->payload, staging,
           payload_len <= TELEMETRY_MAX_PAYLOAD ? payload_len
                                                 : TELEMETRY_MAX_PAYLOAD);
    free(staging);
    return PARSE_OK;
}
