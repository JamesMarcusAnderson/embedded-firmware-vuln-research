/* parser_patched.c - Fixed implementation of the telemetry parser.
 *
 * Same API and frame format as src/parser_vuln.c. Fixes, relative to
 * the vulnerable version:
 *   1. payload_len is rejected if it exceeds TELEMETRY_MAX_PAYLOAD
 *      before any allocation or copy (PARSE_ERR_PAYLOAD_TOO_LARGE).
 *   2. The checksum is validated BEFORE the payload is copied.
 *   3. The payload is copied directly into the fixed-size output
 *      struct - no separately sized heap staging buffer to mismatch.
 * See docs/vulnerability-analysis.md for the full diff discussion.
 */
#include "telemetry.h"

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

    /* FIX 1: bound the untrusted length field against the design
     * maximum before it is used for anything. */
    if (payload_len > TELEMETRY_MAX_PAYLOAD)
        return PARSE_ERR_PAYLOAD_TOO_LARGE;

    if (len < TELEMETRY_HEADER_LEN + (size_t)payload_len + TELEMETRY_CHECKSUM_LEN)
        return PARSE_ERR_TOO_SHORT;

    /* FIX 2: validate the checksum before copying any payload. */
    uint16_t expected = telemetry_checksum(
        data, TELEMETRY_HEADER_LEN + (size_t)payload_len);
    uint16_t got = (uint16_t)(data[TELEMETRY_HEADER_LEN + payload_len] |
                              ((uint16_t)data[TELEMETRY_HEADER_LEN + payload_len + 1] << 8));
    if (expected != got)
        return PARSE_ERR_CHECKSUM;

    out->version = data[4];
    out->msg_type = data[5];
    out->payload_len = payload_len;
    /* FIX 3: payload_len <= 64 is now guaranteed, so this copy into
     * the fixed 64-byte field cannot overflow. */
    memcpy(out->payload, data + TELEMETRY_HEADER_LEN, payload_len);
    return PARSE_OK;
}
