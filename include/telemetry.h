/* telemetry.h - Length-prefixed telemetry/config frame parser.
 *
 * Frame format (all multi-byte fields little-endian):
 *   offset 0:  magic       4 bytes  "TLM1"
 *   offset 4:  version     1 byte   must be 1
 *   offset 5:  msg_type    1 byte   0x01=config, 0x02=telemetry, 0x03=diag
 *   offset 6:  payload_len 2 bytes  length of payload that follows
 *   offset 8:  payload     payload_len bytes
 *   offset 8+payload_len: checksum 2 bytes
 *                      sum of all preceding bytes, modulo 65536
 *
 * Minimum valid frame: 10 bytes (header 8 + empty payload + checksum 2).
 * Maximum payload the firmware is designed to accept: 64 bytes
 * (see TELEMETRY_MAX_PAYLOAD) - it must fit the static receive staging
 * used on the target class of device this parser models.
 */
#ifndef TELEMETRY_H
#define TELEMETRY_H

#include <stddef.h>
#include <stdint.h>

#define TELEMETRY_MAGIC "TLM1"
#define TELEMETRY_HEADER_LEN 8u
#define TELEMETRY_CHECKSUM_LEN 2u
#define TELEMETRY_MIN_FRAME (TELEMETRY_HEADER_LEN + TELEMETRY_CHECKSUM_LEN)
#define TELEMETRY_MAX_PAYLOAD 64u

typedef enum {
    PARSE_OK = 0,
    PARSE_ERR_TOO_SHORT = -1,
    PARSE_ERR_MAGIC = -2,
    PARSE_ERR_VERSION = -3,
    PARSE_ERR_CHECKSUM = -4,
    PARSE_ERR_PAYLOAD_TOO_LARGE = -5 /* only returned by the patched parser */
} parse_result_t;

typedef struct {
    uint8_t version;
    uint8_t msg_type;
    uint16_t payload_len;
    uint8_t payload[TELEMETRY_MAX_PAYLOAD];
} telemetry_frame_t;

/* Parse `len` bytes from `data` into `out`.
 * Returns PARSE_OK on success, a negative PARSE_ERR_* code otherwise.
 * Implementations: src/parser_vuln.c (vulnerable by design) and
 * src/parser_patched.c (fixed). They share this API and are linked
 * into separate binaries - never both into the same binary. */
parse_result_t parse_telemetry_frame(const uint8_t *data, size_t len,
                                     telemetry_frame_t *out);

uint16_t telemetry_checksum(const uint8_t *data, size_t len);

#endif /* TELEMETRY_H */
