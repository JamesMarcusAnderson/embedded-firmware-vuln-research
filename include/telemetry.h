 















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
    PARSE_ERR_PAYLOAD_TOO_LARGE = -5  
} parse_result_t;

typedef struct {
    uint8_t version;
    uint8_t msg_type;
    uint16_t payload_len;
    uint8_t payload[TELEMETRY_MAX_PAYLOAD];
} telemetry_frame_t;

 




parse_result_t parse_telemetry_frame(const uint8_t *data, size_t len,
                                     telemetry_frame_t *out);

uint16_t telemetry_checksum(const uint8_t *data, size_t len);

#endif  
