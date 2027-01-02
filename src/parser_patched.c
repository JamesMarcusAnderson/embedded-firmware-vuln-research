 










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

     

    if (payload_len > TELEMETRY_MAX_PAYLOAD)
        return PARSE_ERR_PAYLOAD_TOO_LARGE;

    if (len < TELEMETRY_HEADER_LEN + (size_t)payload_len + TELEMETRY_CHECKSUM_LEN)
        return PARSE_ERR_TOO_SHORT;

     
    uint16_t expected = telemetry_checksum(
        data, TELEMETRY_HEADER_LEN + (size_t)payload_len);
    uint16_t got = (uint16_t)(data[TELEMETRY_HEADER_LEN + payload_len] |
                              ((uint16_t)data[TELEMETRY_HEADER_LEN + payload_len + 1] << 8));
    if (expected != got)
        return PARSE_ERR_CHECKSUM;

    out->version = data[4];
    out->msg_type = data[5];
    out->payload_len = payload_len;
     

    memcpy(out->payload, data + TELEMETRY_HEADER_LEN, payload_len);
    return PARSE_OK;
}
