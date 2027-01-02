 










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
