#ifndef HOST_PLATFORM_H
#define HOST_PLATFORM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "wireguard-platform.h"
extern uint32_t host_now_ms;
extern uint64_t host_tai_seconds;
extern size_t host_scratch_live, host_scratch_peak, host_scratch_calls;
extern long host_scratch_fail_at;
#endif
