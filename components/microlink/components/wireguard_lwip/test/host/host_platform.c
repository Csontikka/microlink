/* Host stand-ins for wireguard-platform.h, with knobs for the tests. */
#include "host_platform.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdio.h>

uint32_t host_now_ms = 1000;
uint64_t host_tai_seconds = 1800000000ULL;
size_t host_scratch_live, host_scratch_peak, host_scratch_calls;
long host_scratch_fail_at = -1;   /* fail the Nth allocation from now (0 = next), -1 = never */

/* Header in front of each block so the free can account for it. */
#define HDR 32

uint32_t wireguard_sys_now(void) { return host_now_ms; }

void wireguard_random_bytes(void *bytes, size_t size) {
	static FILE *f;
	if (!f) f = fopen("/dev/urandom", "rb");
	if (!f || fread(bytes, 1, size, f) != size) abort();
}

void wireguard_tai64n_now(uint8_t *output) {
	uint64_t s = host_tai_seconds + 0x400000000000000AULL;
	static uint32_t nano;
	nano += 1000;
	for (int i = 0; i < 8; i++) output[i] = (uint8_t)(s >> (56 - 8 * i));
	for (int i = 0; i < 4; i++) output[8 + i] = (uint8_t)(nano >> (24 - 8 * i));
}

void wireguard_set_tai64n_base_seconds(uint64_t base_seconds) { (void)base_seconds; }
bool wireguard_is_under_load(void) { return false; }

void *wireguard_scratch_alloc(size_t size) {
	host_scratch_calls++;
	if (host_scratch_fail_at == 0) { host_scratch_fail_at = -1; return NULL; }
	if (host_scratch_fail_at > 0) host_scratch_fail_at--;
	size_t total = (size + HDR + 31) & ~(size_t)31;
	uint8_t *p = aligned_alloc(32, total);
	if (!p) abort();
	memcpy(p, &size, sizeof(size));
	host_scratch_live += size;
	if (host_scratch_live > host_scratch_peak) host_scratch_peak = host_scratch_live;
	return p + HDR;
}

void wireguard_scratch_free(void *ptr) {
	if (!ptr) return;
	uint8_t *p = (uint8_t *)ptr - HDR;
	size_t size;
	memcpy(&size, p, sizeof(size));
	host_scratch_live -= size;
	free(p);
}
