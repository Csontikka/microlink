/*
 * poly1305 in radix 2^32: 32 bit * 32 bit = 64 bit multiplication, 64 bit addition.
 *
 * Replaces poly1305-donna's 32-bit version (radix 2^26, 25 wide multiplications a block) on
 * the WireGuard data path. The key's clamping leaves the top four bits of every
 * r word clear and the low two bits of r[1..3] clear, so the sums of four
 * products below fit 64 bits and the 2^130 wrap is the exact r + (r >> 2):
 * 16 wide multiplications and 4 short ones a block.
 */

#include <stdint.h>

#define poly1305_block_size 16

typedef struct poly1305_state_internal_t {
	uint32_t r[4];
	uint32_t h[5];
	uint32_t pad[4];
	size_t leftover;
	unsigned char buffer[poly1305_block_size];
	unsigned char final;
} poly1305_state_internal_t;

_Static_assert(sizeof(poly1305_state_internal_t) <= sizeof(poly1305_context), "poly1305_context too small");

typedef uint32_t __attribute__((may_alias)) poly1305_word;

static inline uint32_t
U8TO32(const unsigned char *p) {
	return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void
U32TO8(unsigned char *p, uint32_t v) {
	p[0] = (unsigned char)v;
	p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16);
	p[3] = (unsigned char)(v >> 24);
}

void
poly1305_init(poly1305_context *ctx, const unsigned char key[32]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	int i;

	/* r &= 0xffffffc0ffffffc0ffffffc0fffffff */
	st->r[0] = U8TO32(key + 0) & 0x0fffffff;
	st->r[1] = U8TO32(key + 4) & 0x0ffffffc;
	st->r[2] = U8TO32(key + 8) & 0x0ffffffc;
	st->r[3] = U8TO32(key + 12) & 0x0ffffffc;
	for (i = 0; i < 5; i++)
		st->h[i] = 0;
	for (i = 0; i < 4; i++)
		st->pad[i] = U8TO32(key + 16 + 4 * i);
	st->leftover = 0;
	st->final = 0;
}

static void
poly1305_blocks(poly1305_state_internal_t *st, const unsigned char *m, size_t bytes) {
	const uint32_t hibit = st->final ? 0 : 1; /* 1 << 128 */
	const uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3];
	const uint32_t s1 = r1 + (r1 >> 2), s2 = r2 + (r2 >> 2), s3 = r3 + (r3 >> 2);
	const int words = ((uintptr_t)m & 3) == 0 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__;
	uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	uint32_t t0, t1, t2, t3, c;
	uint64_t d0, d1, d2, d3;

	while (bytes >= poly1305_block_size) {
		if (words) {
			const poly1305_word *w = (const poly1305_word *)m;
			t0 = w[0];
			t1 = w[1];
			t2 = w[2];
			t3 = w[3];
		} else {
			t0 = U8TO32(m);
			t1 = U8TO32(m + 4);
			t2 = U8TO32(m + 8);
			t3 = U8TO32(m + 12);
		}

		/* h += m[i] */
		d0 = (uint64_t)h0 + t0;
		h0 = (uint32_t)d0;
		d0 = (uint64_t)h1 + t1 + (uint32_t)(d0 >> 32);
		h1 = (uint32_t)d0;
		d0 = (uint64_t)h2 + t2 + (uint32_t)(d0 >> 32);
		h2 = (uint32_t)d0;
		d0 = (uint64_t)h3 + t3 + (uint32_t)(d0 >> 32);
		h3 = (uint32_t)d0;
		h4 += (uint32_t)(d0 >> 32) + hibit; /* <= 6 */

		/* h *= r; h4's products fit 32 bits */
		d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s3 + (uint64_t)h2 * s2 + (uint64_t)h3 * s1;
		d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + h4 * s1;
		d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s3 + h4 * s2;
		d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + h4 * s3;
		h4 = h4 * r0;

		/* partial reduction: carry up, then fold everything above 2^130 back times 5 */
		h0 = (uint32_t)d0;
		d1 += (uint32_t)(d0 >> 32);
		h1 = (uint32_t)d1;
		d2 += (uint32_t)(d1 >> 32);
		h2 = (uint32_t)d2;
		d3 += (uint32_t)(d2 >> 32);
		h3 = (uint32_t)d3;
		h4 += (uint32_t)(d3 >> 32);

		c = (h4 >> 2) + (h4 & ~(uint32_t)3);
		h4 &= 3;
		h0 += c; c = h0 < c;
		h1 += c; c = h1 < c;
		h2 += c; c = h2 < c;
		h3 += c; c = h3 < c;
		h4 += c; /* <= 4 */

		m += poly1305_block_size;
		bytes -= poly1305_block_size;
	}

	st->h[0] = h0;
	st->h[1] = h1;
	st->h[2] = h2;
	st->h[3] = h3;
	st->h[4] = h4;
}

void
poly1305_finish(poly1305_context *ctx, unsigned char mac[16]) {
	poly1305_state_internal_t *st = (poly1305_state_internal_t *)ctx;
	volatile unsigned char *wipe = (volatile unsigned char *)st;
	uint32_t g[4], mask;
	uint64_t f;
	size_t i;

	/* process the remaining block */
	if (st->leftover) {
		i = st->leftover;
		st->buffer[i++] = 1;
		for (; i < poly1305_block_size; i++)
			st->buffer[i] = 0;
		st->final = 1;
		poly1305_blocks(st, st->buffer, poly1305_block_size);
	}

	/* h + -p = h + 5 - 2^130; take it when h >= p */
	f = 5;
	for (i = 0; i < 4; i++) {
		f += st->h[i];
		g[i] = (uint32_t)f;
		f >>= 32;
	}
	mask = 0 - ((st->h[4] + (uint32_t)f) >> 2);

	/* mac = (h + pad) % (2^128) */
	f = 0;
	for (i = 0; i < 4; i++) {
		f += (uint64_t)((st->h[i] & ~mask) | (g[i] & mask)) + st->pad[i];
		U32TO8(mac + 4 * i, (uint32_t)f);
		f >>= 32;
	}

	/* zero out the state */
	for (i = 0; i < sizeof(*st); i++)
		wipe[i] = 0;
}
