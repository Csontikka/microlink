/*
 * ChaCha20 block for Xtensa cores with the windowed ABI and zero-overhead loops
 * (ESP32, ESP32-S3).
 *
 * void chacha20_xor_block_xtensa(const uint32_t state[16], uint32_t *out, const uint32_t *in);
 *
 * XORs one 64-byte key stream block into in -> out (4-byte aligned, may be the
 * same buffer). Does not advance the block counter.
 *
 * Fifteen of the sixteen state words stay in registers through the rounds (GCC
 * made about 68 stack accesses per double round, this makes 4): x14 and x15
 * take turns in a0, the other one waits on the stack. Three quarter rounds run
 * side by side so that they share each rotation's SSAI.
 */

/* Built for every target; empty on RISC-V and on cores without the options. */
#ifdef __XTENSA__
#include <xtensa/config/core-isa.h>

#if XCHAL_HAVE_WINDOWED && XCHAL_HAVE_LOOPS

#define x0  a2
#define x1  a3
#define x2  a4
#define x3  a5
#define x4  a6
#define x5  a7
#define x6  a8
#define x7  a9
#define x8  a10
#define x9  a11
#define x10 a12
#define x11 a13
#define x12 a14
#define x13 a15
#define xs  a0	/* x14 or x15 */

/* Stack frame. The top 32 bytes belong to the register window handlers. */
#define F_RA    0
#define F_STATE 4
#define F_OUT   8
#define F_IN    12
#define F_X0    16
#define F_X1    20
#define F_X2    24
#define F_X14   28
#define F_X15   32
#define F_SIZE  80

	/* a += b; d = (d ^ a) >>> r, in one and in three lanes */
	.macro	STEP1 a, b, d, r
	add	\a, \a, \b
	xor	\d, \d, \a
	ssai	\r
	src	\d, \d, \d
	.endm

	.macro	STEP3 a, b, d, e, f, h, i, j, l, r
	add	\a, \a, \b
	add	\e, \e, \f
	add	\i, \i, \j
	xor	\d, \d, \a
	xor	\h, \h, \e
	xor	\l, \l, \i
	ssai	\r
	src	\d, \d, \d
	src	\h, \h, \h
	src	\l, \l, \l
	.endm

	/* quarter round; rotations left by 16, 12, 8, 7 as rotations right */
	.macro	QR1 a, b, c, d
	STEP1	\a, \b, \d, 16
	STEP1	\c, \d, \b, 20
	STEP1	\a, \b, \d, 24
	STEP1	\c, \d, \b, 25
	.endm

	.macro	QR3 a, b, c, d, e, f, g, h, i, j, k, l
	STEP3	\a, \b, \d, \e, \f, \h, \i, \j, \l, 16
	STEP3	\c, \d, \b, \g, \h, \f, \k, \l, \j, 20
	STEP3	\a, \b, \d, \e, \f, \h, \i, \j, \l, 24
	STEP3	\c, \d, \b, \g, \h, \f, \k, \l, \j, 25
	.endm

	/* out[n] = in[n] ^ (x + state[n]); a0 = state, a2 = in, a3 = out */
	.macro	OUTPUT x, n, t, u
	l32i	\t, a0, 4 * \n
	l32i	\u, a2, 4 * \n
	add	\x, \x, \t
	xor	\x, \x, \u
	s32i	\x, a3, 4 * \n
	.endm

	.section .iram1.chacha20_xtensa, "ax"
	.literal_position
	.align	4
	.global	chacha20_xor_block_xtensa
	.type	chacha20_xor_block_xtensa, @function
chacha20_xor_block_xtensa:
	entry	a1, F_SIZE
	s32i	a0, a1, F_RA
	s32i	a2, a1, F_STATE
	s32i	a3, a1, F_OUT
	s32i	a4, a1, F_IN
	l32i	a0, a2, 60
	s32i	a0, a1, F_X15

	/* Ten passes. Set up by hand: LOOP needs its count in a register at the
	 * top of the body, where every register already holds state, and reaches
	 * only 256 bytes. */
	movi	a0, .Lrounds
	wsr	a0, lbeg
	movi	a0, .Lrounds_end
	wsr	a0, lend
	movi	a0, 9
	wsr	a0, lcount
	isync

	l32i	x1, a2, 4
	l32i	x2, a2, 8
	l32i	x3, a2, 12
	l32i	x4, a2, 16
	l32i	x5, a2, 20
	l32i	x6, a2, 24
	l32i	x7, a2, 28
	l32i	x8, a2, 32
	l32i	x9, a2, 36
	l32i	x10, a2, 40
	l32i	x11, a2, 44
	l32i	x12, a2, 48
	l32i	x13, a2, 52
	l32i	xs, a2, 56
	l32i	x0, a2, 0

	/* No .align here: in this section it would pad with illegal instructions. */
.Lrounds:
	/* columns; xs = x14, then x15 */
	QR3	x0, x4, x8, x12,  x1, x5, x9, x13,  x2, x6, x10, xs
	s32i	xs, a1, F_X14
	l32i	xs, a1, F_X15
	QR1	x3, x7, x11, xs
	/* diagonals; xs = x15, then x14 */
	QR3	x0, x5, x10, xs,  x1, x6, x11, x12,  x2, x7, x8, x13
	s32i	xs, a1, F_X15
	l32i	xs, a1, F_X14
	QR1	x3, x4, x9, xs
.Lrounds_end:

	/* Make room for the three pointers and a scratch register. */
	s32i	xs, a1, F_X14
	s32i	x0, a1, F_X0
	s32i	x1, a1, F_X1
	s32i	x2, a1, F_X2
	l32i	a0, a1, F_STATE
	l32i	a2, a1, F_IN
	l32i	a3, a1, F_OUT

	l32i	a4, a0, 4 * 4
	add	x4, x4, a4
	l32i	a4, a2, 4 * 4
	xor	x4, x4, a4
	s32i	x4, a3, 4 * 4
	OUTPUT	x3, 3, a4, a6
	OUTPUT	x5, 5, a4, a6
	OUTPUT	x6, 6, a4, a6
	OUTPUT	x7, 7, a4, a6
	OUTPUT	x8, 8, a4, a6
	OUTPUT	x9, 9, a4, a6
	OUTPUT	x10, 10, a4, a6
	OUTPUT	x11, 11, a4, a6
	OUTPUT	x12, 12, a4, a6
	OUTPUT	x13, 13, a4, a6
	l32i	a5, a1, F_X0
	l32i	a7, a1, F_X1
	l32i	a8, a1, F_X2
	l32i	a9, a1, F_X14
	l32i	a10, a1, F_X15
	OUTPUT	a5, 0, a4, a6
	OUTPUT	a7, 1, a4, a6
	OUTPUT	a8, 2, a4, a6
	OUTPUT	a9, 14, a4, a6
	OUTPUT	a10, 15, a4, a6

	/* Leave no key stream on the stack. */
	movi	a4, 0
	s32i	a4, a1, F_X0
	s32i	a4, a1, F_X1
	s32i	a4, a1, F_X2
	s32i	a4, a1, F_X14
	s32i	a4, a1, F_X15
	l32i	a0, a1, F_RA
	retw
	.size	chacha20_xor_block_xtensa, . - chacha20_xor_block_xtensa

#endif
#endif
