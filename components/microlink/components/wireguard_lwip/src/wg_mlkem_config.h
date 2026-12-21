/*
 * Build configuration of the vendored mlkem-native (crypto/mlkem, v2.1.0) for
 * the hybrid WireGuard handshake. Included through MLK_CONFIG_FILE from
 * wg_kem.c, which is the only translation unit that sees the library.
 *
 * - ML-KEM-768 only, one translation unit, every symbol static.
 * - Portable C: there is no Xtensa or RV32 backend in the library.
 * - No randomized API: the caller supplies the coins (wireguard_random_bytes),
 *   so the library needs no RNG hook and the tests are deterministic.
 * - The large temporaries (up to 14336 bytes for a decapsulation) come from
 *   wireguard_scratch_alloc() instead of the stack; about 3 KB of stack is
 *   still used further down the call chain.
 */
#ifndef WG_MLKEM_CONFIG_H
#define WG_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX wg_mlkem
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_ASM

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "crypto/mlkem/src/sys.h"

void crypto_zero(void *dest, size_t len);
void *wireguard_scratch_alloc(size_t size);
void wireguard_scratch_free(void *ptr);

#define MLK_CONFIG_CUSTOM_ZEROIZE
static MLK_INLINE void mlk_zeroize(void *ptr, size_t len)
{
  crypto_zero(ptr, len);
}

#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v, T, N) \
  T *(v) = (T *)wireguard_scratch_alloc(MLK_ALIGN_UP(sizeof(T) * (N)))
#define MLK_CUSTOM_FREE(v, T, N) wireguard_scratch_free(v)
#endif /* !__ASSEMBLER__ */

#endif /* WG_MLKEM_CONFIG_H */
