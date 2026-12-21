/*
 * ML-KEM-768 for the hybrid WireGuard handshake
 * (Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s, Tailscale 1.106).
 * A thin layer over the vendored mlkem-native in crypto/mlkem.
 *
 * The initiator keeps only the 64-byte seed of its key pair between the
 * initiation and the response and derives the key pair again when the
 * response arrives: one more key generation per handshake instead of a
 * 2400-byte decapsulation key held per pending handshake.
 */
#ifndef _WG_KEM_H_
#define _WG_KEM_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define WG_KEM_PUBLIC_LEN      (1184)
#define WG_KEM_CIPHERTEXT_LEN  (1088)
#define WG_KEM_SEED_LEN        (64)
#define WG_KEM_COINS_LEN       (32)
#define WG_KEM_SHARED_LEN      (32)

/* Every function returns false on an allocation failure or a rejected input and
 * leaves no secret behind in its own temporaries. */

/* pk := the encapsulation key of the key pair derived from seed. */
bool wg_kem_public_from_seed(uint8_t pk[WG_KEM_PUBLIC_LEN], const uint8_t seed[WG_KEM_SEED_LEN]);

/* The FIPS 203 modulus check on a received encapsulation key. */
bool wg_kem_check_public(const uint8_t pk[WG_KEM_PUBLIC_LEN]);

/* (ct, ss) := Encaps(pk) with the caller's 32 random bytes. Fails on a key that
 * does not pass the modulus check. */
bool wg_kem_encapsulate(uint8_t ct[WG_KEM_CIPHERTEXT_LEN], uint8_t ss[WG_KEM_SHARED_LEN],
                        const uint8_t pk[WG_KEM_PUBLIC_LEN], const uint8_t coins[WG_KEM_COINS_LEN]);

/* ss := Decaps(ct) under the key pair derived from seed. A tampered ciphertext
 * still returns true with an unrelated ss (implicit rejection). */
bool wg_kem_decapsulate(uint8_t ss[WG_KEM_SHARED_LEN], const uint8_t ct[WG_KEM_CIPHERTEXT_LEN],
                        const uint8_t seed[WG_KEM_SEED_LEN]);

#endif /* _WG_KEM_H_ */
