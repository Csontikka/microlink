/*
 * ML-KEM-768 for the hybrid WireGuard handshake; see wg_kem.h.
 * This file is the single translation unit of the vendored mlkem-native.
 */
#define MLK_CONFIG_FILE "wg_mlkem_config.h"
#include "crypto/mlkem/mlkem_native.c"
#include "crypto/mlkem/mlkem_native.h"

#include "wg_kem.h"

#define WG_KEM_SECRET_LEN (2400)

#if MLKEM768_PUBLICKEYBYTES != WG_KEM_PUBLIC_LEN || MLKEM768_CIPHERTEXTBYTES != WG_KEM_CIPHERTEXT_LEN || \
    MLKEM768_SECRETKEYBYTES != WG_KEM_SECRET_LEN || MLKEM768_BYTES != WG_KEM_SHARED_LEN || \
    (2 * MLKEM768_SYMBYTES) != WG_KEM_SEED_LEN || MLKEM768_SYMBYTES != WG_KEM_COINS_LEN
#error "wg_kem.h sizes do not match the vendored ML-KEM-768"
#endif

bool wg_kem_public_from_seed(uint8_t pk[WG_KEM_PUBLIC_LEN], const uint8_t seed[WG_KEM_SEED_LEN]) {
	uint8_t *sk = (uint8_t *)wireguard_scratch_alloc(WG_KEM_SECRET_LEN);
	bool ok = false;
	if (sk) {
		ok = (wg_mlkem_keypair_derand(pk, sk, seed) == 0);
		crypto_zero(sk, WG_KEM_SECRET_LEN);
		wireguard_scratch_free(sk);
	}
	return ok;
}

bool wg_kem_check_public(const uint8_t pk[WG_KEM_PUBLIC_LEN]) {
	return wg_mlkem_check_pk(pk) == 0;
}

bool wg_kem_encapsulate(uint8_t ct[WG_KEM_CIPHERTEXT_LEN], uint8_t ss[WG_KEM_SHARED_LEN],
                        const uint8_t pk[WG_KEM_PUBLIC_LEN], const uint8_t coins[WG_KEM_COINS_LEN]) {
	return wg_mlkem_enc_derand(ct, ss, pk, coins) == 0;
}

bool wg_kem_decapsulate(uint8_t ss[WG_KEM_SHARED_LEN], const uint8_t ct[WG_KEM_CIPHERTEXT_LEN],
                        const uint8_t seed[WG_KEM_SEED_LEN]) {
	/* One block: the decapsulation key, then the encapsulation key that the key
	 * generation writes alongside it and that nothing here needs. */
	uint8_t *keys = (uint8_t *)wireguard_scratch_alloc(WG_KEM_SECRET_LEN + WG_KEM_PUBLIC_LEN);
	bool ok = false;
	if (keys) {
		ok = (wg_mlkem_keypair_derand(keys + WG_KEM_SECRET_LEN, keys, seed) == 0) &&
		     (wg_mlkem_dec(ss, ct, keys) == 0);
		crypto_zero(keys, WG_KEM_SECRET_LEN + WG_KEM_PUBLIC_LEN);
		wireguard_scratch_free(keys);
	}
	return ok;
}
