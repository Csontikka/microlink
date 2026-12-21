/* ML-KEM-768 through wg_kem.h against the known-answer vector of mlkem-native v2.1.0. */
#include <stdio.h>
#include <string.h>
#include "wg_kem.h"
#include "host_platform.h"
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_expected_test_vectors.h"

static int fails;
#define CHECK(x) do { if (!(x)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #x); fails++; } } while (0)

int main(void) {
	uint8_t seed[WG_KEM_SEED_LEN], pk[WG_KEM_PUBLIC_LEN], ct[WG_KEM_CIPHERTEXT_LEN], ss[32], ss2[32];
	memcpy(seed, test_vector_d, 32);
	memcpy(seed + 32, test_vector_z, 32);

	CHECK(wg_kem_public_from_seed(pk, seed));
	CHECK(memcmp(pk, test_vector_pk, sizeof(pk)) == 0);
	CHECK(wg_kem_check_public(pk));

	CHECK(wg_kem_encapsulate(ct, ss, pk, test_vector_m));
	CHECK(memcmp(ct, test_vector_ct, sizeof(ct)) == 0);
	CHECK(memcmp(ss, test_vector_ss, 32) == 0);

	CHECK(wg_kem_decapsulate(ss2, test_vector_ct, seed));
	CHECK(memcmp(ss2, test_vector_ss, 32) == 0);

	/* Implicit rejection: a flipped ciphertext bit decapsulates to something else. */
	ct[100] ^= 1;
	CHECK(wg_kem_decapsulate(ss2, ct, seed));
	CHECK(memcmp(ss2, test_vector_ss, 32) != 0);

	/* Modulus check: a coefficient of 0xFFF (>= q) is rejected. */
	uint8_t bad[WG_KEM_PUBLIC_LEN];
	memcpy(bad, pk, sizeof(bad));
	bad[0] = 0xFF; bad[1] |= 0x0F;
	CHECK(!wg_kem_check_public(bad));
	CHECK(!wg_kem_encapsulate(ct, ss, bad, test_vector_m));

	CHECK(host_scratch_live == 0);
	printf("scratch peak %zu bytes in %zu allocations\n", host_scratch_peak, host_scratch_calls);

	/* Every allocation failing in turn: no crash, false, nothing leaked. */
	size_t n_alloc = host_scratch_calls;
	for (size_t i = 0; i < n_alloc + 2; i++) {
		host_scratch_fail_at = (long)i;
		bool a = wg_kem_public_from_seed(pk, seed);
		host_scratch_fail_at = (long)i;
		bool b = wg_kem_encapsulate(ct, ss, test_vector_pk, test_vector_m);
		host_scratch_fail_at = (long)i;
		bool c = wg_kem_decapsulate(ss2, test_vector_ct, seed);
		host_scratch_fail_at = -1;
		CHECK(host_scratch_live == 0);
		(void)a; (void)b; (void)c;
	}
	host_scratch_fail_at = 0;
	CHECK(!wg_kem_public_from_seed(pk, seed));
	host_scratch_fail_at = 0;
	CHECK(!wg_kem_decapsulate(ss2, test_vector_ct, seed));
	host_scratch_fail_at = 0;
	CHECK(!wg_kem_encapsulate(ct, ss, test_vector_pk, test_vector_m));

	printf(fails ? "test_kem: %d FAILED\n" : "test_kem: PASS\n", fails);
	return fails != 0;
}
