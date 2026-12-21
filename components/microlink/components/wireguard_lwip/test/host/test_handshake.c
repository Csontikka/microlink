/*
 * The handshake code of wireguard.c against itself: both kinds, both roles, the
 * cases where the two ends disagree, tampering, and every allocation failing in turn.
 * Interoperability with tailscale/wireguard-go is a separate test (interop/).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wireguard.h"
#include "crypto.h"
#include "host_platform.h"

static int fails;
#define CHECK(x) do { if (!(x)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #x); fails++; } } while (0)

struct side {
	struct wireguard_device *dev;
	struct wireguard_peer *peer;   /* the other side, as this side sees it */
};

static void make_pair(struct side *a, struct side *b, const uint8_t *psk) {
	uint8_t ka[32], kb[32];
	wireguard_random_bytes(ka, 32);
	wireguard_random_bytes(kb, 32);
	a->dev = calloc(1, sizeof(*a->dev));
	b->dev = calloc(1, sizeof(*b->dev));
	CHECK(wireguard_device_init(a->dev, ka));
	CHECK(wireguard_device_init(b->dev, kb));
	a->peer = peer_alloc(a->dev);
	b->peer = peer_alloc(b->dev);
	CHECK(wireguard_peer_init(a->dev, a->peer, b->dev->public_key, psk));
	CHECK(wireguard_peer_init(b->dev, b->peer, a->dev->public_key, psk));
}

/* The initiator's KEM key between processing a hybrid initiation and creating its response. */
static uint8_t *g_kem;
static struct wireguard_peer *phi(struct wireguard_device *dev, void *msg) {
	wireguard_kem_public_free(g_kem); g_kem = NULL;
	return wireguard_process_hybrid_initiation(dev, msg, &g_kem);
}
static bool chr(struct wireguard_device *dev, struct wireguard_peer *peer, void *dst, bool retry) {
	bool ok = wireguard_create_hybrid_response(dev, peer, dst, retry, g_kem);
	wireguard_kem_public_free(g_kem); g_kem = NULL;
	return ok;
}

static void free_pair(struct side *a, struct side *b) {
	wireguard_kem_public_free(g_kem); g_kem = NULL;
	free(a->dev);
	free(b->dev);
}

/* Time moves on between handshakes: the responder limits initiations per peer. */
static void tick(void) {
	host_now_ms += 6000;
	host_tai_seconds += 6;
}

/* One full handshake, i initiating. Buffers are sized for the hybrid forms. */
static bool handshake(struct side *i, struct side *r, bool hybrid, bool retry) {
	static uint8_t init[sizeof(struct message_hybrid_initiation)];
	static uint8_t resp[sizeof(struct message_hybrid_response)];
	size_t init_len = hybrid ? sizeof(struct message_hybrid_initiation) : sizeof(struct message_handshake_initiation);
	size_t resp_len = hybrid ? sizeof(struct message_hybrid_response) : sizeof(struct message_handshake_response);
	struct wireguard_peer *p;
	tick();
	if (hybrid) {
		if (!wireguard_create_hybrid_initiation(i->dev, i->peer, (void *)init, retry)) return false;
	} else {
		if (!wireguard_create_handshake_initiation(i->dev, i->peer, (void *)init)) return false;
	}
	if (wireguard_get_message_type(init, init_len) != (hybrid ? MESSAGE_HYBRID_INITIATION : MESSAGE_HANDSHAKE_INITIATION)) return false;
	if (wireguard_message_is_retry(init) != (hybrid && retry)) return false;
	if (!wireguard_check_mac1(r->dev, init, init_len - 32, init + init_len - 32)) return false;
	p = hybrid ? phi(r->dev, (void *)init)
	           : wireguard_process_initiation_message(r->dev, (void *)init);
	if (p != r->peer) return false;
	if (hybrid) {
		if (!chr(r->dev, r->peer, (void *)resp, wireguard_message_is_retry(init))) return false;
	} else {
		if (!wireguard_create_handshake_response(r->dev, r->peer, (void *)resp)) return false;
	}
	if (!wireguard_start_session(r->peer, false)) return false;
	if (wireguard_get_message_type(resp, resp_len) != (hybrid ? MESSAGE_HYBRID_RESPONSE : MESSAGE_HANDSHAKE_RESPONSE)) return false;
	if (wireguard_message_is_retry(resp) != (hybrid && retry)) return false;
	if (!wireguard_check_mac1(i->dev, resp, resp_len - 32, resp + resp_len - 32)) return false;
	uint32_t receiver;
	memcpy(&receiver, resp + 8, 4);
	if (peer_lookup_by_handshake(i->dev, receiver) != i->peer) return false;
	if (!(hybrid ? wireguard_process_hybrid_response(i->dev, i->peer, (void *)resp)
	             : wireguard_process_handshake_response(i->dev, i->peer, (void *)resp))) return false;
	if (!wireguard_start_session(i->peer, true)) return false;
	return true;
}

/* The two ends hold the same pair of transport keys: a packet goes through each way. */
static bool session_works(struct side *i, struct side *r) {
	struct wireguard_keypair *ki = &i->peer->curr_keypair;   /* initiator: current */
	struct wireguard_keypair *kr = &r->peer->next_keypair;   /* responder: next, until confirmed */
	uint8_t plain[64], enc[64 + 16], dec[64];
	if (!ki->valid || !kr->valid) return false;
	if (ki->local_index != kr->remote_index || kr->local_index != ki->remote_index) return false;
	wireguard_random_bytes(plain, sizeof(plain));
	wireguard_encrypt_packet(enc, plain, sizeof(plain), ki);
	if (!wireguard_decrypt_packet(dec, enc, sizeof(enc), 0, kr) || memcmp(dec, plain, sizeof(plain))) return false;
	wireguard_encrypt_packet(enc, plain, sizeof(plain), kr);
	if (!wireguard_decrypt_packet(dec, enc, sizeof(enc), 0, ki) || memcmp(dec, plain, sizeof(plain))) return false;
	return memcmp(ki->sending_key, ki->receiving_key, 32) != 0;
}

static void test_good(void) {
	struct side a, b;
	uint8_t psk[32];
	wireguard_random_bytes(psk, 32);
	for (int with_psk = 0; with_psk < 2; with_psk++) {
		make_pair(&a, &b, with_psk ? psk : NULL);
		CHECK(handshake(&a, &b, false, false) && session_works(&a, &b));
		CHECK(handshake(&b, &a, false, false) && session_works(&b, &a));
		a.peer->hybrid = b.peer->hybrid = true;
		CHECK(handshake(&a, &b, true, false) && session_works(&a, &b));
		CHECK(handshake(&b, &a, true, false) && session_works(&b, &a));
		CHECK(handshake(&a, &b, true, true) && session_works(&a, &b));
		/* back to the classical kind: the change applies from the next handshake */
		a.peer->hybrid = b.peer->hybrid = false;
		CHECK(handshake(&a, &b, false, false) && session_works(&a, &b));
		CHECK(host_scratch_live == 0);
		free_pair(&a, &b);
	}
	/* A hybrid and a classical handshake over the same static keys give different keys;
	 * so do two hybrid ones (fresh ephemeral and ML-KEM keys each time). */
	uint8_t k1[32], k2[32];
	make_pair(&a, &b, NULL);
	CHECK(handshake(&a, &b, false, false));
	memcpy(k1, a.peer->curr_keypair.sending_key, 32);
	a.peer->hybrid = b.peer->hybrid = true;
	CHECK(handshake(&a, &b, true, false));
	memcpy(k2, a.peer->curr_keypair.sending_key, 32);
	CHECK(memcmp(k1, k2, 32) != 0);
	CHECK(handshake(&a, &b, true, false));
	CHECK(memcmp(k2, a.peer->curr_keypair.sending_key, 32) != 0);
	free_pair(&a, &b);
}

static void test_message_types(void) {
	uint8_t m[1400] = { 0 };
	m[0] = 1;
	CHECK(wireguard_get_message_type(m, 148) == MESSAGE_HANDSHAKE_INITIATION);
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_HYBRID_INITIATION);
	CHECK(wireguard_get_message_type(m, 147) == MESSAGE_INVALID);
	CHECK(wireguard_get_message_type(m, 1347) == MESSAGE_INVALID);
	CHECK(wireguard_get_message_type(m, 1349) == MESSAGE_INVALID);
	CHECK(wireguard_get_message_type(m, 1196) == MESSAGE_INVALID);
	m[3] = 0x80;
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_HYBRID_INITIATION);
	CHECK(wireguard_message_is_retry(m));
	m[3] = 0x40;
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_INVALID);
	m[3] = 0; m[2] = 1;
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_INVALID);
	m[2] = 0; m[0] = 2;
	CHECK(wireguard_get_message_type(m, 92) == MESSAGE_HANDSHAKE_RESPONSE);
	CHECK(wireguard_get_message_type(m, 1196) == MESSAGE_HYBRID_RESPONSE);
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_INVALID);
	m[0] = 3;
	CHECK(wireguard_get_message_type(m, 64) == MESSAGE_COOKIE_REPLY);
	m[3] = 0x80;
	CHECK(wireguard_get_message_type(m, 64) == MESSAGE_INVALID);
	m[0] = 4;
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_INVALID);
	m[3] = 0;
	CHECK(wireguard_get_message_type(m, 1348) == MESSAGE_TRANSPORT_DATA);
	CHECK(wireguard_get_message_type(m, 1196) == MESSAGE_TRANSPORT_DATA);
	CHECK(sizeof(struct message_hybrid_initiation) == 1348);
	CHECK(sizeof(struct message_hybrid_response) == 1196);
	CHECK(sizeof(struct message_handshake_initiation) == 148);
	CHECK(sizeof(struct message_handshake_response) == 92);
}

/* The two ends disagree about the kind: nothing comes up, nothing is left behind,
 * and the next handshake after they agree works. */
static void test_mismatch(void) {
	struct side a, b;
	static struct message_hybrid_initiation hi;
	static struct message_hybrid_response hr;
	struct message_handshake_initiation ci;
	struct message_handshake_response cr;
	make_pair(&a, &b, NULL);

	/* initiator hybrid, responder classical */
	a.peer->hybrid = true;
	tick();
	CHECK(!wireguard_create_handshake_initiation(a.dev, a.peer, &ci));
	CHECK(wireguard_create_hybrid_initiation(a.dev, a.peer, &hi, false));
	CHECK(phi(b.dev, &hi) == NULL);
	CHECK(!b.peer->handshake.valid && g_kem == NULL);

	/* initiator classical, responder hybrid */
	a.peer->hybrid = false; b.peer->hybrid = true;
	tick();
	CHECK(!wireguard_create_hybrid_initiation(a.dev, a.peer, &hi, false));
	CHECK(wireguard_create_handshake_initiation(a.dev, a.peer, &ci));
	CHECK(wireguard_process_initiation_message(b.dev, &ci) == NULL);
	CHECK(!b.peer->handshake.valid);

	/* a response of the other kind than the initiation, and one after the peer changed kind */
	a.peer->hybrid = b.peer->hybrid = true;
	tick();
	CHECK(wireguard_create_hybrid_initiation(a.dev, a.peer, &hi, false));
	CHECK(phi(b.dev, &hi) == b.peer);
	CHECK(!wireguard_create_handshake_response(b.dev, b.peer, &cr));   /* pending handshake is hybrid */
	CHECK(b.peer->handshake.valid);
	CHECK(chr(b.dev, b.peer, &hr, false));
	memset(&cr, 0, sizeof(cr));
	CHECK(!wireguard_process_handshake_response(a.dev, a.peer, &cr));
	a.peer->hybrid = false;
	CHECK(!wireguard_process_hybrid_response(a.dev, a.peer, &hr));
	a.peer->hybrid = true;
	CHECK(wireguard_process_hybrid_response(a.dev, a.peer, &hr));
	CHECK(host_scratch_live == 0);

	/* the response for a peer other than the one whose initiation was processed last */
	tick();
	CHECK(wireguard_create_hybrid_initiation(a.dev, a.peer, &hi, false));
	CHECK(phi(b.dev, &hi) == b.peer);
	CHECK(!wireguard_create_hybrid_response(b.dev, b.peer, &hr, false, NULL));   /* no key: no response */
	wireguard_kem_public_free(g_kem); g_kem = NULL;
	CHECK(host_scratch_live == 0);

	CHECK(handshake(&a, &b, true, false) && session_works(&a, &b));
	free_pair(&a, &b);
}

static void test_tamper_and_replay(void) {
	struct side a, b;
	static struct message_hybrid_initiation hi, hi2;
	static struct message_hybrid_response hr, hr2;
	make_pair(&a, &b, NULL);
	a.peer->hybrid = b.peer->hybrid = true;

	tick();
	CHECK(wireguard_create_hybrid_initiation(a.dev, a.peer, &hi, false));
	/* each field of the initiation, one flipped bit at a time */
	size_t at[] = { 8, 40, 40 + 600, 40 + 1199, 40 + 1200, 40 + 1247, 40 + 1248, 40 + 1275 };
	for (size_t n = 0; n < sizeof(at) / sizeof(at[0]); n++) {
		memcpy(&hi2, &hi, sizeof(hi));
		((uint8_t *)&hi2)[at[n]] ^= 0x10;
		CHECK(phi(b.dev, &hi2) == NULL);
		CHECK(host_scratch_live == 0 && !b.peer->handshake.valid);
	}
	/* a classical initiation padded to the hybrid length, and a truncated hybrid one read as classical */
	CHECK(wireguard_process_initiation_message(b.dev, (void *)&hi) == NULL);

	CHECK(phi(b.dev, &hi) == b.peer);
	/* the same initiation again (replay, or the copy mirrored over the relay): dropped,
	 * and the pending one is still answerable */
	{ uint8_t *k2 = (uint8_t *)1; CHECK(wireguard_process_hybrid_initiation(b.dev, &hi, &k2) == NULL && k2 == NULL); }
	CHECK(wireguard_process_hybrid_initiation(b.dev, &hi, NULL) == NULL);
	CHECK(b.peer->handshake.valid && g_kem != NULL);
	CHECK(chr(b.dev, b.peer, &hr, false));
	CHECK(host_scratch_live == 0);

	size_t rat[] = { 12, 44, 44 + 500, 44 + 1103, 44 + 1104, 44 + 1119 };
	for (size_t n = 0; n < sizeof(rat) / sizeof(rat[0]); n++) {
		memcpy(&hr2, &hr, sizeof(hr));
		((uint8_t *)&hr2)[rat[n]] ^= 0x10;
		CHECK(!wireguard_process_hybrid_response(a.dev, a.peer, &hr2));
		CHECK(host_scratch_live == 0 && a.peer->handshake.valid);
	}
	CHECK(wireguard_process_hybrid_response(a.dev, a.peer, &hr));
	CHECK(wireguard_start_session(a.peer, true));
	/* the response again: the handshake is gone */
	CHECK(!wireguard_process_hybrid_response(a.dev, a.peer, &hr));
	CHECK(wireguard_start_session(b.peer, false));
	CHECK(session_works(&a, &b));
	free_pair(&a, &b);
}

/* Every scratch allocation of a hybrid handshake failing in turn: the attempt fails
 * cleanly, nothing leaks, and the next attempt goes through. */
static void test_alloc_failures(void) {
	struct side a, b;
	make_pair(&a, &b, NULL);
	a.peer->hybrid = b.peer->hybrid = true;
	size_t before = host_scratch_calls;
	CHECK(handshake(&a, &b, true, false));
	size_t n_alloc = host_scratch_calls - before;
	size_t failed = 0;
	for (size_t i = 0; i < n_alloc; i++) {
		host_scratch_fail_at = (long)i;
		bool ok = handshake(&a, &b, true, false);
		CHECK(host_scratch_fail_at == -1);   /* the failure was consumed */
		host_scratch_fail_at = -1;
		if (!ok) failed++;
		wireguard_kem_public_free(g_kem); g_kem = NULL;
		CHECK(host_scratch_live == 0);
		CHECK(handshake(&a, &b, true, false) && session_works(&a, &b));
	}
	CHECK(failed == n_alloc);
	printf("hybrid handshake: %zu scratch allocations, peak %zu bytes\n", n_alloc, host_scratch_peak);
	free_pair(&a, &b);
}

int main(void) {
	wireguard_init();
	test_message_types();
	test_good();
	test_mismatch();
	test_tamper_and_replay();
	test_alloc_failures();
	CHECK(host_scratch_live == 0);
	printf(fails ? "test_handshake: %d FAILED\n" : "test_handshake: PASS\n", fails);
	return fails != 0;
}
