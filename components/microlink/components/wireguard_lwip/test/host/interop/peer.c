/*
 * The C end of the interoperability test against tailscale/wireguard-go: the handshake
 * and transport code of wireguard.c over a UDP socket on localhost.
 *
 *   peer pub <priv_hex>                                         print the public key
 *   peer <c-init|go-init> <hybrid 0|1> <c_priv> <go_pub> <c_port> <go_port> [psk]
 *
 * Exit code 0 = handshake done and a packet from the Go side decrypted.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "wireguard.h"
#include "crypto.h"
#include "host_platform.h"

static int unhex(const char *s, uint8_t *out, size_t n) {
	if (strlen(s) != 2 * n) return -1;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
		out[i] = (uint8_t)v;
	}
	return 0;
}

static void die(const char *what) {
	printf("C FAIL: %s\n", what);
	exit(1);
}

static int sock;
static struct sockaddr_in go_addr;

static ssize_t rx(uint8_t *buf, size_t cap) {
	ssize_t n = recv(sock, buf, cap, 0);
	if (n < 0) die("timeout waiting for the Go side");
	return n;
}

static void tx(const uint8_t *buf, size_t len) {
	if (sendto(sock, buf, len, 0, (struct sockaddr *)&go_addr, sizeof(go_addr)) != (ssize_t)len) die("sendto");
}

/* A 28-byte ICMP echo request 10.9.0.2 -> 10.9.0.1, zero-padded to 32 bytes. */
static size_t inner_packet(uint8_t *p) {
	static const uint8_t ip[20] = { 0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 9, 0, 2, 10, 9, 0, 1 };
	memset(p, 0, 32);
	memcpy(p, ip, 20);
	uint32_t sum = 0;
	for (int i = 0; i < 20; i += 2) sum += (uint32_t)((p[i] << 8) | p[i + 1]);
	sum = (sum & 0xFFFF) + (sum >> 16);
	sum = ~(sum + (sum >> 16)) & 0xFFFF;
	p[10] = (uint8_t)(sum >> 8); p[11] = (uint8_t)sum;
	p[20] = 8; p[22] = 0xF7; p[23] = 0xFF;   /* echo request, checksum of 08 00 .. 00 */
	return 32;
}

static void send_data(struct wireguard_keypair *kp) {
	uint8_t inner[32], out[16 + 32 + 16] = { 0 };
	size_t n = inner_packet(inner);
	out[0] = MESSAGE_TRANSPORT_DATA;
	memcpy(out + 4, &kp->remote_index, 4);
	U64TO8_LITTLE(out + 8, kp->sending_counter);
	wireguard_encrypt_packet(out + 16, inner, n, kp);
	tx(out, 16 + n + 16);
}

/* Waits for a transport packet that decrypts under one of the peer's keys and carries
 * an IPv4 packet from 10.9.0.1 (keepalives are skipped). */
static struct wireguard_keypair *recv_data(struct wireguard_peer *peer) {
	uint8_t buf[2048], plain[2048];
	for (int tries = 0; tries < 10; tries++) {
		ssize_t n = rx(buf, sizeof(buf));
		if (wireguard_get_message_type(buf, (size_t)n) != MESSAGE_TRANSPORT_DATA) continue;
		uint32_t receiver;
		memcpy(&receiver, buf + 4, 4);
		struct wireguard_keypair *kp = get_peer_keypair_for_idx(peer, receiver);
		if (!kp) die("transport packet for an unknown index");
		uint64_t counter = U8TO64_LITTLE(buf + 8);
		if (!wireguard_decrypt_packet(plain, buf + 16, (size_t)n - 16, counter, kp)) die("transport packet does not decrypt");
		kp = keypair_update(peer, kp);
		if (n - 32 == 0) continue;   /* keepalive */
		static const uint8_t src[4] = { 10, 9, 0, 1 };
		if (plain[0] != 0x45 || memcmp(plain + 12, src, 4) != 0) die("decrypted packet is not the expected one");
		return kp;
	}
	die("no data packet from the Go side");
	return NULL;
}

int main(int argc, char **argv) {
	uint8_t priv[32], go_pub[32], psk[32];
	static struct wireguard_device dev;
	static uint8_t buf[2048], out[2048];
	wireguard_init();

	if (argc == 3 && !strcmp(argv[1], "pub")) {
		if (unhex(argv[2], priv, 32) || !wireguard_device_init(&dev, priv)) return 1;
		for (int i = 0; i < 32; i++) printf("%02x", dev.public_key[i]);
		printf("\n");
		return 0;
	}
	if (argc < 7) return 2;
	bool c_init = !strcmp(argv[1], "c-init");
	bool hybrid = atoi(argv[2]) != 0;
	if (unhex(argv[3], priv, 32) || unhex(argv[4], go_pub, 32)) return 2;
	bool have_psk = (argc > 7) && !unhex(argv[7], psk, 32);

	struct timeval tv;
	gettimeofday(&tv, NULL);
	host_tai_seconds = (uint64_t)tv.tv_sec;

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[5])) };
	inet_pton(AF_INET, "127.0.0.1", &me.sin_addr);
	go_addr = me;
	go_addr.sin_port = htons((uint16_t)atoi(argv[6]));
	if (bind(sock, (struct sockaddr *)&me, sizeof(me))) die("bind");
	struct timeval to = { .tv_sec = 8 };
	setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &to, sizeof(to));

	if (!wireguard_device_init(&dev, priv)) die("device init");
	struct wireguard_peer *peer = peer_alloc(&dev);
	if (!wireguard_peer_init(&dev, peer, go_pub, have_psk ? psk : NULL)) die("peer init");
	peer->hybrid = hybrid;
	size_t init_len = hybrid ? sizeof(struct message_hybrid_initiation) : sizeof(struct message_handshake_initiation);
	size_t resp_len = hybrid ? sizeof(struct message_hybrid_response) : sizeof(struct message_handshake_response);
	uint8_t want_init = hybrid ? MESSAGE_HYBRID_INITIATION : MESSAGE_HANDSHAKE_INITIATION;
	uint8_t want_resp = hybrid ? MESSAGE_HYBRID_RESPONSE : MESSAGE_HANDSHAKE_RESPONSE;

	if (c_init) {
		bool ok = hybrid ? wireguard_create_hybrid_initiation(&dev, peer, (void *)out, false)
		                 : wireguard_create_handshake_initiation(&dev, peer, (void *)out);
		if (!ok) die("create initiation");
		tx(out, init_len);
		ssize_t n = rx(buf, sizeof(buf));
		if (wireguard_get_message_type(buf, (size_t)n) != want_resp) die("response of an unexpected type or length");
		if (!wireguard_check_mac1(&dev, buf, resp_len - 32, buf + resp_len - 32)) die("response mac1");
		ok = hybrid ? wireguard_process_hybrid_response(&dev, peer, (void *)buf)
		            : wireguard_process_handshake_response(&dev, peer, (void *)buf);
		if (!ok) die("process response");
		if (!wireguard_start_session(peer, true)) die("start session");
		send_data(&peer->curr_keypair);
		recv_data(peer);
	} else {
		ssize_t n = rx(buf, sizeof(buf));
		if (wireguard_get_message_type(buf, (size_t)n) != want_init) die("initiation of an unexpected type or length");
		if (!wireguard_check_mac1(&dev, buf, init_len - 32, buf + init_len - 32)) die("initiation mac1");
		uint8_t *kem_public = NULL;
		struct wireguard_peer *p = hybrid ? wireguard_process_hybrid_initiation(&dev, (void *)buf, &kem_public)
		                                  : wireguard_process_initiation_message(&dev, (void *)buf);
		if (p != peer) die("process initiation");
		bool ok = hybrid ? wireguard_create_hybrid_response(&dev, peer, (void *)out, wireguard_message_is_retry(buf), kem_public)
		                 : wireguard_create_handshake_response(&dev, peer, (void *)out);
		wireguard_kem_public_free(kem_public);
		if (!ok) die("create response");
		if (!wireguard_start_session(peer, false)) die("start session");
		tx(out, resp_len);
		send_data(recv_data(peer));
		usleep(300 * 1000);
	}
	if (host_scratch_live != 0) die("scratch memory left allocated");
	printf("C OK\n");
	return 0;
}
