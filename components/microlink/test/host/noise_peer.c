/* Drives the firmware's ml_noise.c from stdin, one command per line, so that
 * test_noise.py can play the control server with an independent
 * implementation (OpenSSL through the Python "cryptography" package).
 *
 *   INIT <server_pub>            -> PUB <machine_pub> / MSG1 <msg1>
 *   MSG2 <payload>               -> ACCEPT <tx_key> <rx_key> | REJECT
 *                                   (tried on a copy; the state is kept only on ACCEPT)
 *   ENC <nonce> <plaintext|->    -> CT <ciphertext+tag>          (tx key)
 *   DEC <nonce> <ciphertext|->   -> PT <plaintext|-> | FAIL      (rx key)
 */
#include "microlink_internal.h"
#include "ml_x25519.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

/* Fixed "random" bytes: the ephemeral key must be the same on every run. */
void esp_fill_random(void *buf, size_t len) {
    uint8_t *p = buf;
    for (size_t i = 0; i < len; i++) p[i] = (uint8_t)(0xA0 + i * 7);
}

static size_t unhex(const char *s, uint8_t **out) {
    if (strcmp(s, "-") == 0) { *out = malloc(1); return 0; }
    size_t n = strlen(s) / 2;
    uint8_t *b = malloc(n + 1);
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) { fprintf(stderr, "bad hex\n"); exit(2); }
        b[i] = (uint8_t)v;
    }
    *out = b;
    return n;
}

static void put(const char *tag, const uint8_t *b, size_t n) {
    printf("%s ", tag);
    if (n == 0) printf("-");
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

int main(void) {
    static ml_noise_state_t st;
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;

    while ((got = getline(&line, &cap, stdin)) > 0) {
        while (got > 0 && (line[got - 1] == '\n' || line[got - 1] == '\r')) line[--got] = 0;
        char *cmd = strtok(line, " ");
        char *a1 = strtok(NULL, " ");
        char *a2 = strtok(NULL, " ");
        if (!cmd || !a1) { fprintf(stderr, "bad line\n"); return 2; }

        if (strcmp(cmd, "INIT") == 0) {
            uint8_t priv[32], pub[32], *srv, msg1[128];
            size_t len = 0;
            for (int i = 0; i < 32; i++) priv[i] = (uint8_t)(3 * i + 1);
            priv[0] &= 248; priv[31] &= 127; priv[31] |= 64;
            ml_x25519_base(pub, priv, 1);
            if (unhex(a1, &srv) != 32) return 2;
            ml_noise_init(&st, priv, pub, srv);
            if (ml_noise_write_msg1(&st, msg1, &len) != ESP_OK) return 2;
            put("PUB", pub, 32); printf("\n");
            put("MSG1", msg1, len); printf("\n");
            free(srv);
        } else if (strcmp(cmd, "MSG2") == 0) {
            uint8_t *m;
            size_t n = unhex(a1, &m);
            ml_noise_state_t tmp = st;
            esp_err_t r = ml_noise_read_msg2(&tmp, m, n);
            if (r == ESP_OK && tmp.handshake_complete) {
                st = tmp;
                put("ACCEPT", st.tx_key, 32); put("", st.rx_key, 32); printf("\n");
            } else if (r != ESP_OK && !tmp.handshake_complete) {
                printf("REJECT\n");
            } else {
                printf("INCONSISTENT\n");
            }
            free(m);
        } else if (strcmp(cmd, "ENC") == 0 && a2) {
            uint8_t *pt;
            size_t n = unhex(a2, &pt);
            uint8_t *ct = malloc(n + 16);
            if (ml_noise_encrypt(st.tx_key, strtoull(a1, NULL, 10), NULL, 0, pt, n, ct) != ESP_OK) return 2;
            put("CT", ct, n + 16); printf("\n");
            free(pt); free(ct);
        } else if (strcmp(cmd, "DEC") == 0 && a2) {
            uint8_t *ct;
            size_t n = unhex(a2, &ct);
            size_t pn = n >= 16 ? n - 16 : 0;
            /* Exact-size buffer: ASan catches a write past the plaintext.
             * The 0x5A fill shows a write that happens despite a bad tag. */
            uint8_t *pt = malloc(pn + 1);
            memset(pt, 0x5A, pn + 1);
            esp_err_t r = ml_noise_decrypt(st.rx_key, strtoull(a1, NULL, 10), NULL, 0, ct, n, pt);
            if (r == ESP_OK) {
                put("PT", pt, pn); printf("\n");
            } else {
                bool clean = true;
                for (size_t i = 0; i < pn; i++) if (pt[i] != 0x5A) clean = false;
                printf(clean ? "FAIL\n" : "FAIL-BUT-WROTE\n");
            }
            free(ct); free(pt);
        } else {
            fprintf(stderr, "unknown command\n");
            return 2;
        }
        fflush(stdout);
    }
    free(line);
    return 0;
}
