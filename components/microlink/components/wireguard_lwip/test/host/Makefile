# Host tests of the WireGuard handshake code (no lwIP, no ESP-IDF).  make test
SRC := ../../src
CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-pointer-arith -std=gnu11 -fsanitize=address,undefined -fno-sanitize-recover=undefined
INC := -I. -Istubs -I$(SRC) -I$(SRC)/crypto/refc
CRYPTO := $(SRC)/crypto.c $(SRC)/crypto/refc/blake2s.c $(SRC)/crypto/refc/chacha20.c \
          $(SRC)/crypto/refc/chacha20poly1305.c $(SRC)/crypto/refc/poly1305-donna.c $(SRC)/crypto/refc/x25519.c
KEM := $(SRC)/wg_kem.c
BUILD := build

.PHONY: test clean
# AddressSanitizer of older compilers (gcc 12) loops on "DEADLYSIGNAL" at start on kernels with
# 32 bits of mmap randomisation, at random; without address space randomisation it never does.
RUN ?= setarch $(shell uname -m) -R

test: $(BUILD)/test_kem $(BUILD)/test_handshake
	$(RUN) $(BUILD)/test_kem
	$(RUN) $(BUILD)/test_handshake

$(BUILD)/test_handshake: test_handshake.c host_platform.c $(KEM) $(CRYPTO) $(SRC)/wireguard.c $(SRC)/wireguard.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wno-unused-function $(INC) -o $@ test_handshake.c host_platform.c $(KEM) $(CRYPTO) $(SRC)/wireguard.c

$(BUILD)/test_kem: test_kem.c host_platform.c $(KEM) $(SRC)/crypto.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wno-unused-function $(INC) -o $@ test_kem.c host_platform.c $(KEM) $(SRC)/crypto.c

clean:
	rm -rf $(BUILD)
