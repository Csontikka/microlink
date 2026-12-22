# Host tests for the Noise control channel (ml_noise.c), run on Linux:
#   make test        needs gcc and python3 with the "cryptography" package
ML   := ../..
WG   := $(ML)/components/wireguard_lwip/src
CC   ?= gcc
CFLAGS := -std=gnu17 -O1 -g -Wall -Werror \
          -fsanitize=address,undefined -fno-sanitize-recover=all \
          -Istubs -I. -I$(ML)/src -I$(WG) -I$(WG)/crypto/refc
SRCS := noise_peer.c $(ML)/src/ml_noise.c $(ML)/src/ml_x25519.c $(WG)/crypto.c \
        $(WG)/crypto/refc/blake2s.c $(WG)/crypto/refc/chacha20.c \
        $(WG)/crypto/refc/chacha20poly1305.c $(WG)/crypto/refc/poly1305-donna.c

noise_state.gen.h: $(ML)/include/microlink_internal.h
	tr -d '\r' < $< | awk '/^#define ML_(NOISE_[A-Z_]+|CTRL_PROTOCOL_VER) /{print} \
	  /^typedef struct \{$$/{buf="";grab=1} grab{buf=buf $$0 "\n"} \
	  /^\} ml_noise_state_t;$$/{printf "%s",buf; found=1} /^\}/{grab=0} \
	  END{if(!found) exit 1}' > $@

noise_peer: $(SRCS) noise_state.gen.h stubs/microlink_internal.h
	$(CC) $(CFLAGS) -o $@ $(SRCS)

test: noise_peer
	@# setarch -R: on some kernels ASan loops on "DEADLYSIGNAL" at start when address randomisation is on
	setarch $$(uname -m) -R python3 test_noise.py ./noise_peer

clean:
	rm -f noise_peer noise_state.gen.h

.PHONY: test clean
