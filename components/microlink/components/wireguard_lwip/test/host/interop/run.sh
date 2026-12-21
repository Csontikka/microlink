#!/bin/sh
# Interoperability of wireguard.c with tailscale/wireguard-go, both handshake kinds, both roles.
#   WG_GO=<checkout of github.com/tailscale/wireguard-go> sh run.sh
# Needs gcc and docker (the Go side is built in a golang container, then run on this host).
set -u
cd "$(dirname "$0")" || exit 1
: "${WG_GO:?set WG_GO to a tailscale/wireguard-go checkout}"
GOIMG=${GOIMG:-golang:1.26}
B=build
mkdir -p $B
SRC=../../../src

gcc -O2 -g -Wall -Wno-unused-function -Wno-stringop-overread -Wno-sign-compare -Wno-pointer-arith -std=gnu11 \
  -I.. -I../stubs -I$SRC -I$SRC/crypto/refc -o $B/peer peer.c ../host_platform.c $SRC/wg_kem.c $SRC/wireguard.c \
  $SRC/crypto.c $SRC/crypto/refc/blake2s.c $SRC/crypto/refc/chacha20.c $SRC/crypto/refc/chacha20poly1305.c \
  $SRC/crypto/refc/poly1305-donna.c $SRC/crypto/refc/x25519.c || exit 1

if [ ! -x $B/gopeer ] || [ main.go -nt $B/gopeer ]; then
  rm -rf $B/gosrc && mkdir -p $B/gosrc && cp main.go $B/gosrc/
  cat > $B/gosrc/go.mod <<EOF
module interop

go 1.26.0

require github.com/tailscale/wireguard-go v0.0.0
replace github.com/tailscale/wireguard-go => /wg-go
EOF
  docker run --rm --memory 1500m --label project=esp32-tailscale-subnet-router \
    -v "$(cd "$WG_GO" && pwd)":/wg-go:ro -v "$(pwd)/$B/gosrc":/src -v "$(pwd)/$B":/out \
    -e CGO_ENABLED=0 -e GOFLAGS=-mod=mod -w /src $GOIMG \
    sh -c 'go mod tidy >/dev/null 2>&1; go build -o /out/gopeer . && chown '"$(id -u):$(id -g)"' /out/gopeer' || exit 1
fi

rnd() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
fails=0
port=47000
# mode, C hybrid, Go hybrid, psk, expected (ok|fail)
one() {
  mode=$1; ch=$2; gh=$3; psk=$4; expect=$5
  port=$((port + 2))
  cpriv=$(rnd); gpriv=$(rnd)
  cpub=$($B/peer pub $cpriv); gpub=$($B/peer pub $gpriv)
  pskhex=""; [ "$psk" = 1 ] && pskhex=$(rnd)
  MODE=$mode GO_PRIV=$gpriv C_PUB=$cpub GO_PORT=$port C_PORT=$((port + 1)) PSK=$pskhex \
    GO_HYBRID=$([ "$gh" = 1 ] && echo true || echo false) VERBOSE=${VERBOSE:-} $B/gopeer > $B/go.log 2>&1 &
  gopid=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do grep -q "GO READY" $B/go.log 2>/dev/null && break; sleep 0.2; done
  $B/peer $mode $ch $cpriv $gpub $((port + 1)) $port $pskhex > $B/c.log 2>&1; crc=$?
  wait $gopid; grc=$?
  got=fail; [ $crc = 0 ] && [ $grc = 0 ] && got=ok
  res=PASS; [ "$got" = "$expect" ] || { res=FAIL; fails=$((fails + 1)); }
  echo "$res  $mode C-hybrid=$ch Go-hybrid=$gh psk=$psk -> $got (expected $expect)  [$(tail -1 $B/c.log) | $(tail -1 $B/go.log)]"
  [ "$res" = FAIL ] && { cat $B/c.log $B/go.log; }
}
for mode in c-init go-init; do
  for psk in 0 1; do
    one $mode 0 0 $psk ok
    one $mode 1 1 $psk ok
  done
  # the two ends disagree: no tunnel either way round
  one $mode 1 0 0 fail
  one $mode 0 1 0 fail
done
[ $fails = 0 ] && echo "interop: ALL PASS" || echo "interop: $fails FAILED"
exit $fails
