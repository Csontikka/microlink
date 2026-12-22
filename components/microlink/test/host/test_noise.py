#!/usr/bin/env python3
"""Plays the Tailscale control server against the firmware's ml_noise.c.

The server side follows tailscale/control/controlbase/handshake.go and uses
OpenSSL (X25519, ChaCha20-Poly1305) and hashlib (BLAKE2s), so nothing here
shares code with the firmware."""
import hashlib, hmac, os, struct, subprocess, sys
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

VERSION = 131
fails = 0


def check(name, ok, detail=""):
    global fails
    if not ok:
        fails += 1
    print(("PASS  " if ok else "FAIL  ") + name + ("  " + detail if detail and not ok else ""))


def raw(pub):
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def h(*parts):
    return hashlib.blake2s(b"".join(parts)).digest()


def hkdf2(ck, ikm):
    prk = hmac.new(ck, ikm, hashlib.blake2s).digest()
    t1 = hmac.new(prk, b"\x01", hashlib.blake2s).digest()
    t2 = hmac.new(prk, t1 + b"\x02", hashlib.blake2s).digest()
    return t1, t2


def nonce(n):
    return b"\x00" * 4 + struct.pack(">Q", n)


class Peer:
    def __init__(self, exe):
        self.p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, line, replies=1):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = [self.p.stdout.readline().strip() for _ in range(replies)]
        if any(o == "" for o in out):
            raise SystemExit("the peer program died (sanitizer?) on: " + line[:60])
        return out if replies > 1 else out[0]

    def close(self):
        self.p.stdin.close()
        return self.p.wait()


def hx(b):
    return b.hex() if b else "-"


def main(exe):
    srv = X25519PrivateKey.from_private_bytes(bytes(range(40, 72)))
    srv_pub = raw(srv.public_key())
    peer = Peer(exe)

    pub_line, msg1_line = peer.ask("INIT " + srv_pub.hex(), 2)
    machine_pub = bytes.fromhex(pub_line.split()[1])
    msg1 = bytes.fromhex(msg1_line.split()[1])

    # ---- message 1: what the firmware encrypted must open with OpenSSL ----
    check("msg1 is 101 bytes with the right header",
          len(msg1) == 101 and msg1[:5] == struct.pack(">HBH", VERSION, 1, 96))
    hh = h(b"Noise_IK_25519_ChaChaPoly_BLAKE2s")
    ck = hh
    hh = h(hh, b"Tailscale Control Protocol v%d" % VERSION)
    hh = h(hh, srv_pub)
    e_i = msg1[5:37]
    hh = h(hh, e_i)
    ck, k = hkdf2(ck, srv.exchange(X25519PublicKey.from_public_bytes(e_i)))
    try:
        got_pub = ChaCha20Poly1305(k).decrypt(nonce(0), msg1[37:85], hh)
    except InvalidTag:
        got_pub = None
    check("msg1: the encrypted machine key opens and matches", got_pub == machine_pub)
    hh = h(hh, msg1[37:85])
    ck, k = hkdf2(ck, srv.exchange(X25519PublicKey.from_public_bytes(machine_pub)))
    try:
        empty = ChaCha20Poly1305(k).decrypt(nonce(0), msg1[85:101], hh)
    except InvalidTag:
        empty = None
    check("msg1: the tag over the empty payload verifies", empty == b"")
    hh = h(hh, msg1[85:101])

    # ---- message 2 ----
    e_r = X25519PrivateKey.from_private_bytes(bytes(range(100, 132)))
    e_r_pub = raw(e_r.public_key())
    hh = h(hh, e_r_pub)
    ck, k = hkdf2(ck, e_r.exchange(X25519PublicKey.from_public_bytes(e_i)))
    ck, k = hkdf2(ck, e_r.exchange(X25519PublicKey.from_public_bytes(machine_pub)))
    tag = ChaCha20Poly1305(k).encrypt(nonce(0), b"", hh)
    msg2 = e_r_pub + tag
    c1, c2 = hkdf2(ck, b"")           # initiator sends with c1, receives with c2

    def flip(b, i, bit=1):
        return b[:i] + bytes([b[i] ^ bit]) + b[i + 1:]

    bad = {
        "tag: first byte changed": flip(msg2, 32),
        "tag: last bit changed": flip(msg2, 47, 0x80),
        "tag: all zero": msg2[:32] + b"\x00" * 16,
        "tag: all 0xff": msg2[:32] + b"\xff" * 16,
        "ephemeral key changed": flip(msg2, 0),
        "one byte short": msg2[:47],
        "tag missing": msg2[:32],
        "one byte long": msg2 + b"\x00",
        # a longer answer with a tag that IS valid for it: still refused
        "valid tag over a 5-byte payload": e_r_pub + ChaCha20Poly1305(k).encrypt(nonce(0), b"hello", hh),
        "tag made with the wrong key": e_r_pub + ChaCha20Poly1305(c1).encrypt(nonce(0), b"", hh),
        "tag made with nonce 1": e_r_pub + ChaCha20Poly1305(k).encrypt(nonce(1), b"", hh),
        "tag made over other associated data": e_r_pub + ChaCha20Poly1305(k).encrypt(nonce(0), b"", h(hh)),
        "random 48 bytes": hashlib.blake2s(b"x").digest() + hashlib.blake2s(b"y").digest()[:16],
    }
    for name, m in bad.items():
        check("msg2 refused: " + name, peer.ask("MSG2 " + m.hex()) == "REJECT")

    r = peer.ask("MSG2 " + msg2.hex()).split()
    check("msg2 accepted when genuine", r[0] == "ACCEPT")
    if r[0] != "ACCEPT":
        raise SystemExit("cannot continue")
    check("transport keys match the server's", bytes.fromhex(r[1]) == c1 and bytes.fromhex(r[2]) == c2)

    # ---- transport frames, both directions ----
    lens = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 1024, 4096, 65519]
    nonces = [0, 1, 255, 256, 65535, 2**24, 2**32 - 1, 2**32, 2**32 + 1, 2**40 + 7, 2**56 + 3,
              0x0102030405060708, 2**63, 2**64 - 1]
    enc_ok = dec_ok = True
    n_cases = 0
    for i, ln in enumerate(lens):
        for n in ([nonces[i % len(nonces)], nonces[(i * 5 + 3) % len(nonces)]] if ln > 300 else nonces):
            pt = hashlib.shake_128(b"%d/%d" % (ln, n)).digest(ln)
            n_cases += 1
            ct = bytes.fromhex(peer.ask("ENC %d %s" % (n, hx(pt))).split()[1])
            if ct != ChaCha20Poly1305(c1).encrypt(nonce(n), pt, None):
                enc_ok = False
                print("   encrypt differs: len=%d nonce=%d" % (ln, n))
            ct2 = ChaCha20Poly1305(c2).encrypt(nonce(n), pt, None)
            rr = peer.ask("DEC %d %s" % (n, ct2.hex())).split()
            if rr[0] != "PT" or rr[1] != hx(pt):
                dec_ok = False
                print("   decrypt differs: len=%d nonce=%d -> %s" % (ln, n, rr[0]))
    check("encrypt: %d frames byte-identical to OpenSSL" % n_cases, enc_ok)
    check("decrypt: %d OpenSSL frames open to the same plaintext" % n_cases, dec_ok)

    # ---- forged transport frames ----
    forged = written = tried = 0
    for ln in [0, 1, 16, 64, 65, 1024]:
        pt = os.urandom(ln)
        n = 77
        ct = ChaCha20Poly1305(c2).encrypt(nonce(n), pt, None)
        cases = [(n, flip(ct, len(ct) - 1)), (n, flip(ct, len(ct) - 16)), (n + 1, ct), (n - 1, ct),
                 (n << 8, ct), (int.from_bytes(struct.pack("<Q", n), "big"), ct),
                 (n, ct[:-16] + b"\x00" * 16), (n, ct[:-1]), (n, ct + b"\x00"),
                 (n, ChaCha20Poly1305(c1).encrypt(nonce(n), pt, None)),
                 (n, ChaCha20Poly1305(c2).encrypt(nonce(n), pt, b"ad"))]
        if ln:
            cases += [(n, flip(ct, 0)), (n, flip(ct, ln - 1, 0x40))]
        for bit in range(0, 128, 9):
            cases.append((n, flip(ct, len(ct) - 16 + bit // 8, 1 << (bit % 8))))
        for nn, c in cases:
            tried += 1
            rr = peer.ask("DEC %d %s" % (nn, hx(c)))
            if rr.startswith("PT"):
                forged += 1
            elif rr != "FAIL":
                written += 1
    for short in [b"", b"\x00", b"\x00" * 15]:
        tried += 1
        if peer.ask("DEC 0 %s" % hx(short)) != "FAIL":
            forged += 1
    check("forged frames: all %d refused" % tried, forged == 0, "%d accepted" % forged)
    check("refused frames leave the output buffer untouched", written == 0, "%d written" % written)

    check("the peer program exits cleanly (ASan/UBSan quiet)", peer.close() == 0)
    print("\n%s" % ("ALL PASS" if fails == 0 else "%d FAILED" % fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
