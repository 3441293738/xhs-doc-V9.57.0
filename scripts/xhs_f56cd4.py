#!/usr/bin/env python3
"""Pure-Python implementation of libxyass+0x56cd4: AES-128-style inverse block decrypt.

Recovered semantics (2026-12-24):
  state  = 4 big-endian u32 words from the 16-byte ciphertext block
  kw     = 44 little-endian u32 words of keybuf[0:176]
  state ^= kw[0..3]
  9 full rounds: state = InvMixColumns(InvSubBytes(InvShiftRows(state))) ^ kw[4r..4r+3]
  1 final round: state = InvSubBytes(InvShiftRows(state)) ^ kw[40..43]
  output = big-endian bytes of the 4 state words

This is the standard FIPS-197 InvCipher round structure; the only difference from the
textbook layering is that the 176-byte key schedule is stored in *applied order*
(round 1 key first) and as little-endian u32 words.

The round count is driven by dword keybuf[0xf0] (rounds = counter // 2, here 10).
"""
from __future__ import annotations
import struct

# ---------- AES tables (computed once) ----------
def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_tables():
    sbox = [0] * 256
    inv = [0] * 256
    for x in range(256):
        y = 0
        if x:
            for t in range(1, 256):
                if _gmul(x, t) == 1:
                    y = t
                    break
        b = y
        r = 0
        for i in range(8):
            bit = ((b >> i) ^ (b >> ((i + 4) % 8)) ^ (b >> ((i + 5) % 8)) ^ (b >> ((i + 6) % 8)) ^ (b >> ((i + 7) % 8)) ^ (0x63 >> i)) & 1
            r |= bit << i
        sbox[x] = r
        inv[r] = x
    return sbox, inv


SBOX, INV_SBOX = _build_tables()
# inverse T-tables (Td0..Td3), big-endian word layout, for cross-check with the .so tables
def _build_td():
    td = [[0] * 256 for _ in range(4)]
    for x in range(256):
        s = INV_SBOX[x]
        w = (_gmul(s, 14) << 24) | (_gmul(s, 9) << 16) | (_gmul(s, 13) << 8) | _gmul(s, 11)
        for k in range(4):
            td[k][x] = ((w >> (8 * k)) | (w << (32 - 8 * k))) & 0xFFFFFFFF
    return td


TD0, TD1, TD2, TD3 = _build_td()


def _inv_shift_rows_bytes(b: bytes) -> bytes:
    out = bytearray(16)
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = b[4 * ((c - r) % 4) + r]
    return bytes(out)


def _inv_sub_bytes(b: bytes) -> bytes:
    return bytes(INV_SBOX[x] for x in b)


def _inv_mix_columns(b: bytes) -> bytes:
    out = bytearray(16)
    for c in range(4):
        a = b[4 * c:4 * c + 4]
        out[4 * c + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
        out[4 * c + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
        out[4 * c + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
        out[4 * c + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)
    return bytes(out)


def _t_round(b: bytes) -> bytes:
    """One full inverse round core (InvShiftRows + InvSubBytes + InvMixColumns) via Td tables."""
    out = bytearray(16)
    for c in range(4):
        w = (TD0[b[4 * ((c - 0) % 4) + 0]] ^ TD1[b[4 * ((c - 1) % 4) + 1]] ^
             TD2[b[4 * ((c - 2) % 4) + 2]] ^ TD3[b[4 * ((c - 3) % 4) + 3]])
        out[4 * c:4 * c + 4] = w.to_bytes(4, "big")
    return bytes(out)


def f56cd4(ct: bytes, keybuf: bytes) -> bytes:
    """Decrypt one 16-byte block exactly like libxyass+0x56cd4.

    keybuf: 256-byte buffer (only [0:176] key material and [0xf0] round counter are read).
    """
    assert len(ct) == 16
    assert len(keybuf) >= 0xF4
    counter = struct.unpack_from("<I", keybuf, 0xF0)[0]
    # the asm does: iterations = counter >> 1; each iteration performs 2 rounds -> nrounds = counter
    nrounds = counter
    if nrounds < 2 or nrounds % 2:
        raise ValueError("round counter invalid: %d" % nrounds)
    kw = list(struct.unpack_from("<%dI" % (4 * (nrounds + 1)), keybuf, 0))
    state = bytes(ct)
    # initial AddRoundKey
    s0 = bytes(a ^ b for a, b in zip(state, struct.pack(">4I", *kw[0:4])))
    for r in range(1, nrounds):
        t = _t_round(s0)
        s0 = bytes(a ^ b for a, b in zip(t, struct.pack(">4I", *kw[4 * r:4 * r + 4])))
    # final round: InvShiftRows + InvSubBytes + AddRoundKey
    t = _inv_sub_bytes(_inv_shift_rows_bytes(s0))
    out = bytes(a ^ b for a, b in zip(t, struct.pack(">4I", *kw[4 * nrounds:4 * nrounds + 4])))
    return out


if __name__ == "__main__":
    k160 = bytes.fromhex(
        "1c29619241e032c48239e64dafc4cf327016f9b606c5316342ffdb2143a25037"
        "533dc8bc76d3c8d5443aea42015d8b169b198a8425ee006932e9229745676154"
        "1f4e24ccbef78aed170722fe778e43c36ee9d654a1b9ae21a9f0a8136089613d"
        "a4092fa0cf50787508490632c979c92e7e79d0e46b5957d5c7197e47c130cf1c"
        "1bd3781a15208731ac4029920629b15bcc2a3b680ef3ff2bb960aea3aa6998c9"
    )
    t0 = bytes.fromhex("0814bcc2477362ca342633dca77b0e94")
    keybuf = bytearray(0x100)
    keybuf[:160] = k160
    keybuf[160:176] = t0
    keybuf[0xF0:0xF4] = struct.pack("<I", 10)
    vectors = [
        ("909bb9b84c3376148c7560294bc6822f", "3501323400020861667a666657176639"),
        ("d45a3c12bdd5dcddfba3544007b77712", "3da19af74aab4f78b5bab5c63eb558c1"),
        ("53dbce4bf33d6c57396ce48cd6814086", "96d3f48d376313171d69a3adec0ce31c"),
        ("5a06afd6454959fd9adba9d6fabda233", "09c02b934f77e55ee55e4b6413fffea0"),
        ("1f9f01bba8def451cadcea99ee4070da", "cfed039694e03ffaeb7715bea80bcbbd"),
        ("fd6e601a9a5e8b4b2fe542c13b281379", "1f900eb4a7d1fb5ec5d3e596e14f7fd5"),
    ]
    ok = True
    for c, w in vectors:
        g = f56cd4(bytes.fromhex(c), bytes(keybuf)).hex()
        ok &= g == w
        print("OK  " if g == w else "FAIL", c, "->", g)
    print("ALL OK" if ok else "MISMATCH")
