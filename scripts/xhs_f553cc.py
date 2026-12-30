#!/usr/bin/env python3
"""Pure-Python implementation of libxyass+0x53f84 (deviceId -> T128) and libxyass+0x553cc
(deviceId -> Kdev160 + round counter 10), recovered 2026-12-24.

Pipeline (all verified against the libxyass Unicorn oracle):

  1. seed16 = bswap_words(deviceId[0:16]) XOR K
       K = f(0) = 312189f1 231100ff 561300f1 904823f1  (constant baked into the VM code)
     (only the first 16 bytes of deviceId are used; shorter strings are zero padded)

  2. Key expansion from the 4 little-endian u32 words of seed16 (AES-128 style, but the
     10 round constants are the custom dwords at libxyass file offset 0x114dc, not Rcon):
       t = SubWord(RotL8(w[-1])) ^ C[i]
       w[4i+4] = w[4i]   ^ t
       w[4i+5] = w[4i+1] ^ w[4i+4]
       w[4i+6] = w[4i+2] ^ w[4i+5]
       w[4i+7] = w[4i+3] ^ w[4i+6]

  3. 0x53f84 output T128 = little-endian bytes of w[0:32] (seed + round keys 1..7)

  4. 0x553cc output (256 bytes):
       [0:160]   Kdev160 = LE(rk10) || InvMixColumns(BE(rk9)) || ... || InvMixColumns(BE(rk1))
                 (the equivalent-inverse-cipher decryption schedule in applied order)
       [160:176] T[0:16]  (= seed16)
       [240:244] 10        (round counter used by 0x56cd4)
"""
from __future__ import annotations
import struct

from xhs_f56cd4 import SBOX, _inv_mix_columns

# dwords at libxyass .rodata 0x114dc..0x11504 (the custom round constants of the expansion)
ROUND_CONST = [
    0x12310000, 0x02000100, 0x04020000, 0x08020200, 0x10102000,
    0x30020400, 0x40002000, 0x80002000, 0x1B002000, 0x36200200,
]
# seed16(zeros) = f(0); the seed map was proven GF(2)-affine: f(x) = bswap_words(x) XOR K
SEED_K = bytes.fromhex("312189f1231100ff561300f1904823f1")


def seed16(device_id: bytes | str) -> bytes:
    """bswap each LE u32 word of device_id[0:16] (zero padded) and XOR with the constant K."""
    if isinstance(device_id, str):
        device_id = device_id.encode("utf-8", "surrogateescape")
    raw = (bytes(device_id) + b"\x00" * 16)[:16]
    out = bytearray(16)
    for i in range(4):
        w = struct.unpack_from("<I", raw, 4 * i)[0]
        bs = ((w & 0xFF) << 24) | ((w & 0xFF00) << 8) | ((w >> 8) & 0xFF00) | (w >> 24)
        v = bs ^ struct.unpack_from("<I", SEED_K, 4 * i)[0]
        struct.pack_into("<I", out, 4 * i, v)
    return bytes(out)


def _rotl8(w: int) -> int:
    return ((w << 8) & 0xFFFFFFFF) | (w >> 24)


def _subword(w: int) -> int:
    return (SBOX[(w >> 24) & 0xFF] << 24) | (SBOX[(w >> 16) & 0xFF] << 16) | (SBOX[(w >> 8) & 0xFF] << 8) | SBOX[w & 0xFF]


def expand_words(seed: bytes) -> list[int]:
    """44 u32 words: w[0..3] = LE words of seed16, then the 10 expanded round keys."""
    W = list(struct.unpack("<4I", seed))
    for i in range(10):
        t = _subword(_rotl8(W[-1])) ^ ROUND_CONST[i]
        b = 4 * i
        W.append(W[b] ^ t)
        W.append(W[b + 1] ^ W[-1])
        W.append(W[b + 2] ^ W[-1])
        W.append(W[b + 3] ^ W[-1])
    return W


def f53f84(device_id: bytes | str) -> bytes:
    """libxyass+0x53f84: deviceId -> 128-byte T (seed16 || rk1..rk7, little-endian words)."""
    W = expand_words(seed16(device_id))
    return struct.pack("<32I", *W[:32])


def f553cc(device_id: bytes | str) -> bytes:
    """libxyass+0x553cc: deviceId -> 256-byte buffer (Kdev160 || T[0:16] || counter 10 at 0xf0)."""
    W = expand_words(seed16(device_id))
    rk = [W[4 * i:4 * i + 4] for i in range(11)]
    out = bytearray(256)
    out[0:16] = struct.pack("<4I", *rk[10])
    off = 16
    for i in range(9, 0, -1):
        m = _inv_mix_columns(b"".join(struct.pack(">I", x) for x in rk[i]))
        out[off:off + 16] = b"".join(struct.pack("<I", x) for x in struct.unpack(">4I", m))
        off += 16
    out[160:176] = struct.pack("<4I", *rk[0])
    out[0xF0:0xF4] = struct.pack("<I", 10)
    return bytes(out)


if __name__ == "__main__":
    dev = b"00000000-0000-4000-8000-000000000001"
    t = f53f84(dev)
    k = f553cc(dev)
    assert len(t) == 128 and len(k) == 256
    assert k[160:176] == t[:16]
    assert struct.unpack_from("<I", k, 0xF0)[0] == 10
    print("f53f84 / f553cc self-test OK")
