#!/usr/bin/env python3
"""Pure-Python implementation of the XHS 9.57.0 (`libxyass.so`) block-compression
primitive and the two-stage source digest (``source16``).

This is a full offline re-implementation of ``compress(ctx, block, 1)`` at
``libxyass+0x5212c`` (previously only reproducible by emulating the ARM library
with Unicorn).  It was recovered from dynamic instruction traces of the real
library and verified byte-for-byte against the emulator on random
(state, block) inputs.

The primitive is an MD5-like construction with:
  * a custom 64-entry round-constant table (and a few masked entries),
  * a slightly altered shift schedule in round 1,
  * an execution-order swap of rounds 39<->40 and 41<->42 in the H round,
  * a final feed-forward of the input state (state[i] += input[i]).

No external dependency: standard library only.

Usage:
    from xhs_compress import source16, compress_block
    print(source16(b"...canonical request source...").hex())
"""
from __future__ import annotations

import struct

MASK32 = 0xFFFFFFFF
IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)

# ---------------------------------------------------------------------------
# Recovered 64-step schedule.
# Each entry: (round-function, a, b, c, d, K, rotate_left_bits)
#   a,b,c,d are indices into the 4-word working state (slot order);
#   the updated word replaces state[a]:  state[a] = state[b] + rotl(tmp, rot)
#   tmp = state[a] + f(state[b], state[c], state[d]) + K + M[MSG_INDEX[i]]
# ---------------------------------------------------------------------------
SCHEDULE = [
    ('F', 0, 1, 2, 3, 0xe9c9b756, 6),
    ('F', 3, 0, 1, 2, 0xd71ba479, 13),
    ('F', 2, 3, 0, 1, 0x241081db, 17),
    ('F', 1, 2, 3, 0, 0x681088d9, 21),
    ('F', 0, 1, 2, 3, 0x9b14f7af, 7),
    ('F', 3, 0, 1, 2, 0xff1f5bb1, 12),
    ('F', 2, 3, 0, 1, 0x881cd7be, 17),
    ('F', 1, 2, 3, 0, 0x66666122, 20),
    ('F', 0, 1, 2, 3, 0xf6666193, 7),
    ('F', 3, 0, 1, 2, 0xa619639e, 12),
    ('F', 2, 3, 0, 1, 0x49140921, 16),
    ('F', 1, 2, 3, 0, 0xc11dceee, 22),
    ('F', 0, 1, 2, 3, 0xf51c0faf, 7),
    ('F', 3, 0, 1, 2, 0x4717c62a, 13),
    ('F', 2, 3, 0, 1, 0xa9104613, 17),
    ('F', 1, 2, 3, 0, 0xfd169501, 22),
    ('G', 0, 1, 2, 3, 0xf6002500, 5),
    ('G', 3, 0, 1, 2, 0x02741453, 9),
    ('G', 2, 3, 0, 1, 0xd221e691, 14),
    ('G', 1, 2, 3, 0, 0xe20011c9, 20),
    ('G', 0, 1, 2, 3, 0x2261cde6, 5),
    ('G', 3, 0, 1, 2, 0xf2d50d97, 9),
    ('G', 2, 3, 0, 1, 0x425a14ed, 14),
    ('G', 1, 2, 3, 0, 0xa277e905, 20),
    ('G', 0, 1, 2, 3, 0xf277a3f9, 5),
    ('G', 3, 0, 1, 2, 0x626f12d9, 9),
    ('G', 2, 3, 0, 1, 0x922a4c9a, 14),
    ('G', 1, 2, 3, 0, 0xc040b340, 20),
    ('G', 0, 1, 2, 3, 0x265e5a51, 5),
    ('G', 3, 0, 1, 2, 0xe9100000, 9),
    ('G', 2, 3, 0, 1, 0xd63f105d, 14),
    ('G', 1, 2, 3, 0, 0xc35707d6, 20),
    ('H', 0, 1, 2, 3, 0xfffc3942, 4),
    ('H', 3, 0, 1, 2, 0x977cd691, 11),
    ('H', 2, 3, 0, 1, 0xa4bcea44, 16),
    ('H', 1, 2, 0, 3, 0x4bdccfa9, 23),
    ('H', 0, 1, 2, 3, 0xbebcbc70, 4),
    ('H', 3, 0, 1, 2, 0x288c7ec6, 11),
    ('H', 2, 3, 0, 1, 0xf6cc4b60, 16),
    ('H', 0, 1, 2, 3, 0xd4ec1095, 4),
    ('H', 1, 2, 0, 3, 0xeaac27fa, 23),
    ('H', 2, 3, 0, 1, 0xe6dc88e5, 16),
    ('H', 3, 0, 1, 2, 0xd9dcd039, 11),
    ('H', 1, 2, 0, 3, 0x048c1d05, 23),
    ('H', 0, 1, 2, 3, 0x1fa27cf9, 4),
    ('H', 3, 0, 1, 2, 0x6d9d6122, 11),
    ('H', 2, 3, 0, 1, 0xc4ac5665, 16),
    ('H', 1, 2, 0, 3, 0xfde5391c, 23),
    ('I', 0, 1, 2, 3, 0xf4292244, 6),
    ('I', 3, 0, 1, 2, 0xab9423a7, 10),
    ('I', 2, 3, 0, 1, 0xf593a039, 15),
    ('I', 1, 2, 3, 0, 0x655b59c3, 21),
    ('I', 0, 1, 2, 3, 0x452aff97, 6),
    ('I', 3, 0, 1, 2, 0xf5ef247d, 10),
    ('I', 2, 3, 0, 1, 0x85845dd1, 15),
    ('I', 1, 2, 3, 0, 0x850ccc92, 21),
    ('I', 0, 1, 2, 3, 0xf99926e0, 6),
    ('I', 3, 0, 1, 2, 0xf9997e4f, 10),
    ('I', 2, 3, 0, 1, 0xa9994314, 15),
    ('I', 1, 2, 3, 0, 0xc5537e82, 21),
    ('I', 0, 1, 2, 3, 0x450811a1, 6),
    ('I', 3, 0, 1, 2, 0x450811a6, 10),
    ('I', 2, 3, 0, 1, 0xbd3af235, 15),
    ('I', 1, 2, 3, 0, 0xeb86d391, 21),
]

# Message-word index used by each step (recovered with distinct-word blocks).
MSG_INDEX = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
             1, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12,
             5, 8, 11, 14, 1, 4, 7, 13, 10, 3, 0, 6, 9, 12, 15, 2,
             0, 7, 14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9]

# Keyed IVs used as the two digest chaining states (account/device keys).
FCA = bytes.fromhex("fca6f68baf690ab3738a77d1d97d48c6")
D33 = bytes.fromhex("d339586b3c552f76b6d7843982625ac3")


def _rotl(x: int, s: int) -> int:
    s &= 31
    return ((x << s) | (x >> (32 - s))) & MASK32 if s else x


def _f(kind: str, b: int, c: int, d: int) -> int:
    if kind == 'F':
        return (b & c) | ((~b & MASK32) & d)
    if kind == 'G':
        return (d & b) | ((~d & MASK32) & c)
    if kind == 'H':
        return b ^ c ^ d
    return c ^ (b | (~d & MASK32))          # 'I'


def compress_words(state, block_words):
    """Compress one 64-byte block into a 4-word state.

    ``state``: 4 ints (the ctx state, little-endian words).
    ``block_words``: 16 little-endian 32-bit message words.
    Returns the 4 output words (working state + feed-forward of input state).
    """
    st = [state[0] & MASK32, state[1] & MASK32, state[2] & MASK32, state[3] & MASK32]
    work = list(st)
    msg = block_words
    for i, (fn, a, b, c, d, k, rot) in enumerate(SCHEDULE):
        tmp = (work[a] + _f(fn, work[b], work[c], work[d]) + k + msg[MSG_INDEX[i]]) & MASK32
        work[a] = (work[b] + _rotl(tmp, rot)) & MASK32
    return [(work[j] + st[j]) & MASK32 for j in range(4)]


def compress_block(state_words, block: bytes):
    """Compress a 64-byte block (bytes) into a 4-word state."""
    if len(block) != 64:
        raise ValueError("block must be 64 bytes")
    words = list(struct.unpack("<16I", block))
    return compress_words(state_words, words)


def _pad(data: bytes, prefix_bits: int = 512) -> bytes:
    """MD5-style padding with a 64-bit little-endian bit length of
    (prefix_bits + len(data) * 8)."""
    bitlen = (prefix_bits + len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    out = bytearray(data)
    out.append(0x80)
    while len(out) % 64 != 56:
        out.append(0)
    out += struct.pack("<Q", bitlen)
    return bytes(out)


def hash_from_state(state: bytes, msg: bytes, prefix_bits: int = 512) -> bytes:
    """Hash ``msg`` starting from a 16-byte chaining state (keyed IV)."""
    if len(state) != 16:
        raise ValueError("state must be 16 bytes")
    st = list(struct.unpack("<4I", state))
    data = _pad(msg, prefix_bits)
    for i in range(0, len(data), 64):
        st = compress_block(st, data[i:i + 64])
    return struct.pack("<4I", *st)


def source16(source: bytes, fca: bytes = FCA, d33: bytes = D33) -> bytes:
    """Two-stage digest: inner = H(FCA, source); source16 = H(D33, inner)."""
    inner = hash_from_state(fca, source, 512)
    return hash_from_state(d33, inner, 512)


if __name__ == "__main__":
    src1 = (b"/api/sns/v1/system_service/config"
            b"launchtimes=1"
            b"platform=android&build=9570805&deviceId=00000000-0000-4000-8000-000000000001")
    s1 = source16(src1)
    src2 = src1.replace(b"launchtimes=1", b"launchtimes=2")
    s2 = source16(src2)
    zero_blk = bytes(b"".join(struct.pack("<I", w) for w in compress_block(list(IV), bytes(64))))
    assert zero_blk.hex() == "36a026bd48801afc1391e555689edf9f"
    assert len(s1) == 16 and len(s2) == 16 and s1 != s2
    print("xhs_compress selftest OK:", zero_blk.hex())
