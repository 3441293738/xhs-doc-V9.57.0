#!/usr/bin/env python3
"""Pure-Python s2.sig core recovered from the libtiny VM trace."""
from __future__ import annotations

import struct

M = 0xFFFFFFFF
K = [0x6D2B79F5, 0xC2B2AE35, 0x85EBCA6B, 0x1B873593]
C = [0x298E9329, 0x69B13D48, 0x53CEE1A4, 0xC1747032,
     0x91B21277, 0xD657E8DD, 0xC50D63C7, 0x77518170]
T = [int(x, 16) for x in """
72a955ef 4d0446c1 81e3814c 647e3f79 50bffe38 e24437bd 0df3b784 58856496
cc43694f 2e870638 5a3caa26 2c9f2629 ce53e0b5 585b8004 03bab219 ec77f9b6
bd630b0b 8b3d9d29 6d237438 a2cbe9c3 9d523e34 49393a3a 93dcc8e8 acaed5a1
6a9ce38f 884a29bf bfa823ee 0e273a84 e29ec76c b7928d91 2c122cb0 c65762e3
6196b351 191d7c92 f3f1eb31 6389b21f 3ad26057 d5b245ba 68d7c173 20d33663
b6f7f4d5 74cdade9 4a83ba96 9ae49716 47b85a2a 78b713f6 81cef6eb 5ac0dc76
c3d9979d 74da4a4e 9c64967e cb6315e0 52abec1a b8fc794b c81f41a4 b274e808
5858cb96 c9dc5339 94f1f6cd 79f8a478 c0a3cb5b 8aca47ec 1d276762 dc766648
""".split()]
DMAC_CONST = [0x298E9329, 0x69B13D48, 0x53CEE1A4, 0xC1747032,
              0x91B21277, 0xD657E8DD, 0xC50D63C7, 0x77518170,
              0x43414D44, 0x4843532D, 0xB5004445, 0x102B8FC7,
              0x8021FE95, 0, 0x198, 0]


def rol(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & M if n else x & M


def digest_block(iv, msg):
    """The 64-step MD5-style compression; returns av[0..63]."""
    a = list(iv)
    for t in range(64):
        r, i = t >> 4, t & 15
        b, c, d, e = a[-1], a[-2], a[-3], a[-4]
        if r == 0:
            q = rol(d, 5) ^ ((b & c) | ((~b & M) & d))
            mi, s = i, (7, 12, 17, 22)[i & 3]
        elif r == 1:
            q = rol(c, 9) ^ ((b & d) | (c & (~d & M)))
            mi, s = (1 + 5 * i) & 15, (5, 9, 14, 20)[i & 3]
        elif r == 2:
            q = rol(b, 13) ^ (b ^ c ^ d)
            mi, s = (5 + 3 * i) & 15, (4, 11, 16, 23)[i & 3]
        else:
            q = rol(b ^ d, 17) ^ (c ^ (b | (~d & M)))
            mi, s = (7 * i) & 15, (6, 10, 15, 21)[i & 3]
        v = (q + e + msg[mi] + T[t]) & M
        a.append((rol(v, s) + b) & M)
    return a[4:]


def hash_blocks(data: bytes, iv=None):
    iv = list(K if iv is None else iv)
    if len(data) % 64:
        raise ValueError("message must be a multiple of 64 bytes")
    for off in range(0, len(data), 64):
        words = list(struct.unpack_from("<16I", data, off))
        av = digest_block(iv, words)
        iv = [(iv[i] + av[60 + i]) & M for i in range(4)]
    return iv


def build_seed(iv5) -> list[int]:
    """Key-expansion seed block: static C table + DMAC-SCHED label + iv5 tail."""
    iv0, iv3 = iv5[0], iv5[3]
    const = C + [0x43414D44, 0x4843532D,
                 0x004445 | ((iv0 & 0xFF) << 24),
                 (iv0 >> 8) | ((iv3 & 0xFF) << 24),
                 (iv3 >> 8) | 0x80000000,
                 0, 0x198, 0]
    av = digest_block(K, const)
    d = [(K[i] + av[60 + i]) & M for i in range(4)]
    return [d[0], d[3], d[2], d[1]]


def build_s(seed, n_rounds: int) -> list[int]:
    out = []
    for g in range((n_rounds + 3) // 4):
        msg = seed + [(0x80000000 | (g << 16) | 0x4352), 0, 0, 0,
                      0, 0, 0, 0, 0, 0, 0x98, 0]
        av = digest_block(K, msg)
        d = [(K[i] + av[60 + i]) & M for i in range(4)]
        out.extend([d[0], d[3], d[2], d[1]])
    return out


def select_rounds(seed) -> int:
    """Native ARX round-count selector (recovered 2026-12-25).

    The 6th MD5-style block (the seed block) yields D5 and
    ``seed = [D5[0], D5[3], D5[2], D5[1]]``.  In the VM trace a single byte,
    ``seed[0] & 0xFF``, is loaded from local slot 2 right before R00 and the
    value written as the round bound is ``16 + (that byte & 0x0F)``:

        N = 16 + (seed[0] & 0x0F)

    Verified against all eight captured runs (N = 17, 19, 20, 22, 24, 25, 25,
    30); the number of S-blocks in the trace is exactly ``ceil(N / 4)``.
    """
    return 16 + (seed[0] & 0x0F)


def arx_round(p, s, c_order):
    o = [0] * 8
    pi = (1, 0, 7, 3, 2, 5, 6)
    cur = [p[i] for i in pi] + [0]
    prev_a = p[4]
    for j in range(8):
        if j == 7:
            cur[7] = o[0]
        v = ((s ^ cur[j]) + C[c_order[j]] + prev_a) & M
        r = rol(v, (s >> (3 * j)) & 31)
        chain = p[6] if j == 0 else o[j - 1]
        o[j] = r ^ rol(chain, 25)  # ROR 7
        prev_a = cur[j]
    return o


def derive_lane_order(seed) -> list[int]:
    """Native 8-lane carry permutation q (closed 2026-12-25, white-box VM trace).

    Right before R00 the VM builds the lane array by a descending Fisher-Yates
    shuffle of [0..7] whose seven random bytes are the little-endian bytes of
    ``seed[2] || seed[3]``:

        b = seed[2].to_bytes(4, "little") + seed[3].to_bytes(4, "little")
        a = list(range(8))
        for i in 7..1:
            j = b[7 - i] % (i + 1)
            swap(a[i], a[j])

    The resulting array ``a`` is the *consumption order* of the eight round
    outputs in the next round: ``a[0]`` feeds ``prev_a`` (= p[4]) and
    ``a[1..7]`` feed ``cur[0..6] = p[pi[t-1]]`` with pi = (1,0,7,3,2,5,6).
    Translating to the model's q (``p_next[k] = o[q[k]]``) yields
    ``q = [a[2], a[1], a[5], a[4], a[0], a[6], a[7], a[3]]``.

    White-box evidence: in the VM data buffer the 16 bytes at 0x6f40..0x6f4f
    are seed[0..3] (LE) and 0x6f50..0x6f5f are iv5[0,3,2,1] (LE); the shuffle
    reads the 7 bytes 0x6f48..0x6f4e == seed[2]||seed[3] bytes and writes the
    lane array at 0x6e98..0x6e9f via the byte-output opcode 0x46.
    Verified 8/8 against all captured VM traces (``q`` recovered from the
    round 0 -> 1 trace window).
    """
    b = seed[2].to_bytes(4, "little") + seed[3].to_bytes(4, "little")
    a = list(range(8))
    for i in range(7, 0, -1):
        j = b[7 - i] % (i + 1)
        a[i], a[j] = a[j], a[i]
    return [a[2], a[1], a[5], a[4], a[0], a[6], a[7], a[3]]


def next_state(o, lane_order=None):
    """Carry the eight branch outputs into the next logical state.

    `lane_order` is the per-run lane permutation derived from the seed by
    ``derive_lane_order`` (identity is only used when explicitly passed).
    """
    q = list(range(8)) if lane_order is None else list(lane_order)
    if sorted(q) != list(range(8)):
        raise ValueError("lane_order must be a permutation of 0..7")
    return [o[i] for i in q]


def finalize_p(p):
    """Turn the canonical post-round state into the 8 output words."""
    P = [p[4], p[1], p[0], p[7], p[3], p[2], p[5], p[6]]
    q0 = (C[0] + (P[4] ^ rol(P[5], 5)) + (P[6] ^ rol(P[7], 13))) & M
    A = [P[0] ^ q0, P[1] ^ rol(q0, 7), P[2] ^ rol(q0, 14), P[3] ^ rol(q0, 21)]
    q1 = (C[1] + (A[0] ^ rol(A[1], 5)) + (A[2] ^ rol(A[3], 13))) & M
    A += [P[4] ^ q1, P[5] ^ rol(q1, 7), P[6] ^ rol(q1, 14), P[7] ^ rol(q1, 21)]
    q2 = (C[2] + (A[4] ^ rol(A[5], 5)) + (A[6] ^ rol(A[7], 13))) & M
    w = [A[i] ^ rol(q2, (0, 7, 14, 21)[i]) for i in range(4)]
    q3 = (C[3] + (w[0] ^ rol(w[1], 5)) + (w[2] ^ rol(w[3], 13))) & M
    w += [A[4 + i] ^ rol(q3, (0, 7, 14, 21)[i]) for i in range(4)]
    return w


def generate(message: bytes, n_rounds: int | None = None, lane_order=None):
    """Run the full s2.sig core.

    ``n_rounds=None`` applies the native selector ``N = 16 + (seed[0] & 0xF)``.
    Passing an explicit count is only for cross-checking against the traces.
    ``lane_order=None`` applies the native lane-carry permutation
    ``derive_lane_order(seed)`` (Fisher-Yates over seed[2]||seed[3]); an
    explicit permutation overrides it for cross-checks.
    """
    iv5 = hash_blocks(message, K)
    seed = build_seed(iv5)
    selected = select_rounds(seed)
    if n_rounds is None:
        n_rounds = selected
    if lane_order is None:
        lane_order = derive_lane_order(seed)
    sv = build_s(seed, n_rounds)
    a, b, c, d = iv5
    p = [c, d, d, a, a, c, b, b]
    rounds = []
    for k in range(n_rounds):
        o = arx_round(p, sv[k], [(k + j) & 7 for j in range(8)])
        rounds.append(o)
        p = next_state(o, lane_order)
    words = finalize_p(p)
    sig = b"".join(x.to_bytes(4, "little") for x in words)
    return sig, {"iv5": iv5, "seed": seed, "S": sv[:n_rounds], "words": words,
                 "rounds": rounds, "p_end": p, "n_rounds": n_rounds,
                 "selected_rounds": selected, "seed0_nibble": seed[0] & 0x0F,
                 "lane_order": list(lane_order)}
