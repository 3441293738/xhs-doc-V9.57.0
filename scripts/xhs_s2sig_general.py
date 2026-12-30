#!/usr/bin/env python3
"""Generalized x-mini-s2.sig closure: R00 prefix generator + round-count selector.

Recovered 2026-12-25 from the VM traces (`dynamic/tools/mua_s2sig_arith_*` and
`s2sig_capture_1..5.json`).  The "R00 prefix" is the six MD5-style compression
blocks that precede the first ARX round R00:

  Stage A - 5 chained MD5-style blocks over the 320-byte DMAC preimage
            IV0 = K, IV_{b+1} = IV_b + digest_block(IV_b, msg_b)[60:64]
            -> IV5;  ARX initial state p0 = [c, d, d, a, a, c, b, b]
            where (a, b, c, d) = IV5.

  Stage B - 6th MD5-style block, the "seed block" (IV = K again), message
            C[0..7] || "DMAC-SCHED\\0" || iv5[0] (LE) || iv5[3] (LE) || 0x80
            (see seed_block_words) -> D5 = K + digest_block(K, msg)[60:64]
            seed = [D5[0], D5[3], D5[2], D5[1]].

  Selector - the native round count is
            N = 16 + (seed[0] & 0x0F)
            (VM trace: byte seed[0]&0xFF is read from local slot 2 and the
            stored round bound is 0x10 | low nibble).

  Stage C - ceil(N / 4) S-blocks, g = 0 .. ceil(N/4)-1, message
            seed || (0x80000000 | g<<16 | 0x4352) || zeros ... || 0x98 || 0
            Dg = K + digest_block(K, msg_g)[60:64]
            S[4g..4g+3] = [Dg[0], Dg[3], Dg[2], Dg[1]].

The result is a deterministic prefix: message -> (IV5, seed, N, S[k], p0).
The per-run lane-carry permutation q of the ARX rounds is now derived too:
``derive_lane_order(seed)`` (descending Fisher-Yates shuffle of 0..7 driven by
the little-endian bytes of seed[2]||seed[3]); see s2sig_pure_model.
Passing ``lane_order=`` explicitly still overrides it for cross-checks.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import s2sig_pure_model as P  # noqa: E402

M = P.M
K = P.K
C = P.C

DMAC_PREIMAGE_LEN = 320
PREIMAGE_BLOCKS = 5
ROUND_BASE = 16


def _words16(b: bytes) -> list[int]:
    return list(struct.unpack("<16I", b))


# ---------------------------------------------------------------------------
# Stage A: five chained MD5-style blocks over the 320-byte DMAC preimage
# ---------------------------------------------------------------------------
def preimage_blocks(message: bytes) -> tuple[list[int], list[dict]]:
    """Chain five MD5-style blocks (IV0 = K) over the 320-byte preimage."""
    if len(message) != DMAC_PREIMAGE_LEN:
        raise ValueError("DMAC preimage must be %d bytes, got %d" %
                         (DMAC_PREIMAGE_LEN, len(message)))
    iv = list(K)
    blocks = []
    for b in range(PREIMAGE_BLOCKS):
        words = _words16(message[64 * b:64 * (b + 1)])
        av = P.digest_block(iv, words)
        tail = av[60:64]
        iv_out = [(iv[i] + tail[i]) & M for i in range(4)]
        blocks.append({
            "index": b, "kind": "preimage", "iv_in": list(iv), "words": words,
            "av_tail": tail, "iv_out": list(iv_out),
        })
        iv = iv_out
    return iv, blocks


# ---------------------------------------------------------------------------
# Stage B: the 6th block - seed block
# ---------------------------------------------------------------------------
def seed_block_words(iv5) -> list[int]:
    """16-word message of the 6th MD5-style block (seed block)."""
    iv0, iv3 = iv5[0], iv5[3]
    return C + [0x43414D44, 0x4843532D,
                0x004445 | ((iv0 & 0xFF) << 24),
                (iv0 >> 8) | ((iv3 & 0xFF) << 24),
                (iv3 >> 8) | 0x80000000,
                0, 0x198, 0]


def seed_block(iv5) -> tuple[list[int], list[int], dict]:
    """Run the 6th block; return (D5, seed, block description)."""
    words = seed_block_words(iv5)
    av = P.digest_block(K, words)
    tail = av[60:64]
    d5 = [(K[i] + tail[i]) & M for i in range(4)]
    seed = [d5[0], d5[3], d5[2], d5[1]]
    desc = {"index": 5, "kind": "seed", "iv_in": list(K), "words": words,
            "av_tail": tail, "iv_out": d5}
    return d5, seed, desc


# ---------------------------------------------------------------------------
# Selector: round count
# ---------------------------------------------------------------------------
def select_rounds(seed) -> int:
    """N = 16 + (seed[0] & 0x0F) -- the native variable-round-count rule."""
    return ROUND_BASE + (seed[0] & 0x0F)


def selector_fields(seed) -> dict:
    return {
        "seed0": seed[0],
        "seed0_low_byte": seed[0] & 0xFF,
        "seed0_nibble": seed[0] & 0x0F,
        "n_rounds": select_rounds(seed),
    }


# ---------------------------------------------------------------------------
# Stage C: S-blocks (ceil(N/4) blocks, 4 round keys each)
# ---------------------------------------------------------------------------
def s_block_words(seed, g: int) -> list[int]:
    """16-word message of S-block g."""
    return seed + [(0x80000000 | (g << 16) | 0x4352), 0, 0, 0,
                   0, 0, 0, 0, 0, 0, 0x98, 0]


def s_blocks(seed, n_rounds: int) -> tuple[list[int], list[dict]]:
    """Generate S[0..4*ceil(N/4)-1]; returns (S, per-group descriptions)."""
    n_groups = (n_rounds + 3) // 4
    out: list[int] = []
    groups = []
    for g in range(n_groups):
        words = s_block_words(seed, g)
        av = P.digest_block(K, words)
        tail = av[60:64]
        dg = [(K[i] + tail[i]) & M for i in range(4)]
        s_group = [dg[0], dg[3], dg[2], dg[1]]
        out.extend(s_group)
        groups.append({"g": g, "words": words, "av_tail": tail, "dg": dg,
                       "s": s_group})
    return out, groups


# ---------------------------------------------------------------------------
# The unified R00 prefix
# ---------------------------------------------------------------------------
def initial_state(iv5) -> list[int]:
    """ARX state before R00: p0 = [c, d, d, a, a, c, b, b]."""
    a, b, c, d = iv5
    return [c, d, d, a, a, c, b, b]


def build_r00_prefix(message: bytes) -> dict:
    """message (320 B) -> the full R00 prefix.

    Keys:
      blocks       6 block descriptions (5 preimage + 1 seed)
      iv5          4-word state after the 5 preimage blocks
      d5           4-word seed-block digest feed-forward
      seed         [d5[0], d5[3], d5[2], d5[1]]
      selector     selector_fields(seed) (N and the seed[0] nibble)
      n_rounds     derived ARX round count
      n_s_blocks   ceil(N/4)
      s_groups     per-S-block descriptions
      S            all round keys S[0..4*ceil(N/4)-1]
      S_used       S[:N]
      S_unused     S[N:] (generated but not consumed by the rounds)
      p0           initial ARX state for R00
    """
    iv5, blocks = preimage_blocks(message)
    d5, seed, seed_desc = seed_block(iv5)
    sel = selector_fields(seed)
    n = sel["n_rounds"]
    S, groups = s_blocks(seed, n)
    used, unused = S[:n], S[n:]
    return {
        "blocks": blocks + [seed_desc],
        "iv5": iv5,
        "d5": d5,
        "seed": seed,
        "selector": sel,
        "n_rounds": n,
        "n_s_blocks": len(groups),
        "s_groups": groups,
        "S": S,
        "S_used": used,
        "S_unused": unused,
        "p0": initial_state(iv5),
    }


# ---------------------------------------------------------------------------
# Full signature (N derived; lane order stays an explicit per-run input)
# ---------------------------------------------------------------------------
def generate(message: bytes, lane_order=None) -> tuple[bytes, dict]:
    """Full s2.sig: auto-N from the prefix, auto lane order, ARX rounds, finalizer.

    ``lane_order=None`` derives the native permutation from the seed via
    ``s2sig_pure_model.derive_lane_order``.
    """
    pre = build_r00_prefix(message)
    n = pre["n_rounds"]
    S = pre["S"]
    p = pre["p0"]
    if lane_order is None:
        lane_order = P.derive_lane_order(pre["seed"])
    rounds = []
    for k in range(n):
        o = P.arx_round(p, S[k], [(k + j) & 7 for j in range(8)])
        rounds.append(o)
        p = P.next_state(o, lane_order)
    words = P.finalize_p(p)
    sig = b"".join(w.to_bytes(4, "little") for w in words)
    info = dict(pre)
    info.update({"rounds": rounds, "p_end": p, "words": words,
                 "lane_order": list(lane_order)})
    return sig, info


def generate_from_dmac(token: bytes, s2_map: dict, lane_order=None):
    """Convenience: build the 320-byte DMAC preimage then run the generator."""
    from xhs_s2sig_pure import build_dmac_message
    return generate(build_dmac_message(token, s2_map), lane_order)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description="Generalized x-mini-s2.sig generator (R00 prefix + N selector)")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--message-hex", help="320-byte DMAC preimage as hex")
    src.add_argument("--message-file", help="file containing the 320-byte DMAC preimage")
    src.add_argument("--trace", help="s2.sig VM trace JSON (recovers the 320B preimage and lane order)")
    ap.add_argument("--lane-order", default=None, help="comma-separated lane-carry permutation (default identity)")
    ap.add_argument("--json", action="store_true", help="emit a JSON summary")
    args = ap.parse_args(argv)

    lane_order = None
    if args.lane_order:
        lane_order = [int(x) for x in args.lane_order.split(",") if x != ""]
    if args.trace:
        import verify_s2sig_pure as V
        n_tr, message, want = V.extract_dmac_message(args.trace)
        lane_order = V.recover_lane_order(args.trace, n_tr, message)
        expect = want
    elif args.message_hex:
        message = bytes.fromhex(args.message_hex)
        expect = None
    else:
        message = Path(args.message_file).read_bytes()
        expect = None
    sig, info = generate(message, lane_order)
    ok = (sig.hex() == expect) if expect is not None else None
    if args.json:
        print(json.dumps({
            "sig": sig.hex(), "n_rounds": info["n_rounds"],
            "seed0": "%08x" % info["seed"][0], "seed0_nibble": info["selector"]["seed0_nibble"],
            "iv5": ["%08x" % x for x in info["iv5"]],
            "seed": ["%08x" % x for x in info["seed"]],
            "n_s_blocks": info["n_s_blocks"], "s_unused": ["%08x" % x for x in info["S_unused"]],
            "lane_order": info["lane_order"], "matches_trace": ok,
        }, indent=1))
        return 0 if ok is not False else 1
    print("sig       ", sig.hex())
    print("iv5       ", " ".join("%08x" % x for x in info["iv5"]))
    print("d5        ", " ".join("%08x" % x for x in info["d5"]))
    print("seed      ", " ".join("%08x" % x for x in info["seed"]))
    print("seed[0]   ", "%08x" % info["seed"][0],
          "nibble", info["selector"]["seed0_nibble"], "-> N =", info["n_rounds"])
    print("S blocks  ", info["n_s_blocks"], "S used", len(info["S_used"]),
          "unused", ["%08x" % x for x in info["S_unused"]])
    print("blocks    ", " ".join(b["kind"] for b in info["blocks"]))
    print("lane_order", info["lane_order"])
    if ok is not None:
        print("trace match", ok, "(trace N=%d)" % n_tr)
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
