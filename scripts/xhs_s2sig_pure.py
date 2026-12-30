#!/usr/bin/env python3
"""Pure-Python x-mini-s2 DMAC/signature core (recovered from VM traces).

Verified against eight independent Unicorn captures (17, 19, 20, 22, 24, 25,
25 and 30 ARX rounds).  The native round count is derived from the R00 prefix:
``N = 16 + (seed[0] & 0x0F)`` (see ``s2sig_pure_model.select_rounds`` and
``xhs_s2sig_general.py``).  The per-run lane-carry permutation ``q`` is derived
from the seed as well: ``s2sig_pure_model.derive_lane_order(seed)``
(descending Fisher-Yates of 0..7 over seed[2]||seed[3] little-endian bytes).
Both selectors are closed; an explicit ``lane_order``/``n_rounds`` still
overrides for cross-checks.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import s2sig_pure_model as M
from xhs_mini_format import encode_cbor

S2_PREIMAGE_ORDER = [
    "p", "v", "fp", "rt", "vm", "app", "fpv", "gen", "kid", "pkg",
    "sfa", "sfp", "nonce", "scene",
]
DMAC_TAIL = bytes.fromhex("8000000000009009000000000000")


def build_dmac_message(token: bytes, s2_map: dict) -> bytes:
    """Build the exact 320-byte kdf preimage from token + 14 s2 fields."""
    if len(token) != 32:
        raise ValueError("DMAC token must be 32 bytes")
    missing = [k for k in S2_PREIMAGE_ORDER if k not in s2_map]
    if missing:
        raise ValueError("s2 map missing fields: %r" % (missing,))
    fields = {k: s2_map[k] for k in S2_PREIMAGE_ORDER}
    body = b"MINI-S2-DMAC\x00" + bytes(token)
    msg = b"\x58\x2d" + body + encode_cbor(fields) + DMAC_TAIL
    if len(msg) != 320:
        raise ValueError("unexpected DMAC preimage length %d" % len(msg))
    return msg


def generate(token: bytes, s2_map: dict, n_rounds: int | None = None, lane_order=None):
    """Build the 320-byte DMAC preimage and run s2.sig.

    ``n_rounds=None`` uses the recovered selector ``16 + (seed[0] & 0x0F)``.
    """
    msg = build_dmac_message(token, s2_map)
    return M.generate(msg, n_rounds, lane_order)


def main():
    ap = argparse.ArgumentParser(description="Pure-Python x-mini-s2 signature generator")
    ap.add_argument("--token", required=True, help="32-byte DMAC token (hex)")
    ap.add_argument("--s2-map", required=True, help="JSON file with the x-mini-s2 fields")
    ap.add_argument("--rounds", default=None, type=int,
                    help="optional override; default applies the native rule N = 16 + (seed[0] & 0xF)")
    ap.add_argument("--lane-order", default=None,
                    help="optional comma-separated state lane carry permutation (default: derive from seed)")
    args = ap.parse_args()
    token = bytes.fromhex(args.token)
    s2_map = json.loads(Path(args.s2_map).read_text(encoding="utf-8"))
    lane_order = None
    if args.lane_order:
        lane_order = [int(x) for x in args.lane_order.split(",") if x != ""]
    sig, info = generate(token, s2_map, args.rounds, lane_order)
    print(sig.hex())
    print("words", " ".join("%08x" % w for w in info["words"]))
    print("rounds", info["n_rounds"], "(selected %d, seed[0]=%08x nibble=%d)" %
          (info["selected_rounds"], info["seed"][0], info["seed0_nibble"]),
          "lane_order", info["lane_order"])


if __name__ == "__main__":
    main()
