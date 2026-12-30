#!/usr/bin/env python3
"""Pure-Python x-mini-s2 header builder (15-field CBOR map + auto s2.sig).

Everything is local and offline: no Unicorn, no device, no network.

The x-mini-s2 header is ``base64url_unpadded(CBOR map(15))`` in this fixed field
order (297 bytes on the wire, 396 base64 chars)::

    p, v, fp, rt, vm, app, fpv, gen, kid, pkg, sfa, sfp, sig, nonce, scene

* ``sig`` is the 32-byte s2.sig computed from the 320-byte DMAC preimage
  ``b"\\x58\\x2d" + b"MINI-S2-DMAC\\x00" + token32 + encode_cbor(14 fields) + DMAC_TAIL``
  via ``xhs_s2sig_general.generate`` (auto round count ``N = 16 + (seed[0]&0x0F)``
  and auto lane order ``derive_lane_order(seed)``).
* the 14 preimage fields (all 15 except ``sig``) keep the same relative order.

Typical use::

    from xhs_xminis2 import build_s2_map, encode_s2_header
    s2 = build_s2_map(token, {"p": 6, "v": 2, "fp": ..., "rt": ..., "vm": ...,
                              "app": "9.57.0", "fpv": 1, "gen": 1, "kid": ...,
                              "pkg": "com.xingin.xhs", "sfa": ..., "sfp": ...,
                              "nonce": ..., "scene": 1})
    header = encode_s2_header(s2)          # equals the native x-mini-s2

CLI::

    python xhs_xminis2.py --token <hex> --fields fields.json
    python xhs_xminis2.py --preimage <320-byte-hex>
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import s2sig_pure_model as P  # noqa: E402
import xhs_s2sig_general as G  # noqa: E402
import xhs_s2sig_pure as SP  # noqa: E402
import xhs_xminisig as SIG  # noqa: E402
from xhs_mini_format import b64url_encode, decode_cbor, encode_cbor  # noqa: E402

S2_FIELD_ORDER = ["p", "v", "fp", "rt", "vm", "app", "fpv", "gen", "kid",
                  "pkg", "sfa", "sfp", "sig", "nonce", "scene"]
PREIMAGE_FIELD_ORDER = [k for k in S2_FIELD_ORDER if k != "sig"]
S2_HEADER_LEN = 297
DEFAULT_FP = bytes.fromhex(
    "584d494e492d53322d414e44524f49442d504c414345484f4c4445522d563100")
DEFAULT_APP = "9.57.0"
DEFAULT_PKG = "com.xingin.xhs"
BIN_FIELDS = ("fp", "sfp", "sig", "nonce")


def _as_bytes(v) -> bytes:
    if isinstance(v, (bytes, bytearray)):
        return bytes(v)
    if isinstance(v, str):
        return bytes.fromhex(v)
    raise TypeError("expected bytes or hex string, got %r" % (type(v),))


def normalize_fields(fields: dict) -> dict:
    """Return the 14 preimage fields in canonical order, bytes-normalized."""
    missing = [k for k in PREIMAGE_FIELD_ORDER if k not in fields]
    if missing:
        raise ValueError("missing s2 fields: %r" % (missing,))
    out = {}
    for k in PREIMAGE_FIELD_ORDER:
        v = fields[k]
        if k in BIN_FIELDS:
            v = _as_bytes(v)
        out[k] = v
    return out


def build_s2_map(token: bytes, fields: dict) -> dict:
    """Compute s2.sig and return the 15-field map in header order."""
    token = _as_bytes(token)
    if len(token) != 32:
        raise ValueError("DMAC token must be 32 bytes, got %d" % len(token))
    base = normalize_fields(fields)
    sig, info = SP.generate(token, base)
    out = {}
    for k in S2_FIELD_ORDER:
        out[k] = sig if k == "sig" else base[k]
    return out


def encode_s2_header(s2_map: dict) -> str:
    """CBOR-encode the 15-field map (given order) and base64url it."""
    if list(s2_map.keys()) != S2_FIELD_ORDER:
        raise ValueError("s2 map must be in header order %r" % (S2_FIELD_ORDER,))
    return b64url_encode(encode_cbor(s2_map))


def build_s2_header(token: bytes, fields: dict) -> str:
    return encode_s2_header(build_s2_map(token, fields))


# ---------------------------------------------------------------------------
# The 32-byte DMAC token is exactly the x-mini-sig digest D:
#     H0 = SHA-256(body)
#     M  = method + "\n" + path + "\n" + query + "\n" + hex(H0) + "\n" + x-mini-mua
#     D  = SHA-256(M)                      (32 bytes)
#     x-mini-sig = Affine16(D[:16]) || D[16:]
#     DMAC token = D
# (verified byte-for-byte against Unicorn on GET/POST, empty/non-empty body,
#  different paths/queries -- see scripts/verify_xminis2_e2e.py)
# ---------------------------------------------------------------------------
def derive_dmac_token(method: str, path: str, query: str, body: bytes,
                      x_mini_mua: str) -> bytes:
    """DMAC token = SHA256(signature_message(method, path, query, body, mua))."""
    import hashlib
    msg = SIG.signature_message(method, path, query or "", body or b"", x_mini_mua)
    return hashlib.sha256(msg).digest()


def s2_fields_from_header(header: str) -> dict:
    """Decode an x-mini-s2 header and return the 14 plaintext preimage fields."""
    from xhs_mini_format import decode_s2_map
    m = decode_s2_map(header)
    out = {}
    for k in PREIMAGE_FIELD_ORDER:
        v = m[k]
        if k in BIN_FIELDS and isinstance(v, str):
            v = bytes.fromhex(v)
        out[k] = v
    return out


def build_s2_header_from_request(method: str, path: str, query: str, body: bytes,
                                 x_mini_mua: str, fields: dict) -> str:
    """Zero-trace end-to-end builder: request + x-mini-mua + 14 fields -> header.

    ``fields`` carries the 14 plaintext s2 preimage fields (p, v, fp, rt, vm,
    app, fpv, gen, kid, pkg, sfa, sfp, nonce, scene); no sig/token/preimage
    needed.  The 32-byte DMAC token is derived from the request itself.
    """
    token = derive_dmac_token(method, path, query, body, x_mini_mua)
    return build_s2_header(token, fields)


def default_fields(**over) -> dict:
    """Convenience: the 14 preimage fields with defaults for the static ones."""
    f = {
        "p": 6, "v": 2, "fp": DEFAULT_FP, "rt": 0,
        "vm": "", "app": DEFAULT_APP, "fpv": 1, "gen": 1,
        "kid": 0, "pkg": DEFAULT_PKG, "sfa": 0, "sfp": b"",
        "nonce": b"", "scene": 1,
    }
    req = {"rt", "vm", "kid", "sfa", "sfp", "nonce"}
    f.update(over)
    missing = [k for k in req if k not in over]
    if missing:
        raise ValueError("required fields missing: %r" % (missing,))
    return f


def parse_dmac_message(message: bytes) -> tuple[bytes, dict]:
    """Reverse of build_dmac_message: 320-byte preimage -> (token, 14 fields)."""
    if len(message) != 320:
        raise ValueError("DMAC preimage must be 320 bytes, got %d" % len(message))
    if message[:2] != b"\x58\x2d" or message[2:15] != b"MINI-S2-DMAC\x00":
        raise ValueError("bad DMAC preimage header")
    token = message[15:47]
    tail = SP.DMAC_TAIL
    if not message.endswith(tail):
        raise ValueError("bad DMAC tail")
    fields = decode_cbor(message[47:-len(tail)])
    return token, fields


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Pure-Python x-mini-s2 header builder")
    ap.add_argument("--token", help="32-byte DMAC token (hex)")
    ap.add_argument("--fields", help="JSON file with the 14 s2 fields")
    ap.add_argument("--preimage", help="320-byte DMAC preimage (hex)")
    ap.add_argument("--header-only", action="store_true", help="print only the header")
    args = ap.parse_args(argv)

    if args.preimage:
        token, fields = parse_dmac_message(bytes.fromhex(args.preimage))
    else:
        if not args.token or not args.fields:
            ap.error("need --preimage, or both --token and --fields")
        token = bytes.fromhex(args.token)
        fields = json.loads(Path(args.fields).read_text(encoding="utf-8"))
    s2 = build_s2_map(token, fields)
    header = encode_s2_header(s2)
    if args.header_only:
        print(header)
        return 0
    print("header    ", header)
    print("sig       ", s2["sig"].hex())
    print("token     ", token.hex())
    print("n_fields  ", len(s2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
