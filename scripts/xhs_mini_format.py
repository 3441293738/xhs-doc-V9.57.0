#!/usr/bin/env python3
"""x-mini-* five-header framing utilities (pure Python, no Unicorn).

Observed formats (device baseline dynamic/tools/mua_deflate_dev.json):
  x-mini-gid : 56 lowercase hex chars (28 bytes) == inner mua JSON x146
  x-mini-mua : three '.'-separated fields with a trailing '.'
               b64url_nopad(compact-JSON-metadata) "." b64url_nopad(binary-tail) "."
               device baseline: metadata 357 B -> 476 b64 chars; binary tail
               1040 B -> 1387 b64 chars; total header 476+1+1387+1 = 1865.
  x-mini-s1  : standard base64 with padding; decoded 62 bytes
  x-mini-s2  : urlsafe base64, unpadded; decoded 294..300 bytes (device 297)
  x-mini-sig : 64 lowercase hex chars (32 bytes)

This module only handles framing/decoding; the cryptographic/VMP producers of
mua tail, s1, s2, sig are still Unicorn-replayed in OfflineTinySigner.
"""
from __future__ import annotations

import base64
import binascii
import json
import re

HEX56 = re.compile(r"^[0-9a-f]{56}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def b64url_decode(s: str | bytes) -> bytes:
    if isinstance(s, str):
        s = s.encode("ascii")
    pad = b"=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def b64std_decode(s: str | bytes) -> bytes:
    if isinstance(s, str):
        s = s.encode("ascii")
    return base64.b64decode(s, validate=True)


def decode_mua_header(v: str) -> dict:
    """Decode x-mini-mua into metadata dict + trailing binary bytes.

    Wire form is b64url(meta_json) + "." + b64url(tail) + ".". urlsafe_b64decode
    ignores '.', so the old whole-string decode conflated the two segments;
    split explicitly and remember the separator/trailing dot for re-encoding.
    """
    parts = v.split(".")
    if len(parts) != 3 or parts[2] != "":
        raise ValueError("mua header is not b64(meta).b64(tail). (%d parts)" % len(parts))
    meta_raw = b64url_decode(parts[0])
    tail = b64url_decode(parts[1])
    obj = json.loads(meta_raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("mua metadata is not a JSON object")
    # sanity: metadata must re-encode to the identical ASCII prefix
    again = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if again != meta_raw:
        raise ValueError("mua metadata is not canonical compact JSON: %r vs %r" % (meta_raw[:80], again[:80]))
    return {"meta": obj, "meta_raw": meta_raw, "tail": tail, "raw_len": len(meta_raw) + len(tail),
            "meta_len": len(meta_raw), "tail_len": len(tail), "meta_b64_len": len(parts[0]), "tail_b64_len": len(parts[1])}


def encode_mua_header(meta: dict, tail: bytes) -> str:
    """Inverse framing of decode_mua_header (does not produce tail bytes)."""
    meta_raw = json.dumps(meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return b64url_encode(meta_raw) + "." + b64url_encode(bytes(tail)) + "."


def decode_s2_header(v: str) -> bytes:
    return b64url_decode(v)


def decode_cbor(b: bytes):
    """Minimal definite-length CBOR decoder (uint/nint/bytes/text/list/map/simple)."""
    def dec(i):
        if i >= len(b):
            raise ValueError("CBOR eof")
        ib = b[i]; i += 1
        mt, ai = ib >> 5, ib & 31
        if ai < 24:
            n = ai
        elif ai == 24:
            n = b[i]; i += 1
        elif ai == 25:
            n = int.from_bytes(b[i:i + 2], "big"); i += 2
        elif ai == 26:
            n = int.from_bytes(b[i:i + 4], "big"); i += 4
        elif ai == 27:
            n = int.from_bytes(b[i:i + 8], "big"); i += 8
        else:
            raise ValueError("unsupported CBOR additional info %d at %d" % (ai, i - 1))
        if mt == 0:
            return n, i
        if mt == 1:
            return -1 - n, i
        if mt == 2:
            return bytes(b[i:i + n]), i + n
        if mt == 3:
            return b[i:i + n].decode("utf-8"), i + n
        if mt == 4:
            out = []
            for _ in range(n):
                v, i = dec(i); out.append(v)
            return out, i
        if mt == 5:
            out = {}
            for _ in range(n):
                k, i = dec(i); v, i = dec(i); out[k] = v
            return out, i
        raise ValueError("unsupported CBOR major type %d at %d" % (mt, i - 1))
    value, end = dec(0)
    if end != len(b):
        raise ValueError("trailing CBOR bytes: %d" % (len(b) - end))
    return value


def _cbor_head(mt: int, n: int) -> bytes:
    if n < 24:
        return bytes([(mt << 5) | n])
    if n <= 0xFF:
        return bytes([(mt << 5) | 24, n])
    if n <= 0xFFFF:
        return bytes([(mt << 5) | 25]) + n.to_bytes(2, "big")
    if n <= 0xFFFFFFFF:
        return bytes([(mt << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(mt << 5) | 27]) + n.to_bytes(8, "big")


def encode_cbor(value) -> bytes:
    """Canonical shortest-form definite CBOR encoder (dict insertion order kept)."""
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return _cbor_head(0, value) if value >= 0 else _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        v = bytes(value)
        return _cbor_head(2, len(v)) + v
    if isinstance(value, str):
        v = value.encode("utf-8")
        return _cbor_head(3, len(v)) + v
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(encode_cbor(x) for x in value)
    if isinstance(value, dict):
        out = [_cbor_head(5, len(value))]
        for k, v in value.items():
            out.append(encode_cbor(k)); out.append(encode_cbor(v))
        return b"".join(out)
    raise TypeError("unsupported CBOR value %r" % (type(value),))


def decode_s2_map(v: str) -> dict:
    """x-mini-s2: urlsafe unpadded base64 of a CBOR map(15) (device: 297 B)."""
    raw = decode_s2_header(v)
    obj = decode_cbor(raw)
    if not isinstance(obj, dict):
        raise ValueError("x-mini-s2 CBOR root is not a map")
    return obj


def jsify_cbor(obj):
    """Convert bytes to {'$hex': ...} for compact JSON display."""
    if isinstance(obj, bytes):
        return {"$hex": obj.hex(), "$len": len(obj)}
    if isinstance(obj, dict):
        return {k: jsify_cbor(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [jsify_cbor(v) for v in obj]
    return obj


def decode_s1_header(v: str) -> bytes:
    return b64std_decode(v)


def parse_s1_header(v: str) -> dict:
    """Observed s1 prefix: mode byte + u32 LE request counter + 57 opaque bytes.

    Device baseline: mode=0, counter=749 == outer mua meta.c.
    Fresh offline:   mode=1, counter=165 == outer mua meta.c.
    The trailing 57 B body remains opaque/cryptographic.
    """
    raw = decode_s1_header(v)
    if len(raw) < 5:
        raise ValueError("s1 shorter than 5-byte prefix")
    return {"raw": raw, "mode": raw[0], "counter": int.from_bytes(raw[1:5], "little"),
            "body": raw[5:], "length": len(raw)}


def describe_headers(h: dict) -> dict:
    """Summarize the five x-mini headers; validates gid/sig hex shapes."""
    gid = h.get("x-mini-gid", "")
    sig = h.get("x-mini-sig", "")
    if not HEX56.match(gid):
        raise ValueError("x-mini-gid is not 56 lowercase hex chars")
    if not HEX64.match(sig):
        raise ValueError("x-mini-sig is not 64 lowercase hex chars")
    mua = decode_mua_header(h["x-mini-mua"])
    s1 = decode_s1_header(h["x-mini-s1"])
    s2 = decode_s2_header(h["x-mini-s2"])
    s2_map = decode_cbor(s2)
    return {
        "gid": gid,
        "gid_bytes": bytes.fromhex(gid),
        "mua": mua,
        "s1": s1,
        "s1_parsed": parse_s1_header(h["x-mini-s1"]),
        "s2": s2,
        "s2_map": s2_map,
        "sig": sig,
        "sig_bytes": bytes.fromhex(sig),
    }


if __name__ == "__main__":
    import os, sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(root, "dynamic", "tools", "mua_deflate_dev.json")
    d = json.load(open(p, encoding="utf-8"))
    info = describe_headers(d["headers"])
    inner = json.loads(d["plaintext_json"])
    m = info["mua"]
    print("gid len", len(info["gid"]), "== inner mua x146:", info["gid"] == inner.get("x146"), "x146 prefix", inner.get("x146", "")[:16])
    print("mua b64 len", len(d["headers"]["x-mini-mua"]), "raw", m["raw_len"], "meta", m["meta_len"], "tail", m["tail_len"], "meta_b64", m["meta_b64_len"], "tail_b64", m["tail_b64_len"])
    print("mua meta keys", list(m["meta"].keys()), "v", m["meta"].get("v"), "a", m["meta"].get("a"), "c", m["meta"].get("c"))
    print("mua tail sha256", __import__("hashlib").sha256(m["tail"]).hexdigest()[:16], "entropy(head16)", m["tail"][:16].hex())
    print("s1 len", len(info["s1"]), "hex", info["s1"].hex())
    print("s1 parsed mode", info["s1_parsed"]["mode"], "counter", info["s1_parsed"]["counter"], "body_len", len(info["s1_parsed"]["body"]), "== outer mua meta.c:", info["s1_parsed"]["counter"] == m["meta"].get("c"))
    print("s2 len", len(info["s2"]), "head", repr(info["s2"][:48]))
    print("s2 keys", list(info["s2_map"].keys()))
    print("s2 map", json.dumps(jsify_cbor(info["s2_map"]), ensure_ascii=False))
    print("s2 CBOR roundtrip:", encode_cbor(info["s2_map"]) == info["s2"], "urlsafe roundtrip:", b64url_encode(encode_cbor(info["s2_map"])) == d["headers"]["x-mini-s2"])
    print("sig len", len(info["sig_bytes"]))
    # round-trip metadata-only framing test
    reenc = encode_mua_header(m["meta"], m["tail"])
    print("mua frame roundtrip:", reenc == d["headers"]["x-mini-mua"])
