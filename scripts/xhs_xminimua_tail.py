#!/usr/bin/env python3
"""Pure-Python x-mini-mua binary tail (offline snapshot / 9.57.0 old-process key).

Recovered pipeline (confirmed against Unicorn-generated tails and the two
old-process device captures ``mua_deflate_dev.json`` / ``mua_deflate_now.json``):

    plaintext = the compact inner x-mini-mua JSON (96 keys, UTF-8)
    z         = zlib.compress(plaintext, level=6)       # zlib wrapper, wbits=15
    padded    = z + PKCS#7 padding (always 1..16 bytes)
    tail      = AES-128-CBC(key=KEY0, iv=IV0, padded)

The 1024/1040 offline length split is not a cipher branch.  It is exactly the
16-byte PKCS#7 boundary of the variable-size zlib stream:
    zlen % 16 == 0  -> 16 bytes of padding -> +1 block
    otherwise       -> 1..15 bytes padding
so observed tail lengths are multiples of 16 (1008, 1024, 1040, ...).

Key / IV provenance:
  * In the snap3 process they live together with the 32-byte ``meta.k`` value
    in libtiny's writable BSS at virtual address 0x9d609b18
    (libtiny base 0x9cfc6000 + 0x643b18), as:
        [key0:16][iv0:16][k:32]
  * They are per-process material.  The defaults here are the snap3 values,
    which also match the two old-process device captures (dev/now).  Captures
    from a different device process (live2..11) carry other meta.k/s values and
    therefore other key/iv material; callers can pass them explicitly.

Public API:
    build_tail(plaintext: bytes, key: bytes = KEY0, iv: bytes = IV0) -> bytes
    build_tail_from_deflate_input(deflate_input: bytes, ...) -> bytes
    compress_padded(plaintext: bytes) -> (compressed, padded)
    tail_length_for_plaintext(plaintext: bytes) -> int
    decode_tail(tail: bytes, ...) -> (plaintext, compressed)

No Unicorn, libtiny, native crypto, phone or network is used in this module.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import zlib

# snap3 libtiny BSS 0x9d609b18 (base 0x9cfc6000 + 0x643b18), old process.
KEY0 = bytes.fromhex("c8efde76d619928c751eafaa589cb3cc")
IV0 = bytes.fromhex("8ab27a9a9138c10d66cb4610f05e7e6d")

# ---------------------------------------------------------------------------
# AES-128 (byte-oriented textbook implementation; no native crypto dependency)
# ---------------------------------------------------------------------------

def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _rotl8(x: int, n: int) -> int:
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _make_sbox() -> bytes:
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gmul(x, y) == 1:
                inv[x] = y
                break
    box = []
    for x in range(256):
        y = inv[x]
        box.append(y ^ _rotl8(y, 1) ^ _rotl8(y, 2) ^ _rotl8(y, 3) ^ _rotl8(y, 4) ^ 0x63)
    return bytes(box)


SBOX = _make_sbox()


def _expand_key_128(key: bytes) -> list[bytes]:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for _ in range(10):
        t = w[-1][1:] + w[-1][:1]
        t = [SBOX[x] for x in t]
        t[0] ^= rcon
        rcon = ((rcon << 1) ^ (0x1B if rcon & 0x80 else 0)) & 0xFF
        w.append([w[-4][i] ^ t[i] for i in range(4)])
        for j in range(1, 4):
            w.append([w[-4][i] ^ w[-1][i] for i in range(4)])
    return [bytes(sum(w[4 * r:4 * r + 4], [])) for r in range(11)]


def _xtime(x: int) -> int:
    x <<= 1
    if x & 0x100:
        x ^= 0x11B
    return x & 0xFF


def _add_round_key(s: list[int], rk: bytes) -> None:
    for i in range(16):
        s[i] ^= rk[i]


def _sub_bytes(s: list[int]) -> None:
    for i in range(16):
        s[i] = SBOX[s[i]]


def _shift_rows(s: list[int]) -> None:
    # state index = 4*column + row (AES column-major byte order)
    for r in range(1, 4):
        row = [s[4 * c + r] for c in range(4)]
        row = row[r:] + row[:r]
        for c in range(4):
            s[4 * c + r] = row[c]


def _mix_columns(s: list[int]) -> None:
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = s[i:i + 4]
        t = a0 ^ a1 ^ a2 ^ a3
        s[i] = a0 ^ t ^ _xtime(a0 ^ a1)
        s[i + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
        s[i + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
        s[i + 3] = a3 ^ t ^ _xtime(a3 ^ a0)


def aes128_encrypt_block(block: bytes, round_keys: list[bytes] | None = None,
                         key: bytes = KEY0) -> bytes:
    """One AES-128 block encryption (16 bytes -> 16 bytes)."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    rks = round_keys if round_keys is not None else _expand_key_128(key)
    s = list(block)
    _add_round_key(s, rks[0])
    for rnd in range(1, 10):
        _sub_bytes(s)
        _shift_rows(s)
        _mix_columns(s)
        _add_round_key(s, rks[rnd])
    _sub_bytes(s)
    _shift_rows(s)
    _add_round_key(s, rks[10])
    return bytes(s)


def aes128_cbc_encrypt(data: bytes, key: bytes = KEY0, iv: bytes = IV0) -> bytes:
    if len(data) == 0 or len(data) % 16:
        raise ValueError("CBC input must be a non-empty multiple of 16 bytes")
    if len(iv) != 16:
        raise ValueError("IV must be 16 bytes")
    rks = _expand_key_128(key)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        x = bytes(a ^ b for a, b in zip(data[off:off + 16], prev))
        y = aes128_encrypt_block(x, rks)
        out += y
        prev = y
    return bytes(out)


def aes128_cbc_decrypt(data: bytes, key: bytes = KEY0, iv: bytes = IV0) -> bytes:
    if len(data) == 0 or len(data) % 16:
        raise ValueError("CBC input must be a non-empty multiple of 16 bytes")
    rks = _expand_key_128(key)
    # decryption round keys: InvMixColumns is avoided by doing inverse cipher
    # via inverse operations below; only used by verification helper.
    inv = [0] * 256
    for i, v in enumerate(SBOX):
        inv[v] = i
    def inv_shift_rows(s):
        for r in range(1, 4):
            row = [s[4 * c + r] for c in range(4)]
            row = row[-r:] + row[:-r]
            for c in range(4):
                s[4 * c + r] = row[c]
    def inv_mix_columns(s):
        for c in range(4):
            i = 4 * c
            a0, a1, a2, a3 = s[i:i + 4]
            s[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
            s[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
            s[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
            s[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    out = bytearray()
    prev = iv
    for off in range(0, len(data), 16):
        ct = data[off:off + 16]
        s = list(ct)
        _add_round_key(s, rks[10])
        for rnd in range(9, 0, -1):
            inv_shift_rows(s)
            for i in range(16):
                s[i] = inv[s[i]]
            _add_round_key(s, rks[rnd])
            inv_mix_columns(s)
        inv_shift_rows(s)
        for i in range(16):
            s[i] = inv[s[i]]
        _add_round_key(s, rks[0])
        out += bytes(a ^ b for a, b in zip(bytes(s), prev))
        prev = ct
    return bytes(out)


# ---------------------------------------------------------------------------
# x-mini-mua tail construction
# ---------------------------------------------------------------------------

def zlib_compress_mua(plaintext: bytes, level: int = 6) -> bytes:
    """zlib stream produced by libtiny's libz deflateInit_(Z_DEFAULT_COMPRESSION)."""
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    return zlib.compress(plaintext, level)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    n = block_size - (len(data) % block_size)
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        raise ValueError("empty padded data")
    n = data[-1]
    if n < 1 or n > block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("invalid PKCS#7 padding")
    return data[:-n]


def compress_padded(plaintext: bytes, level: int = 6) -> tuple[bytes, bytes]:
    z = zlib_compress_mua(plaintext, level)
    return z, pkcs7_pad(z)


def tail_length_for_plaintext(plaintext: bytes, level: int = 6) -> int:
    z = zlib_compress_mua(plaintext, level)
    return len(z) + (16 - len(z) % 16)


def build_tail(plaintext: bytes, key: bytes = KEY0, iv: bytes = IV0) -> bytes:
    """Build the binary x-mini-mua tail from the compact inner JSON bytes."""
    _, padded = compress_padded(plaintext)
    return aes128_cbc_encrypt(padded, key, iv)


def build_tail_from_deflate_input(deflate_input: bytes, key: bytes = KEY0,
                                  iv: bytes = IV0) -> bytes:
    """Convenience for offline probes that already captured ``emu.deflate_input``."""
    return build_tail(deflate_input, key, iv)


def decode_tail(tail: bytes, key: bytes = KEY0, iv: bytes = IV0) -> tuple[bytes, bytes]:
    padded = aes128_cbc_decrypt(tail, key, iv)
    z = pkcs7_unpad(padded)
    plaintext = zlib.decompress(z)
    return plaintext, z


def decode_mua_header(header_value: str) -> tuple[str, bytes]:
    """Return (meta_json_text, raw_tail) from ``b64url(meta).b64url(tail).``."""
    import base64
    parts = header_value.split(".")
    if len(parts) != 3 or parts[2] != "":
        raise ValueError("not x-mini-mua three-part framing")
    def d(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    return d(parts[0]).decode("utf-8"), d(parts[1])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--plaintext", help="compact inner mua JSON file (UTF-8)")
    ap.add_argument("--deflate-input", help="captured emu.deflate_input binary file")
    ap.add_argument("--out", help="write raw tail bytes here")
    ap.add_argument("--json-out", help="write diagnostic JSON here")
    ap.add_argument("--key", default=KEY0.hex(), help="AES-128 key (hex, default snap3 KEY0)")
    ap.add_argument("--iv", default=IV0.hex(), help="CBC IV (hex, default snap3 IV0)")
    ap.add_argument("--decode-tail", help="decrypt a raw tail file instead")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    key, iv = bytes.fromhex(args.key), bytes.fromhex(args.iv)
    if args.decode_tail:
        pt, z = decode_tail(open(args.decode_tail, "rb").read(), key, iv)
        sys.stdout.buffer.write(pt)
        return 0
    if args.self_test:
        # FIPS-197 AES-128 known answer
        k = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        p = bytes.fromhex("00112233445566778899aabbccddeeff")
        c = aes128_encrypt_block(p, key=k)
        assert c.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a", c.hex()
        assert aes128_cbc_decrypt(aes128_cbc_encrypt(p * 2, k, iv), k, iv) == p * 2
        print("AES-128 KAT OK; CBC roundtrip OK")
        return 0
    if args.deflate_input:
        plaintext = open(args.deflate_input, "rb").read()
    elif args.plaintext:
        plaintext = open(args.plaintext, "rb").read()
    else:
        ap.error("one of --plaintext/--deflate-input/--decode-tail/--self-test required")
    z, padded = compress_padded(plaintext)
    tail = aes128_cbc_encrypt(padded, key, iv)
    info = {"plaintext_len": len(plaintext), "zlib_len": len(z),
            "padding": len(padded) - len(z), "tail_len": len(tail),
            "key": key.hex(), "iv": iv.hex(), "tail_sha256": __import__("hashlib").sha256(tail).hexdigest()}
    print(json.dumps(info, indent=1))
    if args.out:
        open(args.out, "wb").write(tail)
    if args.json_out:
        json.dump({"info": info, "tail_hex": tail.hex(), "zlib_hex": z.hex()},
                  open(args.json_out, "w"), indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
