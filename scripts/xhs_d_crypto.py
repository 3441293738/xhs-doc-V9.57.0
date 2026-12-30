#!/usr/bin/env python3
"""Pure-Python implementation of the libtiny `d` blob cipher.

Verified against same-process captures:
  * libtiny BSS at base+0x643b18 holds [aes128_key:16][aes128_iv:16][meta.k:32]
  * register/android: d_raw = AES-128-CBC(key,iv, PKCS#7(zlib.compress(JSON,6)))
  * prb/android:      d_raw = u32BE(mode) + two [u32BE len][blob] records, one is
                       the 32-byte `k` in clear, the other is the same AES-CBC
                       ciphertext (mode 0: k first; mode 1: ciphertext first).

No third-party crypto dependency: AES-128 comes from xhs_xminimua_tail.
"""
from __future__ import annotations

import json
import struct
import zlib

from xhs_xminimua_tail import aes128_cbc_decrypt, aes128_cbc_encrypt

BSS_KEY_OFFSET = 0x643B18


def zlib_pkcs7_pad(plaintext: bytes, level: int = 6) -> bytes:
    # libtiny's zlib stream matches deflateInit2(level=6, method=DEFLATED,
    # windowBits=15, memLevel=9, strategy=Z_DEFAULT_STRATEGY). Python's
    # zlib.compress() uses memLevel=8, which diverges on the large profile
    # plaintext (first diff at compressed offset 13050).
    co = zlib.compressobj(level, zlib.DEFLATED, 15, 9, zlib.Z_DEFAULT_STRATEGY)
    z = co.compress(plaintext) + co.flush()
    pad = 16 - (len(z) % 16)
    return z + bytes([pad]) * pad


def encrypt_d(plaintext: bytes, key: bytes, iv: bytes, level: int = 6) -> bytes:
    """Encrypt plaintext (usually compact JSON UTF-8) into the d ciphertext."""
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("d cipher requires AES-128 key and IV (16 bytes each)")
    return aes128_cbc_encrypt(zlib_pkcs7_pad(plaintext, level), key, iv)


def decrypt_d(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """Decrypt d ciphertext back to the original plaintext bytes."""
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("d cipher requires AES-128 key and IV (16 bytes each)")
    padded = aes128_cbc_decrypt(ciphertext, key, iv)
    pad = padded[-1]
    if pad < 1 or pad > 16 or padded[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS#7 padding (wrong key/iv or not d)")
    return zlib.decompress(padded[:-pad])


def parse_prb_d(d_raw: bytes) -> tuple[int, list[bytes]]:
    """Parse prb/android d: u32BE mode + [u32BE len][blob] * 2."""
    if len(d_raw) < 4:
        raise ValueError("prb d too short")
    mode = struct.unpack(">I", d_raw[:4])[0]
    off = 4
    blobs = []
    while off < len(d_raw):
        if off + 4 > len(d_raw):
            raise ValueError("truncated blob length")
        ln = struct.unpack(">I", d_raw[off:off + 4])[0]
        off += 4
        if off + ln > len(d_raw):
            raise ValueError("truncated blob body")
        blobs.append(d_raw[off:off + ln])
        off += ln
    if off != len(d_raw) or len(blobs) != 2:
        raise ValueError("unexpected prb d layout")
    return mode, blobs


def split_prb_d(d_raw: bytes, k: bytes) -> tuple[int, bytes, bytes]:
    """Return (mode, ciphertext_blob, k_blob) and verify k_blob == k."""
    mode, blobs = parse_prb_d(d_raw)
    k_blobs = [b for b in blobs if len(b) == 32]
    ct_blobs = [b for b in blobs if len(b) != 32]
    if len(k_blobs) != 1 or len(ct_blobs) != 1:
        raise ValueError("prb d must contain one 32B k blob and one ciphertext blob")
    if k_blobs[0] != k:
        raise ValueError("prb d 32B blob does not equal meta.k")
    if mode == 0:
        expect = [k_blobs[0], ct_blobs[0]]
    elif mode == 1:
        expect = [ct_blobs[0], k_blobs[0]]
    else:
        raise ValueError("unknown prb d mode %d" % mode)
    if blobs != expect:
        raise ValueError("prb d blob order does not match mode")
    return mode, ct_blobs[0], k_blobs[0]


def build_prb_d(mode: int, ciphertext: bytes, k: bytes) -> bytes:
    """Build prb d from ciphertext and k for mode 0 or 1."""
    if len(k) != 32:
        raise ValueError("k must be 32 bytes")
    if mode == 0:
        blobs = [k, ciphertext]
    elif mode == 1:
        blobs = [ciphertext, k]
    else:
        raise ValueError("unknown prb d mode %d" % mode)
    return struct.pack(">I", mode) + b"".join(struct.pack(">I", len(b)) + b for b in blobs)


def build_register_d(plaintext: bytes, key: bytes, iv: bytes, level: int = 6) -> bytes:
    return encrypt_d(plaintext, key, iv, level)


def decrypt_json(ciphertext: bytes, key: bytes, iv: bytes):
    return json.loads(decrypt_d(ciphertext, key, iv).decode("utf-8"))
