#!/usr/bin/env python3
"""Pure-Python forward inverse of libxyass+0x56cd4, used to craft a main_hmac for any K64.

f56cd4 (xhs_f56cd4.py) is an unusual AES-like inverse cipher:
    decrypt: s0 = ct ^ K0;  for r=1..9: s_r = InvMC(InvSB(InvSR(s_{r-1}))) ^ Kr;
             pt = InvSB(InvSR(s9)) ^ K10
    (round composite order confirmed by comparing against the Td-table _t_round:
      InvMixColumns(InvSubBytes(InvShiftRows(x)))).

Its inverse (implemented here) is therefore:
    s9 = SR(SB(pt ^ K10))
    for r = 9..1: s_{r-1} = SR(SB(MC(s_r ^ Kr)))
    ct = s0 ^ K0
where K0..K10 are the 11 round keys taken from the keybuf's first 176 bytes as
big-endian-packed LE u32 words (K0 = keybuf[0:16] words, ... K10 = keybuf[160:176]).

Verified: re-encrypting the real 96-byte main_hmac plaintext yields the exact
real main_hmac; f56cd4(enc(c)) == c on random blocks.

With this, an arbitrary 64-byte K64 can be wrapped as a valid main_hmac:
    plaintext = HEADER(16) || K64(64) || PADDING(16)   (all fixed constants below)
    main_hmac = base64(CBC_encrypt(plaintext, block=encrypt_block, IV=IV0))
and fed to the device oracle (probe_k64_derive.js) to sample KDF(K64).

Note: the actual K64 -> payload-key derivation is NOT any of SHA/MD5/HMAC/HKDF/
AES-ECB/CTR/ChaCha/Salsa/RC4/XOR-affine (tested on oracle pairs, see
dynamic/tools/k64_key16_pairs_2026-12-24.json); it remains open.
"""
from __future__ import annotations

import base64
import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from xhs_f56cd4 import SBOX  # noqa: E402
from xhs_f553cc import f553cc  # noqa: E402

HEADER = bytes.fromhex("04000000040000000000000050000000")
PADDING = bytes.fromhex("000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f")
IV0 = bytes.fromhex("3101323404020861667a666607176639")
DEFAULT_DEVICE_ID = "00000000-0000-4000-8000-000000000001"


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mix_columns(b: bytes) -> bytes:
    o = bytearray(16)
    for c in range(4):
        a = b[4 * c:4 * c + 4]
        o[4 * c] = _xtime(a[0]) ^ _xtime(a[1]) ^ a[1] ^ a[2] ^ a[3]
        o[4 * c + 1] = a[0] ^ _xtime(a[1]) ^ _xtime(a[2]) ^ a[2] ^ a[3]
        o[4 * c + 2] = a[0] ^ a[1] ^ _xtime(a[2]) ^ _xtime(a[3]) ^ a[3]
        o[4 * c + 3] = _xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xtime(a[3])
    return bytes(o)


def _shift_rows(b: bytes) -> bytes:
    return bytes(b[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4))


def _sub_bytes(b: bytes) -> bytes:
    return bytes(SBOX[x] for x in b)


def encrypt_block(plain: bytes, keybuf: bytes) -> bytes:
    """Forward block cipher inverse of xhs_f56cd4.f56cd4 (16 bytes in/out)."""
    if len(plain) != 16 or len(keybuf) < 176:
        raise ValueError("plain must be 16B and keybuf >= 176B")
    kw = list(struct.unpack_from("<44I", keybuf, 0))
    k = lambda i: struct.pack(">4I", *kw[4 * i:4 * i + 4])  # noqa: E731
    s = _shift_rows(_sub_bytes(bytes(a ^ b for a, b in zip(plain, k(10)))))
    for r in range(9, 0, -1):
        s = _shift_rows(_sub_bytes(_mix_columns(bytes(a ^ b for a, b in zip(s, k(r))))))
    return bytes(a ^ b for a, b in zip(s, k(0)))


def keybuf_for_device(device_id: str = DEFAULT_DEVICE_ID) -> bytes:
    kb = bytearray(f553cc(device_id))
    if len(kb) < 256:
        kb += bytes(256 - len(kb))
    struct.pack_into("<I", kb, 0xF0, 10)
    return bytes(kb)


def cbc_encrypt(plain: bytes, keybuf: bytes, iv: bytes = IV0) -> bytes:
    if len(plain) % 16:
        raise ValueError("plain length must be multiple of 16")
    out = bytearray()
    prev = iv
    for i in range(0, len(plain), 16):
        x = bytes(a ^ b for a, b in zip(plain[i:i + 16], prev))
        c = encrypt_block(x, keybuf)
        out += c
        prev = c
    return bytes(out)


def craft_main_hmac(k64: bytes, device_id: str = DEFAULT_DEVICE_ID, header: bytes = HEADER) -> str:
    """Return a 128-char base64 main_hmac whose plaintext embeds the given K64."""
    if len(k64) != 64:
        raise ValueError("k64 must be 64 bytes")
    if len(header) != 16:
        raise ValueError("header must be 16 bytes")
    kb = keybuf_for_device(device_id)
    return base64.b64encode(cbc_encrypt(header + k64 + PADDING, kb)).decode("ascii")


def selftest() -> int:
    kb = keybuf_for_device()
    from xhs_k64_chain import extract_k64, cbc_decrypt  # local import to avoid cycle
    from xhs_f56cd4 import f56cd4

    synth_k64 = bytes(range(64))
    crafted = craft_main_hmac(synth_k64)
    pt = cbc_decrypt(base64.b64decode(crafted), kb)
    assert extract_k64(pt) == synth_k64
    # round trip f56cd4(enc) == id
    for _ in range(4):
        c = os.urandom(16)
        assert f56cd4(encrypt_block(c, kb), kb) == c
    print("forward AES / craft_main_hmac selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(selftest())
