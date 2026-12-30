#!/usr/bin/env python3
"""Pure-Python K64 -> source16 state derivation + native payload stream constants.

Recovered 2026-12-25 from real ``Native.intercept`` Frida-17 traces:

1. ``K64`` (64 bytes from ``main_hmac`` + ``deviceId``) is expanded into the two
   16-byte MD5-like chaining states used by the two-stage ``source16`` digest:

       FCA(K64) = Compress(NATIVE_IV, K64 XOR 0x36*64)
       D33(K64) = Compress(NATIVE_IV, K64 XOR 0x5c*64)

   where ``Compress`` is the custom 64-step primitive in ``xhs_compress.py`` and
   ``NATIVE_IV`` is the native context's initial-state byte order
   ``76543210fedcba9889abcdef01234567`` (stored as four LE u32 words).

2. The final payload bytes are produced by standard RC4 (drop=0) keyed by the
   static 72-byte UTF-8 warning string in ``libxyass`` at file offset 0xf194.
   The previously "captured" KEY16/KEY20/KEY24/KS are slices of that constant
   keystream, NOT outputs of a K64 KDF. K64 affects the payload through FCA/D33
   -> source16 (payload bytes [54:70]); random v20/v24/time remain per call.

Verified against 13 K64 -> source16 oracle pairs (all pass) plus the real
Pixel 5 main_hmac -> K64 -> FCA/D33 -> source16 vector.

Usage:
    python scripts/xhs_kdf.py
    from xhs_kdf import source16_from_k64, rc4_keystream, KEY16, KEY20, KEY24, KS
"""
from __future__ import annotations

import os
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from xhs_compress import compress_block, hash_from_state  # noqa: E402

# Native MD5-like context initial state bytes as observed at 0x5212c entrances.
NATIVE_HASH_IV = bytes.fromhex("76543210fedcba9889abcdef01234567")
NATIVE_HASH_IV_WORDS = list(struct.unpack("<4I", NATIVE_HASH_IV))

FCA_MASK = 0x36
D33_MASK = 0x5C

# libxyass.so+0xf194, 72 bytes UTF-8. This is the RC4 key used for payload [2:] encryption.
RC4_KEY = "逆向违法，即刻停止！Reverse engineering is illegal. Cease now!".encode("utf-8")
assert len(RC4_KEY) == 72

KEY16_OFF = 52
KEY20_OFF = 70
KEY24_OFF = 92
KS_OFF = 118
KS_LEN = 120
STREAM_LEN = KS_OFF + KS_LEN  # 238 bytes covers KEY16/20/24 and max KS


def derive_chain_states(k64: bytes) -> tuple[bytes, bytes]:
    """Derive (FCA, D33) 16-byte states from a 64-byte K64."""
    k64 = bytes(k64)
    if len(k64) != 64:
        raise ValueError(f"K64 must be 64 bytes, got {len(k64)}")
    fca_w = compress_block(NATIVE_HASH_IV_WORDS, bytes(x ^ FCA_MASK for x in k64))
    d33_w = compress_block(NATIVE_HASH_IV_WORDS, bytes(x ^ D33_MASK for x in k64))
    return struct.pack("<4I", *fca_w), struct.pack("<4I", *d33_w)


def source16_from_states(fca: bytes, d33: bytes, canonical_source: bytes) -> bytes:
    inner = hash_from_state(fca, canonical_source, 512)
    return hash_from_state(d33, inner, 512)


def source16_from_k64(k64: bytes, canonical_source: bytes) -> bytes:
    """Full pure source16: K64 -> (FCA,D33) -> H_D33(H_FCA(source))."""
    fca, d33 = derive_chain_states(k64)
    return source16_from_states(fca, d33, canonical_source)


def rc4_keystream(length: int, key: bytes = RC4_KEY) -> bytes:
    """Standard RC4 keystream (no drop) of ``length`` bytes."""
    if length < 0:
        raise ValueError("length must be >= 0")
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for _ in range(length):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


_STREAM = rc4_keystream(STREAM_LEN)
KEY16 = _STREAM[KEY16_OFF:KEY16_OFF + 16]
KEY20 = _STREAM[KEY20_OFF:KEY20_OFF + 20]
KEY24 = _STREAM[KEY24_OFF:KEY24_OFF + 24]
KS = _STREAM[KS_OFF:KS_OFF + KS_LEN]


def stream_constants() -> dict:
    return {
        "rc4_key_len": len(RC4_KEY),
        "stream_len": STREAM_LEN,
        "KEY16": KEY16.hex(),
        "KEY20": KEY20.hex(),
        "KEY24": KEY24.hex(),
        "KS_len": len(KS),
        "KS": KS.hex(),
    }


def _selftest() -> int:
    from xhs_k64_chain import derive_k64, DEFAULT_DEVICE_ID
    from xhs_k64_forward import craft_main_hmac

    synth_k64 = bytes(range(64))
    synth_hmac = craft_main_hmac(synth_k64, DEFAULT_DEVICE_ID)
    assert derive_k64(synth_hmac, DEFAULT_DEVICE_ID) == synth_k64
    fca, d33 = derive_chain_states(synth_k64)
    assert len(fca) == 16 and len(d33) == 16
    k0 = bytes(64)
    fca0, d330 = derive_chain_states(k0)
    assert fca0.hex() == "92da3c69ab9603923902e6f7d6bf1f0c", fca0.hex()
    assert d330.hex() == "ca7cec622db6f673cb4842ba837f8adb", d330.hex()
    src = (
        b"/api/sns/v1/system_service/config"
        b"launchtimes=1"
        b"platform=android&build=9570805&deviceId=00000000-0000-4000-8000-000000000001"
    )
    s1 = source16_from_k64(synth_k64, src)
    s0 = source16_from_k64(k0, src)
    assert len(s1) == 16 and len(s0) == 16 and s1 != s0
    assert KEY16.hex() == "41d7b2d21c8c1de022a3a3cba5def8cd"
    assert KEY20.hex() == "9f1708147c95aafa5a8670e083149c508d0034dc"
    assert KEY24.hex() == "0ba7cb651e03aa5432527d0f7762720db156df3f3dcbca3b"
    assert len(KS) == 120 and KS[:4].hex() == "6b691d0c"
    print("xhs_kdf selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
