#!/usr/bin/env python3
"""Pure-Python XHS 9.57.0 main_hmac -> K64 derivation (fully recovered 2026-12-24).

Pipeline (all pure Python, no device / libxyass / Unicorn):

    deviceId  --f553cc-->  Kdev256 (Kdev160 || seed16 || counter=10 at [0xf0])
    main_hmac (base64, 96B) --CBC with f56cd4(keybuf=Kdev256), IV0--> 96B plaintext
    plaintext = 16B header || 64B K64 || 16B padding

    Kdev160 = rk10 || InvMixColumns(BE(rk9)) || ... || InvMixColumns(BE(rk1))
    rk = AES-128 key expansion of seed16 with the custom round constants of libxyass.
"""
from __future__ import annotations

import base64
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xhs_f553cc import f553cc  # noqa: E402
from xhs_f56cd4 import f56cd4  # noqa: E402

HEADER = bytes.fromhex("04000000040000000000000050000000")
# W8 官方 GP 9570903 真机（L33）edith.rnote.com 实测：96B 明文头部小端 u32 = [4, 4, 0, 0]
# 与 CN 簇 [4, 4, 0, 80] 仅第 4 个字不同；padding 仍为同一 PADDING。
HEADER_CN = HEADER
HEADER_INTL = bytes.fromhex("04000000040000000000000000000000")
KNOWN_HEADERS = (HEADER_CN, HEADER_INTL)
PADDING = bytes.fromhex("000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f")
IV0 = bytes.fromhex("3101323404020861667a666607176639")
DEFAULT_DEVICE_ID = "00000000-0000-4000-8000-000000000001"


def decode_main_hmac(main_hmac_b64: str) -> bytes:
    raw = base64.b64decode(main_hmac_b64)
    if len(raw) != 96:
        raise ValueError(f"main_hmac decodes to {len(raw)} bytes, expected 96")
    return raw


def cbc_decrypt(ct: bytes, keybuf: bytes, iv: bytes = IV0) -> bytes:
    if len(ct) % 16:
        raise ValueError("ciphertext length must be a multiple of 16")
    out = bytearray()
    prev = iv
    for off in range(0, len(ct), 16):
        block = ct[off:off + 16]
        raw = f56cd4(block, keybuf)
        out += bytes(a ^ b for a, b in zip(raw, prev))
        prev = block
    return bytes(out)


def inspect_k64_header(plain: bytes) -> dict:
    """Diagnose a decrypted 96B plaintext header without exposing the K64 body.

    Returns only ``len`` / ``header_u32_le`` / ``cluster`` ("cn"|"intl"|"unknown")
    and ``padding_matches``；never returns ``plain[16:80]`` (the K64 key bytes).
    """
    raw = bytes(plain or b"")
    header_u32_le = list(struct.unpack("<4I", raw[:16])) if len(raw) >= 16 else []
    head = raw[:16]
    if head == HEADER_CN:
        cluster = "cn"
    elif head == HEADER_INTL:
        cluster = "intl"
    else:
        cluster = "unknown"
    return {
        "len": len(raw),
        "header_u32_le": header_u32_le,
        "cluster": cluster,
        "padding_matches": (len(raw) == 96 and raw[80:96] == PADDING),
    }


def extract_k64(plain: bytes, *, allow_intl_header: bool = True) -> bytes:
    if len(plain) != 96:
        raise ValueError(f"plaintext is {len(plain)} bytes, expected 96")
    allowed = KNOWN_HEADERS if allow_intl_header else (HEADER_CN,)
    if plain[:16] not in allowed:
        info = inspect_k64_header(plain)
        raise ValueError(
            "plaintext header mismatch "
            f"(header_u32_le={info['header_u32_le']}, "
            f"padding_matches={info['padding_matches']})"
        )
    if plain[80:96] != PADDING:
        raise ValueError("plaintext padding mismatch")
    return plain[16:80]


def derive_k64(main_hmac_b64: str, device_id: str = DEFAULT_DEVICE_ID, *,
               allow_intl_header: bool = True) -> bytes:
    """K64 from a real s.xml/main_hmac value and a deviceId — fully offline."""
    keybuf = f553cc(device_id)
    return extract_k64(cbc_decrypt(decode_main_hmac(main_hmac_b64), keybuf),
                      allow_intl_header=allow_intl_header)


if __name__ == "__main__":
    from xhs_k64_forward import craft_main_hmac

    synth_k64 = bytes(range(64))
    hmac_cn = craft_main_hmac(synth_k64, DEFAULT_DEVICE_ID, header=HEADER_CN)
    hmac_intl = craft_main_hmac(synth_k64, DEFAULT_DEVICE_ID, header=HEADER_INTL)
    assert derive_k64(hmac_cn, DEFAULT_DEVICE_ID) == synth_k64
    assert derive_k64(hmac_intl, DEFAULT_DEVICE_ID, allow_intl_header=True) == synth_k64
    print("pure-Python K64 derivation self-test OK (CN + Intl headers)")
