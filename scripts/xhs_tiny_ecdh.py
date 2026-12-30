#!/usr/bin/env python3
"""Per-process tiny X25519 key generation (goal round 38/39).

Recovered construction (confirmed round 24/35/36/38):
  ephemeral X25519 keypair (a, A)   -> k32 = A
  S = X25519(a, tiny_server_pub)    -> key16 = S[:16], iv16 = S[16:32]
  server: X25519(server_priv, k32) == S

tiny_server_pub was found by fast-oracle over the T1 subgroup candidates:
  c9b68adc9a607bd108c7b7bba0dd6b5a9eba716fb6027b52c861b838cae63637
"""
from __future__ import annotations

import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

TINY_SERVER_PUB = bytes.fromhex(
    "c9b68adc9a607bd108c7b7bba0dd6b5a9eba716fb6027b52c861b838cae63637"
)


def derive_from_private(priv_raw: bytes, server_pub: bytes = TINY_SERVER_PUB) -> dict:
    """Given a 32B private scalar, return {"k","key","iv"} (32/16/16 hex)."""
    if len(priv_raw) != 32:
        raise ValueError("private scalar must be 32 bytes")
    if len(server_pub) != 32:
        raise ValueError("server public key must be 32 bytes")
    sk = X25519PrivateKey.from_private_bytes(priv_raw)
    k = sk.public_key().public_bytes_raw()
    shared = sk.exchange(X25519PublicKey.from_public_bytes(server_pub))
    return {"k": k.hex(), "key": shared[:16].hex(), "iv": shared[16:32].hex()}


def generate_session_keys(server_pub: bytes = TINY_SERVER_PUB, priv_raw: bytes | None = None) -> dict:
    """Generate fresh per-process X25519 key material.

    Returns dict accepted by xhs_pure_tiny.normalize_keys:
      {"k": k32.hex(), "key": key16.hex(), "iv": iv16.hex()}
    (s64 is not part of the ECDH output; normalize_keys derives a placeholder.)
    """
    if priv_raw is None:
        sk = X25519PrivateKey.generate()
        k = sk.public_key().public_bytes_raw()
        shared = sk.exchange(X25519PublicKey.from_public_bytes(server_pub))
        return {"k": k.hex(), "key": shared[:16].hex(), "iv": shared[16:32].hex()}
    return derive_from_private(priv_raw, server_pub)


if __name__ == "__main__":
    import json
    print(json.dumps(generate_session_keys(), indent=1))
