#!/usr/bin/env python3
"""Standalone pure-Python verification suite for the open-source XHS 9.57.0 bundle.

Zero network, zero device, zero Frida/Unicorn, zero external capture fixtures.
Exercises every cryptographic primitive, header signer, virtual device schema,
password login / SSK helper, TinyToken, and IM longlink codec using
100% synthetic vectors.
"""
from __future__ import annotations

import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def check_shield_and_k64() -> None:
    import xhs_f553cc as F553
    import xhs_f56cd4 as F56C
    import xhs_k64_chain as K64C
    import xhs_k64_forward as K64F
    import xhs_compress as COMP
    import xhs_kdf as KDF
    import xhs_offline_sign as SIGN

    dev_id = "00000000-0000-4000-8000-000000000001"
    k64 = bytes(range(64))

    # f553cc / f56cd4 / forward round-trip (CN + Intl headers)
    kb = F553.f553cc(dev_id)
    assert len(kb) == 256
    block = bytes(range(16))
    assert F56C.f56cd4(K64F.encrypt_block(block, kb), kb) == block

    hmac_cn = K64F.craft_main_hmac(k64, dev_id, header=K64C.HEADER_CN)
    hmac_intl = K64F.craft_main_hmac(k64, dev_id, header=K64C.HEADER_INTL)
    assert K64C.derive_k64(hmac_cn, dev_id) == k64
    assert K64C.derive_k64(hmac_intl, dev_id, allow_intl_header=True) == k64

    # Compress + KDF + Shield (guest / guest_territory / main)
    zero_blk = COMP.compress_block(list(COMP.IV), bytes(64))
    assert len(zero_blk) == 4
    s16 = KDF.source16_from_k64(k64, b"/api/sns/v1/system_service/configlaunchtimes=1")
    assert len(s16) == 16

    url = "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1"
    r_guest = SIGN.sign(url, mode="guest", device_id=dev_id, ms=1700000000000)
    r_terr = SIGN.sign_guest_territory(url, device_id=dev_id, ms=1700000000000, main_hmac=hmac_cn)
    r_main = SIGN.sign(url, mode="main", sid="0000000000000000000000", device_id=dev_id, ms=1700000000000, k64=k64)
    assert r_guest["shield"].startswith("XY") and len(r_guest["shield"]) == 122
    assert r_terr["shield"].startswith("XY") and len(r_terr["shield"]) == 122
    assert r_main["shield"].startswith("XY") and len(r_main["shield"]) == 218


def check_tiny_and_virtual_device() -> None:
    import xhs_tiny_ecdh as ECDH
    import xhs_d_crypto as DC
    import xhs_mini_format as FMT
    import xhs_xminimua_tail as TAIL
    import xhs_xminis1 as S1
    import xhs_xminis2 as S2
    import xhs_xminisig as SIG
    import xhs_virtual_device as VD
    import xhs_offline_cli as CLI
    import xhs_offline_client as CLIENT

    # X25519 session key generation
    keys = ECDH.generate_session_keys()
    assert len(keys["k"]) == 64 and len(keys["key"]) == 32 and len(keys["iv"]) == 32

    # d cipher + prb container round-trip (using realistic 9-key prb JSON)
    dev = VD.VirtualDevice.generate(seed="oss-bundle-seed", model_preset="pixel5_android14", fingerprint_mode="diverse")
    gid = "7f450000111122223333444455556666777788889999aaaabbbbcccc"
    key16 = bytes.fromhex(keys["key"])
    iv16 = bytes.fromhex(keys["iv"])
    k32 = bytes.fromhex(keys["k"])
    prb_plain = VD.dumps_compact(VD.build_prb_plain(dev))
    ct = DC.encrypt_d(prb_plain, key16, iv16)
    assert DC.decrypt_d(ct, key16, iv16) == prb_plain
    prb = DC.build_prb_d(1, ct, k32)
    mode, ct_out, k_out = DC.split_prb_d(prb, k32)
    assert mode == 1 and ct_out == ct and k_out == k32

    # mua tail round-trip
    tail_ct = TAIL.build_tail(prb_plain, key16, iv16)
    plain_back, _ = TAIL.decode_tail(tail_ct, key16, iv16)
    assert plain_back == prb_plain

    # x-mini-s1 mode1 + mode0
    assert len(S1.header_mode1(7)) == 84

    # VirtualDevice + PureTinyAdapter + full headers (CN 20-hdr & GP 16-hdr)
    assert len(VD.build_register_plain(dev)) == 21
    assert len(VD.build_profile_plain(dev, gid=gid)) == 199
    assert len(VD.build_mua_inner_plain(dev, gid=gid)) == 96
    assert len(VD.build_prb_plain(dev)) == 9

    tiny = CLI.PureTinyAdapter(
        device_id=dev.device_id,
        gid=gid,
        seed="oss-bundle-seed",
        key_mode="ecdh",
        s1_mode="mode0",
        model_preset="pixel5_android14",
        fingerprint_mode="diverse",
    )
    k64 = bytes(range(64))
    hdr_cn = CLIENT.build_signed_headers(
        tiny=tiny, method="GET",
        url="https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
        body="", device_id=dev.device_id, sid="0000000000000000000000", k64=k64,
    )
    assert len(hdr_cn["shield"]) == 218
    assert len(hdr_cn["x-mini-s1"]) == 84
    assert len(hdr_cn["x-mini-sig"]) == 64
    assert "x-mini-mua" in hdr_cn and FMT.decode_mua_header(hdr_cn["x-mini-mua"])["tail_len"] % 16 == 0
    assert "x-mini-s2" in hdr_cn and len(S2.decode_cbor(FMT.decode_s2_header(hdr_cn["x-mini-s2"]))) == 15

    # Verify x-mini-sig matches standalone implementation
    re_sig = SIG.x_mini_sig("GET", "/api/sns/v1/system_service/config", "launchtimes=1", b"", hdr_cn["x-mini-mua"])
    assert re_sig == hdr_cn["x-mini-sig"]

    # GP 9570903 16-header form (no s2, no xy-business-params)
    gp = CLIENT.GP9570903_PRESET
    env_gp = CLIENT.resolve_env_profile(
        env_mode="overseas", zone="1", host_cluster=gp["host_cluster"],
        ctry_source=gp["ctry_source"], build_code=gp["build"], cpu_abi=gp["cpu_abi"],
    )
    hdr_gp = CLIENT.build_signed_headers(
        tiny=tiny, method="POST",
        url="https://edith.rnote.com/api/sns/v4/user/login/password",
        body="phone=13800138000&zone=1", device_id=dev.device_id,
        sid="0000000000000000000000", k64=k64,
        env_profile=env_gp, include_s2=False, omit_business_params=True,
        x_trace_page_current="app_loading_page", xy_scene="fs=0&point=0",
        nqe_score=gp["nqe_score"],
    )
    assert "x-mini-s2" not in hdr_gp and "xy-business-params" not in hdr_gp
    assert all(k in hdr_gp for k in CLIENT.L415_HEADER_ORDER)


def check_login_ssk_and_tiny_token() -> None:
    import xhs_login as LOGIN
    import xhs_tiny_token as TT
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives import serialization

    dev_id = "00000000-0000-4000-8000-000000000001"
    assert LOGIN.selftest() == 0
    assert len(LOGIN.password_digest("demo_pwd")) == 32
    form = LOGIN.build_login_form("13800138000", "demo_pwd", zone="86", device_id=dev_id)
    assert form["phone"] == "13800138000" and form["zone"] == "86" and form["password"] == LOGIN.password_digest("demo_pwd")

    # SSK X25519 + AES-256-GCM decrypt round-trip with synthetic server keypair
    srv_priv = X25519PrivateKey.generate()
    srv_pub = srv_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cli_priv, cli_pub_b64 = LOGIN.generate_keypair()
    cli_pub = base64.b64decode(cli_pub_b64)
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    shared = srv_priv.exchange(X25519PublicKey.from_public_bytes(cli_pub))
    ssk_plain = bytes(range(32))
    nonce = b"\x01" * 12
    env_b64 = base64.b64encode(nonce + AESGCM(shared).encrypt(nonce, ssk_plain, None)).decode("ascii")
    assert LOGIN.decrypt_ssk(cli_priv, env_b64, server_pub=srv_pub) == ssk_plain

    # TinyToken parsing & freshness
    parsed = TT.parse_response({"ts": {"xy-tt": "1,synthetic_tok,1900000000"}})
    assert parsed["expire_time"] == 1900000000
    assert TT.is_fresh(1900000000, now=1800000000)


def check_im_longlink() -> None:
    import xhs_im_longlink as IM
    assert IM.selftest() == 0


def main() -> int:
    checks = [
        ("shield_and_k64", check_shield_and_k64),
        ("tiny_and_virtual_device", check_tiny_and_virtual_device),
        ("login_ssk_and_tiny_token", check_login_ssk_and_tiny_token),
        ("im_longlink", check_im_longlink),
    ]
    for name, fn in checks:
        fn()
        print(f"PASS {name}")
    print(f"ALL {len(checks)}/{len(checks)} OPEN-SOURCE BUNDLE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
