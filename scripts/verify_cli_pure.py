#!/usr/bin/env python3
"""Offline verification that xhs_offline_cli.py runs on PureTinySigner (zero Unicorn).

Checks:
  1. importing the CLI + building PureTinyAdapter never imports unicorn / tiny_emu;
  2. adapter.sign() returns the five x-mini-* headers, x-mini-s1 is mode=0 (request-bound);
  3. two consecutive sign() calls use consecutive counters;
  4. build_signed_headers(adapter, ...) yields the full header set incl. shield + xy-*;
  5. adapter with a session device_id keeps mua/x-mini-gid aligned to DEFAULT_GID.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import requests  # noqa: E402

import xhs_offline_cli as CLI  # noqa: E402
import xhs_transport as XT  # noqa: E402
from xhs_offline_client import build_signed_headers, DEFAULT_GID  # noqa: E402
from xhs_k64_chain import derive_k64  # noqa: E402
from xhs_k64_forward import craft_main_hmac  # noqa: E402
from xhs_session_jar import CookieStore  # noqa: E402


REAL_DEVICE_ID = "00000000-0000-4000-8000-000000000001"
PIXEL_HMAC = craft_main_hmac(bytes(range(64)), REAL_DEVICE_ID)
VIRTUAL_DEVICE_ID = "11111111-2222-4333-8444-555555555556"


class _FakeResp:
    def __init__(self, status_code: int, headers: dict, payload: dict):
        self.status_code = status_code
        self.headers = headers
        self._payload = payload
        self.text = json.dumps(payload, ensure_ascii=False)

    def json(self):
        return self._payload


def _tok_payload(token: str) -> dict:
    return {"code": 0, "success": True, "msg": "成功", "data": {"ts": {"xy-tt": token}}}


def main() -> int:
    checks = {}
    assert "unicorn" not in sys.modules and "dynamic.tiny_emu" not in sys.modules
    adapter = CLI.PureTinyAdapter()
    checks["no_unicorn_after_build"] = ("unicorn" not in sys.modules and
                                        "dynamic.tiny_emu" not in sys.modules)
    checks["key_mode_ecdh"] = adapter.signer.key_source == "ecdh"
    checks["s1_mode0"] = adapter.signer.s1_mode == "mode0"
    checks["gid"] = adapter.gid == DEFAULT_GID

    h1 = adapter.sign("GET", "rec.xiaohongshu.com", "/api/sns/v6/homefeed", "num=18&start=0", b"")
    h2 = adapter.sign("POST", "edith.xiaohongshu.com", "/api/sns/v1/user/activate", "",
                      b"android_id=x&client_public_key_base64=y")
    checks["five_headers"] = (sorted(h1) == ["x-mini-gid", "x-mini-mua", "x-mini-s1",
                                             "x-mini-s2", "x-mini-sig"])
    r1 = base64.b64decode(h1["x-mini-s1"])
    r2 = base64.b64decode(h2["x-mini-s1"])
    checks["s1_mode0_byte0"] = r1[0] == 0 and r2[0] == 0
    c1 = int.from_bytes(r1[1:5], "little")
    c2 = int.from_bytes(r2[1:5], "little")
    checks["counter_consecutive"] = c2 == c1 + 1
    checks["s1_request_bound_differs"] = h1["x-mini-s1"] != h2["x-mini-s1"]
    checks["calls"] = adapter.calls == 2

    url = "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1"
    hh = build_signed_headers(adapter, "GET", url, "", device_id=adapter.device_id,
                              sid="", id_token="", x_trace_page_current="app_loading_page")
    need = {"shield", "xy-platform-info", "xy-common-params", "x-b3-traceid", "x-xray-traceid",
            "xy-scene", "x-legacy-did", "x-legacy-fid", "x-legacy-sid", "user-agent", "referer",
            "x-mini-gid", "x-mini-mua", "x-mini-s1", "x-mini-s2", "x-mini-sig"}
    checks["full_header_set"] = need.issubset(set(hh))
    checks["shield_guest_prefix"] = hh["shield"].startswith("XY")
    checks["no_unicorn_end"] = ("unicorn" not in sys.modules and
                                "dynamic.tiny_emu" not in sys.modules)

    # ---- P0 cluster classification (account_geographic_zone wins over phone zone) ----
    cf = CLI.derive_cluster_fields("CN", "CN", "1")
    checks["cluster_geo_cn_zone1"] = cf == {
        "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"}
    cf = CLI.derive_cluster_fields("AE", "US", "1")
    checks["cluster_geo_ae_zone1"] = cf == {
        "cluster": "intl", "data_ctry": "AE", "holder_ctry": "US", "active_ctry": ""}
    cf = CLI.derive_cluster_fields("", "", "1")
    checks["cluster_geo_missing_zone1_fallback_intl"] = (
        cf["cluster"] == "intl" and cf["data_ctry"] == "AE" and cf["active_ctry"] == "")
    cf = CLI.derive_cluster_fields("CN", "CN", "86")
    checks["cluster_geo_cn_zone86"] = cf == {
        "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"}
    cf = CLI.derive_cluster_fields("CN", "CN", "", fallback_cluster="intl")
    checks["cluster_geo_cn_beats_stale_fallback"] = (
        cf["cluster"] == "cn" and cf["active_ctry"] == "CN")

    # normalize_session repairs a legacy misclassified session (data CN + cluster intl)
    ns = CLI.normalize_session({"sid": "1798000000000000000088", "id_token": "tok",
                                "cluster": "intl", "data_ctry": "CN",
                                "holder_ctry": "CN", "active_ctry": ""})
    checks["normalize_repairs_cn_data_intl_cluster"] = (
        ns["cluster"] == "cn" and ns["data_ctry"] == "CN"
        and ns["holder_ctry"] == "CN" and ns["active_ctry"] == "CN")
    # intl AE/US account behaviour is preserved
    ns_intl = CLI.normalize_session({"sid": "s", "id_token": "t", "cluster": "intl",
                                     "data_ctry": "AE", "holder_ctry": "US",
                                     "active_ctry": ""})
    checks["normalize_keeps_intl_ae_us"] = (
        ns_intl["cluster"] == "intl" and ns_intl["data_ctry"] == "AE"
        and ns_intl["holder_ctry"] == "US" and ns_intl["active_ctry"] == "")
    # +86 CN account behaviour is preserved
    ns_cn = CLI.normalize_session({"sid": "s", "id_token": "t", "cluster": "cn",
                                   "data_ctry": "CN", "holder_ctry": "CN",
                                   "active_ctry": "CN"})
    checks["normalize_keeps_cn"] = (
        ns_cn["cluster"] == "cn" and ns_cn["active_ctry"] == "CN")

    # OfflineSession routes cn -> edith.xiaohongshu.com, intl -> edith.rnote.com
    vid = "11111111-2222-3333-4444-555555555555"
    os_cn = CLI.OfflineSession(CLI.normalize_session({
        "sid": "s1", "id_token": "t1", "device_id": vid,
        "cluster": "intl", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": ""}))
    os_intl = CLI.OfflineSession(CLI.normalize_session({
        "sid": "s2", "id_token": "t2", "device_id": vid,
        "cluster": "intl", "data_ctry": "AE", "holder_ctry": "US", "active_ctry": ""}))
    checks["route_cn_edith_xiaohongshu"] = (
        os_cn.cluster == "cn" and os_cn.active_ctry == "CN"
        and os_cn.hosts["edith"] == "https://edith.xiaohongshu.com")
    checks["route_intl_edith_rnote"] = (
        os_intl.cluster == "intl" and os_intl.active_ctry == ""
        and os_intl.hosts["edith"] == "https://edith.rnote.com")

    # ---- Task 3-B: tt_identity + automatic 406 Xy-Ter-Str -> derive_k64 -> retry ----
    ti_captured = {"device_id": REAL_DEVICE_ID, "kdf": "captured"}
    ns_ti = CLI.normalize_session({"sid": "1798370000000000000001", "id_token": "t1",
                                   "device_id": VIRTUAL_DEVICE_ID, "cluster": "cn",
                                   "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN",
                                   "k64": "ab" * 64, "main_hmac": "cd" * 64,
                                   "tt_identity": ti_captured})
    checks["tt_identity_normalize_kept"] = ns_ti.get("tt_identity") == ti_captured
    os_ti0 = CLI.OfflineSession(ns_ti)
    checks["tt_identity_as_dict_kept"] = os_ti0.as_dict().get("tt_identity") == ti_captured

    # (a) captured path: single tt call with the tt_identity device + k64/main_hmac None
    calls_a: list[dict] = []

    def fake_raw_captured(self, method, url, body="", **kw):
        calls_a.append({"method": method, "url": url, **kw})
        payload = _tok_payload("1,tok_captured,1798460000")
        return _FakeResp(200, {}, payload), payload

    with mock.patch.object(CLI.OfflineSession, "_raw", fake_raw_captured):
        parsed_a = os_ti0.fetch_tt(0)
    checks["tt_captured_single_call"] = len(calls_a) == 1
    checks["tt_captured_uses_identity_device"] = (
        calls_a[0].get("device_id") == REAL_DEVICE_ID
        and calls_a[0].get("tiny_override") is not None
        and calls_a[0]["tiny_override"].device_id == REAL_DEVICE_ID)
    checks["tt_captured_kdf_cleared"] = (
        calls_a[0].get("k64") is None and calls_a[0].get("main_hmac") is None)
    checks["tt_captured_token"] = parsed_a.get("xy-tt") == "1,tok_captured,1798460000"
    checks["tt_captured_no_pollution"] = (
        os_ti0.device_id == VIRTUAL_DEVICE_ID and os_ti0.k64 == "ab" * 64
        and os_ti0.main_hmac == "cd" * 64)

    # (b) unknown device/KDF pair: 406 + Xy-Ter-Str -> derive_k64 -> retry -> 200 + cache
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "sess.json")
        sess_406 = CLI.OfflineSession(CLI.normalize_session({
            "sid": "1798370000000000000002", "id_token": "t2", "user_id": "u1",
            "device_id": VIRTUAL_DEVICE_ID, "cluster": "cn",
            "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN",
            "k64": "ab" * 64, "main_hmac": "cd" * 64,
            "tt_identity": {"device_id": REAL_DEVICE_ID},
        }), session_path=sp)
        calls_b: list[dict] = []

        def fake_raw_406(self, method, url, body="", **kw):
            calls_b.append({"method": method, "url": url, **kw})
            if len(calls_b) == 1:
                payload = {"code": 0, "success": True, "msg": "成功", "data": {}}
                return _FakeResp(406, {"Xy-Ter-Str": PIXEL_HMAC}, payload), payload
            payload = _tok_payload("1,tok_retry,1798460000")
            return _FakeResp(200, {}, payload), payload

        with mock.patch.object(CLI.OfflineSession, "_raw", fake_raw_406):
            parsed_b = sess_406.fetch_tt(1)
        exp_k64 = derive_k64(PIXEL_HMAC, REAL_DEVICE_ID).hex()
        checks["tt_406_two_calls"] = len(calls_b) == 2
        checks["tt_406_first_captured"] = (
            calls_b[0].get("device_id") == REAL_DEVICE_ID
            and calls_b[0].get("k64") is None and calls_b[0].get("main_hmac") is None)
        checks["tt_406_retry_derived_k64"] = (
            calls_b[1].get("k64") == exp_k64 and calls_b[1].get("main_hmac") == PIXEL_HMAC)
        checks["tt_406_retry_same_device"] = calls_b[1].get("device_id") == REAL_DEVICE_ID
        checks["tt_406_token_ok"] = parsed_b.get("xy-tt") == "1,tok_retry,1798460000"
        checks["tt_406_cached_identity"] = (
            sess_406.tt_identity.get("main_hmac") == PIXEL_HMAC
            and sess_406.tt_identity.get("k64") == exp_k64
            and sess_406.tt_identity.get("kdf") == "k64"
            and sess_406.tt_identity.get("device_id") == REAL_DEVICE_ID)
        checks["tt_406_no_pollution"] = (
            sess_406.device_id == VIRTUAL_DEVICE_ID and sess_406.k64 == "ab" * 64
            and sess_406.main_hmac == "cd" * 64)
        checks["tt_406_event_auto_retry"] = bool(
            sess_406.tt_refresh_events
            and sess_406.tt_refresh_events[-1].get("auto_territory_retry"))
        with open(sp, "r", encoding="utf-8") as f:
            disk = json.load(f)
        checks["tt_406_persisted"] = (
            isinstance(disk.get("tt_identity"), dict)
            and disk["tt_identity"].get("main_hmac") == PIXEL_HMAC
            and disk["tt_identity"].get("k64") == exp_k64
            and disk.get("xy_tt") == "1,tok_retry,1798460000"
            and disk.get("device_id") == VIRTUAL_DEVICE_ID)

    # (c) intl cluster ignores tt_identity (original behaviour preserved)
    calls_c: list[dict] = []

    def fake_raw_intl(self, method, url, body="", **kw):
        calls_c.append({"method": method, "url": url, **kw})
        payload = _tok_payload("1,tok_intl,1798460000")
        return _FakeResp(200, {}, payload), payload

    sess_intl_ti = CLI.OfflineSession(CLI.normalize_session({
        "sid": "1798370000000000000003", "id_token": "t3",
        "device_id": VIRTUAL_DEVICE_ID, "cluster": "intl",
        "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
        "k64": "ab" * 64, "main_hmac": "cd" * 64,
        "tt_identity": {"device_id": REAL_DEVICE_ID, "kdf": "captured"},
    }))
    with mock.patch.object(CLI.OfflineSession, "_raw", fake_raw_intl):
        parsed_c = sess_intl_ti.fetch_tt(0)
    checks["tt_intl_unchanged_call"] = (
        len(calls_c) == 1 and "device_id" not in calls_c[0]
        and calls_c[0].get("tiny_override") is None)
    checks["tt_intl_unchanged_token"] = parsed_c.get("xy-tt") == "1,tok_intl,1798460000"

    # (d) CLI --tt-device-id helper sets tt_identity (DEFAULT device -> captured)
    s_cli = CLI.OfflineSession(CLI.normalize_session({
        "sid": "1798370000000000000004", "id_token": "t4",
        "device_id": VIRTUAL_DEVICE_ID, "cluster": "cn",
        "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"}))

    class _ArgsDev:
        tt_device_id = REAL_DEVICE_ID

    CLI._apply_tt_device_id(s_cli, _ArgsDev())
    checks["tt_cli_device_id_applied"] = (
        s_cli.tt_identity.get("device_id") == REAL_DEVICE_ID
        and s_cli.tt_identity.get("kdf") == "captured")
    s_cli_def = CLI.OfflineSession(ns_ti)

    class _ArgsDef:
        tt_device_id = CLI.DEFAULT_DEVICE_ID

    CLI._apply_tt_device_id(s_cli_def, _ArgsDef())
    checks["tt_cli_default_device_captured"] = (
        s_cli_def.tt_identity.get("device_id") == CLI.DEFAULT_DEVICE_ID
        and s_cli_def.tt_identity.get("kdf") == "captured")

    # =====================================================================
    # CLI subcommand parser contract (password-login-only open-source scope)
    # =====================================================================
    ap = CLI.build_parser()

    def _parse(argv):
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                return True, ap.parse_args(argv)
        except SystemExit:
            return False, None

    notes: dict = {}

    for kept_argv, tag in [
        (["activate", "--gp-preset", "--activate-channel", "GooglePlay"], "activate"),
        (["login", "--phone", "13800138000", "--password", "pw", "--zone", "86"], "login"),
        (["relogin", "--session", "s.json"], "relogin"),
        (["tt", "--session", "s.json"], "tt"),
        (["homefeed", "--session", "s.json", "--preload-config"], "homefeed"),
        (["search", "--session", "s.json", "--keyword", "coffee"], "search"),
        (["detail", "--session", "s.json", "--note-id", "note123"], "detail"),
        (["soak", "--session", "s.json", "--preload-config"], "soak"),
    ]:
        ok_p, _ = _parse(kept_argv)
        checks[f"args:kept_subcommand:{tag}"] = bool(ok_p)

    for removed_cmd in ("send-code", "sms-login", "register", "onboarding",
                        "risk-status", "risk-ledger", "risk-reset"):
        ok_rm, _ = _parse([removed_cmd])
        checks[f"args:removed_subcommand_rejected:{removed_cmd}"] = (ok_rm is False)

    ok_hf, ns_hf = _parse(["homefeed", "--session", "s.json", "--preload-config"])
    checks["args:preload_flag_homefeed"] = bool(ok_hf and ns_hf.preload_config is True)
    ok_sk, ns_sk = _parse(["soak", "--session", "s.json", "--preload-config"])
    checks["args:preload_flag_soak"] = bool(ok_sk and ns_sk.preload_config is True)

    # ---- C) tt_policy 解析矩阵（auto/off/require 与 --skip-tt 优先级）----
    def _tt_args(tt_policy=None, skip_tt=False):
        return type("A", (), {"tt_policy": tt_policy, "skip_tt": skip_tt})()

    tt_matrix = [
        (None, False, "auto"), (None, True, "off"),
        ("auto", False, "auto"), ("off", False, "off"), ("require", False, "require"),
        ("require", True, "require"), ("auto", True, "auto"), ("off", True, "off"),
    ]
    for tp, sk, want in tt_matrix:
        got = CLI._resolve_tt_policy(_tt_args(tp, sk))
        checks[f"tt_policy:cli_resolve:tp={tp}:skip={sk}"] = (got == want)
    from xhs_offline_client import normalize_tt_policy as _ntp
    for sk, tp, want in [(False, None, "auto"), (True, None, "off"), (False, "auto", "auto"),
                         (False, "off", "off"), (False, "require", "require"),
                         (True, "require", "require"), (True, "auto", "auto"),
                         (None, None, "auto"), (True, "bogus", "off"), (False, "bogus", "auto")]:
        checks[f"tt_policy:normalize:skip={sk}:tp={tp}"] = (_ntp(sk, tp) == want)

    ns_sess = CLI.normalize_session({
        "sid": "1798000000000000000101", "id_token": "t1", "device_id": VIRTUAL_DEVICE_ID,
        "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"})
    for tp, sk, want in [(None, False, "auto"), (None, True, "off"),
                         ("require", False, "require"), ("require", True, "require"),
                         ("off", False, "off")]:
        sess = CLI.OfflineSession(ns_sess, skip_tt=sk, tt_policy=tp)
        checks[f"tt_policy:session_init:tp={tp}:skip={sk}"] = (sess.tt_policy == want)

    # ---- D) OfflineSession.save() 脱敏（cookie 明文绝不落盘）----
    FAKE_TOKEN = "FAKE_SENSITIVE_TOKEN_12345678"
    COOKIE_HEADER = f"acw_tc={FAKE_TOKEN}; Path=/; HttpOnly"
    ACW_RE = re.compile(r"acw_tc=[0-9A-Za-z]{8,}")
    with tempfile.TemporaryDirectory(prefix="verify_cli_jar_") as td_jar:
        # (d1) policy="session"：只在内存复用，不落盘
        with mock.patch.dict(os.environ, {"XHS_COOKIE_KEY": ""}):
            jar_s = CookieStore(policy="session")
            upd_s = jar_s.update_from_response("edith.xiaohongshu.com", [COOKIE_HEADER])
            checks["save:session_jar_in_memory"] = (
                upd_s.get("accepted") == 1
                and jar_s.cookie_header("edith.xiaohongshu.com") == f"acw_tc={FAKE_TOKEN}")
            checks["save:session_jar_persist_view_empty"] = (jar_s.persist_view() == {})
            s_sess = CLI.OfflineSession(ns_sess, session_path=os.path.join(td_jar, "sess_session.json"),
                                        cookie_policy="session")
            s_sess._transport = XT.XhsTransport(
                XT.TransportConfig(cookie_policy="session"), _sess=object(), _jar=jar_s)
            s_sess.save()
            with open(s_sess.session_path, "r", encoding="utf-8") as f:
                txt_session = f.read()
            checks["save:session_no_plaintext_cookie"] = (
                FAKE_TOKEN not in txt_session and not ACW_RE.search(txt_session))
            checks["save:session_no_cookies_block"] = ('"cookies"' not in txt_session)
            parsed_session = json.loads(txt_session)
            csum = (parsed_session.get("cookie_summary") or {}).get("edith.xiaohongshu.com", {}).get("acw_tc", {})
            checks["save:session_cookie_summary_redacted"] = (
                isinstance(csum, dict) and csum.get("present") is True
                and csum.get("len") == len(FAKE_TOKEN)
                and "value" not in csum and "v" not in csum
                and set(csum) <= {"present", "len", "prefix8", "sha256_8", "expires"})

        # (d2) policy="persist" + 合成 key：仅密文落盘
        with mock.patch.dict(os.environ, {"XHS_COOKIE_KEY": "unit-test-cookie-key-not-real"}):
            jar_p = CookieStore(policy="persist")
            checks["save:persist_policy_active"] = (jar_p.policy == "persist")
            upd_p = jar_p.update_from_response("edith.xiaohongshu.com", [COOKIE_HEADER])
            pv = jar_p.persist_view()
            pv_json = json.dumps(pv, ensure_ascii=False)
            checks["save:persist_view_ciphertext_only"] = (
                upd_p.get("accepted") == 1
                and isinstance(pv.get("cookies"), dict)
                and "v" in pv["cookies"]["edith.xiaohongshu.com"]["acw_tc"]
                and "value" not in pv["cookies"]["edith.xiaohongshu.com"]["acw_tc"])
            checks["save:persist_view_no_plaintext"] = (
                FAKE_TOKEN not in pv_json and not ACW_RE.search(pv_json))
            s_pers = CLI.OfflineSession(ns_sess, session_path=os.path.join(td_jar, "sess_persist.json"),
                                        cookie_policy="persist")
            s_pers._transport = XT.XhsTransport(
                XT.TransportConfig(cookie_policy="persist"), _sess=object(), _jar=jar_p)
            s_pers.save()
            with open(s_pers.session_path, "r", encoding="utf-8") as f:
                txt_persist = f.read()
            checks["save:persist_no_plaintext_cookie"] = (
                FAKE_TOKEN not in txt_persist and not ACW_RE.search(txt_persist))
            parsed_persist = json.loads(txt_persist)
            entry = ((parsed_persist.get("cookies") or {})
                     .get("edith.xiaohongshu.com", {}).get("acw_tc", {}))
            checks["save:persist_ciphertext_entry_shape"] = (
                isinstance(entry, dict) and "v" in entry and "value" not in entry
                and set(entry) <= {"v", "expires", "path", "secure", "httponly", "updated_at"})
            jar_rt = CookieStore(policy="persist")
            loaded_n = jar_rt.load_view({"cookies": parsed_persist.get("cookies") or {}})
            checks["save:persist_roundtrip_decrypts"] = (
                loaded_n == 1
                and jar_rt.cookie_header("edith.xiaohongshu.com") == f"acw_tc={FAKE_TOKEN}")

        # (d3) 无 XHS_COOKIE_KEY 时 persist 自动降级 session 并 on_warn
        warn_msgs: list[str] = []
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("XHS_COOKIE_KEY", None)
            jar_nokey = CookieStore(policy="persist", on_warn=warn_msgs.append)
        checks["save:persist_no_key_downgrades"] = (
            jar_nokey.policy == "session" and jar_nokey.policy_requested == "persist")
        checks["save:persist_no_key_warned"] = (
            any("cookie_persist_disabled_no_key" in m for m in warn_msgs), str(warn_msgs))
        checks["save:persist_no_key_persist_view_empty"] = (jar_nokey.persist_view() == {})

    # =====================================================================
    # Virtual activate CLI (--gp-preset + activate subcommand) & Password login e2e
    # =====================================================================
    import xhs_pure_virtual_activate as PVA
    import xhs_login as XL

    with tempfile.TemporaryDirectory(prefix="verify_cli_act_") as td_act:
        pva_calls: list[dict] = []

        def _fake_rva(**kwargs):
            pva_calls.append(dict(kwargs))
            ch = str(kwargs.get("activate_channel") or "")
            return ({
                "ok": True, "seed": "seed_gp_cli",
                "device_id": "22222222-3333-3444-9555-666677778888",
                "gid": "7f45" + "ab" * 26, "model_preset": "pixel5_android14",
                "device_label": "Pixel 5", "device_model": "Pixel 5",
                "fingerprint_mode": "diverse", "profile_uploaded": True,
                "territory_str": "FAKE_TER", "activate_channel": ch,
                "steps": [{"label": "activate", "http": 200}],
            }, {
                "sid": "1798991111111111111111", "user_id": "680000000000000000000002",
                "device_id": "22222222-3333-3444-9555-666677778888",
                "gid": "7f45" + "ab" * 26, "cluster": "intl",
                "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
                "env_region": "overseas", "channel": "GooglePlay", "origin_channel": "GooglePlay",
                "overseas_channel": "1", "tz": "America/New_York", "lang": "en",
                "dlang": "en", "mlanguage": "en_us",
                "build": kwargs.get("build_code") or "9570903",
                "cpu_abi": kwargs.get("cpu_abi") or "arm64-v8a",
                "k64": "ab" * 64, "main_hmac": "cd" * 64,
            })

        _pva_out = os.path.join(td_act, "gp_guest_cli.json")
        _pva_buf = io.StringIO()
        with mock.patch.object(PVA, "run_virtual_activate", side_effect=_fake_rva), \
             contextlib.redirect_stdout(_pva_buf):
            rc_pva = PVA.main(["--gp-preset", "--session-out", _pva_out])
        _pva_kw = pva_calls[0] if pva_calls else {}
        checks["w9:pva_cli_gp_preset_flags"] = bool(
            rc_pva == 0 and bool(pva_calls)
            and _pva_kw.get("env_mode") == "overseas"
            and _pva_kw.get("host_cluster") == "intl"
            and _pva_kw.get("build_code") == "9570903"
            and _pva_kw.get("cpu_abi") == "arm64-v8a"
            and _pva_kw.get("cold_ctry_source") == "sg_ae"
            and _pva_kw.get("include_s2") is False
            and _pva_kw.get("omit_business_params") is True
            and _pva_kw.get("cookie_policy") == "none"
            and os.path.exists(_pva_out))

        # activate subcommand + explicit override
        pva_calls.clear()
        _act_rep = os.path.join(td_act, "act_report.json")
        _act_sess = os.path.join(td_act, "act_session.json")
        _act_buf = io.StringIO()
        with mock.patch.object(PVA, "run_virtual_activate", side_effect=_fake_rva), \
             contextlib.redirect_stdout(_act_buf):
            rc_act = CLI.main([
                "activate", "--gp-preset", "--activate-channel", "GooglePlay",
                "--out", _act_rep, "--session-out", _act_sess,
            ])
        _ak = pva_calls[0] if pva_calls else {}
        checks["w10:activate_subcommand_gp_preset_and_channel"] = bool(
            rc_act == 0 and bool(pva_calls)
            and _ak.get("env_mode") == "overseas"
            and _ak.get("host_cluster") == "intl"
            and _ak.get("build_code") == "9570903"
            and _ak.get("cpu_abi") == "arm64-v8a"
            and _ak.get("cold_ctry_source") == "sg_ae"
            and _ak.get("include_s2") is False
            and _ak.get("omit_business_params") is True
            and _ak.get("cookie_policy") == "none"
            and _ak.get("activate_channel") == "GooglePlay"
            and os.path.exists(_act_rep) and os.path.exists(_act_sess))

        pva_calls.clear()
        _act_buf2 = io.StringIO()
        with mock.patch.object(PVA, "run_virtual_activate", side_effect=_fake_rva), \
             contextlib.redirect_stdout(_act_buf2):
            rc_act_ov = CLI.main([
                "activate", "--gp-preset", "--env", "cn", "--cluster", "cn",
                "--build-code", "9570904", "--cpu-abi", "x86_64",
                "--cold-ctry-source", "cn", "--include-s2", "on",
                "--cookie-policy", "persist", "--activate-channel", "YingYongBao",
                "--no-profile-upload",
            ])
        _ak2 = pva_calls[0] if pva_calls else {}
        checks["w10:activate_subcommand_explicit_override"] = bool(
            rc_act_ov == 0
            and _ak2.get("env_mode") == "cn"
            and _ak2.get("host_cluster") == "cn"
            and _ak2.get("build_code") == "9570904"
            and _ak2.get("cpu_abi") == "x86_64"
            and _ak2.get("cold_ctry_source") == "cn"
            and _ak2.get("include_s2") is True
            and _ak2.get("cookie_policy") == "persist"
            and _ak2.get("activate_channel") == "YingYongBao"
            and _ak2.get("upload_profile") is False)

        # Password login offline e2e via CLI `login`
        _pwd_calls: list[tuple] = []
        _pwd_out = os.path.join(td_act, "pwd_logged.json")

        def _fake_pwd_post(url, data=None, headers=None, **kw):
            _pwd_calls.append(("POST", str(url), dict(headers or {}), data))
            return _FakeResp(200, {}, {
                "code": 0, "success": True, "msg": "",
                "data": {
                    "session": "1798994444444444444444",
                    "userid": "680000000000000000000019",
                    "nickname": "PwdUser",
                    "user_extra_info": {"id_token": "idt_pwd_1"},
                    "device_password": "dp_pwd_1",
                    "ssk": "SYNTH_SSK_B64",
                    "account_geographic_zone": "CN",
                    "account_holder_country": "CN",
                },
            })

        _pwd_buf = io.StringIO()
        with mock.patch.object(requests, "post", side_effect=_fake_pwd_post), \
             mock.patch.object(XL, "decrypt_ssk", return_value=b"P" * 32), \
             contextlib.redirect_stdout(_pwd_buf):
            rc_pwd = CLI.main([
                "login", "--phone", "13800138000", "--zone", "86", "--password", "demo_pass_123",
                "--bootstrap-session", _pva_out, "--out", _pwd_out,
            ])
        _pwd_saved = json.loads(open(_pwd_out, encoding="utf-8").read()) if os.path.exists(_pwd_out) else {}
        checks["login:password_cli_e2e"] = bool(
            rc_pwd == 0 and len(_pwd_calls) == 1
            and "/api/sns/v4/user/login/password" in _pwd_calls[0][1]
            and _pwd_saved.get("sid") == "1798994444444444444444"
            and _pwd_saved.get("cluster") == "cn"
            and _pwd_saved.get("device_password") == "dp_pwd_1"
            and _pwd_saved.get("fingerprint_mode") == "diverse")

    ok = all(checks.values())
    print(json.dumps({"ok": ok, "checks": checks, "notes": notes, "s1_counters": [c1, c2]},
                     ensure_ascii=False, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
