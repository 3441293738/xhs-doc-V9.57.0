#!/usr/bin/env python3
"""Offline verification suite for app-web (Pure-Protocol Zero-Device Web Console).

Runs completely offline (no ADB, no Frida, no Unicorn, no live network calls):
  * Verifies zero ADB/Frida/device/Unicorn imports after loading app-web/server.py
  * Verifies zero /api/adb/* or /api/device/* routes exist and sign_mode="device" is rejected (400)
  * Tests Flask routes via test_client(): /, /api/overview, /api/xhs/presets, /api/xhs/catalog,
    /api/sessions/importable, /api/sessions/import (+ path traversal guard), /api/xhs/call dry-run
  * Verifies pure mode signing produces all 5 x-mini-* headers (mode0 s1, incrementing counter),
    K64 main shield, intl cluster host rewriting (rec.xiaohongshu.com -> rec.rnote.com),
    auth-route non-rewriting, offline_only pure shield, and xy-tt / --skip-tt handling
  * Tests mocked /api/virtual/activate, /api/login/password, /api/sessions/<name>/relogin,
    /api/sessions/<name>/tt (normal + CN empty_ts), /api/sessions/<name>/check
    (guest + account + legacy cluster self-heal), and verifies removed SMS/register routes return 404
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from xhs_k64_chain import derive_k64

ROOT = Path(__file__).resolve().parent.parent
APP_SERVER_PATH = ROOT / "app-web" / "server.py"
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

TEST_SSK = bytes(range(32))
TEST_SRV_PRIV = X25519PrivateKey.generate()
TEST_SRV_PUB = TEST_SRV_PRIV.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _wrap_ssk(client_pub_b64: str, ssk: bytes = TEST_SSK) -> str:
    """Mock server side: X25519(server_priv, client_pub) + AES-256-GCM encrypt 32B SSK."""
    client_pub = X25519PublicKey.from_public_bytes(base64.b64decode(client_pub_b64))
    shared = TEST_SRV_PRIV.exchange(client_pub)
    nonce = bytes(range(12))
    wire = nonce + AESGCM(shared).encrypt(nonce, ssk, None)
    return base64.b64encode(wire).decode("ascii")


def _form_of(body_bytes) -> dict:
    body = body_bytes.decode("utf-8") if isinstance(body_bytes, (bytes, bytearray)) else str(body_bytes or "")
    return {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}


def _load_server_module():
    spec = importlib.util.spec_from_file_location("xhs_app_web_server", str(APP_SERVER_PATH))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _repo_file_snapshot(path) -> tuple:
    """(exists, mtime_ns, size) 快照：断言测试前后仓库默认状态文件完全未变。"""
    try:
        st = os.stat(str(path))
        return (True, int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (False, 0, 0)


def main() -> int:
    srv = _load_server_module()
    prod_cache_db_path = ROOT / "dynamic" / "console_cache.db"
    _prod_cache_snapshot_before = _repo_file_snapshot(prod_cache_db_path)
    _ORIG_DECRYPT_SSK = srv.xlogin.decrypt_ssk
    _early_tmp = tempfile.TemporaryDirectory()
    _ORIG_CFG_KEYS = ("CACHE_DB_PATH", "PROXIES_FILE_PATH")
    _ORIG_CFG = {k: srv.app.config.get(k) for k in _ORIG_CFG_KEYS}
    # W1-C: isolate the SQLite response cache and local proxy pool for the whole run
    # so dynamic/console_cache.db and dynamic/proxies.json are never touched.
    srv.app.config["CACHE_DB_PATH"] = os.path.join(_early_tmp.name, "console_cache.db")
    srv.app.config["PROXIES_FILE_PATH"] = os.path.join(_early_tmp.name, "proxies.json")

    def _decrypt_with_test_server(priv, enc, server_pub=None, *a, **k):
        if server_pub is None:
            return _ORIG_DECRYPT_SSK(priv, enc, TEST_SRV_PUB, *a, **k)
        return _ORIG_DECRYPT_SSK(priv, enc, server_pub, *a, **k)

    checks: list[tuple[str, bool]] = []

    def chk(name: str, cond: bool, detail: str = "") -> None:
        checks.append((name, bool(cond)))
        if not cond:
            raise AssertionError(f"CHECK FAILED: {name}" + (f" ({detail})" if detail else ""))

    # 1. Zero Unicorn, Frida, ADB, or device modules imported
    for forbidden in (
        "unicorn", "dynamic.tiny_emu", "frida",
        "xhs_device_adapter", "xhs_device_common", "xhs_login_device",
    ):
        chk(f"no_import_{forbidden}", forbidden not in sys.modules)

    # 1b. Zero /api/adb/* or /api/device/* routes registered
    routes = {r.rule for r in srv.app.url_map.iter_rules()}
    chk("no_adb_routes", not any(r.startswith("/api/adb") for r in routes))
    chk("no_device_routes", not any(r.startswith("/api/device") for r in routes))
    chk("has_password_login_route", "/api/login/password" in routes)
    for removed_rule in (
        "/api/login/sms/send", "/api/login/sms/check", "/api/login/sms/submit",
        "/api/register/sms", "/api/sessions/<name>/onboarding",
        "/api/sms/verify_meta", "/api/sms/risk/status", "/api/sms/risk/reset",
        "/api/sms/matrix", "/api/sms/challenge", "/api/sms/challenge/reset",
        "/api/risk/summary",
    ):
        chk(f"removed_route_absent_{removed_rule}", removed_rule not in routes)
    chk("no_xhs_sms_risk_module", "xhs_sms_risk" not in sys.modules)

    client = srv.app.test_client()
    for method, removed_url in (
        ("POST", "/api/login/sms/send"),
        ("POST", "/api/login/sms/check"),
        ("POST", "/api/login/sms/submit"),
        ("POST", "/api/register/sms"),
        ("GET", "/api/sms/verify_meta"),
        ("GET", "/api/sms/risk/status"),
        ("GET", "/api/risk/summary"),
    ):
        resp_rm = client.post(removed_url, json={}) if method == "POST" else client.get(removed_url)
        chk(f"removed_route_404_{removed_url}", resp_rm.status_code == 404, f"status={resp_rm.status_code}")
    temp_sessions: list[str] = []

    try:
        # 2. Index HTML & overview & presets & catalog
        r = client.get("/")
        chk("index_200", r.status_code == 200)
        html = r.get_data(as_text=True)
        for token in (
            "btnVirtualActivate", "btnOpenImportSession", "apiSkipTt",
            "apiAutoCluster", "apiImpersonate", 'value="pure"', "importSessionModal",
            "loginEnvMode", "loginZone", "loginPhone", "loginPassword", "btnPwdLogin",
            "virtualEnvBadge", "virtualModelPreset", "virtualAndroidVersion",
            "apiSchemaCard", "apiSchemaBody", "apiSchemaContent", "apiSchemaBadge", "btnToggleSchema",
        ):
            chk(f"html_has_{token}", token in html)
        for absent in (
            "tab-devices", "btnAdbConnect", "globalProfileSelect", "profileModal",
            "btnAccRead", 'value="device"',
            "loginPanelSms", "btnSmsSend", "smsAutoRegister", "btnSmsRegisterNow",
            "btnRegisterNewTmp", "sessionOnboardingModal", "smsGuardDrawer", "smsProtocolDrawer",
        ):
            chk(f"html_absent_{absent}", absent not in html)

        r = client.get("/api/overview")
        ov = r.get_json()
        chk("overview_pure_only", (
            r.status_code == 200
            and ov.get("ok") is True
            and ov.get("mode") == "pure_protocol"
            and ov.get("pure_ready") is True
            and "devices" not in ov
            and "profiles" not in ov
            and "adb_key" not in ov
        ), str(ov.keys()))

        r = client.get("/api/xhs/presets")
        pr = r.get_json()
        chk("presets_pure", r.status_code == 200 and all(p.get("sign_mode") == "pure" for p in pr.get("presets", [])))

        r = client.get("/api/sessions/importable")
        imp_list = r.get_json()
        chk("importable_ok", r.status_code == 200 and imp_list.get("ok") is True and isinstance(imp_list.get("files"), list))

        # 2b. Device sign modes cleanly rejected with HTTP 400
        for bad_mode in ("device", "device_offline_shield"):
            rb = client.post("/api/xhs/call", json={
                "method": "GET",
                "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
                "sign_mode": bad_mode,
                "dry_run": True,
            })
            chk(f"reject_{bad_mode}_400", rb.status_code == 400 and rb.get_json().get("ok") is False)

        # 2c. APK endpoint catalog DTO/Map badges + /api/xhs/schema on-demand lookup
        r_cat = client.get("/api/xhs/catalog?has_schema=1&limit=5")
        cat = r_cat.get_json()
        cat_items = (cat or {}).get("items") or []
        chk("catalog_has_schema_items", (
            r_cat.status_code == 200 and cat.get("ok") is True and len(cat_items) > 0
            and any(it.get("has_dto_schema") or it.get("map_keys") for it in cat_items)
        ), f"items={len(cat_items)}")
        probe_it = next((it for it in cat_items if it.get("has_dto_schema")), cat_items[0])
        r_sch = client.get(
            "/api/xhs/schema?method=" + urllib.parse.quote(probe_it["method"], safe="")
            + "&path=" + urllib.parse.quote(probe_it["path"], safe="")
        )
        sch = r_sch.get_json()
        req_dtos = (sch or {}).get("request_dtos")
        resp_dto = ((sch or {}).get("response") or {}).get("dto")
        chk("schema_endpoint_ok", (
            r_sch.status_code == 200 and sch.get("ok") is True and sch.get("kind") == "endpoint"
            and isinstance(req_dtos, list)
            and (bool(((sch.get("response") or {}).get("dto_class")))
                 or any(x.get("dto_class") for x in req_dtos))
            and (resp_dto is None or isinstance(resp_dto.get("fields"), list))
        ), f"probe={probe_it['method']} {probe_it['path']}")
        r_sch_404 = client.get("/api/xhs/schema?method=GET&path=/api/__no_such_endpoint__/verify")
        chk("schema_missing_404", r_sch_404.status_code == 404 and r_sch_404.get_json().get("ok") is False)
        r_sum = client.get("/api/xhs/schema/summary")
        summ = r_sum.get_json()
        chk("schema_summary_ok", (
            r_sum.status_code == 200 and summ.get("ok") is True
            and (summ.get("summary") or {}).get("endpoint_total") == 3353
        ), str((summ or {}).get("ok")))
        r_map_cat = client.get("/api/xhs/catalog?has_map=1&limit=5").get_json()
        map_item = next((it for it in ((r_map_cat or {}).get("items") or []) if it.get("map_keys")), None)
        chk("catalog_has_map_items", map_item is not None)
        if map_item:
            r_sch_map = client.get(
                "/api/xhs/schema?method=" + urllib.parse.quote(map_item["method"], safe="")
                + "&path=" + urllib.parse.quote(map_item["path"], safe="")
            ).get_json()
            chk("schema_map_keys_nonempty", (
                r_sch_map.get("ok") is True and len(r_sch_map.get("map_keys") or []) > 0
                and len(r_sch_map.get("map_params") or []) > 0
            ), f"keys={len(r_sch_map.get('map_keys') or [])}")
        app_js_src = (ROOT / "app-web" / "static" / "app.js").read_text(encoding="utf-8")
        chk("appjs_schema_wiring", (
            "/api/xhs/schema" in app_js_src and "_loadEndpointSchema" in app_js_src
            and "has_dto_schema" in app_js_src and "Map(" in app_js_src
            and "renderSchemaFields" in app_js_src and "renderSchemaMaps" in app_js_src
        ))

        # 3. Pure dry-run signing (guest) + counter increment + offline_only pure shield
        payload_dry = {
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "pure",
            "dry_run": True,
        }
        d1 = client.post("/api/xhs/call", json=payload_dry).get_json()
        d2 = client.post("/api/xhs/call", json=payload_dry).get_json()
        chk("pure_dry_ok", d1.get("ok") is True and d2.get("ok") is True)
        hdrs1 = d1["request_headers"]
        hdrs2 = d2["request_headers"]
        for k in ("x-mini-gid", "x-mini-mua", "x-mini-s1", "x-mini-s2", "x-mini-sig", "shield", "xy-platform-info", "xy-common-params"):
            chk(f"pure_hdr_{k}", bool(hdrs1.get(k)))
        s1_raw1 = base64.b64decode(hdrs1["x-mini-s1"])
        s1_raw2 = base64.b64decode(hdrs2["x-mini-s1"])
        ctr1 = int.from_bytes(s1_raw1[1:5], "little")
        ctr2 = int.from_bytes(s1_raw2[1:5], "little")
        chk("pure_s1_mode0", len(s1_raw1) == 62 and s1_raw1[0] == 0 and s1_raw2[0] == 0)
        chk("pure_s1_counter_inc", ctr2 == ctr1 + 1, f"{ctr1}->{ctr2}")

        d_off = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "offline_only",
            "dry_run": True,
        }).get_json()
        chk("offline_only_dry_ok", d_off.get("ok") is True and bool(d_off["request_headers"].get("shield")))

        # 4. Path traversal guard on /api/sessions/import
        r_bad = client.post("/api/sessions/import", json={"file": "../server.py"})
        chk("import_traversal_blocked", r_bad.status_code == 400 and r_bad.get_json().get("ok") is False)

        # 5. Import synthetic intl virtual session & test cluster host rewrite + K64 + xy-tt / skip-tt
        t_name = f"verify_intl_{int(time.time())}"
        temp_sessions.append(t_name)
        fake_k64_hex = "ab" * 64
        future_exp = int(time.time()) + 86400
        syn_sess = {
            "sid": "1798000000000000000001",
            "id_token": "tok_test_1234567890",
            "ssk_b64": base64.b64encode(b"\x11" * 32).decode("ascii"),
            "user_id": "680000000000000000000001",
            "nickname": "verify_intl_user",
            "device_id": "11111111-2222-3333-4444-555555555555",
            "gid": "7f450000111122223333444455556666777788889999aaaabbbbcccc",
            "device_seed": "verify-web-console-seed",
            "device_now_ms": 1798300000000,
            "did": "99887766554433221100aabbccddeeff",
            "k64": fake_k64_hex,
            "cluster": "intl",
            "data_ctry": "AE",
            "holder_ctry": "US",
            "active_ctry": "",
            "device_password": "dp_old_value",
            "xy_tt": f"1,test_tt_token,{future_exp}",
            "xy_tt_expire": future_exp,
        }
        r_imp = client.post("/api/sessions/import", json={"raw_json": syn_sess, "name": t_name})
        j_imp = r_imp.get_json()
        chk("import_raw_ok", r_imp.status_code == 200 and j_imp.get("ok") is True and j_imp.get("cluster") == "intl" and j_imp.get("is_virtual") is True)

        r_intl = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://rec.xiaohongshu.com/api/sns/v6/homefeed?num=10&start=0&oid=homefeed_recommend",
            "sign_mode": "pure",
            "session_name": t_name,
            "skip_tt": False,
            "auto_cluster_host": True,
            "dry_run": True,
        }).get_json()
        chk("intl_call_ok", r_intl.get("ok") is True, str(r_intl))
        chk("intl_host_rewritten", r_intl["url"].startswith("https://rec.rnote.com/api/sns/v6/homefeed"))
        chk("intl_oracle_meta", r_intl["oracle"]["host_rewritten"] is True and r_intl["oracle"]["cluster"] == "intl")
        chk("intl_k64_main_shield", r_intl["oracle"]["shield_source"] == "pure/k64/main")
        chk("intl_cached_tt_attached", r_intl["request_headers"].get("xy-tt") == syn_sess["xy_tt"])
        cp = r_intl["request_headers"]["xy-common-params"]
        chk("intl_common_params_ctry", "data_ctry=AE" in cp and "holder_ctry=US" in cp and "active_ctry=&" in cp)
        chk("intl_virtual_did_passthrough", "did=99887766554433221100aabbccddeeff" in cp)

        r_skip = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://rec.xiaohongshu.com/api/sns/v6/homefeed?num=10&start=0",
            "sign_mode": "pure",
            "session_name": t_name,
            "skip_tt": True,
            "dry_run": True,
        }).get_json()
        chk("skip_tt_omitted", "xy-tt" not in r_skip["request_headers"] and r_skip["oracle"]["tt_note"] == "skipped")

        # W1-B §2.6 B / §6.8: auth paths now follow the session cluster by default
        # (APK EdithInterceptor-faithful): intl sessions rewrite edith.xiaohongshu.com ->
        # edith.rnote.com.  ``auth_paths_rewrite=False`` keeps the legacy behavior.
        r_auth = client.post("/api/xhs/call", json={
            "method": "POST",
            "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
            "body": "phone=1&zone=86",
            "content_type": "application/x-www-form-urlencoded",
            "sign_mode": "pure",
            "session_name": t_name,
            "auto_cluster_host": True,
            "dry_run": True,
        }).get_json()
        chk("auth_route_rewrites_edith_rnote_default", (
            r_auth.get("ok") is True
            and r_auth["url"] == "https://edith.rnote.com/api/sns/v4/user/login/password"
            and r_auth["oracle"]["host_rewritten"] is True
            and r_auth["oracle"]["host_rewrite_reason"] == "auth_path_cluster_rewrote"
        ), str({"url": r_auth.get("url"), "oracle": {
            k: (r_auth.get("oracle") or {}).get(k)
            for k in ("host_rewritten", "host_rewrite_reason")}}))
        r_auth_true = client.post("/api/xhs/call", json={
            "method": "POST",
            "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
            "body": "phone=1&zone=86",
            "content_type": "application/x-www-form-urlencoded",
            "sign_mode": "pure",
            "session_name": t_name,
            "auto_cluster_host": True,
            "auth_paths_rewrite": True,
            "dry_run": True,
        }).get_json()
        chk("auth_route_rewrites_edith_rnote_explicit_true", (
            r_auth_true.get("ok") is True
            and r_auth_true["url"] == "https://edith.rnote.com/api/sns/v4/user/login/password"
            and r_auth_true["oracle"]["host_rewritten"] is True
            and r_auth_true["oracle"]["host_rewrite_reason"] == "auth_path_cluster_rewrote"
        ), str({"url": r_auth_true.get("url"), "oracle": {
            k: (r_auth_true.get("oracle") or {}).get(k)
            for k in ("host_rewritten", "host_rewrite_reason")}}))
        r_auth_keep = client.post("/api/xhs/call", json={
            "method": "POST",
            "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
            "body": "phone=1&zone=86",
            "content_type": "application/x-www-form-urlencoded",
            "sign_mode": "pure",
            "session_name": t_name,
            "auto_cluster_host": True,
            "auth_paths_rewrite": False,
            "dry_run": True,
        }).get_json()
        chk("auth_route_keeps_edith", (
            r_auth_keep.get("ok") is True
            and r_auth_keep["url"] == "https://edith.xiaohongshu.com/api/sns/v4/user/login/password"
            and r_auth_keep["oracle"]["host_rewritten"] is False
            and r_auth_keep["oracle"]["host_rewrite_reason"] == "auth_skipped"
        ), str({"url": r_auth_keep.get("url"), "oracle": {
            k: (r_auth_keep.get("oracle") or {}).get(k)
            for k in ("host_rewritten", "host_rewrite_reason")}}))

        # 6. Mocked /api/virtual/activate -> saves virtual guest session
        v_name = f"verify_vguest_{int(time.time())}"
        temp_sessions.append(v_name)
        fake_hmac = base64.b64encode(bytes(range(96))).decode("ascii")
        fake_report = {
            "ok": True,
            "seed": "mock-seed-1",
            "device_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "gid": "7f45aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "territory_str": fake_hmac,
            "steps": [{"label": "territory_probe", "http": 406}, {"label": "activate", "http": 200}],
        }
        fake_guest = {
            "sid": "1798999999000000000001",
            "id_token": "",
            "user_id": "680000000000000000000002",
            "ssk_b64": "",
            "source": "pure_pc_virtual_activate",
            "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN",
            "device_id": fake_report["device_id"], "device_seed": "mock-seed-1",
            "gid": fake_report["gid"], "device_now_ms": 1798300000000,
            "k64": fake_k64_hex,
        }
        with mock.patch.object(srv.xva, "run_virtual_activate", return_value=(fake_report, fake_guest)):
            rv = client.post("/api/virtual/activate", json={"seed": "mock-seed-1", "save_session": v_name}).get_json()
        chk("virtual_activate_route_ok", rv.get("ok") is True and rv.get("saved_session") == v_name and rv.get("territory_acquired") is True)
        chk("virtual_steps_list_ordered", [s["label"] for s in rv.get("steps_list", [])] == ["territory_probe", "activate"])
        loaded_vg = srv._load_saved_session(v_name)
        chk("virtual_guest_saved", bool(loaded_vg and loaded_vg.get("sid") == fake_guest["sid"] and loaded_vg.get("device_seed") == "mock-seed-1"))

        # 6b. Env profile inference from proxy / zone (pure offline)
        ep_px = srv.xclient.resolve_env_profile("auto", zone="", proxy_url="socks5h://demo-user-US-2700:pass@proxy.example.com:1080")
        chk("proxy_us_env_inferred", ep_px["is_overseas"] is True and ep_px["holder_ctry"] == "US" and ep_px["reason"] == "proxy=US")
        ep_jp = srv.xclient.resolve_env_profile("auto", zone="+81")
        chk("zone_jp_env_inferred", ep_jp["is_overseas"] is True and ep_jp["holder_ctry"] == "JP" and ep_jp["tz"] == "Asia/Tokyo")

        # --- POST /api/session/preload: default off / dry_run / enabled ---
        class _GuardPreloadTransport:
            def __init__(self):
                self.request_calls = []

            def request(self, *args, **kwargs):
                self.request_calls.append({"args": args, "kwargs": kwargs})
                raise AssertionError("preload transport must not be called")

            def stats(self):
                return {"backend": "guard", "requests": 0,
                        "connections_reused": 0, "session_reused": False}

        guard_tr = _GuardPreloadTransport()
        with mock.patch.object(srv, "_get_pooled_transport", return_value=guard_tr), \
                mock.patch.object(srv, "_http_send_request",
                                  side_effect=AssertionError("preload must not send")):
            r_pl_def = client.post("/api/session/preload", json={}).get_json() or {}
            r_pl_dry = client.post(
                "/api/session/preload", json={"enabled": True, "dry_run": True}).get_json() or {}
        chk("session_preload_default_disabled", (
            r_pl_def.get("ok") is True and r_pl_def.get("enabled") is False
            and r_pl_def.get("dry_run") is True
            and len(r_pl_def.get("results") or []) == 1
            and all(x.get("skipped") is True and x.get("reason") == "disabled"
                    for x in (r_pl_def.get("results") or []))
            and guard_tr.request_calls == []
            and r_pl_def.get("signer") is None
        ), str(r_pl_def)[:300])
        chk("session_preload_enabled_dry_run", (
            r_pl_dry.get("ok") is True and r_pl_dry.get("enabled") is True
            and r_pl_dry.get("dry_run") is True
            and len(r_pl_dry.get("results") or []) == 1
            and all(x.get("skipped") is True and x.get("reason") == "dry_run"
                    for x in (r_pl_dry.get("results") or []))
            and guard_tr.request_calls == []
        ), str(r_pl_dry)[:300])

        import xhs_transport as _xtransport

        preload_calls: list[dict] = []
        _preload_secret = "SYNTH_SECRET_PRELOAD_99887766"
        _preload_hdrs = {"set-cookie": f"acw_tc={_preload_secret}; Path=/; HttpOnly"}

        class _MockPreloadTransport:
            def request(self, method, url, headers=None, body=None, timeout=None):
                preload_calls.append({"method": method, "url": url,
                                      "headers": headers or {}, "timeout": timeout})
                return _xtransport.TransportResponse(
                    status=200,
                    text=json.dumps({"code": 0, "success": True, "data": {}}),
                    headers=dict(_preload_hdrs),
                    redacted_headers=srv.netu.redact_response_headers(dict(_preload_hdrs)),
                    elapsed_ms=7,
                    backend="requests",
                    url=url,
                )

            def stats(self):
                return {"backend": "requests", "requests": 1,
                        "connections_reused": 0, "session_reused": True}

        mock_tr = _MockPreloadTransport()
        with mock.patch.object(srv, "_get_pooled_transport", return_value=mock_tr):
            r_pl_send = client.post("/api/session/preload", json={
                "enabled": True, "dry_run": False, "session_name": t_name,
            })
        j_pl_send = r_pl_send.get_json() or {}
        _pl_send_raw = json.dumps(j_pl_send, ensure_ascii=False)
        _pl_res0 = (j_pl_send.get("results") or [{}])[0]
        chk("session_preload_intl_edith_rnote", (
            r_pl_send.status_code == 200 and j_pl_send.get("ok") is True
            and j_pl_send.get("cluster") == "intl"
            and j_pl_send.get("signer") == "pure"
            and len(preload_calls) == 1
            and preload_calls[0]["url"].startswith("https://edith.rnote.com/")
            and _pl_res0.get("skipped") is False
            and _pl_res0.get("status") == 200
            and str(_pl_res0.get("url") or "").startswith("https://edith.rnote.com/")
        ), str(preload_calls)[:300])
        _pl_rh = _pl_res0.get("response_headers") or {}
        _pl_rh_raw = json.dumps(_pl_rh, ensure_ascii=False)
        chk("session_preload_set_cookie_redacted", (
            _preload_secret not in _pl_send_raw
            and bool(_pl_rh.get("set-cookie") or _pl_rh.get("set_cookie_summary"))
            and "acw_tc" in _pl_rh_raw
            and ("redacted" in _pl_rh_raw or "sha256_8" in _pl_rh_raw)
        ), _pl_send_raw[:400])

        # --- Set-Cookie redaction on /api/xhs/call + cookie_policy off/session ---
        _hdr_secret = "SYNTH_SECRET_HDR_11223344"
        _hdr_payload = {
            "set-cookie": f"acw_tc={_hdr_secret}; Path=/; HttpOnly",
            "request-id": "req-verify-redact-1",
            "cat-msg-id": "cat-verify-redact-1",
        }

        def _fake_hdr_call(**kw):
            return 200, json.dumps({"code": 0, "success": True, "data": {}}), dict(_hdr_payload)

        with mock.patch.object(srv, "_http_send_request", side_effect=_fake_hdr_call):
            r_hdr_sess = client.post("/api/xhs/call", json={
                "method": "GET",
                "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
                "sign_mode": "pure", "guest_mode": True, "dry_run": False,
                "cookie_policy": "session",
            })
            r_hdr_off = client.post("/api/xhs/call", json={
                "method": "GET",
                "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
                "sign_mode": "pure", "guest_mode": True, "dry_run": False,
                "cookie_policy": "off",
            })
        j_hdr_sess = r_hdr_sess.get_json() or {}
        j_hdr_off = r_hdr_off.get_json() or {}
        _rh_sess = j_hdr_sess.get("response_headers") or {}
        _rh_raw = json.dumps(_rh_sess, ensure_ascii=False)
        chk("response_headers_set_cookie_summary_present", (
            r_hdr_sess.status_code == 200 and j_hdr_sess.get("ok") is True
            and bool(_rh_sess.get("set_cookie_summary") or _rh_sess.get("set-cookie"))
            and "acw_tc" in _rh_raw
            and ("redacted" in _rh_raw or "sha256_8" in _rh_raw)
        ), _rh_raw[:300])
        chk("response_headers_no_cookie_value_leak", (
            _hdr_secret not in _rh_raw
            and _hdr_secret not in json.dumps(j_hdr_sess, ensure_ascii=False)
            and "acw_tc=" not in _rh_raw
            and "acw_tc=" not in json.dumps(j_hdr_off, ensure_ascii=False)
        ), _rh_raw[:300])
        _cs_session = j_hdr_sess.get("cookie_summary") or {}
        _cs_acw = ((_cs_session.get("edith.xiaohongshu.com") or {}).get("acw_tc") or {})
        chk("response_cookie_summary_redacted_session", (
            _cs_acw.get("present") is True
            and _cs_acw.get("len") == len(_hdr_secret)
            and len(_cs_acw.get("sha256_8") or "") == 8
            and _hdr_secret not in json.dumps(j_hdr_sess, ensure_ascii=False)
        ), json.dumps(_cs_session, ensure_ascii=False)[:300])
        chk("response_cookie_policy_off_no_ingest", (
            j_hdr_off.get("ok") is True
            and (j_hdr_off.get("cookie_summary") or {}) == {}
        ), json.dumps(j_hdr_off.get("cookie_summary"))[:200])

        # --- _log cookie-literal redaction + /api/logs output ---
        _LOG_ACW_TOKEN = "SYNTHSECRETLOG55667788"
        srv._log("verify", f"verify-log acw_tc={_LOG_ACW_TOKEN} tail",
                 f"detail acw_tc={_LOG_ACW_TOKEN} tail")
        srv._log("verify", "verify-log-boundary acw_tc=SYNTH_SECRET_LOG_55667788 tail",
                 "detail acw_tc=SYNTH_SECRET_LOG_55667788")
        r_logs = client.get("/api/logs").get_json() or {}
        _verify_logs = [l for l in (r_logs.get("logs") or []) if l.get("kind") == "verify"]
        _verify_logs_raw = json.dumps(_verify_logs, ensure_ascii=False)
        _logs_raw = json.dumps(r_logs, ensure_ascii=False)
        chk("logs_redact_acw_tc_literal", (
            r_logs.get("ok") is True
            and len(_verify_logs) >= 2
            and _LOG_ACW_TOKEN not in _verify_logs_raw
            and _LOG_ACW_TOKEN not in _logs_raw
            and "acw_tc=<redacted>" in _verify_logs_raw
            and re.search(r"acw_tc=[0-9A-Za-z]{8,}", _verify_logs_raw) is None
        ), _verify_logs_raw[:300])
        chk("logs_strip_cookie_literals_contract", (
            srv.netu.strip_cookie_literals("acw_tc=0123456789abcdef") == "acw_tc=<redacted>"
            and srv.netu.strip_cookie_literals("acw_tc=SHORT") == "acw_tc=SHORT"
        ))

        # --- tt_policy matrix on /api/xhs/call auth route (offline) ---
        _tt_fetch_calls: list[dict] = []

        def _tt_fetch_spy(**kw):
            _tt_fetch_calls.append(kw)
            return {"has_token": False, "status": 0}

        with mock.patch.object(srv, "_fetch_tt_pure_internal", side_effect=_tt_fetch_spy):
            r_tt_auto_fresh = client.post("/api/xhs/call", json={
                "method": "POST",
                "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
                "body": "phone=1&zone=86",
                "content_type": "application/x-www-form-urlencoded",
                "sign_mode": "pure", "session_name": t_name,
                "auto_cluster_host": True, "dry_run": True, "tt_policy": "auto",
            }).get_json()
            r_tt_off = client.post("/api/xhs/call", json={
                "method": "POST",
                "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
                "body": "phone=1&zone=86",
                "content_type": "application/x-www-form-urlencoded",
                "sign_mode": "pure", "session_name": t_name,
                "auto_cluster_host": True, "dry_run": True, "tt_policy": "off",
            }).get_json()
            r_tt_skip = client.post("/api/xhs/call", json={
                "method": "POST",
                "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
                "body": "phone=1&zone=86",
                "content_type": "application/x-www-form-urlencoded",
                "sign_mode": "pure", "session_name": t_name,
                "auto_cluster_host": True, "dry_run": True, "skip_tt": True,
            }).get_json()
        chk("tt_policy_auto_attaches_fresh_cached_tt", (
            r_tt_auto_fresh.get("ok") is True
            and r_tt_auto_fresh["request_headers"].get("xy-tt") == syn_sess["xy_tt"]
            and r_tt_auto_fresh["oracle"]["tt_note"] == "cached_fresh"
            and r_tt_auto_fresh["oracle"]["tt_policy"] == "auto"
            and _tt_fetch_calls == []
        ), str(r_tt_auto_fresh.get("oracle", {}).get("tt_note")))
        chk("tt_policy_off_omits_tt", (
            "xy-tt" not in r_tt_off["request_headers"]
            and r_tt_off["oracle"]["tt_note"] == "skipped"
            and r_tt_off["oracle"]["tt_policy"] == "off"
        ), str(r_tt_off.get("oracle", {}).get("tt_note")))
        chk("tt_policy_skip_tt_off_omits_tt", (
            "xy-tt" not in r_tt_skip["request_headers"]
            and r_tt_skip["oracle"]["tt_note"] == "skipped"
            and r_tt_skip["oracle"]["tt_policy"] == "off"
        ), str(r_tt_skip.get("oracle", {}).get("tt_note")))

        no_tt_name = f"verify_nott_{int(time.time())}"
        temp_sessions.append(no_tt_name)
        syn_nott = {k: v for k, v in syn_sess.items() if k not in ("xy_tt", "xy_tt_expire")}
        r_imp_nott = client.post("/api/sessions/import", json={
            "raw_json": syn_nott, "name": no_tt_name})
        chk("import_no_tt_session_ok", (
            r_imp_nott.status_code == 200
            and (r_imp_nott.get_json() or {}).get("ok") is True
        ), str(r_imp_nott.get_json())[:200])
        with mock.patch.object(srv, "_fetch_tt_pure_internal", side_effect=_tt_fetch_spy):
            r_tt_auto_no_tt = client.post("/api/xhs/call", json={
                "method": "POST",
                "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
                "body": "phone=1&zone=86",
                "content_type": "application/x-www-form-urlencoded",
                "sign_mode": "pure", "session_name": no_tt_name,
                "dry_run": True, "tt_policy": "auto",
            }).get_json()
        chk("tt_policy_auto_no_cached_tt_no_fetch", (
            "xy-tt" not in r_tt_auto_no_tt["request_headers"]
            and r_tt_auto_no_tt["oracle"]["tt_note"] == "none"
            and r_tt_auto_no_tt["oracle"]["tt_policy"] == "auto"
            and _tt_fetch_calls == []
        ), str(r_tt_auto_no_tt.get("oracle", {}).get("tt_note")))

        _nott_urls: list[str] = []

        def _fake_nott_http(**kw):
            _nott_urls.append(kw["url"])
            return 200, json.dumps({"code": 0, "success": True, "data": {}}), {}

        with mock.patch.object(srv, "_fetch_tt_pure_internal", side_effect=_tt_fetch_spy), \
                mock.patch.object(srv, "_http_send_request", side_effect=_fake_nott_http):
            r_nott_real = client.post("/api/xhs/call", json={
                "method": "POST",
                "url": "https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
                "body": "phone=1&zone=86",
                "content_type": "application/x-www-form-urlencoded",
                "sign_mode": "pure", "session_name": no_tt_name,
                "dry_run": False, "tt_policy": "auto",
            }).get_json()
        chk("tt_auto_never_calls_sc_tt_endpoint", (
            r_nott_real.get("ok") is True
            and len(_nott_urls) == 1
            and not any("/api/sc/tt" in u for u in _nott_urls)
            and _tt_fetch_calls == []
            and "xy-tt" not in (r_nott_real.get("request_headers") or {})
        ), str(_nott_urls))

        # --- T15: guest_mode with no env_profile -> forced CN + warning ---
        r_guest_cn = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "pure", "guest_mode": True, "dry_run": True,
        }).get_json()
        _gcn_oracle = r_guest_cn.get("oracle") or {}
        _gcn_cp = (r_guest_cn.get("request_headers") or {}).get("xy-common-params") or ""
        chk("guest_forced_cn_region_source_warning", (
            r_guest_cn.get("ok") is True
            and _gcn_oracle.get("region_source") == "forced_cn_guest"
            and "guest_region_forced_cn" in (_gcn_oracle.get("warnings") or [])
            and _gcn_oracle.get("data_ctry") == "CN"
            and _gcn_oracle.get("holder_ctry") == "CN"
            and _gcn_oracle.get("guest_mode") is True
            and _gcn_oracle.get("cluster") == "cn"
            and "data_ctry=CN" in _gcn_cp
            and "holder_ctry=CN" in _gcn_cp
            and "active_ctry=CN" in _gcn_cp
        ), f"{str(_gcn_oracle)[:200]} | cp={_gcn_cp[:200]}")

        # --- W3-WebUI static contract: kept DOM ids + JS wiring ---
        html_w3 = client.get("/").get_data(as_text=True)
        for token in (
            "callTtPolicy", "callCookiePolicy",
            "callAuthPathsRewrite", "sessionPreloadCard", "sessionPreloadSelect",
            "sessionPreloadDryRun", "sessionPreloadEnabled", "btnSessionPreload",
            "sessionPreloadResult",
        ):
            chk(f"html_w3_has_{token}", token in html_w3)
        app_js_w3 = (ROOT / "app-web" / "static" / "app.js").read_text(encoding="utf-8")
        chk("appjs_w3_session_preload_wiring", "/api/session/preload" in app_js_w3)
        chk("appjs_no_sms_routes", "/api/login/sms" not in app_js_w3 and "/api/register/sms" not in app_js_w3 and "/api/sms/" not in app_js_w3)

        # 7. Mocked /api/sessions/<name>/relogin
        rotated = dict(syn_sess)
        rotated["sid"] = "1798000000000000000999"
        rotated["device_password"] = "dp_new_rotated"
        with mock.patch.object(srv.xcli, "_dp_relogin", return_value={"ok": True, "http": 200, "session": rotated, "ssk_decrypted": True}):
            rr = client.post(f"/api/sessions/{t_name}/relogin", json={}).get_json()
        chk("relogin_route_ok", rr.get("ok") is True and rr.get("new_device_password") is True and rr.get("ssk_decrypted") is True)
        after_rl = srv._load_saved_session(t_name)
        chk("relogin_persisted", after_rl["sid"] == "1798000000000000000999" and after_rl["device_password"] == "dp_new_rotated" and "xy_tt" not in after_rl)

        # 8. Mocked /api/sessions/<name>/tt -> both normal token & CN empty_ts envelope
        with mock.patch.object(
            srv, "_http_send_request",
            return_value=(200, json.dumps({"code": 0, "success": True, "data": {"ts": {}, "x": "a", "y": "b", "t": 1}}), {}),
        ):
            rt_empty = client.post(f"/api/sessions/{t_name}/tt", json={}).get_json()
        chk("tt_empty_ts_handled", rt_empty.get("ok") is True and rt_empty.get("empty_ts") is True and rt_empty.get("has_token") is False)

        new_exp = int(time.time()) + 86400
        with mock.patch.object(
            srv, "_http_send_request",
            return_value=(200, json.dumps({"code": 0, "success": True, "data": {"ts": {"xy-tt": f"1,tok_abc,{new_exp}"}}}), {}),
        ):
            rt_ok = client.post(f"/api/sessions/{t_name}/tt", json={}).get_json()
        chk("tt_normal_persisted", rt_ok.get("ok") is True and rt_ok.get("has_token") is True and srv._load_saved_session(t_name).get("xy_tt") == f"1,tok_abc,{new_exp}")

        # 9. Mocked /api/sessions/<name>/check -> guest checks homefeed, account checks user/me (intl -> edith.rnote.com)
        captured_urls: list[str] = []
        def _fake_http(**kw):
            captured_urls.append(kw["url"])
            if "homefeed" in kw["url"]:
                return 200, json.dumps({"code": 0, "success": True, "data": [{"id": "n1"}]}), {}
            return 200, json.dumps({"code": 0, "success": True, "data": {"userid": "u1", "nickname": "nick1"}}), {}

        with mock.patch.object(srv, "_http_send_request", side_effect=_fake_http):
            rc_guest = client.post(f"/api/sessions/{v_name}/check", json={"sign_mode": "pure"}).get_json()
            rc_acct = client.post(f"/api/sessions/{t_name}/check", json={"sign_mode": "pure"}).get_json()
        chk("check_guest_homefeed_ok", rc_guest.get("ok") is True and rc_guest["check"]["valid"] is True and "homefeed" in captured_urls[0])
        chk("check_intl_acct_rnote_ok", rc_acct.get("ok") is True and rc_acct["check"]["valid"] is True and captured_urls[1].startswith("https://edith.rnote.com/api/sns/v3/user/me"))

        # 10. P0 cluster classification & legacy CN session self-heal
        cf_cn = srv.xclient.derive_cluster_fields("CN", "CN", "1")
        chk("cluster_geo_cn_zone1_cn", cf_cn == {
            "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"}, str(cf_cn))
        cf_ae = srv.xclient.derive_cluster_fields("AE", "US", "1")
        chk("cluster_geo_ae_zone1_intl", cf_ae == {
            "cluster": "intl", "data_ctry": "AE", "holder_ctry": "US", "active_ctry": ""}, str(cf_ae))
        cf_missing = srv.xclient.derive_cluster_fields("", "", "1")
        chk("cluster_geo_missing_zone1_fallback_intl",
            cf_missing["cluster"] == "intl" and cf_missing["active_ctry"] == "", str(cf_missing))

        fake_dev = "11111111-2222-3333-4444-555555555555"
        payload_cn = {"data": {
            "session": "1798000000000000000088", "userid": "680000000000000000000003",
            "nickname": "测试账号CN", "account_geographic_zone": "CN",
            "account_holder_country": "CN", "user_extra_info": {"id_token": "tok_cn"},
        }}
        en_cn = srv._enrich_login_session(payload_cn, b"\x00" * 32, zone="1", base_sess=None,
                                          device_id=fake_dev, source="verify", env_profile=None)
        chk("enrich_zone1_geo_cn_is_cn",
            en_cn["cluster"] == "cn" and en_cn["data_ctry"] == "CN"
            and en_cn["holder_ctry"] == "CN" and en_cn["active_ctry"] == "CN", str(en_cn)[:300])

        leg_name = f"verify_legacy_cn_{int(time.time())}"
        temp_sessions.append(leg_name)
        leg_path = srv.SESSIONS_DIR / f"{srv.netu.sanitize_name(leg_name)}.json"
        leg_sess = {
            "sid": "1798000000000000000088",
            "id_token": "tok_legacy_cn_1234567890",
            "ssk_b64": base64.b64encode(b"\x22" * 32).decode("ascii"),
            "user_id": "680000000000000000000003",
            "nickname": "测试账号CN",
            "red_id": "10000000001",
            "device_id": fake_dev,
            "device_seed": "verify-legacy-cn-seed",
            "device_now_ms": 1798300000000,
            "k64": fake_k64_hex,
            "cluster": "intl", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "",
            "env_region": "overseas", "overseas_channel": "1", "channel": "GooglePlay",
            "source": "web_pure_password_login", "mode": "password_pure",
        }
        leg_path.write_text(json.dumps(leg_sess, ensure_ascii=False, indent=2), encoding="utf-8")

        r_leg = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v3/user/me",
            "sign_mode": "pure",
            "session_name": leg_name,
            "auto_cluster_host": True,
            "dry_run": True,
        }).get_json()
        chk("legacy_cn_routes_xiaohongshu",
            r_leg["url"] == "https://edith.xiaohongshu.com/api/sns/v3/user/me"
            and r_leg["oracle"]["cluster"] == "cn"
            and r_leg["oracle"]["host_rewritten"] is False, str(r_leg.get("url")))

        chk_urls: list[str] = []
        def _fake_http_cn(**kw):
            chk_urls.append(kw["url"])
            return 200, json.dumps({"code": 0, "success": True,
                                    "data": {"userid": "680000000000000000000003", "nickname": "测试账号CN"}}), {}

        with mock.patch.object(srv, "_http_send_request", side_effect=_fake_http_cn):
            rc_leg = client.post(f"/api/sessions/{leg_name}/check", json={"sign_mode": "pure"}).get_json()
        chk("check_legacy_cn_ok", rc_leg.get("ok") is True and rc_leg["check"]["valid"] is True and rc_leg["check"]["cluster"] == "cn")
        chk("check_legacy_cn_host_xiaohongshu", bool(chk_urls) and chk_urls[0] == "https://edith.xiaohongshu.com/api/sns/v3/user/me")
        healed = srv._load_saved_session(leg_name)
        chk("check_legacy_cn_self_heal", healed["cluster"] == "cn" and healed["active_ctry"] == "CN")

        # =====================================================================
        # T3-B: tt_identity + auto 406 Xy-Ter-Str -> derive_k64 -> retry on
        #       POST /api/sessions/<name>/tt (zero network)
        # =====================================================================
        from xhs_k64_forward import craft_main_hmac as _craft_main_hmac
        PIXEL_HMAC = _craft_main_hmac(bytes(range(64)), srv.xlogin.DEFAULT_DEVICE_ID)
        ti_name = f"verify_ti_{int(time.time())}"
        temp_sessions.append(ti_name)
        ti_sess = {
            "sid": "1798000000000000000123", "id_token": "tok_ti_1234567890",
            "ssk_b64": base64.b64encode(b"\x33" * 32).decode("ascii"),
            "user_id": "680000000000000000000004", "nickname": "verify_ti",
            "device_id": "11111111-2222-4333-8444-555555555556",
            "gid": "7f450000111122223333444455556666777788889999aaaabbbbcccc",
            "device_seed": "pure_virtual_uuid_synthetic_001",
            "device_now_ms": 1798300000000,
            "k64": "c3" * 64,
            "main_hmac": base64.b64encode(bytes(range(96))).decode("ascii"),
            "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN",
        }
        (srv.SESSIONS_DIR / f"{srv.netu.sanitize_name(ti_name)}.json").write_text(
            json.dumps(ti_sess, ensure_ascii=False, indent=2), encoding="utf-8")
        tt_calls: list[dict] = []
        ti_exp = int(time.time()) + 86400
        ti_tok = f"1,tok_ti_identity,{ti_exp}"

        def _fake_tt_identity_http(**kw):
            tt_calls.append(kw)
            if len(tt_calls) == 1:
                return (
                    406,
                    json.dumps({"code": 0, "success": True, "msg": "成功", "data": {}}),
                    {"xy-ter-str": PIXEL_HMAC},
                )
            return (
                200,
                json.dumps({"code": 0, "success": True, "data": {"ts": {"xy-tt": ti_tok}}}),
                {},
            )

        with mock.patch.object(srv, "_http_send_request", side_effect=_fake_tt_identity_http):
            r_ti = client.post(
                f"/api/sessions/{ti_name}/tt",
                json={"tt_device_id": srv.xlogin.DEFAULT_DEVICE_ID},
            ).get_json()
        exp_k64_ti = derive_k64(PIXEL_HMAC, srv.xlogin.DEFAULT_DEVICE_ID).hex()
        chk("tt_identity_406_two_calls", len(tt_calls) == 2, str(len(tt_calls)))
        chk("tt_identity_first_req_device",
            tt_calls[0]["headers"].get("x-legacy-did") == srv.xlogin.DEFAULT_DEVICE_ID)
        chk("tt_identity_retry_req_device",
            tt_calls[1]["headers"].get("x-legacy-did") == srv.xlogin.DEFAULT_DEVICE_ID)
        chk("tt_identity_auto_retry_flag",
            r_ti.get("ok") is True and r_ti.get("auto_territory_retry") is True, str(r_ti)[:300])
        chk("tt_identity_token_response",
            r_ti.get("has_token") is True and r_ti.get("token_len") == len(ti_tok))
        chk("tt_identity_response_used",
            isinstance(r_ti.get("tt_identity_used"), dict)
            and r_ti["tt_identity_used"].get("device_id") == srv.xlogin.DEFAULT_DEVICE_ID)
        ti_saved = srv._load_saved_session(ti_name)
        chk("tt_identity_persisted",
            isinstance(ti_saved.get("tt_identity"), dict)
            and ti_saved["tt_identity"].get("device_id") == srv.xlogin.DEFAULT_DEVICE_ID
            and ti_saved["tt_identity"].get("main_hmac") == PIXEL_HMAC
            and ti_saved["tt_identity"].get("k64") == exp_k64_ti
            and ti_saved["tt_identity"].get("kdf") == "k64"
            and ti_saved.get("xy_tt") == ti_tok,
            str(ti_saved.get("tt_identity"))[:200])
        chk("tt_identity_session_device_untouched",
            ti_saved.get("device_id") == "11111111-2222-4333-8444-555555555556")

        # =====================================================================
        # T3: Multi-model virtual devices (Huawei / Samsung / random) end-to-end
        # =====================================================================
        rm = client.get("/api/virtual/models").get_json()
        preset_ids = {p["id"] for p in rm.get("presets", [])}
        chk("virtual_models_route_ok",
            rm.get("ok") is True
            and "huawei_mate60_pro" in preset_ids
            and "huawei_p60_pro" in preset_ids
            and "galaxy_s23_android14" in preset_ids
            and "xiaomi_14_android14" in preset_ids
            and "pixel5_android14" in preset_ids,
            str(sorted(preset_ids)))
        chk("overview_has_model_presets",
            isinstance(ov.get("model_presets"), list) and len(ov["model_presets"]) >= 30)
        chk("overview_has_android_versions",
            isinstance(ov.get("android_versions"), list)
            and {str(v.get("id")) for v in ov["android_versions"]} >= {"11", "12", "12L", "13", "14", "15"},
            str(ov.get("android_versions")))
        chk("models_api_has_android_versions_and_specs",
            isinstance(rm.get("android_versions"), list)
            and len(rm["android_versions"]) >= 6
            and all(p.get("renderer") and p.get("ram_gb") and p.get("storage_gb") for p in rm.get("presets") or []),
            str((rm.get("presets") or [])[:1]))

        # Verify random preset resolution respects CN vs overseas region
        import xhs_virtual_device as xvd
        import xhs_mini_format as FMT
        import xhs_xminimua_tail as MT
        cn_picks = {xvd.resolve_model_preset("random", env_region="cn", seed=f"cn-{i}") for i in range(40)}
        ov_picks = {xvd.resolve_model_preset("random", env_region="overseas", seed=f"ov-{i}") for i in range(40)}
        chk("random_cn_pool", cn_picks.issubset(set(xvd.CN_RANDOM_PRESETS)) and len(cn_picks) >= 4, str(cn_picks))
        chk("random_overseas_pool", ov_picks.issubset(set(xvd.OVERSEAS_RANDOM_PRESETS)) and len(ov_picks) >= 3, str(ov_picks))

        # Verify non-Google sensors have zero Google vendor leakage
        hw_dev = xvd.VirtualDevice.generate(seed="hw-sensor-test", model_preset="huawei_mate60_pro")
        sam_dev = xvd.VirtualDevice.generate(seed="sam-sensor-test", model_preset="galaxy_s23_android14")
        chk("huawei_no_google_sensors", all(s["v"] != "Google" for s in hw_dev.sensors))
        chk("samsung_no_google_sensors", all(s["v"] != "Google" for s in sam_dev.sensors))

        # Unmocked run_virtual_activate with mocked HTTP -> verifies every wire step aligns to Huawei Mate 60 Pro
        hw_http_log: list[dict] = []

        class _FakeResp:
            def __init__(self, code: int, payload: dict, headers: dict | None = None):
                self.status_code = code
                self._payload = payload
                self.headers = headers or {}
                self.text = json.dumps(payload, ensure_ascii=False)

            def json(self):
                return self._payload

        def _fake_activate_request(self_sess, method, url, **kw):
            hdrs = dict(kw.get("headers") or {})
            data = kw.get("data")
            hw_http_log.append({"method": method, "url": url, "headers": hdrs, "data": data})
            if "device_type" in url:
                if len(hw_http_log) == 1:
                    return _FakeResp(406, {"code": 0, "success": True}, {"xy-ter-str": fake_hmac})
                return _FakeResp(200, {"code": 0, "success": True, "data": {}})
            if "register/android" in url:
                return _FakeResp(200, {"code": 0, "success": True, "data": {"g": "7f45" + "ab" * 26}})
            if "user/activate" in url:
                return _FakeResp(200, {"code": 0, "success": True, "data": {
                    "session": "1798990000000000000001", "userid": "680000000000000000000001",
                    "ssk": "dummy", "secure_session": "sec", "user_token": "utok",
                }})
            return _FakeResp(200, {"code": 0, "success": True, "data": {"u": "u123"}})

        def _fake_activate_get(self_sess, url, **kw):
            return _fake_activate_request(self_sess, "GET", url, **kw)

        hw_name = f"verify_huawei_{int(time.time())}"
        temp_sessions.append(hw_name)
        fake_k64 = bytes(range(64))
        with mock.patch("requests.Session.request", _fake_activate_request), \
             mock.patch("requests.Session.get", _fake_activate_get), \
             mock.patch("xhs_k64_chain.derive_k64", return_value=fake_k64), \
             mock.patch.object(srv.xva, "derive_k64", return_value=fake_k64):
            r_hw = client.post("/api/virtual/activate", json={
                "seed": "hw-mate60-seed-1",
                "model_preset": "huawei_mate60_pro",
                "save_session": hw_name,
                "env_mode": "cn",
                "upload_profile": True,
            }).get_json()
        chk("huawei_activate_ok",
            r_hw.get("ok") is True
            and r_hw.get("model_preset") == "huawei_mate60_pro"
            and r_hw.get("device_model") == "ALN-AL00"
            and r_hw.get("device_brand") == "HUAWEI"
            and r_hw.get("android_sdk") == 31
            and "ALN-AL00" in (r_hw.get("user_agent") or "")
            and "Pixel 5" not in (r_hw.get("user_agent") or ""),
            str(r_hw)[:400])
        chk("huawei_probe_url_model",
            "device_model=ALN-AL00" in hw_http_log[0]["url"]
            and "Pixel" not in hw_http_log[0]["url"],
            hw_http_log[0]["url"])
        cfg_req = next(x for x in hw_http_log if "cfg/android" in x["url"])
        cfg_json = json.loads(cfg_req["data"].decode("utf-8"))
        chk("huawei_cfg_model_sdk",
            cfg_json.get("model") == "ALN-AL00" and cfg_json.get("os_version") == 31,
            str(cfg_json))
        act_req = next(x for x in hw_http_log if "user/activate" in x["url"])
        act_form = _form_of(act_req["data"])
        chk("huawei_activate_form_sdk_ua",
            act_form.get("android_version") == "31"
            and "Device/(HUAWEI;ALN-AL00)" in (act_req["headers"].get("user-agent") or "")
            and "Pixel 5" not in (act_req["headers"].get("user-agent") or ""),
            f"ver={act_form.get('android_version')} ua={act_req['headers'].get('user-agent')}")

        # Explicit android_version override (Android 15 / API 35 on Pixel 7) + invalid OS 400 rejection
        r_bad_os = client.post("/api/virtual/activate", json={
            "model_preset": "pixel7_android14",
            "android_version": "99",
        })
        chk("activate_invalid_android_version_400",
            r_bad_os.status_code == 400 and (r_bad_os.get_json() or {}).get("ok") is False,
            f"status={r_bad_os.status_code} body={r_bad_os.get_json()}")
        os_http_log: list[dict] = []
        def _fake_os_req(self_sess, method, url, **kw):
            os_http_log.append({"method": method, "url": url, "headers": dict(kw.get("headers") or {}), "data": kw.get("data")})
            if "device_type" in url:
                return _FakeResp(406, {"code": 0, "success": True}, {"xy-ter-str": fake_hmac}) if len(os_http_log) == 1 else _FakeResp(200, {"code": 0, "success": True, "data": {}})
            if "register/android" in url:
                return _FakeResp(200, {"code": 0, "success": True, "data": {"g": "7f45" + "ab" * 26}})
            if "user/activate" in url:
                return _FakeResp(200, {"code": 0, "success": True, "data": {
                    "session": "1798990000000000000015", "userid": "680000000000000000000015",
                    "ssk": "dummy", "secure_session": "sec", "user_token": "utok",
                }})
            return _FakeResp(200, {"code": 0, "success": True, "data": {"u": "u15"}})
        os_name = f"verify_android15_{int(time.time())}"
        temp_sessions.append(os_name)
        with mock.patch("requests.Session.request", _fake_os_req), \
             mock.patch("requests.Session.get", lambda s, u, **k: _fake_os_req(s, "GET", u, **k)), \
             mock.patch("xhs_k64_chain.derive_k64", return_value=fake_k64), \
             mock.patch.object(srv.xva, "derive_k64", return_value=fake_k64):
            r_os15 = client.post("/api/virtual/activate", json={
                "seed": "p7-android15-seed",
                "model_preset": "pixel7_android14",
                "android_version": "15",
                "save_session": os_name,
                "env_mode": "overseas",
                "upload_profile": True,
            }).get_json()
        os_cfg = json.loads(next(x for x in os_http_log if "cfg/android" in x["url"])["data"].decode("utf-8"))
        os_act_req = next(x for x in os_http_log if "user/activate" in x["url"])
        os_act_form = _form_of(os_act_req["data"])
        chk("activate_android15_override_end_to_end",
            r_os15.get("ok") is True
            and r_os15.get("android_release") == "15"
            and r_os15.get("android_sdk") == 35
            and r_os15.get("android_version_override") == "15"
            and os_cfg.get("os_version") == 35
            and os_act_form.get("android_version") == "35"
            and "Android 15; Pixel 7" in (r_os15.get("user_agent") or "")
            and "Android 15; Pixel 7" in (os_act_req["headers"].get("user-agent") or ""),
            f"resp={r_os15.get('android_release')}/{r_os15.get('android_sdk')} cfg={os_cfg} ua={r_os15.get('user_agent')}")
        reg_req = next(x for x in hw_http_log if "register/android" in x["url"])
        dvf_req = next(x for x in hw_http_log if "dvf/gch/android" in x["url"])
        prof_req = next(x for x in hw_http_log if "profile/android" in x["url"])
        dvf_json = json.loads(dvf_req["data"].decode("utf-8"))
        prof_json = json.loads(prof_req["data"].decode("utf-8"))
        chk("activate_register_profile_have_common_params",
            bool(reg_req["headers"].get("xy-common-params"))
            and bool(prof_req["headers"].get("xy-common-params"))
            and "sid=session.1798990000000000000001" in (prof_req["headers"].get("xy-common-params") or ""),
            f"reg_cp={bool(reg_req['headers'].get('xy-common-params'))} prof_cp={prof_req['headers'].get('xy-common-params','')[:120]}")
        chk("activate_dvf_e_no_zero_placeholders",
            dvf_json.get("e", {}).get("sid") == ""
            and dvf_json.get("e", {}).get("uid") == ""
            and dvf_json.get("e", {}).get("vv") == 2,
            str(dvf_json.get("e")))
        chk("activate_profile_e_rich_with_session_prefix",
            prof_json.get("e", {}).get("sid") == "session.1798990000000000000001"
            and prof_json.get("e", {}).get("uid") == ""
            and prof_json.get("e", {}).get("vv") == 2
            and bool(prof_json.get("e", {}).get("tt")),
            str(prof_json.get("e")))

        # Call /api/xhs/call (pure + offline_only) with the Huawei session and check UA, cpu_name, and decrypted mua
        r_hw_call = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "pure",
            "session_name": hw_name,
            "dry_run": True,
        }).get_json()
        hw_hdrs = r_hw_call.get("request_headers") or {}
        hw_oi = r_hw_call.get("oracle") or {}
        chk("huawei_call_pure_headers",
            r_hw_call.get("ok") is True
            and "Device/(HUAWEI;ALN-AL00)" in (hw_hdrs.get("user-agent") or "")
            and "Pixel 5" not in (hw_hdrs.get("user-agent") or "")
            and "HiSilicon+Kirin9000S" in (hw_hdrs.get("xy-common-params") or "")
            and "LITO" not in (hw_hdrs.get("xy-common-params") or "")
            and hw_oi.get("model_preset") == "huawei_mate60_pro"
            and hw_oi.get("device_model") == "ALN-AL00",
            f"ua={hw_hdrs.get('user-agent')} cp={hw_hdrs.get('xy-common-params')}")

        # Decrypt the actual x-mini-mua sent in that pure call using the cached adapter's AES key/iv
        hw_sess_loaded = srv._load_saved_session(hw_name)
        hw_adp, _ = srv._get_pure_adapter(
            device_id=hw_sess_loaded["device_id"],
            gid=hw_sess_loaded.get("gid"),
            seed=hw_sess_loaded.get("device_seed"),
            device_now_ms=hw_sess_loaded.get("device_now_ms"),
            logged_in=True,
            user_id=hw_sess_loaded.get("profile_u") or hw_sess_loaded.get("user_id") or None,
            model_preset=hw_sess_loaded.get("model_preset"),
            env_region=hw_sess_loaded.get("env_region"),
            channel=hw_sess_loaded.get("channel"),
            holder_ctry=hw_sess_loaded.get("holder_ctry"),
            uis=hw_sess_loaded.get("uis"),
        )
        mua_decoded = FMT.decode_mua_header(hw_hdrs["x-mini-mua"])
        chk("huawei_mua_meta_uses_profile_u",
            mua_decoded["meta"].get("u") == "u123",
            str(mua_decoded["meta"].get("u")))
        mua_plain_bytes, _ = MT.decode_tail(mua_decoded["tail"], hw_adp.signer.key16, hw_adp.signer.iv16)
        mua_plain = json.loads(mua_plain_bytes.decode("utf-8"))
        chk("huawei_mua_inner_aligned",
            mua_plain.get("x20") == "HUAWEI"
            and mua_plain.get("x23") == "HUAWEI"
            and mua_plain.get("x24") == "ALN-AL00"
            and mua_plain.get("x17") == 31
            and mua_plain.get("x7") == "kirin9000s"
            and "HUAWEI/ALN-AL00" in (mua_plain.get("x10") or ""),
            str({k: mua_plain.get(k) for k in ("x7", "x10", "x17", "x20", "x23", "x24")}))

        r_hw_off = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "offline_only",
            "session_name": hw_name,
            "dry_run": True,
        }).get_json()
        chk("huawei_call_offline_only_headers",
            r_hw_off.get("ok") is True
            and "Device/(HUAWEI;ALN-AL00)" in ((r_hw_off.get("request_headers") or {}).get("user-agent") or "")
            and "HiSilicon+Kirin9000S" in ((r_hw_off.get("request_headers") or {}).get("xy-common-params") or ""),
            str(r_hw_off.get("request_headers")))

        # Password login bootstrapped from Huawei virtual guest -> must preserve model_preset & send android_version=31
        hw_login_calls: list[dict] = []
        hw_acct_name = f"verify_hw_acct_{int(time.time())}"
        temp_sessions.append(hw_acct_name)

        def _fake_hw_pwd_login(**kw):
            hw_login_calls.append(kw)
            f = _form_of(kw.get("body_bytes"))
            return 200, json.dumps({
                "code": 0, "success": True, "msg": "成功",
                "data": {
                    "session": "1798990000000000000099",
                    "userid": "680000000000000000000099",
                    "nickname": "华为测试号",
                    "ssk": _wrap_ssk(f["client_public_key_base64"]),
                    "device_password": "dp_hw_initial",
                    "account_geographic_zone": "CN",
                    "account_holder_country": "CN",
                    "user_extra_info": {"id_token": "idt_hw_1"},
                },
            }), {}

        with mock.patch.object(srv, "_http_send_request", side_effect=_fake_hw_pwd_login), \
             mock.patch.object(srv.xlogin, "decrypt_ssk", side_effect=_decrypt_with_test_server):
            r_hw_lg = client.post("/api/login/password", json={
                "phone": "13900001111", "zone": "86", "password": "secret",
                "base_session": hw_name, "save_session": hw_acct_name,
            }).get_json()
        chk("huawei_login_ok", r_hw_lg.get("ok") is True, str(r_hw_lg)[:300])
        hw_lg_form = _form_of(hw_login_calls[0]["body_bytes"])
        chk("huawei_login_wire_aligned",
            hw_lg_form.get("android_version") == "31"
            and "Device/(HUAWEI;ALN-AL00)" in (hw_login_calls[0]["headers"].get("user-agent") or "")
            and "HiSilicon+Kirin9000S" in (hw_login_calls[0]["headers"].get("xy-common-params") or ""),
            f"ver={hw_lg_form.get('android_version')} ua={hw_login_calls[0]['headers'].get('user-agent')}")
        hw_acct_saved = srv._load_saved_session(hw_acct_name)
        chk("huawei_login_persisted_model",
            hw_acct_saved.get("model_preset") == "huawei_mate60_pro"
            and hw_acct_saved.get("device_model") == "ALN-AL00"
            and hw_acct_saved.get("android_sdk") == 31,
            str(hw_acct_saved)[:300])

        # Sessions listing exposes device_label & model_preset
        sess_list = client.get("/api/sessions").get_json().get("sessions", [])
        hw_row = next((x for x in sess_list if x["name"] == hw_acct_name), None)
        chk("huawei_session_listed_with_model",
            bool(hw_row and hw_row.get("model_preset") == "huawei_mate60_pro"
                 and hw_row.get("device_model") == "ALN-AL00"
                 and "华为" in (hw_row.get("device_label") or "")),
            str(hw_row))

        # =====================================================================
        # T4: Anti-hardcode / anti-correlation fingerprint diversity checks
        # =====================================================================
        # Diversity checks exercise the opt-in randomized fingerprint mode; the
        # default compatibility mode restores the 2026-12-27 19:26 known-good
        # request constants (see xhs_virtual_device.fingerprint_compat_enabled).
        _compat_before_t4 = os.environ.get("XHS_FINGERPRINT_COMPAT")
        os.environ["XHS_FINGERPRINT_COMPAT"] = "0"
        d_hw1 = xvd.VirtualDevice.generate(seed="div-hw-1", model_preset="huawei_mate60_pro")
        d_hw2 = xvd.VirtualDevice.generate(seed="div-hw-2", model_preset="huawei_mate60_pro")
        p1 = xvd.build_profile_plain(d_hw1, logged_in=True)
        p2 = xvd.build_profile_plain(d_hw2, logged_in=True)
        chk("no_adb_usb_farm_tell",
            p1["x66"] != "adb" and p2["x66"] != "adb"
            and p1["x38"] == 0 and p1["x213"] == "locked" and p1["x214"] == "green"
            and p1["x36"] != 2 and p2["x36"] != 2,
            f"x66={p1['x66']} x36={p1['x36']} x35={p1['x35']}")
        chk("unique_router_mac_ip_mem_disk",
            p1["x240"] != p2["x240"]
            and p1["x89"] != p2["x89"]
            and p1["x82"] != p2["x82"]
            and p1["x236"] != p2["x236"]
            and p1["x247"] != p2["x247"]
            and p1["x165"] != p2["x165"],
            f"mac1={p1['x240']} mac2={p2['x240']}")
        chk("android12_no_sdk14_apex",
            not any("devicelock" in j or "healthfitness" in j or "ondevicepersonalization" in j or "com.android.virt" in j for j in p1["x126"]),
            str([j for j in p1["x126"] if "/apex/" in j][:6]))
        chk("gpu_device_id_varies_by_model",
            p1["x306"]["deviceID"] == 168430090
            and xvd.build_profile_plain(sam_dev)["x306"]["deviceID"] == 117571584
            and xvd.build_profile_plain(xvd.VirtualDevice.generate(seed="p5-gpu", model_preset="pixel5_android14"))["x306"]["deviceID"] == 100794368)
        chk("prb_baselines_differ",
            xvd.build_prb_plain(d_hw1)["p"][0] != xvd.build_prb_plain(d_hw2)["p"][0]
            and xvd.build_prb_plain(d_hw1)["m"][0] != xvd.build_prb_plain(d_hw2)["m"][0])

        # Overseas GP inner fingerprint alignment (no YingYongBao / zh-Hans-CN / CN DNS / Baidu IME)
        d_ov = xvd.VirtualDevice.generate(
            seed="div-ov-1", model_preset="huawei_mate60_pro",
            env_region="overseas", channel="GooglePlay", holder_ctry="US",
        )
        p_ov = xvd.build_profile_plain(d_ov, logged_in=True)
        chk("overseas_inner_aligned",
            p_ov["x5"] == "GooglePlay"
            and p_ov["x238"] == "us"
            and p_ov["x128"].startswith("config: en-rUS-")
            and not any(d.startswith(("223.", "114.", "119.29")) for d in p_ov["x112"])
            and "baidu.input" not in p_ov["x51"],
            f"x5={p_ov['x5']} x238={p_ov['x238']} x128={p_ov['x128'][:32]} dns={p_ov['x112']} kb={p_ov['x51']}")

        # Passing uis=d_ov.uis must NEVER shift re_rng (activate vs subsequent call 100% identical)
        d_ov_reload = xvd.VirtualDevice.generate(
            seed="div-ov-1", model_preset="huawei_mate60_pro", now_ms=d_ov.now_ms,
            env_region="overseas", channel="GooglePlay", holder_ctry="US", uis=d_ov.uis,
        )
        chk("uis_override_no_prng_desync",
            xvd.build_profile_plain(d_ov, logged_in=True) == xvd.build_profile_plain(d_ov_reload, logged_in=True)
            and xvd.build_mua_inner_plain(d_ov, now_ms=d_ov.now_ms, gid="g1")
            == xvd.build_mua_inner_plain(d_ov_reload, now_ms=d_ov.now_ms, gid="g1"),
            f"x35={d_ov.battery_level}/{d_ov_reload.battery_level} x236={d_ov.storage_free}/{d_ov_reload.storage_free}")

        # x165 timestamps anchored near now/install/start (no year 2002/2031) & 15-digit keys 7/9
        x165_1_ms = int(p_ov["x165"]["1"].split("-")[0]) // 1_000_000
        x165_4_ms = int(p_ov["x165"]["4"].split("-")[0]) // 1_000_000
        x165_7_ts = p_ov["x165"]["7"].split("-")[0]
        x165_9_ts = p_ov["x165"]["9"].split("-")[0]
        chk("x165_timestamps_anchored",
            abs(x165_1_ms - d_ov.now_ms) < 60_000
            and abs(x165_4_ms - d_ov.install_ms) < 15_000_000
            and len(x165_7_ts) == 15 and len(x165_9_ts) == 15,
            f"1={x165_1_ms} vs {d_ov.now_ms}, 4={x165_4_ms} vs {d_ov.install_ms}, len7={len(x165_7_ts)}")

        # Display geometry & timestamp monotonicity across all presets
        chk("s23_density_matches_sw_dp",
            xvd.get_model_profile("galaxy_s23_android14")["density"] == 560)
        ts_ok = True
        for pid in xvd.MODEL_PRESETS:
            dp = xvd.build_profile_plain(xvd.VirtualDevice.generate(seed=f"ts-{pid}", model_preset=pid))
            if not (dp["x71"] <= dp["x87"] <= dp["x44"]
                    and dp["x71"] <= dp["x186"] <= dp["x44"]
                    and dp["x71"] <= dp["x187"] <= dp["x44"]):
                ts_ok = False
                break
        chk("all_presets_timestamps_ordered", ts_ok)

        # Per-process s2 sfa (odd ARM32 user-space ptr) & per-device meta.t & stable launch_id
        from xhs_pure_tiny import PureTinySigner
        s_a = PureTinySigner(seed="sfa-a", model_preset="huawei_mate60_pro", key_mode="ecdh", s1_mode="mode0")
        s_b = PureTinySigner(seed="sfa-b", model_preset="huawei_mate60_pro", key_mode="ecdh", s1_mode="mode0")
        ha1 = s_a.sign_headers("GET", "https://edith.xiaohongshu.com/api/sns/v1/system_service/config", b"")
        ha2 = s_a.sign_headers("GET", "https://edith.xiaohongshu.com/api/sns/v1/system_service/config", b"")
        hb1 = s_b.sign_headers("GET", "https://edith.xiaohongshu.com/api/sns/v1/system_service/config", b"")
        s2_a1, s2_a2, s2_b1 = FMT.decode_s2_map(ha1["x-mini-s2"]), FMT.decode_s2_map(ha2["x-mini-s2"]), FMT.decode_s2_map(hb1["x-mini-s2"])
        chk("s2_sfa_realistic_thumb_per_proc",
            (0x90000000 <= s2_a1["sfa"] < 0xbf000000) and (s2_a1["sfa"] & 1 == 1)
            and s2_a1["sfa"] == s2_a2["sfa"] and s2_a1["sfa"] != s2_b1["sfa"],
            f"a1={hex(s2_a1['sfa'])} a2={hex(s2_a2['sfa'])} b1={hex(s2_b1['sfa'])}")
        meta_a = FMT.decode_mua_header(ha1["x-mini-mua"])["meta"]["t"]
        meta_b = FMT.decode_mua_header(hb1["x-mini-mua"])["meta"]["t"]
        chk("mua_meta_t_varies_per_device", meta_a != meta_b, f"{meta_a} vs {meta_b}")

        # --- T4b: compat mode removed -> always diverse unique fingerprints even if env flag is set
        os.environ["XHS_FINGERPRINT_COMPAT"] = "1"
        d_div_env = xvd.VirtualDevice.generate(
            seed="legacy-compat-check", model_preset="galaxy_s23_android14",
            env_region="overseas", channel="GooglePlay", holder_ctry="US",
        )
        p_div_env = xvd.build_profile_plain(d_div_env, logged_in=True)
        sig_div_env = PureTinySigner(
            seed="legacy-compat-check", model_preset="galaxy_s23_android14",
            key_mode="ecdh", s1_mode="mode0",
        )
        compat_raised = False
        try:
            xvd.resolve_fingerprint_mode("compat")
        except ValueError:
            compat_raised = True
        chk("fingerprint_compat_removed_always_diverse",
            compat_raised
            and d_div_env.fingerprint_mode == "diverse"
            and d_div_env.fingerprint_compat is False
            and p_div_env["x5"] == "GooglePlay" and p_div_env["x238"] == "us"
            and p_div_env["x38"] == 0 and p_div_env["x66"] != "adb"
            and p_div_env["x36"] != 2
            and sig_div_env._s2_sfa != 284402397 and (sig_div_env._s2_sfa & 1) == 1
            and len(sig_div_env.s_hex) == 128,
            f"x5={p_div_env['x5']} x238={p_div_env['x238']} x38={p_div_env['x38']} sfa={hex(sig_div_env._s2_sfa)}")
        if _compat_before_t4 is None:
            os.environ.pop("XHS_FINGERPRINT_COMPAT", None)
        else:
            os.environ["XHS_FINGERPRINT_COMPAT"] = _compat_before_t4

        # Fallback did/android_id never leak Pixel 5 values onto virtual devices
        chk("fallback_no_pixel5_leak",
            srv.xclient.derive_fallback_did("11111111-2222-3333-9444-555555555555") != "5c24ccb19001871c5c21112e256b3e30"
            and srv.xcli._fallback_android_id("11111111-2222-3333-9444-555555555555") != "0123456789abcdef"
            and srv.xcli._fallback_install_time("11111111-2222-3333-9444-555555555555") != "2025-05-02 15:22:53")

        # Overseas session /api/sessions/<name>/tt preserves channel=GooglePlay & overseas_channel=1 & did
        ov_tt_name = f"verify_ov_tt_{int(time.time())}"
        temp_sessions.append(ov_tt_name)
        srv._save_session_record(ov_tt_name, {
            "sid": "1798990000000000000777",
            "id_token": "idt_ov_777",
            "user_id": "680000000000000000000777",
            "device_id": "22222222-3333-3444-9555-666666666666",
            "device_seed": "ov-tt-seed-777",
            "did": "abcdef0123456789abcdef0123456789",
            "gid": "7f45" + "cc" * 26,
            "model_preset": "galaxy_s24_android14",
            "cluster": "intl", "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
            "env_region": "overseas", "channel": "GooglePlay", "origin_channel": "GooglePlay",
            "overseas_channel": "1", "tz": "America/New_York", "lang": "en", "dlang": "en",
            "mlanguage": "en_us", "uis": "light",
            "k64": fake_k64.hex(), "main_hmac": fake_hmac,
        }, {"mode": "pure", "profile": "pure"})
        ov_tt_calls: list[dict] = []
        def _fake_ov_tt(**kw):
            ov_tt_calls.append(kw)
            return 200, json.dumps({"code": 0, "success": True, "data": {
                "ts": {"xy-tt": "ov_tok_123,1,1799999999"}}}), {}
        with mock.patch.object(srv, "_http_send_request", side_effect=_fake_ov_tt):
            r_ov_tt = client.post(f"/api/sessions/{ov_tt_name}/tt", json={}).get_json()
        ov_tt_cp = (ov_tt_calls[0]["headers"].get("xy-common-params") or "") if ov_tt_calls else ""
        chk("overseas_tt_preserves_env_and_did",
            r_ov_tt.get("ok") is True and r_ov_tt.get("has_token") is True
            and "channel=GooglePlay" in ov_tt_cp
            and "overseas_channel=1" in ov_tt_cp
            and "lang=en" in ov_tt_cp
            and "did=abcdef0123456789abcdef0123456789" in ov_tt_cp
            and "Device/(samsung;SM-S921U)" in (ov_tt_calls[0]["headers"].get("user-agent") or ""),
            f"cp={ov_tt_cp[:260]}")

        # =====================================================================
        # T5: Wave 9B-1 — three-source Map fusion overlay + IM LongLink codec API
        # =====================================================================
        # T5a. /api/xhs/schema/summary keeps legacy fields and adds map_merged_wave8b
        r_sum2 = client.get("/api/xhs/schema/summary")
        summ2 = r_sum2.get_json()
        mmw = (summ2 or {}).get("map_merged_wave8b") or {}
        chk("schema_summary_map_merged_wave8b", (
            r_sum2.status_code == 200 and summ2.get("ok") is True
            and (summ2.get("summary") or {}).get("endpoint_total") == 3353
            and isinstance(summ2.get("dto_schema_summary"), dict)
            and mmw.get("available") is True
            and (mmw.get("group_level_102") or {}).get("total") == 102
            and (mmw.get("group_level_102") or {}).get("wave5c_static_resolved") == 65
            and (mmw.get("group_level_102") or {}).get("wave7c_dynamic_fused_resolved") == 72
            and (mmw.get("group_level_102") or {}).get("wave8b_deep_static_fused_resolved") == 81
            and (mmw.get("group_level_102") or {}).get("wave8b_pct") == 79.41
            and (mmw.get("record_level_193") or {}).get("total") == 193
            and (mmw.get("record_level_193") or {}).get("wave8b_deep_static_fused_resolved") == 120
            and (mmw.get("record_level_193") or {}).get("wave8b_pct") == 62.18
            and (mmw.get("fusion_summary") or {}).get("unique_keys_static_wave5c") == 138
            and (mmw.get("fusion_summary") or {}).get("unique_keys_deep_static_wave8b") == 70
            and (mmw.get("fusion_summary") or {}).get("unique_keys_dynamic_mitm_wave7c") == 45
            and (mmw.get("fusion_summary") or {}).get("unique_keys_merged_union") == 211
            and (mmw.get("fusion_summary") or {}).get("unique_keys_merged_union_193_records") == 233
            and (mmw.get("fusion_summary") or {}).get("unresolved_groups_after_wave8b") == 21
        ), str(mmw)[:400])

        # T5b. /api/xhs/schema three-source map_merged for user/info + dualfeed
        r_ui = client.get(
            "/api/xhs/schema?method=GET&path=" + urllib.parse.quote("/api/sns/v3/user/info", safe=""))
        j_ui = r_ui.get_json()
        ui_mm = (j_ui or {}).get("map_merged") or {}
        chk("schema_user_info_map_merged_three_source", (
            r_ui.status_code == 200 and j_ui.get("ok") is True and j_ui.get("kind") == "endpoint"
            and isinstance(j_ui.get("map_keys"), list)
            and isinstance(j_ui.get("map_params"), list)
            and isinstance(j_ui.get("request_dtos"), list)
            and isinstance(j_ui.get("response"), dict)
            and bool(ui_mm)
            and len(ui_mm.get("merged_keys") or []) == 6
            and ui_mm.get("merged_key_count") == 6
            and set(ui_mm.get("provenance_sources") or []) == {"deep_static_wave8b", "dynamic_mitm_wave7c"}
            and isinstance(ui_mm.get("static_dex_wave5c"), dict)
            and isinstance(ui_mm.get("deep_static_wave8b"), dict)
            and isinstance(ui_mm.get("dynamic_mitm_wave7c"), dict)
            and (ui_mm.get("deep_static_wave8b") or {}).get("key_count") == 6
            and (ui_mm.get("dynamic_mitm_wave7c") or {}).get("key_count") == 6
            and isinstance(ui_mm.get("provenance"), dict)
            and (ui_mm.get("provenance") or {}).get("user_id") == ["deep_static_wave8b", "dynamic_mitm_wave7c"]
            and ui_mm.get("resolved_stage") == "dynamic_mitm_wave7c"
        ), str(ui_mm)[:300])

        r_df = client.get(
            "/api/xhs/schema?method=GET&path=" + urllib.parse.quote("/api/sns/v1/note/dualfeed", safe=""))
        j_df = r_df.get_json()
        df_mm = (j_df or {}).get("map_merged") or {}
        chk("schema_dualfeed_map_merged_deep_static", (
            r_df.status_code == 200 and j_df.get("ok") is True
            and len(df_mm.get("merged_keys") or []) == 5
            and df_mm.get("provenance_sources") == ["deep_static_wave8b"]
            and (df_mm.get("deep_static_wave8b") or {}).get("key_count") == 5
            and (df_mm.get("static_dex_wave5c") or {}).get("key_count") == 0
            and (df_mm.get("dynamic_mitm_wave7c") or {}).get("key_count") == 0
            and df_mm.get("resolved_stage") == "deep_static_wave8b"
        ), str(df_mm)[:300])

        # T5c. /api/xhs/catalog map_source filters + per-item provenance metadata
        r_cat_ds = client.get("/api/xhs/catalog?map_source=deep_static&limit=10")
        ds = r_cat_ds.get_json()
        ds_items = (ds or {}).get("items") or []
        chk("catalog_map_source_deep_static", (
            r_cat_ds.status_code == 200 and ds.get("ok") is True
            and (ds.get("filters") or {}).get("map_source") == "deep_static"
            and ds.get("matched_total") == 66 and len(ds_items) > 0
            and all("deep_static_wave8b" in (it.get("map_provenance_sources") or []) for it in ds_items)
            and all((it.get("map_merged_key_count") or 0) > 0 for it in ds_items)
        ), f"matched={ds.get('matched_total')}")

        r_cat_dyn = client.get("/api/xhs/catalog?map_source=dynamic_mitm&limit=10")
        dyn = r_cat_dyn.get_json()
        dyn_items = (dyn or {}).get("items") or []
        chk("catalog_map_source_dynamic_mitm", (
            r_cat_dyn.status_code == 200 and dyn.get("ok") is True
            and dyn.get("matched_total") == 7 and len(dyn_items) > 0
            and all("dynamic_mitm_wave7c" in (it.get("map_provenance_sources") or []) for it in dyn_items)
        ), f"matched={dyn.get('matched_total')}")

        r_cat_un = client.get("/api/xhs/catalog?map_source=unresolved&limit=10")
        unres = r_cat_un.get_json()
        unres_items = (unres or {}).get("items") or []
        chk("catalog_map_source_unresolved", (
            r_cat_un.status_code == 200 and unres.get("ok") is True
            and (unres.get("matched_total") or 0) > 0 and len(unres_items) > 0
            and all((it.get("map_merged_key_count") or 0) == 0 for it in unres_items)
            and all((it.get("map_provenance_sources") or []) == [] for it in unres_items)
            and all(it.get("map_resolved_stage") == "unresolved" for it in unres_items)
        ), f"matched={unres.get('matched_total')}")

        r_cat_q = client.get("/api/xhs/catalog?q=" + urllib.parse.quote("dualfeed", safe="") + "&limit=20")
        dq_items = (r_cat_q.get_json() or {}).get("items") or []
        dq_item = next((it for it in dq_items
                        if it.get("path") == "/api/sns/v1/note/dualfeed" and it.get("method") == "GET"), None)
        chk("catalog_item_map_merged_meta", (
            bool(dq_item)
            and dq_item.get("map_merged_key_count") == 5
            and dq_item.get("map_provenance_sources") == ["deep_static_wave8b"]
            and dq_item.get("map_resolved_stage") == "deep_static_wave8b"
        ), str(dq_item)[:300])

        # T5d. IM LongLink schema summary (25 protobuf messages + 10B header + ECDH/AES)
        r_im_schema = client.get("/api/im/schema")
        ims = r_im_schema.get_json()
        chk("im_schema_ok", (
            r_im_schema.status_code == 200 and ims.get("ok") is True
            and ims.get("message_count") == 25
            and len(ims.get("message_names") or []) == 25
            and "SignalFrame" in (ims.get("message_names") or [])
            and "Options" in (ims.get("message_names") or [])
            and ims.get("total_fields") == 76
            and ims.get("total_named_fields") == 46
            and (ims.get("frame_layout") or {}).get("prefix_len") == 10
            and bool((ims.get("frame_header") or {}).get("layout"))
            and "secp256r1" in str((ims.get("ecdh") or {}).get("curve"))
            and "AES/CBC/PKCS5Padding" in str((ims.get("aes") or {}).get("transform"))
            and ims.get("unicorn_loaded") is False and ims.get("frida_loaded") is False
        ), str(ims)[:300])

        # T5e. /api/im/encode heartbeat roundtrip (C->S Ping / S->C Pong) + decode
        r_hb_tx = client.post("/api/im/encode", json={"kind": "heartbeat", "client_to_server": True})
        hb_tx = r_hb_tx.get_json()
        r_hb_rx = client.post("/api/im/encode", json={"kind": "heartbeat", "client_to_server": False})
        hb_rx = r_hb_rx.get_json()
        r_hb_dec = client.post("/api/im/decode", json={"hex": hb_tx.get("frame_hex") or ""})
        hb_dec = r_hb_dec.get_json()
        chk("im_heartbeat_encode_decode_roundtrip", (
            r_hb_tx.status_code == 200 and hb_tx.get("ok") is True
            and hb_tx.get("frame_hex") == "610000000000ffffffff"
            and hb_tx.get("total_len") == 10
            and (hb_tx.get("header") or {}).get("is_heartbeat") is True
            and (hb_tx.get("header") or {}).get("direction") == 1
            and (hb_tx.get("header") or {}).get("frame_type") == 0
            and (hb_tx.get("header") or {}).get("task_id") is None
            and r_hb_rx.status_code == 200 and hb_rx.get("frame_hex") == "600000000000ffffffff"
            and (hb_rx.get("header") or {}).get("direction") == 0
            and r_hb_dec.status_code == 200 and hb_dec.get("ok") is True
            and (hb_dec.get("header") or {}).get("is_heartbeat") is True
            and (hb_dec.get("header") or {}).get("b0") == 0x61
            and hb_dec.get("body_present") is False
        ), str(hb_tx)[:200] + str(hb_dec)[:200])

        # T5f. /api/im/decode on a real Pixel 5 TX SignalFrame (header + Options)
        real_tx_frame_hex = (
            "6102026000f0000000210a206431356330356632626532636230363630333166393762343561616637633464100118019145"
            "a93e89d568877c7fd669f46ec131138a2bdef39ce2687845d1438c374cf311c072151ed228953a1826ac8e8df8b6abb418f6"
            "d3f5d2baa00ab0d119a56d0a52958fa1a93b4a9baf3b9f3db8b4cdc971d7c694fa54c1e72ff2b5208b56c10edb31e71b082f"
            "e4387cb540270a99a3b36cffb02bd57dcfb46fc8e902a28adbb0afc37ea5e332ed38b933d94184344715b2abd04b69ae89f9"
            "821812de416392557aa314344516b1e3cb9165a68b10d042479e739ac3e539526b0af437ba935472b35df37d41ee8013c06b"
            "fffa0a394f08f71a3ee02bf8dafa1186adcc157b0b369b1295050342066cfd64e39348004c57"
        )
        r_real = client.post("/api/im/decode", json={"hex": real_tx_frame_hex})
        j_real = r_real.get_json()
        chk("im_decode_live_tx_frame_header_options", (
            r_real.status_code == 200 and j_real.get("ok") is True
            and j_real["header"]["b0"] == 0x61 and j_real["header"]["b1"] == 2
            and j_real["header"]["direction"] == 1
            and j_real["header"]["is_client_to_server"] is True
            and j_real["header"]["has_valid_magic"] is True
            and j_real["header"]["frame_type"] == 2
            and j_real["header"]["task_id"] == 0x21
            and j_real["header"]["ext_len"] == 38 and j_real["header"]["body_len"] == 240
            and j_real["header"]["total_len"] == 288
            and (j_real.get("options") or {}).get("mid") == "d15c05f2be2cb066031f97b45aaf7c4d"
            and (j_real.get("options") or {}).get("is_compress") == 1
            and (j_real.get("options") or {}).get("is_encrypt") == 1
            and j_real.get("body_present") is True
            and j_real.get("encrypted_body") is True
            and j_real.get("body_decoded") is False
        ), str(j_real)[:400])

        # T5g. SignalFrame encode -> decode roundtrip (AES-256-CBC + GZIP + protobuf)
        import xhs_im_longlink as iml
        sig_inner = iml.encode_message("CSStreamData", {"cmd": "verify-ping", "bizName": "verify.im"})
        aes_key = bytes(range(32))
        aes_iv = bytes(range(16))
        r_sig_enc = client.post("/api/im/encode", json={
            "kind": "signal",
            "client_to_server": True,
            "task_id": 33,
            "msg": "SignalFrame",
            "fields": {"field_100": {"hex": sig_inner.hex()}},
            "ext_fields": {
                "mid": "d15c05f2be2cb066031f97b45aaf7c4d",
                "is_compress": 1,
                "is_encrypt": 1,
            },
            "aes_key_hex": aes_key.hex(),
            "aes_iv_hex": aes_iv.hex(),
            "compress": True,
        })
        sig_enc = r_sig_enc.get_json()
        r_sig_dec = client.post("/api/im/decode", json={
            "hex": sig_enc.get("frame_hex") or "",
            "aes_key_hex": aes_key.hex(),
            "aes_iv_hex": aes_iv.hex(),
        })
        sig_dec = r_sig_dec.get_json()
        chk("im_signal_encode_decode_roundtrip", (
            r_sig_enc.status_code == 200 and sig_enc.get("ok") is True
            and sig_enc.get("total_len") == 10 + len(bytes.fromhex(sig_enc.get("ext_hex") or ""))
            + len(bytes.fromhex(sig_enc.get("body_hex") or ""))
            and (sig_enc.get("header") or {}).get("frame_type") == 2
            and (sig_enc.get("header") or {}).get("task_id") == 0x21
            and sig_enc.get("encrypted") is True and sig_enc.get("compressed") is True
            and r_sig_dec.status_code == 200 and sig_dec.get("ok") is True
            and sig_dec.get("body_decoded") is True
            and sig_dec.get("body_decrypted") is True
            and sig_dec.get("compressed") == "gzip"
            and (sig_dec.get("options") or {}).get("mid") == "d15c05f2be2cb066031f97b45aaf7c4d"
            and (sig_dec.get("protobuf") or {}).get("msg") == "SignalFrame"
            and ((sig_dec.get("protobuf") or {}).get("decoded") or {}).get("field_100") == sig_inner.hex()
        ), str(sig_dec)[:400])

        # T5h. /api/im/decode + /api/im/encode bad inputs -> HTTP 400 JSON
        bad_decode_cases = [
            ("bad_hex", {"hex": "zzzz"}),
            ("truncated_header", {"hex": "6100"}),
            ("truncated_body", {"hex": "6102026000f000000021" + "00" * 10}),
            ("empty_hex", {"hex": ""}),
            ("missing_hex", {}),
            ("key_without_iv", {"hex": real_tx_frame_hex, "aes_key_hex": "00" * 32}),
            ("bad_key_padding", {"hex": real_tx_frame_hex, "aes_key_hex": "00" * 32, "aes_iv_hex": "00" * 16}),
            ("unknown_msg", {"hex": real_tx_frame_hex, "msg": "NoSuchMessage"}),
        ]
        bad_decode_res = [
            (nm, client.post("/api/im/decode", json=payload))
            for nm, payload in bad_decode_cases
        ]
        chk("im_decode_bad_inputs_400", all(
            r.status_code == 400 and (r.get_json() or {}).get("ok") is False
            for _nm, r in bad_decode_res
        ), str([(nm, r.status_code) for nm, r in bad_decode_res if r.status_code != 400]))

        r_enc_bad = client.post("/api/im/encode", json={
            "kind": "signal", "msg": "NoSuchMessage", "fields": {}})
        chk("im_encode_bad_input_400",
            r_enc_bad.status_code == 400 and r_enc_bad.get_json().get("ok") is False,
            str(r_enc_bad.get_json())[:200])

        # T5i. /api/im/parse-keypub (real 3-line defaultserver_key.pub + bad inputs)
        good_keypub = (
            "02c2f11bb1461fc804134b70189ad0e81b335e48459ff5d823be962eb65841e400\n"
            "1798195763189449\n"
            "1209600000\n"
        )
        r_kp = client.post("/api/im/parse-keypub", json={"text": good_keypub})
        kp = r_kp.get_json()
        chk("im_parse_keypub_ok", (
            r_kp.status_code == 200 and kp.get("ok") is True
            and kp.get("pubkey_hex") == "02c2f11bb1461fc804134b70189ad0e81b335e48459ff5d823be962eb65841e400"
            and kp.get("pubkey_chars") == 66 and kp.get("pubkey_bytes") == 33
            and kp.get("sec1_compressed_prefix") == "02"
            and kp.get("valid_66_char_compressed") is True
            and kp.get("on_curve") is True
            and kp.get("expiry_raw") == 1798195763189449
            and kp.get("expiry_unit") == "us"
            and kp.get("expiry_iso_utc") == "2026-12-25T10:49:23Z"
            and kp.get("cache_ttl_ms") == 1209600000
            and kp.get("cache_ttl_days") == 14.0
        ), str(kp)[:300])
        bad_keypub_cases = [
            ("bad_pubkey", {"text": "not-a-key\n123"}),
            ("empty_text", {"text": ""}),
            ("missing_text", {}),
        ]
        bad_keypub_res = [
            (nm, client.post("/api/im/parse-keypub", json=payload))
            for nm, payload in bad_keypub_cases
        ]
        chk("im_parse_keypub_bad_400", all(
            r.status_code == 400 and (r.get_json() or {}).get("ok") is False
            for _nm, r in bad_keypub_res
        ), str([(nm, r.status_code) for nm, r in bad_keypub_res]))

        # T5j. UI wiring for three-source Map badges + IM longlink codec panel
        html2 = client.get("/").get_data(as_text=True)
        for token in (
            "imCodecCard", "imSchemaBadge", "imSchemaSummary", "imFrameHex",
            "imAesKey", "imAesIv", "btnImDecode", "btnImPing", "btnImPong",
            "imKeyPubText", "btnImParseKeypub", "imDecodeResult", "catalogMapSource",
        ):
            chk(f"html_im_has_{token}", token in html2)
        app_js_src2 = (ROOT / "app-web" / "static" / "app.js").read_text(encoding="utf-8")
        chk("appjs_im_and_map_wiring", (
            "/api/im/schema" in app_js_src2 and "/api/im/decode" in app_js_src2
            and "/api/im/encode" in app_js_src2 and "/api/im/parse-keypub" in app_js_src2
            and "map_merged" in app_js_src2 and "map_provenance_sources" in app_js_src2
            and "renderMapMerged" in app_js_src2 and "catalogMapSource" in app_js_src2
        ))
        chk("im_api_no_unicorn_no_frida",
            "unicorn" not in sys.modules and "frida" not in sys.modules)

        # =====================================================================
        # Fingerprint mode (diverse-only) + relogin -9143 password fallback
        # =====================================================================
        import xhs_mini_format as _xmfmt

        ov_fp = client.get("/api/overview").get_json()
        chk("overview_fp_mode_fields", (
            ov_fp.get("ok") is True
            and ov_fp.get("fingerprint_mode") == "diverse"
            and ov_fp.get("fingerprint_modes") == ["diverse"]
            and "sms_risk_summary" not in ov_fp
        ), str(ov_fp.get("fingerprint_mode")))

        fp_call_url = "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1"
        r_fp_d = client.post("/api/xhs/call", json={
            "method": "GET", "url": fp_call_url, "sign_mode": "pure",
            "guest_mode": True, "dry_run": True, "fingerprint_mode": "diverse",
        }).get_json()
        r_fp_c_resp = client.post("/api/xhs/call", json={
            "method": "GET", "url": fp_call_url, "sign_mode": "pure",
            "guest_mode": True, "dry_run": True, "fingerprint_mode": "compat",
        })
        meta_s_d = _xmfmt.decode_mua_header(
            r_fp_d["request_headers"]["x-mini-mua"])["meta"].get("s") or ""
        chk("fp_diverse_meta_s_128", (
            len(meta_s_d) == 128
            and r_fp_d.get("fingerprint_mode") == "diverse"
            and r_fp_d["oracle"].get("fingerprint_mode") == "diverse"
            and r_fp_d["oracle"].get("meta_s_hex_len") == 128
        ), f"len={len(meta_s_d)}")
        chk("fp_compat_removed_400", (
            r_fp_c_resp.status_code == 400 and r_fp_c_resp.get_json().get("ok") is False
        ), f"status={r_fp_c_resp.status_code}")
        r_fp_bad = client.post("/api/xhs/call", json={
            "method": "GET", "url": fp_call_url, "sign_mode": "pure",
            "guest_mode": True, "dry_run": True, "fingerprint_mode": "bogus_mode",
        })
        chk("fp_invalid_mode_400", (
            r_fp_bad.status_code == 400 and r_fp_bad.get_json().get("ok") is False
        ))
        r_fp_auto = client.post("/api/xhs/call", json={
            "method": "GET", "url": fp_call_url, "sign_mode": "pure",
            "guest_mode": True, "dry_run": True, "fingerprint_mode": "auto",
        }).get_json()
        chk("fp_auto_resolves", (
            r_fp_auto.get("fingerprint_mode") == "diverse"
            and r_fp_auto["oracle"].get("fingerprint_mode") == "diverse"
        ), str(r_fp_auto.get("fingerprint_mode")))

        # /api/sessions/<name>/relogin -9143 -> password_login fallback
        rl_name = f"verify_rl9143_{int(time.time())}"
        temp_sessions.append(rl_name)
        rl_sess = dict(syn_sess)
        rl_sess["device_password"] = "dp_verify_9143"
        rl_sess["fingerprint_mode"] = "diverse"
        client.post("/api/sessions/import", json={"raw_json": rl_sess, "name": rl_name})
        with mock.patch.object(srv.xcli, "_dp_relogin", return_value={
            "ok": False, "http": 200, "code": -9143, "success": False,
            "msg": "换设备请重新登录", "decoy_406": False,
        }):
            rr9 = client.post(f"/api/sessions/{rl_name}/relogin", json={
                "fingerprint_mode": "diverse",
            })
        rr9j = rr9.get_json()
        chk("relogin_9143_fallback_password", (
            rr9.status_code == 400
            and rr9j.get("ok") is False
            and rr9j.get("code") == -9143
            and rr9j.get("fallback_action") == "password_login"
            and rr9j.get("degraded_state") == "RELOGIN_FALLBACK_PASSWORD"
            and isinstance(rr9j.get("suggestion"), str) and "密码登录" in rr9j.get("suggestion")
            and rr9j.get("fingerprint_mode") == "diverse"
            and isinstance(rr9j.get("response_signals"), dict)
            and isinstance(rr9j.get("identity_check"), dict)
        ), str(rr9j)[:500])

        # =====================================================================
        # W1-C: offline regression coverage for the 3 new app-web subsystems
        #   A) GET /api/media/proxy (SSRF allowlist, redirects, format rewrite,
        #      Range streaming, 25MB cap) — 100% mocked upstream, zero network
        #   B) cache_db.ConsoleCacheDB + /api/cache/* isolated temp SQLite DB
        #   C) visualizer.js / index.html / app.js static mount contract
        # =====================================================================

        # ------------------------------------------------------------------
        # A) /api/media/proxy — helpers + route-level security/functional tests
        # ------------------------------------------------------------------
        chk("media_proxy_helpers_present", (
            callable(getattr(srv, "_is_allowed_media_url", None))
            and callable(getattr(srv, "_rewrite_media_url_format", None))
            and callable(getattr(srv, "_fetch_media_allowlisted", None))
            and callable(getattr(srv, "_validate_media_host_public", None))
            and callable(getattr(srv, "_validate_media_url_full", None))
            and srv._MEDIA_MAX_BYTES == 25 * 1024 * 1024
            and srv._MEDIA_VIDEO_MAX_BYTES == 100 * 1024 * 1024
            and srv._MEDIA_ALLOWED_PORTS == (None, 80, 443)
            and srv._MEDIA_ALLOWED_DOMAINS == (
                "xhscdn.com", "xiaohongshu.com", "rednotecdn.com", "rnote.com"
            )
        ), str(getattr(srv, "_MEDIA_ALLOWED_DOMAINS", None)))

        _media_allow_ok = [
            "https://sns-img-qc.xhscdn.com/a.jpg",
            "http://ci.xiaohongshu.com/b.jpg?x=1",
            "https://sns-webpic-qc.xhscdn.com/abc/format/webp",
            "https://cdn.rednotecdn.com/p.png",
            "https://sns-img.rnote.com/q.webp",
            "HTTPS://SNS-IMG-QC.XHSCDN.COM/upper.jpg",
            "https://sns-img-qc.xhscdn.com:443/a.jpg",
            "http://sns-img-qc.xhscdn.com:80/a.jpg",
        ]
        for _i, _u in enumerate(_media_allow_ok):
            _ok, _err = srv._is_allowed_media_url(_u)
            chk(f"media_allow_ok_{_i}", _ok is True and _err == "", f"{_u} -> {_ok},{_err}")

        _media_allow_bad = [
            "http://localhost/a.jpg",
            "http://127.0.0.1/a.jpg",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/a.jpg",
            "http://[::1]/a.jpg",
            "http://[fe80::1]/a.jpg",
            "https://evil.example/a.jpg",
            "https://evilxhscdn.com/a.jpg",
            "https://xhscdn.com.evil.example/a.jpg",
            "file:///etc/passwd",
            "ftp://sns-img-qc.xhscdn.com/a.jpg",
            "javascript:alert(1)",
            "gopher://sns-img-qc.xhscdn.com:70/_x",
            "",
            "https://user:pass@sns-img-qc.xhscdn.com/a.jpg",
            "https://sns-img-qc.xhscdn.com/" + "a" * 4100,
            "https://sns-img-qc.xhscdn.com:8443/a.jpg",
            "http://sns-img-qc.xhscdn.com:8080/a.jpg",
            "http://sns-img-qc.xhscdn.com:21/a.jpg",
            "https://sns-img-qc.xhscdn.com:99999/a.jpg",
        ]
        for _i, _u in enumerate(_media_allow_bad):
            _ok, _err = srv._is_allowed_media_url(_u)
            chk(f"media_allow_reject_{_i}", _ok is False and bool(_err), f"{_u[:80]} -> {_ok},{_err}")

        chk("media_rewrite_heif_webp", (
            srv._rewrite_media_url_format(
                "https://sns-img-qc.xhscdn.com/a?imageView2/2/w/960/format/heif", "webp"
            ) == "https://sns-img-qc.xhscdn.com/a?imageView2/2/w/960/format/webp"
        ))
        chk("media_rewrite_rvif_jpg", (
            srv._rewrite_media_url_format(
                "https://sns-img-qc.xhscdn.com/b?imageView2/2/w/960/format/rvif", "jpg"
            ) == "https://sns-img-qc.xhscdn.com/b?imageView2/2/w/960/format/jpg"
        ))
        chk("media_rewrite_heic_path_segment", (
            srv._rewrite_media_url_format(
                "https://sns-img-qc.xhscdn.com/abc/format/heic/pic", "webp"
            ) == "https://sns-img-qc.xhscdn.com/abc/format/webp/pic"
        ))
        chk("media_rewrite_avif_jpg_query", (
            srv._rewrite_media_url_format(
                "https://sns-img-qc.xhscdn.com/c?format=1/format/avif?x=1", "jpeg"
            ) == "https://sns-img-qc.xhscdn.com/c?format=1/format/jpg?x=1"
        ))
        chk("media_rewrite_invalid_fmt_defaults_webp", (
            srv._rewrite_media_url_format(
                "https://sns-img-qc.xhscdn.com/d/format/rvif", "bogus"
            ) == "https://sns-img-qc.xhscdn.com/d/format/webp"
        ))
        chk("media_rewrite_noop_no_match", (
            srv._rewrite_media_url_format(
                "https://sns-img-qc.xhscdn.com/a.webp", "jpg"
            ) == "https://sns-img-qc.xhscdn.com/a.webp"
        ))

        class _FakeMediaResp:
            def __init__(self, status=200, headers=None, chunks=None, body=b""):
                self.status_code = status
                self.headers = dict(headers or {})
                if chunks is None:
                    chunks = [body] if body else []
                self._chunks = list(chunks)
                self.closed = False
                self.iter_calls = 0
            def iter_content(self, chunk_size=65536):
                self.iter_calls += 1
                for _ch in self._chunks:
                    yield _ch
            def close(self):
                self.closed = True

        # W2-B: every allowlisted host is DNS-resolved by the SSRF guard. Offline
        # runs have no resolver, so the whole route-level media section runs with
        # a public test-IP resolver (93.184.216.34, globally routable per
        # ipaddress.is_private == False); the DNS-block tests
        # below temporarily override it with private/loopback answers.
        def _fake_public_getaddrinfo(host, port, *a, **k):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))]

        _dns_public_patcher = mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo)
        _dns_public_patcher.start()

        r_mp = client.get("/api/media/proxy")
        j_mp = r_mp.get_json() or {}
        chk("media_proxy_missing_params_400", (
            r_mp.status_code == 400 and j_mp.get("ok") is False
            and "缺少有效" in str(j_mp.get("error"))
        ), str(j_mp))

        for _nm, _u in (
            ("file", "file:///etc/passwd"),
            ("ftp", "ftp://sns-img-qc.xhscdn.com/a.jpg"),
            ("js", "javascript:alert(1)"),
            ("gopher", "gopher://sns-img-qc.xhscdn.com/_x"),
        ):
            _r = client.get("/api/media/proxy", query_string={"url": _u})
            _j = _r.get_json() or {}
            chk(f"media_proxy_route_bad_scheme_{_nm}_400", (
                _r.status_code == 400 and _j.get("ok") is False
                and "http/https" in str(_j.get("error"))
            ), str(_j))

        for _nm, _u in (
            ("evil", "https://evil.example/a.jpg"),
            ("suffix_confusion", "https://evilxhscdn.com/a.jpg"),
            ("prefix_confusion", "https://xhscdn.com.evil.example/a.jpg"),
            ("localhost", "http://localhost/a.jpg"),
            ("loopback", "http://127.0.0.1/a.jpg"),
            ("linklocal_metadata", "http://169.254.169.254/latest/meta-data/"),
            ("rfc1918", "http://10.0.0.1/a.jpg"),
            ("ipv6_loopback", "http://[::1]/a.jpg"),
        ):
            _r = client.get("/api/media/proxy", query_string={"url": _u})
            _j = _r.get_json() or {}
            chk(f"media_proxy_route_ssrf_{_nm}_400", (
                _r.status_code == 400 and _j.get("ok") is False
                and "已拒绝" in str(_j.get("error"))
            ), str(_j))

        _r = client.get("/api/media/proxy", query_string={"url": "https://user:pass@sns-img-qc.xhscdn.com/a.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_route_userinfo_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "认证信息" in str(_j.get("error"))
        ), str(_j))

        _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/" + "a" * 4100})
        _j = _r.get_json() or {}
        chk("media_proxy_route_url_too_long_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "过长" in str(_j.get("error"))
        ), str(_j)[:200])

        for _nm, _u in (
            ("8443", "https://sns-img-qc.xhscdn.com:8443/a.jpg"),
            ("8080", "http://sns-img-qc.xhscdn.com:8080/a.jpg"),
            ("21", "http://sns-img-qc.xhscdn.com:21/a.jpg"),
        ):
            _r = client.get("/api/media/proxy", query_string={"url": _u})
            _j = _r.get_json() or {}
            chk(f"media_proxy_route_nonstandard_port_{_nm}_400", (
                _r.status_code == 400 and _j.get("ok") is False
                and "端口" in str(_j.get("error"))
            ), str(_j))

        _std_port_calls = []
        _std_port_resp = _FakeMediaResp(200, {"Content-Type": "image/jpeg"}, body=b"P443")
        def _std_port_get(url, **kw):
            _std_port_calls.append(url)
            return _std_port_resp
        with mock.patch("requests.get", side_effect=_std_port_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com:443/a.jpg",
            })
        chk("media_proxy_route_standard_port_443_ok", (
            _r.status_code == 200 and _r.data == b"P443" and len(_std_port_calls) == 1
            and _std_port_calls[0] == "https://sns-img-qc.xhscdn.com:443/a.jpg"
        ), f"status={_r.status_code} calls={_std_port_calls}")

        for _i, _fid in enumerate((
            "../../etc/passwd", "a/../../b", "..", "ab", "a b",
            "a\nb", "x\ty", "a\x00b", "-bad", "_bad", ".hidden", "a" * 222, "/",
        )):
            _r = client.get("/api/media/proxy", query_string={"fileid": _fid})
            _j = _r.get_json() or {}
            chk(f"media_proxy_fileid_invalid_{_i}_400", (
                _r.status_code == 400 and _j.get("ok") is False
                and "缺少有效" in str(_j.get("error"))
            ), f"fileid={_fid[:30]!r} -> {_r.status_code} {_j}")

        _fid = "1040g2sg31abc0def_test"
        _fid_calls = []
        _fid_resp = _FakeMediaResp(200, {"Content-Type": "image/webp", "Content-Length": "4"}, body=b"RIFF")
        def _fid_get(url, **kw):
            _fid_calls.append((url, kw))
            return _fid_resp
        with mock.patch("requests.get", side_effect=_fid_get):
            _r = client.get("/api/media/proxy", query_string={"fileid": _fid})
        chk("media_proxy_fileid_ok", (
            _r.status_code == 200 and _r.data == b"RIFF"
            and _r.mimetype == "image/webp"
            and len(_fid_calls) == 1
            and _fid_calls[0][0] == f"https://sns-img-qc.xhscdn.com/{_fid}?imageView2/2/w/960/format/webp"
            and _r.headers.get("X-Content-Type-Options") == "nosniff"
            and "private" in (_r.headers.get("Cache-Control") or "")
            and _r.headers.get("Content-Length") == "4"
            and _fid_resp.closed
        ), f"status={_r.status_code} calls={_fid_calls[:1]} hdrs={dict(_r.headers)}")

        _fid_jpg_calls = []
        _fid_jpg_resp = _FakeMediaResp(200, {"Content-Type": "image/jpeg"}, body=b"JPEG")
        def _fid_jpg_get(url, **kw):
            _fid_jpg_calls.append(url)
            return _fid_jpg_resp
        with mock.patch("requests.get", side_effect=_fid_jpg_get):
            _r = client.get("/api/media/proxy", query_string={"fileid": _fid, "format": "jpg"})
        chk("media_proxy_fileid_format_jpg", (
            _r.status_code == 200 and _r.data == b"JPEG"
            and len(_fid_jpg_calls) == 1
            and _fid_jpg_calls[0].endswith(f"/{_fid}?imageView2/2/w/960/format/jpg")
            and _fid_jpg_calls[0].startswith("https://sns-img-qc.xhscdn.com/")
        ), str(_fid_jpg_calls))

        _fid_fb_calls = []
        def _fid_fb_get(url, **kw):
            _fid_fb_calls.append(url)
            if len(_fid_fb_calls) == 1:
                return _FakeMediaResp(404, {"Content-Type": "text/plain"}, body=b"nf")
            return _FakeMediaResp(200, {"Content-Type": "image/jpeg"}, body=b"FBOK")
        with mock.patch("requests.get", side_effect=_fid_fb_get):
            _r = client.get("/api/media/proxy", query_string={"fileid": _fid, "format": "jpg"})
        chk("media_proxy_fileid_second_candidate_fallback", (
            _r.status_code == 200 and _r.data == b"FBOK" and len(_fid_fb_calls) == 2
            and _fid_fb_calls[0].startswith("https://sns-img-qc.xhscdn.com/")
            and _fid_fb_calls[1] == f"https://ci.xiaohongshu.com/{_fid}?imageView2/2/w/960/format/jpg"
        ), str(_fid_fb_calls))

        _rw_calls = []
        _rw_resp = _FakeMediaResp(200, {"Content-Type": "image/webp"}, body=b"WEBP")
        def _rw_get(url, **kw):
            _rw_calls.append((url, kw))
            return _rw_resp
        with mock.patch("requests.get", side_effect=_rw_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/abc?imageView2/2/w/960/format/rvif",
            })
        chk("media_proxy_route_rvif_to_webp", (
            _r.status_code == 200 and _r.data == b"WEBP" and len(_rw_calls) == 1
            and _rw_calls[0][0].endswith("/format/webp")
            and "rvif" not in _rw_calls[0][0]
            and _rw_calls[0][1].get("headers", {}).get("Accept", "").startswith("image/webp")
            and _rw_calls[0][1].get("allow_redirects") is False
            and _rw_calls[0][1].get("stream") is True
        ), str(_rw_calls[0][0] if _rw_calls else "no-call"))

        _rw2_calls = []
        _rw2_resp = _FakeMediaResp(200, {"Content-Type": "image/jpeg"}, body=b"JPG")
        def _rw2_get(url, **kw):
            _rw2_calls.append(url)
            return _rw2_resp
        with mock.patch("requests.get", side_effect=_rw2_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/x/format/heif?size=l",
                "format": "jpg",
            })
        chk("media_proxy_route_heif_to_jpg", (
            _r.status_code == 200 and len(_rw2_calls) == 1
            and _rw2_calls[0] == "https://sns-img-qc.xhscdn.com/x/format/jpg?size=l"
        ), str(_rw2_calls))

        _rw3_calls = []
        _rw3_resp = _FakeMediaResp(200, {"Content-Type": "image/heic"}, body=b"HEIC")
        def _rw3_get(url, **kw):
            _rw3_calls.append(url)
            return _rw3_resp
        with mock.patch("requests.get", side_effect=_rw3_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/raw/format/heif",
                "format": "raw",
            })
        chk("media_proxy_route_format_raw_no_rewrite", (
            _r.status_code == 200 and len(_rw3_calls) == 1
            and _rw3_calls[0] == "https://sns-img-qc.xhscdn.com/raw/format/heif"
        ), str(_rw3_calls))

        _rw4_calls = []
        _rw4_resp = _FakeMediaResp(200, {"Content-Type": "image/webp"}, body=b"WEBP")
        def _rw4_get(url, **kw):
            _rw4_calls.append(url)
            return _rw4_resp
        with mock.patch("requests.get", side_effect=_rw4_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/z/format/rvif",
                "format": "bogus",
            })
        chk("media_proxy_route_invalid_format_defaults_webp", (
            _r.status_code == 200 and len(_rw4_calls) == 1
            and _rw4_calls[0].endswith("/format/webp")
        ), str(_rw4_calls))

        _fb_calls = []
        def _fb_get(url, **kw):
            _fb_calls.append(url)
            if len(_fb_calls) == 1:
                return _FakeMediaResp(404, {"Content-Type": "text/html"}, body=b"nf")
            return _FakeMediaResp(200, {"Content-Type": "image/jpeg"}, body=b"FALLBACK")
        with mock.patch("requests.get", side_effect=_fb_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/abc/format/heif?x=1",
            })
        chk("media_proxy_heif_webp_then_jpg_fallback", (
            _r.status_code == 200 and _r.data == b"FALLBACK" and len(_fb_calls) == 2
            and _fb_calls[0] == "https://sns-img-qc.xhscdn.com/abc/format/webp?x=1"
            and _fb_calls[1] == "https://sns-img-qc.xhscdn.com/abc/format/jpg?x=1"
        ), str(_fb_calls))

        # W2-B: format=jpeg normalizes to jpg and candidates are deduped, so an
        # all-404 upstream is hit exactly ONCE (was 2 identical jpg requests).
        _jpeg_dup_calls = []
        def _jpeg_dup_get(url, **kw):
            _jpeg_dup_calls.append(url)
            return _FakeMediaResp(404, {"Content-Type": "text/plain"}, body=b"nf")
        with mock.patch("requests.get", side_effect=_jpeg_dup_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/j/format/rvif?k=1",
                "format": "jpeg",
            })
        _j = _r.get_json() or {}
        chk("media_proxy_format_jpeg_candidate_dedup_single_request", (
            _r.status_code == 502 and len(_jpeg_dup_calls) == 1
            and _jpeg_dup_calls[0] == "https://sns-img-qc.xhscdn.com/j/format/jpg?k=1"
            and _j.get("upstream_status") == 404
        ), f"status={_r.status_code} calls={_jpeg_dup_calls} body={_j}")

        # --- redirect validation (manual, allowlist re-checked per hop) -----
        _rd_calls = []
        def _rd_evil_get(url, **kw):
            _rd_calls.append(url)
            return _FakeMediaResp(302, {"Location": "https://evil.example/pic.jpg"})
        with mock.patch("requests.get", side_effect=_rd_evil_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/start.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_non_allowlist_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "已拒绝" in str(_j.get("error")) and len(_rd_calls) == 1
        ), f"status={_r.status_code} calls={_rd_calls} body={_j}")

        _rdp_calls = []
        def _rd_private_get(url, **kw):
            _rdp_calls.append(url)
            return _FakeMediaResp(302, {"Location": "http://127.0.0.1:8080/secret"})
        with mock.patch("requests.get", side_effect=_rd_private_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/start.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_private_ip_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "已拒绝" in str(_j.get("error")) and len(_rdp_calls) == 1
        ), f"status={_r.status_code} calls={_rdp_calls} body={_j}")

        _rd_meta_calls = []
        def _rd_meta_get(url, **kw):
            _rd_meta_calls.append(url)
            return _FakeMediaResp(302, {"Location": "http://169.254.169.254/latest/meta-data/"})
        with mock.patch("requests.get", side_effect=_rd_meta_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-video-qc.xhscdn.com/start.mp4"})
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_metadata_ip_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "已拒绝" in str(_j.get("error")) and len(_rd_meta_calls) == 1
        ), f"status={_r.status_code} calls={_rd_meta_calls}")

        _rd_file_calls = []
        def _rd_file_get(url, **kw):
            _rd_file_calls.append(url)
            return _FakeMediaResp(302, {"Location": "file:///etc/passwd"})
        with mock.patch("requests.get", side_effect=_rd_file_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/start.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_file_scheme_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "http/https" in str(_j.get("error")) and len(_rd_file_calls) == 1
        ), f"status={_r.status_code} body={_j}")

        with mock.patch("requests.get", return_value=_FakeMediaResp(302, {})):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/start.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_missing_location_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "缺少 Location" in str(_j.get("error"))
        ), str(_j))

        _rdloop_calls = []
        def _rd_loop_get(url, **kw):
            _rdloop_calls.append(url)
            return _FakeMediaResp(302, {"Location": "https://sns-img-web.xhscdn.com/loop.jpg"})
        with mock.patch("requests.get", side_effect=_rd_loop_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/start.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_too_many_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "重定向次数过多" in str(_j.get("error")) and len(_rdloop_calls) == 4
        ), f"status={_r.status_code} calls={len(_rdloop_calls)} body={_j}")

        _rdok_calls = []
        def _rd_ok_get(url, **kw):
            _rdok_calls.append(url)
            if len(_rdok_calls) == 1:
                return _FakeMediaResp(302, {"Location": "https://sns-img-web.xhscdn.com/final.jpg?sign=1"})
            return _FakeMediaResp(200, {"Content-Type": "image/jpeg", "Content-Length": "3"}, body=b"OK!")
        with mock.patch("requests.get", side_effect=_rd_ok_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/start.jpg"})
        chk("media_proxy_redirect_allowed_cdn_ok", (
            _r.status_code == 200 and _r.data == b"OK!" and _r.mimetype == "image/jpeg"
            and len(_rdok_calls) == 2
            and _rdok_calls[1] == "https://sns-img-web.xhscdn.com/final.jpg?sign=1"
        ), f"status={_r.status_code} calls={_rdok_calls}")

        _rdrel_calls = []
        def _rd_rel_get(url, **kw):
            _rdrel_calls.append(url)
            if len(_rdrel_calls) == 1:
                return _FakeMediaResp(302, {"Location": "/abs/path.jpg"})
            return _FakeMediaResp(200, {"Content-Type": "image/jpeg"}, body=b"REL")
        with mock.patch("requests.get", side_effect=_rd_rel_get):
            _r = client.get("/api/media/proxy", query_string={"url": "https://sns-img-qc.xhscdn.com/x/start.jpg"})
        chk("media_proxy_redirect_relative_urljoin_ok", (
            _r.status_code == 200 and _r.data == b"REL" and len(_rdrel_calls) == 2
            and _rdrel_calls[1] == "https://sns-img-qc.xhscdn.com/abs/path.jpg"
        ), str(_rdrel_calls))

        # W2-B: every redirect hop re-runs the port whitelist + DNS private-IP guard.
        _rdport_calls = []
        def _rd_port_get(url, **kw):
            _rdport_calls.append(url)
            return _FakeMediaResp(302, {"Location": "https://sns-img-web.xhscdn.com:8443/x.jpg"})
        with mock.patch("requests.get", side_effect=_rd_port_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/port-redirect.jpg",
            })
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_nonstandard_port_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "端口" in str(_j.get("error")) and len(_rdport_calls) == 1
        ), f"status={_r.status_code} calls={_rdport_calls} body={_j}")

        _rddns_calls = []
        def _rd_dns_resolver(host, port, *a, **k):
            if host == "sns-img-web.xhscdn.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", port or 443))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))]
        def _rd_dns_get(url, **kw):
            _rddns_calls.append(url)
            return _FakeMediaResp(302, {"Location": "https://sns-img-web.xhscdn.com/rebind.jpg"})
        with mock.patch("socket.getaddrinfo", side_effect=_rd_dns_resolver), \
                mock.patch("requests.get", side_effect=_rd_dns_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/dns-redirect.jpg",
            })
        _j = _r.get_json() or {}
        chk("media_proxy_redirect_dns_private_ip_400", (
            _r.status_code == 400 and _j.get("ok") is False
            and "已拒绝" in str(_j.get("error")) and "非公网" in str(_j.get("error"))
            and len(_rddns_calls) == 1
        ), f"status={_r.status_code} calls={_rddns_calls} body={_j}")

        # --- Range / streaming pass-through ---------------------------------
        _rg_calls = []
        _rg_resp = _FakeMediaResp(206, {
            "Content-Type": "video/mp4; charset=binary",
            "Content-Range": "bytes 0-1023/4096",
            "Accept-Ranges": "bytes",
            "Content-Length": "1024",
        }, chunks=[b"V" * 512, b"W" * 512])
        def _rg_get(url, **kw):
            _rg_calls.append((url, kw))
            return _rg_resp
        with mock.patch("requests.get", side_effect=_rg_get):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-video-qc.xhscdn.com/v.mp4"},
                            headers={"Range": "bytes=0-1023"})
        chk("media_proxy_range_header_forwarded", (
            len(_rg_calls) == 1
            and _rg_calls[0][1].get("headers", {}).get("Range") == "bytes=0-1023"
        ), str(_rg_calls[0][1].get("headers") if _rg_calls else None))
        chk("media_proxy_range_video_206_passthrough", (
            _r.status_code == 206
            and _r.headers.get("Content-Range") == "bytes 0-1023/4096"
            and _r.headers.get("Accept-Ranges") == "bytes"
            and _r.headers.get("Content-Length") == "1024"
            and _r.mimetype == "video/mp4"
            and _r.get_data() == b"V" * 512 + b"W" * 512
            and _r.headers.get("X-Content-Type-Options") == "nosniff"
        ), f"status={_r.status_code} hdrs={dict(_r.headers)} len={len(_r.get_data())}")

        _rgimg_resp = _FakeMediaResp(206, {
            "Content-Type": "image/jpeg",
            "Content-Range": "bytes 0-99/500",
            "Content-Length": "100",
        }, chunks=[b"I" * 100])
        with mock.patch("requests.get", return_value=_rgimg_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/i.jpg"},
                            headers={"Range": "bytes=0-99"})
        chk("media_proxy_range_image_streams_206", (
            _r.status_code == 206
            and _r.headers.get("Content-Range") == "bytes 0-99/500"
            and _r.headers.get("Accept-Ranges") == "bytes"
            and _r.get_data() == b"I" * 100
        ), f"status={_r.status_code} hdrs={dict(_r.headers)}")

        _vid_resp = _FakeMediaResp(200, {
            "Content-Type": "video/mp4",
            "Content-Length": "2000",
        }, chunks=[b"a" * 1000, b"b" * 1000])
        with mock.patch("requests.get", return_value=_vid_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-video-qc.xhscdn.com/full.mp4"})
        chk("media_proxy_video_stream_no_range_200", (
            _r.status_code == 200 and _r.get_data() == b"a" * 1000 + b"b" * 1000
            and _r.headers.get("Accept-Ranges") == "bytes"
            and _r.headers.get("Content-Length") == "2000"
        ), f"status={_r.status_code} hdrs={dict(_r.headers)}")

        _bigvid_resp = _FakeMediaResp(200, {
            "Content-Type": "video/mp4",
            "Content-Length": str(25 * 1024 * 1024 + 1),
        }, chunks=[b"x" * 16])
        with mock.patch("requests.get", return_value=_bigvid_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-video-qc.xhscdn.com/large.mp4"})
        chk("media_proxy_video_stream_skips_25mb_cap", (
            _r.status_code == 200 and _r.get_data() == b"x" * 16
        ), f"status={_r.status_code} body={_r.get_data()[:40]!r}")

        # --- 25 MB buffered response cap -------------------------------------
        _big_resp = _FakeMediaResp(200, {
            "Content-Type": "image/webp",
            "Content-Length": str(25 * 1024 * 1024 + 1),
        }, chunks=[b"x"])
        with mock.patch("requests.get", return_value=_big_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/huge.webp"})
        _j = _r.get_json() or {}
        chk("media_proxy_content_length_cap_413", (
            _r.status_code == 413 and _j.get("ok") is False
            and "25MB" in str(_j.get("error"))
            and _big_resp.closed and _big_resp.iter_calls == 0
        ), f"status={_r.status_code} body={_j} closed={_big_resp.closed}")

        _cap_resp = _FakeMediaResp(200, {"Content-Type": "image/webp"}, chunks=[b"A" * 600, b"B" * 600])
        with mock.patch.object(srv, "_MEDIA_MAX_BYTES", 1024), mock.patch("requests.get", return_value=_cap_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/stream-big.webp"})
        _j = _r.get_json() or {}
        chk("media_proxy_stream_over_cap_413", (
            _r.status_code == 413 and _j.get("ok") is False
            and "体积超限" in str(_j.get("error")) and _cap_resp.closed
        ), f"status={_r.status_code} body={_j} closed={_cap_resp.closed}")

        _okcap_resp = _FakeMediaResp(200, {"Content-Type": "image/webp"}, chunks=[b"A" * 500, b"B" * 524])
        with mock.patch.object(srv, "_MEDIA_MAX_BYTES", 1024), mock.patch("requests.get", return_value=_okcap_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/stream-exact.webp"})
        chk("media_proxy_stream_exact_cap_ok", (
            _r.status_code == 200 and _r.get_data() == b"A" * 500 + b"B" * 524
            and _r.headers.get("Content-Length") == "1024"
        ), f"status={_r.status_code} len={len(_r.get_data())} hdrs={dict(_r.headers)}")

        # W2-B: ranged non-video (image) streaming is bound by _MEDIA_MAX_BYTES (25MB).
        _rgbig_resp = _FakeMediaResp(206, {
            "Content-Type": "image/jpeg",
            "Content-Range": "bytes 0-26214400/99999999",
            "Content-Length": str(25 * 1024 * 1024 + 1),
        }, chunks=[b"I"])
        with mock.patch("requests.get", return_value=_rgbig_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/huge-range.jpg"},
                            headers={"Range": "bytes=0-26214400"})
        _j = _r.get_json() or {}
        chk("media_proxy_range_image_content_length_cap_413", (
            _r.status_code == 413 and _j.get("ok") is False
            and "25MB" in str(_j.get("error"))
            and _rgbig_resp.closed and _rgbig_resp.iter_calls == 0
        ), f"status={_r.status_code} body={_j} closed={_rgbig_resp.closed}")

        _rgcap_resp = _FakeMediaResp(206, {
            "Content-Type": "image/jpeg",
            "Content-Range": "bytes 0-9999/99999",
        }, chunks=[b"A" * 600, b"B" * 600, b"C" * 600])
        with mock.patch.object(srv, "_MEDIA_MAX_BYTES", 1024), \
                mock.patch("requests.get", return_value=_rgcap_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/ranged-chunked.jpg"},
                            headers={"Range": "bytes=0-9999"})
        _rgcap_body = _r.get_data()
        chk("media_proxy_range_image_stream_truncated_at_cap", (
            _r.status_code == 206 and _rgcap_body == b"A" * 600
            and len(_rgcap_body) <= 1024 and _rgcap_resp.closed
        ), f"status={_r.status_code} len={len(_rgcap_body)} closed={_rgcap_resp.closed}")

        # W2-B: video/* streaming is capped at _MEDIA_VIDEO_MAX_BYTES (100MB).
        _vidbig_resp = _FakeMediaResp(200, {
            "Content-Type": "video/mp4",
            "Content-Length": str(srv._MEDIA_VIDEO_MAX_BYTES + 1),
        }, chunks=[b"x" * 16])
        with mock.patch("requests.get", return_value=_vidbig_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-video-qc.xhscdn.com/over100.mp4"})
        _j = _r.get_json() or {}
        chk("media_proxy_video_content_length_over_limit_413", (
            _r.status_code == 413 and _j.get("ok") is False
            and "100MB" in str(_j.get("error"))
            and _vidbig_resp.closed and _vidbig_resp.iter_calls == 0
        ), f"status={_r.status_code} body={_j} closed={_vidbig_resp.closed}")

        _vidcap_resp = _FakeMediaResp(200, {
            "Content-Type": "video/mp4",
        }, chunks=[b"V" * 600, b"W" * 600, b"X" * 600])
        with mock.patch.object(srv, "_MEDIA_VIDEO_MAX_BYTES", 1024), \
                mock.patch("requests.get", return_value=_vidcap_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-video-qc.xhscdn.com/chunked.mp4"})
        _vidcap_body = _r.get_data()
        chk("media_proxy_video_stream_truncated_at_cap", (
            _r.status_code == 200 and _vidcap_body == b"V" * 600
            and len(_vidcap_body) <= 1024 and _vidcap_resp.closed
        ), f"status={_r.status_code} len={len(_vidcap_body)} closed={_vidcap_resp.closed}")

        # --- upstream non-media / errors ------------------------------------
        _html_resp = _FakeMediaResp(200, {"Content-Type": "text/html; charset=utf-8"}, body=b"<html>")
        with mock.patch("requests.get", return_value=_html_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/page.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_upstream_non_media_502", (
            _r.status_code == 502 and _j.get("ok") is False
            and _j.get("upstream_status") == 200
            and "text/html" in str(_j.get("error")) and _html_resp.closed
        ), str(_j))

        _nf_resp = _FakeMediaResp(404, {"Content-Type": "text/plain"}, body=b"no")
        with mock.patch("requests.get", return_value=_nf_resp):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/missing.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_upstream_404_502", (
            _r.status_code == 502 and _j.get("ok") is False
            and _j.get("upstream_status") == 404
            and "404" in str(_j.get("error")) and _nf_resp.closed
        ), str(_j))

        def _boom_get(url, **kw):
            raise RuntimeError("upstream boom")
        with mock.patch("requests.get", side_effect=_boom_get):
            _r = client.get("/api/media/proxy",
                            query_string={"url": "https://sns-img-qc.xhscdn.com/err.jpg"})
        _j = _r.get_json() or {}
        chk("media_proxy_upstream_exception_502", (
            _r.status_code == 502 and _j.get("ok") is False
            and "RuntimeError" in str(_j.get("error"))
            and "upstream boom" in str(_j.get("error"))
        ), str(_j))

        # --- W2-B: DNS resolution + private-IP guard (hardened, no upstream) --
        _dns_block_cases = (
            ("loopback_v4", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]),
            ("rfc1918_v4", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))]),
            ("linklocal_metadata", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]),
            ("loopback_v6", [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))]),
            ("v4_mapped_v6", [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 443, 0, 0))]),
            ("unspecified", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("0.0.0.0", 443))]),
            ("multicast", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("224.0.0.1", 443))]),
            ("mixed_public_and_private", [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
            ]),
        )
        for _nm, _infos in _dns_block_cases:
            _dns_seen: list = []
            _dns_reqs: list = []
            def _block_resolver(host, port, *a, _infos=_infos, _seen=_dns_seen, **k):
                _seen.append((host, port))
                return list(_infos)
            def _block_get(url, _reqs=_dns_reqs, **kw):
                _reqs.append(url)
                return _FakeMediaResp(200, {"Content-Type": "image/webp"}, body=b"X")
            with mock.patch("socket.getaddrinfo", side_effect=_block_resolver), \
                    mock.patch("requests.get", side_effect=_block_get):
                _r = client.get("/api/media/proxy", query_string={
                    "url": "https://sns-img-qc.xhscdn.com/dns.jpg",
                })
            _j = _r.get_json() or {}
            chk(f"media_proxy_dns_private_blocked_{_nm}_400", (
                _r.status_code == 400 and _j.get("ok") is False
                and "已拒绝" in str(_j.get("error"))
                and len(_dns_seen) >= 1 and len(_dns_reqs) == 0
            ), f"status={_r.status_code} dns={_dns_seen} upstream={_dns_reqs} body={_j}")

        _dnserr_reqs: list = []
        def _dns_err_resolver(*a, **k):
            raise socket.gaierror("offline: no resolver")
        def _dns_err_get(url, **kw):
            _dnserr_reqs.append(url)
            return _FakeMediaResp(200, {"Content-Type": "image/webp"}, body=b"X")
        with mock.patch("socket.getaddrinfo", side_effect=_dns_err_resolver), \
                mock.patch("requests.get", side_effect=_dns_err_get):
            _r = client.get("/api/media/proxy", query_string={
                "url": "https://sns-img-qc.xhscdn.com/no-dns.jpg",
            })
        _j = _r.get_json() or {}
        chk("media_proxy_dns_resolution_failure_400_no_upstream", (
            _r.status_code == 400 and _j.get("ok") is False
            and "解析失败" in str(_j.get("error")) and len(_dnserr_reqs) == 0
        ), f"status={_r.status_code} upstream={_dnserr_reqs} body={_j}")

        _dns_public_patcher.stop()

        # ------------------------------------------------------------------
        # B) cache_db.ConsoleCacheDB unit tests (isolated temp SQLite file)
        # ------------------------------------------------------------------
        cache_tmp = tempfile.TemporaryDirectory()
        unit_db_path = Path(cache_tmp.name) / "unit_cache.db"
        http_db_path = Path(cache_tmp.name) / "http_cache.db"
        clear_db_path = Path(cache_tmp.name) / "clear_cache.db"
        prev_cache_cfg = srv.app.config.get("CACHE_DB_PATH")
        srv.app.config["CACHE_DB_PATH"] = str(http_db_path)
        try:
            xdb = srv.xcache
            cdb = xdb.ConsoleCacheDB(unit_db_path)

            nid1 = "696900000000000000000001"
            k1, t1, i1 = xdb.build_canonical_key(
                "GET",
                f"https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id={nid1}&xsec_token=SECRET&source=explore",
            )
            k1b, _, _ = xdb.build_canonical_key(
                "GET",
                f"https://edith.xiaohongshu.com/api/sns/v1/note/feed?note_id={nid1}&search_id=rand&xsec_source=pc",
            )
            chk("cache_canonical_note_detail_stable", (
                k1 == f"note_detail:{nid1}" and t1 == "note_detail" and i1 == nid1
                and k1b == k1
            ), f"{k1} / {k1b}")

            k2, t2, i2 = xdb.build_canonical_key(
                "GET",
                f"https://edith.xiaohongshu.com/api/sns/v3/note/comment/sub_comments?note_id={nid1}&comment_id=cid1&start=10&xsec_token=x",
            )
            chk("cache_canonical_sub_comments", (
                k2 == f"sub_comments:{nid1}:cid1:start=10" and t2 == "sub_comments"
                and i2 == f"{nid1}:cid1"
            ), f"{k2} {t2} {i2}")

            k3, t3, i3 = xdb.build_canonical_key(
                "GET",
                f"https://edith.xiaohongshu.com/api/sns/v5/note/comment/list?note_id={nid1}&cursor=20",
            )
            chk("cache_canonical_comment_list_cursor", (
                k3 == f"comment_list:{nid1}:start=20" and t3 == "comment_list" and i3 == nid1
            ), f"{k3}")

            k4, t4, i4 = xdb.build_canonical_key(
                "GET", "https://edith.xiaohongshu.com/api/sns/v3/user/info?target_user_id=uidX"
            )
            chk("cache_canonical_user_info", (
                k4 == "user_info:uidX" and t4 == "user_info" and i4 == "uidX"
            ), f"{k4}")

            k5, t5, i5 = xdb.build_canonical_key(
                "GET", "https://edith.xiaohongshu.com/api/sns/v3/user/me", cluster="intl"
            )
            chk("cache_canonical_user_me_cluster", (
                k5 == "user_me:intl" and t5 == "user_profile" and i5 == "me"
            ), f"{k5}")

            ks1, ts1, is1 = xdb.build_canonical_key(
                "GET",
                "https://edith.xiaohongshu.com/api/sns/v1/search/notes?keyword=%E7%8C%AB&page=2&sort=general&filters=f1&search_id=AAAA",
            )
            ks2, _, _ = xdb.build_canonical_key(
                "GET",
                "https://edith.xiaohongshu.com/api/sns/v1/search/notes?keyword=%E7%8C%AB&page=2&sort=general&filters=f1&search_id=BBBB",
            )
            chk("cache_canonical_search_notes_ignores_search_id", (
                ks1 == ks2 and ts1 == "note_feed" and is1 == "猫"
                and ks1.startswith("search_notes:kw=猫:p=2:sort=general:f=")
            ), f"{ks1} / {ks2}")

            ku, tu, iu = xdb.build_canonical_key(
                "GET", "https://edith.xiaohongshu.com/api/sns/v3/search/user?keyword=%E5%96%B5&page=1"
            )
            chk("cache_canonical_search_user", (
                ku == "search_user:kw=喵:p=1" and tu == "user_list" and iu == "喵"
            ), f"{ku}")

            kh, th, ih = xdb.build_canonical_key(
                "GET", "https://rec.xiaohongshu.com/api/sns/v6/homefeed?num=18"
            )
            chk("cache_canonical_homefeed_default", (
                kh == "homefeed:homefeed_recommend:start=0" and th == "note_feed"
                and ih == "homefeed_recommend:0"
            ), f"{kh}")

            kg1, tg, ig = xdb.build_canonical_key(
                "GET", "https://edith.xiaohongshu.com/api/sns/v1/misc/path?xsec_token=a&t=111&keep=v"
            )
            kg2, _, _ = xdb.build_canonical_key(
                "GET", "https://edith.xiaohongshu.com/api/sns/v1/misc/path?xsec_token=b&t=222&keep=v"
            )
            kg3, _, _ = xdb.build_canonical_key(
                "POST", "https://edith.xiaohongshu.com/api/sns/v1/misc/path?keep=v", body='{"a":1}'
            )
            kg4, _, _ = xdb.build_canonical_key(
                "POST", "https://edith.xiaohongshu.com/api/sns/v1/misc/path?keep=v", body='{"a":2}'
            )
            chk("cache_canonical_generic_fallback", (
                kg1 == kg2 and kg1.startswith("generic:/api/sns/v1/misc/path:")
                and tg == "generic" and ig == "/api/sns/v1/misc/path"
                and kg3 != kg4 and kg3 != kg1
            ), f"{kg1} / {kg2} / {kg3} / {kg4}")

            chk("cache_endpoint_predicate_cacheable", (
                xdb.is_cacheable_endpoint("GET", "https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id=1") is True
                and xdb.is_cacheable_endpoint("POST", "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18") is True
                and xdb.is_cacheable_endpoint("get", "https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id=1") is True
            ))
            _never_cache = (
                "/api/sns/v4/user/login/password", "/api/sns/v1/user/activate",
                "/api/sns/v1/user/refresh_session", "/api/sc/tt",
                "/api/v1/register/android", "/api/v1/profile/android",
                "/api/sns/v1/interaction/like", "/api/sns/v5/comment/post", "/api/sns/v1/follow",
                "/api/sns/v1/like", "/api/sns/v1/collect",
            )
            chk("cache_endpoint_predicate_never_cache_auth", all(
                xdb.is_cacheable_endpoint("GET", "https://edith.xiaohongshu.com" + p) is False
                for p in _never_cache
            ) and xdb.is_cacheable_endpoint("GET", "https://edith.xiaohongshu.com/API/SNS/V1/USER/LOGIN") is False)
            chk("cache_endpoint_predicate_bad_method_root", (
                xdb.is_cacheable_endpoint("PUT", "https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed") is False
                and xdb.is_cacheable_endpoint("DELETE", "https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed") is False
                and xdb.is_cacheable_endpoint("GET", "https://edith.xiaohongshu.com/") is False
                and xdb.is_cacheable_endpoint("GET", "") is False
            ))

            _ok_res = {"ok": True, "status": 200, "json": {"code": 0, "success": True, "data": {}}}
            chk("cache_response_predicate_valid", (
                xdb.is_cacheable_response(_ok_res) is True
                and xdb.is_cacheable_response({"ok": True, "status": 200, "json": {"success": True}}) is True
                and xdb.is_cacheable_response({"ok": True, "status": "200", "json": {"code": 0}}) is True
            ))
            chk("cache_response_predicate_reject_variants", all(
                xdb.is_cacheable_response(bad) is False for bad in (
                    None, {}, {"ok": False, "status": 200, "json": {"code": 0}},
                    {**_ok_res, "dry_run": True}, {**_ok_res, "decoy_406": True},
                    {**_ok_res, "status": 201}, {**_ok_res, "status": 0},
                    {**_ok_res, "json": None}, {**_ok_res, "json": []},
                    {**_ok_res, "json": {"success": False}},
                    {**_ok_res, "json": {"code": -1}},
                )
            ))

            _sh = xdb.sanitize_headers_for_cache({
                "Cookie": "c=1", "Set-Cookie": "s=1", "Authorization": "Bearer x",
                "shield": "sh", "xy-tt": "1", "x-mini-mua": "m", "x-mini-s1": "1",
                "x-mini-s2": "2", "x-mini-sig": "3", "x-mini-gid": "4",
                "xy-common-params": "p", "xy-ter-str": "t",
                "Content-Type": "application/json", "X-Long": "L" * 400,
            })
            chk("cache_sanitize_headers", (
                set(_sh.keys()) == {"Content-Type", "X-Long"}
                and _sh["Content-Type"] == "application/json"
                and len(_sh["X-Long"]) == 300
                and xdb.sanitize_headers_for_cache(None) == {}
                and xdb.sanitize_headers_for_cache("x") == {}
            ), str(sorted(_sh.keys())))

            note_json = {
                "code": 0, "success": True,
                "data": [{
                    "note_list": [{
                        "id": nid1, "title": "离线缓存笔记标题", "desc": "desc",
                        "images_list": [{"url": "https://sns-img-qc.xhscdn.com/cover1.jpg"}],
                        "user": {"nickname": "缓存作者甲"},
                    }],
                    "user": {"nickname": "缓存作者甲"},
                }],
            }
            note_url = f"https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id={nid1}"
            put_meta = cdb.put(
                cache_key=k1, entity_type="note_detail", entity_id=nid1,
                method="GET", url=note_url, cluster="cn", session_name="sess_a",
                status=200, resp_json=note_json,
                request_headers={"Cookie": "secret=1", "X-Trace": "trace-1", "x-mini-s1": "s1"},
                response_headers={"Set-Cookie": "c=1", "X-Resp": "r1"},
            )
            chk("cache_db_put_note_detail", (
                put_meta.get("saved") is True and put_meta.get("cache_key") == k1
                and put_meta.get("entity_type") == "note_detail"
                and put_meta.get("entity_id") == nid1
                and put_meta.get("title") == "离线缓存笔记标题"
                and int(put_meta.get("size_bytes") or 0) > 100
                and isinstance(put_meta.get("updated_at"), float)
            ), str(put_meta)[:300])
            got = cdb.get(k1)
            chk("cache_db_get_note_detail", (
                got is not None and got["cache_key"] == k1
                and got["entity_type"] == "note_detail" and got["entity_id"] == nid1
                and got["title"] == "离线缓存笔记标题"
                and got["cover_url"] == "https://sns-img-qc.xhscdn.com/cover1.jpg"
                and got["author_name"] == "缓存作者甲" and got["item_count"] == 1
                and got["method"] == "GET" and got["cluster"] == "cn"
                and got["session_name"] == "sess_a" and got["status"] == 200
                and got["size_bytes"] == put_meta["size_bytes"]
                and got["json"] == note_json
                and isinstance(got["raw_text"], str)
                and json.loads(got["raw_text"]) == note_json
                and got["hit_count"] == 1 and got["age_seconds"] >= 0
                and got["fetched_at"] > 0 and got["updated_at"] >= got["fetched_at"]
            ), str(got)[:400] if got else "None")
            chk("cache_db_get_sanitized_headers", (
                "Cookie" not in got["request_headers"]
                and got["request_headers"].get("X-Trace") == "trace-1"
                and "x-mini-s1" not in got["request_headers"]
                and "Set-Cookie" not in got["response_headers"]
                and got["response_headers"].get("X-Resp") == "r1"
            ), f"req={got['request_headers']} resp={got['response_headers']}")
            got2 = cdb.get(k1)
            got3 = cdb.get(k1, increment_hit=False)
            chk("cache_db_hit_count_rules", (
                got2["hit_count"] == 2 and got3["hit_count"] == 2
                and got3["cache_key"] == k1
            ), f"{got2['hit_count']} {got3['hit_count']}")
            chk("cache_db_get_missing_none", cdb.get("does:not:exist") is None)

            time.sleep(0.01)
            note_json2 = json.loads(json.dumps(note_json))
            note_json2["data"][0]["note_list"][0]["title"] = "更新后的标题"
            put2 = cdb.put(
                cache_key=k1, entity_type="note_detail", entity_id=nid1,
                method="GET", url=note_url, cluster="cn", session_name="sess_a",
                status=200, resp_json=note_json2,
            )
            got4 = cdb.get(k1, increment_hit=False)
            chk("cache_db_put_upsert_preserves_hit_and_fetched", (
                put2.get("title") == "更新后的标题"
                and got4["title"] == "更新后的标题"
                and got4["hit_count"] == 2
                and got4["fetched_at"] == got["fetched_at"]
                and got4["updated_at"] >= got["updated_at"]
                and got4["json"] == note_json2
            ), f"title={got4['title']} hit={got4['hit_count']}")

            cdb.put(
                cache_key=f"comment_list:{nid1}:start=", entity_type="comment_list",
                entity_id=nid1, method="GET",
                url=f"https://edith.xiaohongshu.com/api/sns/v5/note/comment/list?note_id={nid1}&start=",
                cluster="cn", session_name="", status=200,
                resp_json={"code": 0, "success": True, "data": {"comments": [{
                    "note_id": nid1, "content": "离线评论正文A",
                    "user": {"nickname": "评论作者乙", "avatar": "https://sns-img-qc.xhscdn.com/avatar1.jpg"},
                }]}},
            )
            cdb.put(
                cache_key=f"sub_comments:{nid1}:cid1:start=", entity_type="sub_comments",
                entity_id=f"{nid1}:cid1", method="GET",
                url=f"https://edith.xiaohongshu.com/api/sns/v3/note/comment/sub_comments?note_id={nid1}&comment_id=cid1",
                cluster="cn", session_name="", status=200,
                resp_json={"code": 0, "success": True, "data": {"comments": [{
                    "content": "二级评论正文B", "user": {"nickname": "评论作者丙"},
                }]}},
            )
            cdb.put(
                cache_key="user_info:uid1", entity_type="user_info", entity_id="uid1",
                method="GET",
                url="https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id=uid1",
                cluster="cn", session_name="", status=200,
                resp_json={"code": 0, "success": True, "data": {
                    "userid": "uid1", "red_id": "red1", "nickname": "用户甲",
                    "avatar": "https://sns-img-qc.xhscdn.com/u1.jpg",
                }},
            )
            cdb.put(
                cache_key="user_profile:me", entity_type="user_profile", entity_id="me",
                method="GET", url="https://edith.xiaohongshu.com/api/sns/v3/user/me",
                cluster="cn", session_name="sess_a", status=200,
                resp_json={"code": 0, "success": True, "data": {
                    "nickname": "我自己", "avatar": "https://sns-img-qc.xhscdn.com/me.jpg",
                }},
            )
            cdb.put(
                cache_key="user_list:kw=喵:p=1", entity_type="user_list", entity_id="喵",
                method="GET",
                url="https://edith.xiaohongshu.com/api/sns/v3/search/user?keyword=%E5%96%B5&page=1",
                cluster="cn", session_name="", status=200,
                resp_json={"code": 0, "success": True, "data": {"users": [{
                    "nickname": "用户丁", "avatar": "https://sns-img-qc.xhscdn.com/u4.jpg",
                }]}},
            )
            cdb.put(
                cache_key="homefeed:homefeed_recommend:start=0", entity_type="note_feed",
                entity_id="homefeed_recommend:0", method="GET",
                url="https://rec.xiaohongshu.com/api/sns/v6/homefeed?oid=homefeed_recommend&num=18&start=0",
                cluster="cn", session_name="", status=200,
                resp_json={"code": 0, "success": True, "data": [{
                    "id": nid1, "display_title": "首页推荐笔记",
                    "images_list": [{"url": "https://sns-img-qc.xhscdn.com/f1.jpg"}],
                    "user": {"nickname": "推荐作者"},
                }]},
            )

            li_all = cdb.list_items()
            chk("cache_db_list_all", (
                li_all["total_count"] == 7 and len(li_all["items"]) == 7
                and li_all["db_path"] == str(unit_db_path)
                and li_all["db_file_bytes"] > 0 and li_all["total_bytes"] > 0
                and li_all["by_type"] == {
                    "note_detail": 1, "comment_list": 1, "sub_comments": 1,
                    "user_info": 1, "user_profile": 1, "user_list": 1, "note_feed": 1,
                }
            ), str(li_all.get("by_type")))
            li_comment = cdb.list_items(entity_type="comment")
            chk("cache_db_list_filter_comment_group", (
                len(li_comment["items"]) == 2
                and {it["entity_type"] for it in li_comment["items"]} == {"comment_list", "sub_comments"}
            ), str([it["entity_type"] for it in li_comment["items"]]))
            li_user = cdb.list_items(entity_type="user")
            chk("cache_db_list_filter_user_group", (
                len(li_user["items"]) == 3
                and {it["entity_type"] for it in li_user["items"]} == {"user_info", "user_profile", "user_list"}
            ), str([it["entity_type"] for it in li_user["items"]]))
            li_nd = cdb.list_items(entity_type="note_detail")
            chk("cache_db_list_filter_exact_type", (
                len(li_nd["items"]) == 1 and li_nd["items"][0]["cache_key"] == k1
            ))
            li_q_title = cdb.list_items(q="更新后的标题")
            chk("cache_db_list_search_title", (
                len(li_q_title["items"]) == 1 and li_q_title["items"][0]["cache_key"] == k1
            ))
            li_q_author = cdb.list_items(q="评论作者乙")
            chk("cache_db_list_search_author", (
                len(li_q_author["items"]) == 1
                and li_q_author["items"][0]["entity_type"] == "comment_list"
            ))
            li_q_id = cdb.list_items(q="uid1")
            chk("cache_db_list_search_entity_id_or_url", (
                len(li_q_id["items"]) >= 1
                and any(it["entity_id"] == "uid1" for it in li_q_id["items"])
            ))
            li_q_none = cdb.list_items(q="不存在的关键词zzz")
            chk("cache_db_list_search_empty", (
                li_q_none["items"] == [] and li_q_none["total_count"] == 7
            ))
            li_lim = cdb.list_items(limit=2)
            chk("cache_db_list_limit", (
                len(li_lim["items"]) == 2 and li_lim["total_count"] == 7
            ))
            li_lim_big = cdb.list_items(limit=99999)
            chk("cache_db_list_limit_clamped", len(li_lim_big["items"]) == 7)
            li_all_alias = cdb.list_items(entity_type="all")
            chk("cache_db_list_entity_all_alias", len(li_all_alias["items"]) == 7)
            li_unknown = cdb.list_items(entity_type="nonexistent_type")
            chk("cache_db_list_unknown_type_empty", li_unknown["items"] == [])
            it_nd = [it for it in li_all["items"] if it["cache_key"] == k1][0]
            chk("cache_db_list_item_shape", (
                {"cache_key", "entity_type", "entity_id", "title", "cover_url",
                 "author_name", "item_count", "method", "url", "cluster",
                 "session_name", "status", "size_bytes", "fetched_at",
                 "updated_at", "age_seconds", "hit_count"} <= set(it_nd.keys())
                and it_nd["hit_count"] == 2
                and it_nd["title"] == "更新后的标题"
            ), str(it_nd)[:300])

            lb = cdb.lookup_batch(note_ids=[nid1, "missingnote", "  "], user_ids=["uid1", "missinguser"])
            notes_map = lb["notes"]
            users_map = lb["users"]
            chk("cache_db_lookup_batch_notes", (
                nid1 in notes_map
                and notes_map[nid1].get("has_detail") is True
                and notes_map[nid1].get("detail_key") == k1
                and notes_map[nid1].get("detail_images") == 1
                and notes_map[nid1].get("detail_age_s") >= 0
                and notes_map[nid1].get("has_comments") is True
                and notes_map[nid1].get("comments_key") == f"comment_list:{nid1}:start="
                and notes_map[nid1].get("comments_count") == 1
                and "missingnote" not in notes_map and "" not in notes_map
            ), str(notes_map)[:400])
            chk("cache_db_lookup_batch_users", (
                "uid1" in users_map
                and users_map["uid1"].get("key") == "user_info:uid1"
                and users_map["uid1"].get("title") == "用户：用户甲"
                and users_map["uid1"].get("age_s") >= 0
                and "missinguser" not in users_map
            ), str(users_map)[:300])
            chk("cache_db_lookup_batch_empty", cdb.lookup_batch() == {"notes": {}, "users": {}})
            lb_many = cdb.lookup_batch(note_ids=[f"n{i}" for i in range(250)])
            chk("cache_db_lookup_batch_capped_200", lb_many == {"notes": {}, "users": {}})

            chk("cache_db_delete_missing_false", cdb.delete("no:such:key") is False)
            del_key = "user_list:kw=喵:p=1"
            chk("cache_db_delete_existing_true", (
                cdb.delete(del_key) is True and cdb.get(del_key) is None
            ))
            li_after_del = cdb.list_items()
            chk("cache_db_delete_reflected_in_list", (
                li_after_del["total_count"] == 6
                and all(it["cache_key"] != del_key for it in li_after_del["items"])
            ))

            clear_db = xdb.ConsoleCacheDB(clear_db_path)
            def _mk_clear_row(key, etype):
                clear_db.put(
                    cache_key=key, entity_type=etype, entity_id="e", method="GET",
                    url="https://edith.xiaohongshu.com/api/sns/v1/misc/x",
                    cluster="cn", session_name="", status=200,
                    resp_json={"code": 0, "success": True, "data": {"k": key}},
                )
            _mk_clear_row("a:1", "note_detail")
            _mk_clear_row("a:2", "note_detail")
            _mk_clear_row("b:1", "user_info")
            old_ts = time.time() - 7200
            _conn = sqlite3.connect(str(clear_db_path))
            _conn.execute("UPDATE api_cache SET updated_at = ? WHERE cache_key IN ('a:1', 'b:1')", (old_ts,))
            _conn.commit()
            _conn.close()
            del_old = clear_db.clear(older_than_hours=1)
            chk("cache_db_clear_older_than_hours", (
                del_old == 2 and clear_db.stats()["count"] == 1
                and clear_db.get("a:2", increment_hit=False) is not None
                and clear_db.get("a:1", increment_hit=False) is None
            ), f"deleted={del_old} stats={clear_db.stats()}")
            chk("cache_db_clear_entity_type_missing", (
                clear_db.clear(entity_type="user_info") == 0
                and clear_db.stats()["count"] == 1
            ))
            _mk_clear_row("b:1", "user_info")
            _mk_clear_row("c:1", "note_feed")
            del_type = clear_db.clear(entity_type="user_info")
            chk("cache_db_clear_entity_type", (
                del_type == 1
                and clear_db.get("a:2", increment_hit=False) is not None
                and clear_db.get("c:1", increment_hit=False) is not None
                and clear_db.get("b:1", increment_hit=False) is None
            ), f"deleted={del_type}")
            del_rest = clear_db.clear()
            chk("cache_db_clear_all", (
                del_rest == 2 and clear_db.stats() == {"count": 0, "total_bytes": 0}
                and clear_db.list_items()["items"] == []
            ), f"deleted={del_rest} stats={clear_db.stats()}")
            _mk_clear_row("d:1", "generic")
            _mk_clear_row("d:2", "generic")
            del_alias = clear_db.clear(entity_type="all")
            chk("cache_db_clear_entity_all_alias", (
                del_alias == 2 and clear_db.stats()["count"] == 0
            ))

            # ------------------------------------------------------------------
            # B2) HTTP /api/cache/* routes with isolated CACHE_DB_PATH
            # ------------------------------------------------------------------
            nid_http = "697000000000000000000111"
            uid_http = "5f00000000000000000000aa"
            note_http_json = {
                "code": 0, "success": True,
                "data": [{
                    "note_list": [{
                        "id": nid_http, "title": "HTTP缓存笔记", "desc": "http desc",
                        "images_list": [{"url": "https://sns-img-qc.xhscdn.com/httpcover.jpg"}],
                        "user": {"nickname": "HTTP作者"},
                    }],
                    "user": {"nickname": "HTTP作者"},
                }],
            }
            note_http_url = (
                f"https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id={nid_http}"
                "&source=explore&page=1&num=10"
            )

            r_sm_bad1 = client.post("/api/cache/save_manual", json={})
            chk("cache_route_save_manual_missing_json_400", (
                r_sm_bad1.status_code == 400
                and (r_sm_bad1.get_json() or {}).get("ok") is False
                and "json" in str((r_sm_bad1.get_json() or {}).get("error"))
            ), str(r_sm_bad1.get_json()))
            r_sm_bad2 = client.post("/api/cache/save_manual", json={"json": ["not", "object"]})
            chk("cache_route_save_manual_non_object_json_400", (
                r_sm_bad2.status_code == 400
                and (r_sm_bad2.get_json() or {}).get("ok") is False
            ))
            r_sm_auth = client.post("/api/cache/save_manual", json={
                "json": {"code": 0, "success": True, "data": {}},
                "url": "https://edith.xiaohongshu.com/api/sns/v1/user/login",
            })
            chk("cache_route_save_manual_auth_endpoint_400", (
                r_sm_auth.status_code == 400
                and (r_sm_auth.get_json() or {}).get("ok") is False
                and "禁止" in str((r_sm_auth.get_json() or {}).get("error"))
            ), str(r_sm_auth.get_json()))

            r_sm_nd = client.post("/api/cache/save_manual", json={
                "json": note_http_json, "url": note_http_url, "method": "get",
            })
            j_sm_nd = r_sm_nd.get_json() or {}
            c_nd = j_sm_nd.get("cache") or {}
            chk("cache_route_save_manual_note_detail", (
                r_sm_nd.status_code == 200 and j_sm_nd.get("ok") is True
                and c_nd.get("hit") is False and c_nd.get("saved") is True
                and c_nd.get("cache_key") == f"note_detail:{nid_http}"
                and c_nd.get("entity_type") == "note_detail"
                and c_nd.get("entity_id") == nid_http
                and c_nd.get("title") == "HTTP缓存笔记"
                and int(c_nd.get("size_bytes") or 0) > 0
            ), str(j_sm_nd)[:300])

            wrapper_json = {
                "summary": {"note": "wrapped"},
                "response": {"code": 0, "success": True, "data": {"comments": [{
                    "note_id": nid_http, "content": "包装评论内容",
                    "user": {"nickname": "包装评论者"},
                }]}},
            }
            r_sm_wrap = client.post("/api/cache/save_manual", json={
                "json": wrapper_json, "url": "local://preview",
            })
            c_wrap = (r_sm_wrap.get_json() or {}).get("cache") or {}
            chk("cache_route_save_manual_unwraps_cli_wrapper", (
                r_sm_wrap.status_code == 200
                and c_wrap.get("cache_key") == f"comment_list:{nid_http}:start="
                and c_wrap.get("entity_type") == "comment_list"
                and c_wrap.get("entity_id") == nid_http
                and str(c_wrap.get("title") or "").startswith("评论列表 (1 条)")
            ), str(c_wrap)[:300])

            local_note = {
                "code": 0, "success": True,
                "data": [{"note_list": [{
                    "id": "localnote001", "title": "本地预览笔记",
                    "images_list": [{"url": "https://sns-img-qc.xhscdn.com/localcover.jpg"}],
                    "user": {"nickname": "本地作者"},
                }]}],
            }
            r_sm_local = client.post("/api/cache/save_manual", json={
                "json": local_note, "url": "local://preview",
            })
            c_local = (r_sm_local.get_json() or {}).get("cache") or {}
            chk("cache_route_save_manual_local_preview_note", (
                r_sm_local.status_code == 200
                and c_local.get("cache_key") == "note_detail:localnote001"
                and c_local.get("entity_type") == "note_detail"
                and c_local.get("title") == "本地预览笔记"
            ), str(c_local)[:300])

            r_sm_user = client.post("/api/cache/save_manual", json={
                "json": {"code": 0, "success": True, "data": {"userid": uid_http, "nickname": "HTTP用户"}},
                "url": f"https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id={uid_http}",
            })
            c_user = (r_sm_user.get_json() or {}).get("cache") or {}
            chk("cache_route_save_manual_user_info", (
                r_sm_user.status_code == 200
                and c_user.get("cache_key") == f"user_info:{uid_http}"
                and c_user.get("entity_type") == "user_info"
                and c_user.get("title") == "用户：HTTP用户"
            ), str(c_user)[:300])

            r_sm_gen = client.post("/api/cache/save_manual", json={
                "json": {"code": 0, "success": True, "data": {"foo": "bar"}},
                "url": "local://preview",
            })
            c_gen = (r_sm_gen.get_json() or {}).get("cache") or {}
            chk("cache_route_save_manual_generic_local", (
                r_sm_gen.status_code == 200
                and c_gen.get("entity_type") == "generic"
                and str(c_gen.get("cache_key") or "").startswith("manual:manual_")
                and c_gen.get("saved") is True
            ), str(c_gen)[:300])

            r_ls = client.get("/api/cache/list")
            j_ls = r_ls.get_json() or {}
            chk("cache_route_list_ok", (
                r_ls.status_code == 200 and j_ls.get("ok") is True
                and j_ls.get("total_count") == 5 and len(j_ls.get("items") or []) == 5
                and j_ls.get("by_type") == {
                    "note_detail": 2, "comment_list": 1, "user_info": 1, "generic": 1,
                }
                and isinstance(j_ls.get("total_bytes"), int)
                and isinstance(j_ls.get("db_file_bytes"), int)
                and j_ls.get("db_path") == str(http_db_path)
            ), str(j_ls.get("by_type")))

            r_lsq = client.get("/api/cache/list", query_string={"q": "HTTP缓存笔记"})
            j_lsq = r_lsq.get_json() or {}
            chk("cache_route_list_q_search", (
                r_lsq.status_code == 200 and j_lsq.get("total_count") == 5
                and len(j_lsq.get("items") or []) == 1
                and j_lsq["items"][0]["cache_key"] == f"note_detail:{nid_http}"
            ), str(j_lsq)[:300])
            r_lst = client.get("/api/cache/list", query_string={"entity_type": "user"})
            j_lst = r_lst.get_json() or {}
            chk("cache_route_list_entity_type_filter", (
                r_lst.status_code == 200 and len(j_lst.get("items") or []) == 1
                and j_lst["items"][0]["entity_type"] == "user_info"
            ))
            r_lsl = client.get("/api/cache/list", query_string={"limit": "2"})
            chk("cache_route_list_limit", (
                r_lsl.status_code == 200 and len((r_lsl.get_json() or {}).get("items") or []) == 2
            ))
            r_lsbadlim = client.get("/api/cache/list", query_string={"limit": "abc"})
            chk("cache_route_list_bad_limit_fallback", (
                r_lsbadlim.status_code == 200
                and (r_lsbadlim.get_json() or {}).get("ok") is True
                and len((r_lsbadlim.get_json() or {}).get("items") or []) == 5
            ))

            # W2-B: LIKE wildcards in q are escaped -> literal matching only.
            r_lsq_pct = client.get("/api/cache/list", query_string={"q": "%"})
            j_lsq_pct = r_lsq_pct.get_json() or {}
            chk("cache_route_list_q_percent_escaped_literal", (
                r_lsq_pct.status_code == 200 and j_lsq_pct.get("ok") is True
                and len(j_lsq_pct.get("items") or []) == 0
                and j_lsq_pct.get("total_count") == 5
            ), str(j_lsq_pct)[:300])
            # W2-B: every seeded row legitimately contains a literal "_" in its
            # searched fields (url note_id= / user_id= / source=explore_feed,
            # entity_id/title manual_...). Add one control row that has NO "_" in
            # title / author_name / entity_id / url: it must never match q="_".
            _clean_key = "plain:plainrecord77"
            _clean_now = time.time()
            _conn_clean = sqlite3.connect(str(http_db_path))
            _conn_clean.execute(
                "INSERT INTO api_cache ("
                "cache_key, entity_type, entity_id, title, cover_url, author_name, "
                "item_count, method, url, cluster, session_name, status, size_bytes, "
                "response_json, request_headers_json, response_headers_json, "
                "fetched_at, updated_at, hit_count"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _clean_key, "generic", "plain777", "无下划线对照记录", "",
                    "对照作者", 0, "GET", "local://plain", "cn", "", 200, 17,
                    '{"code":0}', "{}", "{}", _clean_now, _clean_now, 0,
                ),
            )
            _conn_clean.commit()
            _conn_clean.close()
            try:
                _j_ls_all = client.get("/api/cache/list").get_json() or {}
                _all_items = _j_ls_all.get("items") or []
                _searched_fields = ("title", "author_name", "entity_id", "url")
                _expected_under_keys = sorted(
                    it["cache_key"] for it in _all_items
                    if any("_" in str(it.get(f) or "") for f in _searched_fields)
                )
                r_lsq_clean = client.get("/api/cache/list",
                                         query_string={"q": "无下划线对照记录"})
                j_lsq_clean = r_lsq_clean.get_json() or {}
                _clean_items = j_lsq_clean.get("items") or []
                r_lsq_under = client.get("/api/cache/list", query_string={"q": "_"})
                j_lsq_under = r_lsq_under.get_json() or {}
                _und_items = j_lsq_under.get("items") or []
                _und_keys = sorted(it["cache_key"] for it in _und_items)
                chk("cache_route_list_q_underscore_escaped_literal", (
                    r_lsq_under.status_code == 200 and j_lsq_under.get("ok") is True
                    and _j_ls_all.get("total_count") == 6
                    and len(_clean_items) == 1
                    and _clean_items[0].get("cache_key") == _clean_key
                    and _clean_key not in _und_keys
                    and len(_und_items) == 5
                    and _und_keys == _expected_under_keys
                    and all(
                        any("_" in str(it.get(f) or "") for f in _searched_fields)
                        for it in _und_items
                    )
                    and any(
                        "manual_" in str(it.get("entity_id") or "")
                        for it in _und_items
                    )
                ), str(j_lsq_under)[:300])
            finally:
                _conn_clean = sqlite3.connect(str(http_db_path))
                _conn_clean.execute(
                    "DELETE FROM api_cache WHERE cache_key = ?", (_clean_key,),
                )
                _conn_clean.commit()
                _conn_clean.close()
            _j_ls_after_clean = client.get("/api/cache/list").get_json() or {}
            chk("cache_route_list_clean_control_row_removed", (
                _j_ls_after_clean.get("total_count") == 5
                and _clean_key not in {
                    it.get("cache_key") for it in (_j_ls_after_clean.get("items") or [])
                }
            ), str(_j_ls_after_clean.get("total_count")))
            r_lsq_backslash = client.get("/api/cache/list", query_string={"q": "\\"})
            j_lsq_backslash = r_lsq_backslash.get_json() or {}
            chk("cache_route_list_q_backslash_escaped_literal", (
                r_lsq_backslash.status_code == 200 and j_lsq_backslash.get("ok") is True
                and len(j_lsq_backslash.get("items") or []) == 0
            ), str(j_lsq_backslash)[:300])

            # W2-B: limit=0 / negative clamped to 1 (not silently defaulted to 80).
            r_lsl0 = client.get("/api/cache/list", query_string={"limit": "0"})
            chk("cache_route_list_limit_zero_clamped_to_one", (
                r_lsl0.status_code == 200
                and len((r_lsl0.get_json() or {}).get("items") or []) == 1
            ), str(r_lsl0.get_json())[:200])
            r_lslneg = client.get("/api/cache/list", query_string={"limit": "-5"})
            chk("cache_route_list_limit_negative_clamped_to_one", (
                r_lslneg.status_code == 200
                and len((r_lslneg.get_json() or {}).get("items") or []) == 1
            ), str(r_lslneg.get_json())[:200])
            r_lslbig = client.get("/api/cache/list", query_string={"limit": "9999"})
            chk("cache_route_list_limit_upper_clamped", (
                r_lslbig.status_code == 200
                and len((r_lslbig.get_json() or {}).get("items") or []) == 5
            ), str(r_lslbig.get_json())[:200])

            r_it = client.get("/api/cache/item", query_string={"key": f"note_detail:{nid_http}"})
            j_it = r_it.get_json() or {}
            c_it = j_it.get("cache") or {}
            chk("cache_route_item_ok", (
                r_it.status_code == 200 and j_it.get("ok") is True
                and j_it.get("dry_run") is False and j_it.get("status") == 200
                and j_it.get("decoy_406") is False and j_it.get("method") == "GET"
                and j_it.get("json") == note_http_json
                and isinstance(j_it.get("raw_text"), str)
                and int(j_it.get("size_bytes") or 0) > 0
                and (j_it.get("oracle") or {}).get("engine") == "sqlite_cache"
                and (j_it.get("proxy") or {}).get("masked") == "本地缓存"
                and c_it.get("hit") is True and c_it.get("saved") is True
                and c_it.get("cache_key") == f"note_detail:{nid_http}"
                and c_it.get("entity_type") == "note_detail"
                and c_it.get("entity_id") == nid_http
                and c_it.get("title") == "HTTP缓存笔记"
                and c_it.get("hit_count") == 1 and c_it.get("age_seconds") >= 0
                and isinstance(c_it.get("fetched_at"), (int, float))
                and isinstance(c_it.get("updated_at"), (int, float))
            ), str(j_it)[:400])
            r_it0 = client.get("/api/cache/item", query_string={
                "key": f"note_detail:{nid_http}", "hit": "0",
            })
            r_it1 = client.get("/api/cache/item", query_string={
                "key": f"note_detail:{nid_http}", "hit": "1",
            })
            chk("cache_route_item_hit_param", (
                ((r_it0.get_json() or {}).get("cache") or {}).get("hit_count") == 1
                and ((r_it1.get_json() or {}).get("cache") or {}).get("hit_count") == 2
            ), f"hit0={(r_it0.get_json() or {}).get('cache')} hit1={(r_it1.get_json() or {}).get('cache')}")
            r_it_missing = client.get("/api/cache/item")
            chk("cache_route_item_missing_key_400", (
                r_it_missing.status_code == 400
                and (r_it_missing.get_json() or {}).get("ok") is False
                and "缺少 key" in str((r_it_missing.get_json() or {}).get("error"))
            ))
            r_it_404 = client.get("/api/cache/item", query_string={"key": "no-such-key"})
            chk("cache_route_item_unknown_404", (
                r_it_404.status_code == 404
                and (r_it_404.get_json() or {}).get("ok") is False
                and "未找到" in str((r_it_404.get_json() or {}).get("error"))
            ))

            r_lb = client.post("/api/cache/lookup_batch", json={
                "note_ids": [nid_http, "nope"], "user_ids": [uid_http, "nouser"],
            })
            j_lb = r_lb.get_json() or {}
            _lbn = (j_lb.get("notes") or {}).get(nid_http) or {}
            _lbu = (j_lb.get("users") or {}).get(uid_http) or {}
            chk("cache_route_lookup_batch_ok", (
                r_lb.status_code == 200 and j_lb.get("ok") is True
                and _lbn.get("has_detail") is True
                and _lbn.get("detail_key") == f"note_detail:{nid_http}"
                and _lbn.get("has_comments") is True
                and _lbn.get("comments_key") == f"comment_list:{nid_http}:start="
                and "nope" not in (j_lb.get("notes") or {})
                and _lbu.get("key") == f"user_info:{uid_http}"
                and _lbu.get("title") == "用户：HTTP用户"
                and "nouser" not in (j_lb.get("users") or {})
            ), str(j_lb)[:400])
            r_lb_bad = client.post("/api/cache/lookup_batch", json={"note_ids": "bad", "user_ids": 123})
            chk("cache_route_lookup_batch_tolerant_bad_types", (
                r_lb_bad.status_code == 200
                and (r_lb_bad.get_json() or {}).get("ok") is True
                and (r_lb_bad.get_json() or {}).get("notes") == {}
                and (r_lb_bad.get_json() or {}).get("users") == {}
            ), str(r_lb_bad.get_json()))
            r_lb_none = client.post("/api/cache/lookup_batch", data="not-json",
                                    content_type="text/plain")
            chk("cache_route_lookup_batch_non_json_body", (
                r_lb_none.status_code == 200
                and (r_lb_none.get_json() or {}).get("ok") is True
                and (r_lb_none.get_json() or {}).get("notes") == {}
            ))

            r_del_missing = client.delete("/api/cache/item")
            chk("cache_route_delete_missing_key_400", (
                r_del_missing.status_code == 400
                and (r_del_missing.get_json() or {}).get("ok") is False
            ))
            r_del = client.delete("/api/cache/item", query_string={"key": f"note_detail:{nid_http}"})
            j_del = r_del.get_json() or {}
            chk("cache_route_delete_item_query_key", (
                r_del.status_code == 200 and j_del.get("ok") is True
                and j_del.get("deleted") is True
                and j_del.get("key") == f"note_detail:{nid_http}"
            ), str(j_del))
            r_del_again = client.delete("/api/cache/item", query_string={"key": f"note_detail:{nid_http}"})
            chk("cache_route_delete_item_second_false", (
                r_del_again.status_code == 200
                and (r_del_again.get_json() or {}).get("deleted") is False
            ))
            r_del_body = client.delete("/api/cache/item", json={"key": f"comment_list:{nid_http}:start="})
            chk("cache_route_delete_item_json_body_key", (
                r_del_body.status_code == 200
                and (r_del_body.get_json() or {}).get("deleted") is True
                and (r_del_body.get_json() or {}).get("key") == f"comment_list:{nid_http}:start="
            ), str(r_del_body.get_json()))
            r_ls2 = client.get("/api/cache/list").get_json() or {}
            chk("cache_route_list_reflects_deletes", (
                r_ls2.get("total_count") == 3
                and all(it["cache_key"] not in (
                    f"note_detail:{nid_http}", f"comment_list:{nid_http}:start=",
                ) for it in (r_ls2.get("items") or []))
            ), str(r_ls2.get("by_type")))

            r_clr_bad = client.post("/api/cache/clear", json={"older_than_hours": "abc"})
            chk("cache_route_clear_bad_older_400", (
                r_clr_bad.status_code == 400
                and (r_clr_bad.get_json() or {}).get("ok") is False
                and "older_than_hours" in str((r_clr_bad.get_json() or {}).get("error"))
            ), str(r_clr_bad.get_json()))
            r_clr_type = client.post("/api/cache/clear", json={"entity_type": "note_detail"})
            j_clr_type = r_clr_type.get_json() or {}
            chk("cache_route_clear_entity_type", (
                r_clr_type.status_code == 200 and j_clr_type.get("ok") is True
                and j_clr_type.get("deleted") == 1
            ), str(j_clr_type))
            r_ls3 = client.get("/api/cache/list").get_json() or {}
            chk("cache_route_clear_entity_type_remaining", (
                r_ls3.get("total_count") == 2
                and set((r_ls3.get("by_type") or {}).keys()) == {"user_info", "generic"}
            ), str(r_ls3.get("by_type")))
            r_clr_fresh = client.post("/api/cache/clear", json={"older_than_hours": 1})
            chk("cache_route_clear_older_than_none_deleted", (
                r_clr_fresh.status_code == 200
                and (r_clr_fresh.get_json() or {}).get("deleted") == 0
            ), str(r_clr_fresh.get_json()))
            _conn2 = sqlite3.connect(str(http_db_path))
            _conn2.execute("UPDATE api_cache SET updated_at = ?", (time.time() - 7200,))
            _conn2.commit()
            _conn2.close()
            r_clr_old = client.post("/api/cache/clear", json={"older_than_hours": "1"})
            chk("cache_route_clear_older_than_deletes_old", (
                r_clr_old.status_code == 200
                and (r_clr_old.get_json() or {}).get("deleted") == 2
            ), str(r_clr_old.get_json()))
            r_ls4 = client.get("/api/cache/list").get_json() or {}
            chk("cache_route_clear_older_than_empty_after", (
                r_ls4.get("total_count") == 0 and r_ls4.get("items") == []
            ), str(r_ls4)[:200])

            client.post("/api/cache/save_manual", json={
                "json": {"code": 0, "success": True, "data": {"foo": 2}},
                "url": "local://preview",
            })
            client.post("/api/cache/save_manual", json={
                "json": {"code": 0, "success": True, "data": {"comments": [{"note_id": "cnid9", "content": "c"}]}},
                "url": "local://preview",
            })
            r_clr_all = client.post("/api/cache/clear", json={})
            chk("cache_route_clear_all", (
                r_clr_all.status_code == 200
                and (r_clr_all.get_json() or {}).get("deleted") == 2
                and (client.get("/api/cache/list").get_json() or {}).get("total_count") == 0
            ), str(r_clr_all.get_json()))
            r_clr_nobody = client.post("/api/cache/clear")
            chk("cache_route_clear_empty_body_ok", (
                r_clr_nobody.status_code == 200
                and (r_clr_nobody.get_json() or {}).get("ok") is True
                and (r_clr_nobody.get_json() or {}).get("deleted") == 0
            ))

            # --- /api/xhs/call auto-cache write + sqlite hit --------------------
            auto_nid = "697000000000000000000222"
            auto_url = (
                f"https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id={auto_nid}"
                "&source=explore&page=1&num=10"
            )
            exec_calls = []
            def _fake_signed_call(**kw):
                exec_calls.append(kw)
                return {
                    "ok": True, "dry_run": False, "status": 200, "decoy_406": False,
                    "url": kw.get("url") or auto_url, "method": kw.get("method") or "GET",
                    "total_ms": 7, "sign_ms": 1, "size_bytes": 42,
                    "json": {
                        "code": 0, "success": True,
                        "data": [{
                            "note_list": [{
                                "id": auto_nid, "title": "自动缓存笔记",
                                "images_list": [{"url": "https://sns-img-qc.xhscdn.com/auto.jpg"}],
                                "user": {"nickname": "自动作者"},
                            }],
                            "user": {"nickname": "自动作者"},
                        }],
                    },
                    "raw_text": "{}",
                    "request_headers": {"Cookie": "sid=secret", "X-Client-Trace": "t1"},
                    "response_headers": {"Set-Cookie": "s=1", "X-Srv": "ok"},
                    "oracle": {"cluster": "cn"},
                    "proxy": {"active": False, "masked": "直连"},
                }
            with mock.patch.object(srv, "_execute_signed_call", side_effect=_fake_signed_call):
                r_auto1 = client.post("/api/xhs/call", json={
                    "method": "GET", "url": auto_url, "sign_mode": "pure",
                    "guest_mode": True, "use_cache": True,
                })
                r_auto2 = client.post("/api/xhs/call", json={
                    "method": "GET", "url": auto_url, "sign_mode": "pure",
                    "guest_mode": True, "use_cache": True,
                })
            j_auto1 = r_auto1.get_json() or {}
            j_auto2 = r_auto2.get_json() or {}
            c_auto1 = j_auto1.get("cache") or {}
            c_auto2 = j_auto2.get("cache") or {}
            chk("cache_call_autosave_then_hit", (
                r_auto1.status_code == 200 and r_auto2.status_code == 200
                and c_auto1.get("hit") is False and c_auto1.get("saved") is True
                and c_auto1.get("cache_key") == f"note_detail:{auto_nid}"
                and c_auto1.get("title") == "自动缓存笔记"
                and c_auto2.get("hit") is True and c_auto2.get("hit_count") == 1
                and c_auto2.get("cache_key") == f"note_detail:{auto_nid}"
                and len(exec_calls) == 1
            ), f"exec={len(exec_calls)} c1={c_auto1} c2={c_auto2}")
            chk("cache_call_hit_returns_sanitized_headers", (
                "Cookie" not in (j_auto2.get("request_headers") or {})
                and (j_auto2.get("request_headers") or {}).get("X-Client-Trace") == "t1"
                and "Set-Cookie" not in (j_auto2.get("response_headers") or {})
                and (j_auto2.get("response_headers") or {}).get("X-Srv") == "ok"
                and (j_auto2.get("oracle") or {}).get("engine") == "sqlite_cache"
                and (j_auto2.get("proxy") or {}).get("masked") == "本地缓存"
                and (((j_auto2.get("json") or {}).get("data") or [{}])[0]
                     .get("note_list", [{}])[0].get("title") == "自动缓存笔记")
            ), str(j_auto2.get("request_headers"))[:200])
            r_auto_item = client.get("/api/cache/item", query_string={
                "key": f"note_detail:{auto_nid}", "hit": "0",
            })
            chk("cache_call_autosave_persisted", (
                r_auto_item.status_code == 200
                and (r_auto_item.get_json() or {}).get("ok") is True
                and ((r_auto_item.get_json() or {}).get("cache") or {}).get("hit_count") == 1
            ), str(r_auto_item.get_json())[:300])
        finally:
            with srv._CACHE_DB_LOCK:
                srv._CACHE_DBS.pop(str(http_db_path), None)
                srv._CACHE_DBS.pop(str(unit_db_path), None)
                srv._CACHE_DBS.pop(str(clear_db_path), None)
            if prev_cache_cfg is None:
                srv.app.config.pop("CACHE_DB_PATH", None)
            else:
                srv.app.config["CACHE_DB_PATH"] = prev_cache_cfg
            cache_tmp.cleanup()

        # ------------------------------------------------------------------
        # C) visualizer.js / index.html / app.js static mount contract
        # ------------------------------------------------------------------
        vis_js = (ROOT / "app-web" / "static" / "visualizer.js").read_text(encoding="utf-8")
        app_js = (ROOT / "app-web" / "static" / "app.js").read_text(encoding="utf-8")
        style_css = (ROOT / "app-web" / "static" / "style.css").read_text(encoding="utf-8")
        index_html = (ROOT / "app-web" / "templates" / "index.html").read_text(encoding="utf-8")

        chk("visualizer_js_nonempty", (
            len(vis_js) > 50000 and "window.XhsResponseVisualizer" in vis_js
        ), f"len={len(vis_js)}")
        chk("index_includes_style_css", '<link rel="stylesheet" href="/static/style.css"' in index_html)
        chk("index_includes_visualizer_js", '<script src="/static/visualizer.js"></script>' in index_html)
        chk("index_includes_app_js", '<script src="/static/app.js"></script>' in index_html)
        chk("index_script_order_visualizer_before_app", (
            0 < index_html.index("/static/visualizer.js") < index_html.index("/static/app.js")
        ))
        for _tok in (
            "apiRespVisual", "resp-tab-visual", "apiCacheBanner", "cacheList",
            "cacheSearch", "cacheFilterChips", "cacheStatsLine", "cacheCountBadge",
            "visTabBadge", "jsonSearchInput", 'data-side-tab="cache"',
            'data-resp-tab="visual"',
        ):
            chk(f"index_visualizer_contract_{_tok}", _tok in index_html)

        _m_exp = re.search(r"global\.XhsResponseVisualizer\s*=\s*\{(.*?)\};", vis_js, re.S)
        _export_keys = set(re.findall(r"\b([A-Za-z_]\w*)\s*,", _m_exp.group(1))) if _m_exp else set()
        _required_exports = {
            "render", "getUiState", "setCacheHints", "analyzeResponse",
            "renderJsonTreeHtml", "openLightbox", "closeLightbox",
            "normalizeImageObject", "buildMediaProxyUrl", "formatAgeShort", "_onImgError",
        }
        chk("visualizer_exports_complete", (
            _required_exports <= _export_keys
        ), f"missing={sorted(_required_exports - _export_keys)}")
        _app_refs = set(re.findall(r"XhsResponseVisualizer\.([A-Za-z_]\w*)", app_js))
        chk("appjs_visualizer_refs_consistent", (
            len(_app_refs) >= 5 and _app_refs <= _export_keys
        ), f"unresolved={sorted(_app_refs - _export_keys)}")
        chk("appjs_visualizer_refs_present", (
            {"render", "setCacheHints", "renderJsonTreeHtml", "normalizeImageObject",
             "formatAgeShort", "getUiState", "openLightbox", "_onImgError"} <= _app_refs
        ), str(sorted(_app_refs)))
        chk("appjs_no_sms_or_register_code", (
            "-13002" not in app_js
            and "btnSmsSend" not in app_js
            and "sessionOnboardingModal" not in app_js
            and "VoIP" not in app_js and "虚拟号" not in app_js and "接码" not in app_js
        ), "")
        chk("index_no_13002_voip_attribution", (
            "VoIP" not in index_html and "虚拟号" not in index_html
            and "-13002" not in index_html
        ), "")
        chk("visualizer_media_proxy_contract", (
            "function buildMediaProxyUrl" in vis_js
            and "`/api/media/proxy?${qs.toString()}`" in vis_js
            and 'qs.set("url", rawUrl)' in vis_js
            and 'qs.set("fileid"' in vis_js
            and 'qs.set("format", fmt)' in vis_js
            and 'startsWith("/api/media/proxy?")' in vis_js
        ))
        chk("visualizer_format_rewrite_contract", (
            r"/\/format\/(?:heif|heic|rvif|avif)" in vis_js
            and "rewriteImgFormat" in vis_js
        ))
        chk("appjs_cache_routes_contract", all(
            p in app_js for p in (
                "/api/cache/list", "/api/cache/item", "/api/cache/lookup_batch",
                "/api/cache/clear", "/api/cache/save_manual",
            )
        ))
        chk("appjs_media_context_wiring", (
            "function currentMediaContext" in app_js
            and "currentMediaContext()" in app_js
            and "XhsResponseVisualizer.normalizeImageObject" in app_js
        ))
        _route_methods = {}
        for _rule in srv.app.url_map.iter_rules():
            _route_methods.setdefault(_rule.rule, set()).update(_rule.methods or ())
        chk("server_routes_media_and_cache_registered", (
            "/api/media/proxy" in _route_methods and "GET" in _route_methods["/api/media/proxy"]
            and all(p in _route_methods for p in (
                "/api/cache/list", "/api/cache/item", "/api/cache/lookup_batch",
                "/api/cache/clear", "/api/cache/save_manual",
            ))
            and {"GET", "DELETE"} <= _route_methods["/api/cache/item"]
            and "GET" in _route_methods["/api/cache/list"]
            and "POST" in _route_methods["/api/cache/save_manual"]
            and "POST" in _route_methods["/api/cache/lookup_batch"]
            and "POST" in _route_methods["/api/cache/clear"]
        ), str({k: sorted(v) for k, v in _route_methods.items() if "media" in k or "cache" in k}))
        chk("visualizer_proxy_path_matches_server_route", (
            "/api/media/proxy" in _route_methods
            and "`/api/media/proxy?${qs.toString()}`" in vis_js
        ))
        for _cls in (".vis-container", ".vis-empty", ".cache-list", ".cache-thumb", ".cache-banner"):
            chk(f"style_css_has_{_cls.lstrip('.')}", bool(
                re.search(re.escape(_cls) + r"(?![\w-])", style_css)
            ))

        _node_bin = shutil.which("node")
        if _node_bin:
            for _js_name in ("visualizer.js", "app.js"):
                _cp = subprocess.run(
                    [_node_bin, "--check", str(ROOT / "app-web" / "static" / _js_name)],
                    capture_output=True, text=True,
                )
                chk(f"node_check_{_js_name.replace('.', '_')}", _cp.returncode == 0,
                    (_cp.stderr or _cp.stdout)[:400])

        # =====================================================================
        # GP 9570903 virtual activate + stage inference + ECDH session key reuse
        # =====================================================================
        _w9_va_calls = []

        def _w9_fake_rva(**kw):
            _w9_va_calls.append(dict(kw))
            return ({
                "ok": True, "seed": "seed_w9_web", "device_id": "22222222-3333-3444-9555-666677778899",
                "gid": "7f45" + "ab" * 26, "model_preset": "pixel5_android14",
                "device_label": "Pixel 5", "device_model": "Pixel 5",
                "fingerprint_mode": "diverse", "profile_uploaded": True,
                "territory_str": "FAKE_TER_W9", "steps": [{"label": "activate", "http": 200}],
                "env_profile": {
                    "env_region": "overseas", "is_overseas": True, "channel": "GooglePlay",
                    "origin_channel": "GooglePlay", "overseas_channel": "1",
                    "tz": "America/New_York", "lang": "en", "dlang": "en", "mlanguage": "en_us",
                    "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
                    "build": "9570903", "cpu_abi": "arm64-v8a",
                },
            }, {
                "sid": "1798993333333333333333", "user_id": "680000000000000000000011",
                "device_id": "22222222-3333-3444-9555-666677778899",
                "gid": "7f45" + "ab" * 26, "cluster": "intl",
                "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
                "env_region": "overseas", "channel": "GooglePlay", "origin_channel": "GooglePlay",
                "overseas_channel": "1", "tz": "America/New_York", "lang": "en",
                "dlang": "en", "mlanguage": "en_us", "build": "9570903", "cpu_abi": "arm64-v8a",
            })

        with mock.patch.object(srv.xva, "run_virtual_activate", side_effect=_w9_fake_rva):
            _r_va_gp = client.post("/api/virtual/activate", json={
                "gp_preset": True, "save_session": "w9_gp_guest_test",
            })
        _j_va_gp = _r_va_gp.get_json() or {}
        if _j_va_gp.get("saved_session"):
            temp_sessions.append(_j_va_gp["saved_session"])
        _va_kw = _w9_va_calls[0] if _w9_va_calls else {}
        chk("w9_virtual_activate_gp_preset", (
            _r_va_gp.status_code == 200 and _j_va_gp.get("ok") is True
            and _j_va_gp.get("gp_preset") is True
            and _j_va_gp.get("effective_build_code") == "9570903"
            and _j_va_gp.get("effective_cpu_abi") == "arm64-v8a"
            and _j_va_gp.get("effective_cluster") == "intl"
            and _va_kw.get("env_mode") == "overseas"
            and _va_kw.get("host_cluster") == "intl"
            and _va_kw.get("build_code") == "9570903"
            and _va_kw.get("cpu_abi") == "arm64-v8a"
            and _va_kw.get("cold_ctry_source") == "sg_ae"
            and _va_kw.get("include_s2") is False
            and _va_kw.get("omit_business_params") is True
            and _va_kw.get("cookie_policy") == "none"
            and _va_kw.get("fingerprint_mode") == "diverse"
        ), str(_va_kw)[:300])

        # _execute_signed_call infers stage="register" for /api/v1/register/android
        _w10_reg_res = srv._execute_signed_call(
            method="POST",
            url="https://as.xiaohongshu.com/api/v1/register/android",
            body="", sign_mode="pure", guest_mode=True, dry_run=True, timeout=5.0,
        )
        _w10_norm_res = srv._execute_signed_call(
            method="POST",
            url="https://edith.xiaohongshu.com/api/sns/v4/user/login/password",
            body="phone=1&zone=86", sign_mode="pure", guest_mode=True, dry_run=True, timeout=5.0,
        )
        def _w10_cpm(res: dict) -> dict:
            raw = str(((res or {}).get("request_headers") or {}).get("xy-common-params") or "")
            return {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        _w10_cp_reg = _w10_cpm(_w10_reg_res)
        _w10_cp_norm = _w10_cpm(_w10_norm_res)
        chk("w10_execute_signed_call_register_stage_inferred", (
            _w10_reg_res.get("dry_run") is True
            and _w10_cp_reg.get("identifier_flag") == "0"
            and _w10_cp_reg.get("device_level") == "0"
            and _w10_cp_norm.get("identifier_flag") == "4"
            and _w10_cp_norm.get("device_level") == "4"
        ), f"reg={_w10_cp_reg.get('identifier_flag')}/{_w10_cp_reg.get('device_level')} "
           f"norm={_w10_cp_norm.get('identifier_flag')}/{_w10_cp_norm.get('device_level')}")

        # ECDH session key reuse + redaction in /api/sessions/<name>
        import xhs_mini_format as _fmt_w11
        _w11_k32 = "11" * 32
        _w11_shex = "22" * 64
        _w11_sname = "w11_ecdh_reuse_test"
        srv._save_session_record(_w11_sname, {
            "sid": "1798997777777777777777",
            "user_id": "680000000000000000000099",
            "device_id": "33333333-4444-3555-9666-777788889999",
            "gid": "7f45" + "ef" * 26,
            "device_seed": "seed_w11_web_ecdh",
            "device_now_ms": 1798450000000,
            "model_preset": "galaxy_s23_android14",
            "cluster": "intl", "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
            "env_region": "overseas", "channel": "GooglePlay", "origin_channel": "GooglePlay",
            "overseas_channel": "1", "tz": "America/New_York", "lang": "en",
            "dlang": "en", "mlanguage": "en_us", "uis": "light",
            "build": "9570903", "cpu_abi": "arm64-v8a", "fingerprint_mode": "diverse",
            "launch_id": "1798450000", "profile_u": "00000000" + "cd" * 16,
            "tiny_k32": _w11_k32, "tiny_key16": "33" * 16, "tiny_iv16": "44" * 16,
            "tiny_s64": "55" * 32, "tiny_s_hex": _w11_shex, "tiny_counter": 19,
        }, {"mode": "pure_virtual_guest"})
        temp_sessions.append(_w11_sname)
        _r_sget = client.get(f"/api/sessions/{_w11_sname}")
        _j_sget = (_r_sget.get_json() or {}).get("session") or {}
        _r_ecdh_call = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.rnote.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "pure", "session_name": _w11_sname, "dry_run": True,
        }).get_json() or {}
        _w11_re_meta = _fmt_w11.decode_mua_header(
            (_r_ecdh_call.get("request_headers") or {}).get("x-mini-mua") or ""
        )["meta"]
        chk("w11_web_ecdh_key_reuse_and_session_redaction", (
            _r_sget.status_code == 200
            and str(_j_sget.get("tiny_k32") or "").startswith("<redacted:")
            and str(_j_sget.get("tiny_s_hex") or "").startswith("<redacted:")
            and _w11_k32 not in _r_sget.get_data(as_text=True)
            and _r_ecdh_call.get("ok") is True
            and _w11_re_meta.get("k") == _w11_k32
            and _w11_re_meta.get("s") == _w11_shex
            and _w11_re_meta.get("c") == 19
        ), f"k_ok={_w11_re_meta.get('k') == _w11_k32} s_ok={_w11_re_meta.get('s') == _w11_shex} c={_w11_re_meta.get('c')}")

        # =====================================================================
        # Proxy Pool Management (/api/proxies* + proxy_id integration + UI)
        # =====================================================================
        _px_empty = client.get("/api/proxies").get_json() or {}
        chk("proxies_initial_empty", (
            _px_empty.get("ok") is True
            and _px_empty.get("proxies") == []
            and (_px_empty.get("summary") or {}).get("total") == 0
        ), str(_px_empty))

        _px_bad = client.post("/api/proxies", json={"proxy": "not_a_valid_proxy"})
        chk("proxies_create_invalid_400", _px_bad.status_code == 400 and (_px_bad.get_json() or {}).get("ok") is False)

        _px_secret_pw = "SuperSecretPxPass9912"
        _px_r1 = client.post("/api/proxies", json={
            "name": "美国住宅节点",
            "proxy": f"socks5h://demo_us_user:{_px_secret_pw}@198.51.100.10:1080",
            "region": "AUTO",
            "note": "测试备注",
        })
        _px_j1 = _px_r1.get_json() or {}
        _px_id1 = (_px_j1.get("proxy") or {}).get("id") or ""
        chk("proxies_create_and_redact_password", (
            _px_r1.status_code == 200
            and _px_j1.get("ok") is True
            and _px_j1.get("created") is True
            and bool(_px_id1)
            and (_px_j1.get("proxy") or {}).get("name") == "美国住宅节点"
            and (_px_j1.get("proxy") or {}).get("region") == "US"
            and (_px_j1.get("proxy") or {}).get("scheme") == "socks5h"
            and (_px_j1.get("proxy") or {}).get("has_auth") is True
            and _px_secret_pw not in _px_r1.get_data(as_text=True)
            and "demo_us_user:***@" in str((_px_j1.get("proxy") or {}).get("proxy_masked"))
        ), str(_px_j1)[:300])

        # Batch import (valid + comment + duplicate + invalid)
        _px_imp = client.post("/api/proxies/import", json={
            "text": (
                "# comment line\n"
                "日本住宅 | http://198.51.100.20:8080 | JP\n"
                "新加坡节点 | socks5h://sg_u:sg_pw@198.51.100.30:1080\n"
                f"socks5h://demo_us_user:{_px_secret_pw}@198.51.100.10:1080\n"
                "bad-line-no-port\n"
            ),
        }).get_json() or {}
        chk("proxies_batch_import_ok", (
            _px_imp.get("ok") is True
            and _px_imp.get("added") == 2
            and _px_imp.get("skipped") == 1
            and len(_px_imp.get("errors") or []) == 1
            and (_px_imp.get("summary") or {}).get("total") == 3
            and "sg_pw" not in json.dumps(_px_imp, ensure_ascii=False)
        ), str(_px_imp.get("summary")) + f" err={_px_imp.get('errors')}")

        # Edit name/note without re-entering URL -> preserves existing credentials
        _px_upd = client.put(f"/api/proxies/{_px_id1}", json={
            "name": "美国住宅-已改名",
            "region": "US",
            "note": "更新后备注",
        }).get_json() or {}
        chk("proxies_update_preserves_url", (
            _px_upd.get("ok") is True
            and (_px_upd.get("proxy") or {}).get("name") == "美国住宅-已改名"
            and (_px_upd.get("proxy") or {}).get("note") == "更新后备注"
            and "198.51.100.10:1080" in str((_px_upd.get("proxy") or {}).get("proxy_masked"))
            and _px_secret_pw not in json.dumps(_px_upd, ensure_ascii=False)
        ), str(_px_upd)[:300])

        # Single test + test-all (mocked connectivity, zero network)
        def _fake_px_probe(raw_url: str, timeout: float = 12.0):
            if "198.51.100.10" in raw_url:
                return {
                    "ok": True, "exit_ip": "198.51.100.10", "location": "United States / CA",
                    "isp": "DemoISP", "latency_ms": 142, "proxy_masked": srv.netu.mask_proxy_url(raw_url),
                }
            if "198.51.100.20" in raw_url:
                return {
                    "ok": True, "exit_ip": "198.51.100.20", "location": "Japan / Tokyo",
                    "isp": "JPNet", "latency_ms": 88, "auto_detected_socks": True,
                    "proxy_masked": srv.netu.mask_proxy_url(raw_url),
                }
            return {
                "ok": False, "error": "connection refused", "latency_ms": 500,
                "proxy_masked": srv.netu.mask_proxy_url(raw_url),
            }

        with mock.patch.object(srv.netu, "test_proxy_connectivity", side_effect=_fake_px_probe):
            _px_t1 = client.post(f"/api/proxies/{_px_id1}/test", json={}).get_json() or {}
            _px_tall = client.post("/api/proxies/test-all", json={}).get_json() or {}
            _px_tbyid = client.post("/api/proxy/test", json={"proxy_id": _px_id1}).get_json() or {}
        chk("proxies_test_one_and_all", (
            _px_t1.get("ok") is True
            and (_px_t1.get("proxy") or {}).get("status") == "ok"
            and ((_px_t1.get("proxy") or {}).get("last_test") or {}).get("exit_ip") == "198.51.100.10"
            and _px_tall.get("ok") is True
            and _px_tall.get("tested") == 3
            and _px_tall.get("ok_count") == 2
            and _px_tall.get("failed_count") == 1
            and (_px_tall.get("summary") or {}).get("ok") == 2
            and (_px_tall.get("summary") or {}).get("failed") == 1
            and _px_tbyid.get("ok") is True and _px_tbyid.get("exit_ip") == "198.51.100.10"
        ), str(_px_tall.get("summary")))

        # Bind saved proxy to session + verify bound_sessions & /api/xhs/call proxy_mode="saved"
        _px_bind = client.post(f"/api/proxies/{_px_id1}/bind", json={
            "session_names": [t_name],
        }).get_json() or {}
        _px_after_bind = client.get("/api/proxies").get_json() or {}
        _px_row1 = next((x for x in (_px_after_bind.get("proxies") or []) if x.get("id") == _px_id1), {})
        chk("proxies_bind_to_session", (
            _px_bind.get("ok") is True
            and t_name in (_px_bind.get("bound") or [])
            and t_name in (_px_row1.get("bound_sessions") or [])
            and _px_row1.get("bound_count", 0) >= 1
        ), str(_px_row1)[:300])

        _px_call_saved = client.post("/api/xhs/call", json={
            "method": "GET",
            "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
            "sign_mode": "pure", "guest_mode": True, "dry_run": True,
            "proxy_mode": "saved", "proxy_id": _px_id1,
        }).get_json() or {}
        chk("proxies_xhs_call_saved_mode", (
            _px_call_saved.get("ok") is True
            and (_px_call_saved.get("proxy") or {}).get("active") is True
            and "198.51.100.10:1080" in str((_px_call_saved.get("proxy") or {}).get("masked"))
            and _px_secret_pw not in json.dumps(_px_call_saved, ensure_ascii=False)
        ), str(_px_call_saved.get("proxy")))

        # Delete proxy + 404 on second delete
        _px_del = client.delete(f"/api/proxies/{_px_id1}")
        _px_del2 = client.delete(f"/api/proxies/{_px_id1}")
        chk("proxies_delete_and_404", _px_del.status_code == 200 and _px_del2.status_code == 404)

        # Auto SOCKS5 fallback when http:// proxy times out on a SOCKS5 port
        _fallback_calls: list[str] = []
        def _fake_probe_single(norm: str, timeout: float = 12.0, **kw):
            _fallback_calls.append(norm)
            if norm.startswith("http://"):
                return {"ok": False, "proxy_masked": srv.netu.mask_proxy_url(norm),
                        "error": f"经代理 {srv.netu.mask_proxy_url(norm)} 读取响应超时 ({timeout}s)",
                        "latency_ms": 6000}
            return {"ok": True, "proxy_masked": srv.netu.mask_proxy_url(norm),
                    "exit_ip": "198.51.100.77", "location": "United States",
                    "isp": "SocksISP", "latency_ms": 320, "probe": "ip-api"}
        with mock.patch.object(srv.netu, "_probe_single_proxy", side_effect=_fake_probe_single):
            _px_auto = client.post("/api/proxies", json={
                "proxy": "198.51.100.77:7878:u_auto:p_auto",
                "test_now": True,
            }).get_json() or {}
        chk("proxies_http_to_socks5_auto_upgrade", (
            _px_auto.get("ok") is True
            and (_px_auto.get("test") or {}).get("ok") is True
            and (_px_auto.get("test") or {}).get("auto_detected_socks") is True
            and (_px_auto.get("proxy") or {}).get("scheme") == "socks5h"
            and len(_fallback_calls) == 2
            and _fallback_calls[0].startswith("http://")
            and _fallback_calls[1].startswith("socks5h://")
        ), f"calls={_fallback_calls} resp={str(_px_auto)[:260]}")

        # Static HTML + JS contract for Proxy Management tab
        _px_html = client.get("/").get_data(as_text=True)
        _px_js = (ROOT / "app-web" / "static" / "app.js").read_text(encoding="utf-8")
        chk("proxies_ui_html_contract", all(
            tok in _px_html for tok in (
                'data-tab="proxies"', 'id="tab-proxies"', 'id="proxyCountBadge"',
                'id="proxyAddUrl"', 'id="btnAddAndTestProxy"', 'id="btnBatchImportProxies"',
                'id="btnTestAllProxies"', 'id="proxiesList"', 'id="loginProxyPreset"',
                'id="editSessProxyPreset"', 'id="apiSavedProxySelect"',
                'id="proxyEditModal"', 'id="proxyBindModal"',
            )
        ))
        chk("proxies_ui_js_contract", all(
            tok in _px_js for tok in (
                "/api/proxies", "/api/proxies/import", "/api/proxies/test-all",
                "renderProxies", "_testProxyItem", "_useProxyForQuickStart",
                "_openBindProxyModal", "_openEditProxyModal",
            )
        ))

        prod_cache_db_snapshot_after = _repo_file_snapshot(prod_cache_db_path)
        chk("prod_console_cache_db_untouched", (
            _prod_cache_snapshot_before == prod_cache_db_snapshot_after
        ), f"before={_prod_cache_snapshot_before} after={prod_cache_db_snapshot_after}")

        # Final re-check: still zero device/Frida/Unicorn imports after all requests
        for forbidden in (
            "unicorn", "dynamic.tiny_emu", "frida",
            "xhs_device_adapter", "xhs_device_common", "xhs_login_device",
        ):
            chk(f"still_no_import_{forbidden}", forbidden not in sys.modules)

    finally:
        for nm in temp_sessions:
            client.delete(f"/api/sessions/{nm}")
        for k in _ORIG_CFG_KEYS:
            v = _ORIG_CFG.get(k)
            if v is None:
                srv.app.config.pop(k, None)
            else:
                srv.app.config[k] = v
        _early_tmp.cleanup()

    print(json.dumps({
        "ok": True,
        "project": "xhs-doc-V9.57.0 (pure-protocol)",
        "checks_passed": len(checks),
        "checks_total": len(checks),
        "unicorn_loaded": "unicorn" in sys.modules,
        "frida_loaded": "frida" in sys.modules,
    }, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
