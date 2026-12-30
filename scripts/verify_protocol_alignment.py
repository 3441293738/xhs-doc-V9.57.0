#!/usr/bin/env python3
"""W1-B §6.9 协议对齐回归（T1–T12、T14）+ W1-A §6.7 #4 静态契约（全离线）。

约束（与 analysis/verify_routing_session_transport_2026-12-28.md §6.9 一致）：
  * 零实网：所有 HTTP 出口都由 FakeSession / 本地桩拦截，脚本不发起任何真实连接；
  * 零 Unicorn / 零 Frida：脚本末尾硬断言 `unicorn` / `frida` 不在 sys.modules；
  * 零真实凭据：所有 cookie / xy-tt / key 都是合成占位串（SYNTH* / unit-test-*）。

检查项命名：`T1:...` ~ `T14:...` 对应 §6.9 表；`W1A:...` 对应 W1-A §6.7 #4 静态契约；
`guard:...` 为零注入守卫。失败退出码为 1。
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import warnings
from types import SimpleNamespace
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import requests  # noqa: E402

import xhs_login as LOGIN  # noqa: E402
import xhs_offline_client as CLIENT  # noqa: E402
import xhs_offline_cli as CLI  # noqa: E402
import xhs_net_utils as NETU  # noqa: E402
import xhs_session_jar as JAR  # noqa: E402
import xhs_transport as XT  # noqa: E402

SYNTH_DEVICE = "11111111-2222-3333-4444-555555555555"
ACW_VALUE_RE = re.compile(r"acw_tc=[0-9A-Za-z]{8,}")


class FakeRaw:
    """Minimal requests.Response stand-in (never touches the network)."""

    def __init__(self, status: int = 200, payload: dict | None = None,
                 headers: dict | None = None, text: str | None = None):
        if payload is None:
            payload = {"code": 0, "success": True, "msg": "ok", "data": {}}
        self.status_code = int(status)
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload, ensure_ascii=False)
        self.content = self.text.encode("utf-8")
        self.headers = dict(headers or {})

    def json(self):
        return self._payload


class FakeSession:
    """requests.Session stand-in: prepare_request/send path + per-call capture."""

    def __init__(self, status: int = 200, payload: dict | None = None,
                 headers: dict | None = None):
        self.calls: list[dict] = []
        self.cookies = None
        self._status = status
        self._payload = payload
        self._headers = dict(headers or {})

    def prepare_request(self, req):
        return SimpleNamespace(method=req.method, url=req.url,
                               headers=dict(req.headers), data=req.data)

    def send(self, prep, **kw):
        self.calls.append({"method": prep.method, "url": prep.url,
                           "headers": dict(prep.headers), "kwargs": dict(kw)})
        return FakeRaw(self._status, self._payload, self._headers)


def main() -> int:
    checks: dict[str, bool] = {}
    failed: list[str] = []

    def chk(name: str, cond, detail: str = "") -> bool:
        ok = bool(cond)
        checks[name] = ok
        if not ok:
            failed.append(name + (f" [{detail}]" if detail else ""))
        return ok

    # ------------------------------------------------------------------
    # 导入后守卫：脚本自身绝不加载 Unicorn / Frida
    # ------------------------------------------------------------------
    chk("guard:no_unicorn_after_import", "unicorn" not in sys.modules)
    chk("guard:no_frida_after_import", "frida" not in sys.modules)

    # ==================================================================
    # T1 cluster_host_table_complete
    # ==================================================================
    intl = CLIENT.HOST_CLUSTER_MAP.get("intl", {})
    cn = CLIENT.HOST_CLUSTER_MAP.get("cn", {})
    want_keys = ("edith", "rec", "so", "mall", "search", "live-room", "live-go",
                 "live-feed", "live-mall", "ad", "vesta", "www")
    chk("T1:cluster_host_table_complete",
        isinstance(intl, dict) and set(intl) == set(want_keys) and len(intl) == 12,
        str(sorted(intl)))
    chk("T1:intl_hosts_rnote",
        all(intl.get(k) == f"{k}.rnote.com" for k in want_keys), str(intl))
    chk("T1:cn_hosts_xiaohongshu",
        isinstance(cn, dict) and cn == {k: f"{k}.xiaohongshu.com" for k in want_keys}, str(cn))
    chk("T1:cn_equals_reverse_of_intl",
        cn == {k: v.replace(".rnote.com", ".xiaohongshu.com") for k, v in intl.items()})
    chk("T1:host_for_cluster_roundtrip",
        all(CLIENT.host_for_cluster("intl", k) == intl[k]
            and CLIENT.cluster_for_host(intl[k]) == "intl"
            and CLIENT.host_for_cluster("cn", k) == cn[k]
            and CLIENT.cluster_for_host(cn[k]) == "cn" for k in want_keys))
    chk("T1:cli_cluster_hosts_aligned",
        set(CLI.CLUSTER_HOSTS) == {"cn", "intl"}
        and all(CLI.CLUSTER_HOSTS[c].get(k) == "https://" + CLIENT.HOST_CLUSTER_MAP[c][k]
                for c in ("cn", "intl") for k in want_keys))
    chk("T1:login_host_clusters_edith",
        LOGIN.HOST_CLUSTERS.get("intl", {}).get("edith") == "https://edith.rnote.com"
        and LOGIN.HOST_CLUSTERS.get("cn", {}).get("edith") == "https://edith.xiaohongshu.com")

    # ==================================================================
    # T2 auth_host_follows_cluster (activate + login password cluster routing)
    # ==================================================================
    dev = SYNTH_DEVICE
    a_intl = LOGIN.build_activate_url(cluster="intl")
    chk("T2:activate_intl_edith_rnote",
        a_intl == "https://edith.rnote.com/api/sns/v1/user/activate", a_intl)
    a_cn = LOGIN.build_activate_url(cluster="cn")
    chk("T2:activate_cn_edith_xiaohongshu",
        a_cn == "https://edith.xiaohongshu.com/api/sns/v1/user/activate", a_cn)
    a_none = LOGIN.build_activate_url()
    chk("T2:activate_cluster_none_legacy_base",
        a_none == LOGIN.BASE + LOGIN.ACTIVATE_PATH, a_none)
    a_base = LOGIN.build_activate_url(cluster="cn", base="https://edith.rnote.com")
    chk("T2:base_wins_over_cluster", a_base.startswith("https://edith.rnote.com/"), a_base)

    # ==================================================================
    # T3 legacy_base_deprecation_warning
    # ==================================================================
    with warnings.catch_warnings(record=True) as wrec:
        warnings.simplefilter("always")
        base_l, src_l = LOGIN.resolve_edith_base("intl", legacy_base=LOGIN.BASE)
    chk("T3:legacy_source_and_base",
        src_l == "legacy" and base_l == LOGIN.BASE, f"{base_l}|{src_l}")
    chk("T3:legacy_intl_deprecation_warning",
        any(issubclass(w.category, DeprecationWarning) for w in wrec),
        str([getattr(w, "category", None).__name__ for w in wrec if w.category]))
    with warnings.catch_warnings(record=True) as wrec2:
        warnings.simplefilter("always")
        base_i, src_i = LOGIN.resolve_edith_base("intl")
        base_c, src_c = LOGIN.resolve_edith_base("cn")
    chk("T3:cluster_intl_rnote",
        base_i == "https://edith.rnote.com" and src_i == "cluster:intl", f"{base_i}|{src_i}")
    chk("T3:cluster_cn_xiaohongshu",
        base_c == "https://edith.xiaohongshu.com" and src_c == "cluster:cn", f"{base_c}|{src_c}")
    chk("T3:cluster_lookup_no_deprecation",
        not any(issubclass(w.category, DeprecationWarning) for w in wrec2))

    # ==================================================================
    # T4 host_ctry_consistency
    # ==================================================================
    ok_intl = CLIENT.assert_host_cluster_consistency(
        "https://edith.rnote.com/api/sns/v4/user/login/password", "intl",
        data_ctry="AE", active_ctry="")
    chk("T4:intl_rnote_ae_consistent", ok_intl == [], str(ok_intl))
    bad_intl = CLIENT.assert_host_cluster_consistency(
        "https://edith.xiaohongshu.com/api/sns/v4/user/login/password", "intl",
        data_ctry="AE", active_ctry="")
    chk("T4:intl_with_xiaohongshu_warns",
        isinstance(bad_intl, list) and len(bad_intl) >= 1
        and any("host_cluster_mismatch" in w for w in bad_intl), str(bad_intl))
    ok_cn = CLIENT.assert_host_cluster_consistency(
        "https://edith.xiaohongshu.com/api/sns/v4/user/login/password", "cn",
        data_ctry="CN", active_ctry="CN")
    chk("T4:cn_xiaohongshu_cn_consistent", ok_cn == [], str(ok_cn))
    bad_cn = CLIENT.assert_host_cluster_consistency(
        "https://edith.rnote.com/api/sns/v4/user/login/password", "cn",
        data_ctry="CN", active_ctry="CN")
    chk("T4:cn_with_rnote_warns",
        isinstance(bad_cn, list) and len(bad_cn) >= 1, str(bad_cn))
    odd = CLIENT.assert_host_cluster_consistency(None, "intl")
    chk("T4:never_raises_on_odd_input", isinstance(odd, list), str(odd))

    # ==================================================================
    # T5 tt_policy_matrix（认证路径 + 业务路径 + /api/sc/tt 排除）
    # ==================================================================
    for skip_tt, tp, want in [(None, None, "auto"), (False, None, "auto"), (True, None, "off"),
                              (False, "off", "off"), (False, "require", "require"),
                              (True, "require", "require"), (False, "auto", "auto"),
                              (True, "auto", "auto")]:
        chk(f"T5:normalize_tt_policy:skip={skip_tt}:tp={tp}",
            CLIENT.normalize_tt_policy(skip_tt, tp) == want)

    for path in ("/api/sns/v4/user/login/password",
                 "/api/sns/v4/user/login/device_password",
                 "/api/sns/v1/user/activate"):
        chk(f"T5:tt_path_allowed:{path}", CLIENT.is_tt_allowed_path(path) is True)
    chk("T5:tt_path_excluded_self", CLIENT.is_tt_allowed_path("/api/sc/tt") is False)
    chk("T5:tt_path_excluded_api_v1",
        CLIENT.is_tt_allowed_path("/api/v1/register/android") is False)

    now = time.time()
    fresh_exp = int(now + 20 * 3600)
    stale_exp = int(now - 60)
    tok_fresh = f"SYNTH_XYTT_FRESH_AAAA,0,{fresh_exp}"
    tok_stale = f"SYNTH_XYTT_STALE_BBBB,0,{stale_exp}"
    tok_required = f"SYNTH_XYTT_REQUIRED_CCCC,0,{fresh_exp}"

    fetch_calls: list[dict] = []

    def fake_fetch_tt(self, refresh_type=0, *, reason="manual"):
        fetch_calls.append({"device_id": getattr(self, "device_id", ""), "reason": reason,
                            "refresh_type": refresh_type})
        self.xy_tt = tok_required
        self.xy_tt_expire = fresh_exp
        return {"xy-tt": tok_required, "expire_time": fresh_exp}

    boot_tt = {
        "sid": "1798000000000000000099", "id_token": "",
        "device_id": dev, "cluster": "cn", "data_ctry": "CN",
        "holder_ctry": "CN", "active_ctry": "CN",
    }

    # ---- T5 认证路径：CLI._bootstrap_xy_tt ----
    with mock.patch.object(CLI.OfflineSession, "fetch_tt", fake_fetch_tt):
        fetch_calls.clear()
        r_off = CLI._bootstrap_xy_tt(dict(boot_tt, xy_tt=tok_fresh, xy_tt_expire=fresh_exp), "off")
        chk("T5:auth_off_skips", r_off == (None, "skipped") and fetch_calls == [], str(r_off))

        fetch_calls.clear()
        r_fresh = CLI._bootstrap_xy_tt(dict(boot_tt, xy_tt=tok_fresh, xy_tt_expire=fresh_exp), "auto")
        chk("T5:auth_auto_fresh_attaches",
            r_fresh == (tok_fresh, "cached_fresh") and fetch_calls == [], f"{r_fresh} {fetch_calls}")

        fetch_calls.clear()
        r_stale = CLI._bootstrap_xy_tt(dict(boot_tt, xy_tt=tok_stale, xy_tt_expire=stale_exp), "auto")
        chk("T5:auth_auto_stale_no_fetch",
            r_stale == (None, "cached_stale") and fetch_calls == [], f"{r_stale} {fetch_calls}")

        fetch_calls.clear()
        r_none = CLI._bootstrap_xy_tt(dict(boot_tt, xy_tt="", xy_tt_expire=0), "auto")
        chk("T5:auth_auto_missing_no_fetch",
            r_none == (None, "none") and fetch_calls == [], f"{r_none} {fetch_calls}")

        fetch_calls.clear()
        r_req = CLI._bootstrap_xy_tt(dict(boot_tt, xy_tt="", xy_tt_expire=0), "require")
        chk("T5:auth_require_fetches_once",
            len(fetch_calls) == 1 and r_req == (tok_required, "fetched"),
            f"{r_req} {fetch_calls}")

        fetch_calls.clear()
        r_req_fresh = CLI._bootstrap_xy_tt(dict(boot_tt, xy_tt=tok_fresh, xy_tt_expire=fresh_exp),
                                           "require")
        chk("T5:auth_require_fresh_no_fetch",
            r_req_fresh == (tok_fresh, "cached_fresh") and fetch_calls == [],
            f"{r_req_fresh} {fetch_calls}")

    # ---- T5 业务路径：OfflineSession._raw / request（请求头 xy-tt 断言）----
    def _mk_sess(extra: dict | None = None, **kw):
        d = {"sid": "1798000000000000000101", "id_token": "t1", "device_id": dev,
             "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"}
        if extra:
            d.update(extra)
        return CLI.OfflineSession(CLI.normalize_session(d), **kw)

    target_url = "https://edith.xiaohongshu.com/api/sns/v4/user/login/password?secure=SYNTH"

    def _raw_headers(sess, method: str, url: str, body: str = "", xy_tt: str | None = None):
        seen: list[dict] = []

        def fake_get(u, **kw):
            seen.append(dict(kw.get("headers") or {}))
            return FakeRaw()

        def fake_request(m, u, **kw):
            seen.append(dict(kw.get("headers") or {}))
            return FakeRaw()

        with mock.patch.object(CLI.OfflineSession, "_ensure_transport", lambda self: None), \
                mock.patch.object(requests, "get", side_effect=fake_get), \
                mock.patch.object(requests, "request", side_effect=fake_request):
            sess._raw(method, url, body, xy_tt=xy_tt)
        return seen[0] if seen else {}

    h_off = _raw_headers(_mk_sess({"xy_tt": tok_fresh, "xy_tt_expire": fresh_exp},
                                 tt_policy="off"), "GET", target_url, xy_tt=tok_fresh)
    chk("T5:biz_off_never_attaches", "xy-tt" not in h_off, str(sorted(h_off))[:160])

    h_auto = _raw_headers(_mk_sess({"xy_tt": tok_fresh, "xy_tt_expire": fresh_exp},
                                  tt_policy="auto"), "GET", target_url, xy_tt=tok_fresh)
    chk("T5:biz_auto_fresh_attaches", h_auto.get("xy-tt") == tok_fresh,
        str(sorted(h_auto))[:160])

    h_ttpath = _raw_headers(_mk_sess({"xy_tt": tok_fresh, "xy_tt_expire": fresh_exp},
                                     tt_policy="auto"), "POST",
                            "https://edith.xiaohongshu.com/api/sc/tt", body="{}",
                            xy_tt=tok_fresh)
    chk("T5:biz_tt_path_excluded", "xy-tt" not in h_ttpath, str(sorted(h_ttpath))[:160])

    h_ttself = _raw_headers(_mk_sess({"xy_tt": tok_fresh, "xy_tt_expire": fresh_exp},
                                     tt_policy="off"), "POST",
                            "https://edith.xiaohongshu.com/api/sc/tt", body="{}",
                            xy_tt=tok_fresh)
    chk("T5:biz_off_tt_path_excluded", "xy-tt" not in h_ttself)

    def _request_headers(extra: dict | None, tt_policy: str, url: str = target_url):
        seen: list[dict] = []

        def fake_get(u, **kw):
            seen.append(dict(kw.get("headers") or {}))
            return FakeRaw()

        fetch_calls.clear()
        with mock.patch.object(CLI.OfflineSession, "_ensure_transport", lambda self: None), \
                mock.patch.object(CLI.OfflineSession, "fetch_tt", fake_fetch_tt), \
                mock.patch.object(requests, "get", side_effect=fake_get):
            sess = _mk_sess(extra, tt_policy=tt_policy)
            sess.request("GET", url)
        return (seen[0] if seen else {}), list(fetch_calls)

    h_req_fresh, fc_req_fresh = _request_headers(
        {"xy_tt": tok_fresh, "xy_tt_expire": fresh_exp}, "auto")
    chk("T5:biz_request_auto_fresh_no_fetch",
        h_req_fresh.get("xy-tt") == tok_fresh and fc_req_fresh == [],
        f"{fc_req_fresh}")

    h_req_stale, fc_req_stale = _request_headers(
        {"xy_tt": tok_stale, "xy_tt_expire": stale_exp}, "auto")
    chk("T5:biz_request_auto_stale_no_fetch_no_xytt",
        fc_req_stale == [] and "xy-tt" not in h_req_stale,
        f"fetch_calls={fc_req_stale} has_xytt={'xy-tt' in h_req_stale}")

    h_req_none, fc_req_none = _request_headers({}, "auto")
    chk("T5:biz_request_auto_missing_no_fetch_no_xytt",
        fc_req_none == [] and "xy-tt" not in h_req_none,
        f"fetch_calls={fc_req_none} has_xytt={'xy-tt' in h_req_none}")

    h_req_require, fc_req_require = _request_headers({}, "require")
    chk("T5:biz_request_require_fetches_once",
        len(fc_req_require) == 1 and h_req_require.get("xy-tt") == tok_required,
        f"fetch_calls={fc_req_require} has_xytt={'xy-tt' in h_req_require}")

    h_req_off, fc_req_off = _request_headers(
        {"xy_tt": tok_fresh, "xy_tt_expire": fresh_exp}, "off")
    chk("T5:biz_request_off_no_fetch_no_xytt",
        fc_req_off == [] and "xy-tt" not in h_req_off)

    # ==================================================================
    # T6 tt_not_logged_plaintext
    # ==================================================================
    synth_tt = f"SYNTH_XYTT_SECRET_Z9Y8X7W6,0,{fresh_exp}"

    def fake_raw_tt(self, method, url, body="", **kw):
        payload = {"code": 0, "success": True, "msg": "ok",
                   "data": {"ts": {"xy-tt": synth_tt}}}
        return FakeRaw(200, payload), payload

    s_tt = CLI.OfflineSession(CLI.normalize_session({
        "sid": "1798000000000000000102", "id_token": "t2", "device_id": dev,
        "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"}))
    with mock.patch.object(CLI.OfflineSession, "_raw", fake_raw_tt):
        parsed_tt = s_tt.fetch_tt(0, reason="unit_test")
    ev_json = json.dumps(s_tt.tt_refresh_events, ensure_ascii=False)
    chk("T6:fetch_tt_caches_token", parsed_tt.get("xy-tt") == synth_tt and s_tt.xy_tt == synth_tt)
    chk("T6:fetch_event_redacted",
        len(s_tt.tt_refresh_events) == 1 and synth_tt not in ev_json
        and s_tt.tt_refresh_events[0].get("token_len") == len(synth_tt), ev_json)

    with tempfile.TemporaryDirectory(prefix="verify_proto_tt_") as td_tt:
        sp_tt = os.path.join(td_tt, "tt_session.json")
        with open(sp_tt, "w", encoding="utf-8") as f:
            json.dump({"sid": "1798000000000000000103", "id_token": "t3", "device_id": dev,
                       "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN",
                       "active_ctry": "CN"}, f, ensure_ascii=False)
        buf_tt = io.StringIO()
        with mock.patch.object(CLI.OfflineSession, "_raw", fake_raw_tt), \
                contextlib.redirect_stdout(buf_tt):
            rc_tt = CLI.main(["tt", "--session", sp_tt])
        out_tt = buf_tt.getvalue()
        chk("T6:cmd_tt_summary_no_plaintext",
            rc_tt == 0 and synth_tt not in out_tt and "token_sha256_8" in out_tt,
            out_tt[:200])
        chk("T6:cmd_tt_summary_has_token_len",
            f'"token_len": {len(synth_tt)}' in out_tt, out_tt[:200])

    # ==================================================================
    # T7 cookie_host_bucket
    # ==================================================================
    host_a = "edith.xiaohongshu.com"
    host_b = "edith.rnote.com"
    val_a1 = "SYNTHACWVAL0001AAAA"
    val_a2 = "SYNTHACWVAL0002BBBB"
    val_b = "SYNTHACWVAL0003CCCC"
    jar = JAR.CookieStore(policy="session")
    r1 = jar.update_from_response(host_a, [f"acw_tc={val_a1}; Path=/; HttpOnly"], now=1000)
    chk("T7:same_host_first_accepted",
        r1.get("accepted") == 1 and r1.get("rejected") == 0, str(r1))
    chk("T7:same_host_cookie_header",
        jar.cookie_header(host_a, now=1001) == f"acw_tc={val_a1}",
        jar.cookie_header(host_a, now=1001))
    r2 = jar.update_from_response(host_a, [f"acw_tc={val_a2}; Path=/; HttpOnly"], now=1010)
    chk("T7:same_host_second_response_updates",
        r2.get("accepted") == 1 and jar.cookie_header(host_a, now=1011) == f"acw_tc={val_a2}")
    chk("T7:cross_host_isolated_empty",
        jar.cookie_header(host_b, now=1012) == ""
        and jar.has_cookie(host_b, "acw_tc", now=1012) is False)
    r3 = jar.update_from_response(host_b, [f"acw_tc={val_b}; Path=/; HttpOnly"], now=1020)
    chk("T7:cross_host_distinct_buckets",
        r3.get("accepted") == 1
        and jar.cookie_header(host_b, now=1021) == f"acw_tc={val_b}"
        and jar.cookie_header(host_a, now=1021) == f"acw_tc={val_a2}"
        and set(jar.hosts()) == {host_a, host_b}, str(jar.hosts()))
    r4 = jar.update_from_response(host_a, ["web_session=SHOULD_NOT_STORE; Path=/"], now=1030)
    chk("T7:name_allowlist_filters",
        r4.get("accepted") == 0 and r4.get("rejected") == 1
        and jar.cookie_header(host_a, now=1031) == f"acw_tc={val_a2}", str(r4))
    r5 = jar.update_from_response("evil.example.com", [f"acw_tc={val_b}; Path=/"], now=1040)
    chk("T7:host_allowlist_filters",
        r5.get("accepted") == 0 and "evil.example.com" not in jar.hosts()
        and any("cookie_host_rejected" in w for w in jar.warnings), str(r5))
    r6 = jar.update_from_response(host_a, [f"acw_tc={val_a1}; Path=/; Max-Age=0"], now=1050)
    chk("T7:expired_max_age_zero_rejected",
        r6.get("accepted") == 0 and r6.get("rejected") == 1, str(r6))
    r7 = jar.update_from_response(host_a, [f"acw_tc={val_a1}; Path=/; Max-Age=60"], now=1100)
    chk("T7:short_lived_accepted", r7.get("accepted") == 1, str(r7))
    chk("T7:expiry_purged_on_read",
        jar.cookie_header(host_a, now=1100) == f"acw_tc={val_a1}"
        and jar.cookie_header(host_a, now=1200) == ""
        and host_a not in jar.hosts(), str(jar.hosts()))

    with mock.patch.dict(os.environ, {"XHS_COOKIE_KEY": "unit-test-cookie-key-not-real"}):
        jar_p = JAR.CookieStore(policy="persist")
        jar_p.update_from_response(host_a, [f"acw_tc={val_a1}; Path=/; HttpOnly"], now=2000)
        pv = jar_p.persist_view(now=2001)
        pv_text = json.dumps(pv, ensure_ascii=False)
        pv_entry = ((pv.get("cookies") or {}).get(host_a, {}).get("acw_tc", {}))
        chk("T7:persist_view_ciphertext_shape",
            "v" in pv_entry and "value" not in pv_entry
            and isinstance(pv.get("cookie_meta"), dict), str(pv_entry)[:160])
        chk("T7:persist_view_no_plaintext_regex",
            not ACW_VALUE_RE.search(pv_text) and val_a1 not in pv_text, pv_text[:200])
        jar_rt = JAR.CookieStore(policy="persist")
        n_loaded = jar_rt.load_view(pv, now=2002)
        chk("T7:persist_roundtrip",
            n_loaded == 1 and jar_rt.cookie_header(host_a, now=2002) == f"acw_tc={val_a1}",
            f"loaded={n_loaded} hdr={jar_rt.cookie_header(host_a, now=2002)}")
        chk("T7:persist_roundtrip_host_isolation",
            jar_rt.cookie_header(host_b, now=2002) == "")
        with mock.patch.dict(os.environ, {"XHS_COOKIE_KEY": "another-unit-test-key"}):
            jar_wrong = JAR.CookieStore(policy="persist")
            n_wrong = jar_wrong.load_view(pv, now=2003)
        chk("T7:persist_wrong_key_dropped",
            n_wrong == 0 and any("cookie_load_entry_dropped" in w for w in jar_wrong.warnings),
            str(jar_wrong.warnings))

    warn_t7: list[str] = []
    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("XHS_COOKIE_KEY", None)
        jar_nokey = JAR.CookieStore(policy="persist", on_warn=warn_t7.append)
        chk("T7:persist_no_key_downgrades",
            jar_nokey.policy == "session" and jar_nokey.persist_view() == {},
            f"policy={jar_nokey.policy}")
    chk("T7:persist_no_key_on_warn",
        any("cookie_persist_disabled_no_key" in m for m in warn_t7), str(warn_t7))

    # ==================================================================
    # T8 cookie_redaction_exports
    # ==================================================================
    red = NETU.redact_response_headers({"set-cookie": "acw_tc=abcd12345678; Path=/; HttpOnly"})
    set_cookie_summary = red.get("set-cookie", "")
    red_text = json.dumps(red, ensure_ascii=False)
    chk("T8:set_cookie_summary",
        set_cookie_summary.startswith("<redacted:") and "acw_tc" in set_cookie_summary
        and "len=12" in set_cookie_summary, set_cookie_summary)
    chk("T8:set_cookie_names_exported", red.get("x-redacted-set-cookie-names") == "acw_tc")
    chk("T8:json_has_no_cookie_plaintext", "abcd12345678" not in red_text, red_text)
    red2 = NETU.redact_response_headers({"Set-Cookie": "acw_tc=abcd12345678; Path=/",
                                         "X-Request-Id": "req_synth_1",
                                         "Cookie": "acw_tc=abcd12345678"})
    red2_text = json.dumps(red2, ensure_ascii=False)
    chk("T8:case_insensitive_and_cookie_header_redacted",
        "abcd12345678" not in red2_text and red2.get("x-request-id") == "req_synth_1",
        red2_text)
    txt_in = "line acw_tc=abcd12345678 tail; plain 0a00d0deadbeef1234 end"
    txt_out = NETU.strip_cookie_literals(txt_in)
    chk("T8:strip_cookie_literals_full_replace",
        "abcd12345678" not in txt_out and "0a00d0deadbeef1234" not in txt_out
        and "acw_tc=<redacted>" in txt_out and "tail;" in txt_out, txt_out)

    # ==================================================================
    # T9 transport_backend_fallback
    # ==================================================================
    warn9: list[str] = []
    sys_path_before = list(sys.path)
    with mock.patch.dict(sys.modules, {"curl_cffi": None}):
        tr9 = XT.build_transport(XT.TransportConfig(backend="curl_cffi"), on_warn=warn9.append)
    sys.path[:] = sys_path_before
    chk("T9:fallback_returns_transport", isinstance(tr9, XT.XhsTransport))
    chk("T9:fallback_backend_is_requests",
        tr9.stats().get("backend") == "requests", str(tr9.stats()))
    chk("T9:fallback_on_warn_called",
        any("curl_cffi backend unavailable" in m for m in warn9), str(warn9))
    chk("T9:fallback_session_is_requests",
        isinstance(getattr(tr9, "_sess", None), requests.Session))
    chk("T9:fallback_no_requests_sent", tr9.stats().get("requests") == 0)

    # ==================================================================
    # T10 transport_session_reuse
    # ==================================================================
    cfg10 = XT.TransportConfig(backend="requests")
    fs10 = FakeSession()
    jar10 = JAR.CookieStore(policy="session")
    jar10.update_from_response(host_a, ["acw_tc=SYNTHJAR10AAAA; Path=/"], now=1000)
    tr10 = XT.XhsTransport(cfg10, _sess=fs10, _jar=jar10)
    sess_before = tr10._sess
    signed_url = ("https://edith.xiaohongshu.com/api/sns/v4/user/login/password"
                  "?secure=QUJD%2B%2F%3D%3D&app_type=gp_release&verification_channel=1")
    tr10.request("GET", signed_url)
    tr10.request("GET", "https://edith.xiaohongshu.com/api/sns/v1/user/info?x=1")
    st10 = tr10.stats()
    chk("T10:session_object_reused",
        tr10._sess is sess_before is fs10 and len(fs10.calls) == 2,
        f"calls={len(fs10.calls)}")
    chk("T10:stats_requests_two",
        st10.get("requests") == 2 and st10.get("connections_reused") == 1
        and st10.get("session_reused") is True, str(st10))
    chk("T10:preserve_url_exact_bytes",
        bool(fs10.calls) and fs10.calls[0]["url"] == signed_url, str(fs10.calls[:1])[:240])
    chk("T10:jar_cookie_injected",
        fs10.calls[0]["headers"].get("cookie") == "acw_tc=SYNTHJAR10AAAA"
        and st10.get("cookie_source_counts", {}).get("jar") == 2,
        str(fs10.calls[0]["headers"].get("cookie")))

    fs10b = FakeSession()
    tr10b = XT.XhsTransport(cfg10, _sess=fs10b, _jar=jar10)
    tr10b.request("GET", signed_url, headers={"Cookie": "caller_cookie=1"})
    st10b = tr10b.stats()
    chk("T10:caller_cookie_not_overwritten",
        bool(fs10b.calls) and fs10b.calls[0]["headers"].get("Cookie") == "caller_cookie=1"
        and st10b.get("cookie_source_counts", {}).get("caller") == 1,
        str(fs10b.calls[0]["headers"])[:200] if fs10b.calls else "no call")

    # ==================================================================
    # T11 preload_default_off
    # ==================================================================
    cfg11 = XT.TransportConfig(backend="requests", cookie_policy="session")
    fs11 = FakeSession()
    tr11 = XT.XhsTransport(cfg11, _sess=fs11, _jar=JAR.CookieStore(policy="session"))
    plan_default = XT.PreloadPlan(
        endpoints=["/api/sns/v1/system_service/config?launchtimes=1"], cluster="intl")
    res11 = XT.preload_config_hooks(tr11, plan_default)
    chk("T11:plan_defaults_off_dryrun",
        plan_default.enabled is False and plan_default.dry_run is True)
    chk("T11:all_hooks_skipped_disabled",
        bool(res11) and all(r.get("skipped") is True and r.get("reason") == "disabled"
                            for r in res11), str(res11))
    chk("T11:fake_session_zero_calls",
        fs11.calls == [] and tr11.stats().get("requests") == 0)

    # ==================================================================
    # T12 preload_enabled_dryrun
    # ==================================================================
    plan_dry = XT.PreloadPlan(
        endpoints=["/api/sns/v1/system_service/config?launchtimes=1"],
        cluster="intl", enabled=True, dry_run=True)
    res12a = XT.preload_config_hooks(tr11, plan_dry, sign_fn=lambda m, u: {"x-unit": "1"})
    chk("T12:enabled_dry_run_still_skipped",
        bool(res12a) and all(r.get("skipped") is True and r.get("reason") == "dry_run"
                             for r in res12a) and fs11.calls == [], str(res12a))

    eps12 = ["/api/sns/v1/system_service/config?launchtimes=1",
             "/api/sns/v1/system_service/config?launchtimes=2"]
    plan_live = XT.PreloadPlan(endpoints=eps12, host_key="edith", cluster="intl",
                               enabled=True, dry_run=False)
    sign_calls: list[tuple] = []

    def sign12(method, url):
        sign_calls.append((method, url))
        return {"x-unit-sign": "1"}

    res12b = XT.preload_config_hooks(tr11, plan_live, sign_fn=sign12)
    st12 = tr11.stats()
    chk("T12:enabled_dryrun_false_calls_session",
        len(fs11.calls) == 2 and st12.get("requests") == 2
        and st12.get("connections_reused") == 1, str(st12))
    chk("T12:preload_urls_follow_intl_cluster",
        bool(fs11.calls) and all(
            c["url"].startswith("https://edith.rnote.com/api/sns/v1/system_service/config?")
            for c in fs11.calls), str([c["url"] for c in fs11.calls]))
    chk("T12:sign_fn_used_once_per_endpoint",
        len(sign_calls) == 2 and all(m == "GET" for m, _ in sign_calls))
    chk("T12:live_results_not_skipped",
        len(res12b) == 2 and all(r.get("skipped") is False for r in res12b), str(res12b))

    fs12b = FakeSession()
    tr12b = XT.XhsTransport(cfg11, _sess=fs12b, _jar=JAR.CookieStore(policy="session"))
    plan_nosign = XT.PreloadPlan(endpoints=eps12[:1], cluster="intl", enabled=True,
                                 dry_run=False)
    res_ns = XT.preload_config_hooks(tr12b, plan_nosign)
    chk("T12:no_signer_skipped",
        bool(res_ns) and res_ns[0].get("reason") == "no_signer"
        and tr12b.stats().get("requests") == 0, str(res_ns))

    # ==================================================================
    # T14 activate_host & W1A resolve_env_profile
    # ==================================================================
    chk("T14:activate_url_intl",
        LOGIN.build_activate_url(cluster="intl").startswith("https://edith.rnote.com"),
        LOGIN.build_activate_url(cluster="intl"))
    chk("T14:activate_url_cn",
        LOGIN.build_activate_url(cluster="cn").startswith("https://edith.xiaohongshu.com"),
        LOGIN.build_activate_url(cluster="cn"))
    chk("W1A:login_selftest_ok", LOGIN.selftest() == 0)

    with mock.patch.dict(os.environ, {"XHS_APP_TYPE_POLICY": "env"}):
        ep_env = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="")
    chk("W1A:resolve_env_profile_env_overseas_gp_release",
        ep_env.get("is_overseas") is True and ep_env.get("app_type") == "gp_release"
        and ep_env.get("app_type_policy") == "env", str(ep_env.get("app_type")))
    with mock.patch.dict(os.environ, {"XHS_APP_TYPE_POLICY": "apk"}):
        ep_apk = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="")
    chk("W1A:resolve_env_profile_apk_empty",
        ep_apk.get("app_type") == "" and ep_apk.get("app_type_policy") == "apk",
        str(ep_apk.get("app_type")))
    with mock.patch.dict(os.environ, {"XHS_APP_TYPE_POLICY": "env"}):
        ep_env_cn = CLIENT.resolve_env_profile("cn", zone="86", proxy_url="")
    chk("W1A:resolve_env_profile_env_cn_empty", ep_env_cn.get("app_type") == "")
    with mock.patch.dict(os.environ, {"XHS_APP_TYPE_POLICY": ""}):
        ep_def = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="")
        pol_def = CLIENT.get_app_type_policy(None)
    chk("W1A:resolve_env_profile_default_policy_env",
        ep_def.get("app_type") == "gp_release" and pol_def == "env",
        f"app_type={ep_def.get('app_type')!r} policy={pol_def!r}")

    # ==================================================================
    # W2-A §6.2 协议对齐修复（F3/F4/F5/F6/F7/F9/F10/F11 + 会话差分不变量）
    # ==================================================================
    # ---- F5: AUTH_OMIT_S2_PATHS + build_signed_headers include_s2/auth_omit_s2 ----
    want_s2_paths = (
        "/api/v1/register/android", "/api/sns/v1/user/activate",
        "/api/sns/v4/user/login/",
    )
    chk("W2A:f5_auth_omit_s2_paths_constant",
        tuple(CLIENT.AUTH_OMIT_S2_PATHS) == want_s2_paths, str(CLIENT.AUTH_OMIT_S2_PATHS))
    chk("W2A:f5_auth_omit_s2_path_match",
        all(CLIENT.is_auth_omit_s2_path(p) for p in (
            "/api/v1/register/android", "/api/sns/v1/user/activate",
            "/api/sns/v4/user/login/password?x=1",
            "/api/sns/v4/user/login/device_password"))
        and not CLIENT.is_auth_omit_s2_path("/api/sns/v6/homefeed"))

    class _StubTiny:
        device = None
        launch_id = "1798195719"

        def __init__(self):
            self.calls = 0

        def sign(self, method, host, path, query="", body=b""):
            self.calls += 1
            return {
                "x-mini-gid": "7f45" + "ab" * 26,
                "x-mini-mua": "MUASTUBSYNTHAAAA",
                "x-mini-s1": "S1STUBSYNTHBBBBBB",
                "x-mini-s2": "S2STUBSYNTHCCCCCC",
                "x-mini-sig": "SIGSTUBSYNTHDDDDD",
            }

    stub = _StubTiny()
    url_auth = "https://edith.xiaohongshu.com/api/sns/v4/user/login/password?secure=SYNTH"
    url_biz = "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0"
    h_def_s2 = CLIENT.build_signed_headers(stub, "GET", url_auth, now_ms=1800000000000)
    chk("W2A:f5_default_keeps_s2", "x-mini-s2" in h_def_s2, str(sorted(h_def_s2))[:160])
    h_omit_auth = CLIENT.build_signed_headers(stub, "GET", url_auth, now_ms=1800000000000,
                                              auth_omit_s2=True)
    chk("W2A:f5_auth_omit_s2_drops_on_auth", "x-mini-s2" not in h_omit_auth)
    h_omit_biz = CLIENT.build_signed_headers(stub, "GET", url_biz, now_ms=1800000000000,
                                             auth_omit_s2=True)
    chk("W2A:f5_auth_omit_s2_keeps_on_business", "x-mini-s2" in h_omit_biz)
    h_inc_false = CLIENT.build_signed_headers(stub, "GET", url_biz, now_ms=1800000000000,
                                              include_s2=False)
    chk("W2A:f5_include_s2_false_drops_on_business", "x-mini-s2" not in h_inc_false)
    h_inc_true = CLIENT.build_signed_headers(stub, "GET", url_auth, now_ms=1800000000000,
                                             include_s2=True, auth_omit_s2=True)
    chk("W2A:f5_include_s2_true_overrides_auth_omit", "x-mini-s2" in h_inc_true)

    # ---- F6: build_common_params stage / ctry_override / stable_launch_id ----
    def _cp_map(**kw):
        raw_cp = CLIENT.build_common_params(SYNTH_DEVICE, "7f45" + "ab" * 26, now=1800000000, **kw)
        out: dict[str, str] = {}
        for part in raw_cp.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k] = urllib.parse.unquote_plus(v)
        return out

    cp_f6_default = _cp_map()
    chk("W2A:f6_default_flag_level_four",
        cp_f6_default.get("identifier_flag") == "4"
        and cp_f6_default.get("device_level") == "4", str(cp_f6_default.get("identifier_flag")))
    cp_f6_reg = _cp_map(stage="register")
    chk("W2A:f6_stage_register_zeros",
        cp_f6_reg.get("identifier_flag") == "0" and cp_f6_reg.get("device_level") == "0")
    cp_f6_act = _cp_map(stage="activate")
    chk("W2A:f6_stage_activate_keeps_four",
        cp_f6_act.get("identifier_flag") == "4" and cp_f6_act.get("device_level") == "4")
    cp_f6_ctry = _cp_map(ctry_override={"data_ctry": "US", "holder_ctry": "DE", "active_ctry": ""})
    chk("W2A:f6_ctry_override_allows_empty",
        cp_f6_ctry.get("data_ctry") == "US" and cp_f6_ctry.get("holder_ctry") == "DE"
        and "active_ctry" in cp_f6_ctry and cp_f6_ctry.get("active_ctry") == "",
        str({k: cp_f6_ctry.get(k) for k in ("data_ctry", "holder_ctry", "active_ctry")}))
    cp_f6_now = _cp_map(fingerprint_mode="diverse")
    chk("W2A:f6_launch_defaults_to_now",
        cp_f6_now.get("launch_id") == "1800000000", str(cp_f6_now.get("launch_id")))
    cp_f6_stable = _cp_map(fingerprint_mode="diverse", launch_id="1798195719",
                           stable_launch_id=True)
    chk("W2A:f6_stable_launch_id",
        cp_f6_stable.get("launch_id") == "1798195719", str(cp_f6_stable.get("launch_id")))
    h_f6_signed = CLIENT.build_signed_headers(
        stub, "POST", "https://edith.xiaohongshu.com/api/v1/register/android", b"{}",
        now_ms=1800000000000, stage="register",
        ctry_override={"data_ctry": "AE", "holder_ctry": "US", "active_ctry": ""},
        stable_launch_id=True, fingerprint_mode="diverse", launch_id="1798195719")
    cp_f6_signed = str(h_f6_signed.get("xy-common-params") or "")
    chk("W2A:f6_signed_headers_forward_kwargs",
        "identifier_flag=0" in cp_f6_signed and "device_level=0" in cp_f6_signed
        and "data_ctry=AE" in cp_f6_signed and "holder_ctry=US" in cp_f6_signed
        and "launch_id=1798195719" in cp_f6_signed, cp_f6_signed[:200])

    # ---- F10: resolve_env_profile ctry_source + assert_host_cluster_consistency ----
    with mock.patch.dict(os.environ, {"XHS_APP_TYPE_POLICY": "env"}):
        ep_f10_cn = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="", ctry_source="cn")
        ep_f10_us = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="", ctry_source="us")
        ep_f10_intl = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="",
                                                 ctry_source="intl")
        ep_f10_def = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="")
    chk("W2A:f10_ctry_source_cn",
        (ep_f10_cn.get("data_ctry"), ep_f10_cn.get("holder_ctry"), ep_f10_cn.get("active_ctry"),
         ep_f10_cn.get("ctry_source")) == ("CN", "CN", "CN", "cn"), str(ep_f10_cn.get("ctry_source")))
    chk("W2A:f10_ctry_source_us",
        (ep_f10_us.get("data_ctry"), ep_f10_us.get("holder_ctry"), ep_f10_us.get("active_ctry"),
         ep_f10_us.get("ctry_source")) == ("US", "US", "US", "us"), str(ep_f10_us.get("ctry_source")))
    chk("W2A:f10_ctry_source_intl",
        (ep_f10_intl.get("data_ctry"), ep_f10_intl.get("holder_ctry"),
         ep_f10_intl.get("active_ctry"), ep_f10_intl.get("ctry_source")) == ("AE", "US", "", "intl"),
        str(ep_f10_intl.get("ctry_source")))
    chk("W2A:f10_ctry_source_default_env", ep_f10_def.get("ctry_source") == "env")
    w_f10_intl = CLIENT.assert_host_cluster_consistency(
        "https://edith.rnote.com/api/sns/v4/user/login/password", "intl",
        data_ctry="CN", active_ctry="")
    chk("W2A:f10_intl_cluster_cn_data_explicit_warn",
        any("data_ctry_cn_with_intl_cluster" in w for w in w_f10_intl)
        and any("ctry_cn_with_intl_cluster" in w for w in w_f10_intl), str(w_f10_intl))
    w_f10_cn_ok = CLIENT.assert_host_cluster_consistency(
        "https://edith.xiaohongshu.com/api/sns/v4/user/login/password", "cn",
        data_ctry="CN", active_ctry="CN")
    chk("W2A:f10_cn_cluster_cn_data_clean", w_f10_cn_ok == [], str(w_f10_cn_ok))

    envp_f9 = {
        "channel": "GooglePlay", "origin_channel": "GooglePlay", "overseas_channel": "1",
        "lang": "en", "dlang": "en", "mlanguage": "en_us", "tz": "America/New_York",
        "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
    }
    dcw_f9 = LOGIN.default_common_values(dev, "7f45" + "ab" * 26, now=1800000000,
                                         env_profile=envp_f9)
    chk("W2A:f9_default_common_values_env_profile",
        all(dcw_f9.get(k) == v for k, v in envp_f9.items()),
        str({k: dcw_f9.get(k) for k in ("channel", "overseas_channel", "data_ctry")}))
    h_f9_ua, _r9 = LOGIN.build_headers(dev, "7f45" + "ab" * 26, ms=1800000000000)
    ua9 = str(h_f9_ua.get("user-agent") or "")
    chk("W2A:f9_build_headers_android_ua",
        ua9.startswith("Dalvik/") and "okhttp/4.12.0" not in ua9, ua9)
    h_f9_env, _r9b = LOGIN.build_headers(dev, "7f45" + "ab" * 26, ms=1800000000000,
                                         env_profile=envp_f9)
    cp9 = str(h_f9_env.get("xy-common-params") or "")
    chk("W2A:f9_build_headers_env_profile_keys",
        "channel=GooglePlay" in cp9 and "overseas_channel=1" in cp9
        and "data_ctry=AE" in cp9 and "holder_ctry=US" in cp9, cp9[:200])

    # ---- F11: PreloadPlan profile + PRELOAD_ENDPOINTS_EXTENDED ----
    ext_want = (
        "/api/sns/v1/system/switch_config",
        "/api/sns/v1/system_service/config?launchtimes=1",
        "/api/sns/v1/system_service/launch",
        "/api/sns/v3/system_service/flag_exp",
        "/api/sns/thoth/decision/result",
        "/api/sns/v1/system_service/signal_report",
        "/api/sns/v2/system_service/device/regist",
    )
    chk("W2A:f11_preload_constants",
        tuple(XT.PRELOAD_ENDPOINTS_MINIMAL) == ("/api/sns/v1/system_service/config?launchtimes=1",)
        and tuple(XT.PRELOAD_ENDPOINTS_EXTENDED) == ext_want,
        str(XT.PRELOAD_ENDPOINTS_EXTENDED))
    plan_f11_min = XT.PreloadPlan()
    chk("W2A:f11_default_minimal_plan",
        plan_f11_min.profile == "minimal"
        and list(plan_f11_min.endpoints) == ["/api/sns/v1/system_service/config?launchtimes=1"]
        and plan_f11_min.enabled is False and plan_f11_min.dry_run is True,
        str(plan_f11_min.endpoints))
    plan_f11_ext = XT.PreloadPlan(profile="extended")
    chk("W2A:f11_extended_default_endpoints",
        plan_f11_ext.profile == "extended"
        and list(plan_f11_ext.endpoints) == list(ext_want)
        and plan_f11_ext.enabled is False, str(plan_f11_ext.endpoints))
    plan_f11_custom = XT.PreloadPlan(profile="extended",
                                     endpoints=["/api/sns/v1/system_service/launch"])
    chk("W2A:f11_explicit_endpoints_win",
        list(plan_f11_custom.endpoints) == ["/api/sns/v1/system_service/launch"])
    fs_f11 = FakeSession()
    tr_f11 = XT.XhsTransport(cfg11, _sess=fs_f11, _jar=JAR.CookieStore(policy="session"))
    res_f11_off = XT.preload_config_hooks(tr_f11, plan_f11_ext)
    chk("W2A:f11_extended_disabled_no_calls",
        len(res_f11_off) == 7
        and all(r.get("skipped") is True and r.get("reason") == "disabled" for r in res_f11_off)
        and fs_f11.calls == [] and tr_f11.stats().get("requests") == 0,
        f"len={len(res_f11_off)} calls={len(fs_f11.calls)}")

    # ---- F3/F4/F7: xhs_pure_virtual_activate host plan + register stage ----
    import xhs_pure_virtual_activate as PVA  # noqa: PLC0415
    hp_legacy = PVA.resolve_host_plan()
    chk("W2A:f3_legacy_host_plan_default",
        hp_legacy.get("territory_probe") == "https://edith.xiaohongshu.com"
        and hp_legacy.get("pre_activate_bind") == "https://www.xiaohongshu.com"
        and hp_legacy.get("register") == "https://as.xiaohongshu.com"
        and hp_legacy.get("cfg") == "https://as.xiaohongshu.com"
        and hp_legacy.get("dvf_gch") == "https://as.xiaohongshu.com"
        and hp_legacy.get("activate") == "https://edith.xiaohongshu.com", str(hp_legacy))
    hp_intl = PVA.resolve_host_plan("intl")
    chk("W2A:f3_intl_host_plan",
        hp_intl.get("territory_probe") == "https://edith.rnote.com"
        and hp_intl.get("pre_activate_bind") == "https://www.rnote.com"
        and hp_intl.get("register") == "https://as.rnote.com"
        and hp_intl.get("cfg") == "https://as.rnote.com"
        and hp_intl.get("dvf_gch") == "https://as.rnote.com"
        and hp_intl.get("activate") == "https://edith.rnote.com", str(hp_intl))
    hp_cn = PVA.resolve_host_plan("cn")
    chk("W2A:f3_cn_host_plan_matches_legacy", hp_cn == hp_legacy, str(hp_cn))
    hp_ovr = PVA.resolve_host_plan("cn", override_base="https://edith.rnote.com")
    chk("W2A:f3_override_base_wins",
        all(v == "https://edith.rnote.com" for v in hp_ovr.values()), str(hp_ovr))

    class _FakePvaDev:
        device_id = dev
        uis = "light"

    cp_f7_reg = PVA._common_params(_FakePvaDev(), "7f45" + "ab" * 26, "did0", 1800000000,
                                   stage="register")
    cp_f7_std = PVA._common_params(_FakePvaDev(), "7f45" + "ab" * 26, "did0", 1800000000)
    chk("W2A:f7_common_params_register_stage",
        "identifier_flag=0" in cp_f7_reg and "device_level=0" in cp_f7_reg
        and "identifier_flag=4" in cp_f7_std and "device_level=4" in cp_f7_std,
        cp_f7_reg[:160])

    class _FakePvaResp:
        def __init__(self, status: int, payload: dict):
            self.status = status
            self.text = json.dumps(payload, ensure_ascii=False)
            self.headers: dict = {}
            self.json_data = payload
            self.elapsed_ms = 1
            self.redacted_headers: dict = {}

    class _FakePvaTransport:
        def __init__(self):
            self.calls: list[dict] = []
            self._jar = None

        def stats(self):
            return {"requests": len(self.calls)}

        def request(self, method, url, headers=None, body=None, timeout=None,
                    follow_redirects=True):
            self.calls.append({"method": method, "url": str(url),
                               "headers": {str(k).lower(): v for k, v in (headers or {}).items()}})
            u = str(url)
            if "device_type" in u:
                return _FakePvaResp(200, {"code": 0, "success": True, "data": {}})
            if "register/android" in u:
                return _FakePvaResp(200, {"code": 0, "success": True,
                                          "data": {"g": "7f45" + "ab" * 26}})
            if "user/activate" in u:
                return _FakePvaResp(200, {"code": 0, "success": True, "data": {
                    "session": "1798990000000000000001",
                    "userid": "680000000000000000000001", "ssk": "SYNTH_SSK",
                    "secure_session": "sec", "user_token": "utok"}})
            return _FakePvaResp(200, {"code": 0, "success": True, "data": {}})

    fake_tr_pva = _FakePvaTransport()
    rep_pva, guest_pva = PVA.run_virtual_activate(
        seed="w2a-offline-seed-1", model_preset="pixel5_android14", verbose=False,
        upload_profile=False, env_mode="cn", transport=fake_tr_pva, host_cluster="intl")
    hosts_used = {c["url"].split("/api/", 1)[0] for c in fake_tr_pva.calls}
    chk("W2A:f3_f4_activate_host_plan_recorded",
        rep_pva.get("ok") is True
        and isinstance(rep_pva.get("host_plan"), dict)
        and rep_pva["host_plan"].get("register") == "https://as.rnote.com"
        and rep_pva["host_plan"].get("activate") == "https://edith.rnote.com"
        and hosts_used <= {"https://edith.rnote.com", "https://www.rnote.com",
                           "https://as.rnote.com"},
        f"ok={rep_pva.get('ok')} hosts={sorted(hosts_used)}")
    chk("W2A:f3_f4_activate_guest_session_ok",
        isinstance(guest_pva, dict) and guest_pva.get("sid") == "1798990000000000000001")

    def _pva_hdr(call: dict | None, name: str) -> str:
        return str((call or {}).get("headers", {}).get(name.lower(), ""))

    calls_by_path: dict[str, dict] = {}
    for c in fake_tr_pva.calls:
        cu = c["url"]
        if cu.endswith("/api/sns/v1/system/device_type") or "device_type" in cu:
            calls_by_path.setdefault("territory_probe", c)
        if "/system_service/pre_activate_bind" in cu:
            calls_by_path.setdefault("pre_activate", c)
        if cu.endswith("/api/v1/register/android"):
            calls_by_path.setdefault("register", c)
        if cu.endswith("/api/v1/cfg/android"):
            calls_by_path.setdefault("cfg", c)
        if cu.endswith("/api/v1/dvf/gch/android"):
            calls_by_path.setdefault("dvf", c)
        if cu.endswith("/api/sns/v1/user/activate"):
            calls_by_path.setdefault("activate", c)
    cp_reg_pva = _pva_hdr(calls_by_path.get("register"), "xy-common-params")
    cp_cfg_pva = _pva_hdr(calls_by_path.get("cfg"), "xy-common-params")
    cp_act_pva = _pva_hdr(calls_by_path.get("activate"), "xy-common-params")
    chk("W2A:f7_register_step_flag_level_zero",
        "identifier_flag=0" in cp_reg_pva and "device_level=0" in cp_reg_pva, cp_reg_pva[:160])
    chk("W2A:f7_other_steps_flag_level_four",
        "identifier_flag=4" in cp_cfg_pva and "device_level=4" in cp_cfg_pva
        and "identifier_flag=4" in cp_act_pva and "device_level=4" in cp_act_pva)

    fake_tr_pva2 = _FakePvaTransport()
    rep_pva2, _g_pva2 = PVA.run_virtual_activate(
        seed="w2a-offline-seed-2", model_preset="pixel5_android14", verbose=False,
        upload_profile=False, env_mode="cn", transport=fake_tr_pva2)
    chk("W2A:f3_default_host_cluster_legacy_hosts",
        rep_pva2.get("ok") is True
        and rep_pva2.get("host_plan", {}).get("register") == "https://as.xiaohongshu.com"
        and all(c["url"].startswith(("https://edith.xiaohongshu.com",
                                     "https://www.xiaohongshu.com",
                                     "https://as.xiaohongshu.com"))
                for c in fake_tr_pva2.calls),
        str(rep_pva2.get("error")))

    # ---- 会话差分不变量：同设备跨账号 CN vs Intl 合成夹具（脱敏零明文）----
    _shared_dev = {
        "device_id": "00000000-0000-4000-8000-000000000001",
        "device_seed": "oss-diff-seed",
        "gid": "7f450000111122223333444455556666777788889999aaaabbbbcccc",
        "did": "0123456789abcdef0123456789abcdef",
        "android_id": "0123456789abcdef",
        "k64": "ab" * 64,
        "territory_hmac": "SYNTH_TERRITORY_HMAC_VAL_0001",
        "main_hmac": "SYNTH_MAIN_HMAC_VAL_0001",
        "proxy": "socks5h://demo_user:demo_secret_pw@proxy.example.com:1080",
    }
    s_sms = {
        **_shared_dev,
        "sid": "0000000000000000000001", "id_token": "synth_id_token_sms_001",
        "ssk_b64": "SYNTH_SSK_SMS_000000000000000000000000000001=",
        "user_id": "000000000000000000000001", "secure_session": "synth_sec_sms_001",
        "user_token": "synth_utok_sms_001", "device_password": "synth_dp_sms_001",
        "phone": "202****0100", "mode": "sms", "source": "sms_login",
        "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN",
        "env_region": "overseas", "channel": "GooglePlay", "origin_channel": "GooglePlay",
        "overseas_channel": "1", "lang": "en", "dlang": "en", "mlanguage": "en_us",
        "tz": "America/New_York",
        "last_check": {"host": "edith.xiaohongshu.com"},
    }
    s_pwd = {
        **_shared_dev,
        "sid": "0000000000000000000002", "id_token": "synth_id_token_pwd_002",
        "ssk_b64": "SYNTH_SSK_PWD_000000000000000000000000000002=",
        "user_id": "000000000000000000000002", "secure_session": "synth_sec_pwd_002",
        "user_token": "synth_utok_pwd_002", "device_password": "synth_dp_pwd_002",
        "phone": "202****0199", "mode": "password", "source": "password_login",
        "cluster": "intl", "data_ctry": "AE", "holder_ctry": "US", "active_ctry": "",
        "xy_tt": "1,synth_tt_token,1900000000",
        "last_check": {"host": "edith.rnote.com"},
    }

    def _dig(v) -> str:
        return hashlib.sha256(str(v or "").encode("utf-8")).hexdigest()[:12]

    shared_keys = ("device_id", "device_seed", "gid", "did", "android_id", "k64",
                   "territory_hmac", "main_hmac")
    chk("W2A:json_diff_shared_device_identity",
        all(_dig(s_sms.get(k)) == _dig(s_pwd.get(k)) for k in shared_keys),
        str({k: _dig(s_sms.get(k)) == _dig(s_pwd.get(k)) for k in shared_keys}))
    diff_keys = ("sid", "id_token", "ssk_b64", "user_id", "secure_session", "user_token",
                 "device_password", "phone", "mode", "source")
    chk("W2A:json_diff_distinct_account_fields",
        all(bool(s_sms.get(k)) and bool(s_pwd.get(k)) and s_sms.get(k) != s_pwd.get(k)
            for k in diff_keys),
        str([k for k in diff_keys if s_sms.get(k) == s_pwd.get(k)]))
    chk("W2A:json_diff_cluster_ctry_sms_cn",
        s_sms.get("cluster") == "cn" and s_sms.get("data_ctry") == "CN"
        and s_sms.get("holder_ctry") == "CN" and s_sms.get("active_ctry") == "CN")
    chk("W2A:json_diff_cluster_ctry_pwd_intl",
        s_pwd.get("cluster") == "intl" and s_pwd.get("data_ctry") == "AE"
        and s_pwd.get("holder_ctry") == "US" and s_pwd.get("active_ctry") == "")
    chk("W2A:json_diff_sms_overseas_env_on_cn_cluster",
        s_sms.get("env_region") == "overseas" and s_sms.get("channel") == "GooglePlay"
        and s_sms.get("origin_channel") == "GooglePlay"
        and s_sms.get("overseas_channel") == "1" and s_sms.get("lang") == "en"
        and s_sms.get("dlang") == "en" and s_sms.get("mlanguage") == "en_us"
        and str(s_sms.get("tz") or "").startswith("America/"))
    chk("W2A:json_diff_pwd_xy_tt_present_sms_absent",
        bool(s_pwd.get("xy_tt")) and "xy_tt" not in s_sms)
    chk("W2A:json_diff_phone_masked",
        re.fullmatch(r"\d{3}\*{4}\d{4}", str(s_sms.get("phone") or "")) is not None
        and re.fullmatch(r"\d{3}\*{4}\d{4}", str(s_pwd.get("phone") or "")) is not None)
    chk("W2A:json_diff_last_check_host_cluster_consistent",
        CLIENT.assert_host_cluster_consistency(
            "https://" + str((s_sms.get("last_check") or {}).get("host")), "cn",
            data_ctry=s_sms.get("data_ctry"), active_ctry=s_sms.get("active_ctry")) == []
        and CLIENT.assert_host_cluster_consistency(
            "https://" + str((s_pwd.get("last_check") or {}).get("host")), "intl",
            data_ctry=s_pwd.get("data_ctry"), active_ctry=s_pwd.get("active_ctry")) == [])
    w_sms_intl = CLIENT.assert_host_cluster_consistency(
        "https://edith.rnote.com/api/sns/v4/user/login/password", "intl",
        data_ctry=s_sms.get("data_ctry"), active_ctry=s_sms.get("active_ctry"))
    chk("W2A:json_diff_sms_cn_ctry_on_intl_warns",
        any("data_ctry_cn_with_intl_cluster" in w for w in w_sms_intl)
        and any("ctry_cn_with_intl_cluster" in w for w in w_sms_intl),
        f"warnings={len(w_sms_intl)}")

    secret_keys = ("sid", "id_token", "ssk_b64", "device_password", "secure_session",
                   "user_token", "k64", "territory_hmac", "main_hmac", "device_id", "gid",
                   "did", "phone", "xy_tt")
    redacted_view: dict = {}
    for tag, s in (("sms", s_sms), ("pwd", s_pwd)):
        redacted_view[tag] = {
            k: {"len": len(str(s.get(k) or "")), "sha256_12": _dig(s.get(k))}
            for k in secret_keys if k in s
        }
        redacted_view[tag]["proxy_redacted"] = re.sub(
            r"://[^@/]+@", "://<redacted>@", str(s.get("proxy") or ""))
        redacted_view[tag]["cluster"] = s.get("cluster")
        redacted_view[tag]["data_ctry"] = s.get("data_ctry")
        redacted_view[tag]["holder_ctry"] = s.get("holder_ctry")
        redacted_view[tag]["active_ctry"] = s.get("active_ctry")
    rendered_view = json.dumps(redacted_view, ensure_ascii=False)
    leaked_keys = [
        k for tag, s in (("sms", s_sms), ("pwd", s_pwd)) for k in secret_keys
        if len(str(s.get(k) or "")) >= 8 and str(s.get(k)) in rendered_view
    ]
    proxy_pws = []
    for s in (s_sms, s_pwd):
        m_pw = re.search(r"://[^:@/]+:([^@/]+)@", str(s.get("proxy") or ""))
        if m_pw:
            proxy_pws.append(m_pw.group(1))
    chk("W2A:json_diff_redaction_zero_plaintext",
        leaked_keys == [] and "<redacted>@" in rendered_view
        and all(not pw or pw not in rendered_view for pw in proxy_pws),
        f"leaked_keys={leaked_keys}")

    # ==================================================================
    # W9：W8 官方 GP 9570903 真机线缆真值 R1–R5 落地回归（全离线）
    # ==================================================================
    import base64 as _b64  # noqa: PLC0415
    import xhs_k64_chain as K64  # noqa: PLC0415
    import xhs_k64_forward as K64F  # noqa: PLC0415

    # ---- R1: xhs_k64_chain 双领地头（[4,4,0,80] cn / [4,4,0,0] intl）----
    _w9_dev = SYNTH_DEVICE
    _w9_k64 = bytes((i * 7 + 3) & 0xFF for i in range(64))
    _w9_kb = K64F.keybuf_for_device(_w9_dev)
    _w9_hmac_cn = _b64.b64encode(
        K64F.cbc_encrypt(K64.HEADER_CN + _w9_k64 + K64.PADDING, _w9_kb)).decode("ascii")
    _w9_hmac_intl = _b64.b64encode(
        K64F.cbc_encrypt(K64.HEADER_INTL + _w9_k64 + K64.PADDING, _w9_kb)).decode("ascii")
    chk("W9:k64_header_constants",
        K64.HEADER_CN == K64.HEADER == bytes.fromhex("04000000040000000000000050000000")
        and K64.HEADER_INTL == bytes.fromhex("04000000040000000000000000000000")
        and K64.KNOWN_HEADERS == (K64.HEADER_CN, K64.HEADER_INTL),
        str(K64.KNOWN_HEADERS))
    chk("W9:k64_derive_cn_header_roundtrip", K64.derive_k64(_w9_hmac_cn, _w9_dev) == _w9_k64)
    chk("W9:k64_derive_intl_header_roundtrip", K64.derive_k64(_w9_hmac_intl, _w9_dev) == _w9_k64)
    _w9_info_intl = K64.inspect_k64_header(K64.HEADER_INTL + _w9_k64 + K64.PADDING)
    _w9_info_cn = K64.inspect_k64_header(K64.HEADER_CN + _w9_k64 + K64.PADDING)
    chk("W9:k64_inspect_header_clusters",
        _w9_info_intl.get("cluster") == "intl" and _w9_info_cn.get("cluster") == "cn"
        and _w9_info_intl.get("header_u32_le") == [4, 4, 0, 0]
        and _w9_info_cn.get("header_u32_le") == [4, 4, 0, 80]
        and _w9_info_intl.get("padding_matches") is True
        and _w9_info_intl.get("len") == 96, str(_w9_info_intl))
    chk("W9:k64_inspect_header_no_key_leak",
        set(_w9_info_intl) == {"len", "header_u32_le", "cluster", "padding_matches"}
        and _w9_k64.hex() not in json.dumps(_w9_info_intl)
        and str(_w9_k64.hex())[:16] not in json.dumps(_w9_info_intl))
    _w9_rejected = False
    _w9_reject_msg = ""
    try:
        K64.derive_k64(_w9_hmac_intl, _w9_dev, allow_intl_header=False)
    except ValueError as _e:
        _w9_rejected = "plaintext header mismatch" in str(_e)
        _w9_reject_msg = str(_e)
    chk("W9:k64_strict_rejects_intl_header", _w9_rejected, _w9_reject_msg)
    chk("W9:k64_strict_accepts_cn_header",
        K64.derive_k64(_w9_hmac_cn, _w9_dev, allow_intl_header=False) == _w9_k64)
    _w9_bad_plain = bytes.fromhex("0102030405060708090a0b0c0d0e0f10") + _w9_k64 + K64.PADDING
    _w9_bad_msg = ""
    try:
        K64.extract_k64(_w9_bad_plain)
    except ValueError as _e:
        _w9_bad_msg = str(_e)
    chk("W9:k64_bad_header_error_message",
        "plaintext header mismatch" in _w9_bad_msg and "header_u32_le=" in _w9_bad_msg
        and "padding_matches=" in _w9_bad_msg, _w9_bad_msg)
    chk("W9:k64_inspect_unknown_cluster",
        K64.inspect_k64_header(_w9_bad_plain).get("cluster") == "unknown"
        and K64.inspect_k64_header(_w9_bad_plain).get("padding_matches") is True)

    # ---- R2/R3/R5: xhs_offline_client 常量 / sg_ae / build+cpu_abi 联动 / L415 16 头 ----
    with mock.patch.dict(os.environ, {"XHS_APP_TYPE_POLICY": "env"}):
        _w9_ep_sg = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="",
                                               ctry_source="sg_ae")
        _w9_ep_gp = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="",
                                               ctry_source="intl",
                                               build_code=CLIENT.VERSION_CODE_GP,
                                               cpu_abi="arm64-v8a")
        _w9_ep_def = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="")
        _w9_ep_intl_old = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="",
                                                     ctry_source="intl")
        _w9_ep_sess = CLIENT.resolve_env_profile("overseas", zone="1", proxy_url="",
                                                 session={"build": "9570903"})
    chk("W9:client_ctry_source_sg_ae",
        (_w9_ep_sg.get("data_ctry"), _w9_ep_sg.get("holder_ctry"),
         _w9_ep_sg.get("active_ctry"), _w9_ep_sg.get("ctry_source")) == ("SG", "AE", "", "sg_ae"),
        str({k: _w9_ep_sg.get(k) for k in ("data_ctry", "holder_ctry", "active_ctry", "ctry_source")}))
    chk("W9:client_preset_constants",
        CLIENT.VERSION_CODE_CN == "9570805" and CLIENT.VERSION_CODE_GP == "9570903"
        and CLIENT.GP9570903_PRESET.get("build") == "9570903"
        and CLIENT.GP9570903_PRESET.get("cpu_abi") == "arm64-v8a"
        and CLIENT.GP9570903_PRESET.get("cold_ctry_source") == "sg_ae"
        and CLIENT.GP9570903_PRESET.get("include_s2") is False
        and CLIENT.GP9570903_PRESET.get("omit_business_params") is True)
    chk("W9:client_profile_build_cpu_abi",
        _w9_ep_gp.get("build") == "9570903" and _w9_ep_gp.get("cpu_abi") == "arm64-v8a")
    chk("W9:client_profile_session_build_code",
        _w9_ep_sess.get("build") == "9570903")
    chk("W9:client_default_profile_unchanged",
        "build" not in _w9_ep_def and "cpu_abi" not in _w9_ep_def
        and (_w9_ep_def.get("data_ctry"), _w9_ep_def.get("holder_ctry"),
             _w9_ep_def.get("active_ctry")) == ("AE", "US", "")
        and _w9_ep_def.get("ctry_source") == "env"
        and "build" not in _w9_ep_intl_old and "cpu_abi" not in _w9_ep_intl_old)

    class _StubTinyW9:
        def sign(self, method, host, path, query="", body=b""):
            return {"x-mini-gid": "7f45" + "ab" * 26, "x-mini-mua": "MUASTUBW9",
                    "x-mini-s1": "S1STUBW9", "x-mini-s2": "S2STUBW9", "x-mini-sig": "SIGSTUBW9"}

    _w9_url_vfc = "https://edith.rnote.com/api/sns/v4/user/login/password?secure=SYNTH"
    _w9_h_l415 = CLIENT.build_signed_headers(
        _StubTinyW9(), "GET", _w9_url_vfc, now_ms=1800000000000,
        sid="1798990000000000000001", device_id=SYNTH_DEVICE, env_profile=_w9_ep_gp,
        data_ctry="AE", holder_ctry="US", active_ctry="",
        x_trace_page_current="app_loading_page",
        xy_scene="fs=0&point=0", include_s2=False, omit_business_params=True)
    _w9_cp_l415 = dict(_p.split("=", 1) for _p in _w9_h_l415.get("xy-common-params", "").split("&")
                       if "=" in _p)
    chk("W9:client_l415_16_headers_ordered",
        len(_w9_h_l415) == 16 and list(_w9_h_l415) == list(CLIENT.L415_HEADER_ORDER)
        and "xy-business-params" not in _w9_h_l415 and "x-mini-s2" not in _w9_h_l415
        and "xy-direction" not in _w9_h_l415
        and _w9_h_l415.get("accept-encoding") == "gzip",
        f"n={len(_w9_h_l415)} keys={list(_w9_h_l415)}")
    chk("W9:client_l415_build_triple_linkage",
        _w9_cp_l415.get("build") == "9570903" and _w9_cp_l415.get("cpu_abi") == "arm64-v8a"
        and _w9_h_l415.get("xy-platform-info") ==
            f"platform=android&build=9570903&deviceId={SYNTH_DEVICE}"
        and "Build/9570903" in _w9_h_l415.get("user-agent", "")
        and "Build/9570805" not in _w9_h_l415.get("user-agent", ""),
        str(_w9_h_l415.get("xy-platform-info")))
    chk("W9:client_l415_trace_scene_ctry",
        _w9_cp_l415.get("x_trace_page_current") == "app_loading_page"
        and _w9_h_l415.get("xy-scene") == "fs=0&point=0"
        and _w9_cp_l415.get("data_ctry") == "AE" and _w9_cp_l415.get("holder_ctry") == "US"
        and "active_ctry" in _w9_cp_l415 and _w9_cp_l415.get("active_ctry") == "")
    _w9_h_legacy = CLIENT.build_signed_headers(_StubTinyW9(), "GET", _w9_url_vfc,
                                               now_ms=1800000000000)
    chk("W9:client_default_signed_headers_unchanged",
        "build=9570805" in _w9_h_legacy.get("xy-common-params", "")
        and _w9_h_legacy.get("xy-platform-info", "").startswith("platform=android&build=9570805&")
        and "Build/9570805" in _w9_h_legacy.get("user-agent", "")
        and "xy-business-params" in _w9_h_legacy and "x-mini-s2" in _w9_h_legacy
        and "xy-direction" in _w9_h_legacy
        and list(_w9_h_legacy) == list(CLIENT.reorder_headers_real_order(_w9_h_legacy)),
        str(list(_w9_h_legacy)))
    _w9_cp_default = CLIENT.build_common_params(SYNTH_DEVICE, "7f45" + "ab" * 26, now=1800000000)
    chk("W9:client_default_common_params_unchanged",
        "build=9570805" in _w9_cp_default and "cpu_abi=armeabi-v7a" in _w9_cp_default,
        _w9_cp_default[:200])

    _w9_lh_gp, _w9_lres_gp = LOGIN.build_headers(
        _w9_dev, "7f45" + "ab" * 26, build_code="9570903", cluster="intl")
    chk("W9:login_build_headers_gp_linkage",
        "build=9570903" in _w9_lh_gp.get("xy-common-params", "")
        and _w9_lh_gp.get("xy-platform-info") ==
            f"platform=android&build=9570903&deviceId={_w9_dev}"
        and "Build/9570903" in _w9_lh_gp.get("user-agent", "")
        and "Build/9570805" not in _w9_lh_gp.get("user-agent", ""),
        str(_w9_lh_gp.get("xy-platform-info")))
    _w9_lh_def, _w9_lres_def = LOGIN.build_headers(_w9_dev, "7f45" + "ab" * 26,
                                                   ms=1800000000000)
    chk("W9:login_build_headers_default_unchanged",
        "build=9570805" in _w9_lh_def.get("xy-common-params", "")
        and _w9_lh_def.get("xy-platform-info") ==
            f"platform=android&build=9570805&deviceId={_w9_dev}"
        and "Build/9570805" in _w9_lh_def.get("user-agent", ""))
    chk("W9:login_default_common_values_build",
        LOGIN.default_common_values(_w9_dev, "g1").get("build") == "9570805"
        and LOGIN.default_common_values(_w9_dev, "g1", build_code="9570903").get("build") == "9570903")

    # ---- R1/R2/R3/R5: xhs_pure_virtual_activate 离线 mock（intl + GP 9570903 + sg_ae）----
    class _W9PvaResp:
        def __init__(self, status: int, payload: dict, headers: dict | None = None):
            self.status = status
            self.text = json.dumps(payload, ensure_ascii=False)
            self.headers = dict(headers or {})
            self.json_data = payload
            self.elapsed_ms = 1
            self.redacted_headers: dict = {}

    class _W9PvaTransport:
        def __init__(self):
            self.calls: list[dict] = []
            self._jar = None
            self.territory = None
            self.k64 = bytes((i * 11 + 5) & 0xFF for i in range(64))

        def stats(self):
            return {"requests": len(self.calls)}

        def request(self, method, url, headers=None, body=None, timeout=None,
                    follow_redirects=True):
            h = {str(k).lower(): v for k, v in (headers or {}).items()}
            self.calls.append({"method": method, "url": str(url), "headers": h})
            u = str(url)
            if "device_type" in u:
                if self.territory is None:
                    did = ""
                    for part in str(h.get("xy-common-params", "")).split("&"):
                        if part.startswith("deviceId="):
                            did = urllib.parse.unquote_plus(part.split("=", 1)[1])
                    kb = K64F.keybuf_for_device(did)
                    ct = K64F.cbc_encrypt(K64.HEADER_INTL + self.k64 + K64.PADDING, kb)
                    self.territory = _b64.b64encode(ct).decode("ascii")
                    return _W9PvaResp(406, {"code": 0, "success": True, "msg": "ok", "data": {}},
                                      {"xy-ter-str": self.territory})
                return _W9PvaResp(200, {"code": 0, "success": True, "data": {}})
            if "pre_activate_bind" in u:
                return _W9PvaResp(200, {"code": 0, "success": True, "data": {}})
            if "register/android" in u:
                return _W9PvaResp(200, {"code": 0, "success": True,
                                        "data": {"g": "7f45" + "ab" * 26}})
            if "user/activate" in u:
                return _W9PvaResp(200, {"code": 0, "success": True, "data": {
                    "session": "1798990000000000000001",
                    "userid": "680000000000000000000001", "ssk": "SYNTH_SSK",
                    "secure_session": "sec", "user_token": "utok"}})
            return _W9PvaResp(200, {"code": 0, "success": True, "data": {}})

    _w9_tr = _W9PvaTransport()
    with mock.patch.object(requests.Session, "request",
                           side_effect=AssertionError("network disabled")):
        _w9_rep, _w9_gs = PVA.run_virtual_activate(
            seed="w9-offline-seed-1", model_preset="pixel5_android14", verbose=False,
            upload_profile=False, env_mode="overseas", transport=_w9_tr,
            host_cluster="intl", build_code="9570903", cpu_abi="arm64-v8a",
            cold_ctry_source="sg_ae", include_s2=False, omit_business_params=True)
    _w9_labels = [(s["label"], s["http"]) for s in _w9_rep.get("steps", [])]
    chk("W9:pva_intl_406_then_activate_200",
        _w9_rep.get("ok") is True
        and _w9_labels[:3] == [("territory_probe", 406), ("territory_retry", 200),
                               ("pre_activate_bind", 200)]
        and _w9_labels[-1] == ("activate", 200),
        str(_w9_rep.get("error")))
    chk("W9:pva_intl_hosts_rnote_only",
        bool(_w9_tr.calls)
        and all(c["url"].startswith(("https://edith.rnote.com", "https://www.rnote.com",
                                     "https://as.rnote.com")) for c in _w9_tr.calls)
        and _w9_rep.get("host_plan", {}).get("activate") == "https://edith.rnote.com"
        and _w9_rep.get("host_plan", {}).get("register") == "https://as.rnote.com",
        str(_w9_rep.get("host_plan")))
    _w9_plain = K64.cbc_decrypt(_b64.b64decode(_w9_rep.get("territory_str") or ""),
                                K64F.keybuf_for_device(_w9_gs.get("device_id") if _w9_gs else ""))
    _w9_hdr_intl = K64.inspect_k64_header(_w9_plain)
    chk("W9:pva_territory_intl_header_parsed",
        _w9_hdr_intl.get("header_u32_le") == [4, 4, 0, 0]
        and _w9_hdr_intl.get("cluster") == "intl"
        and _w9_hdr_intl.get("padding_matches") is True)
    chk("W9:pva_k64_derived_from_intl_territory",
        isinstance(_w9_gs, dict) and _w9_gs.get("k64") == _w9_tr.k64.hex()
        and _w9_gs.get("main_hmac") == _w9_rep.get("territory_str"))

    def _w9_calls_by_step() -> dict:
        out: dict[str, dict] = {}
        for _c in _w9_tr.calls:
            _u = _c["url"]
            if "device_type" in _u:
                out.setdefault("probe", _c)
            if _u.endswith("/api/sns/v1/system_service/pre_activate_bind"):
                out.setdefault("pre_activate", _c)
            if _u.endswith("/api/v1/register/android"):
                out.setdefault("register", _c)
            if _u.endswith("/api/v1/cfg/android"):
                out.setdefault("cfg", _c)
            if _u.endswith("/api/v1/dvf/gch/android"):
                out.setdefault("dvf", _c)
            if _u.endswith("/api/sns/v1/user/activate"):
                out.setdefault("activate", _c)
        return out

    _w9_steps = _w9_calls_by_step()

    def _w9_cp_of(step: str) -> dict:
        raw = str((_w9_steps.get(step) or {}).get("headers", {}).get("xy-common-params", ""))
        return dict(kv.split("=", 1) for kv in raw.split("&") if "=" in kv)

    chk("W9:pva_cold_ctry_sg_ae_all_steps",
        all((_w9_cp_of(s).get("data_ctry"), _w9_cp_of(s).get("holder_ctry"),
             _w9_cp_of(s).get("active_ctry")) == ("SG", "AE", "")
            for s in ("probe", "pre_activate", "register", "cfg", "dvf", "activate")),
        str({s: (_w9_cp_of(s).get("data_ctry"), _w9_cp_of(s).get("holder_ctry"),
                 _w9_cp_of(s).get("active_ctry")) for s in ("probe", "register", "cfg",
                                                            "dvf", "activate")}))
    chk("W9:pva_build_abi_linkage_all_steps",
        all(_w9_cp_of(s).get("build") == "9570903"
            and _w9_cp_of(s).get("cpu_abi") == "arm64-v8a"
            for s in ("probe", "pre_activate", "register", "cfg", "dvf", "activate")),
        str({s: (_w9_cp_of(s).get("build"), _w9_cp_of(s).get("cpu_abi"))
             for s in ("probe", "register", "cfg", "dvf", "activate")}))
    chk("W9:pva_build_ua_platform_info_sync",
        "Build/9570903" in str(_w9_steps.get("probe", {}).get("headers", {}).get("user-agent", ""))
        and "Build/9570805" not in str(_w9_steps.get("probe", {}).get("headers", {}).get("user-agent", ""))
        and str(_w9_steps.get("probe", {}).get("headers", {}).get("xy-platform-info", "")).startswith(
            "platform=android&build=9570903&")
        and str(_w9_steps.get("activate", {}).get("headers", {}).get("xy-platform-info", "")).startswith(
            "platform=android&build=9570903&"),
        str(_w9_steps.get("probe", {}).get("headers", {}).get("xy-platform-info")))
    chk("W9:pva_no_s2_no_business_params",
        all("x-mini-s2" not in c["headers"] and "xy-business-params" not in c["headers"]
            for c in _w9_tr.calls), str([sorted(c["headers"]) for c in _w9_tr.calls][:1]))
    chk("W9:pva_session_intl_after_sg_ae",
        isinstance(_w9_gs, dict) and _w9_gs.get("cluster") == "intl"
        and _w9_gs.get("data_ctry") == "AE" and _w9_gs.get("holder_ctry") == "US"
        and _w9_gs.get("active_ctry") == "",
        str({k: (_w9_gs or {}).get(k) for k in ("cluster", "data_ctry", "holder_ctry", "active_ctry")}))
    chk("W9:pva_session_build_cpu_abi",
        isinstance(_w9_gs, dict) and _w9_gs.get("build") == "9570903"
        and _w9_gs.get("cpu_abi") == "arm64-v8a")
    chk("W9:pva_alias_activate_pure_virtual",
        getattr(PVA, "activate_pure_virtual", None) is PVA.run_virtual_activate)
    chk("W9:pva_default_flow_legacy_build_abi",
        "build=9570805" in cp_act_pva and "cpu_abi=armeabi-v7a" in cp_act_pva
        and isinstance(guest_pva, dict)
        and "build" not in guest_pva and "cpu_abi" not in guest_pva,
        cp_act_pva[:160])

    # ==================================================================
    # Wave 10-A：stage / ctry_source="session" / activate_channel
    # ==================================================================
    import inspect as _inspect10

    _w10_h_reg = CLIENT.build_signed_headers(
        stub, "POST", "https://as.xiaohongshu.com/api/v1/register/android", b"",
        now_ms=1800000000000, stage="register")
    _w10_h_def = CLIENT.build_signed_headers(
        stub, "POST", "https://as.xiaohongshu.com/api/v1/register/android", b"",
        now_ms=1800000000000)
    _w10_cp_reg = dict(kv.split("=", 1) for kv in
                       str(_w10_h_reg.get("xy-common-params") or "").split("&") if "=" in kv)
    _w10_cp_def = dict(kv.split("=", 1) for kv in
                       str(_w10_h_def.get("xy-common-params") or "").split("&") if "=" in kv)
    chk("w10_build_signed_headers_stage_register_vs_default", (
        _w10_cp_reg.get("identifier_flag") == "0"
        and _w10_cp_reg.get("device_level") == "0"
        and _w10_cp_def.get("identifier_flag") == "4"
        and _w10_cp_def.get("device_level") == "4"
    ), f"reg={_w10_cp_reg.get('identifier_flag')}/{_w10_cp_reg.get('device_level')} "
       f"def={_w10_cp_def.get('identifier_flag')}/{_w10_cp_def.get('device_level')}")

    _w10_ep_sess = CLIENT.resolve_env_profile(
        "overseas",
        session={"data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN"},
        ctry_source="session",
    )
    _w10_ep_env = CLIENT.resolve_env_profile("overseas", ctry_source="session")
    chk("w10_resolve_env_profile_ctry_source_session_preserves_cn", (
        _w10_ep_sess.get("data_ctry") == "CN"
        and _w10_ep_sess.get("holder_ctry") == "CN"
        and _w10_ep_sess.get("active_ctry") == "CN"
        and _w10_ep_sess.get("ctry_source_effective") == "session"
        and _w10_ep_sess.get("ctry_source") == "session"
        and _w10_ep_sess.get("is_overseas") is True
        and _w10_ep_env.get("data_ctry") == "AE"
        and _w10_ep_env.get("holder_ctry") == "US"
        and _w10_ep_env.get("active_ctry") == ""
        and _w10_ep_env.get("ctry_source_effective") == "env"
    ), str({k: _w10_ep_sess.get(k) for k in (
        "data_ctry", "holder_ctry", "active_ctry", "ctry_source",
        "ctry_source_effective")}))

    _w10_sig = _inspect10.signature(PVA.run_virtual_activate)
    _w10_ac_param = _w10_sig.parameters.get("activate_channel")
    class _W10FakeDev:
        android_id = "0123456789abcdef"
        install_ms = 0
        android_version_str = "34"
    _w10_form_def = PVA._make_activate_form(_W10FakeDev(), "did_w10", 1800000000000)
    _w10_form_gp = PVA._make_activate_form(_W10FakeDev(), "did_w10", 1800000000000,
                                           channel="GooglePlay")

    class _W10PvaTransport(_W9PvaTransport):
        def __init__(self):
            super().__init__()
            self.activate_bodies: list[str] = []

        def request(self, method, url, headers=None, body=None, timeout=None,
                    follow_redirects=True):
            if "user/activate" in str(url) and body is not None:
                try:
                    self.activate_bodies.append(
                        body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray))
                        else str(body))
                except Exception:
                    pass
            return super().request(method, url, headers=headers, body=body, timeout=timeout,
                                   follow_redirects=follow_redirects)

    _w10_tr = _W10PvaTransport()
    _w10_rep, _w10_gs = PVA.run_virtual_activate(
        seed="w10-offline-seed-1", model_preset="pixel5_android14", verbose=False,
        upload_profile=False, env_mode="overseas", transport=_w10_tr,
        host_cluster="intl", build_code="9570903", cpu_abi="arm64-v8a",
        cold_ctry_source="sg_ae", include_s2=False, omit_business_params=True,
        activate_channel="GooglePlay")
    _w10_body_q = (urllib.parse.parse_qs(_w10_tr.activate_bodies[-1], keep_blank_values=True)
                   if _w10_tr.activate_bodies else {})
    chk("w10_activate_channel_default_and_override", (
        _w10_ac_param is not None
        and _w10_ac_param.default == ""
        and _w10_form_def.get("channel") == ""
        and _w10_form_gp.get("channel") == "GooglePlay"
        and _w10_rep.get("ok") is True
        and _w10_rep.get("activate_channel") == "GooglePlay"
        and _w10_body_q.get("channel") == ["GooglePlay"]
        and isinstance(_w10_gs, dict)
    ), f"default={_w10_form_def.get('channel')!r} gp={_w10_form_gp.get('channel')!r} "
       f"rep={_w10_rep.get('activate_channel')!r} body_ch={_w10_body_q.get('channel')} "
       f"err={_w10_rep.get('error')}")

    # ==================================================================
    # Wave 11：GP 9570903 内层 profile/mua 一致性 + rnote.com post-activate 序列
    # ==================================================================
    import xhs_virtual_device as VD_W11

    _w11_dev_gp = VD_W11.VirtualDevice.generate(
        seed="w11-gp-consistency", model_preset="pixel5_android14",
        env_region="overseas", channel="GooglePlay", holder_ctry="US",
        fingerprint_mode="diverse", build_code="9570903", cpu_abi="arm64-v8a",
    )
    _w11_prof_gp = VD_W11.build_profile_plain(_w11_dev_gp, gid="7f45" + "aa" * 26)
    _w11_mua_gp = VD_W11.build_mua_inner_plain(_w11_dev_gp, gid="7f45" + "aa" * 26)
    _w11_sys_gp = json.loads(_w11_prof_gp.get("x248") or "{}")
    _w11_dev_def = VD_W11.VirtualDevice.generate(
        seed="w11-gp-consistency", model_preset="pixel5_android14",
        fingerprint_mode="diverse",
    )
    _w11_prof_def = VD_W11.build_profile_plain(_w11_dev_def, gid="7f45" + "aa" * 26)
    _w11_sys_def = json.loads(_w11_prof_def.get("x248") or "{}")
    chk("W11:vd_gp9570903_inner_consistency_and_default_unchanged", (
        _w11_prof_gp.get("x2") == 9570903
        and _w11_mua_gp.get("x2") == 9570903
        and _w11_prof_gp.get("x5") == "GooglePlay"
        and _w11_mua_gp.get("x5") == "GooglePlay"
        and _w11_prof_gp.get("x238") == "us"
        and _w11_mua_gp.get("x238") == "us"
        and _w11_prof_gp.get("x26") == "aarch64"
        and _w11_sys_gp.get("CPU_ABI") == "arm64-v8a"
        and "aarch64" in str(_w11_prof_gp.get("x256") or "")
        and "-9570903.apk" in str(_w11_prof_gp.get("x126") or "")
        and (_w11_prof_gp.get("x205") or {}).get("x3") == VD_W11.GP_APK_CERT_SHA1
        and (_w11_prof_gp.get("x227") or [""])[0] == "CN=*.rnote.com"
        and _w11_prof_def.get("x2") == 9570805
        and _w11_prof_def.get("x5") == "YingYongBao"
        and _w11_prof_def.get("x238") == "cn"
        and _w11_prof_def.get("x26") == "armv8l"
        and _w11_sys_def.get("CPU_ABI") == "armeabi-v7a"
    ), str({k: _w11_prof_gp.get(k) for k in ("x2", "x5", "x238", "x26", "x205")}))

    _w11_tr = _W9PvaTransport()
    with mock.patch.object(requests.Session, "request",
                           side_effect=AssertionError("network disabled")):
        _w11_rep, _w11_gs = PVA.run_virtual_activate(
            seed="w11-offline-seed-1", model_preset="pixel5_android14", verbose=False,
            upload_profile=True, env_mode="overseas", transport=_w11_tr,
            host_cluster="intl", build_code="9570903", cpu_abi="arm64-v8a",
            cold_ctry_source="sg_ae", include_s2=False, omit_business_params=True)
    _w11_labels = [s["label"] for s in _w11_rep.get("steps", [])]
    _w11_post_calls = [
        c for c in _w11_tr.calls
        if c["url"].endswith(("/api/v1/profile/android", "/api/v1/prb/android"))
    ]
    _w11_reg_calls = [c for c in _w11_tr.calls if c["url"].endswith("/api/v1/register/android")]
    def _w11_cp(c):
        raw = str((c or {}).get("headers", {}).get("xy-common-params", ""))
        return dict(kv.split("=", 1) for kv in raw.split("&") if "=" in kv)
    chk("W11:pva_gp9570903_upload_profile_rnote_and_post_steps", (
        _w11_rep.get("ok") is True
        and all("xiaohongshu.com" not in c["url"] for c in _w11_tr.calls)
        and all(c["url"].startswith(("https://edith.rnote.com", "https://www.rnote.com",
                                     "https://as.rnote.com")) for c in _w11_tr.calls)
        and "register_post" in _w11_labels
        and "profile" in _w11_labels
        and "prb" in _w11_labels
        and len(_w11_reg_calls) == 2
        and len(_w11_post_calls) == 2
        and all(
            (_w11_cp(c).get("data_ctry"), _w11_cp(c).get("holder_ctry"),
             _w11_cp(c).get("active_ctry"), _w11_cp(c).get("nqe_score")) == ("AE", "US", "", "88")
            for c in (_w11_reg_calls[1], _w11_post_calls[0], _w11_post_calls[1])
        )
        and isinstance(_w11_gs, dict) and bool(_w11_gs.get("launch_id"))
    ), f"labels={_w11_labels} urls={[c['url'] for c in _w11_tr.calls]}")

    # W11-B: x248.HARDWARE per-model fix + diverse GP uis/adb/128-hex s + ECDH key reuse across activate->vfc_code
    import xhs_mini_format as FMT_W11
    import xhs_pure_tiny as PT_W11

    _w11_s23 = VD_W11.VirtualDevice.generate(
        seed="w11-s23-hw", model_preset="galaxy_s23_android14",
        env_region="overseas", channel="GooglePlay", holder_ctry="US",
        fingerprint_mode="diverse", build_code="9570903", cpu_abi="arm64-v8a",
    )
    _w11_s23_sys = json.loads(VD_W11.build_profile_plain(_w11_s23, gid="7f45" + "bb" * 26).get("x248") or "{}")
    _w11_p5_sys = json.loads(VD_W11.build_profile_plain(_w11_dev_def, gid="7f45" + "bb" * 26).get("x248") or "{}")
    _w11_tr2 = _W9PvaTransport()
    with mock.patch.object(requests.Session, "request",
                           side_effect=AssertionError("network disabled")):
        _w11_rep2, _w11_gs2 = PVA.run_virtual_activate(
            seed="w11-ecdh-reuse-1", model_preset="galaxy_s23_android14", verbose=False,
            upload_profile=True, env_mode="overseas", fingerprint_mode="diverse",
            transport=_w11_tr2, host_cluster="intl", build_code="9570903",
            cpu_abi="arm64-v8a", cold_ctry_source="sg_ae",
            include_s2=False, omit_business_params=True)
    _w11_tk, _w11_tshex, _w11_tcnt = PT_W11.extract_session_keys(_w11_gs2)
    _w11_adp2 = CLI.PureTinyAdapter(
        device_id=_w11_gs2["device_id"], gid=_w11_gs2["gid"], seed=_w11_gs2["device_seed"],
        logged_in=True, counter_start=(_w11_tcnt if _w11_tcnt is not None else 165),
        device_now_ms=_w11_gs2["device_now_ms"], u=_w11_gs2.get("profile_u") or _w11_gs2.get("user_id"),
        model_preset=_w11_gs2["model_preset"], env_region="overseas", channel="GooglePlay",
        holder_ctry="US", uis=_w11_gs2.get("uis"), fingerprint_mode="diverse",
        build_code="9570903", cpu_abi="arm64-v8a", keys=_w11_tk, s_hex=_w11_tshex,
    )
    _w11_vfc_h = _w11_adp2.sign("GET", "edith.rnote.com", "/api/sns/v4/user/login/password", "secure=x", b"")
    _w11_vfc_meta = FMT_W11.decode_mua_header(_w11_vfc_h["x-mini-mua"])["meta"]
    _w11_prof_call = [c for c in _w11_tr2.calls if c["url"].endswith("/api/v1/profile/android")][0]
    _w11_prof_meta = FMT_W11.decode_mua_header(_w11_prof_call["headers"]["x-mini-mua"])["meta"]
    chk("W11:hardware_fix_and_ecdh_key_reuse_across_activate_to_vfc", (
        _w11_s23_sys.get("HARDWARE") == "qcom"
        and _w11_p5_sys.get("HARDWARE") == "redfin"
        and _w11_s23.uis == "light"
        and _w11_s23.adb_enabled == 0
        and _w11_s23.usb_config != "adb"
        and isinstance(_w11_rep2.get("dvf_gch_summary"), dict)
        and _w11_tk is not None
        and len(str(_w11_tshex or "")) == 128
        and _w11_tcnt is not None and _w11_tcnt > 5
        and _w11_vfc_meta.get("k") == _w11_prof_meta.get("k")
        and _w11_vfc_meta.get("s") == _w11_prof_meta.get("s")
        and len(str(_w11_vfc_meta.get("s") or "")) == 128
        and _w11_vfc_meta.get("c") == _w11_tcnt
    ), f"hw={_w11_s23_sys.get('HARDWARE')}/{_w11_p5_sys.get('HARDWARE')} "
       f"k_eq={_w11_vfc_meta.get('k') == _w11_prof_meta.get('k')} "
       f"s_len={len(str(_w11_vfc_meta.get('s') or ''))} c={_w11_vfc_meta.get('c')}/{_w11_tcnt}")

    # ==================================================================
    # 零注入守卫（脚本末尾硬断言）
    # ==================================================================
    chk("guard:unicorn_not_loaded", "unicorn" not in sys.modules)
    chk("guard:frida_not_loaded", "frida" not in sys.modules)
    chk("guard:tiny_emu_not_loaded", "dynamic.tiny_emu" not in sys.modules)

    total = len(checks)
    passed = sum(1 for v in checks.values() if v)
    groups: dict[str, dict] = {}
    for name, ok in checks.items():
        g = name.split(":", 1)[0] if ":" in name else "misc"
        grp = groups.setdefault(g, {"passed": 0, "total": 0})
        grp["total"] += 1
        grp["passed"] += 1 if ok else 0
    summary = {
        "ok": passed == total,
        "passed": passed,
        "total": total,
        "failed_count": len(failed),
        "groups": groups,
        "failed": failed,
        "checks": checks,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
