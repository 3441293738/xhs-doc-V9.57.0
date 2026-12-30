#!/usr/bin/env python3
"""Pure-Protocol Web Console for Xiaohongshu 9.57.0 (zero ADB / zero Frida / zero Unicorn).

Provides a local-only (127.0.0.1) visual UI exclusively for the pure-Python protocol stack
(`PureTinySigner` ECDH + `x-mini-s1` mode0 + K64 `shield`):
  1. Pure-PC Virtual Device Cold-Start Activation (`xy-ter-str` handshake -> `user/activate` 200)
  2. Pure-Protocol Account Password Login & Session Lifecycle:
     - Password login (23-field fidelity, MD5 digest + X25519/AES-256-GCM SSK decrypt)
     - Silent SID renewal (`device_password` relogin), `xy-tt` refresh & `--skip-tt`,
       CN / intl (`rnote.com`) cluster routing, CN / overseas GooglePlay environment profiles,
       optional `curl_cffi` TLS impersonation, and per-session proxy binding
       (NOTE: `POST /api/sns/v1/user/refresh_session` is a dead 404/500 endpoint and is
       intentionally NOT exposed here; real SID renewal = `POST /api/sessions/<name>/relogin`
       -> `/api/sns/v4/user/login/device_password`.)
     - Import existing CLI sessions from `dynamic/tools/` or raw JSON
  3. Pure-Protocol App API Playground:
     - Built-in presets + searchable 3,353 APK Retrofit endpoints + pure/offline signing +
       dry-run header inspector + request history

Run via:
    powershell -ExecutionPolicy Bypass -File app-web\\start.ps1
or directly:
    python -X utf8 app-web\\server.py --port 8787
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.parse
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

IS_FROZEN = bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))
if IS_FROZEN:
    BUNDLE_DIR = Path(getattr(sys, "_MEIPASS")).resolve()
    APP_WEB_DIR = BUNDLE_DIR / "app-web"
    ROOT_DIR = Path(sys.executable).resolve().parent
    SCRIPTS_DIR = BUNDLE_DIR / "scripts"
    ANALYSIS_DIR = BUNDLE_DIR / "analysis"
else:
    APP_WEB_DIR = Path(__file__).resolve().parent
    ROOT_DIR = APP_WEB_DIR.parent
    BUNDLE_DIR = ROOT_DIR
    SCRIPTS_DIR = ROOT_DIR / "scripts"
    ANALYSIS_DIR = ROOT_DIR / "analysis"

DATA_DIR = Path(os.environ["XHS_DATA_DIR"]).resolve() if os.environ.get("XHS_DATA_DIR") else (ROOT_DIR / "dynamic")
SESSIONS_DIR = DATA_DIR / "sessions"
PROXIES_FILE = DATA_DIR / "proxies.json"
TOOLS_DIR = DATA_DIR / "tools"
CURL_CFFI_DIR = TOOLS_DIR / "curl_cffi_pkg"
API_JSONL_PATH = ANALYSIS_DIR / "api_endpoints.jsonl"
API_DTO_JSONL_PATH = ANALYSIS_DIR / "api_dto_schemas.jsonl"
API_DTO_SUMMARY_PATH = ANALYSIS_DIR / "api_dto_schemas.summary.json"
API_MAP_MERGED_PATH = ANALYSIS_DIR / "api_map_merged_2026-12-28.json"

for _p in (APP_WEB_DIR, SCRIPTS_DIR, BUNDLE_DIR, ROOT_DIR):
    _ps = str(_p)
    if _ps not in sys.path:
        sys.path.insert(0, _ps)

from flask import Flask, Response, jsonify, render_template, request, stream_with_context  # noqa: E402

import cache_db as xcache  # noqa: E402

import xhs_login as xlogin  # noqa: E402
import xhs_net_utils as netu  # noqa: E402
import xhs_offline_cli as xcli  # noqa: E402
import xhs_offline_client as xclient  # noqa: E402
import xhs_pure_tiny as xpt  # noqa: E402
import xhs_pure_virtual_activate as xva  # noqa: E402
import xhs_virtual_device as xvd  # noqa: E402
from common_params import common_params  # noqa: E402
from xhs_offline_sign import sign as offline_shield_sign  # noqa: E402
from xhs_tiny_token import (  # noqa: E402
    build_body as tt_build_body,
    is_fresh as tt_is_fresh,
    parse_response as tt_parse_response,
)

app = Flask(
    __name__,
    template_folder=str(APP_WEB_DIR / "templates"),
    static_folder=str(APP_WEB_DIR / "static"),
)
app.config["JSON_AS_ASCII"] = False
app.json.sort_keys = False

ALLOWED_SIGN_MODES = frozenset({"pure", "offline_only"})
DEFAULT_PURE_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 14; Pixel 5 Build/UP1A.231105.001.B2) "
    "Resolution/1080*2340 Version/9.57.0 Build/9570805 Device/(Google;Pixel 5) "
    "discover/9.57.0 NetType/WiFi"
)

# ---------------------------------------------------------------------------
# Fingerprint mode resolution & lightweight response/identity helpers
# ---------------------------------------------------------------------------
_ALLOWED_FP_MODES = ("diverse",)

_CACHE_DB_LOCK = threading.Lock()
_CACHE_DBS: dict[str, xcache.ConsoleCacheDB] = {}
_PROXIES_LOCK = threading.Lock()


def _proxies_file_path() -> Path:
    raw = app.config.get("PROXIES_FILE_PATH")
    return Path(str(raw)) if raw else PROXIES_FILE


def _load_proxies_raw() -> list[dict[str, Any]]:
    fp = _proxies_file_path()
    if not fp.is_file():
        return []
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        items = data.get("proxies") if isinstance(data, dict) else (data if isinstance(data, list) else [])
        return [x for x in items if isinstance(x, dict) and x.get("id") and x.get("url")]
    except Exception:
        return []


def _save_proxies_raw(items: list[dict[str, Any]]) -> None:
    fp = _proxies_file_path()
    fp.parent.mkdir(parents=True, exist_ok=True)
    payload = {"version": 1, "updated_at": netu.now_iso(), "proxies": items}
    fp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _infer_proxy_region(norm_url: str, explicit_region: str = "", location: str = "") -> str:
    reg = (explicit_region or "").strip().upper()
    if reg and reg != "AUTO":
        return reg[:16]
    try:
        c = xclient.infer_proxy_country(norm_url)
        if c:
            return c.upper()
    except Exception:
        pass
    loc = (location or "").strip().upper()
    if loc:
        for code, kw in (
            ("US", "UNITED STATES"), ("CN", "CHINA"), ("HK", "HONG KONG"),
            ("TW", "TAIWAN"), ("JP", "JAPAN"), ("SG", "SINGAPORE"),
            ("KR", "KOREA"), ("GB", "UNITED KINGDOM"), ("DE", "GERMANY"),
            ("FR", "FRANCE"), ("AU", "AUSTRALIA"), ("CA", "CANADA"),
            ("NL", "NETHERLANDS"), ("AE", "EMIRATES"), ("TH", "THAILAND"),
            ("MY", "MALAYSIA"), ("VN", "VIETNAM"),
        ):
            if kw in loc or re.search(rf"\b{code}\b", loc):
                return code
    return ""


def _proxy_url_parts(norm_url: str) -> tuple[str, str, int, bool]:
    try:
        p = urllib.parse.urlsplit(norm_url)
        scheme = (p.scheme or "http").lower()
        host = p.hostname or ""
        port = int(p.port or 0)
        has_auth = bool(p.username or p.password)
        return scheme, host, port, has_auth
    except Exception:
        return "http", "", 0, False


def _default_proxy_name(norm_url: str, region: str = "") -> str:
    _, host, port, _ = _proxy_url_parts(norm_url)
    hp = f"{host}:{port}" if port else (host or "proxy")
    return f"[{region}] {hp}" if region else hp


def _session_proxy_bound_map() -> dict[str, list[str]]:
    """Map normalized proxy URL -> list of saved session names bound to it."""
    bound: dict[str, list[str]] = {}
    if not SESSIONS_DIR.is_dir():
        return bound
    for fp in sorted(SESSIONS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        raw_px = str(d.get("proxy") or "").strip()
        if not raw_px:
            continue
        try:
            norm = netu.normalize_proxy_url(raw_px)
        except Exception:
            norm = raw_px
        if norm:
            bound.setdefault(norm, []).append(fp.stem)
    return bound


def _serialize_proxy_entry(
    item: dict[str, Any],
    bound_map: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Return a sanitized public view of a saved proxy (never leaks plaintext password)."""
    url = str(item.get("url") or "")
    scheme, host, port, has_auth = _proxy_url_parts(url)
    bm = bound_map if bound_map is not None else _session_proxy_bound_map()
    bound_sessions = list(bm.get(url, []))
    last_test = item.get("last_test") if isinstance(item.get("last_test"), dict) else None
    status = "untested"
    if last_test is not None:
        status = "ok" if last_test.get("ok") else "failed"
    return {
        "id": str(item.get("id") or ""),
        "name": str(item.get("name") or _default_proxy_name(url, str(item.get("region") or ""))),
        "scheme": scheme,
        "host": host,
        "port": port,
        "has_auth": has_auth,
        "proxy_masked": netu.mask_proxy_url(url),
        "region": str(item.get("region") or ""),
        "note": str(item.get("note") or ""),
        "status": status,
        "last_test": last_test,
        "bound_sessions": bound_sessions,
        "bound_count": len(bound_sessions),
        "created_at": str(item.get("created_at") or ""),
        "updated_at": str(item.get("updated_at") or ""),
    }


def _list_saved_proxies() -> list[dict[str, Any]]:
    with _PROXIES_LOCK:
        raw_items = _load_proxies_raw()
    bm = _session_proxy_bound_map()
    return [_serialize_proxy_entry(it, bm) for it in raw_items]


def _proxies_summary(proxies: list[dict[str, Any]]) -> dict[str, int]:
    ok_cnt = sum(1 for p in proxies if p.get("status") == "ok")
    fail_cnt = sum(1 for p in proxies if p.get("status") == "failed")
    untested_cnt = sum(1 for p in proxies if p.get("status") == "untested")
    bound_total = sum(int(p.get("bound_count") or 0) for p in proxies)
    return {
        "total": len(proxies),
        "ok": ok_cnt,
        "failed": fail_cnt,
        "untested": untested_cnt,
        "bound_sessions": bound_total,
    }


def _resolve_proxy_id(proxy_id: str) -> str:
    pid = (proxy_id or "").strip()
    if not pid:
        return ""
    with _PROXIES_LOCK:
        for it in _load_proxies_raw():
            if str(it.get("id") or "") == pid:
                return str(it.get("url") or "")
    raise ValueError(f"代理池中未找到 ID={pid}")


def _resolve_proxy_input(body: dict[str, Any] | None) -> str:
    """Resolve raw proxy URL from body['proxy'] or body['proxy_id'] (normalized)."""
    b = body if isinstance(body, dict) else {}
    raw_proxy = str(b.get("proxy") or "").strip()
    if raw_proxy:
        return netu.normalize_proxy_url(raw_proxy)
    proxy_id = str(b.get("proxy_id") or "").strip()
    if proxy_id:
        return _resolve_proxy_id(proxy_id)
    return ""


def _test_saved_proxy_record(item: dict[str, Any], timeout: float = 12.0) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run connectivity probe on a saved proxy record (without holding lock during network I/O)."""
    url = str(item.get("url") or "")
    res = netu.test_proxy_connectivity(url, timeout=timeout)
    updated = dict(item)
    if res.get("ok") and res.get("auto_detected_socks") and url.startswith("http://"):
        updated["url"] = "socks5h://" + url[len("http://"):]
    loc = str(res.get("location") or "")
    if not updated.get("region"):
        inferred = _infer_proxy_region(updated["url"], "", loc)
        if inferred:
            updated["region"] = inferred
    updated["last_test"] = {
        "ok": bool(res.get("ok")),
        "exit_ip": str(res.get("exit_ip") or ""),
        "location": loc,
        "isp": str(res.get("isp") or ""),
        "latency_ms": res.get("latency_ms"),
        "auto_detected_socks": bool(res.get("auto_detected_socks")),
        "error": str(res.get("error") or ""),
        "tested_at": netu.now_iso(),
    }
    updated["updated_at"] = netu.now_iso()
    return updated, res


def _get_cache_db() -> xcache.ConsoleCacheDB:
    raw = app.config.get("CACHE_DB_PATH")
    path_str = str(raw) if raw else str(xcache.DEFAULT_DB_PATH)
    with _CACHE_DB_LOCK:
        db = _CACHE_DBS.get(path_str)
        if db is None:
            db = xcache.ConsoleCacheDB(path_str)
            _CACHE_DBS[path_str] = db
        return db


def _normalize_fp_mode_value(value: Any, *, strict: bool = True) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        if value:
            if strict:
                raise ValueError("兼容模式（compat）已移除，当前仅支持全随机独立指纹模式（diverse）")
            return "diverse"
        return "diverse"
    raw = str(value).strip().lower()
    if raw in ("", "auto"):
        return ""
    if raw in _ALLOWED_FP_MODES:
        return raw
    try:
        return xvd.resolve_fingerprint_mode(raw)
    except ValueError:
        if strict:
            raise ValueError(
                f"非法 fingerprint_mode={value!r}（兼容模式已移除，仅支持 diverse / auto）"
            )
        return "diverse"


def _resolve_web_fingerprint_mode(
    body: dict[str, Any] | None = None,
    session: dict[str, Any] | None = None,
    *,
    default_mode: str | None = None,
) -> str:
    """Resolve fingerprint mode (always 'diverse'; compat mode removed)."""
    if isinstance(body, dict):
        _normalize_fp_mode_value(body.get("fingerprint_mode"), strict=True)
    return "diverse"


def _extract_response_signals(headers: dict[str, Any] | None) -> dict[str, Any]:
    """Extract non-secret tracing fields (request_id, cat_msg_id, xhs_real_ip)."""
    if not isinstance(headers, dict):
        return {}
    lower = {str(k).strip().lower(): str(v).strip() for k, v in headers.items() if v is not None}
    out: dict[str, Any] = {}
    rid = lower.get("x-b3-traceid") or lower.get("x-request-id") or lower.get("request-id") or ""
    if rid:
        out["request_id"] = rid
    cat_id = lower.get("cat-msg-id") or lower.get("x-cat-msg-id") or ""
    if cat_id:
        out["cat_msg_id"] = cat_id
    real_ip = lower.get("xhs-real-ip") or lower.get("x-real-ip") or ""
    if real_ip:
        out["xhs_real_ip"] = real_ip
    return out


def _verify_flow_identity(steps: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify consistent device identity fields across flow steps."""
    fields = ("device_id", "gid", "device_seed", "model_preset", "env_mode", "proxy", "fingerprint_mode")
    issues: list[dict[str, Any]] = []
    baseline: dict[str, str] = {}
    checked: dict[str, str] = {}
    for st in steps:
        if not isinstance(st, dict):
            continue
        step_name = str(st.get("step") or "step")
        for f in fields:
            val = str(st.get(f) or "").strip()
            if not val:
                continue
            checked[f] = val
            if f not in baseline:
                baseline[f] = val
            elif baseline[f] != val:
                issues.append({
                    "step": step_name,
                    "field": f,
                    "kind": "drift",
                    "expected": baseline[f],
                    "actual": val,
                })
    return {
        "ok": len(issues) == 0,
        "steps_checked": len(steps),
        "fields_checked": checked,
        "issues": issues,
    }


def _validate_session_fields(sess: dict[str, Any] | None) -> dict[str, Any]:
    """Check presence of core session fields after password login."""
    s = sess if isinstance(sess, dict) else {}
    required = ("sid", "user_id", "device_id", "gid", "cluster")
    present = [k for k in required if s.get(k)]
    missing = [k for k in required if not s.get(k)]
    warnings: list[str] = []
    if not s.get("device_password"):
        warnings.append("missing_device_password")
    return {
        "ok": len(missing) == 0,
        "present": present,
        "missing": missing,
        "warnings": warnings,
    }


def _build_flow_identity_check(
    step_names: list[str],
    *,
    base_sess: dict[str, Any] | None,
    env_profile: dict[str, Any] | None,
    proxy_url: str = "",
    device_id: str = "",
    fingerprint_mode: str = "",
) -> dict[str, Any]:
    """Verify the same device identity across bootstrap -> login/relogin."""
    bs = base_sess if isinstance(base_sess, dict) else {}
    dev = device_id or str(bs.get("device_id") or "") or xlogin.DEFAULT_DEVICE_ID
    steps: list[dict[str, Any]] = []
    for nm in step_names:
        steps.append({
            "step": nm,
            "device_id": dev,
            "gid": bs.get("gid") or "",
            "device_seed": bs.get("device_seed") or "",
            "model_preset": bs.get("model_preset") or "",
            "env_mode": (env_profile or {}).get("env_region") or bs.get("env_region") or "",
            "proxy": proxy_url or str(bs.get("proxy") or ""),
            "fingerprint_mode": fingerprint_mode,
        })
    return _verify_flow_identity(steps)


# Pure signer cache + in-memory task & history logs
_PURE_ADAPTER_LOCK = threading.Lock()
_PURE_ADAPTERS: dict[tuple[Any, ...], tuple[xcli.PureTinyAdapter, threading.Lock]] = {}
_MAX_PURE_ADAPTERS = 64

_LOGS: deque[dict[str, Any]] = deque(maxlen=200)
_HISTORY: deque[dict[str, Any]] = deque(maxlen=60)
_API_CATALOG_LOCK = threading.Lock()
_API_CATALOG: list[dict[str, Any]] | None = None
_API_DTO_LOCK = threading.Lock()
_API_DTO_INDEX: dict[str, Any] | None = None
_API_DTO_SUMMARY_LOCK = threading.Lock()
_API_DTO_SUMMARY: dict[str, Any] | None = None
_API_DTO_SUMMARY_LOADED = False
_MAP_MERGED_LOCK = threading.Lock()
_MAP_MERGED: dict[str, Any] | None = None
_IM_LONGLINK_LOCK = threading.Lock()
_IM_LONGLINK_MOD: Any = None
_IM_LONGLINK_ERROR: str | None = None
_IM_LONGLINK_LOADED = False

# 12 hosts per cluster, synced with xhs_offline_client.HOST_CLUSTER_MAP
# (analysis/verify_routing_session_transport_2026-12-28.md §2.6B / §6.8).
_CLUSTER_HOST_MAP: dict[str, dict[str, str]] = {
    "intl": {
        f"{key}.xiaohongshu.com": hostname
        for key, hostname in xclient.HOST_CLUSTER_MAP["intl"].items()
    },
}
_CLUSTER_HOST_MAP["cn"] = {v: k for k, v in _CLUSTER_HOST_MAP["intl"].items()}
_CLUSTER_HOST_MAP_INTL = _CLUSTER_HOST_MAP["intl"]
_CLUSTER_HOST_MAP_CN = _CLUSTER_HOST_MAP["cn"]
_AUTH_PATHS = (
    "/api/sns/v4/user/login/",
    "/api/sns/v1/user/activate",
)

BUILTIN_PRESETS: list[dict[str, Any]] = [
    {
        "id": "system_config",
        "name": "系统配置 (system_config)",
        "category": "基础",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "验证基础连通性与配置下发，游客态也可返回 200",
    },
    {
        "id": "homefeed",
        "name": "首页推荐流 (homefeed v6 · rec域名)",
        "category": "推荐",
        "method": "GET",
        "url": "https://rec.xiaohongshu.com/api/sns/v6/homefeed?oid=homefeed_recommend&num=18&start=0&source=explore",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "需有效 x-mini-* 与 shield；海外 intl 会话会自动切 rec.rnote.com",
    },
    {
        "id": "user_me",
        "name": "当前登录账号 (user/me v3)",
        "category": "用户",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v3/user/me",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "验证当前会话是否已登录有效（intl 会话自动切 edith.rnote.com）",
    },
    {
        "id": "search_user",
        "name": "用户搜索 (search/user v3)",
        "category": "搜索",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v3/search/user?keyword=%E5%92%96%E5%95%A1&page=1&page_size=20&search_id=2e17980129000000001&source=explore_feed",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "含 search_id 与 source=explore_feed",
    },
    {
        "id": "search_notes",
        "name": "笔记搜索 (search/notes v10 · so域名)",
        "category": "搜索",
        "method": "GET",
        "url": "https://so.xiaohongshu.com/api/sns/v10/search/notes?keyword=%E5%92%96%E5%95%A1&page=1&page_size=20&sort=general&search_id=2hbn50qk1qxg8z7uukvsw&source=explore_feed",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "App 主域名为 so.xiaohongshu.com（intl 自动切 so.rnote.com）",
    },
    {
        "id": "search_notes_latest",
        "name": "笔记搜索·最新筛选 (search/notes v10)",
        "category": "搜索",
        "method": "GET",
        "url": "https://so.xiaohongshu.com/api/sns/v10/search/notes?keyword=%E5%92%96%E5%95%A1&filters=%5B%7B%22tags%22%3A%5B%22general%22%5D%2C%22type%22%3A%22sort_type%22%7D%2C%7B%22tags%22%3A%5B%22%E4%B8%8D%E9%99%90%22%5D%2C%22type%22%3A%22filter_note_type%22%7D%2C%7B%22tags%22%3A%5B%22%E4%B8%8D%E9%99%90%22%5D%2C%22type%22%3A%22filter_note_time%22%7D%2C%7B%22tags%22%3A%5B%22%E6%9C%80%E6%96%B0%22%5D%2C%22type%22%3A%22filter_hot%22%7D%5D&sort=&page=1&page_size=20&source=explore_feed&search_id=2hbn50qk1qxg8z7uukvsw&allow_rewrite=1&scene=filter_options",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "带完整 filters JSON（最新排序），可修改 keyword 和 filters",
    },
    {
        "id": "note_imagefeed",
        "name": "图文笔记详情 (imagefeed)",
        "category": "笔记",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id=000000000000000000000001&source=explore&page=1&num=10",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "请把 note_id 替换为目标笔记 ID",
    },
    {
        "id": "comment_list",
        "name": "评论列表 (comment/list v5)",
        "category": "评论",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v5/note/comment/list?note_id=000000000000000000000001&start=&num=20&show_priority_sub_comments=1&source=explore_feed",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "第1页 start 留空（不能填 0），条数参数为 num；翻页把响应 data.cursor 填入 start",
    },
    {
        "id": "sub_comments",
        "name": "二级子评论 (sub_comments v3)",
        "category": "评论",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v3/note/comment/sub_comments?note_id=000000000000000000000001&comment_id=000000000000000000000002&start=&num=10&source=explore_feed",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "按 note_id + 一级 comment_id 拉取二级回复，第1页 start 留空",
    },
    {
        "id": "user_info",
        "name": "用户资料 (user/info v3)",
        "category": "用户",
        "method": "GET",
        "url": "https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id=000000000000000000000003",
        "content_type": "application/json; charset=utf-8",
        "body": "",
        "sign_mode": "pure",
        "note": "请替换 user_id 为目标用户 ID",
    },
    {
        "id": "tiny_token",
        "name": "刷新 Tiny Token (/api/sc/tt)",
        "category": "协议",
        "method": "POST",
        "url": "https://edith.xiaohongshu.com/api/sc/tt",
        "content_type": "application/json; charset=UTF-8",
        "body": json.dumps(
            {
                "preview_type": 12,
                "cursor_score": str(uuid.uuid4()),
                "user_id": "null",
                "user_action": 34,
                "refresh_type": "0",
            },
            ensure_ascii=False,
        ),
        "sign_mode": "pure",
        "note": "向服务端申请新的 xy-tt token（CN 虚拟设备可能返回空 ts，属已知现象）",
    },
]


def _validate_sign_mode(sign_mode: str | None) -> str:
    mode = (sign_mode or "pure").strip()
    if mode not in ALLOWED_SIGN_MODES:
        raise ValueError(
            f"本项目仅支持纯协议签名模式（pure / offline_only），不支持 {mode!r}。"
        )
    return mode


def _get_pure_adapter(
    *,
    device_id: str,
    gid: str | None = None,
    seed: str | None = None,
    device_now_ms: int | None = None,
    logged_in: bool = True,
    user_id: str | None = None,
    model_preset: str | None = None,
    env_region: str | None = None,
    channel: str | None = None,
    holder_ctry: str | None = None,
    uis: str | None = None,
    fingerprint_mode: str | None = None,
    build_code: str | None = None,
    cpu_abi: str | None = None,
    android_version: str | int | None = None,
    tiny_keys=None,
    tiny_s_hex: str | None = None,
    counter_start: int | None = None,
) -> tuple[xcli.PureTinyAdapter, threading.Lock]:
    """Return a cached (PureTinyAdapter, Lock) per device identity so counters increment cleanly."""
    eff_preset = str(model_preset or xvd.DEFAULT_MODEL_PRESET).strip() or xvd.DEFAULT_MODEL_PRESET
    eff_reg = str(env_region or "").strip().lower()
    eff_ch = str(channel or "").strip()
    eff_hc = str(holder_ctry or "").strip().upper()
    eff_uis = str(uis or "").strip().lower()
    eff_fp = xvd.resolve_fingerprint_mode(fingerprint_mode)
    eff_bc = str(build_code or "").strip()
    eff_abi = str(cpu_abi or "").strip()
    eff_os = xvd.resolve_android_version(android_version) or ""
    eff_tk = (tiny_keys[0].hex() if (isinstance(tiny_keys, tuple) and len(tiny_keys) == 4) else "")
    eff_shex = str(tiny_s_hex or "").strip().lower()
    key = (
        str(device_id),
        str(gid or ""),
        str(seed or ""),
        int(device_now_ms) if device_now_ms is not None else None,
        bool(logged_in),
        str(user_id or ""),
        eff_preset,
        eff_reg,
        eff_ch,
        eff_hc,
        eff_uis,
        eff_fp,
        eff_bc,
        eff_abi,
        eff_os,
    )
    with _PURE_ADAPTER_LOCK:
        hit = _PURE_ADAPTERS.get(key)
        if hit is not None:
            if not eff_tk or (
                hit[0].signer.k32.hex() == eff_tk
                and (not eff_shex or hit[0].signer.s_hex == eff_shex)
            ):
                return hit
        if len(_PURE_ADAPTERS) >= _MAX_PURE_ADAPTERS:
            _PURE_ADAPTERS.pop(next(iter(_PURE_ADAPTERS)))
        adp = xcli.PureTinyAdapter(
            device_id=str(device_id),
            gid=gid or None,
            seed=seed or None,
            key_mode="ecdh",
            s1_mode="mode0",
            logged_in=bool(logged_in),
            u=user_id or None,
            counter_start=(int(counter_start) if counter_start is not None else 165),
            device_now_ms=int(device_now_ms) if device_now_ms is not None else None,
            model_preset=eff_preset,
            env_region=eff_reg or None,
            channel=eff_ch or None,
            holder_ctry=eff_hc or None,
            uis=eff_uis or None,
            fingerprint_mode=eff_fp,
            build_code=eff_bc or None,
            cpu_abi=eff_abi or None,
            android_version=eff_os or None,
            keys=tiny_keys,
            s_hex=eff_shex or None,
        )
        lk = threading.Lock()
        _PURE_ADAPTERS[key] = (adp, lk)
        return adp, lk


def _curl_cffi_available() -> bool:
    if not CURL_CFFI_DIR.is_dir():
        return False
    return (CURL_CFFI_DIR / "curl_cffi").is_dir()


_HTTP_TRANSPORT_POOL: dict[tuple[str, str, str, str], Any] = {}
_HTTP_TRANSPORT_LOCK = threading.Lock()
_HTTP_TRANSPORT_MAX = 16
_RESP_COOKIE_STORES: dict[str, Any] = {}
_RESP_COOKIE_LOCK = threading.Lock()


def _get_pooled_transport(
    *,
    backend: str = "requests",
    impersonate: str = "",
    proxy_url: str = "",
    cookie_policy: str = "session",
    timeout: float = 25.0,
):
    """Reuse ONE XhsTransport per (backend, impersonate, proxy_url, cookie_policy)."""
    import xhs_transport as xtransport  # local import: no network on module import

    be = (backend or "requests").strip().lower()
    if be not in ("requests", "curl_cffi"):
        be = "requests"
    imp = (impersonate or "").strip()
    if imp and be == "requests":
        be = "curl_cffi"
    pol = (cookie_policy or "session").strip().lower()
    if pol not in ("off", "session", "persist"):
        pol = "session"
    key = (be, imp, str(proxy_url or ""), pol)
    with _HTTP_TRANSPORT_LOCK:
        hit = _HTTP_TRANSPORT_POOL.get(key)
        if hit is not None:
            return hit
        if len(_HTTP_TRANSPORT_POOL) >= _HTTP_TRANSPORT_MAX:
            _HTTP_TRANSPORT_POOL.pop(next(iter(_HTTP_TRANSPORT_POOL)))
        cfg = xtransport.TransportConfig(
            backend=be,
            impersonate=imp or None,
            proxy_url=str(proxy_url or ""),
            timeout=float(timeout or 25.0),
            verify=True,
            cookie_policy=pol,
        )
        tr = xtransport.build_transport(cfg)
        _HTTP_TRANSPORT_POOL[key] = tr
        return tr


def _unpack_http_result(res: Any) -> tuple[int, str, dict[str, Any], dict[str, Any]]:
    """Normalize a ``_http_send_request`` result: real 4-tuple or mocked 3-tuple."""
    try:
        n = len(res)
    except Exception:
        n = 0
    if n >= 4:
        return res[0], res[1], (res[2] if isinstance(res[2], dict) else {}), (
            res[3] if isinstance(res[3], dict) else {})
    if n == 3:
        return res[0], res[1], (res[2] if isinstance(res[2], dict) else {}), {}
    raise ValueError("_http_send_request must return (status, text, headers[, cookie_summary])")


def _http_send_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body_bytes: bytes | None = None,
    timeout: float = 25.0,
    proxy_url: str = "",
    impersonate: str = "",
    cookie_policy: str = "session",
    backend: str = "",
) -> tuple[int, str, dict[str, str], dict[str, Any]]:
    """Send via the pooled XhsTransport (connection reuse + host-bucketed CookieStore).

    Signature keeps the historical keywords so ``mock.patch.object(srv,
    "_http_send_request", ...)`` sites keep working; callers normalize the
    optional 4th element (``cookie_summary``, redacted) via
    ``_unpack_http_result``.
    """
    imp = (impersonate or "").strip()
    be = (backend or "").strip().lower()
    if not be:
        be = "curl_cffi" if imp else "requests"
    if be == "curl_cffi" and imp and not _curl_cffi_available():
        raise RuntimeError(f"curl_cffi 未安装于 {CURL_CFFI_DIR}")
    if be == "curl_cffi" and not _curl_cffi_available():
        be = "requests"
    norm_proxy = netu.normalize_proxy_url(proxy_url) if proxy_url else ""
    tr = _get_pooled_transport(
        backend=be, impersonate=imp, proxy_url=norm_proxy,
        cookie_policy=cookie_policy, timeout=timeout,
    )
    resp = tr.request(
        method.upper(), url, headers=headers, body=body_bytes, timeout=timeout,
    )
    try:
        cookie_summary = tr.export_jar_summary() or {}
    except Exception:
        cookie_summary = {}
    return int(resp.status), str(resp.text), dict(resp.headers or {}), cookie_summary


def _ingest_response_cookies(url: str, raw_headers: dict[str, Any] | None,
                             cookie_policy: str = "session") -> dict[str, Any]:
    """Feed Set-Cookie values into a host-bucketed CookieStore; return redacted summary."""
    pol = (cookie_policy or "session").strip().lower()
    if pol not in ("off", "session", "persist"):
        pol = "session"
    if pol == "off" or not raw_headers:
        return {}
    try:
        from xhs_session_jar import CookieStore
    except Exception:
        return {}
    host = ""
    try:
        host = urllib.parse.urlsplit(str(url or "")).hostname or ""
    except Exception:
        host = ""
    if not host:
        return {}
    vals: list[str] = []
    items = raw_headers.items() if hasattr(raw_headers, "items") else []
    for hk, hv in items:
        if str(hk).lower() == "set-cookie" and hv:
            if isinstance(hv, (list, tuple)):
                vals.extend(str(x) for x in hv if x is not None)
            else:
                vals.append(str(hv))
    if not vals:
        return {}
    with _RESP_COOKIE_LOCK:
        store = _RESP_COOKIE_STORES.get(pol)
        if store is None:
            store = CookieStore(policy=pol)
            _RESP_COOKIE_STORES[pol] = store
    try:
        store.update_from_response(host, vals)
        return store.summary_view()
    except Exception:
        return {}


def _merge_cookie_summaries(*summaries: dict[str, Any] | None) -> dict[str, Any]:
    """Merge redacted cookie summaries ({host: {name: {...}}}) without leaking values."""
    out: dict[str, Any] = {}
    for s in summaries:
        if not isinstance(s, dict):
            continue
        for host, bucket in s.items():
            if not isinstance(bucket, dict):
                continue
            dst = out.setdefault(str(host), {})
            for name, rec in bucket.items():
                if not isinstance(rec, dict):
                    continue
                dst[str(name)] = {
                    k: rec[k] for k in ("present", "len", "prefix8", "sha256_8", "expires")
                    if k in rec
                }
    return out


def _log(kind: str, message: str, detail: str = "", ok: bool = True) -> None:
    safe_msg = ""
    try:
        safe_msg = netu.strip_cookie_literals(str(message or ""))
    except Exception:
        safe_msg = str(message or "")
    safe_detail = ""
    if detail:
        try:
            safe_detail = netu.strip_cookie_literals(str(detail))[:4000]
        except Exception:
            safe_detail = str(detail)[:4000]
    _LOGS.appendleft({
        "id": uuid.uuid4().hex[:8],
        "ts": netu.now_iso(),
        "kind": kind,
        "ok": ok,
        "message": safe_msg,
        "detail": safe_detail,
    })


# ---------------------------------------------------------------------------
# Wave 5C · DTO / Map Schema index (analysis/api_dto_schemas.jsonl, lazy)
# ---------------------------------------------------------------------------

_DTO_RECORD_RE = re.compile(rb'^\s*\{\s*"record_type"\s*:\s*"(endpoint|dto)"')
_DTO_CLASS_RE = re.compile(rb'"class"\s*:\s*"([^"]+)"')


def _norm_api_path(path: str | None) -> str:
    p = (path or "").strip()
    if not p:
        return ""
    return p if p.startswith("/") else ("/" + p)


def _load_api_dto_index() -> dict[str, Any]:
    """Build (once, lazily) a lightweight index over analysis/api_dto_schemas.jsonl.

    Endpoint records (3,353) are parsed in full; DTO records (5,123, ~14 MB) are
    only remembered by class name + (byte offset, byte length), so individual DTO
    bodies are read on demand instead of keeping the whole parsed file in memory.
    Missing/unreadable file degrades gracefully to ``available: False``.
    """
    global _API_DTO_INDEX
    if _API_DTO_INDEX is not None:
        return _API_DTO_INDEX
    with _API_DTO_LOCK:
        if _API_DTO_INDEX is not None:
            return _API_DTO_INDEX
        index: dict[str, Any] = {
            "available": False,
            "path": str(API_DTO_JSONL_PATH),
            "endpoints": {},
            "endpoints_by_path": {},
            "dto_offsets": {},
            "dto_usage": {},
            "endpoint_records": 0,
            "dto_records": 0,
            "error": None,
        }
        if API_DTO_JSONL_PATH.is_file():
            try:
                with open(API_DTO_JSONL_PATH, "rb") as f:
                    offset = 0
                    while True:
                        line = f.readline()
                        if not line:
                            break
                        ln = len(line)
                        m = _DTO_RECORD_RE.match(line[:80])
                        if m:
                            if m.group(1) == b"dto":
                                cm = _DTO_CLASS_RE.search(line[:512])
                                if cm:
                                    cls = cm.group(1).decode("utf-8", "replace")
                                    index["dto_offsets"][cls] = (offset, ln)
                                    index["dto_records"] += 1
                            else:
                                try:
                                    rec = json.loads(line)
                                except Exception:
                                    rec = None
                                if isinstance(rec, dict):
                                    index["endpoint_records"] += 1
                                    http_method = (rec.get("http_method") or "GET").upper()
                                    path = _norm_api_path(rec.get("path"))
                                    if path:
                                        index["endpoints"].setdefault((http_method, path), []).append(rec)
                                        index["endpoints_by_path"].setdefault(path, []).append(rec)
                                        for rd in rec.get("request_dtos") or []:
                                            cls = rd.get("dto_class")
                                            if cls:
                                                index["dto_usage"].setdefault(cls, {})[("request", http_method, path)] = None
                                        resp_cls = (rec.get("response") or {}).get("dto_class")
                                        if resp_cls:
                                            index["dto_usage"].setdefault(resp_cls, {})[("response", http_method, path)] = None
                        offset += ln
                index["available"] = True
            except Exception as exc:  # graceful degrade
                index["available"] = False
                index["error"] = f"{type(exc).__name__}: {exc}"
        _API_DTO_INDEX = index
        return _API_DTO_INDEX


def _dto_record_score(rec: dict[str, Any]) -> int:
    """Prefer the record (for a duplicated method+path) that carries the most schema info."""
    score = 0
    if any(rd.get("dto_class") for rd in (rec.get("request_dtos") or [])):
        score += 4
    if (rec.get("response") or {}).get("dto_class"):
        score += 2
    if any(mp.get("keys") for mp in (rec.get("map_params") or [])):
        score += 1
    return score


def _pick_best_endpoint_record(recs: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    if not recs:
        return None
    if len(recs) == 1:
        return recs[0]
    return max(recs, key=_dto_record_score)


def _endpoint_schema_info(rec: dict[str, Any] | None) -> dict[str, Any]:
    """Lightweight catalog fields: DTO class names and merged static Map keys."""
    out: dict[str, Any] = {
        "has_dto_schema": False,
        "has_map": False,
        "req_dto_class": None,
        "resp_dto_class": None,
        "map_keys": [],
    }
    if not rec:
        return out
    for rd in rec.get("request_dtos") or []:
        cls = rd.get("dto_class")
        if cls:
            out["req_dto_class"] = cls
            break
    out["resp_dto_class"] = (rec.get("response") or {}).get("dto_class") or None
    keys: list[str] = []
    seen: set[str] = set()
    for mp in rec.get("map_params") or []:
        for k in mp.get("keys") or []:
            ks = str(k)
            if ks not in seen:
                seen.add(ks)
                keys.append(ks)
    out["map_keys"] = keys
    out["has_map"] = bool(keys)
    out["has_dto_schema"] = bool(out["req_dto_class"] or out["resp_dto_class"])
    return out


def _load_dto_record(index: dict[str, Any], dto_class: str) -> dict[str, Any] | None:
    entry = (index.get("dto_offsets") or {}).get(dto_class)
    if not entry or not API_DTO_JSONL_PATH.is_file():
        return None
    offset, length = entry
    try:
        with open(API_DTO_JSONL_PATH, "rb") as f:
            f.seek(offset)
            raw = f.read(length)
        rec = json.loads(raw)
        return rec if isinstance(rec, dict) else None
    except Exception:
        return None


def _dto_class_candidates(raw: str) -> list[str]:
    """Accept ``Lcom/foo/Bar;``, ``com/foo/Bar``, ``com.foo.Bar`` (with/without ``;``)."""
    s = (raw or "").strip()
    if not s:
        return []
    cands: list[str] = []

    def add(x: str) -> None:
        if x and x not in cands:
            cands.append(x)

    add(s)
    no_semi = s[:-1] if s.endswith(";") else s
    add(no_semi)
    add(no_semi + ";")
    slash = no_semi.replace(".", "/")
    add(slash)
    add(slash + ";")
    add("L" + slash + ";")
    if no_semi.startswith("L") and len(no_semi) > 1:
        inner = no_semi[1:]
        add(inner)
        add(inner + ";")
        add("L" + inner + ";")
    return cands


def _dto_fields_payload(rec: dict[str, Any], *, max_fields: int = 400) -> dict[str, Any]:
    cls = rec.get("class") or ""
    fields_out: list[dict[str, Any]] = []
    total = len(rec.get("fields") or [])
    inherited_n = 0
    for fl in rec.get("fields") or []:
        if len(fields_out) >= max_fields:
            break
        is_inh = (fl.get("declared_in") or cls) != cls
        if is_inh:
            inherited_n += 1
        fields_out.append({
            "name": fl.get("name"),
            "json_key": fl.get("json_key"),
            "json_key_source": fl.get("json_key_source"),
            "type": fl.get("type"),
            "type_name": fl.get("type_name"),
            "inherited": is_inh,
            "declared_in": fl.get("declared_in"),
        })
    return {
        "class": cls,
        "class_name": rec.get("class_name"),
        "dex_member": rec.get("dex_member"),
        "superclass": rec.get("superclass"),
        "is_redjson_type": rec.get("is_redjson_type"),
        "own_field_count": rec.get("own_field_count"),
        "inherited_field_count": rec.get("inherited_field_count"),
        "total_field_count": rec.get("total_field_count"),
        "fields_returned": len(fields_out),
        "fields_truncated": len(fields_out) < total,
        "fields": fields_out,
        "direct_nested_dtos": list(rec.get("direct_nested_dtos") or []),
        "nesting": rec.get("nesting") or {},
    }


def _map_params_payload(map_params: list[dict[str, Any]] | None,
                        *, caller_limit: int = 20) -> tuple[list[dict[str, Any]], list[str]]:
    out: list[dict[str, Any]] = []
    merged: list[str] = []
    seen: set[str] = set()
    for mp in map_params or []:
        keys = [str(k) for k in (mp.get("keys") or [])]
        for k in keys:
            if k not in seen:
                seen.add(k)
                merged.append(k)
        callers = mp.get("callers") or []
        out.append({
            "kind": mp.get("kind"),
            "param_index": mp.get("param_index"),
            "param_type_name": mp.get("param_type_name"),
            "json_name": mp.get("json_name"),
            "resolved": bool(mp.get("resolved")),
            "key_count": mp.get("key_count", len(keys)),
            "keys": keys,
            "callers_count": len(callers),
            "callers": [
                {
                    "class": c.get("class"),
                    "method": c.get("method"),
                    "dex": c.get("dex"),
                    "key_count": len(c.get("keys") or []),
                    "builder_key_count": len(c.get("builder_keys") or []),
                }
                for c in callers[:caller_limit]
            ],
        })
    return out, merged


def _load_dto_schema_summary() -> dict[str, Any] | None:
    global _API_DTO_SUMMARY, _API_DTO_SUMMARY_LOADED
    if _API_DTO_SUMMARY_LOADED:
        return _API_DTO_SUMMARY
    with _API_DTO_SUMMARY_LOCK:
        if _API_DTO_SUMMARY_LOADED:
            return _API_DTO_SUMMARY
        data: dict[str, Any] | None = None
        if API_DTO_SUMMARY_PATH.is_file():
            try:
                with open(API_DTO_SUMMARY_PATH, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    data = loaded
            except Exception:
                data = None
        _API_DTO_SUMMARY = data
        _API_DTO_SUMMARY_LOADED = True
        return _API_DTO_SUMMARY


def _dto_schema_core(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    if not summary:
        return None
    dto = summary.get("dto") or {}
    cov = summary.get("coverage") or {}
    scan = summary.get("map_param_scan") or {}
    return {
        "generated_at": summary.get("generated_at"),
        "apk": summary.get("apk"),
        "endpoint_total": summary.get("endpoint_total"),
        "dto_class_count": dto.get("dto_class_count"),
        "unique_dto_classes_referenced": dto.get("unique_dto_classes_referenced"),
        "unique_dto_classes_including_nested": dto.get("unique_dto_classes_including_nested"),
        "fields_total": dto.get("fields_including_inherited_total"),
        "own_fields_total": dto.get("own_instance_fields_total"),
        "fields_with_explicit_json_key": dto.get("fields_with_explicit_json_key"),
        "fields_with_field_name_fallback": dto.get("fields_with_field_name_fallback"),
        "explicit_json_key_pct": dto.get("explicit_json_key_pct"),
        "endpoints_with_any_dto": cov.get("endpoints_with_any_dto"),
        "endpoints_with_request_dto": cov.get("endpoints_with_request_dto"),
        "endpoints_with_response_dto": cov.get("endpoints_with_response_dto"),
        "endpoints_with_map_body": cov.get("endpoints_with_map_body"),
        "map_endpoints": scan.get("endpoints_with_map_param"),
        "map_endpoints_resolved": scan.get("endpoint_map_resolved"),
        "map_endpoints_unresolved": scan.get("endpoint_map_unresolved"),
        "unique_map_keys": scan.get("unique_keys_all"),
        "map_key_occurrences": scan.get("key_occurrences"),
        "unique_keys_by_kind": scan.get("unique_keys_by_kind"),
    }


# ---------------------------------------------------------------------------
# Wave 9B-1 · Three-source Map fusion overlay (analysis/api_map_merged_2026-12-28.json, lazy)
# ---------------------------------------------------------------------------

_MAP_SOURCE_ORDER = ("static_dex_wave5c", "deep_static_wave8b", "dynamic_mitm_wave7c")


def _norm_map_path(path: str | None) -> str:
    """Normalize a Retrofit path to the merged-map group form (no leading slash, lowercase)."""
    return (path or "").strip().strip("/").lower()


def _map_entry_source_keys(entry: dict[str, Any] | None) -> dict[str, list[str]]:
    """Return {source_name: keys[]} for the three provenance sources of one merged group."""
    out: dict[str, list[str]] = {}
    if not isinstance(entry, dict):
        return out
    provenance = entry.get("provenance") or {}
    for src in _MAP_SOURCE_ORDER:
        blk = entry.get(src) or {}
        keys = [str(k) for k in (blk.get("keys") or [])]
        if not keys and (blk.get("key_count") or 0):
            keys = [
                str(k) for k, provs in provenance.items()
                if src in (provs or [])
            ]
        if keys:
            out[src] = keys
    return out


def _map_entry_provenance_sources(entry: dict[str, Any] | None) -> list[str]:
    src_keys = _map_entry_source_keys(entry)
    return [s for s in _MAP_SOURCE_ORDER if s in src_keys]


def _map_entry_resolved_stage(entry: dict[str, Any] | None) -> str:
    """Chronological stage at which the group first resolved (Wave5C -> Wave7C -> Wave8B)."""
    if not isinstance(entry, dict):
        return "unresolved"
    src_keys = _map_entry_source_keys(entry)
    if "static_dex_wave5c" in src_keys:
        return "static_dex_wave5c"
    if "dynamic_mitm_wave7c" in src_keys:
        return "dynamic_mitm_wave7c"
    if "deep_static_wave8b" in src_keys:
        return "deep_static_wave8b"
    return "unresolved"


def _map_merged_summary_block(raw: dict[str, Any]) -> dict[str, Any]:
    cov = raw.get("coverage_progression") or {}
    gl = cov.get("group_level_102") or {}
    rl = cov.get("record_level_193") or {}
    fus = raw.get("fusion_summary") or {}
    scope102 = fus.get("scope_102_nonempty_groups") or {}
    scope193 = fus.get("scope_193_records_all") or {}
    gl5 = gl.get("wave5c_static") or {}
    gl7 = gl.get("wave7c_dynamic_fused") or {}
    gl8 = gl.get("wave8b_deep_static_fused") or {}
    rl5 = rl.get("wave5c_static") or {}
    rl7 = rl.get("wave7c_dynamic_fused") or {}
    rl8 = rl.get("wave8b_deep_static_fused") or {}
    meta = raw.get("meta") or {}
    return {
        "available": True,
        "generated_at_utc": meta.get("generated_at_utc"),
        "apk": meta.get("apk"),
        "offline": meta.get("offline"),
        "group_level_102": {
            "total": gl.get("total") if isinstance(gl.get("total"), int) else 102,
            "wave5c_static_resolved": gl5.get("resolved"),
            "wave5c_pct": gl5.get("pct"),
            "wave7c_dynamic_fused_resolved": gl7.get("resolved"),
            "wave7c_pct": gl7.get("pct"),
            "wave8b_deep_static_fused_resolved": gl8.get("resolved"),
            "wave8b_pct": gl8.get("pct"),
            "unresolved_after_wave8b": gl8.get("unresolved"),
        },
        "record_level_193": {
            "total": rl.get("total") if isinstance(rl.get("total"), int) else 193,
            "wave5c_static_resolved": rl5.get("resolved"),
            "wave5c_pct": rl5.get("pct"),
            "wave7c_dynamic_fused_resolved": rl7.get("resolved"),
            "wave7c_pct": rl7.get("pct"),
            "wave8b_deep_static_fused_resolved": rl8.get("resolved"),
            "wave8b_pct": rl8.get("pct"),
        },
        "fusion_summary": {
            "unique_keys_static_wave5c": fus.get("unique_keys_static_wave5c"),
            "unique_keys_deep_static_wave8b": fus.get("unique_keys_deep_static_wave8b"),
            "unique_keys_deep_new_vs_wave5c": fus.get("unique_keys_deep_new_vs_wave5c"),
            "unique_keys_dynamic_mitm_wave7c": fus.get("unique_keys_dynamic_mitm_wave7c"),
            "unique_keys_dynamic_new_vs_wave5c": fus.get("unique_keys_dynamic_new_vs_wave5c"),
            "unique_keys_merged_union": fus.get("unique_keys_merged_union"),
            "unique_keys_merged_union_102_groups": scope102.get("unique_keys_merged_union"),
            "unique_keys_merged_union_193_records": scope193.get("unique_keys_merged_union"),
            "deep_new_key_count": len(fus.get("deep_new_key_list") or []),
            "dynamic_new_key_count": len(fus.get("dynamic_new_key_list") or []),
            "unresolved_groups_after_wave8b": len(raw.get("unresolved_after_wave8b") or []),
            "empty_path_groups_out_of_102": len(raw.get("empty_path_groups_out_of_102") or []),
        },
    }


def _load_map_merged() -> dict[str, Any]:
    """Lazily load analysis/api_map_merged_2026-12-28.json (graceful degrade when missing)."""
    global _MAP_MERGED
    if _MAP_MERGED is not None:
        return _MAP_MERGED
    with _MAP_MERGED_LOCK:
        if _MAP_MERGED is not None:
            return _MAP_MERGED
        data: dict[str, Any] = {
            "available": False,
            "path": str(API_MAP_MERGED_PATH),
            "error": None,
            "groups": {},
            "by_path": {},
            "summary_block": None,
        }
        if API_MAP_MERGED_PATH.is_file():
            try:
                with open(API_MAP_MERGED_PATH, "r", encoding="utf-8") as fh:
                    raw = json.load(fh)
                if not isinstance(raw, dict):
                    raise ValueError("api_map_merged JSON root is not an object")
                for ent in raw.get("endpoints_102") or []:
                    if not isinstance(ent, dict):
                        continue
                    m = (ent.get("method") or "").strip().upper()
                    p = _norm_map_path(ent.get("path"))
                    if not p:
                        continue
                    data["groups"][(m, p)] = ent
                    data["by_path"].setdefault(p, ent)
                data["summary_block"] = _map_merged_summary_block(raw)
                data["available"] = True
            except Exception as exc:  # graceful degrade
                data["error"] = f"{type(exc).__name__}: {exc}"
                data["summary_block"] = None
        _MAP_MERGED = data
        return _MAP_MERGED


def _map_merged_summary_payload() -> dict[str, Any]:
    mm = _load_map_merged()
    if mm.get("available") and mm.get("summary_block"):
        out = dict(mm["summary_block"])
        out["available"] = True
        out["path"] = mm.get("path")
        out["groups_indexed"] = len(mm.get("groups") or {})
        return out
    return {"available": False, "path": mm.get("path"), "error": mm.get("error")}


def _map_merged_lookup(method: str | None, path: str | None, *,
                       allow_path_fallback: bool = True) -> dict[str, Any] | None:
    mm = _load_map_merged()
    if not mm.get("available"):
        return None
    p = _norm_map_path(path)
    if not p:
        return None
    m = (method or "").strip().upper()
    if m:
        ent = (mm.get("groups") or {}).get((m, p))
        if ent is not None:
            return ent
        if not allow_path_fallback:
            return None
    return (mm.get("by_path") or {}).get(p)


def _map_merged_payload(entry: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(entry, dict):
        return {}
    src_keys = _map_entry_source_keys(entry)
    merged_keys = [str(k) for k in (entry.get("merged_keys") or [])]
    return {
        "method": (entry.get("method") or "").strip().upper() or None,
        "path": entry.get("path"),
        "endpoint_records": entry.get("endpoint_records"),
        "record_ids": list(entry.get("record_ids") or []),
        "map_kinds": list(entry.get("map_kinds") or []),
        "static_dex_wave5c": entry.get("static_dex_wave5c") or {"keys": [], "key_count": 0},
        "deep_static_wave8b": entry.get("deep_static_wave8b") or {"keys": [], "key_count": 0, "evidence": []},
        "dynamic_mitm_wave7c": entry.get("dynamic_mitm_wave7c") or {"keys": [], "key_count": 0},
        "merged_keys": merged_keys,
        "merged_key_count": len(merged_keys),
        "provenance": entry.get("provenance") or {},
        "provenance_sources": [s for s in _MAP_SOURCE_ORDER if s in src_keys],
        "source_key_counts": {s: len(src_keys.get(s) or []) for s in _MAP_SOURCE_ORDER},
        "resolved_stage": _map_entry_resolved_stage(entry),
        "resolution": entry.get("resolution") or {},
        "records": entry.get("records") or [],
    }


def _catalog_attach_map_merged(item: dict[str, Any]) -> None:
    """Attach optional three-source Map metadata to one catalog item (backward compatible)."""
    entry = _map_merged_lookup(item.get("method"), item.get("path"), allow_path_fallback=False)
    if entry is not None:
        src_keys = _map_entry_source_keys(entry)
        merged_keys = entry.get("merged_keys") or []
        item["map_merged_key_count"] = len(merged_keys)
        item["map_provenance_sources"] = [s for s in _MAP_SOURCE_ORDER if s in src_keys]
        item["map_resolved_stage"] = _map_entry_resolved_stage(entry)
        item["has_map_merged"] = True
    else:
        item["map_merged_key_count"] = 0
        item["map_provenance_sources"] = []
        item["map_resolved_stage"] = "unresolved"
        item["has_map_merged"] = False


def _load_api_catalog() -> list[dict[str, Any]]:
    global _API_CATALOG
    if _API_CATALOG is not None:
        return _API_CATALOG
    with _API_CATALOG_LOCK:
        if _API_CATALOG is not None:
            return _API_CATALOG
        items: list[dict[str, Any]] = []
        if API_JSONL_PATH.is_file():
            seen: set[tuple[str, str]] = set()
            with open(API_JSONL_PATH, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        d = json.loads(line)
                    except Exception:
                        continue
                    path = (d.get("path") or "").strip()
                    method = (d.get("http_method") or "GET").upper()
                    if not path or path.startswith("{"):
                        continue
                    key = (method, path)
                    if key in seen:
                        continue
                    seen.add(key)
                    q_params: list[str] = []
                    f_params: list[str] = []
                    has_body = False
                    for par in d.get("parameters", []):
                        for b in par.get("bindings", []):
                            k = b.get("kind")
                            v = b.get("value")
                            if k == "Query" and v:
                                q_params.append(str(v))
                            elif k == "Field" and v:
                                f_params.append(str(v))
                            elif k == "Body":
                                has_body = True
                    items.append({
                        "method": method,
                        "path": path if path.startswith("/") else ("/" + path),
                        "category": d.get("category") or "其他",
                        "class": (d.get("class") or "").split("/")[-1].rstrip(";"),
                        "func": d.get("method") or "",
                        "query_keys": q_params,
                        "field_keys": f_params,
                        "has_body": has_body,
                    })
        dto_index = _load_api_dto_index()
        dto_endpoints = dto_index.get("endpoints") or {}
        for item in items:
            rec = _pick_best_endpoint_record(dto_endpoints.get((item["method"], item["path"])))
            item.update(_endpoint_schema_info(rec))
            _catalog_attach_map_merged(item)
        _API_CATALOG = items
        return _API_CATALOG


def _rewrite_url_for_cluster3(
    url: str,
    cluster: str,
    *,
    auto_cluster_host: bool = True,
    auth_paths_rewrite: bool = True,
) -> tuple[str, bool, str]:
    """Map the 12 cluster hosts between xiaohongshu.com (cn) and rnote.com (intl).

    Returns ``(url, rewritten, reason)``.  ``auth_paths_rewrite=True`` (default,
    APK-faithful) lets ``_AUTH_PATHS`` follow the session cluster too: a logged-in
    intl session routes login/activate to
    ``edith.rnote.com`` while a cn/guest session keeps ``edith.xiaohongshu.com``.
    """
    if not auto_cluster_host:
        return url, False, "auto_cluster_off"
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    is_auth = any(path.startswith(p) for p in _AUTH_PATHS)
    if is_auth and not auth_paths_rewrite:
        return url, False, "auth_skipped"
    host = parts.netloc.lower()
    mapping = _CLUSTER_HOST_MAP_INTL if cluster == "intl" else _CLUSTER_HOST_MAP_CN
    new_host = mapping.get(host)
    if not new_host or new_host == host:
        return url, False, "no_mapping"
    rebuilt = urllib.parse.urlunsplit((parts.scheme, new_host, parts.path, parts.query, parts.fragment))
    reason = "auth_path_cluster_rewrote" if is_auth else "cluster_host_rewrote"
    return rebuilt, True, reason


def _rewrite_url_for_cluster(url: str, cluster: str, *, auto_cluster_host: bool = True) -> tuple[str, bool]:
    """Thin 2-tuple wrapper kept for backward compatibility."""
    rebuilt, rewritten, _reason = _rewrite_url_for_cluster3(
        url, cluster, auto_cluster_host=auto_cluster_host, auth_paths_rewrite=False)
    return rebuilt, rewritten


def _infer_page_current(path: str) -> str:
    p = (path or "").lower()
    if "/search/" in p:
        return "search_result"
    if "/sc/tt" in p or "/user/login" in p or "/user/activate" in p:
        return "app_loading_page"
    return "explore_feed"


def _is_tt_path(path: str) -> bool:
    """APK bbd.p semantics: every path except /api/sc/tt and /api/v1/ may carry xy-tt."""
    try:
        return bool(xclient.is_tt_allowed_path(path or ""))
    except Exception:
        p = (path or "").lower()
        return "/api/sc/tt" not in p and not p.startswith("/api/v1/")


def _is_business_tt_path(path: str) -> bool:
    """Legacy helper (pre-Wave3): business paths only (excludes _AUTH_PATHS)."""
    p = (path or "").lower()
    if "/api/sc/tt" in p:
        return False
    if any(p.startswith(ap) for ap in _AUTH_PATHS):
        return False
    if p.startswith("/api/v1/"):
        return False
    return True


# ---------------------------------------------------------------------------
# Wave 2 尾项 · 路由级策略解析（W1-A §6.5 / W1-B §3.3 & §6.8；纯离线、只读）
# ---------------------------------------------------------------------------
_TT_POLICY_ORDER = ("auto", "off", "require")
_COOKIE_POLICY_ORDER = ("session", "off", "persist")
_DEFAULT_PRELOAD_ENDPOINTS = ("/api/sns/v1/system_service/config?launchtimes=1",)


def _body_bool(body: dict[str, Any], key: str, default: bool = False) -> bool:
    """Tri-state JSON/string bool: ``"false"`` / ``0`` → False; None/"" → default."""
    val = xlogin.parse_tristate_bool((body or {}).get(key))
    return bool(default) if val is None else bool(val)


def _resolve_route_tt_policy(body: dict[str, Any]) -> str:
    """Route-level ``xy-tt`` policy: ``body.tt_policy`` > (``skip_tt=True`` → ``"off"``) > ``"auto"``."""
    b = body if isinstance(body, dict) else {}
    skip = xlogin.parse_tristate_bool(b.get("skip_tt"))
    return xclient.normalize_tt_policy(skip, b.get("tt_policy"))


def _load_saved_session(session_name: str | None) -> dict[str, Any] | None:
    if not session_name:
        return None
    p = SESSIONS_DIR / f"{netu.sanitize_name(session_name)}.json"
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _session_model_fields(d: dict[str, Any] | None) -> dict[str, Any]:
    """Return normalized device-model display/runtime fields for a session dict."""
    dd = d if isinstance(d, dict) else {}
    preset = str(dd.get("model_preset") or xvd.DEFAULT_MODEL_PRESET).strip() or xvd.DEFAULT_MODEL_PRESET
    os_ov_raw = dd.get("android_version_override") or None
    try:
        os_ov = xvd.resolve_android_version(os_ov_raw) or ""
    except Exception:
        os_ov = ""
    try:
        mp = xvd.get_model_profile(preset, android_version=os_ov or None)
    except Exception:
        mp = xvd.get_model_profile(xvd.DEFAULT_MODEL_PRESET, android_version=os_ov or None)
        preset = mp["id"]
    return {
        "model_preset": preset,
        "device_model": str(dd.get("device_model") or mp["model"]),
        "device_brand": str(dd.get("device_brand") or mp["brand"]),
        "device_manufacturer": str(dd.get("device_manufacturer") or mp["manufacturer"]),
        "device_label": str(dd.get("device_label") or mp["label"]),
        "device_short_label": str(dd.get("device_short_label") or mp["short_label"]),
        "android_release": str(dd.get("android_release") or mp["release"]),
        "android_sdk": int(dd.get("android_sdk") or mp["sdk"]),
        "android_version_override": os_ov,
        "soc_model": str(dd.get("soc_model") or mp["soc_model"]),
        "gpu_renderer": str(dd.get("gpu_renderer") or mp["renderer"]),
        "resolution": str(dd.get("resolution") or mp["resolution"]),
        "ram_gb": int(dd.get("ram_gb") or mp["ram_gb"]),
        "storage_gb": int(dd.get("storage_gb") or mp["storage_gb"]),
        "refresh_rate": int(dd.get("refresh_rate") or mp["refresh_rate"]),
    }


def _list_saved_sessions() -> list[dict[str, Any]]:
    if not SESSIONS_DIR.is_dir():
        return []
    now_t = time.time()
    out: list[dict[str, Any]] = []
    for fp in sorted(SESSIONS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        sid = str(d.get("sid") or "")
        raw_proxy = str(d.get("proxy") or "").strip()
        xy_tt = str(d.get("xy_tt") or "")
        xy_tt_exp = int(d.get("xy_tt_expire") or 0)
        is_virtual = bool(d.get("device_seed"))
        is_guest = bool(sid) and not bool(d.get("id_token"))
        norm_sess = xcli.normalize_session(d)
        mfields = _session_model_fields(d)
        out.append({
            "name": fp.stem,
            "phone": d.get("phone") or "",
            "nickname": d.get("nickname") or "",
            "red_id": d.get("red_id") or "",
            "user_id": d.get("user_id") or "",
            "mode": d.get("mode") or "",
            "source": d.get("source") or "",
            "profile": d.get("profile") or "",
            "cluster": norm_sess.get("cluster") or "cn",
            "data_ctry": norm_sess.get("data_ctry") or "",
            "holder_ctry": norm_sess.get("holder_ctry") or "",
            "active_ctry": norm_sess.get("active_ctry") or "",
            "env_region": d.get("env_region") or ("overseas" if str(d.get("overseas_channel") or "") == "1" else "cn"),
            "overseas_channel": str(d.get("overseas_channel") or "0"),
            "channel": d.get("channel") or "YingYongBao",
            "device_id": d.get("device_id") or "",
            **mfields,
            "sid_preview": (sid[:10] + "..." + sid[-4:]) if len(sid) > 16 else sid,
            "has_sid": bool(sid),
            "has_ssk": bool(d.get("ssk_b64")),
            "has_id_token": bool(d.get("id_token")),
            "has_device_password": bool(d.get("device_password")),
            "has_main_hmac": bool(d.get("main_hmac") or d.get("territory_hmac") or d.get("k64")),
            "has_xy_tt": bool(xy_tt),
            "xy_tt_expire": xy_tt_exp,
            "xy_tt_fresh": bool(xy_tt and tt_is_fresh(xy_tt_exp, now=now_t)),
            "is_virtual": is_virtual,
            "is_guest": is_guest,
            "has_proxy": bool(raw_proxy),
            "proxy_masked": netu.mask_proxy_url(raw_proxy),
            "saved_at": d.get("saved_at") or "",
            "last_check": d.get("last_check") or None,
        })
    return out


def _list_importable_tool_sessions() -> list[dict[str, Any]]:
    """Scan dynamic/tools/*.json for CLI-produced session files (contain sid/session)."""
    if not TOOLS_DIR.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for fp in sorted(TOOLS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            if fp.stat().st_size > 200_000:
                continue
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        sid = d.get("sid") or d.get("session")
        if not isinstance(sid, str) or len(sid) < 12:
            continue
        mfields = _session_model_fields(d)
        items.append({
            "file": fp.name,
            "sid_preview": (sid[:10] + "..." + sid[-4:]) if len(sid) > 16 else sid,
            "user_id": d.get("user_id") or d.get("userid") or "",
            "nickname": d.get("nickname") or "",
            "cluster": xcli.normalize_session(d).get("cluster") or "cn",
            "source": d.get("source") or "",
            "is_virtual": bool(d.get("device_seed")),
            "is_guest": not bool(d.get("id_token")),
            "has_device_password": bool(d.get("device_password")),
            "has_main_hmac": bool(d.get("main_hmac") or d.get("territory_hmac") or d.get("k64")),
            **mfields,
            "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(fp.stat().st_mtime)),
        })
        if len(items) >= 40:
            break
    return items


def _save_session_record(
    name: str,
    sess: dict[str, Any],
    meta: dict[str, Any],
    preserve_proxy_if_unset: bool = False,
) -> Path:
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    safe = netu.sanitize_name(name)
    p = SESSIONS_DIR / f"{safe}.json"
    prev_proxy = ""
    if preserve_proxy_if_unset and p.is_file():
        try:
            prev_proxy = str(json.loads(p.read_text(encoding="utf-8")).get("proxy") or "").strip()
        except Exception:
            prev_proxy = ""
    record = dict(sess)
    record.update(meta)
    raw_proxy = str(record.get("proxy") or "").strip()
    if not raw_proxy and preserve_proxy_if_unset and prev_proxy:
        raw_proxy = prev_proxy
    record["proxy"] = netu.normalize_proxy_url(raw_proxy) if raw_proxy else ""
    record["saved_at"] = netu.now_iso()
    p.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def _persist_session_fields(session_name: str | None, updates: dict[str, Any]) -> None:
    if not session_name:
        return
    p = SESSIONS_DIR / f"{netu.sanitize_name(session_name)}.json"
    if not p.is_file():
        return
    try:
        cur = json.loads(p.read_text(encoding="utf-8"))
        cur.update(updates)
        p.write_text(json.dumps(cur, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def _enrich_login_session(
    payload: dict[str, Any] | None,
    priv: bytes,
    *,
    zone: str,
    base_sess: dict[str, Any] | None,
    device_id: str,
    source: str,
    env_profile: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse password login response and preserve cluster, device_password, K64, and virtual identity."""
    if not isinstance(payload, dict):
        return {}
    sess = xlogin.parse_login_response(payload, priv)
    d = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    if not d:
        return sess

    geo = str(d.get("account_geographic_zone") or "").upper()
    holder = str(d.get("account_holder_country") or "").upper()
    cf = xclient.derive_cluster_fields(
        geo, holder, xlogin.clean_zone(zone, ""),
        intl_data_default="AE",
        intl_holder_default=(env_profile or {}).get("holder_ctry") or "US",
    )
    cluster = cf["cluster"]

    sess.update({
        "user_id": d.get("userid") or d.get("user_id") or "",
        "nickname": d.get("nickname") or "",
        "red_id": d.get("red_id") or "",
        "device_id": device_id,
        "source": source,
        "created_at": int(time.time()),
        "cluster": cluster,
        "data_ctry": cf["data_ctry"],
        "holder_ctry": cf["holder_ctry"],
        "active_ctry": cf["active_ctry"],
    })
    for k in ("device_password", "secure_session", "user_token"):
        if d.get(k):
            sess[k] = d[k]
    if isinstance(base_sess, dict):
        for k in (
            "gid", "device_seed", "device_now_ms", "territory_hmac", "main_hmac", "k64",
            "android_id", "did", "profile_u", "env_region", "channel", "origin_channel", "overseas_channel",
            "tz", "lang", "dlang", "mlanguage", "build", "cpu_abi", "launch_id",
            "tiny_k32", "tiny_key16", "tiny_iv16", "tiny_s64", "tiny_s_hex", "tiny_counter",
        ) + xcli.MODEL_SESSION_KEYS:
            if base_sess.get(k) is not None and base_sess.get(k) != "":
                sess[k] = base_sess[k]
        if base_sess.get("device_id"):
            sess["device_id"] = base_sess["device_id"]
    if isinstance(env_profile, dict):
        for k in ("env_region", "channel", "origin_channel", "overseas_channel", "tz", "lang", "dlang", "mlanguage", "build", "cpu_abi"):
            if env_profile.get(k) is not None and env_profile.get(k) != "":
                sess[k] = env_profile[k]
    return sess


def _device_android_version(base_sess: dict[str, Any] | None) -> str:
    """Return Build.VERSION.SDK_INT string matching the session's virtual device model."""
    return str(_session_model_fields(base_sess)["android_sdk"])


def _device_form_identity(base_sess: dict[str, Any] | None) -> tuple[str, str]:
    """Derive (android_id, install_time) for the register / 23-field login forms."""
    bs = base_sess if isinstance(base_sess, dict) else {}
    dev_id = str(bs.get("device_id") or "")
    android_id = str(bs.get("android_id") or "")
    install_time = str(bs.get("install_time") or "")
    if (not install_time or not android_id) and bs.get("device_seed"):
        try:
            _dev = xvd.VirtualDevice.generate(
                seed=bs["device_seed"],
                model_preset=bs.get("model_preset"),
                now_ms=bs.get("device_now_ms") or int(time.time() * 1000),
                env_region=bs.get("env_region"),
                channel=bs.get("channel"),
                holder_ctry=bs.get("holder_ctry"),
                uis=bs.get("uis"),
                android_version=bs.get("android_version_override") or None,
            )
            if not android_id:
                android_id = _dev.android_id
            if not install_time and _dev.install_ms:
                install_time = time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.gmtime(_dev.install_ms / 1000.0)
                )
        except Exception:
            pass
    if not android_id:
        android_id = xcli._fallback_android_id(dev_id)
    if not install_time:
        install_time = xcli._fallback_install_time(dev_id)
    return android_id, install_time


def _resolve_effective_proxy(
    proxy_raw: str = "",
    proxy_mode: str = "auto",
    session_override: dict[str, Any] | None = None,
    session_name: str | None = None,
) -> tuple[str, str, str]:
    mode = (proxy_mode or "auto").strip().lower()
    if mode == "direct":
        return "", "direct(forced)", ""
    if mode == "custom":
        norm = netu.normalize_proxy_url(proxy_raw)
        if not norm:
            raise ValueError("已选择临时代理模式，请输入代理地址")
        return norm, "custom", netu.mask_proxy_url(norm)
    if (proxy_raw or "").strip():
        norm = netu.normalize_proxy_url(proxy_raw)
        return norm, "explicit", netu.mask_proxy_url(norm)
    sess_proxy = str((session_override or {}).get("proxy") or "").strip()
    if sess_proxy:
        norm = netu.normalize_proxy_url(sess_proxy)
        src = f"session:{session_name}" if session_name else "session"
        return norm, src, netu.mask_proxy_url(norm)
    return "", "direct", ""


def _session_is_overseas(d: dict[str, Any] | None) -> bool:
    if not isinstance(d, dict):
        return False
    return (
        str(d.get("env_region") or "").strip().lower() == "overseas"
        or str(d.get("overseas_channel") or "").strip() == "1"
        or str(d.get("cluster") or "").strip().lower() == "intl"
    )


def _check_bootstrap_warnings(
    base_sess: dict[str, Any] | None,
    base_sess_name: str | None,
    *,
    env_profile: dict[str, Any],
    proxy_url: str = "",
) -> list[str]:
    warnings: list[str] = []
    if not isinstance(base_sess, dict) or not base_sess_name:
        return warnings
    is_ov = bool(env_profile.get("is_overseas"))
    sess_ov = _session_is_overseas(base_sess)
    if is_ov and not sess_ov:
        warnings.append(
            f"前置会话「{base_sess_name}」激活时为国内(CN)环境，本次登录已自动切海外头，但仍建议填好海外代理后新建一台「海外 GP」虚拟设备。"
        )
    sess_proxy = str(base_sess.get("proxy") or "").strip()
    if proxy_url and base_sess.get("device_seed") and not sess_proxy:
        warnings.append(
            f"前置会话「{base_sess_name}」激活时未走代理（国内直连 IP），与本次代理出口跨国；建议填好代理后重新点「新建虚拟设备并激活」保持同 IP。"
        )
    elif proxy_url and sess_proxy:
        c_req = xclient.infer_proxy_country(proxy_url)
        c_sess = xclient.infer_proxy_country(sess_proxy)
        if c_req and c_sess and c_req != c_sess:
            warnings.append(
                f"前置会话「{base_sess_name}」绑定代理地区({c_sess})与本次出站代理地区({c_req})不一致。"
            )
    return warnings


def _auto_pick_pure_bootstrap_session(
    *,
    prefer_overseas: bool | None = None,
    prefer_proxy: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    if not SESSIONS_DIR.is_dir():
        return None, None
    best_item: tuple[int, float, dict[str, Any], str] | None = None
    for fp in sorted(SESSIONS_DIR.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(d, dict) or not d.get("sid"):
            continue
        lc = d.get("last_check") if isinstance(d.get("last_check"), dict) else None
        if lc and lc.get("state") == "expired":
            continue
        has_k64 = bool(d.get("main_hmac") or d.get("territory_hmac") or d.get("k64"))
        has_px = bool(str(d.get("proxy") or "").strip())
        is_clean_vguest = bool(d.get("device_seed")) and not bool(d.get("id_token"))
        sess_ov = _session_is_overseas(d)
        score = 0
        if has_k64:
            score += 100
        if prefer_overseas is not None and sess_ov == prefer_overseas:
            score += 20
        if is_clean_vguest:
            score += 15
        if prefer_proxy and has_px:
            score += 10
        elif not prefer_proxy and not has_px:
            score += 5
        mtime = fp.stat().st_mtime
        cand = (score, mtime, d, fp.stem)
        if best_item is None or (cand[0], cand[1]) > (best_item[0], best_item[1]):
            best_item = cand
    if best_item is not None:
        return best_item[2], best_item[3]
    return None, None


def _resolve_login_session_opts(
    body: dict[str, Any],
    *,
    sign_mode: str = "pure",
    prefer_overseas: bool | None = None,
    prefer_proxy: bool = False,
) -> tuple[dict[str, Any] | None, str | None, bool, bool]:
    base_session = (body.get("base_session") or "").strip()
    guest_mode = bool(body.get("guest_mode", False)) or base_session == "__guest__"
    if guest_mode:
        return None, None, True, False
    if base_session:
        sess = _load_saved_session(base_session)
        if not sess:
            raise ValueError(f"前置会话 {base_session!r} 不存在")
        return sess, base_session, False, False
    if sign_mode == "pure":
        auto_sess, auto_name = _auto_pick_pure_bootstrap_session(
            prefer_overseas=prefer_overseas, prefer_proxy=prefer_proxy,
        )
        if auto_sess is not None:
            return auto_sess, auto_name, False, True
    return None, None, False, False


def _resolve_device_id(base_sess: dict[str, Any] | None = None) -> str:
    if isinstance(base_sess, dict) and base_sess.get("device_id"):
        return str(base_sess["device_id"])
    return xlogin.DEFAULT_DEVICE_ID


def _fetch_tt_pure_internal(
    *,
    sess_norm: dict[str, Any],
    tiny: xcli.PureTinyAdapter,
    tiny_lock: threading.Lock,
    eff_proxy: str,
    timeout: float,
    impersonate: str = "",
    force: bool = False,
    fingerprint_mode: str | None = None,
) -> dict[str, Any]:
    """Fetch POST /api/sc/tt using pure signing.

    When ``sess_norm["tt_identity"]`` carries a ``device_id`` (CN cluster) only
    this one request switches to that device identity + matching KDF; if the
    gateway answers HTTP 406 with ``Xy-Ter-Str`` the derived K64 is computed
    offline (``xhs_k64_chain.derive_k64``) and the request is retried once.
    The learned ``main_hmac`` / ``k64`` are returned as ``learned_tt_identity``
    so the caller can persist them back onto the session.
    """
    cluster = sess_norm.get("cluster") or "cn"
    hosts = xcli.CLUSTER_HOSTS.get(cluster, xcli.CLUSTER_HOSTS["cn"])
    tt_url = hosts["edith"] + "/api/sc/tt"
    tt_body = json.dumps(
        tt_build_body(refresh_type=1 if force else 0, user_id=sess_norm.get("user_id") or ""),
        separators=(",", ":"),
    )
    device_id = str(sess_norm.get("device_id") or xlogin.DEFAULT_DEVICE_ID)
    k64 = sess_norm.get("k64")
    main_hmac = sess_norm.get("main_hmac") or sess_norm.get("territory_hmac")
    ti = sess_norm.get("tt_identity") if isinstance(sess_norm.get("tt_identity"), dict) else None
    tt_identity_used: dict[str, Any] | None = None
    eff_tiny = tiny
    eff_lock = tiny_lock
    if ti and ti.get("device_id") and cluster == "cn":
        dev = str(ti["device_id"])
        tt_identity_used = {k: v for k, v in ti.items() if v is not None}
        device_id = dev
        kdf = str(ti.get("kdf") or "")
        if kdf == "captured" or (
            dev == xlogin.DEFAULT_DEVICE_ID and not ti.get("k64") and not ti.get("main_hmac")
        ):
            k64, main_hmac = None, None
        elif ti.get("k64") or ti.get("main_hmac"):
            k64 = ti.get("k64")
            main_hmac = ti.get("main_hmac")
        else:
            # Unknown device/KDF pair: start from the captured shield and let
            # the 406 Xy-Ter-Str header teach the matching main_hmac.
            k64, main_hmac = None, None
        if dev != str(sess_norm.get("device_id") or "") or ti.get("gid") or ti.get("seed"):
            ti_preset = ti.get("model_preset") or (
                None if dev == xlogin.DEFAULT_DEVICE_ID else sess_norm.get("model_preset")
            )
            eff_tiny, eff_lock = _get_pure_adapter(
                device_id=dev,
                gid=ti.get("gid"),
                seed=ti.get("seed"),
                device_now_ms=None,
                logged_in=True,
                user_id=sess_norm.get("profile_u") or sess_norm.get("user_id") or None,
                model_preset=ti_preset,
                env_region=sess_norm.get("env_region"),
                channel=sess_norm.get("channel"),
                holder_ctry=sess_norm.get("holder_ctry"),
                uis=sess_norm.get("uis"),
                fingerprint_mode=fingerprint_mode or sess_norm.get("fingerprint_mode"),
                android_version=sess_norm.get("android_version_override") or None,
            )

    tt_env = xcli._session_env_profile(sess_norm)

    def _send(dev_id: str, k64_val: Any, hmac_val: Any):
        with eff_lock:
            hh = xclient.build_signed_headers(
                eff_tiny,
                "POST",
                tt_url,
                tt_body,
                device_id=dev_id,
                sid=sess_norm.get("sid") or "",
                id_token=sess_norm.get("id_token") or "",
                xy_scene="fs=0&point=0",
                xy_tt=None,
                x_trace_page_current="app_loading_page",
                content_type="application/json; charset=UTF-8",
                data_ctry=sess_norm.get("data_ctry") or "CN",
                holder_ctry=sess_norm.get("holder_ctry") or "CN",
                active_ctry=sess_norm.get("active_ctry") if sess_norm.get("active_ctry") is not None else "CN",
                k64=k64_val,
                main_hmac=hmac_val,
                did=(sess_norm.get("did") if dev_id == str(sess_norm.get("device_id") or "") else None),
                env_profile=tt_env,
                fingerprint_mode=fingerprint_mode or sess_norm.get("fingerprint_mode"),
            )
        return _http_send_request(
            method="POST",
            url=tt_url,
            headers=hh,
            body_bytes=tt_body.encode("utf-8"),
            timeout=timeout,
            proxy_url=eff_proxy,
            impersonate=impersonate,
        )

    status, raw_text, resp_headers, _cookie_summary = _unpack_http_result(
        _send(device_id, k64, main_hmac))
    auto_territory_retry = False
    learned_identity: dict[str, Any] | None = None
    ter = ""
    if status == 406:
        for hk, hv in (resp_headers or {}).items():
            if str(hk).lower() == "xy-ter-str" and hv:
                ter = str(hv)
                break
    if status == 406 and ter:
        try:
            from xhs_k64_chain import derive_k64
            derived = derive_k64(ter, device_id)
            status, raw_text, resp_headers, _cookie_summary = _unpack_http_result(
                _send(device_id, derived.hex(), ter))
            auto_territory_retry = True
            if status == 200:
                learned_identity = dict(tt_identity_used or {})
                learned_identity.update({
                    "device_id": device_id, "main_hmac": ter,
                    "k64": derived.hex(), "kdf": "k64",
                })
        except Exception:
            pass
    decoy = xlogin.is_decoy_406(status, raw_text)
    try:
        pj = json.loads(raw_text)
    except ValueError:
        pj = {"_raw": raw_text[:600]}
    d = pj.get("data") if isinstance(pj, dict) else None
    parsed = tt_parse_response(d if isinstance(d, dict) and "ts" in d else (pj if isinstance(pj, dict) else {}))
    tok = parsed.get("xy-tt") or ""
    exp = int(parsed.get("expire_time") or 0)
    empty_ts = (
        status == 200
        and not decoy
        and isinstance(pj, dict)
        and pj.get("code") == 0
        and pj.get("success") is True
        and isinstance(d, dict)
        and d.get("ts") == {}
    )
    return {
        "ok": bool(tok) or empty_ts,
        "has_token": bool(tok),
        "empty_ts": empty_ts,
        "xy_tt": tok,
        "xy_tt_expire": exp,
        "status": status,
        "decoy_406": decoy,
        "url": tt_url,
        "json": pj,
        "response_headers": resp_headers,
        "tt_identity_used": tt_identity_used,
        "auto_territory_retry": auto_territory_retry,
        "learned_tt_identity": learned_identity,
        "tt_device_id": device_id,
        "xy_ter_str": ter,
    }


def _execute_signed_call(
    *,
    method: str,
    url: str,
    body: str = "",
    content_type: str = "application/x-www-form-urlencoded",
    custom_headers: dict[str, str] | None = None,
    sign_mode: str = "pure",   # "pure" | "offline_only"
    session_override: dict[str, Any] | None = None,
    session_name: str | None = None,
    guest_mode: bool = False,
    proxy_url: str = "",
    proxy_mode: str = "auto",    # "auto" | "custom" | "direct"
    skip_tt: bool | None = None,
    tt_policy: str | None = None,
    cookie_policy: str = "session",
    auth_paths_rewrite: bool = True,
    auto_cluster_host: bool = True,
    impersonate: str = "",
    dry_run: bool = False,
    timeout: float = 25.0,
    env_profile: dict[str, Any] | None = None,
    fingerprint_mode: str | None = None,
    page_current_override: str | None = None,
    xy_scene_override: str | None = None,
    include_s2: bool | None = None,
    omit_business_params: bool = False,
    stable_launch_id: bool = False,
    cluster_override: str | None = None,
    stage: str | None = None,
) -> dict[str, Any]:
    sign_mode = _validate_sign_mode(sign_mode)
    eff_tt_policy = xclient.normalize_tt_policy(skip_tt, tt_policy)
    # W6-A D5 / W10: register/android implicitly uses the register-stage common params
    # (identifier_flag=0, device_level=0); every other path keeps the legacy 4/4.
    eff_stage: str | None = stage
    if eff_stage is None:
        _stage_path = (urllib.parse.urlsplit(url).path or "").lower()
        if "/api/v1/register/android" in _stage_path:
            eff_stage = "register"
    eff_cookie_policy = str(cookie_policy or "session").strip().lower()
    # W9-A3: cookie_policy="none" (GP 9570903 wire) = send no request Cookie at all.
    # Mapped to the transport's "off" policy so the CookieStore never injects a
    # ``Cookie`` header; the route echoes the requested "none" separately.
    if eff_cookie_policy == "none":
        eff_cookie_policy = "off"
    if eff_cookie_policy not in ("off", "session", "persist"):
        eff_cookie_policy = "session"
    fp_explicit: Any = fingerprint_mode
    if isinstance(fp_explicit, str) and fp_explicit.strip().lower() in ("", "auto"):
        fp_explicit = None
    if fp_explicit is None and isinstance(session_override, dict):
        sess_fp_raw = session_override.get("fingerprint_mode")
        if sess_fp_raw not in (None, ""):
            fp_explicit = sess_fp_raw
    eff_fp_mode = xvd.resolve_fingerprint_mode(fp_explicit)
    eff_proxy, proxy_source, proxy_masked = _resolve_effective_proxy(
        proxy_raw=proxy_url,
        proxy_mode=proxy_mode,
        session_override=session_override,
        session_name=session_name,
    )
    proxy_meta = {
        "active": bool(eff_proxy),
        "source": proxy_source,
        "masked": proxy_masked or "直连",
    }

    meth = method.upper()
    t0 = time.perf_counter()
    sess_norm = xcli.normalize_session(session_override) if isinstance(session_override, dict) else {}
    device_id = (sess_norm.get("device_id") if sess_norm else None) or xlogin.DEFAULT_DEVICE_ID
    gid = (sess_norm.get("gid") if sess_norm else None) or xcli.DEFAULT_GID
    sid = "" if guest_mode else (sess_norm.get("sid") or "")
    id_token = "" if guest_mode else (sess_norm.get("id_token") or "")
    user_id = "" if guest_mode else (sess_norm.get("user_id") or "")
    cluster = "cn" if guest_mode else (sess_norm.get("cluster") or "cn")
    _cluster_ovr = str(cluster_override or "").strip().lower()
    if _cluster_ovr in ("cn", "intl"):
        cluster = _cluster_ovr

    # -------------------- PURE PYTHON ZERO-DEVICE MODE --------------------
    if sign_mode == "pure":
        eff_env: dict[str, Any] | None = None
        if isinstance(env_profile, dict):
            eff_env = env_profile
        elif not guest_mode and _session_is_overseas(sess_norm) and str(sess_norm.get("overseas_channel") or "") == "1":
            eff_env = xclient.resolve_env_profile("overseas", session=sess_norm)
            if sess_norm.get("tz"):
                eff_env["tz"] = sess_norm["tz"]
            if sess_norm.get("channel"):
                eff_env["channel"] = sess_norm["channel"]
                eff_env["origin_channel"] = sess_norm.get("origin_channel") or sess_norm["channel"]
            if sess_norm.get("lang"):
                eff_env["lang"] = sess_norm["lang"]
            if sess_norm.get("dlang"):
                eff_env["dlang"] = sess_norm["dlang"]
            if sess_norm.get("mlanguage"):
                eff_env["mlanguage"] = sess_norm["mlanguage"]

        if isinstance(env_profile, dict):
            data_ctry = str(env_profile.get("data_ctry") or "CN")
            holder_ctry = str(env_profile.get("holder_ctry") or "CN")
            active_ctry = str(env_profile.get("active_ctry") if env_profile.get("active_ctry") is not None else "CN")
        else:
            data_ctry = "CN" if guest_mode else (sess_norm.get("data_ctry") or "CN")
            holder_ctry = "CN" if guest_mode else (sess_norm.get("holder_ctry") or "CN")
            active_ctry = "CN" if guest_mode else (
                sess_norm.get("active_ctry") if sess_norm.get("active_ctry") is not None else "CN"
            )
        k64 = sess_norm.get("k64")
        main_hmac = sess_norm.get("main_hmac") or sess_norm.get("territory_hmac")
        device_seed = sess_norm.get("device_seed")
        device_now_ms = sess_norm.get("device_now_ms")
        model_preset = sess_norm.get("model_preset")
        sess_did = sess_norm.get("did")

        effective_url, host_rewritten, host_rewrite_reason = _rewrite_url_for_cluster3(
            url, cluster, auto_cluster_host=auto_cluster_host,
            auth_paths_rewrite=auth_paths_rewrite,
        )
        path = urllib.parse.urlsplit(effective_url).path or "/"
        page_cur = (page_current_override if page_current_override is not None
                    else _infer_page_current(path))
        xy_scene_eff = (xy_scene_override if xy_scene_override is not None
                        else "fs=0&point=0")
        tt_path_allowed = _is_tt_path(path)
        is_auth_path = any(path.startswith(p) for p in _AUTH_PATHS)
        host_warnings = xclient.assert_host_cluster_consistency(
            effective_url, cluster, data_ctry=data_ctry, active_ctry=active_ctry)
        if isinstance(env_profile, dict):
            region_source = "env_profile"
        elif guest_mode:
            region_source = "forced_cn_guest"
        else:
            region_source = "session"
        oracle_warnings: list[str] = []
        if guest_mode and env_profile is None:
            oracle_warnings.append("guest_region_forced_cn")

        eff_build_for_adp = (eff_env or {}).get("build") or sess_norm.get("build")
        eff_abi_for_adp = (eff_env or {}).get("cpu_abi") or sess_norm.get("cpu_abi")
        tiny_keys, tiny_s_hex, tiny_cnt = xpt.extract_session_keys(sess_norm)
        tiny, tiny_lock = _get_pure_adapter(
            device_id=device_id,
            gid=gid,
            seed=device_seed,
            device_now_ms=device_now_ms,
            logged_in=not guest_mode,
            user_id=(sess_norm.get("profile_u") or user_id or None) if not guest_mode else None,
            model_preset=model_preset,
            env_region=(eff_env or {}).get("env_region") or sess_norm.get("env_region"),
            channel=(eff_env or {}).get("channel") or sess_norm.get("channel"),
            holder_ctry=holder_ctry,
            uis=sess_norm.get("uis"),
            fingerprint_mode=eff_fp_mode,
            build_code=eff_build_for_adp,
            cpu_abi=eff_abi_for_adp,
            android_version=sess_norm.get("android_version_override") or None,
            tiny_keys=tiny_keys,
            tiny_s_hex=tiny_s_hex,
            counter_start=tiny_cnt,
        )

        eff_xy_tt: str | None = None
        cached_tt = str(sess_norm.get("xy_tt") or "")
        cached_exp = int(sess_norm.get("xy_tt_expire") or 0)
        cached_fresh = bool(cached_tt and tt_is_fresh(cached_exp, now=time.time()))
        tt_note = "none"
        if eff_tt_policy == "off":
            tt_note = "skipped"
        elif not tt_path_allowed:
            tt_note = "not_needed"
        elif cached_fresh:
            eff_xy_tt = cached_tt
            tt_note = "cached_fresh"
        elif dry_run:
            if is_auth_path or guest_mode:
                eff_xy_tt = None
                tt_note = "none"
            else:
                eff_xy_tt = cached_tt or None
                tt_note = "cached_dry_run" if cached_tt else "none_dry_run"
        elif (eff_tt_policy == "require"
              or (not is_auth_path and not guest_mode and sid and id_token)):
            try:
                tt_res = _fetch_tt_pure_internal(
                    sess_norm={
                        **sess_norm,
                        "device_id": device_id,
                        "gid": gid,
                        "cluster": cluster,
                        "data_ctry": data_ctry,
                        "holder_ctry": holder_ctry,
                        "active_ctry": active_ctry,
                    },
                    tiny=tiny,
                    tiny_lock=tiny_lock,
                    eff_proxy=eff_proxy,
                    timeout=min(timeout, 20.0),
                    impersonate=impersonate,
                    force=False,
                    fingerprint_mode=eff_fp_mode,
                )
                if tt_res.get("has_token"):
                    eff_xy_tt = tt_res["xy_tt"]
                    tt_note = "auto_fetched"
                    tt_upd: dict[str, Any] = {
                        "xy_tt": tt_res["xy_tt"],
                        "xy_tt_expire": tt_res["xy_tt_expire"],
                    }
                    if tt_res.get("learned_tt_identity"):
                        tt_upd["tt_identity"] = tt_res["learned_tt_identity"]
                    _persist_session_fields(session_name, tt_upd)
                elif tt_res.get("empty_ts"):
                    eff_xy_tt = None
                    tt_note = "empty_ts_bypassed"
                else:
                    eff_xy_tt = None if (is_auth_path or guest_mode) else (cached_tt or None)
                    tt_note = f"auto_fetch_http_{tt_res.get('status')}"
            except Exception as exc:
                eff_xy_tt = None if (is_auth_path or guest_mode) else (cached_tt or None)
                tt_note = f"auto_fetch_err:{type(exc).__name__}"
        else:
            eff_xy_tt = None
            tt_note = "none"

        extra_hdrs: dict[str, str] = {}
        for k, v in (custom_headers or {}).items():
            if k and v is not None:
                extra_hdrs[k.strip().lower()] = str(v)
        eff_ct = content_type if (meth != "GET" and content_type) else None

        eff_launch_id: str | None = None
        if stable_launch_id:
            if sess_norm.get("launch_id"):
                eff_launch_id = str(sess_norm["launch_id"])
            elif device_now_ms:
                try:
                    eff_launch_id = str(int(device_now_ms) // 1000)
                except Exception:
                    eff_launch_id = None

        with tiny_lock:
            headers = xclient.build_signed_headers(
                tiny,
                meth,
                effective_url,
                body or b"",
                device_id=device_id,
                sid=sid,
                id_token=id_token,
                xy_scene=xy_scene_eff,
                xy_tt=eff_xy_tt,
                x_trace_page_current=page_cur,
                launch_id=eff_launch_id,
                content_type=eff_ct,
                extra_headers=extra_hdrs or None,
                data_ctry=data_ctry,
                holder_ctry=holder_ctry,
                active_ctry=active_ctry,
                k64=k64,
                main_hmac=main_hmac,
                did=sess_did,
                env_profile=eff_env,
                fingerprint_mode=eff_fp_mode,
                include_s2=include_s2,
                omit_business_params=bool(omit_business_params),
                stable_launch_id=bool(stable_launch_id),
                stage=eff_stage,
            )

        shield_kdf = "k64" if (k64 or main_hmac) else "captured"
        shield_m = "main" if (sid and device_id) else "guest"
        oracle_info: dict[str, Any] = {
            "engine": "PureTinySigner (ECDH + s1 mode0)",
            "x_mini_keys": sorted(k for k in headers if k.startswith("x-mini-")),
            "device_id": device_id,
            "model_preset": tiny.device.model_preset,
            "device_model": tiny.device.model,
            "device_brand": tiny.device.brand,
            "device_label": tiny.device.display_label,
            "user_agent": headers.get("user-agent") or tiny.device.xhs_user_agent,
            "did": sess_did or "default",
            "gid": gid,
            "sid_len": len(sid),
            "guest_mode": guest_mode,
            "cluster": cluster,
            "env_region": (eff_env or {}).get("env_region") or ("overseas" if cluster == "intl" else "cn"),
            "env_reason": (eff_env or {}).get("reason") or "",
            "overseas_channel": str((eff_env or {}).get("overseas_channel") or "0"),
            "channel": (eff_env or {}).get("channel") or "YingYongBao",
            "tz": (eff_env or {}).get("tz") or "Asia/Shanghai",
            "lang": (eff_env or {}).get("lang") or "zh-Hans",
            "data_ctry": data_ctry,
            "holder_ctry": holder_ctry,
            "host_rewritten": host_rewritten,
            "host_rewrite_reason": host_rewrite_reason,
            "host_warnings": host_warnings,
            "region_source": region_source,
            "warnings": oracle_warnings,
            "effective_url": effective_url,
            "shield_source": f"pure/{shield_kdf}/{shield_m}",
            "xy_tt_used": bool(eff_xy_tt),
            "tt_note": tt_note,
            "tt_policy": eff_tt_policy,
            "tt_path_allowed": bool(tt_path_allowed),
            "impersonate": impersonate or None,
            "sign_calls": tiny.calls,
            "fingerprint_mode": eff_fp_mode,
            "meta_s_hex_len": 128,
        }
        pack_src = "PureTinySigner (zero-device)"
    else:
        # -------------------- PURE OFFLINE SHIELD ONLY (NO x-mini) --------------------
        effective_url, host_rewritten, host_rewrite_reason = _rewrite_url_for_cluster3(
            url, cluster, auto_cluster_host=auto_cluster_host,
            auth_paths_rewrite=auth_paths_rewrite,
        )
        off_path = urllib.parse.urlsplit(effective_url).path or "/"
        off_mprof = xvd.get_model_profile(
            sess_norm.get("model_preset"),
            android_version=sess_norm.get("android_version_override") or None,
        )
        off_env = env_profile if isinstance(env_profile, dict) else xcli._session_env_profile(sess_norm)
        off_data_ctry = str((off_env or {}).get("data_ctry") or ("CN" if guest_mode else (sess_norm.get("data_ctry") or "CN")))
        off_holder_ctry = str((off_env or {}).get("holder_ctry") or ("CN" if guest_mode else (sess_norm.get("holder_ctry") or "CN")))
        off_active_ctry = (
            str(off_env["active_ctry"]) if isinstance(off_env, dict) and off_env.get("active_ctry") is not None
            else ("CN" if guest_mode else (sess_norm.get("active_ctry") if sess_norm.get("active_ctry") is not None else "CN"))
        )
        off_page_cur = (page_current_override if page_current_override is not None
                        else _infer_page_current(off_path))
        off_cp = xclient.build_common_params(
            device_id=device_id,
            gid=gid,
            sid=sid,
            id_token=id_token,
            x_trace_page_current=off_page_cur,
            did=sess_norm.get("did"),
            data_ctry=off_data_ctry,
            holder_ctry=off_holder_ctry,
            active_ctry=off_active_ctry,
            env_profile=off_env,
            model_preset=sess_norm.get("model_preset"),
            cpu_name=off_mprof["cpu_name"],
            uis=sess_norm.get("uis"),
            fingerprint_mode=eff_fp_mode,
            stable_launch_id=bool(stable_launch_id),
            stage=eff_stage,
        )
        headers: dict[str, str] = {
            "user-agent": off_mprof["user_agent"],
            "referer": "https://app.xhs.cn/",
            "xy-common-params": off_cp,
            "x-legacy-did": device_id,
            "x-b3-traceid": uuid.uuid4().hex[:16],
            "x-xray-traceid": uuid.uuid4().hex,
        }
        if xy_scene_override is not None:
            headers["xy-scene"] = str(xy_scene_override)
        if sid:
            headers["x-legacy-sid"] = sid if sid.startswith("session.") else ("session." + sid)
        if meth != "GET" and content_type:
            headers["content-type"] = content_type
        for k, v in (custom_headers or {}).items():
            if k and v is not None:
                headers[k.strip().lower()] = str(v)

        bare_sid = sid.replace("session.", "") if sid else ""
        k64 = sess_norm.get("k64")
        main_hmac = sess_norm.get("main_hmac") or sess_norm.get("territory_hmac")
        off_mode = "guest" if (guest_mode or not bare_sid) else "main"
        sres = offline_shield_sign(
            effective_url,
            headers,
            body=body,
            mode=off_mode,
            sid=bare_sid or "0",
            device_id=device_id,
            k64=k64,
            main_hmac=main_hmac,
        )
        headers["shield"] = sres["shield"]
        if sres.get("xy-platform-info"):
            headers["xy-platform-info"] = sres["xy-platform-info"]
        oracle_info = {
            "engine": "offline_shield (zero-device)",
            "x_mini_keys": [],
            "device_id": device_id,
            "model_preset": off_mprof["id"],
            "device_model": off_mprof["model"],
            "device_brand": off_mprof["brand"],
            "device_label": off_mprof["label"],
            "user_agent": off_mprof["user_agent"],
            "gid": gid,
            "sid_len": len(bare_sid),
            "guest_mode": guest_mode,
            "cluster": cluster,
            "host_rewritten": host_rewritten,
            "host_rewrite_reason": host_rewrite_reason,
            "host_warnings": xclient.assert_host_cluster_consistency(
                effective_url, cluster, data_ctry=off_data_ctry, active_ctry=off_active_ctry),
            "region_source": ("env_profile" if isinstance(env_profile, dict)
                              else ("forced_cn_guest" if guest_mode else "session")),
            "warnings": (["guest_region_forced_cn"]
                         if (guest_mode and env_profile is None) else []),
            "effective_url": effective_url,
            "shield_source": f"offline/{off_mode}",
            "tt_policy": eff_tt_policy,
            "tt_path_allowed": bool(_is_tt_path(off_path)),
            "impersonate": impersonate or None,
            "fingerprint_mode": eff_fp_mode,
        }
        pack_src = "OfflineShield (zero-device)"

    sign_ms = int((time.perf_counter() - t0) * 1000)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "method": meth,
            "url": effective_url,
            "pack_src": pack_src,
            "sign_ms": sign_ms,
            "total_ms": sign_ms,
            "oracle": oracle_info,
            "proxy": proxy_meta,
            "request_headers": headers,
            "request_body": body,
            "fingerprint_mode": eff_fp_mode,
        }

    data_bytes = body.encode("utf-8") if meth != "GET" else None
    status, raw_text, resp_headers, http_cookie_summary = _unpack_http_result(
        _http_send_request(
            method=meth,
            url=effective_url,
            headers=headers,
            body_bytes=data_bytes,
            timeout=timeout,
            proxy_url=eff_proxy,
            impersonate=impersonate,
            cookie_policy=eff_cookie_policy,
        )
    )
    raw_resp_headers: dict[str, Any] = resp_headers if isinstance(resp_headers, dict) else {}
    # Redacted response signals FIRST (from raw headers), then host-bucketed
    # CookieStore ingest, then immediately redact the returned response_headers.
    try:
        response_signals = _extract_response_signals(raw_resp_headers)
    except Exception:
        response_signals = {}
    resp_cookie_summary = _ingest_response_cookies(
        effective_url, raw_resp_headers, cookie_policy=eff_cookie_policy)
    cookie_summary = _merge_cookie_summaries(http_cookie_summary, resp_cookie_summary)
    redacted_headers = netu.redact_response_headers(raw_resp_headers)
    try:
        raw_text = netu.strip_cookie_literals(raw_text)
    except Exception:
        pass
    total_ms = int((time.perf_counter() - t0) * 1000)
    decoy = xlogin.is_decoy_406(status, raw_text)
    parsed_json: Any = None
    try:
        parsed_json = json.loads(raw_text)
    except ValueError:
        parsed_json = None
    return {
        "ok": True,
        "dry_run": False,
        "method": meth,
        "url": effective_url,
        "status": status,
        "decoy_406": decoy,
        "sign_ms": sign_ms,
        "total_ms": total_ms,
        "size_bytes": len(raw_text.encode("utf-8")),
        "pack_src": pack_src,
        "oracle": oracle_info,
        "proxy": proxy_meta,
        "request_headers": headers,
        "response_headers": redacted_headers,
        "response_signals": response_signals,
        "cookie_summary": cookie_summary,
        "json": parsed_json,
        "raw_text": raw_text if len(raw_text) <= 120_000 else (raw_text[:120_000] + "\n... [truncated]"),
        "fingerprint_mode": eff_fp_mode,
    }


# ---------------------------------------------------------------------------
# Routes: Pages & Status
# ---------------------------------------------------------------------------

@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.get("/api/overview")
def api_overview():
    return jsonify({
        "ok": True,
        "mode": "pure_protocol",
        "pure_ready": True,
        "curl_cffi_ready": _curl_cffi_available(),
        "default_model_preset": xvd.DEFAULT_MODEL_PRESET,
        "model_presets": xvd.list_model_presets(),
        "android_versions": xvd.list_android_versions(),
        "sessions": _list_saved_sessions(),
        "proxies": _list_saved_proxies(),
        "dto_schema_summary": _dto_schema_core(_load_dto_schema_summary()),
        "fingerprint_mode": xvd.resolve_fingerprint_mode(None),
        "fingerprint_modes": list(_ALLOWED_FP_MODES),
    })


@app.get("/api/virtual/models")
def api_virtual_models():
    return jsonify({
        "ok": True,
        "default": xvd.DEFAULT_MODEL_PRESET,
        "presets": xvd.list_model_presets(),
        "android_versions": xvd.list_android_versions(),
    })


@app.get("/api/logs")
def api_logs():
    return jsonify({"ok": True, "logs": list(_LOGS), "history": list(_HISTORY)})


# ---------------------------------------------------------------------------
# Routes: Pure-PC Virtual Device Cold-Start Activation
# ---------------------------------------------------------------------------

@app.post("/api/virtual/activate")
def api_virtual_activate():
    """Create a brand-new virtual device and run xy-ter-str handshake -> user/activate 200."""
    body = request.get_json(silent=True) or {}
    seed = (body.get("seed") or "").strip() or None
    model_preset = (body.get("model_preset") or "").strip() or None
    raw_android_version = body.get("android_version")
    try:
        android_version = xvd.resolve_android_version(raw_android_version)
    except ValueError as e:
        return jsonify({"ok": False, "error": f"非法 android_version：{e}"}), 400
    save_name = (body.get("save_session") or "").strip()
    raw_proxy = (body.get("proxy") or "").strip()
    env_mode = (body.get("env_mode") or "auto").strip()
    zone = xlogin.clean_zone(body.get("zone"), "") if body.get("zone") not in (None, "") else ""
    upload_profile = bool(body.get("upload_profile", True))
    timeout = min(max(float(body.get("timeout") or 30.0), 5.0), 90.0)
    # W9: optional GP 9570903 cold-start preset & overrides (100% backward compatible when omitted)
    gp_preset = xlogin.parse_tristate_bool(body.get("gp_preset")) is True
    _gp = dict(xclient.GP9570903_PRESET) if gp_preset else {}
    if gp_preset and env_mode in ("", "auto"):
        env_mode = "overseas"
    _hc_raw = body.get("host_cluster") if body.get("host_cluster") not in (None, "") else body.get("cluster")
    if _hc_raw is None or (isinstance(_hc_raw, str) and not _hc_raw.strip()):
        host_cluster = str(_gp.get("host_cluster") or "").strip().lower()
    elif not isinstance(_hc_raw, str) or _hc_raw.strip().lower() not in ("auto", "cn", "intl"):
        return jsonify({"ok": False, "error": f"非法 host_cluster {_hc_raw!r}（仅支持 auto / cn / intl）"}), 400
    else:
        _hc_norm = _hc_raw.strip().lower()
        host_cluster = "" if _hc_norm == "auto" else _hc_norm
    _bc_raw = body.get("build_code")
    if _bc_raw is None or (isinstance(_bc_raw, str) and not _bc_raw.strip()):
        build_code = str(_gp.get("build") or "")
    elif isinstance(_bc_raw, bool) or not isinstance(_bc_raw, (str, int)) or not str(_bc_raw).strip().isdigit():
        return jsonify({"ok": False, "error": f"非法 build_code {_bc_raw!r}（仅允许纯数字或空串）"}), 400
    else:
        build_code = str(_bc_raw).strip()
    _abi_raw = body.get("cpu_abi")
    cpu_abi = str(_abi_raw).strip() if (_abi_raw is not None and str(_abi_raw).strip()) else str(_gp.get("cpu_abi") or "")
    _ccs_raw = body.get("cold_ctry_source")
    if _ccs_raw is None or (isinstance(_ccs_raw, str) and not _ccs_raw.strip()):
        cold_ctry_source = str(_gp.get("cold_ctry_source") or "")
    elif not isinstance(_ccs_raw, str) or _ccs_raw.strip().lower() not in ("sg_ae", "cn", "us", "intl"):
        return jsonify({"ok": False, "error": f"非法 cold_ctry_source {_ccs_raw!r}"}), 400
    else:
        cold_ctry_source = _ccs_raw.strip().lower()
    include_s2_eff = xlogin.parse_tristate_bool(body.get("include_s2"))
    if include_s2_eff is None and gp_preset and body.get("include_s2") in (None, ""):
        include_s2_eff = bool(_gp.get("include_s2", False))
    omit_bp_eff = xlogin.parse_tristate_bool(body.get("omit_business_params"))
    if omit_bp_eff is None:
        omit_bp_eff = bool(_gp.get("omit_business_params", False)) if gp_preset else False
    _cp_raw = body.get("cookie_policy")
    if isinstance(_cp_raw, str) and _cp_raw.strip():
        cookie_policy_eff = _cp_raw.strip().lower()
    elif gp_preset:
        cookie_policy_eff = str(_gp.get("cookie_policy") or "none").strip().lower()
    else:
        cookie_policy_eff = "session"
    if cookie_policy_eff not in ("off", "none", "session", "persist"):
        cookie_policy_eff = "session"
    _imp_raw = body.get("impersonate")
    if isinstance(_imp_raw, str) and _imp_raw.strip():
        impersonate_eff = "" if _imp_raw.strip().lower() in ("none", "off", "false") else _imp_raw.strip()
    elif gp_preset and _curl_cffi_available():
        impersonate_eff = str(_gp.get("impersonate") or "chrome131_android")
    else:
        impersonate_eff = ""
    try:
        proxy_url = _resolve_proxy_input(body)
        fp_mode = _resolve_web_fingerprint_mode(
            body, None, default_mode=("diverse" if gp_preset else None)
        )
        t0 = time.perf_counter()
        rva_kwargs: dict[str, Any] = {
            "seed": seed,
            "model_preset": model_preset,
            "proxy": proxy_url or None,
            "timeout": timeout,
            "verbose": False,
            "upload_profile": upload_profile,
            "env_mode": env_mode,
            "zone": zone,
            "fingerprint_mode": fp_mode,
        }
        if android_version:
            rva_kwargs["android_version"] = android_version
        if (gp_preset or host_cluster or build_code or cpu_abi or cold_ctry_source
                or include_s2_eff is not None or omit_bp_eff or cookie_policy_eff != "session"
                or impersonate_eff):
            rva_kwargs.update({
                "cookie_policy": cookie_policy_eff,
                "host_cluster": host_cluster,
                "build_code": build_code,
                "cpu_abi": cpu_abi,
                "cold_ctry_source": cold_ctry_source,
                "include_s2": include_s2_eff,
                "omit_business_params": bool(omit_bp_eff),
                "impersonate": impersonate_eff,
            })
        report, guest_session = xva.run_virtual_activate(**rva_kwargs)
        total_ms = int((time.perf_counter() - t0) * 1000)
        steps_list = [{"label": s["label"], "http": s["http"]} for s in report.get("steps", [])]
        step_map = {s["label"]: s["http"] for s in report.get("steps", [])}
        env_profile = report.get("env_profile") or xclient.resolve_env_profile(
            env_mode=env_mode, zone=zone, proxy_url=proxy_url,
        )
        if not report.get("ok") or not guest_session:
            err = report.get("error") or "virtual activate failed"
            _log("virtual/activate", f"failed ({total_ms}ms)", err, ok=False)
            return jsonify({
                "ok": False,
                "error": err,
                "total_ms": total_ms,
                "env_profile": env_profile,
                "steps": step_map,
                "steps_list": steps_list,
                "report": report,
                "fingerprint_mode": fp_mode,
            }), 500

        mfields = _session_model_fields(guest_session if guest_session.get("model_preset") else report)
        for mk, mv in mfields.items():
            guest_session.setdefault(mk, mv)
        guest_session["fingerprint_mode"] = fp_mode
        is_ov = bool(env_profile.get("is_overseas"))
        prefix = "vguest_gp" if is_ov else "vguest"
        sname = save_name or f"{prefix}_{time.strftime('%H%M%S')}_{os.urandom(2).hex()}"
        saved_path = _save_session_record(
            sname,
            guest_session,
            {
                "nickname": "海外虚拟游客" if is_ov else "虚拟设备游客",
                "mode": "pure_virtual_guest",
                "profile": "pure_virtual",
                "proxy": proxy_url,
            },
        )
        safe_name = saved_path.stem
        px_tag = f" via {netu.mask_proxy_url(proxy_url)}" if proxy_url else ""
        env_tag = f" [海外GP:{env_profile.get('holder_ctry')}]" if is_ov else " [国内CN]"
        model_tag = f" [{mfields['device_label']}]"
        _log(
            "virtual/activate",
            f"新建虚拟设备 {safe_name}{env_tag}{model_tag}{px_tag} -> activate 200 ({total_ms}ms)",
            json.dumps({
                "device_id": report["device_id"], "gid": report.get("gid"),
                **mfields, "env_profile": env_profile, "steps": step_map,
                "fingerprint_mode": fp_mode,
                "dvf_gch_summary": report.get("dvf_gch_summary"),
                "tiny_counter_after": report.get("tiny_counter_after"),
            }, ensure_ascii=False),
            ok=True,
        )
        return jsonify({
            "ok": True,
            "saved_session": safe_name,
            "total_ms": total_ms,
            "device_id": report["device_id"],
            "gid": report.get("gid"),
            "seed": report["seed"],
            **mfields,
            "gp_preset": gp_preset,
            "effective_build_code": guest_session.get("build") or xclient.effective_build_code(env_profile),
            "effective_cpu_abi": guest_session.get("cpu_abi") or xclient.effective_cpu_abi(env_profile),
            "effective_cluster": guest_session.get("cluster") or "cn",
            "fingerprint_mode": fp_mode,
            "user_agent": report.get("user_agent") or xvd.get_model_profile(
                mfields["model_preset"],
                android_version=mfields.get("android_version_override") or None,
            )["user_agent"],
            "territory_acquired": bool(report.get("territory_str")),
            "env_profile": env_profile,
            "steps": step_map,
            "steps_list": steps_list,
            "session": {
                "sid": guest_session["sid"],
                "user_id": guest_session.get("user_id") or "",
                "device_id": guest_session["device_id"],
                "gid": guest_session.get("gid") or "",
                **mfields,
                "build": guest_session.get("build") or "",
                "cpu_abi": guest_session.get("cpu_abi") or "",
                "fingerprint_mode": fp_mode,
                "has_main_hmac": bool(guest_session.get("main_hmac")),
                "cluster": guest_session.get("cluster") or "cn",
            },
            "report": report,
        })
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("virtual/activate", "virtual activate exception", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


# ---------------------------------------------------------------------------
# Routes: Proxy Test & Password Login
# ---------------------------------------------------------------------------

@app.post("/api/proxy/test")
def api_proxy_test():
    """Test connectivity, exit IP, region/ISP, and latency for a proxy URL, saved proxy_id, or session."""
    body = request.get_json(silent=True) or {}
    raw_proxy = (body.get("proxy") or "").strip()
    proxy_id = (body.get("proxy_id") or "").strip()
    session_name = (body.get("session_name") or "").strip()
    timeout = min(float(body.get("timeout") or 12.0), 30.0)
    try:
        if not raw_proxy and proxy_id:
            raw_proxy = _resolve_proxy_id(proxy_id)
        if not raw_proxy and session_name:
            sess = _load_saved_session(session_name)
            if not sess:
                return jsonify({"ok": False, "error": f"session {session_name} not found"}), 404
            raw_proxy = str(sess.get("proxy") or "").strip()
        if raw_proxy:
            netu.normalize_proxy_url(raw_proxy)
        res = netu.test_proxy_connectivity(raw_proxy, timeout=timeout)
        _log(
            "proxy",
            f"test {res.get('proxy_masked')} -> {res.get('exit_ip') or res.get('error')} ({res.get('latency_ms')}ms)",
            f"{res.get('location', '')} {res.get('isp', '')}".strip(),
            ok=bool(res.get("ok")),
        )
        return jsonify(res)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("proxy", "proxy test error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


# ---------------------------------------------------------------------------
# Routes: Local Proxy Pool Management (/api/proxies*)
# ---------------------------------------------------------------------------

@app.get("/api/proxies")
def api_proxies_list():
    proxies = _list_saved_proxies()
    return jsonify({
        "ok": True,
        "proxies": proxies,
        "summary": _proxies_summary(proxies),
    })


@app.post("/api/proxies")
def api_proxies_create():
    """Add or upsert a proxy into dynamic/proxies.json (optionally testing connectivity)."""
    body = request.get_json(silent=True) or {}
    raw_proxy = str(body.get("proxy") or body.get("url") or "").strip()
    if not raw_proxy:
        return jsonify({"ok": False, "error": "代理地址不能为空"}), 400
    name = str(body.get("name") or "").strip()
    region_in = str(body.get("region") or "").strip()
    note = str(body.get("note") or "").strip()
    test_now = _body_bool(body, "test_now", False)
    timeout = min(max(float(body.get("timeout") or 12.0), 3.0), 30.0)
    try:
        norm = netu.normalize_proxy_url(raw_proxy)
        region = _infer_proxy_region(norm, region_in)
        eff_name = name or _default_proxy_name(norm, region)
        now = netu.now_iso()
        with _PROXIES_LOCK:
            items = _load_proxies_raw()
            existing = next((it for it in items if it.get("url") == norm), None)
            if existing is not None:
                if name:
                    existing["name"] = name
                if region:
                    existing["region"] = region
                if note or "note" in body:
                    existing["note"] = note
                existing["updated_at"] = now
                target = dict(existing)
                created = False
            else:
                target = {
                    "id": f"px_{uuid.uuid4().hex[:8]}",
                    "name": eff_name,
                    "url": norm,
                    "region": region,
                    "note": note,
                    "created_at": now,
                    "updated_at": now,
                    "last_test": None,
                }
                items.insert(0, target)
                created = True
            _save_proxies_raw(items)

        test_res = None
        if test_now:
            tested_item, test_res = _test_saved_proxy_record(target, timeout=timeout)
            with _PROXIES_LOCK:
                items = _load_proxies_raw()
                for idx, it in enumerate(items):
                    if it.get("id") == target["id"]:
                        items[idx] = tested_item
                        target = tested_item
                        break
                _save_proxies_raw(items)

        pub = _serialize_proxy_entry(target)
        _log(
            "proxy",
            f"{'新增' if created else '更新'}代理 {pub['name']} ({pub['proxy_masked']})"
            + (f" -> {'可用' if test_res and test_res.get('ok') else '异常'}" if test_now else ""),
            str((test_res or {}).get("exit_ip") or (test_res or {}).get("error") or ""),
            ok=(True if not test_now else bool(test_res and test_res.get("ok"))),
        )
        return jsonify({
            "ok": True,
            "created": created,
            "proxy": pub,
            "test": test_res,
        })
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("proxy", "create proxy error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.post("/api/proxies/import")
def api_proxies_import():
    """Batch import proxies from newline-separated text (supports `name | url [| region]`)."""
    body = request.get_json(silent=True) or {}
    raw_lines = body.get("lines")
    if isinstance(raw_lines, list):
        lines = [str(x) for x in raw_lines]
    else:
        lines = str(raw_lines or body.get("text") or "").splitlines()
    default_region = str(body.get("region") or "").strip()

    added = 0
    updated = 0
    skipped = 0
    errors: list[dict[str, Any]] = []
    now = netu.now_iso()

    with _PROXIES_LOCK:
        items = _load_proxies_raw()
        by_url = {str(it.get("url") or ""): it for it in items}
        for lineno, raw_line in enumerate(lines, 1):
            ln = raw_line.strip()
            if not ln or ln.startswith("#"):
                continue
            name_in = ""
            url_in = ln
            reg_in = default_region
            if "|" in ln:
                parts = [p.strip() for p in ln.split("|")]
                if len(parts) >= 2 and parts[1]:
                    name_in, url_in = parts[0], parts[1]
                    if len(parts) >= 3 and parts[2]:
                        reg_in = parts[2]
            elif "\t" in ln:
                parts = [p.strip() for p in ln.split("\t") if p.strip()]
                if len(parts) >= 2:
                    name_in, url_in = parts[0], parts[1]
                    if len(parts) >= 3:
                        reg_in = parts[2]
            try:
                norm = netu.normalize_proxy_url(url_in)
                if not norm:
                    skipped += 1
                    continue
            except ValueError as exc:
                errors.append({"line": lineno, "error": str(exc)})
                continue

            reg = _infer_proxy_region(norm, reg_in)
            ex = by_url.get(norm)
            if ex is not None:
                changed = False
                if name_in and ex.get("name") != name_in:
                    ex["name"] = name_in
                    changed = True
                if reg and not ex.get("region"):
                    ex["region"] = reg
                    changed = True
                if changed:
                    ex["updated_at"] = now
                    updated += 1
                else:
                    skipped += 1
            else:
                rec = {
                    "id": f"px_{uuid.uuid4().hex[:8]}",
                    "name": name_in or _default_proxy_name(norm, reg),
                    "url": norm,
                    "region": reg,
                    "note": "",
                    "created_at": now,
                    "updated_at": now,
                    "last_test": None,
                }
                items.insert(0, rec)
                by_url[norm] = rec
                added += 1
        _save_proxies_raw(items)

    proxies = _list_saved_proxies()
    _log(
        "proxy",
        f"批量导入代理：新增 {added}，更新 {updated}，跳过 {skipped}，失败 {len(errors)}",
        "" if not errors else json.dumps(errors[:5], ensure_ascii=False),
        ok=(added > 0 or updated > 0 or len(errors) == 0),
    )
    return jsonify({
        "ok": True,
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "errors": errors,
        "proxies": proxies,
        "summary": _proxies_summary(proxies),
    })


@app.put("/api/proxies/<proxy_id>")
def api_proxies_update(proxy_id: str):
    """Update a saved proxy's name/region/note and optionally replace its URL."""
    body = request.get_json(silent=True) or {}
    pid = (proxy_id or "").strip()
    try:
        with _PROXIES_LOCK:
            items = _load_proxies_raw()
            target = next((it for it in items if str(it.get("id") or "") == pid), None)
            if target is None:
                return jsonify({"ok": False, "error": f"代理 {pid} 不存在"}), 404
            raw_proxy = str(body.get("proxy") or body.get("url") or "").strip()
            if raw_proxy:
                norm = netu.normalize_proxy_url(raw_proxy)
                if norm != target.get("url"):
                    target["url"] = norm
                    target["last_test"] = None
            if "region" in body:
                target["region"] = _infer_proxy_region(str(target.get("url") or ""), str(body.get("region") or ""))
            if "name" in body:
                nm = str(body.get("name") or "").strip()
                target["name"] = nm or _default_proxy_name(str(target.get("url") or ""), str(target.get("region") or ""))
            if "note" in body:
                target["note"] = str(body.get("note") or "").strip()
            target["updated_at"] = netu.now_iso()
            _save_proxies_raw(items)
            saved = dict(target)
        pub = _serialize_proxy_entry(saved)
        _log("proxy", f"编辑代理 {pub['name']} ({pub['proxy_masked']})")
        return jsonify({"ok": True, "proxy": pub})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("proxy", f"update proxy {pid} error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.delete("/api/proxies/<proxy_id>")
def api_proxies_delete(proxy_id: str):
    pid = (proxy_id or "").strip()
    with _PROXIES_LOCK:
        items = _load_proxies_raw()
        target = next((it for it in items if str(it.get("id") or "") == pid), None)
        if target is None:
            return jsonify({"ok": False, "error": f"代理 {pid} 不存在"}), 404
        items = [it for it in items if str(it.get("id") or "") != pid]
        _save_proxies_raw(items)
    masked = netu.mask_proxy_url(str(target.get("url") or ""))
    _log("proxy", f"删除代理 {target.get('name')} ({masked})")
    return jsonify({"ok": True, "deleted": pid})


@app.post("/api/proxies/<proxy_id>/test")
def api_proxies_test_one(proxy_id: str):
    """Test a single saved proxy and persist its exit IP / latency result."""
    body = request.get_json(silent=True) or {}
    timeout = min(max(float(body.get("timeout") or 12.0), 3.0), 30.0)
    pid = (proxy_id or "").strip()
    with _PROXIES_LOCK:
        items = _load_proxies_raw()
        target = next((it for it in items if str(it.get("id") or "") == pid), None)
    if target is None:
        return jsonify({"ok": False, "error": f"代理 {pid} 不存在"}), 404
    try:
        updated, test_res = _test_saved_proxy_record(target, timeout=timeout)
        with _PROXIES_LOCK:
            cur_items = _load_proxies_raw()
            for idx, it in enumerate(cur_items):
                if str(it.get("id") or "") == pid:
                    cur_items[idx] = updated
                    break
            _save_proxies_raw(cur_items)
        pub = _serialize_proxy_entry(updated)
        _log(
            "proxy",
            f"测速 {pub['name']} ({pub['proxy_masked']}) -> {test_res.get('exit_ip') or test_res.get('error')} ({test_res.get('latency_ms')}ms)",
            f"{test_res.get('location', '')} {test_res.get('isp', '')}".strip(),
            ok=bool(test_res.get("ok")),
        )
        return jsonify({"ok": True, "proxy": pub, "test": test_res})
    except Exception as e:
        _log("proxy", f"test proxy {pid} error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.post("/api/proxies/test-all")
def api_proxies_test_all():
    """Concurrently probe all saved proxies (or a subset via ids) and persist results."""
    body = request.get_json(silent=True) or {}
    timeout = min(max(float(body.get("timeout") or 10.0), 3.0), 30.0)
    req_ids = body.get("ids")
    filter_ids = {str(x).strip() for x in req_ids} if isinstance(req_ids, list) and req_ids else None
    with _PROXIES_LOCK:
        items = _load_proxies_raw()
    targets = [it for it in items if filter_ids is None or str(it.get("id") or "") in filter_ids]
    if not targets:
        proxies = _list_saved_proxies()
        return jsonify({"ok": True, "tested": 0, "ok_count": 0, "failed_count": 0,
                        "proxies": proxies, "summary": _proxies_summary(proxies)})

    updated_by_id: dict[str, dict[str, Any]] = {}
    ok_cnt = 0
    fail_cnt = 0
    workers = min(6, max(1, len(targets)))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        fut_map = {ex.submit(_test_saved_proxy_record, it, timeout): str(it.get("id") or "") for it in targets}
        for fut in as_completed(fut_map):
            pid = fut_map[fut]
            try:
                upd, res = fut.result()
                updated_by_id[pid] = upd
                if res.get("ok"):
                    ok_cnt += 1
                else:
                    fail_cnt += 1
            except Exception as exc:
                fail_cnt += 1
                orig = next((x for x in targets if str(x.get("id") or "") == pid), None)
                if orig:
                    u = dict(orig)
                    u["last_test"] = {
                        "ok": False, "exit_ip": "", "location": "", "isp": "",
                        "latency_ms": None, "error": str(exc), "tested_at": netu.now_iso(),
                    }
                    updated_by_id[pid] = u

    with _PROXIES_LOCK:
        cur_items = _load_proxies_raw()
        for idx, it in enumerate(cur_items):
            pid = str(it.get("id") or "")
            if pid in updated_by_id:
                cur_items[idx] = updated_by_id[pid]
        _save_proxies_raw(cur_items)

    proxies = _list_saved_proxies()
    _log("proxy", f"批量测速完成：共 {len(targets)} 条（可用 {ok_cnt} / 异常 {fail_cnt}）", ok=(fail_cnt == 0))
    return jsonify({
        "ok": True,
        "tested": len(targets),
        "ok_count": ok_cnt,
        "failed_count": fail_cnt,
        "proxies": proxies,
        "summary": _proxies_summary(proxies),
    })


@app.post("/api/proxies/<proxy_id>/bind")
def api_proxies_bind_sessions(proxy_id: str):
    """Bind a saved proxy to one or more saved sessions."""
    body = request.get_json(silent=True) or {}
    pid = (proxy_id or "").strip()
    try:
        proxy_url = _resolve_proxy_id(pid)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 404

    names_raw = body.get("session_names")
    if isinstance(names_raw, list):
        names = [str(x).strip() for x in names_raw if str(x).strip()]
    else:
        one = str(body.get("session_name") or "").strip()
        names = [one] if one else []
    if not names:
        return jsonify({"ok": False, "error": "请至少选择一个会话"}), 400

    bound: list[str] = []
    missing: list[str] = []
    now = netu.now_iso()
    for nm in names:
        safe = netu.sanitize_name(nm)
        fp = SESSIONS_DIR / f"{safe}.json"
        if not fp.is_file():
            missing.append(nm)
            continue
        sess = json.loads(fp.read_text(encoding="utf-8"))
        sess["proxy"] = proxy_url
        sess["proxy_updated_at"] = now
        fp.write_text(json.dumps(sess, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        bound.append(safe)

    if not bound:
        return jsonify({"ok": False, "error": f"会话不存在: {', '.join(missing)}"}), 404
    masked = netu.mask_proxy_url(proxy_url)
    _log("proxy", f"绑定代理 {masked} -> 会话 {', '.join(bound)}")
    return jsonify({
        "ok": True,
        "proxy_id": pid,
        "proxy_masked": masked,
        "bound": bound,
        "missing": missing,
    })


@app.post("/api/login/password")
def api_login_password():
    body = request.get_json(silent=True) or {}
    phone = xlogin.clean_phone(body.get("phone"))
    password = body.get("password") or ""
    zone = xlogin.clean_zone(body.get("zone"), "86")
    env_mode = (body.get("env_mode") or "auto").strip()
    save_name = (body.get("save_session") or "").strip()
    raw_proxy = (body.get("proxy") or "").strip()
    if not phone or not password:
        return jsonify({"ok": False, "error": "手机号和密码不能为空"}), 400
    try:
        sign_mode = _validate_sign_mode(body.get("sign_mode") or "pure")
        proxy_url = _resolve_proxy_input(body)
        pre_env = xclient.resolve_env_profile(env_mode=env_mode, zone=zone, proxy_url=proxy_url)
        base_sess, base_sess_name, guest_mode, auto_picked = _resolve_login_session_opts(
            body, sign_mode=sign_mode, prefer_overseas=pre_env["is_overseas"], prefer_proxy=bool(proxy_url),
        )
        env_profile = xclient.resolve_env_profile(
            env_mode=env_mode, zone=zone, proxy_url=proxy_url, session=base_sess,
        )
        device_id = _resolve_device_id(base_sess)
        fp_mode = _resolve_web_fingerprint_mode(body, base_sess)
        gid = (base_sess or {}).get("gid") or xcli.DEFAULT_GID
        priv, pub_b64 = xlogin.generate_keypair()
        _pw_android_id, _pw_install_time = _device_form_identity(base_sess)
        extra_form: dict[str, str] = {
            "android_id": _pw_android_id, "android_version": _device_android_version(base_sess),
            "oaid": "noNeedOnCreate", "install_time": _pw_install_time,
            "after_register": "true", "source": "unknown", "ruleId": "1",
            "channel": "", "idfa": "", "idfv": "", "imei": "", "vaid": "",
        }
        form = xlogin.build_login_form(
            phone, password, zone=zone, device_id=device_id, gid=gid,
            client_pub_b64=pub_b64, extra=extra_form,
        )
        form_body = urllib.parse.urlencode(form)
        login_res = _execute_signed_call(
            method="POST",
            url=xlogin.BASE + xlogin.LOGIN_PATH,
            body=form_body,
            content_type="application/x-www-form-urlencoded",
            sign_mode=sign_mode,
            session_override=base_sess,
            session_name=base_sess_name,
            guest_mode=guest_mode,
            proxy_url=proxy_url,
            skip_tt=body.get("skip_tt"),
            tt_policy=body.get("tt_policy"),
            cookie_policy=(body.get("cookie_policy") or "session"),
            env_profile=env_profile,
            fingerprint_mode=fp_mode,
        )
        sess = _enrich_login_session(
            login_res.get("json"), priv, zone=zone, base_sess=base_sess,
            device_id=device_id, source=f"web_{sign_mode}_password_login",
            env_profile=env_profile,
        )
        sess["fingerprint_mode"] = fp_mode
        saved_as = None
        if sess.get("sid") or sess.get("ssk_b64") or sess.get("id_token"):
            sname = save_name or f"pwd_{phone[-4:]}_pure"
            eff_px = proxy_url or str((base_sess or {}).get("proxy") or "")
            _save_session_record(sname, sess, {
                "phone": phone[:3] + "****" + phone[-4:],
                "profile": "pure",
                "mode": f"password_{sign_mode}",
                "proxy": eff_px,
            })
            saved_as = netu.sanitize_name(sname)
        login_res["session"] = sess
        login_res["saved_session"] = saved_as
        login_res["bootstrap_session"] = base_sess_name or ""
        login_res["bootstrap_auto_picked"] = auto_picked
        login_res["env_profile"] = env_profile
        login_res["fingerprint_mode"] = fp_mode
        login_res["identity_check"] = _build_flow_identity_check(
            ["bootstrap", "password_login"], base_sess=base_sess,
            env_profile=env_profile, proxy_url=proxy_url,
            device_id=device_id, fingerprint_mode=fp_mode,
        )
        if saved_as:
            login_res["session_fields_check"] = _validate_session_fields(sess)
        login_res["bootstrap_warnings"] = _check_bootstrap_warnings(
            base_sess, base_sess_name, env_profile=env_profile, proxy_url=proxy_url,
        )
        px_tag = f" via {netu.mask_proxy_url(proxy_url)}" if proxy_url else ""
        _log("login/pwd", f"login/password ({sign_mode}){px_tag} -> HTTP {login_res['status']} sid={'YES' if sess.get('sid') else 'NO'}", login_res["raw_text"][:400], ok=bool(sess.get("sid")))
        return jsonify(login_res)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("login/pwd", "login/password error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


# ---------------------------------------------------------------------------
# Routes: Local Session Vault
# ---------------------------------------------------------------------------

@app.get("/api/sessions")
def api_sessions_list():
    return jsonify({"ok": True, "sessions": _list_saved_sessions()})


@app.get("/api/sessions/importable")
def api_sessions_importable():
    return jsonify({"ok": True, "files": _list_importable_tool_sessions()})


@app.post("/api/sessions/import")
def api_sessions_import():
    """Import a CLI session JSON from dynamic/tools/<file> or pasted JSON into dynamic/sessions/."""
    body = request.get_json(silent=True) or {}
    file_name = (body.get("file") or "").strip()
    raw_json = body.get("raw_json")
    save_name = (body.get("name") or "").strip()
    raw_proxy = (body.get("proxy") or "").strip()
    try:
        proxy_url = _resolve_proxy_input(body)
        if file_name:
            if "/" in file_name or "\\" in file_name or ".." in file_name:
                return jsonify({"ok": False, "error": "非法文件名"}), 400
            fp = TOOLS_DIR / file_name
            if not fp.is_file():
                return jsonify({"ok": False, "error": f"文件不存在: {file_name}"}), 404
            src_obj = json.loads(fp.read_text(encoding="utf-8"))
            default_name = fp.stem
        elif raw_json is not None:
            src_obj = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
            default_name = f"imported_{time.strftime('%H%M%S')}"
        else:
            return jsonify({"ok": False, "error": "请提供 dynamic/tools 文件名或会话 JSON"}), 400

        if not isinstance(src_obj, dict):
            return jsonify({"ok": False, "error": "会话内容必须是 JSON 对象"}), 400
        norm = xcli.normalize_session(src_obj)
        if not norm.get("sid"):
            return jsonify({"ok": False, "error": "会话缺少 sid/session 字段"}), 400
        sname = save_name or default_name
        eff_px = proxy_url or str(src_obj.get("proxy") or "")
        saved_p = _save_session_record(sname, norm, {
            "phone": src_obj.get("phone") or "",
            "red_id": src_obj.get("red_id") or "",
            "profile": src_obj.get("profile") or ("pure_virtual" if norm.get("device_seed") else "imported"),
            "mode": src_obj.get("mode") or ("imported_guest" if not norm.get("id_token") else "imported_cli"),
            "proxy": eff_px,
        })
        _log("session/import", f"imported {saved_p.stem} (cluster={norm.get('cluster')}, virtual={bool(norm.get('device_seed'))})")
        return jsonify({
            "ok": True,
            "name": saved_p.stem,
            "cluster": norm.get("cluster"),
            "is_guest": not bool(norm.get("id_token")),
            "is_virtual": bool(norm.get("device_seed")),
            "has_device_password": bool(norm.get("device_password")),
        })
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("session/import", "import error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.get("/api/sessions/<name>")
def api_sessions_get(name: str):
    sess = _load_saved_session(name)
    if not sess:
        return jsonify({"ok": False, "error": "session not found"}), 404
    safe_view = dict(sess)
    for _tk in ("tiny_k32", "tiny_key16", "tiny_iv16", "tiny_s64", "tiny_s_hex"):
        if safe_view.get(_tk):
            safe_view[_tk] = f"<redacted:len={len(str(safe_view[_tk]))}>"
    return jsonify({"ok": True, "session": safe_view, "proxy_masked": netu.mask_proxy_url(sess.get("proxy"))})


@app.post("/api/sessions/<name>/proxy")
def api_sessions_set_proxy(name: str):
    body = request.get_json(silent=True) or {}
    safe = netu.sanitize_name(name)
    fp = SESSIONS_DIR / f"{safe}.json"
    if not fp.is_file():
        return jsonify({"ok": False, "error": f"session {name} not found"}), 404
    raw_proxy = (body.get("proxy") or "").strip()
    try:
        norm = _resolve_proxy_input(body)
        sess = json.loads(fp.read_text(encoding="utf-8"))
        sess["proxy"] = norm
        sess["proxy_updated_at"] = netu.now_iso()
        fp.write_text(json.dumps(sess, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        masked = netu.mask_proxy_url(norm)
        _log("session/proxy", f"{safe} -> {masked or '直连(已解绑)'}")
        return jsonify({"ok": True, "name": safe, "has_proxy": bool(norm), "proxy_masked": masked})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("session/proxy", f"{safe} proxy update error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.post("/api/sessions/<name>/relogin")
def api_sessions_relogin(name: str):
    """Silent SID renewal via POST /api/sns/v4/user/login/device_password (rotates SID + device_password)."""
    body = request.get_json(silent=True) or {}
    safe = netu.sanitize_name(name)
    fp = SESSIONS_DIR / f"{safe}.json"
    if not fp.is_file():
        return jsonify({"ok": False, "error": f"session {name} not found"}), 404
    try:
        sess = json.loads(fp.read_text(encoding="utf-8"))
        fp_mode = _resolve_web_fingerprint_mode(body, sess)
        sess_fp_mode = _resolve_web_fingerprint_mode(None, sess)
        eff_proxy, proxy_src, proxy_masked = _resolve_effective_proxy(
            proxy_raw=str(body.get("proxy") or ""),
            proxy_mode=str(body.get("proxy_mode") or "auto"),
            session_override=sess,
            session_name=safe,
        )
        timeout = min(max(float(body.get("timeout") or 25.0), 5.0), 60.0)
        norm = xcli.normalize_session(sess)
        norm["fingerprint_mode"] = fp_mode
        sess_env_region = str(
            sess.get("env_region") or ("overseas" if _session_is_overseas(sess) else "cn")
        )
        relogin_identity = _verify_flow_identity([
            {
                "step": "bootstrap",
                "device_id": sess.get("device_id") or "",
                "gid": sess.get("gid") or "",
                "device_seed": sess.get("device_seed") or "",
                "model_preset": sess.get("model_preset") or "",
                "env_mode": sess_env_region,
                "proxy": str(sess.get("proxy") or ""),
                "fingerprint_mode": sess_fp_mode,
            },
            {
                "step": "relogin",
                "device_id": sess.get("device_id") or "",
                "gid": sess.get("gid") or "",
                "device_seed": sess.get("device_seed") or "",
                "model_preset": sess.get("model_preset") or "",
                "env_mode": sess_env_region,
                "proxy": eff_proxy or str(sess.get("proxy") or ""),
                "fingerprint_mode": fp_mode,
            },
        ])
        t0 = time.perf_counter()
        res = xcli._dp_relogin(norm, timeout=timeout, proxy=eff_proxy or None)
        total_ms = int((time.perf_counter() - t0) * 1000)
        if not res.get("ok") or not res.get("session"):
            msg = res.get("msg") or res.get("error") or f"HTTP {res.get('http')} code={res.get('code')}"
            fail_headers = res.get("headers") if isinstance(res.get("headers"), dict) else (
                res.get("response_headers") if isinstance(res.get("response_headers"), dict) else {}
            )
            fail_payload_json = res.get("json") if isinstance(res.get("json"), dict) else {
                "code": res.get("code"), "success": False, "msg": str(msg),
            }
            raw_code = fail_payload_json.get("code", res.get("code"))
            try:
                code_int = int(raw_code) if raw_code is not None else None
            except Exception:
                code_int = None
            fail_body: dict[str, Any] = {
                "ok": False,
                "name": safe,
                "error": str(msg),
                "http": res.get("http"),
                "code": res.get("code"),
                "decoy_406": res.get("decoy_406"),
                "total_ms": total_ms,
                "response_signals": _extract_response_signals(fail_headers),
                "fingerprint_mode": fp_mode,
                "identity_check": relogin_identity,
            }
            if code_int == -9143:
                fail_body["fallback_action"] = "password_login"
                fail_body["degraded_state"] = "RELOGIN_FALLBACK_PASSWORD"
                fail_body["suggestion"] = (
                    "device_password 静默续期被 -9143 拒绝（检测到换设备/设备指纹漂移）："
                    "请改用该手机号走密码登录重新签发会话，并核对 device_id / gid / device_seed 是否一致。"
                )
            _log("session/relogin", f"{safe} 续期失败 ({total_ms}ms)", str(msg), ok=False)
            return jsonify(fail_body), 400

        new_sess = dict(res["session"])
        for keep_k in ("phone", "red_id", "profile", "mode", "proxy", "fingerprint_mode") + xcli.ENV_SESSION_KEYS + xcli.MODEL_SESSION_KEYS:
            if sess.get(keep_k) and not new_sess.get(keep_k):
                new_sess[keep_k] = sess[keep_k]
        new_sess["fingerprint_mode"] = fp_mode
        new_sess.pop("xy_tt", None)
        new_sess.pop("xy_tt_expire", None)
        new_sess["relogged_at"] = netu.now_iso()

        target_name = netu.sanitize_name(body["save_as"]) if (body.get("save_as") or "").strip() else safe
        _save_session_record(target_name, new_sess, {}, preserve_proxy_if_unset=True)

        old_sid = str(sess.get("sid") or "")
        new_sid = str(new_sess.get("sid") or "")
        px_tag = f" via {proxy_masked}" if eff_proxy else ""
        _log(
            "session/relogin",
            f"{safe}{px_tag} -> 静默续期成功 ({total_ms}ms) -> {target_name}",
            f"sid {old_sid[:8]}… -> {new_sid[:8]}… (cluster={new_sess.get('cluster')})",
            ok=True,
        )
        ok_payload: dict[str, Any] = {
            "ok": True,
            "name": target_name,
            "old_sid_preview": (old_sid[:10] + "..." + old_sid[-4:]) if len(old_sid) > 16 else old_sid,
            "new_sid_preview": (new_sid[:10] + "..." + new_sid[-4:]) if len(new_sid) > 16 else new_sid,
            "user_id": new_sess.get("user_id") or "",
            "nickname": new_sess.get("nickname") or "",
            "cluster": new_sess.get("cluster") or "cn",
            "new_device_password": bool(new_sess.get("device_password")),
            "ssk_decrypted": bool(res.get("ssk_decrypted")),
            "proxy": {"active": bool(eff_proxy), "source": proxy_src, "masked": proxy_masked or "直连"},
            "total_ms": total_ms,
            "fingerprint_mode": fp_mode,
            "identity_check": relogin_identity,
        }
        ok_payload["response_signals"] = _extract_response_signals(
            res.get("headers") if isinstance(res.get("headers"), dict) else {}
        )
        return jsonify(ok_payload)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("session/relogin", f"{safe} relogin error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.post("/api/sessions/<name>/tt")
def api_sessions_tt(name: str):
    """Refresh POST /api/sc/tt for a saved session using PureTinySigner and persist xy_tt."""
    body = request.get_json(silent=True) or {}
    safe = netu.sanitize_name(name)
    fp = SESSIONS_DIR / f"{safe}.json"
    if not fp.is_file():
        return jsonify({"ok": False, "error": f"session {name} not found"}), 404
    try:
        sess = json.loads(fp.read_text(encoding="utf-8"))
        norm = xcli.normalize_session(sess)
        if not norm.get("sid"):
            return jsonify({"ok": False, "error": "会话缺少 sid"}), 400
        # Optional per-request device identity for /api/sc/tt: body.tt_device_id
        # wins; otherwise the session's persisted tt_identity is reused.
        tt_device_id = str(body.get("tt_device_id") or "").strip()
        ti = norm.get("tt_identity") if isinstance(norm.get("tt_identity"), dict) else None
        if tt_device_id:
            ti = dict(ti) if (ti and ti.get("device_id") == tt_device_id) else {}
            ti["device_id"] = tt_device_id
            if tt_device_id == xlogin.DEFAULT_DEVICE_ID and not ti.get("kdf"):
                ti["kdf"] = "captured"
        if ti and ti.get("device_id"):
            norm["tt_identity"] = ti
        else:
            ti = None
        eff_proxy, proxy_src, proxy_masked = _resolve_effective_proxy(
            proxy_raw=str(body.get("proxy") or ""),
            proxy_mode=str(body.get("proxy_mode") or "auto"),
            session_override=sess,
            session_name=safe,
        )
        fp_mode = _resolve_web_fingerprint_mode(body, sess)
        norm["fingerprint_mode"] = fp_mode
        force = bool(body.get("force", False))
        impersonate = str(body.get("impersonate") or "").strip()
        timeout = min(max(float(body.get("timeout") or 25.0), 5.0), 60.0)
        tiny, tiny_lock = _get_pure_adapter(
            device_id=norm["device_id"],
            gid=norm.get("gid"),
            seed=norm.get("device_seed"),
            device_now_ms=norm.get("device_now_ms"),
            logged_in=True,
            user_id=norm.get("profile_u") or norm.get("user_id") or None,
            model_preset=norm.get("model_preset"),
            env_region=norm.get("env_region"),
            channel=norm.get("channel"),
            holder_ctry=norm.get("holder_ctry"),
            uis=norm.get("uis"),
            fingerprint_mode=fp_mode,
            android_version=norm.get("android_version_override") or None,
        )
        t0 = time.perf_counter()
        res = _fetch_tt_pure_internal(
            sess_norm=norm,
            tiny=tiny,
            tiny_lock=tiny_lock,
            eff_proxy=eff_proxy,
            timeout=timeout,
            impersonate=impersonate,
            force=force,
            fingerprint_mode=fp_mode,
        )
        total_ms = int((time.perf_counter() - t0) * 1000)
        learned_ti = res.get("learned_tt_identity") or ti
        ti_used = res.get("tt_identity_used") or ti
        auto_retry = bool(res.get("auto_territory_retry"))
        if res.get("has_token"):
            persist_upd: dict[str, Any] = {
                "xy_tt": res["xy_tt"],
                "xy_tt_expire": res["xy_tt_expire"],
                "fingerprint_mode": fp_mode,
            }
            if learned_ti:
                persist_upd["tt_identity"] = learned_ti
            _persist_session_fields(safe, persist_upd)
            _log("session/tt", f"{safe} -> xy-tt OK (len={len(res['xy_tt'])}, {total_ms}ms)", res["url"], ok=True)
            return jsonify({
                "ok": True,
                "name": safe,
                "has_token": True,
                "empty_ts": False,
                "token_len": len(res["xy_tt"]),
                "expire_time": res["xy_tt_expire"],
                "expires_in_s": res["xy_tt_expire"] - int(time.time()),
                "fresh_8h": tt_is_fresh(res["xy_tt_expire"]),
                "proxy": {"active": bool(eff_proxy), "source": proxy_src, "masked": proxy_masked or "直连"},
                "tt_device_id": res.get("tt_device_id"),
                "tt_identity_used": ti_used,
                "auto_territory_retry": auto_retry,
                "total_ms": total_ms,
                "fingerprint_mode": fp_mode,
            })
        if res.get("empty_ts"):
            if learned_ti:
                _persist_session_fields(safe, {"tt_identity": learned_ti, "fingerprint_mode": fp_mode})
            _log("session/tt", f"{safe} -> HTTP 200 空 ts (x/y/t 包络, {total_ms}ms)", "CN 虚拟设备已知现象，业务调用可勾选跳过 xy-tt", ok=True)
            return jsonify({
                "ok": True,
                "name": safe,
                "has_token": False,
                "empty_ts": True,
                "hint": "服务端返回 code=0 但 data.ts={}（CN 虚拟设备已知现象），在接口调试勾选「跳过 xy-tt」即可正常请求业务接口。",
                "response": res.get("json"),
                "tt_device_id": res.get("tt_device_id"),
                "tt_identity_used": ti_used,
                "auto_territory_retry": auto_retry,
                "total_ms": total_ms,
                "fingerprint_mode": fp_mode,
            })
        pj = res.get("json") if isinstance(res.get("json"), dict) else {}
        err_msg = pj.get("msg") or f"HTTP {res.get('status')} code={pj.get('code')}"
        _log("session/tt", f"{safe} -> 刷新失败 ({total_ms}ms)", str(err_msg), ok=False)
        return jsonify({
            "ok": False,
            "name": safe,
            "status": res.get("status"),
            "decoy_406": res.get("decoy_406"),
            "xy_ter_str": res.get("xy_ter_str") or "",
            "tt_device_id": res.get("tt_device_id"),
            "tt_identity_used": ti_used,
            "auto_territory_retry": auto_retry,
            "error": str(err_msg),
            "response": pj,
            "total_ms": total_ms,
            "fingerprint_mode": fp_mode,
        }), 400
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("session/tt", f"{safe} tt error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.post("/api/sessions/<name>/check")
def api_sessions_check(name: str):
    """Verify a saved session (pure mode; guest sessions check homefeed, account sessions check user/me)."""
    body = request.get_json(silent=True) or {}
    safe = netu.sanitize_name(name)
    fp = SESSIONS_DIR / f"{safe}.json"
    if not fp.is_file():
        return jsonify({"ok": False, "error": f"session {name} not found"}), 404
    try:
        sess = json.loads(fp.read_text(encoding="utf-8"))
        sign_mode = _validate_sign_mode(body.get("sign_mode") or "pure")
        is_guest = not bool(sess.get("id_token"))
        norm = xcli.normalize_session(sess)
        cluster = norm.get("cluster") or "cn"
        hosts = xcli.CLUSTER_HOSTS.get(cluster, xcli.CLUSTER_HOSTS["cn"])
        if is_guest:
            check_url = hosts["rec"] + "/api/sns/v6/homefeed?num=5&start=0&oid=homefeed_recommend&source=explore"
        else:
            check_url = hosts["edith"] + "/api/sns/v3/user/me"

        live_r = _execute_signed_call(
            method="GET",
            url=check_url,
            body="",
            sign_mode=sign_mode,
            session_override=sess,
            session_name=safe,
            proxy_url=str(body.get("proxy") or ""),
            proxy_mode=str(body.get("proxy_mode") or "auto"),
            skip_tt=body.get("skip_tt", True),
            tt_policy=body.get("tt_policy"),
            cookie_policy=(body.get("cookie_policy") or "session"),
            auto_cluster_host=True,
        )
        status = live_r.get("status")
        decoy = bool(live_r.get("decoy_406"))
        lj = live_r.get("json") if isinstance(live_r.get("json"), dict) else {}
        code = lj.get("code")
        msg = lj.get("msg") or ""

        if is_guest:
            ldata = {}
            valid = (status == 200 and not decoy and code == 0 and lj.get("success") is True)
            valid_label = "游客有效"
        else:
            ldata = lj.get("data") if isinstance(lj.get("data"), dict) else {}
            valid = (status == 200 and not decoy and code == 0 and bool(ldata.get("userid") or ldata.get("nickname")))
            valid_label = "有效"

        if valid:
            state_str, label = "valid", valid_label
        elif decoy:
            state_str, label = "gateway_406", "406 拦截"
        elif status == 461:
            state_str, label = "verify_461", "461 需验证"
        elif status == 460 or code in (-100, -1):
            state_str, label = "expired", "已过期"
        else:
            state_str, label = "error", f"异常({status}/{code})"

        px_info = live_r.get("proxy") or {}
        check_info = {
            "valid": valid,
            "state": state_str,
            "label": label,
            "status": status,
            "code": code,
            "msg": msg,
            "sign_mode": sign_mode,
            "cluster": cluster,
            "host": urllib.parse.urlsplit(check_url).netloc,
            "nickname": ldata.get("nickname") or sess.get("nickname") or "",
            "red_id": ldata.get("red_id") or sess.get("red_id") or "",
            "userid": ldata.get("userid") or sess.get("user_id") or "",
            "proxy_masked": px_info.get("masked") or "直连",
            "checked_at": netu.now_iso(),
        }
        sess["last_check"] = check_info
        for _k in ("cluster", "data_ctry", "holder_ctry", "active_ctry"):
            if norm.get(_k) is not None:
                sess[_k] = norm[_k]
        if ldata.get("nickname"):
            sess["nickname"] = ldata["nickname"]
        if ldata.get("red_id"):
            sess["red_id"] = ldata["red_id"]
        if ldata.get("userid"):
            sess["user_id"] = ldata["userid"]
        fp.write_text(json.dumps(sess, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        px_tag = f" via {px_info.get('masked')}" if px_info.get("active") else ""
        _log("session/check", f"{safe} ({sign_mode}){px_tag} -> {label} (HTTP {status}, code={code})", msg or check_info["nickname"], ok=valid)
        return jsonify({"ok": True, "name": safe, "check": check_info, "proxy": px_info, "total_ms": live_r.get("total_ms")})
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("session/check", f"{safe} check error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


@app.delete("/api/sessions/<name>")
def api_sessions_delete(name: str):
    p = SESSIONS_DIR / f"{netu.sanitize_name(name)}.json"
    if p.is_file():
        p.unlink()
    return jsonify({"ok": True, "sessions": _list_saved_sessions()})


# ---------------------------------------------------------------------------
# Wave 2 尾项 · W1-B §5.3 / §6.8：POST /api/session/preload（默认 dry_run 预览）
# ---------------------------------------------------------------------------


def _preload_noop_transport():
    """Transport stub used when the real pooled transport cannot be built."""

    class _NoopPreloadTransport:
        def request(self, *args, **kwargs):
            raise RuntimeError("preload transport unavailable")

        def stats(self):
            return {
                "backend": "none",
                "requests": 0,
                "connections_reused": 0,
                "session_reused": False,
            }

    return _NoopPreloadTransport()


def _preload_cluster_for_session(sess: dict[str, Any] | None, explicit: Any = None) -> str:
    """Resolve the preload cluster: explicit > session.cluster > ctry hints > "cn"."""
    c = str(explicit or "").strip().lower()
    if c in ("cn", "intl"):
        return c
    if isinstance(sess, dict):
        sc = str(sess.get("cluster") or "").strip().lower()
        if sc in ("cn", "intl"):
            return sc
        dc = str(sess.get("data_ctry") or "").strip().upper()
        hc = str(sess.get("holder_ctry") or "").strip().upper()
        if (dc and dc != "CN") or (hc and hc != "CN"):
            return "intl"
        if _session_is_overseas(sess):
            return "intl"
    return "cn"


def _preload_endpoints(raw: Any) -> list[str]:
    """Normalize the endpoints list (list/tuple or newline/comma string)."""
    if raw is None:
        return list(_DEFAULT_PRELOAD_ENDPOINTS)
    items: list[str] = []
    if isinstance(raw, (list, tuple, set)):
        for ep in raw:
            s = str(ep or "").strip()
            if s:
                items.append(s)
    elif isinstance(raw, str):
        for ep in re.split(r"[\r\n,]+", raw):
            s = ep.strip()
            if s:
                items.append(s)
    return items or list(_DEFAULT_PRELOAD_ENDPOINTS)


def _build_preload_sign_fn(
    sess: dict[str, Any] | None,
    *,
    cluster: str,
    fp_mode: str,
) -> Any:
    """Build a pure-protocol ``sign_fn(method, url) -> headers``, or None.

    ``preload_config_hooks`` turns None into ``{"skipped": True, "reason": "no_signer"}``
    without touching the transport, so no session ⇒ no network egress.
    """
    if not isinstance(sess, dict) or not sess:
        return None
    try:
        sess_norm = xcli.normalize_session(sess)
    except Exception:
        sess_norm = dict(sess)
    if not isinstance(sess_norm, dict):
        return None
    device_id = str(sess_norm.get("device_id") or xlogin.DEFAULT_DEVICE_ID)
    gid = str(sess_norm.get("gid") or xcli.DEFAULT_GID)
    data_ctry = str(sess_norm.get("data_ctry") or ("CN" if cluster == "cn" else ""))
    holder_ctry = str(sess_norm.get("holder_ctry") or "CN")
    active_raw = sess_norm.get("active_ctry")
    active_ctry = str(active_raw if active_raw is not None else ("CN" if cluster == "cn" else ""))
    sid = str(sess_norm.get("sid") or "")
    id_token = str(sess_norm.get("id_token") or "")
    user_id = str(sess_norm.get("user_id") or "")
    k64 = sess_norm.get("k64")
    main_hmac = sess_norm.get("main_hmac") or sess_norm.get("territory_hmac")
    try:
        tiny, tiny_lock = _get_pure_adapter(
            device_id=device_id,
            gid=gid,
            seed=sess_norm.get("device_seed"),
            device_now_ms=sess_norm.get("device_now_ms"),
            logged_in=bool(sid),
            user_id=user_id or None,
            model_preset=sess_norm.get("model_preset"),
            env_region=sess_norm.get("env_region") or ("overseas" if cluster == "intl" else None),
            channel=sess_norm.get("channel"),
            holder_ctry=holder_ctry,
            uis=sess_norm.get("uis"),
            fingerprint_mode=fp_mode,
            android_version=sess_norm.get("android_version_override") or None,
        )
    except Exception:
        return None

    def sign_fn(method: str, url: str) -> dict[str, str]:
        path = urllib.parse.urlsplit(str(url)).path or "/"
        with tiny_lock:
            return xclient.build_signed_headers(
                tiny,
                str(method or "GET").upper(),
                str(url),
                b"",
                device_id=device_id,
                sid=sid,
                id_token=id_token,
                xy_scene="fs=0&point=0",
                xy_tt=None,
                x_trace_page_current=_infer_page_current(path),
                data_ctry=data_ctry,
                holder_ctry=holder_ctry,
                active_ctry=active_ctry,
                k64=k64,
                main_hmac=main_hmac,
                did=sess_norm.get("did"),
                fingerprint_mode=fp_mode,
            )

    return sign_fn


def _sanitize_preload_results(results: Any) -> list[dict[str, Any]]:
    """Trim ``preload_config_hooks`` output to redacted, JSON-safe fields."""
    out: list[dict[str, Any]] = []
    if not isinstance(results, (list, tuple)):
        return out
    for item in results:
        if not isinstance(item, dict):
            continue
        rec: dict[str, Any] = {
            "endpoint": str(item.get("endpoint") or ""),
            "url": str(item.get("url") or ""),
            "skipped": bool(item.get("skipped")),
        }
        if item.get("reason") is not None:
            rec["reason"] = str(item.get("reason"))
        if item.get("status") is not None:
            try:
                rec["status"] = int(item.get("status"))
            except Exception:
                rec["status"] = None
        ms = item.get("ms", item.get("elapsed_ms"))
        if ms is not None:
            try:
                rec["ms"] = int(ms)
            except Exception:
                pass
        raw_hdrs = item.get("response_headers")
        if isinstance(raw_hdrs, dict):
            try:
                rec["response_headers"] = netu.redact_response_headers(raw_hdrs)
            except Exception:
                rec["response_headers"] = {}
        else:
            red_hdrs = item.get("redacted_headers")
            if isinstance(red_hdrs, dict):
                # Already produced by netu.redact_response_headers inside XhsTransport.
                rec["response_headers"] = red_hdrs
        if item.get("error"):
            try:
                rec["error"] = netu.strip_cookie_literals(str(item.get("error")))[:400]
            except Exception:
                rec["error"] = str(item.get("error"))[:400]
        out.append(rec)
    return out


@app.post("/api/session/preload")
def api_session_preload():
    """Optional startup config preload (W1-B §5.3 / §6.8).

    Defaults to ``enabled=False, dry_run=True``; only an explicit
    ``enabled=true`` + ``dry_run=false`` + a valid session signer may send.
    Response fields are redacted (no cookie values / proxy credentials / tokens).
    """
    body = request.get_json(silent=True) or {}
    session_name = str(body.get("session_name") or "").strip() or None
    sess = _load_saved_session(session_name) if session_name else None
    cluster = _preload_cluster_for_session(sess, body.get("cluster"))
    host_key = str(body.get("host_key") or "edith").strip().lower() or "edith"
    endpoints = _preload_endpoints(body.get("endpoints"))
    enabled = _body_bool(body, "enabled", False)
    dry_run = _body_bool(body, "dry_run", True)
    try:
        timeout = float(body.get("timeout") if body.get("timeout") not in (None, "") else 8.0)
    except Exception:
        timeout = 8.0
    if timeout <= 0:
        timeout = 8.0
    timeout = min(timeout, 60.0)
    cookie_policy = str(body.get("cookie_policy") or "session").strip().lower()
    if cookie_policy not in _COOKIE_POLICY_ORDER:
        cookie_policy = "session"
    raw_proxy = str(body.get("proxy") or (sess or {}).get("proxy") or "").strip()
    proxy_url = ""
    if raw_proxy:
        try:
            proxy_url = netu.normalize_proxy_url(raw_proxy)
        except Exception:
            proxy_url = ""
    impersonate = str(body.get("impersonate") or (sess or {}).get("impersonate") or "").strip()
    fp_mode = xvd.resolve_fingerprint_mode((sess or {}).get("fingerprint_mode"))

    try:
        import xhs_transport as xtransport
    except Exception as e:
        _log("session/preload", "xhs_transport import failed", type(e).__name__, ok=False)
        return jsonify({"ok": False, "error": f"xhs_transport 不可用: {type(e).__name__}"}), 500

    plan = xtransport.PreloadPlan(
        endpoints=list(endpoints),
        host_key=host_key,
        cluster=cluster,
        timeout=timeout,
        enabled=bool(enabled),
        dry_run=bool(dry_run),
    )
    transport_warnings: list[str] = []
    try:
        transport = _get_pooled_transport(
            backend=("curl_cffi" if impersonate else "requests"),
            impersonate=impersonate,
            proxy_url=proxy_url,
            cookie_policy=cookie_policy,
            timeout=timeout,
        )
    except Exception as e:
        transport = _preload_noop_transport()
        transport_warnings.append(f"transport_unavailable: {type(e).__name__}")

    sign_fn = _build_preload_sign_fn(sess, cluster=cluster, fp_mode=fp_mode)
    try:
        raw_results = xtransport.preload_config_hooks(transport, plan, sign_fn=sign_fn)
    except Exception as e:
        _log("session/preload", "preload failed", type(e).__name__, ok=False)
        return jsonify({
            "ok": False,
            "error": f"preload 执行失败: {type(e).__name__}",
            "enabled": enabled,
            "dry_run": dry_run,
        }), 500
    results = _sanitize_preload_results(raw_results)

    transport_stats: dict[str, Any] = {}
    try:
        transport_stats = transport.stats() or {}
    except Exception:
        transport_stats = {}
    if transport_warnings:
        transport_stats = dict(transport_stats)
        transport_stats["warnings"] = list(transport_warnings)

    _log(
        "session/preload",
        f"preload enabled={enabled} dry_run={dry_run} cluster={cluster} host_key={host_key} "
        f"endpoints={len(endpoints)} signer={'yes' if sign_fn is not None else 'no'} "
        f"sent={sum(1 for r in results if not r.get('skipped'))}",
        json.dumps(
            {
                "results": [
                    {
                        "endpoint": r.get("endpoint"),
                        "skipped": r.get("skipped"),
                        "reason": r.get("reason"),
                        "status": r.get("status"),
                    }
                    for r in results
                ]
            },
            ensure_ascii=False,
        ),
        ok=True,
    )
    return jsonify({
        "ok": True,
        "enabled": bool(enabled),
        "dry_run": bool(dry_run),
        "cluster": cluster,
        "host_key": host_key,
        "endpoints": list(endpoints),
        "results": results,
        "transport_stats": transport_stats,
        "session_name": session_name or "",
        "timeout": timeout,
        "cookie_policy": cookie_policy,
        "proxy_masked": netu.mask_proxy_url(proxy_url) if proxy_url else "",
        "signer": "pure" if sign_fn is not None else None,
        "warnings": transport_warnings,
    })


# ---------------------------------------------------------------------------
# Routes: App API Playground & APK Endpoint Catalog
# ---------------------------------------------------------------------------

@app.get("/api/xhs/presets")
def api_xhs_presets():
    return jsonify({"ok": True, "presets": BUILTIN_PRESETS})


@app.get("/api/xhs/catalog")
def api_xhs_catalog():
    q = (request.args.get("q") or "").strip().lower()
    cat = (request.args.get("category") or "").strip()
    limit = min(int(request.args.get("limit") or 50), 200)
    has_schema = (request.args.get("has_schema") or "").strip().lower() in ("1", "true", "yes", "on")
    has_map = (request.args.get("has_map") or "").strip().lower() in ("1", "true", "yes", "on")
    map_source = (request.args.get("map_source") or "").strip().lower()
    catalog = _load_api_catalog()
    matched = []
    matched_total = 0
    for item in catalog:
        if cat and item["category"] != cat:
            continue
        if q and q not in item["path"].lower() and q not in item["func"].lower() and q not in item["class"].lower():
            continue
        if has_schema and not (item.get("has_dto_schema") or item.get("map_keys")):
            continue
        if has_map and not item.get("map_keys"):
            continue
        if map_source:
            sources = item.get("map_provenance_sources") or []
            if map_source == "deep_static":
                if "deep_static_wave8b" not in sources:
                    continue
            elif map_source == "dynamic_mitm":
                if "dynamic_mitm_wave7c" not in sources:
                    continue
            elif map_source == "static_dex":
                if "static_dex_wave5c" not in sources:
                    continue
            elif map_source == "unresolved":
                if item.get("map_resolved_stage") != "unresolved":
                    continue
        matched_total += 1
        if len(matched) < limit:
            matched.append(item)
    return jsonify({
        "ok": True,
        "total_catalog": len(catalog),
        "matched_total": matched_total,
        "filters": {
            "q": q,
            "category": cat,
            "has_schema": has_schema,
            "has_map": has_map,
            "map_source": map_source,
            "limit": limit,
        },
        "items": matched,
    })


@app.get("/api/xhs/schema")
def api_xhs_schema():
    """On-demand DTO / Map schema lookup for one APK Retrofit endpoint (or a DTO class)."""
    method = (request.args.get("method") or "").strip().upper()
    raw_path = (request.args.get("path") or "").strip()
    dto_class = (request.args.get("dto") or "").strip()
    try:
        max_fields = max(1, min(int(request.args.get("max_fields") or 400), 2000))
    except Exception:
        max_fields = 400

    index = _load_api_dto_index()
    if not index.get("available"):
        return jsonify({
            "ok": False,
            "error": "api_dto_schemas.jsonl 不存在或不可读",
            "index": {"path": index.get("path"), "error": index.get("error")},
        }), 404

    if dto_class:
        rec = None
        tried: list[str] = []
        for cand in _dto_class_candidates(dto_class):
            tried.append(cand)
            rec = _load_dto_record(index, cand)
            if rec:
                break
        if not rec:
            return jsonify({"ok": False, "error": f"未找到 DTO 类：{dto_class}", "tried": tried}), 404
        usage = (index.get("dto_usage") or {}).get(rec.get("class") or "") or {}
        usage_items = list(usage.keys())
        return jsonify({
            "ok": True,
            "kind": "dto",
            "query": {"dto": dto_class},
            "dto": _dto_fields_payload(rec, max_fields=max_fields),
            "used_by": {
                "endpoint_count": len({(m, p) for (_role, m, p) in usage_items}),
                "as_request": sum(1 for (role, _m, _p) in usage_items if role == "request"),
                "as_response": sum(1 for (role, _m, _p) in usage_items if role == "response"),
                "sample": [
                    {"role": role, "method": m, "path": p}
                    for (role, m, p) in usage_items[:20]
                ],
            },
        })

    if not raw_path:
        return jsonify({"ok": False, "error": "需要 method+path 或 dto 参数"}), 400
    path = _norm_api_path(raw_path)
    recs: list[dict[str, Any]] = []
    if method:
        recs = list((index.get("endpoints") or {}).get((method, path)) or [])
    if not recs:
        recs = list((index.get("endpoints_by_path") or {}).get(path) or [])
    if not recs:
        return jsonify({"ok": False, "error": f"未找到端点 schema：{method or '*'} {path}"}), 404

    prim = _pick_best_endpoint_record(recs) or recs[0]
    request_payloads: list[dict[str, Any]] = []
    for rd in prim.get("request_dtos") or []:
        cls = rd.get("dto_class")
        drec = _load_dto_record(index, cls) if cls else None
        request_payloads.append({
            "binding_kind": rd.get("binding_kind"),
            "param_index": rd.get("param_index"),
            "declared_type": rd.get("declared_type"),
            "declared_type_name": rd.get("declared_type_name"),
            "generic_type": rd.get("generic_type"),
            "wrapper_chain": rd.get("wrapper_chain") or [],
            "dto_class": cls,
            "dto_kind": rd.get("dto_kind"),
            "fields_count": rd.get("fields_count"),
            "dto": _dto_fields_payload(drec, max_fields=max_fields) if drec else None,
        })
    resp_meta = prim.get("response") or {}
    resp_cls = resp_meta.get("dto_class")
    resp_rec = _load_dto_record(index, resp_cls) if resp_cls else None
    response_payload = {
        "dto_class": resp_cls,
        "dto_kind": resp_meta.get("dto_kind"),
        "declared_return_type_name": resp_meta.get("declared_return_type_name"),
        "generic_return_type": resp_meta.get("generic_return_type"),
        "data_type_name": resp_meta.get("data_type_name"),
        "wrapper_chain": resp_meta.get("wrapper_chain") or [],
        "envelope_chain": resp_meta.get("envelope_chain") or [],
        "fields_count": resp_meta.get("fields_count"),
        "dto": _dto_fields_payload(resp_rec, max_fields=max_fields) if resp_rec else None,
    }
    map_out, map_keys = _map_params_payload(prim.get("map_params"))
    payload: dict[str, Any] = {
        "ok": True,
        "kind": "endpoint",
        "query": {"method": method or None, "path": path},
        "matched_endpoints": len(recs),
        "endpoint": {
            "endpoint_id": prim.get("endpoint_id"),
            "dex_member": prim.get("dex_member"),
            "class": prim.get("class"),
            "method": prim.get("method"),
            "http_method": (prim.get("http_method") or "GET").upper(),
            "path": _norm_api_path(prim.get("path")),
            "category": prim.get("category"),
            "generic_signature": prim.get("generic_signature"),
            "parameter_count": prim.get("parameter_count"),
            "parameter_kinds": prim.get("parameter_kinds") or [],
            "coverage": prim.get("coverage") or {},
        },
        "request_dtos": request_payloads,
        "response": response_payload,
        "request_dto_classes": [p["dto_class"] for p in request_payloads if p.get("dto_class")],
        "response_dto_class": resp_cls,
        "map_keys": map_keys,
        "map_params": map_out,
    }
    merged_entry = _map_merged_lookup(method or (prim.get("http_method") or ""), path)
    if merged_entry is not None:
        payload["map_merged"] = _map_merged_payload(merged_entry)
    return jsonify(payload)


@app.get("/api/xhs/schema/summary")
def api_xhs_schema_summary():
    summary = _load_dto_schema_summary()
    core = _dto_schema_core(summary)
    if not summary or not core:
        return jsonify({"ok": False, "error": "api_dto_schemas.summary.json 不存在或不可读"}), 404
    return jsonify({
        "ok": True,
        "dto_schema_summary": core,
        "summary": summary,
        "map_merged_wave8b": _map_merged_summary_payload(),
    })


@app.post("/api/xhs/call")
def api_xhs_call():
    body = request.get_json(silent=True) or {}
    method = (body.get("method") or "GET").upper()
    url = (body.get("url") or "").strip()
    if not url:
        return jsonify({"ok": False, "error": "URL 不能为空"}), 400
    if url.startswith("/"):
        url = xlogin.BASE + url
    req_body = str(body.get("body") or "")
    content_type = str(body.get("content_type") or "application/json; charset=utf-8")
    dry_run = _body_bool(body, "dry_run", False)
    skip_tt = _body_bool(body, "skip_tt", False)
    skip_tt_arg = xlogin.parse_tristate_bool(body.get("skip_tt"))
    tt_policy_arg = _resolve_route_tt_policy(body)
    cookie_policy_arg = (body.get("cookie_policy") or "session")
    auth_paths_rewrite_arg = _body_bool(body, "auth_paths_rewrite", True)
    auto_cluster_host = _body_bool(body, "auto_cluster_host", True)
    impersonate = str(body.get("impersonate") or "").strip()
    custom_headers = body.get("headers") if isinstance(body.get("headers"), dict) else {}
    session_name = (body.get("session_name") or "").strip() or None
    sess_ov = _load_saved_session(session_name) if session_name else None
    guest_mode = _body_bool(body, "guest_mode", False) or (session_name == "__guest__")
    if session_name == "__guest__":
        session_name = None
        sess_ov = None
    proxy_mode = (body.get("proxy_mode") or "auto").strip()
    proxy_url = (body.get("proxy") or "").strip()
    proxy_id = (body.get("proxy_id") or "").strip()
    use_cache = _body_bool(body, "use_cache", False)
    force_refresh = _body_bool(body, "force_refresh", False)
    save_cache = _body_bool(body, "save_cache", True)

    try:
        if proxy_mode == "saved":
            if not proxy_id:
                return jsonify({"ok": False, "error": "请先选择代理库中的代理"}), 400
            proxy_url = _resolve_proxy_id(proxy_id)
            proxy_mode = "custom"
        elif not proxy_url and proxy_id:
            proxy_url = _resolve_proxy_id(proxy_id)
        sign_mode = _validate_sign_mode(body.get("sign_mode") or "pure")
        fp_mode = _resolve_web_fingerprint_mode(body, sess_ov)
        sess_cluster = str((sess_ov or {}).get("cluster") or "cn").strip().lower() or "cn"
        cacheable_ep = (not dry_run) and xcache.is_cacheable_endpoint(method, url)
        cache_key = ""
        entity_type = ""
        entity_id = ""
        if cacheable_ep:
            cache_key, entity_type, entity_id = xcache.build_canonical_key(
                method, url, req_body, cluster=sess_cluster
            )
            if use_cache and not force_refresh:
                t_c0 = time.perf_counter()
                cached = _get_cache_db().get(cache_key, increment_hit=True)
                if cached is not None:
                    elapsed_ms = max(1, int((time.perf_counter() - t_c0) * 1000))
                    c_res = {
                        "ok": True,
                        "dry_run": False,
                        "status": cached["status"],
                        "decoy_406": False,
                        "url": cached["url"] or url,
                        "method": cached["method"] or method,
                        "total_ms": elapsed_ms,
                        "sign_ms": 0,
                        "size_bytes": cached["size_bytes"],
                        "json": cached["json"],
                        "raw_text": cached["raw_text"],
                        "request_headers": cached["request_headers"],
                        "response_headers": cached["response_headers"],
                        "oracle": {"engine": "sqlite_cache", "cluster": cached["cluster"]},
                        "proxy": {"active": False, "masked": "本地缓存"},
                        "cache": {
                            "hit": True,
                            "saved": True,
                            "cache_key": cached["cache_key"],
                            "entity_type": cached["entity_type"],
                            "entity_id": cached["entity_id"],
                            "title": cached["title"],
                            "fetched_at": cached["fetched_at"],
                            "updated_at": cached["updated_at"],
                            "age_seconds": cached["age_seconds"],
                            "hit_count": cached["hit_count"],
                        },
                    }
                    _log(
                        "api",
                        f"[CACHE HIT] {method} {urllib.parse.urlsplit(url).path} ({entity_type}:{entity_id}) -> 200 ({elapsed_ms}ms)",
                        f"cache_key={cache_key} hit_count={cached['hit_count']}",
                        ok=True,
                    )
                    return jsonify(c_res)

        res = _execute_signed_call(
            method=method,
            url=url,
            body=req_body,
            content_type=content_type,
            custom_headers=custom_headers,
            sign_mode=sign_mode,
            session_override=sess_ov,
            session_name=session_name,
            guest_mode=guest_mode,
            proxy_url=proxy_url,
            proxy_mode=proxy_mode,
            skip_tt=skip_tt_arg,
            tt_policy=tt_policy_arg,
            cookie_policy=cookie_policy_arg,
            auth_paths_rewrite=auth_paths_rewrite_arg,
            auto_cluster_host=auto_cluster_host,
            impersonate=impersonate,
            dry_run=dry_run,
            timeout=float(body.get("timeout") or 25.0),
            fingerprint_mode=fp_mode,
        )
        px_info = res.get("proxy") or {}
        eff_url = res.get("url") or url
        if cacheable_ep and save_cache and xcache.is_cacheable_response(res):
            try:
                eff_cluster = str((res.get("oracle") or {}).get("cluster") or sess_cluster or "cn")
                c_key, c_type, c_id = xcache.build_canonical_key(
                    method, eff_url, req_body, cluster=eff_cluster
                )
                saved_meta = _get_cache_db().put(
                    cache_key=c_key,
                    entity_type=c_type,
                    entity_id=c_id,
                    method=method,
                    url=eff_url,
                    cluster=eff_cluster,
                    session_name=session_name or "",
                    status=int(res.get("status") or 200),
                    resp_json=res["json"],
                    request_headers=res.get("request_headers"),
                    response_headers=res.get("response_headers"),
                )
                res["cache"] = {
                    "hit": False,
                    "refreshed": bool(force_refresh),
                    **saved_meta,
                }
            except Exception as exc:
                res["cache"] = {"hit": False, "saved": False, "error": str(exc)}
        _HISTORY.appendleft({
            "id": uuid.uuid4().hex[:8],
            "ts": netu.now_iso(),
            "method": method,
            "url": eff_url,
            "body": req_body[:500],
            "content_type": content_type,
            "sign_mode": sign_mode,
            "session_name": session_name or "",
            "proxy_mode": proxy_mode,
            "proxy_masked": px_info.get("masked") or "直连",
            "skip_tt": skip_tt,
            "impersonate": impersonate,
            "dry_run": dry_run,
            "status": res.get("status"),
            "decoy_406": res.get("decoy_406"),
            "total_ms": res.get("total_ms"),
            "profile": "pure",
            "fingerprint_mode": fp_mode,
        })
        px_tag = f" [{px_info.get('masked')}]" if px_info.get("active") else ""
        _log(
            "api",
            f"{'DRY ' if dry_run else ''}[{sign_mode}] {method} {urllib.parse.urlsplit(eff_url).path}{px_tag} -> {res.get('status', 'OK')} ({res.get('total_ms')}ms)",
            (res.get("raw_text") or "")[:300],
            ok=(dry_run or (res.get("status") == 200 and not res.get("decoy_406"))),
        )
        return jsonify(res)
    except ValueError as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    except Exception as e:
        _log("api", f"{method} {url} error", str(e), ok=False)
        return jsonify({"ok": False, "error": str(e)}), 500


# ---------------------------------------------------------------------------
# Wave 9B-1 · IM LongLink pure-offline codec API (scripts/xhs_im_longlink.py)
# Zero network, zero ADB / Frida / Unicorn: frame unpack/pack, Options protobuf,
# AES-CBC + GZIP + SignalFrame decode, heartbeat pack, defaultserver_key.pub parse.
# ---------------------------------------------------------------------------


def _get_im_longlink():
    """Lazily import scripts/xhs_im_longlink.py (graceful degrade when missing)."""
    global _IM_LONGLINK_MOD, _IM_LONGLINK_ERROR, _IM_LONGLINK_LOADED
    if _IM_LONGLINK_LOADED:
        return _IM_LONGLINK_MOD
    with _IM_LONGLINK_LOCK:
        if not _IM_LONGLINK_LOADED:
            try:
                import xhs_im_longlink as _im
                _IM_LONGLINK_MOD = _im
                _IM_LONGLINK_ERROR = None
            except Exception as exc:
                _IM_LONGLINK_MOD = None
                _IM_LONGLINK_ERROR = f"{type(exc).__name__}: {exc}"
            _IM_LONGLINK_LOADED = True
    return _IM_LONGLINK_MOD


def _im_unavailable():
    return jsonify({
        "ok": False,
        "error": "xhs_im_longlink.py 不存在或不可导入",
        "detail": _IM_LONGLINK_ERROR,
    }), 503


def _im_parse_hex(value: Any, label: str) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if not isinstance(value, str):
        raise ValueError(f"{label} 必须是十六进制字符串")
    cleaned = re.sub(r"[\s:_\-]", "", value.strip())
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned:
        raise ValueError(f"{label} 不能为空")
    if len(cleaned) % 2 != 0:
        raise ValueError(f"{label} 十六进制长度必须为偶数（当前 {len(cleaned)} 位）")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} 不是合法十六进制：{exc}") from exc


def _im_key_iv_from_body(body: dict[str, Any]) -> tuple[bytes | None, bytes | None]:
    key_hex = body.get("aes_key_hex")
    iv_hex = body.get("aes_iv_hex")

    def _has(v: Any) -> bool:
        return v is not None and not (isinstance(v, str) and not v.strip())

    has_key = _has(key_hex)
    has_iv = _has(iv_hex)
    if has_key != has_iv:
        raise ValueError("aes_key_hex 与 aes_iv_hex 必须同时提供")
    if not has_key:
        return None, None
    key = _im_parse_hex(key_hex, "aes_key_hex")
    iv = _im_parse_hex(iv_hex, "aes_iv_hex")
    if len(key) not in (16, 24, 32):
        raise ValueError(f"aes_key_hex 必须为 16/24/32 字节，当前 {len(key)} 字节")
    if len(iv) != 16:
        raise ValueError(f"aes_iv_hex 必须为 16 字节，当前 {len(iv)} 字节")
    return key, iv


def _im_json_safe(value: Any) -> Any:
    """Convert decoded protobuf values (bytes / MessageDict / list) into JSON-safe data."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(k): _im_json_safe(v) for k, v in value.items() if k != "unknown_fields"}
    if isinstance(value, (list, tuple)):
        return [_im_json_safe(v) for v in value]
    return value


def _im_decode_message_payload(im: Any, msg_name: str, data: bytes) -> dict[str, Any]:
    dec = im.decode_message(msg_name, data)
    unknown = [rf.to_dict() for rf in (dec.get("unknown_fields") or [])]
    decoded = {str(k): _im_json_safe(v) for k, v in dec.items() if k != "unknown_fields"}
    return {
        "msg": msg_name,
        "decoded": decoded,
        "unknown_fields": _im_json_safe(unknown),
        "raw_fields": [rf.to_dict() for rf in im.decode_raw_fields(data)],
    }


def _im_field_kind_map(im: Any, msg_name: str) -> dict[str, str]:
    desc = im.describe_message(msg_name)
    kinds: dict[str, str] = {}
    for f in desc.get("fields") or []:
        kind = str(f.get("kind") or "")
        for k in (str(f.get("name") or ""), str(f.get("number")), f"field_{f.get('number')}"):
            if k and k != "None":
                kinds[k] = kind
    return kinds


def _im_prepare_fields(im: Any, msg_name: str, fields: Any) -> dict[Any, Any]:
    if fields is None or fields == "":
        return {}
    if not isinstance(fields, dict):
        raise ValueError("fields 必须是 JSON 对象")
    kinds = _im_field_kind_map(im, msg_name)
    out: dict[Any, Any] = {}
    for raw_k, raw_v in fields.items():
        k: Any = raw_k
        if isinstance(k, str) and k.strip().isdigit():
            k = int(k.strip())
        kind = kinds.get(str(raw_k))
        v = raw_v
        if kind in ("bytes", "message"):
            if isinstance(v, dict) and "hex" in v:
                v = _im_parse_hex(v.get("hex"), f"{msg_name}.{raw_k}")
            elif isinstance(v, str):
                s = v[4:] if v.lower().startswith("hex:") else v
                v = _im_parse_hex(s, f"{msg_name}.{raw_k}")
            elif isinstance(v, list):
                v = bytes(v)
            elif isinstance(v, (bytes, bytearray)):
                v = bytes(v)
            else:
                raise ValueError(f"{msg_name}.{raw_k} 需要 hex 字符串或 {{\"hex\": \"...\"}}")
        elif kind in ("int", "int64", "uint32"):
            if isinstance(v, str) and v.strip():
                try:
                    v = int(v.strip(), 0)
                except ValueError as exc:
                    raise ValueError(f"{msg_name}.{raw_k} 需要整数：{exc}") from exc
        elif kind == "map":
            if not isinstance(v, dict):
                raise ValueError(f"{msg_name}.{raw_k} 需要字符串字典")
            v = {str(a): str(b) for a, b in v.items()}
        out[k] = v
    return out


@app.get("/api/im/schema")
def api_im_schema():
    """IM LongLink 25-message protobuf schema + 10B frame header + ECDH/AES spec (offline)."""
    im = _get_im_longlink()
    if im is None:
        return _im_unavailable()
    try:
        schema = im.load_schema_json()
    except Exception:
        schema = None
    messages: list[dict[str, Any]] = []
    total_fields = 0
    total_named = 0
    for name in im.MESSAGE_NAMES:
        try:
            desc = im.describe_message(name)
        except Exception:
            continue
        fields = desc.get("fields") or []
        total_fields += len(fields)
        named = sum(1 for f in fields if not str(f.get("name") or "").startswith("field_"))
        total_named += named
        messages.append({
            "name": name,
            "full_name": desc.get("full_name"),
            "class_name": desc.get("class_name"),
            "field_count": len(fields),
            "named_field_count": named,
            "serialize_fn": desc.get("serialize_fn"),
            "parse_fn": desc.get("parse_fn"),
            "fields": [
                {
                    "number": f.get("number"),
                    "name": f.get("name"),
                    "kind": f.get("kind"),
                    "wire_type": f.get("wire_type"),
                    "confidence": f.get("confidence"),
                }
                for f in fields
            ],
        })
    frame_header = (schema or {}).get("frame_header") or {}
    java_crypto = (schema or {}).get("java_crypto") or {}
    ecdh = java_crypto.get("ecdh") or {}
    cipher = java_crypto.get("cipher") or {}
    return jsonify({
        "ok": True,
        "schema_version": (schema or {}).get("schema_version") or im.SCHEMA_VERSION,
        "generated_at": (schema or {}).get("generated_at"),
        "source_so_sha256": (schema or {}).get("source_so_sha256"),
        "schema_path": str(im.SCHEMA_PATH),
        "schema_available": schema is not None,
        "message_count": len(messages),
        "message_names": [m["name"] for m in messages],
        "message_class_count": len(getattr(im, "MESSAGE_CLASS_NAMES", ()) or ()),
        "map_entry_class_count": len(getattr(im, "MAP_ENTRY_NAMES", ()) or ()),
        "total_fields": total_fields,
        "total_named_fields": total_named,
        "messages": messages,
        "frame_layout": {
            "prefix_len": im.FRAME_PREFIX_LEN,
            "max_ext_len": im.MAX_EXT_LEN,
            "max_body_len": im.MAX_BODY_LEN,
            "header_version_prefix": im.HEADER_VERSION_PREFIX,
            "header_magic_mask": im.HEADER_MAGIC_MASK,
            "directions": {"server_to_client": im.DIR_SERVER_TO_CLIENT, "client_to_server": im.DIR_CLIENT_TO_SERVER},
            "frame_types": {
                "heartbeat": im.FRAME_TYPE_HEARTBEAT,
                "data": im.FRAME_TYPE_DATA,
                "signal": im.FRAME_TYPE_SIGNAL,
                "sync": im.FRAME_TYPE_SYNC,
            },
            "heartbeat_task_id": im.HEARTBEAT_TASK_ID,
            "layout": (
                "b0 = 0x60 | direction (bit0: 0=S->C 0x60, 1=C->S 0x61); b1 = frame_type; "
                "ext_len 12-bit = (b2 << 4) | (b3 >> 4); "
                "body_len 20-bit = ((b3 & 0x0F) << 16) | be16@4; "
                "u32_field = taskid be32@6 (0xFFFFFFFF = heartbeat sentinel); "
                "total_len = 10 + ext_len + body_len"
            ),
        },
        "frame_header": frame_header,
        "ecdh": {
            "curve": ecdh.get("curve"),
            "public_key_serialization": ecdh.get("public_key_serialization"),
            "shared_secret": ecdh.get("shared_secret"),
        },
        "aes": {
            "transform": "AES/CBC/PKCS5Padding (PKCS#7 pad, 16-byte block, IV passed separately, no MAC/tag)",
            "session_key_len": im.SESSION_KEY_LEN,
            "session_iv_len": im.SESSION_IV_LEN,
            "gzip_wbits": im.GZIP_WBITS,
            "session_keyiv_schemes": list(im.SESSION_KEYIV_SCHEMES),
            "onEncrypt": (cipher.get("onEncrypt") or {}).get("transformation"),
            "onDecrypt": (cipher.get("onDecrypt") or {}).get("transformation"),
            "rules": cipher.get("rules"),
        },
        "unicorn_loaded": "unicorn" in sys.modules,
        "frida_loaded": "frida" in sys.modules,
    })


@app.post("/api/im/decode")
def api_im_decode():
    """Decode one longlink frame: header semantics, Options, AES-CBC + GZIP + SignalFrame protobuf."""
    im = _get_im_longlink()
    if im is None:
        return _im_unavailable()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "请求体必须是 JSON 对象"}), 400
    raw_hex = body.get("hex")
    if raw_hex is None or (isinstance(raw_hex, str) and not raw_hex.strip()):
        return jsonify({"ok": False, "error": "hex 不能为空（需要完整 longlink 帧十六进制）"}), 400
    try:
        data = _im_parse_hex(raw_hex, "hex")
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    try:
        key, iv = _im_key_iv_from_body(body)
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    msg_name = body.get("msg")
    msg_name = str(msg_name).strip() if isinstance(msg_name, str) else ""
    if msg_name and msg_name not in getattr(im, "MESSAGE_NAMES", ()):
        return jsonify({"ok": False, "error": f"未知的 protobuf 消息名：{msg_name}"}), 400
    try:
        frame, rest = im.unpack_frame(data)
        header = frame.header
        header_sem = header.semantic_dict()
    except Exception as exc:
        return jsonify({"ok": False, "error": f"帧解包失败：{exc}"}), 400

    out: dict[str, Any] = {
        "ok": True,
        "input_len": len(data),
        "total_len": header.total_len,
        "trailing_bytes": len(rest),
        "header": header_sem,
        "ext_len": frame.ext_len,
        "ext_hex": frame.ext.hex(),
        "body_len": frame.body_len,
        "body_hex": frame.body.hex(),
        "body_present": bool(frame.body),
        "options": None,
        "options_error": None,
        "encrypted_body": None,
        "body_decrypted": False,
        "compressed": None,
        "body_decoded": False,
        "plaintext_len": 0,
        "plaintext_hex": "",
        "protobuf": None,
        "body_note": None,
    }
    if frame.ext:
        try:
            dec = im.decode_message("Options", frame.ext)
            opts = {str(k): _im_json_safe(v) for k, v in dec.items() if k != "unknown_fields"}
            opts["unknown_fields"] = [rf.to_dict() for rf in (dec.get("unknown_fields") or [])]
            out["options"] = opts
        except Exception as exc:
            out["options_error"] = f"{type(exc).__name__}: {exc}"
    opts = out.get("options") or {}
    is_compress_opt = opts.get("is_compress")
    is_encrypt_opt = opts.get("is_encrypt")
    if not frame.body:
        out["body_note"] = "空 body（心跳 / 空帧）"
        return jsonify(out)

    plain: bytes
    if key is not None and iv is not None:
        try:
            plain = im.aes_cbc_decrypt(frame.body, key, iv)
        except Exception as exc:
            return jsonify({"ok": False, "error": f"AES-CBC 解密失败：{exc}"}), 400
        out["body_decrypted"] = True
        out["encrypted_body"] = True
    elif is_encrypt_opt in (1, True):
        out["encrypted_body"] = True
        out["body_note"] = "body 已加密（Options.is_encrypt=1），需提供 aes_key_hex + aes_iv_hex 才能解码"
        return jsonify(out)
    else:
        plain = frame.body
        out["encrypted_body"] = False if opts else None

    if plain[:2] == b"\x1f\x8b":
        try:
            plain = im.decompress_gzip(plain)
            out["compressed"] = "gzip"
        except Exception as exc:
            return jsonify({"ok": False, "error": f"GZIP 解压失败：{exc}"}), 400
    elif is_compress_opt in (1, True):
        try:
            plain = im.decompress_gzip(plain)
            out["compressed"] = "gzip"
        except Exception:
            try:
                plain = im.decompress_payload(plain)
                out["compressed"] = "zlib"
            except Exception as exc:
                return jsonify({"ok": False, "error": f"解压失败（Options.is_compress=1）：{exc}"}), 400
    else:
        out["compressed"] = False
    out["plaintext_len"] = len(plain)
    out["plaintext_hex"] = plain.hex()

    if not msg_name:
        ft = header_sem.get("frame_type")
        msg_name = {
            im.FRAME_TYPE_SIGNAL: "SignalFrame",
            im.FRAME_TYPE_DATA: "DataFrame",
            im.FRAME_TYPE_SYNC: "SyncFrame",
        }.get(ft, "SignalFrame")
    if msg_name not in getattr(im, "MESSAGE_NAMES", ()):
        return jsonify({"ok": False, "error": f"未知的 protobuf 消息名：{msg_name}"}), 400
    try:
        out["protobuf"] = _im_decode_message_payload(im, msg_name, plain)
        out["body_decoded"] = True
    except Exception as exc:
        return jsonify({
            "ok": False,
            "error": f"Protobuf（{msg_name}）解析失败：{exc}",
            "header": header_sem,
            "options": out.get("options"),
        }), 400
    return jsonify(out)


@app.post("/api/im/encode")
def api_im_encode():
    """Pack a heartbeat frame or a custom SignalFrame/Options frame (offline)."""
    im = _get_im_longlink()
    if im is None:
        return _im_unavailable()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "请求体必须是 JSON 对象"}), 400
    kind = str(body.get("kind") or "heartbeat").strip().lower()
    c2s = bool(body.get("client_to_server", True))

    if kind in ("heartbeat", "ping", "pong"):
        if kind == "ping":
            c2s = True
        elif kind == "pong":
            c2s = False
        try:
            frame_bytes = im.pack_heartbeat(client_to_server=c2s)
            header_sem = im.FrameHeader.unpack(frame_bytes).semantic_dict()
        except Exception as exc:
            return jsonify({"ok": False, "error": f"心跳帧打包失败：{exc}"}), 400
        return jsonify({
            "ok": True,
            "kind": "heartbeat",
            "client_to_server": c2s,
            "frame_hex": frame_bytes.hex(),
            "total_len": len(frame_bytes),
            "header": header_sem,
            "ext_hex": "",
            "body_hex": "",
            "body_plain_hex": "",
            "encrypted": False,
            "compressed": False,
        })

    msg_name = str(body.get("msg") or "").strip()
    if not msg_name and kind == "signal":
        msg_name = "SignalFrame"
    if not msg_name and kind == "options":
        msg_name = "Options"
    try:
        body_hex = body.get("body_hex")
        if isinstance(body_hex, str) and body_hex.strip():
            body_plain = _im_parse_hex(body_hex, "body_hex")
        else:
            if not msg_name:
                raise ValueError("custom 帧需要 msg（如 SignalFrame / Options）或 body_hex")
            if msg_name not in getattr(im, "MESSAGE_NAMES", ()):
                raise ValueError(f"未知的 protobuf 消息名：{msg_name}")
            fields = _im_prepare_fields(im, msg_name, body.get("fields"))
            body_plain = im.encode_message(msg_name, fields)
        compress = bool(body.get("compress", False))
        body_wire = body_plain
        compressed = False
        if compress:
            level = int(body.get("compress_level") or 6)
            body_wire = im.compress_gzip(body_wire, level=level)
            compressed = True
        key, iv = _im_key_iv_from_body(body)
        encrypted = False
        if key is not None and iv is not None:
            body_wire = im.aes_cbc_encrypt(body_wire, key, iv)
            encrypted = True
        ext_hex = body.get("ext_hex")
        ext_bytes: bytes = b""
        if isinstance(ext_hex, str) and ext_hex.strip():
            ext_bytes = _im_parse_hex(ext_hex, "ext_hex")
        else:
            ext_fields = body.get("ext_fields")
            ext_msg = body.get("ext_msg") or ("Options" if ext_fields is not None else "")
            if ext_msg and ext_fields is not None:
                if ext_msg not in getattr(im, "MESSAGE_NAMES", ()):
                    raise ValueError(f"未知的 ext protobuf 消息名：{ext_msg}")
                ext_bytes = im.encode_message(ext_msg, _im_prepare_fields(im, ext_msg, ext_fields))
        b0 = body.get("b0")
        b1 = body.get("b1")
        frame_type = body.get("frame_type")
        task_id = body.get("task_id")
        if b0 is not None or b1 is not None:
            b0_v = int(b0) if b0 is not None else (im.HEADER_VERSION_PREFIX | (1 if c2s else 0))
            b1_v = int(b1) if b1 is not None else im.FRAME_TYPE_SIGNAL
            u32 = int(task_id) if task_id is not None else 0
            frame_bytes = im.pack_frame(body_wire, ext_bytes, b0=b0_v, b1=b1_v, u32_field=u32)
        else:
            ft = int(frame_type) if frame_type is not None else im.FRAME_TYPE_SIGNAL
            tid = int(task_id) if task_id is not None else 0
            frame_bytes = im.pack_typed_frame(
                body_wire, ext_bytes, client_to_server=c2s, frame_type=ft, task_id=tid)
        header_sem = im.FrameHeader.unpack(frame_bytes).semantic_dict()
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "error": f"{type(exc).__name__}: {exc}"}), 400
    return jsonify({
        "ok": True,
        "kind": kind,
        "client_to_server": c2s,
        "msg": msg_name or None,
        "frame_hex": frame_bytes.hex(),
        "total_len": len(frame_bytes),
        "header": header_sem,
        "ext_hex": ext_bytes.hex(),
        "body_hex": body_wire.hex(),
        "body_plain_hex": body_plain.hex(),
        "encrypted": encrypted,
        "compressed": compressed,
    })


@app.post("/api/im/parse-keypub")
def api_im_parse_keypub():
    """Parse defaultserver_key.pub (3 lines: 66-char compressed pubkey / timestamp / TTL ms)."""
    im = _get_im_longlink()
    if im is None:
        return _im_unavailable()
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"ok": False, "error": "请求体必须是 JSON 对象"}), 400
    text = body.get("text")
    if isinstance(text, list):
        text = "\n".join(str(x) for x in text)
    if not isinstance(text, str) or not text.strip():
        return jsonify({"ok": False, "error": "text 不能为空（需要 3 行 defaultserver_key.pub 文本）"}), 400
    try:
        info = im.parse_server_key_pub(text)
    except (TypeError, ValueError) as exc:
        return jsonify({"ok": False, "error": f"server_key.pub 解析失败：{exc}"}), 400
    out: dict[str, Any] = {"ok": True}
    out.update(info)
    return jsonify(out)


# ---------------------------------------------------------------------------
# Routes: SSRF-safe XHS CDN media proxy (for browser-incompatible rvif/heif,
# expired signed URLs with fileid fallback, or session-proxied overseas media)
# ---------------------------------------------------------------------------
_MEDIA_ALLOWED_DOMAINS = (
    "xhscdn.com",
    "xiaohongshu.com",
    "rednotecdn.com",
    "rnote.com",
)
_MEDIA_FMT_RE = re.compile(r"/format/(?:heif|heic|rvif|avif)(?=[/|&?]|$)", re.IGNORECASE)
_MEDIA_FILEID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{2,220}$")
_MEDIA_MAX_BYTES = 25 * 1024 * 1024  # 25 MB cap for buffered non-range proxy / ranged images
_MEDIA_VIDEO_MAX_BYTES = 100 * 1024 * 1024  # 100 MB streaming cap for video/*
_MEDIA_ALLOWED_PORTS = (None, 80, 443)


def _is_allowed_media_url(raw_url: str) -> tuple[bool, str]:
    """Allow only http(s) URLs on standard ports targeting known Xiaohongshu CDN domains."""
    u = str(raw_url or "").strip()
    if not u or len(u) > 4096:
        return False, "URL 为空或过长"
    try:
        parts = urllib.parse.urlsplit(u)
    except Exception:
        return False, "URL 格式非法"
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return False, "仅允许 http/https 媒体 URL"
    if parts.username or parts.password:
        return False, "禁止 URL 内嵌认证信息"
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "缺少主机名"
    try:
        port = parts.port
    except Exception:
        return False, "URL 端口非法"
    if port not in _MEDIA_ALLOWED_PORTS:
        return False, f"仅允许 80/443 标准端口，已拒绝：{host}:{port}"
    if any(host == d or host.endswith("." + d) for d in _MEDIA_ALLOWED_DOMAINS):
        return True, ""
    return False, f"仅允许代理小红书官方媒体域名，已拒绝：{host}"


def _validate_media_host_public(host: str, port: int | None, scheme: str) -> None:
    """Resolve host via DNS and reject if ANY resolved address is non-public (SSRF guard)."""
    import socket  # local import

    eff_port = port or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, eff_port, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise ValueError(f"媒体域名解析失败，已拒绝：{host} ({type(exc).__name__})")
    if not infos:
        raise ValueError(f"媒体域名解析无结果，已拒绝：{host}")
    for info in infos:
        try:
            addr = info[4][0]
            ip = ipaddress.ip_address(str(addr).split("%", 1)[0])
        except Exception:
            raise ValueError(f"媒体域名解析结果非法，已拒绝：{host}")
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        ):
            raise ValueError(f"媒体域名解析到非公网地址，已拒绝：{host} -> {ip}")


def _validate_media_url_full(raw_url: str) -> None:
    """URL allowlist + port whitelist + DNS private-IP guard (raises ValueError)."""
    ok, err = _is_allowed_media_url(raw_url)
    if not ok:
        raise ValueError(err)
    parts = urllib.parse.urlsplit(str(raw_url or "").strip())
    host = (parts.hostname or "").strip().lower().rstrip(".")
    _validate_media_host_public(host, parts.port, parts.scheme.lower())


def _rewrite_media_url_format(url: str, fmt: str = "webp") -> str:
    target_fmt = "jpg" if str(fmt or "").strip().lower() in ("jpg", "jpeg") else "webp"
    return _MEDIA_FMT_RE.sub(f"/format/{target_fmt}", str(url or ""))


def _fetch_media_allowlisted(
    url: str,
    *,
    proxies: dict[str, str] | None = None,
    req_range: str = "",
    timeout: float = 15.0,
):
    """Fetch media URL with manual redirect validation against the host allowlist."""
    import requests  # local import

    cur = url
    hdrs: dict[str, str] = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "image/webp,image/apng,image/*,video/*,*/*;q=0.8",
    }
    if req_range:
        hdrs["Range"] = req_range
    for _ in range(4):
        _validate_media_url_full(cur)
        resp = requests.get(
            cur,
            headers=hdrs,
            proxies=proxies or None,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location") or ""
            resp.close()
            if not loc:
                raise ValueError("上游重定向缺少 Location")
            cur = urllib.parse.urljoin(cur, loc)
            continue
        return resp
    raise ValueError("媒体重定向次数过多")


@app.get("/api/media/proxy")
def api_media_proxy():
    """SSRF-hardened proxy for Xiaohongshu CDN images/videos (rewrites rvif/heif -> webp/jpg)."""
    raw_url = (request.args.get("url") or "").strip()
    fileid = (request.args.get("fileid") or "").strip().lstrip("/")
    fmt = (request.args.get("format") or "webp").strip().lower()
    if fmt == "jpeg":
        fmt = "jpg"
    if fmt not in ("webp", "jpg", "raw"):
        fmt = "webp"
    session_name = (request.args.get("session_name") or "").strip() or None
    proxy_mode = (request.args.get("proxy_mode") or "auto").strip()
    proxy_raw = (request.args.get("proxy") or "").strip()

    candidates: list[str] = []
    if raw_url:
        ok, err = _is_allowed_media_url(raw_url)
        if not ok:
            return jsonify({"ok": False, "error": err}), 400
        if fmt == "raw":
            candidates.append(raw_url)
        else:
            rewritten = _rewrite_media_url_format(raw_url, fmt)
            candidates.append(rewritten)
            if fmt != "jpg" and _MEDIA_FMT_RE.search(raw_url):
                candidates.append(_rewrite_media_url_format(raw_url, "jpg"))
    if fileid and ".." not in fileid and _MEDIA_FILEID_RE.match(fileid):
        tfmt = "jpg" if fmt == "jpg" else "webp"
        candidates.append(f"https://sns-img-qc.xhscdn.com/{fileid}?imageView2/2/w/960/format/{tfmt}")
        candidates.append(f"https://ci.xiaohongshu.com/{fileid}?imageView2/2/w/960/format/jpg")

    # Order-preserving de-duplication: never request the same upstream URL twice.
    _seen_cands: set[str] = set()
    _deduped: list[str] = []
    for _c in candidates:
        if _c not in _seen_cands:
            _seen_cands.add(_c)
            _deduped.append(_c)
    candidates = _deduped

    if not candidates:
        return jsonify({"ok": False, "error": "缺少有效的 url 或 fileid 参数"}), 400

    proxies_dict: dict[str, str] | None = None
    try:
        sess_ov = _load_saved_session(session_name) if session_name else None
        eff_proxy, _src, _masked = _resolve_effective_proxy(
            proxy_raw=proxy_raw,
            proxy_mode=proxy_mode,
            session_override=sess_ov,
            session_name=session_name,
        )
        if eff_proxy:
            proxies_dict = {"http": eff_proxy, "https": eff_proxy}
    except Exception:
        proxies_dict = None

    req_range = (request.headers.get("Range") or "").strip()
    last_status = 502
    last_err = "媒体加载失败"
    for cand in candidates:
        resp = None
        try:
            resp = _fetch_media_allowlisted(cand, proxies=proxies_dict, req_range=req_range)
            ct = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if resp.status_code in (200, 206) and (
                ct.startswith("image/")
                or ct.startswith("video/")
                or ct == "application/octet-stream"
            ):
                out_headers = {
                    "Cache-Control": "private, max-age=300",
                    "X-Content-Type-Options": "nosniff",
                }
                for hk in ("Content-Range", "Accept-Ranges", "Content-Length"):
                    hv = resp.headers.get(hk)
                    if hv:
                        out_headers[hk] = hv
                if ct.startswith("video/") or bool(req_range):
                    # Stream video / ranged media. Video has its own higher cap;
                    # ranged non-video responses stay bound by the 25MB limit.
                    if "Accept-Ranges" not in out_headers:
                        out_headers["Accept-Ranges"] = "bytes"
                    stream_cap = _MEDIA_VIDEO_MAX_BYTES if ct.startswith("video/") else _MEDIA_MAX_BYTES
                    cap_mb = max(1, stream_cap // (1024 * 1024))
                    cl_stream_raw = resp.headers.get("Content-Length")
                    if cl_stream_raw:
                        try:
                            if int(cl_stream_raw) > stream_cap:
                                resp.close()
                                return jsonify({
                                    "ok": False,
                                    "error": f"媒体文件超过 {cap_mb}MB 代理上限",
                                }), 413
                        except ValueError:
                            pass
                    upstream_resp = resp
                    resp_status = upstream_resp.status_code

                    def _stream_chunks():
                        total_out = 0
                        try:
                            for chunk in upstream_resp.iter_content(chunk_size=65536):
                                if not chunk:
                                    continue
                                total_out += len(chunk)
                                if total_out > stream_cap:
                                    break
                                yield chunk
                        finally:
                            upstream_resp.close()

                    return Response(
                        stream_with_context(_stream_chunks()),
                        status=resp_status,
                        mimetype=ct or "video/mp4",
                        headers=out_headers,
                        direct_passthrough=True,
                    )
                cl = resp.headers.get("Content-Length")
                if cl:
                    try:
                        if int(cl) > _MEDIA_MAX_BYTES:
                            resp.close()
                            return jsonify({"ok": False, "error": "媒体文件超过 25MB 代理上限"}), 413
                    except ValueError:
                        pass
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=65536):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > _MEDIA_MAX_BYTES:
                        resp.close()
                        return jsonify({"ok": False, "error": "媒体响应体积超限"}), 413
                    chunks.append(chunk)
                data = b"".join(chunks)
                resp_status = resp.status_code
                resp.close()
                out_headers["Content-Length"] = str(len(data))
                return Response(
                    data,
                    status=resp_status,
                    mimetype=ct or "application/octet-stream",
                    headers=out_headers,
                )
            last_status = resp.status_code
            last_err = f"上游返回 HTTP {resp.status_code} ({ct or 'unknown'})"
            resp.close()
        except ValueError as exc:
            if resp is not None:
                resp.close()
            return jsonify({"ok": False, "error": str(exc)}), 400
        except Exception as exc:
            if resp is not None:
                resp.close()
            last_err = f"{type(exc).__name__}: {exc}"

    return jsonify({"ok": False, "error": last_err, "upstream_status": last_status}), 502


# ---------------------------------------------------------------------------
# Routes: SQLite Response Persistence & Cache Library
# ---------------------------------------------------------------------------


@app.get("/api/cache/list")
def api_cache_list():
    q = (request.args.get("q") or "").strip()
    entity_type = (request.args.get("entity_type") or "").strip()
    raw_limit = request.args.get("limit")
    if raw_limit is None or str(raw_limit).strip() == "":
        limit = 80
    else:
        try:
            limit = int(str(raw_limit).strip())
        except ValueError:
            limit = 80
        if limit <= 0:
            limit = 1
        elif limit > 300:
            limit = 300
    data = _get_cache_db().list_items(q=q, entity_type=entity_type, limit=limit)
    return jsonify({"ok": True, **data})


@app.get("/api/cache/item")
def api_cache_get_item():
    key = (request.args.get("key") or "").strip()
    if not key:
        return jsonify({"ok": False, "error": "缺少 key 参数"}), 400
    inc = (request.args.get("hit") or "1").strip() != "0"
    item = _get_cache_db().get(key, increment_hit=inc)
    if item is None:
        return jsonify({"ok": False, "error": "未找到该缓存记录"}), 404
    return jsonify({
        "ok": True,
        "dry_run": False,
        "status": item["status"],
        "decoy_406": False,
        "url": item["url"],
        "method": item["method"],
        "total_ms": 1,
        "sign_ms": 0,
        "size_bytes": item["size_bytes"],
        "json": item["json"],
        "raw_text": item["raw_text"],
        "request_headers": item["request_headers"],
        "response_headers": item["response_headers"],
        "oracle": {"engine": "sqlite_cache", "cluster": item["cluster"]},
        "proxy": {"active": False, "masked": "本地缓存"},
        "cache": {
            "hit": True,
            "saved": True,
            "cache_key": item["cache_key"],
            "entity_type": item["entity_type"],
            "entity_id": item["entity_id"],
            "title": item["title"],
            "fetched_at": item["fetched_at"],
            "updated_at": item["updated_at"],
            "age_seconds": item["age_seconds"],
            "hit_count": item["hit_count"],
        },
    })


@app.delete("/api/cache/item")
def api_cache_delete_item():
    key = (request.args.get("key") or "").strip()
    if not key:
        body = request.get_json(silent=True) or {}
        key = str(body.get("key") or "").strip()
    if not key:
        return jsonify({"ok": False, "error": "缺少 key 参数"}), 400
    deleted = _get_cache_db().delete(key)
    return jsonify({"ok": True, "deleted": deleted, "key": key})


@app.post("/api/cache/lookup_batch")
def api_cache_lookup_batch():
    body = request.get_json(silent=True) or {}
    note_ids = body.get("note_ids") if isinstance(body.get("note_ids"), list) else []
    user_ids = body.get("user_ids") if isinstance(body.get("user_ids"), list) else []
    res = _get_cache_db().lookup_batch(note_ids=note_ids, user_ids=user_ids)
    return jsonify({"ok": True, **res})


@app.post("/api/cache/clear")
def api_cache_clear():
    body = request.get_json(silent=True) or {}
    entity_type = str(body.get("entity_type") or "").strip()
    older_raw = body.get("older_than_hours")
    older_h: float | None = None
    if older_raw not in (None, ""):
        try:
            older_h = float(older_raw)
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "older_than_hours 必须是数字"}), 400
    deleted = _get_cache_db().clear(entity_type=entity_type, older_than_hours=older_h)
    _log("cache", f"清理本地缓存：{deleted} 条", f"entity_type={entity_type or 'all'} older_than_hours={older_h}", ok=True)
    return jsonify({"ok": True, "deleted": deleted})


@app.post("/api/cache/save_manual")
def api_cache_save_manual():
    """Persist an imported/previewed JSON payload into the SQLite cache library."""
    body = request.get_json(silent=True) or {}
    raw_json = body.get("json")
    if not isinstance(raw_json, dict):
        return jsonify({"ok": False, "error": "json 必须是对象"}), 400
    # Unwrap CLI wrapper {summary, response}
    if isinstance(raw_json.get("response"), dict) and "data" not in raw_json and "code" not in raw_json:
        raw_json = raw_json["response"]
    url = str(body.get("url") or "").strip()
    method = str(body.get("method") or "GET").upper()
    if url and not url.startswith("local://") and not xcache.is_cacheable_endpoint(method, url):
        return jsonify({"ok": False, "error": "认证/登录类接口禁止存入缓存库"}), 400
    data = raw_json.get("data")
    # Infer entity_type/id when url is local://preview
    if url and not url.startswith("local://"):
        c_key, c_type, c_id = xcache.build_canonical_key(method, url)
    else:
        c_type = "generic"
        c_id = ""
        if isinstance(data, list) and data and isinstance(data[0], dict) and isinstance(data[0].get("note_list"), list):
            nl = data[0]["note_list"]
            nid = str((nl[0] or {}).get("id") or "") if nl and isinstance(nl[0], dict) else ""
            c_type = "note_detail"
            c_id = nid or uuid.uuid4().hex[:12]
            c_key = f"note_detail:{c_id}"
            url = f"https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id={c_id}&source=explore&page=1&num=10"
        elif isinstance(data, dict) and isinstance(data.get("comments"), list):
            cmts = data["comments"]
            nid = str((cmts[0] or {}).get("note_id") or "") if cmts and isinstance(cmts[0], dict) else ""
            c_type = "comment_list"
            c_id = nid or uuid.uuid4().hex[:12]
            c_key = f"comment_list:{c_id}:start="
            url = f"https://edith.xiaohongshu.com/api/sns/v5/note/comment/list?note_id={c_id}&start=&num=20&show_priority_sub_comments=1&source=explore_feed"
        elif isinstance(data, dict) and (data.get("userid") or data.get("red_id")):
            uid = str(data.get("userid") or data.get("red_id"))
            c_type = "user_info"
            c_id = uid
            c_key = f"user_info:{uid}"
            url = f"https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id={uid}"
        elif isinstance(data, list) and data and isinstance(data[0], dict) and (data[0].get("images_list") or data[0].get("display_title")):
            c_type = "note_feed"
            c_id = f"manual_{uuid.uuid4().hex[:8]}"
            c_key = f"homefeed:manual:{c_id}"
            url = "https://rec.xiaohongshu.com/api/sns/v6/homefeed?oid=homefeed_recommend&num=18&start=0&source=explore"
        else:
            c_id = f"manual_{uuid.uuid4().hex[:10]}"
            c_key = f"manual:{c_id}"
            url = url or f"local://preview/{c_id}"
    saved = _get_cache_db().put(
        cache_key=c_key,
        entity_type=c_type,
        entity_id=c_id,
        method=method,
        url=url,
        cluster="cn",
        session_name="",
        status=200,
        resp_json=raw_json,
    )
    return jsonify({"ok": True, "cache": {"hit": False, **saved}})


def main() -> int:
    ap = argparse.ArgumentParser(description="XHS Pure-Protocol Web Console")
    ap.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1, local only)")
    ap.add_argument("--port", type=int, default=8787, help="Bind port (default 8787)")
    args = ap.parse_args()
    print(f"[app-web/pure] starting on http://{args.host}:{args.port} (root={ROOT_DIR}, pure_only=True)", flush=True)
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
