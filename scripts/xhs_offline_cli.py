#!/usr/bin/env python3
"""完全在 PC 上签名并调用的 9.57.0 CLI（x-mini-* + shield 全部纯 Python，零 Unicorn）。

签名器：``xhs_pure_tiny.PureTinySigner``（``key_mode="ecdh"`` 每进程 X25519 新密钥，
``s1_mode="mode0"`` 请求绑定真机语义）。不再加载 dynamic/snap3 快照，不依赖 Unicorn，
不依赖手机 / App / Frida。

子命令：
  activate         纯 PC 虚拟设备冷启动激活（输出游客会话）
  login            密码登录（main bootstrap shield；返回新 SID/id_token/解密后的 SSK）
  relogin          静默续期（device_password 轮换 SID）
  tt               POST /api/sc/tt，刷新并缓存 xy-tt
  refresh-session  [DEPRECATED: 404/500 死接口，真实 SID 续期请用 relogin (/api/sns/v4/user/login/device_password)]
                   POST /api/sns/v1/user/refresh_session（ruleId form 字段；仅为向后兼容保留）
  homefeed         GET  rec.xiaohongshu.com/api/sns/v6/homefeed
  search           GET  so.xiaohongshu.com/api/sns/v10/search/notes
  detail           GET  edith.xiaohongshu.com/api/sns/v1/note/imagefeed
  soak             连续循环全部业务接口；xy-tt 不足 8h 或缺失时自动触发续期

会话文件含 SID/id_token/SSK，属于敏感凭据，不应提交到版本库或贴进文档。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.parse
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from xhs_offline_client import (  # noqa: E402
    build_signed_headers, resolve_env_profile, DEFAULT_SNAP, DEFAULT_GID,
    classify_account_cluster, derive_cluster_fields, normalize_session_cluster_fields,
)
import xhs_offline_client as xclient  # noqa: E402
from xhs_offline_sign import DEFAULT_DEVICE_ID  # noqa: E402
from xhs_pure_tiny import PureTinySigner, extract_session_keys  # noqa: E402
from xhs_tiny_token import build_body, is_fresh, parse_response  # noqa: E402
import xhs_virtual_device as VD  # noqa: E402
from xhs_session_jar import COOKIE_POLICIES as _COOKIE_POLICIES  # noqa: E402

MODEL_SESSION_KEYS = (
    "model_preset", "device_model", "device_brand", "device_manufacturer",
    "device_label", "device_short_label", "android_release", "android_sdk",
    "android_version_override", "soc_model", "gpu_renderer", "resolution",
    "ram_gb", "storage_gb", "refresh_rate", "uis",
)
ENV_SESSION_KEYS = (
    "env_region", "channel", "origin_channel", "overseas_channel",
    "tz", "lang", "dlang", "mlanguage",
)
def _fallback_android_id(device_id: str | None) -> str:
    """Return a per-device android_id; only legacy Pixel 5 retains its captured value."""
    dev = str(device_id or "").strip()
    if not dev or dev == DEFAULT_DEVICE_ID:
        return "0123456789abcdef"
    return hashlib.sha256((dev + "|android_id").encode("utf-8")).hexdigest()[:16]


def _fallback_install_time(device_id: str | None) -> str:
    """Return a per-device install_time; only legacy Pixel 5 retains its captured value."""
    dev = str(device_id or "").strip()
    if not dev or dev == DEFAULT_DEVICE_ID:
        return "2025-05-02 15:22:53"
    h = hashlib.sha256((dev + "|install_time").encode("utf-8")).digest()
    days_ago = 100 + (int.from_bytes(h[:4], "big") % 280)
    sec_off = int.from_bytes(h[4:8], "big") % 86400
    ts = int(time.time()) - days_ago * 86400 - sec_off
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))


def _session_env_profile(d: dict | None) -> dict | None:
    """Reconstruct env_profile (channel/tz/lang/overseas_channel/uis) from a session dict."""
    if not isinstance(d, dict) or not d:
        return None
    is_ov = (
        str(d.get("env_region") or "").strip().lower() == "overseas"
        or str(d.get("overseas_channel") or "").strip() == "1"
        or str(d.get("channel") or "").strip().lower() == "googleplay"
    )
    ep = resolve_env_profile("overseas" if is_ov else "cn", session=d)
    for k in ("tz", "channel", "origin_channel", "lang", "dlang", "mlanguage", "uis"):
        if d.get(k):
            ep[k] = str(d[k])
    if d.get("channel") and not d.get("origin_channel"):
        ep["origin_channel"] = str(d["channel"])
    return ep


_UNSET = object()


def _find_territory_header(headers) -> str:
    """Read the ``Xy-Ter-Str`` gateway header case-insensitively (dict / requests headers)."""
    if not headers:
        return ""
    try:
        v = headers.get("Xy-Ter-Str") or headers.get("xy-ter-str")
        if v:
            return str(v)
        for k, val in headers.items():
            if str(k).lower() == "xy-ter-str" and val:
                return str(val)
    except Exception:
        pass
    return ""


def _fingerprint_mode(args=None) -> str:
    """Resolve the device fingerprint mode (always 'diverse'; compat mode removed)."""
    explicit = getattr(args, "fingerprint_mode", None) if args is not None else None
    if explicit:
        return VD.resolve_fingerprint_mode(str(explicit).strip().lower())
    return "diverse"


def _resolve_fp_mode(args=None, session: dict | None = None) -> str:
    """Resolve the device fingerprint mode (always 'diverse'; compat mode removed)."""
    explicit = getattr(args, "fingerprint_mode", None) if args is not None else None
    if explicit:
        return VD.resolve_fingerprint_mode(str(explicit).strip().lower())
    return "diverse"


def _resolve_tt_policy(args) -> str:
    """CLI xy-tt policy: --tt-policy {auto,off,require} > --skip-tt -> off > auto."""
    tp = getattr(args, "tt_policy", None)
    return xclient.normalize_tt_policy(bool(getattr(args, "skip_tt", False)), tp)


def _bootstrap_cluster(ep: dict, boot: dict | None, zone: str | None = None) -> str:
    """Pick the host cluster for auth endpoints (session cluster wins, else env profile)."""
    if isinstance(boot, dict) and boot.get("cluster"):
        c = str(boot.get("cluster")).strip().lower()
        if c in ("cn", "intl"):
            return c
    try:
        cf = derive_cluster_fields(
            (ep or {}).get("data_ctry") or "", (ep or {}).get("holder_ctry") or "",
            zone or "", intl_data_default="US", intl_holder_default="US")
        c = str(cf.get("cluster") or "").strip().lower()
        if c in ("cn", "intl"):
            return c
    except Exception:
        pass
    return "intl" if (ep or {}).get("is_overseas") else "cn"


def _bootstrap_xy_tt(boot: dict | None, policy: str) -> tuple[str | None, str]:
    """Resolve the xy-tt token for CLI auth endpoints per the tri-state policy.

    * ``off``     -> never attach (tt_note="skipped")
    * ``auto``    -> attach a fresh cached token only (never triggers /api/sc/tt)
    * ``require`` -> fetch /api/sc/tt first when no fresh token is cached
    """
    if policy == "off":
        return None, "skipped"
    b = boot if isinstance(boot, dict) else {}
    tok = str(b.get("xy_tt") or "")
    exp = int(b.get("xy_tt_expire") or 0)
    if tok and is_fresh(exp, now=time.time()):
        return tok, "cached_fresh"
    if policy == "require" and b.get("sid"):
        try:
            s = OfflineSession(normalize_session(b))
            s.fetch_tt(0, reason="cli_auth_require")
            if s.xy_tt:
                return s.xy_tt, "fetched"
        except Exception:
            return None, "fetch_failed"
    return None, ("cached_stale" if tok else "none")


def _preload_plan_for(args, cluster: str):
    """F12: build the startup PreloadPlan honoring --preload-profile (minimal|extended)."""
    try:
        import xhs_transport as xt
    except Exception:
        return None
    profile = str(getattr(args, "preload_profile", "minimal") or "minimal").strip().lower()
    endpoints = list(getattr(args, "preload_endpoint", None) or [])
    if not endpoints:
        endpoints = xt.preload_endpoints_for(profile)
    return xt.PreloadPlan(
        endpoints=endpoints, host_key="edith", cluster=cluster,
        timeout=float(getattr(args, "timeout", 25.0) or 25.0),
        enabled=bool(getattr(args, "preload_config", False)),
        dry_run=False, profile=profile,
    )


def _preload_config_results(s: "OfflineSession", args) -> list[dict]:
    """Optional startup config preload (default OFF; --preload-config required)."""
    if not bool(getattr(args, "preload_config", False)):
        return []
    try:
        import xhs_transport as xt
    except Exception:
        return []
    tr = s._ensure_transport()
    if tr is None:
        return []
    plan = _preload_plan_for(args, s.cluster)
    if plan is None:
        return []
    endpoints = list(getattr(plan, "endpoints", []) or [])

    def _sign(method: str, url: str) -> dict:
        return build_signed_headers(
            s.tiny, method.upper(), url, "", device_id=s.device_id, sid=s.sid,
            id_token=s.id_token, xy_scene="fs=0&point=0",
            x_trace_page_current="app_loading_page",
            data_ctry=s.data_ctry, holder_ctry=s.holder_ctry, active_ctry=s.active_ctry,
            k64=s.k64, main_hmac=s.main_hmac, did=s.did, env_profile=s.env_profile,
            fingerprint_mode=getattr(s, "fingerprint_mode", None),
        )

    try:
        return xt.preload_config_hooks(tr, plan, sign_fn=_sign)
    except Exception as exc:
        return [{"endpoint": e, "skipped": False, "error": f"{type(exc).__name__}: {exc}"}
                for e in endpoints]


def _diag_fields(payload, http_status: int, headers, phase: str = "generic") -> tuple[dict, dict]:
    """Return lightweight (diagnosis_summary, response_signals) without SMS-risk dependency."""
    p = payload if isinstance(payload, dict) else {"_raw": str(payload or "")[:200]}
    code = p.get("code")
    msg = str(p.get("msg") or "")
    hdrs = {str(k).lower(): str(v) for k, v in (dict(headers) if headers is not None else {}).items()}
    cat = "success" if (http_status == 200 and p.get("success") is True) else (
        "relogin_need_password_login" if code == -9143 else "error"
    )
    summary = {
        "category": cat,
        "code": code,
        "http_status": int(http_status),
        "should_retry": False,
        "description": msg,
        "msg": msg,
    }
    signals = {k: hdrs[k] for k in ("cat-msg-id", "request-id") if hdrs.get(k)}
    return summary, signals


def _identity_meta(args, bi: dict | None, ep: dict | None, step: str, *,
                   proxy=None, device_id: str | None = None) -> dict:
    """One identity snapshot for flow consistency checking."""
    bi = bi if isinstance(bi, dict) else {}
    boot = bi.get("boot") if isinstance(bi.get("boot"), dict) else {}
    ep = ep if isinstance(ep, dict) else {}
    dev = device_id if device_id not in (None, "") else (bi.get("device_id") or boot.get("device_id") or "")
    return {
        "step": step,
        "device_id": dev,
        "gid": bi.get("gid") or boot.get("gid") or "",
        "device_seed": bi.get("device_seed") or boot.get("device_seed") or "",
        "model_preset": bi.get("model_preset") or boot.get("model_preset") or "",
        "env_mode": ep.get("env_region") or ep.get("env_mode") or boot.get("env_region") or "",
        "proxy": proxy if proxy not in (None, "") else (getattr(args, "proxy", None) or ""),
        "fingerprint_mode": "diverse",
    }


def _identity_check(steps: list[dict]) -> dict:
    """Lightweight cross-step device identity consistency check."""
    if not steps:
        return {"ok": True, "steps_checked": 0, "issues": []}
    fields = ("device_id", "gid", "device_seed", "model_preset", "env_mode", "proxy")
    base = steps[0]
    issues = []
    for st in steps[1:]:
        for f in fields:
            bval = str(base.get(f) or "")
            sval = str(st.get(f) or "")
            if bval != sval:
                issues.append({"step": st.get("step"), "field": f, "expected": bval, "actual": sval})
    return {"ok": len(issues) == 0, "steps_checked": len(steps), "issues": issues}


def _apply_tt_device_id(s: "OfflineSession", args) -> None:
    """Set the per-request tt_identity device_id from ``--tt-device-id`` (if passed)."""
    dev = getattr(args, "tt_device_id", None)
    if not dev:
        return
    dev = str(dev).strip()
    cur = s.tt_identity if isinstance(getattr(s, "tt_identity", None), dict) else {}
    ti = dict(cur) if cur.get("device_id") == dev else {}
    ti["device_id"] = dev
    if dev == DEFAULT_DEVICE_ID and not ti.get("kdf"):
        ti["kdf"] = "captured"
    s.tt_identity = ti


class PureTinyAdapter:
    """Drop-in for the old Unicorn-backed ``OfflineTinySigner`` (only ``.sign`` + ``.calls`` used).

    ``build_signed_headers`` calls ``tiny.sign(method, host, path, query, body_bytes)``
    to get the five ``x-mini-*`` headers and then builds the local headers + shield
    itself.  This adapter answers that call with :class:`PureTinySigner` in
    ``s1_mode="mode0"`` (request-bound, true device semantics) and ``key_mode="ecdh"``
    (fresh per-process X25519 session key; no 303 tuple, no snapshot, no Unicorn).
    """

    def __init__(self, device_id: str = DEFAULT_DEVICE_ID, gid: str | None = None,
                 seed: str | None = None, key_mode: str = "ecdh",
                 s1_mode: str = "mode0", logged_in: bool = True,
                 u: str | None = None, counter_start: int = 165,
                 device_now_ms: int | None = None,
                 model_preset: str | None = None,
                 env_region: str | None = None,
                 channel: str | None = None,
                 holder_ctry: str | None = None,
                 uis: str | None = None,
                 fingerprint_mode: str | None = None,
                 build_code: str | int | None = None,
                 cpu_abi: str | None = None,
                 android_version: str | int | None = None,
                 keys=None,
                 s_hex: str | None = None):
        # Deterministic virtual-device profile per device_id so multiple CLI runs
        # do not keep changing mua's 96-key fingerprint under one deviceId.
        if seed is None:
            seed = "xhs-offline-cli|" + str(device_id)
        eff_preset = model_preset or VD.DEFAULT_MODEL_PRESET
        eff_fp_mode = VD.resolve_fingerprint_mode(fingerprint_mode)
        self.signer = PureTinySigner(
            seed=seed, model_preset=eff_preset,
            keys=keys,
            key_mode=key_mode, s1_mode=s1_mode, gid=gid or DEFAULT_GID,
            logged_in=bool(logged_in), u=u, counter_start=counter_start,
            now_ms=device_now_ms if device_now_ms is not None else int(time.time() * 1000),
            env_region=env_region, channel=channel, holder_ctry=holder_ctry, uis=uis,
            fingerprint_mode=eff_fp_mode,
            build_code=build_code, cpu_abi=cpu_abi,
            android_version=android_version, s_hex=s_hex)
        # Keep device_id aligned without clobbering the seed's distinct x180 UUID.
        self.signer.device.device_id = str(device_id)
        self.device = self.signer.device
        self.model_preset = self.signer.device.model_preset
        self.fingerprint_mode = eff_fp_mode
        self.launch_id = str(int(time.time()))
        self.device_id = str(device_id)
        self.gid = gid or DEFAULT_GID
        self.logged_in = bool(logged_in)
        self.u = u
        self.calls = 0

    def sign(self, method: str, host: str, path: str, query: str = "", body: bytes = b"") -> dict:
        url = "https://" + (host or "") + (path or "/") + (("?" + query) if query else "")
        h = self.signer.sign_headers(
            method.upper(), url, body or b"",
            gid=self.gid, u=self.u, logged_in=self.logged_in,
            sid=self.signer.sid, include_shield=False,
            now_ms=int(time.time() * 1000))
        self.calls += 1
        return {k: v for k, v in h.items() if k.startswith("x-mini-")}

BASE_EDITH = "https://edith.xiaohongshu.com"
BASE_REC = "https://rec.xiaohongshu.com"
BASE_SO = "https://so.xiaohongshu.com"
BASE_WWW = "https://www.xiaohongshu.com"

# 2026-12-24 实测：+1 海外手机号登录的账号（account_geographic_zone != CN）登录后
# App 立即切换整条域名簇到 rnote.com（rednote）：edith/rec/so/as.rnote.com。
# 同一 SID 在 xiaohongshu.com 簇会返回 -100 登录已过期；必须用 rnote.com 簇，
# 并且 xy-common-params 的 data_ctry 要等于登录响应的 account_geographic_zone
# （如 AE），holder_ctry 等于 account_holder_country（如 US），active_ctry 为空。
# 12 host keys per cluster, aligned with xhs_offline_client.HOST_CLUSTER_MAP
# (analysis/verify_routing_session_transport_2026-12-28.md §2 / §6.5).
CLUSTER_HOSTS: dict[str, dict[str, str]] = {
    cluster: {key: f"https://{hostname}" for key, hostname in mapping.items()}
    for cluster, mapping in xclient.HOST_CLUSTER_MAP.items()
}
# `www` compatibility: legacy CLI mapped intl www -> www.xiaohongshu.com while
# HOST_CLUSTER_MAP (HotSwitchConfig) maps intl www -> www.rnote.com.  Both are
# accepted; the ambiguity stays observable via CLUSTER_HOST_WARNINGS.
CLUSTER_HOSTS_LEGACY_WWW = {
    "cn": "https://www.xiaohongshu.com",
    "intl": "https://www.xiaohongshu.com",
}
CLUSTER_HOST_WARNINGS = (
    "www_intl_compat: xhs_offline_client.HOST_CLUSTER_MAP maps intl www -> www.rnote.com; "
    "legacy CLI used www.xiaohongshu.com (both accepted)",
)


def _resolve_edith_base(cluster: str | None) -> tuple[str, str]:
    """Return (edith_base, source) via xhs_login.resolve_edith_base with a safe fallback."""
    try:
        from xhs_login import resolve_edith_base
        return resolve_edith_base(cluster)
    except Exception:
        c = str(cluster or "").strip().lower()
        if c in CLUSTER_HOSTS:
            return CLUSTER_HOSTS[c]["edith"], f"cluster:{c}"
        return BASE_EDITH, "legacy"


def _append_host_warnings(sess_or_list, url: str, cluster: str | None,
                          data_ctry: str | None = None,
                          active_ctry: str | None = None) -> list[str]:
    """Append non-blocking host/cluster consistency warnings to a session's list."""
    try:
        found = xclient.assert_host_cluster_consistency(
            url, cluster, data_ctry=data_ctry, active_ctry=active_ctry)
    except Exception:
        found = []
    if isinstance(sess_or_list, list):
        target = sess_or_list
    else:
        target = getattr(sess_or_list, "host_warnings", None)
        if not isinstance(target, list):
            target = []
            try:
                sess_or_list.host_warnings = target
            except Exception:
                pass
    for w in found:
        if w not in target:
            target.append(w)
    return target


_COOKIE_PERSIST_ENTRY_KEYS = ("v", "expires", "path", "secure", "httponly", "updated_at")
_COOKIE_SUMMARY_KEYS = ("present", "len", "prefix8", "sha256_8", "expires")


def _sanitize_cookie_persist_view(raw) -> dict:
    """Keep only ciphertext cookie entries (never a plaintext ``value``/``acw_tc``)."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict] = {}
    for host, bucket in raw.items():
        if not isinstance(bucket, dict):
            continue
        hb: dict[str, dict] = {}
        for name, entry in bucket.items():
            if not isinstance(entry, dict) or "v" not in entry:
                continue
            hb[str(name)] = {k: entry[k] for k in _COOKIE_PERSIST_ENTRY_KEYS if k in entry}
        if hb:
            out[str(host)] = hb
    return out


def _sanitize_cookie_summary(raw) -> dict:
    """Keep only redacted cookie summary fields (no cookie value ever)."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict] = {}
    for host, bucket in raw.items():
        if not isinstance(bucket, dict):
            continue
        hb: dict[str, dict] = {}
        for name, rec in bucket.items():
            if not isinstance(rec, dict):
                continue
            hb[str(name)] = {k: rec[k] for k in _COOKIE_SUMMARY_KEYS if k in rec}
        if hb:
            out[str(host)] = hb
    return out


class _TransportRespAdapter:
    """requests.Response-shaped view over an xhs_transport.TransportResponse."""

    def __init__(self, resp):
        self._resp = resp
        self.status_code = int(getattr(resp, "status", 0) or 0)
        self.text = str(getattr(resp, "text", "") or "")
        self.headers = dict(getattr(resp, "headers", {}) or {})
        self.content = self.text.encode("utf-8", "replace")
        self.elapsed_ms = int(getattr(resp, "elapsed_ms", 0) or 0)
        self.backend = getattr(resp, "backend", "requests")

    def json(self):
        jd = getattr(self._resp, "json_data", None)
        if jd is not None:
            return jd
        return json.loads(self.text)


def _read_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def normalize_session(obj: dict) -> dict:
    """Accept CLI session JSON, a saved login capture, or a bare login data object."""
    d = obj
    if isinstance(d.get("response"), dict) and isinstance(d["response"].get("data"), dict):
        d = d["response"]["data"]
    elif isinstance(d.get("data"), dict) and d["data"].get("session"):
        d = d["data"]
    sid = d.get("sid") or d.get("session") or ""
    if sid.startswith("session."):
        sid = sid[len("session."):]
    extra = d.get("user_extra_info") if isinstance(d.get("user_extra_info"), dict) else {}
    id_token = d.get("id_token") or extra.get("id_token") or ""
    cf = normalize_session_cluster_fields(d)
    out = {
        "sid": sid, "id_token": id_token,
        "ssk_b64": d.get("ssk_b64") or d.get("ssk") or "",
        "user_id": d.get("user_id") or d.get("userid") or "",
        "nickname": d.get("nickname") or "",
        "device_id": d.get("device_id") or DEFAULT_DEVICE_ID,
        "source": d.get("source") or "session_file",
        "cluster": cf["cluster"],
        "data_ctry": cf["data_ctry"],
        "holder_ctry": cf["holder_ctry"],
        "active_ctry": cf["active_ctry"],
    }
    for k in ("xy_tt", "xy_tt_expire", "k64", "main_hmac", "territory_hmac",
              "device_password", "secure_session", "user_token",
              "gid", "device_seed", "device_now_ms", "android_id", "did", "profile_u",
              "env_region", "channel", "origin_channel", "overseas_channel",
              "tz", "lang", "dlang", "mlanguage", "build", "cpu_abi", "launch_id",
              "tiny_k32", "tiny_key16", "tiny_iv16", "tiny_s64", "tiny_s_hex", "tiny_counter",
              "fingerprint_mode") + MODEL_SESSION_KEYS:
        if k in d:
            out[k] = d[k]
    if out.get("model_preset"):
        try:
            mp = VD.get_model_profile(out["model_preset"], android_version=out.get("android_version_override") or None)
            out.setdefault("device_model", mp["model"])
            out.setdefault("device_brand", mp["brand"])
            out.setdefault("device_manufacturer", mp["manufacturer"])
            out.setdefault("device_label", mp["label"])
            out.setdefault("device_short_label", mp["short_label"])
            out.setdefault("android_release", mp["release"])
            out.setdefault("android_sdk", mp["sdk"])
            out.setdefault("soc_model", mp["soc_model"])
            out.setdefault("gpu_renderer", mp["renderer"])
            out.setdefault("resolution", mp["resolution"])
            out.setdefault("ram_gb", mp["ram_gb"])
            out.setdefault("storage_gb", mp["storage_gb"])
            out.setdefault("refresh_rate", mp["refresh_rate"])
        except Exception:
            pass
    ti = d.get("tt_identity")
    if isinstance(ti, dict) and ti.get("device_id"):
        out["tt_identity"] = {tk: tv for tk, tv in ti.items() if tv is not None}
    # Session cookie store views (redacted only; persisted cookies are ciphertext).
    cookies_view = _sanitize_cookie_persist_view(d.get("cookies"))
    if cookies_view:
        out["cookies"] = cookies_view
    cmeta = d.get("cookie_meta")
    if isinstance(cmeta, dict) and cmeta:
        out["cookie_meta"] = {str(k): v for k, v in cmeta.items()}
    csummary = _sanitize_cookie_summary(d.get("cookie_summary"))
    if csummary:
        out["cookie_summary"] = csummary
    return out


def load_session(path: str) -> dict:
    return normalize_session(_read_json(path))


def _api_summary(payload) -> dict:
    if not isinstance(payload, dict):
        return {"type": type(payload).__name__}
    d = payload.get("data")
    return {"code": payload.get("code"), "success": payload.get("success"),
            "msg": payload.get("msg"), "data_type": type(d).__name__,
            "data_len": len(d) if isinstance(d, (list, dict)) else None}


class OfflineSession:
    def __init__(self, data: dict, snap: str = DEFAULT_SNAP, timeout: float = 25.0,
                 proxy: str | None = None, session_path: str | None = None,
                 impersonate: str | None = None, skip_tt: bool = False,
                 fingerprint_mode: str | None = None,
                 tt_policy: str | None = None,
                 cookie_policy: str = "session",
                 transport=None,
                 backend: str = "requests",
                 cookie_key_env: str = "XHS_COOKIE_KEY"):
        d = normalize_session(data)
        if not d["sid"]:
            raise ValueError("session needs sid (id_token is optional: guest sessions have none)")
        # Always normalize to full unique 'diverse' mode (compat mode removed).
        if fingerprint_mode:
            resolved_fp = VD.resolve_fingerprint_mode(str(fingerprint_mode).strip().lower())
        else:
            resolved_fp = "diverse"
        self.__dict__.update(d)
        self.fingerprint_mode = resolved_fp
        # Pure Python signer: no snapshot, no Unicorn.  s1 mode=0 is request-bound.
        # Preserve a virtual device's seed / fresh gid / model_preset / env when present.
        self.gid = d.get("gid")
        self.device_seed = d.get("device_seed")
        self.device_now_ms = d.get("device_now_ms")
        self.model_preset = d.get("model_preset")
        self.did = d.get("did")
        self.profile_u = d.get("profile_u")
        self.env_profile = _session_env_profile(d)
        _t_keys, _t_shex, _t_cnt = extract_session_keys(d)
        self.tiny = PureTinyAdapter(device_id=self.device_id, gid=self.gid,
                                    seed=self.device_seed, logged_in=True,
                                    counter_start=(_t_cnt if _t_cnt is not None else 165),
                                    device_now_ms=self.device_now_ms,
                                    u=self.profile_u or self.user_id or None,
                                    model_preset=self.model_preset,
                                    env_region=(self.env_profile or {}).get("env_region"),
                                    channel=(self.env_profile or {}).get("channel"),
                                    holder_ctry=self.holder_ctry,
                                    uis=d.get("uis"),
                                    fingerprint_mode=resolved_fp,
                                    build_code=d.get("build") or None,
                                    cpu_abi=d.get("cpu_abi") or None,
                                    android_version=d.get("android_version_override") or None,
                                    keys=_t_keys, s_hex=_t_shex)
        self.timeout = timeout
        self.proxy = proxy
        self.session_path = session_path
        self.impersonate = impersonate
        self.skip_tt = bool(skip_tt)
        # xy-tt tri-state policy: explicit --tt-policy wins; --skip-tt == "off".
        self.tt_policy = xclient.normalize_tt_policy(self.skip_tt, tt_policy)
        cp = str(cookie_policy or "session").strip().lower()
        self.cookie_policy = cp if cp in _COOKIE_POLICIES else "session"
        self.cookie_key_env = str(cookie_key_env or "XHS_COOKIE_KEY")
        self.backend = str(backend or "requests").strip().lower() or "requests"
        if self.backend not in ("requests", "curl_cffi"):
            self.backend = "requests"
        self._transport = transport
        self.hosts = CLUSTER_HOSTS.get(self.cluster, CLUSTER_HOSTS["cn"])
        self.edith_base, self._host_source = _resolve_edith_base(self.cluster)
        self.host_warnings: list[str] = []
        if self.cluster == "intl":
            self.host_warnings.extend(CLUSTER_HOST_WARNINGS)
        for _hk in ("edith", "rec", "so", "www"):
            _append_host_warnings(self, self.hosts.get(_hk, ""), self.cluster,
                                  data_ctry=self.data_ctry, active_ctry=self.active_ctry)
        _append_host_warnings(self, self.edith_base, self.cluster,
                              data_ctry=self.data_ctry, active_ctry=self.active_ctry)
        self.cookie_summary = _sanitize_cookie_summary(d.get("cookie_summary"))
        self._cookies_persist = _sanitize_cookie_persist_view(d.get("cookies")) or None
        self.xy_tt = d.get("xy_tt") or ""
        self.xy_tt_expire = int(d.get("xy_tt_expire") or 0)
        self.k64 = d.get("k64")
        self.main_hmac = d.get("main_hmac")
        self.tt_identity = d.get("tt_identity") if isinstance(d.get("tt_identity"), dict) else None
        self.tt_identity_retries = []
        self.tt_refresh_events = []
        self.request_count = 0

    def _ensure_transport(self):
        """Lazily build/reuse the unified XhsTransport (loads persisted ciphertext cookies)."""
        if self._transport is not None:
            return self._transport
        try:
            import xhs_transport as xt
        except Exception:
            self._transport = None
            return None
        backend = self.backend
        if self.impersonate and backend == "requests":
            backend = "curl_cffi"
        try:
            cfg = xt.TransportConfig(
                backend=backend,
                impersonate=self.impersonate or None,
                proxy_url=self.proxy or "",
                timeout=float(self.timeout or 25.0),
                verify=True,
                cookie_policy=self.cookie_policy,
                cookie_key_env=self.cookie_key_env,
            )
            tr = xt.build_transport(cfg)
        except Exception:
            self._transport = None
            return None
        persisted = getattr(self, "_cookies_persist", None)
        if persisted and self.cookie_policy == "persist":
            try:
                jar = getattr(tr, "jar", None)
                if jar is not None:
                    jar.load_view({"cookies": persisted})
            except Exception:
                pass
        self._transport = tr
        return tr

    def cookie_summary_view(self) -> dict:
        """Redacted per-host cookie summary ({host: {name: {present,len,sha256_8}}})."""
        tr = self._transport
        if tr is None:
            return dict(getattr(self, "cookie_summary", {}) or {})
        try:
            return tr.export_jar_summary() or {}
        except Exception:
            return {}

    def as_dict(self) -> dict:
        out = {k: getattr(self, k) for k in
               ("sid", "id_token", "ssk_b64", "user_id", "nickname", "device_id", "source",
                "cluster", "data_ctry", "holder_ctry", "active_ctry", "xy_tt", "xy_tt_expire")}
        for k in ("k64", "main_hmac", "territory_hmac", "device_password",
                  "secure_session", "user_token", "gid", "device_seed", "device_now_ms",
                  "android_id", "did", "profile_u", "build", "cpu_abi",
                  "fingerprint_mode") + ENV_SESSION_KEYS + MODEL_SESSION_KEYS:
            if getattr(self, k, None):
                out[k] = getattr(self, k)
        if isinstance(getattr(self, "tt_identity", None), dict) and self.tt_identity.get("device_id"):
            out["tt_identity"] = dict(self.tt_identity)
        # Redacted cookie summary + ciphertext-only persistence view (never plaintext).
        csum = self.cookie_summary_view()
        if csum:
            out["cookie_summary"] = _sanitize_cookie_summary(csum)
        tr = self._transport
        if tr is not None:
            try:
                jar = getattr(tr, "jar", None)
                pv = jar.persist_view() if jar is not None else {}
            except Exception:
                pv = {}
            if isinstance(pv, dict) and pv.get("cookies"):
                out["cookies"] = _sanitize_cookie_persist_view(pv.get("cookies"))
                if isinstance(pv.get("cookie_meta"), dict) and pv.get("cookie_meta"):
                    out["cookie_meta"] = dict(pv["cookie_meta"])
        return out

    def save(self, path: str | None = None) -> None:
        p = path or self.session_path
        if p:
            _write_json(p, self.as_dict())

    def _raw(self, method: str, url: str, body: str = "", *, content_type: str | None = None,
             page: str = "explore_feed", scene: str = "fs=0&point=0", xy_tt: str | None = None,
             verify: bool = True, timeout: float | None = None,
             device_id: str | None = None, k64=_UNSET, main_hmac=_UNSET,
             tiny_override=None, tt_policy: str | None = None):
        eff_device_id = device_id or self.device_id
        eff_k64 = self.k64 if k64 is _UNSET else k64
        eff_main_hmac = self.main_hmac if main_hmac is _UNSET else main_hmac
        eff_tiny = tiny_override if tiny_override is not None else self.tiny
        eff_tt_policy = self.tt_policy if tt_policy is None else xclient.normalize_tt_policy(
            None, tt_policy)
        _append_host_warnings(self, url, self.cluster,
                              data_ctry=self.data_ctry, active_ctry=self.active_ctry)
        eff_xy_tt = xy_tt
        if eff_tt_policy == "off":
            eff_xy_tt = None
        elif eff_xy_tt:
            try:
                _path = urllib.parse.urlsplit(url).path or "/"
            except Exception:
                _path = "/"
            if not xclient.is_tt_allowed_path(_path):
                eff_xy_tt = None
        h = build_signed_headers(
            eff_tiny, method.upper(), url, body or b"", device_id=eff_device_id,
            sid=self.sid, id_token=self.id_token, xy_scene=scene, xy_tt=eff_xy_tt,
            x_trace_page_current=page, content_type=content_type,
            data_ctry=self.data_ctry, holder_ctry=self.holder_ctry,
            active_ctry=self.active_ctry,
            k64=eff_k64, main_hmac=eff_main_hmac,
            did=(self.did if eff_device_id == self.device_id else None),
            env_profile=self.env_profile,
        )
        r = None
        tr = self._ensure_transport() if verify else None
        if tr is not None:
            try:
                resp = tr.request(
                    method.upper(), url, headers=h,
                    body=(body or "").encode("utf-8") if body else None,
                    timeout=timeout or self.timeout,
                )
                r = _TransportRespAdapter(resp)
            except Exception:
                r = None
        if r is None:
            if self.impersonate:
                # Optional TLS/HTTP2 fingerprint via curl_cffi (installed under dynamic/tools/curl_cffi_pkg).
                _pkg = os.path.join(_ROOT, "dynamic", "tools", "curl_cffi_pkg")
                if _pkg not in sys.path:
                    sys.path.insert(0, _pkg)
                from curl_cffi import requests as cffi_requests
                r = cffi_requests.request(method.upper(), url, data=(body or "").encode("utf-8") if body else None,
                                          headers=h, timeout=timeout or self.timeout,
                                          impersonate=self.impersonate,
                                          proxies=({"http": self.proxy, "https": self.proxy} if self.proxy else None))
            else:
                import requests
                kwargs = {"headers": h, "timeout": timeout or self.timeout, "verify": verify}
                if self.proxy:
                    kwargs["proxies"] = {"http": self.proxy, "https": self.proxy}
                if method.upper() == "GET":
                    r = requests.get(url, **kwargs)
                else:
                    r = requests.request(method.upper(), url, data=(body or "").encode("utf-8"), **kwargs)
        self.request_count += 1
        try:
            payload = r.json()
        except Exception:
            payload = {"_raw": r.text[:1000]}
        return r, payload

    def fetch_tt(self, refresh_type: int = 0, *, reason: str = "manual") -> dict:
        old = self.xy_tt
        body = json.dumps(build_body(refresh_type=refresh_type, user_id=self.user_id), separators=(",", ":"))
        url = self.edith_base + "/api/sc/tt"
        _append_host_warnings(self, url, self.cluster,
                              data_ctry=self.data_ctry, active_ctry=self.active_ctry)
        ti = None
        if (isinstance(self.tt_identity, dict) and self.tt_identity.get("device_id")
                and getattr(self, "cluster", "cn") == "cn"):
            ti = self.tt_identity
        if ti is not None:
            r, p = self._fetch_tt_with_identity(url, body, ti)
        else:
            r, p = self._raw("POST", url, body, content_type="application/json; charset=UTF-8",
                             page="app_loading_page", xy_tt=None)
        d = p.get("data") if isinstance(p, dict) else None
        parsed = parse_response(d if isinstance(d, dict) and "ts" in d else p)
        if not parsed.get("xy-tt"):
            raise RuntimeError(f"xy-tt fetch failed HTTP {r.status_code}: {str(p)[:240]}")
        self.xy_tt = parsed["xy-tt"]
        self.xy_tt_expire = int(parsed.get("expire_time") or 0)
        ev = {"at": int(time.time()), "reason": reason, "refresh_type": refresh_type,
              "http": r.status_code, "token_len": len(self.xy_tt), "expire_time": self.xy_tt_expire,
              "changed": bool(old) and old != self.xy_tt}
        if self.tt_identity_retries:
            ev["auto_territory_retry"] = self.tt_identity_retries[-1]
        self.tt_refresh_events.append(ev)
        if self.session_path:
            self.save()
        return parsed

    def _fetch_tt_with_identity(self, url: str, body: str, ti: dict):
        """POST /api/sc/tt with a per-request device identity + KDF + 406 Xy-Ter-Str handshake.

        Only this one request uses the tt_identity device; the session's own
        ``device_id`` / ``k64`` / ``main_hmac`` / ``tiny`` are never mutated.
        """
        dev = str(ti["device_id"])
        ti_preset = ti.get("model_preset") or (
            None if dev == DEFAULT_DEVICE_ID else getattr(self, "model_preset", None)
        )
        tiny = PureTinyAdapter(device_id=dev, gid=ti.get("gid"), seed=ti.get("seed"),
                               logged_in=True, u=self.user_id or None,
                               model_preset=ti_preset,
                               fingerprint_mode=getattr(self, "fingerprint_mode", None))
        kdf = str(ti.get("kdf") or "")
        captured = kdf == "captured" or (
            dev == DEFAULT_DEVICE_ID and not ti.get("k64") and not ti.get("main_hmac"))
        if captured:
            k64_in, hmac_in = None, None
        else:
            k64_in = ti.get("k64")
            hmac_in = ti.get("main_hmac")
        r, p = self._raw("POST", url, body, content_type="application/json; charset=UTF-8",
                         page="app_loading_page", xy_tt=None,
                         device_id=dev, k64=k64_in, main_hmac=hmac_in, tiny_override=tiny)
        if getattr(r, "status_code", None) == 406:
            ter = _find_territory_header(getattr(r, "headers", None))
            if ter:
                from xhs_k64_chain import derive_k64
                derived = derive_k64(ter, dev)
                r, p = self._raw("POST", url, body, content_type="application/json; charset=UTF-8",
                                 page="app_loading_page", xy_tt=None,
                                 device_id=dev, k64=derived.hex(), main_hmac=ter,
                                 tiny_override=tiny)
                if getattr(r, "status_code", None) == 200:
                    ti["main_hmac"] = ter
                    ti["k64"] = derived.hex()
                    ti["kdf"] = "k64"
                    self.tt_identity = dict(ti)
                    self.tt_identity_retries.append({
                        "device_id": dev, "territory_len": len(ter),
                        "k64_head": derived.hex()[:16], "http": 200,
                    })
        return r, p
    def ensure_tt(self, *, force: bool = False) -> None:
        if force or not self.xy_tt or not is_fresh(self.xy_tt_expire, now=time.time()):
            reason = "force" if force else ("missing" if not self.xy_tt else "outside_8h_fresh_window")
            self.fetch_tt(1 if force else 0, reason=reason)

    def request(self, method: str, url: str, body: str = "", *, content_type: str | None = None,
                page: str = "explore_feed", scene: str = "fs=0&point=0", use_tt: bool = True,
                force_tt: bool = False, verify: bool = True):
        # W1-B §3.3 规则 1/3：off 跳过；auto 仅透传新鲜的缓存（绝不自动 fetch_tt）；
        # require 或 force_tt=True 时 ensure_tt() 触发 1 次 fetch_tt。
        if not use_tt or self.tt_policy == "off":
            xy_tt = None
        elif self.tt_policy == "require" or force_tt:
            self.ensure_tt(force=force_tt)
            xy_tt = self.xy_tt
        elif self.xy_tt and is_fresh(self.xy_tt_expire, now=time.time()):
            xy_tt = self.xy_tt
        else:
            xy_tt = None
        return self._raw(method, url, body, content_type=content_type, page=page, scene=scene,
                         xy_tt=xy_tt, verify=verify)

    def homefeed(self, num: int = 18, start: int = 0):
        q = urllib.parse.urlencode({"num": num, "start": start, "oid": "homefeed_recommend", "source": "explore"})
        return self.request("GET", self.hosts["rec"] + "/api/sns/v6/homefeed?" + q)

    def search(self, keyword: str, page: int = 1, page_size: int = 20):
        q = urllib.parse.urlencode({"keyword": keyword, "page": page, "page_size": page_size,
                                    "sort": "general", "search_id": uuid.uuid4().hex,
                                    "source": "explore_feed"})
        return self.request("GET", self.hosts["so"] + "/api/sns/v10/search/notes?" + q, page="search_result")

    def detail(self, note_id: str, page: int = 1, num: int = 10):
        q = urllib.parse.urlencode({"note_id": note_id, "source": "explore", "page": page, "num": num})
        return self.request("GET", self.hosts["edith"] + "/api/sns/v1/note/imagefeed?" + q)

    def refresh_session(self, rule_id: int = 0, bases: list[str] | None = None) -> list[dict]:
        """[DEPRECATED] POST /api/sns/v1/user/refresh_session (GrowthApi, form ruleId).

        Kept for backward compatibility only.  This is a dead endpoint: edith
        answers 404 and www answers 500 from the jarvis-login gateway.  Real
        SID renewal / rotation uses ``relogin`` -> POST
        /api/sns/v4/user/login/device_password (user_id + device_password);
        both responses are returned verbatim in the report so an upstream
        outage can never be mistaken for a successful renewal.
        """
        import urllib3
        urllib3.disable_warnings()
        body = urllib.parse.urlencode({"ruleId": int(rule_id)})
        attempts = []
        for base in (bases or [self.hosts["edith"], self.hosts["www"], BASE_EDITH]):
            url = base.rstrip("/") + "/api/sns/v1/user/refresh_session"
            _append_host_warnings(self, url, self.cluster,
                                  data_ctry=self.data_ctry, active_ctry=self.active_ctry)
            try:
                r, p = self.request("POST", url, body, content_type="application/x-www-form-urlencoded",
                                    page="explore_feed", verify=(base != BASE_WWW))
                attempts.append({"base": base, "status": r.status_code, "body": r.text[:300],
                                 "summary": _api_summary(p)})
            except Exception as e:
                attempts.append({"base": base, "error": f"{type(e).__name__}: {e}"})
        return attempts


def _note_id(item) -> str | None:
    if not isinstance(item, dict):
        return None
    for k in ("note_id", "noteId", "id"):
        v = item.get(k)
        if isinstance(v, str) and len(v) >= 16:
            return v
    for k in ("note_card", "note", "note_info"):
        if isinstance(item.get(k), dict):
            v = _note_id(item[k])
            if v:
                return v
    return None


def extract_note_ids(payload: dict) -> list[str]:
    """Collect note ids from homefeed/search shapes without assuming one UI model."""
    found: list[str] = []

    def walk(o, depth=0):
        if depth > 7:
            return
        if isinstance(o, dict):
            nid = _note_id(o)
            # Only recurse through actual note-like objects; skipping authors
            # and media lists avoids returning a user id or image key as note_id.
            if nid and any(k in o for k in ("note_card", "note_id", "noteId", "interact_info",
                                             "cover", "display_title", "timestamp", "type", "model_type")):
                if nid not in found:
                    found.append(nid)
            for k, v in o.items():
                if k in ("user", "user_info", "author", "comments", "images", "image_list", "video"):
                    continue
                if isinstance(v, (dict, list)):
                    walk(v, depth + 1)
        elif isinstance(o, list):
            for v in o:
                walk(v, depth + 1)

    walk(payload)
    return found


def cmd_login(args) -> int:
    import requests
    from xhs_login import (BASE, LOGIN_PATH, build_login_form, decrypt_ssk, generate_keypair,
                           is_decoy_406)

    device_id = DEFAULT_DEVICE_ID
    device_seed = None
    device_now_ms = None
    device_model_preset = None
    boot_gid = None
    boot_user_id = None
    boot_android_id = _fallback_android_id(device_id)
    boot_install_time = _fallback_install_time(device_id)
    boot_android_version = "34"
    boot_env = None
    b = None
    if args.bootstrap_session:
        b = load_session(args.bootstrap_session)
    fp_mode = _resolve_fp_mode(args, b)
    tiny = PureTinyAdapter(device_id=device_id, logged_in=True, fingerprint_mode=fp_mode)
    boot_sid, boot_idt = args.bootstrap_sid or "", args.bootstrap_id_token or ""
    boot_k64, boot_main_hmac = None, None
    if args.bootstrap_session:
        boot_sid, boot_idt = b["sid"], b["id_token"]
        boot_k64, boot_main_hmac = b.get("k64"), b.get("main_hmac")
        # Virtual-device bootstrap: continue with the exact device identity/seed/model/env
        # (real-device round20 sessions have no device_seed/gid -> unchanged default).
        device_id = b.get("device_id") or DEFAULT_DEVICE_ID
        device_seed = b.get("device_seed")
        device_now_ms = b.get("device_now_ms")
        device_model_preset = b.get("model_preset")
        boot_gid = b.get("gid")
        boot_user_id = b.get("user_id")
        boot_env = _session_env_profile(b)
        boot_android_id = b.get("android_id") or _fallback_android_id(device_id)
        boot_install_time = _fallback_install_time(device_id)
        if b.get("android_sdk"):
            boot_android_version = str(b["android_sdk"])
        elif device_model_preset:
            try:
                boot_android_version = VD.get_model_profile(device_model_preset)["android_version"]
            except Exception:
                pass
        if device_seed or boot_gid or device_id != DEFAULT_DEVICE_ID or device_model_preset:
            tiny = PureTinyAdapter(device_id=device_id, gid=boot_gid, seed=device_seed,
                                   logged_in=True, device_now_ms=device_now_ms,
                                   u=boot_user_id or None,
                                   model_preset=device_model_preset,
                                   env_region=(boot_env or {}).get("env_region"),
                                   channel=(boot_env or {}).get("channel"),
                                   holder_ctry=b.get("holder_ctry"),
                                   uis=b.get("uis"),
                                   fingerprint_mode=fp_mode,
                                   android_version=b.get("android_version_override") or None)
        if device_seed:
            try:
                from xhs_virtual_device import VirtualDevice
                _dev = VirtualDevice.generate(seed=device_seed,
                                              model_preset=device_model_preset,
                                              now_ms=device_now_ms or int(time.time() * 1000),
                                              env_region=(boot_env or {}).get("env_region"),
                                              channel=(boot_env or {}).get("channel"),
                                              holder_ctry=b.get("holder_ctry"),
                                              uis=b.get("uis"),
                                              fingerprint_mode=fp_mode,
                                              android_version=b.get("android_version_override") or None)
                boot_android_id = b.get("android_id") or _dev.android_id
                boot_android_version = str(b.get("android_sdk") or _dev.android_version_str)
                if _dev.install_ms:
                    boot_install_time = time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.gmtime(_dev.install_ms / 1000.0))
            except Exception:
                pass
    ep_login = boot_env or resolve_env_profile("auto", zone=args.zone, proxy_url=args.proxy or "", session=b)
    priv, pub = generate_keypair()
    # Real login/password capture has 23 fields, including the device's real
    # android_id/android_version/install_time and ruleId=1/after_register=true.
    # The earlier CLI sent blank android_id + android_version=14 + after_register
    # false, which correlated with CN /api/sc/tt returning an empty ts map.
    login_extra = {
        "android_id": boot_android_id, "android_version": boot_android_version,
        "oaid": "noNeedOnCreate", "install_time": boot_install_time,
        "after_register": "true", "source": "unknown", "ruleId": "1",
        "channel": "", "idfa": "", "idfv": "", "imei": "", "vaid": "",
    }
    form = build_login_form(args.phone, args.password, args.zone, device_id,
                            client_pub_b64=pub, extra=login_extra)
    body = urllib.parse.urlencode(form)
    url = BASE + LOGIN_PATH
    h = build_signed_headers(
        tiny, "POST", url, body, device_id=device_id, sid=boot_sid, id_token=boot_idt,
        xy_scene="fs=0&point=0", x_trace_page_current="app_loading_page",
        content_type="application/x-www-form-urlencoded",
        data_ctry=ep_login["data_ctry"], holder_ctry=ep_login["holder_ctry"],
        active_ctry=ep_login["active_ctry"],
        k64=boot_k64, main_hmac=boot_main_hmac,
        did=(b.get("did") if isinstance(b, dict) else None),
        env_profile=ep_login,
        fingerprint_mode=fp_mode,
    )
    r = requests.post(url, data=body.encode(), headers=h, timeout=args.timeout,
                      proxies=({"http": args.proxy, "https": args.proxy} if args.proxy else None))
    try:
        p = r.json()
    except Exception:
        print(f"login HTTP {r.status_code} non-JSON: {r.text[:300]}")
        return 2
    d = p.get("data") or {}
    ok = r.status_code == 200 and p.get("success") is True and bool(d.get("session"))
    if not ok:
        print(json.dumps({"http": r.status_code, "decoy_406": is_decoy_406(r.status_code, r.text),
                          "code": p.get("code"), "success": p.get("success"), "msg": p.get("msg"),
                          "data_keys": list(d)[:8]}, ensure_ascii=False))
        return 2
    ssk = decrypt_ssk(priv, d["ssk"])
    geo = str(d.get("account_geographic_zone") or "").upper()
    holder = str(d.get("account_holder_country") or "").upper()
    cf = derive_cluster_fields(geo, holder, args.zone,
                               intl_data_default="US", intl_holder_default="US")
    cluster = cf["cluster"]
    sess = {
        "sid": str(d["session"]), "id_token": d["user_extra_info"]["id_token"],
        "ssk_b64": base64.b64encode(ssk).decode("ascii"), "user_id": d.get("userid", ""),
        "nickname": d.get("nickname", ""), "device_id": device_id,
        "source": "offline_password_login", "created_at": int(time.time()),
        "cluster": cluster,
        "data_ctry": cf["data_ctry"],
        "holder_ctry": cf["holder_ctry"],
        "active_ctry": cf["active_ctry"],
        "fingerprint_mode": fp_mode,
    }
    for _k in ("device_password", "secure_session", "user_token"):
        if d.get(_k):
            sess[_k] = d[_k]
    for _k in ("gid", "device_seed", "territory_hmac", "device_now_ms"):
        if _k == "gid":
            _v = boot_gid
        elif _k == "device_seed":
            _v = device_seed
        elif _k == "device_now_ms":
            _v = device_now_ms
        else:
            _v = b.get("territory_hmac") if args.bootstrap_session else None
        if _v:
            sess[_k] = _v
    for _k in ("android_id", "did", "build", "cpu_abi") + ENV_SESSION_KEYS + MODEL_SESSION_KEYS:
        _v = b.get(_k) if isinstance(b, dict) else None
        if _v is not None and _v != "":
            sess[_k] = _v
    sess["android_id"] = boot_android_id
    # Propagate the bootstrap session's K64 material so later CLI calls can
    # exercise the pure K64 -> source16 main-shield path (no captured FCA/D33).
    if boot_main_hmac:
        sess["main_hmac"] = boot_main_hmac
    if boot_k64:
        sess["k64"] = boot_k64 if isinstance(boot_k64, str) else boot_k64.hex()
    if args.out:
        _write_json(args.out, sess)
    print(json.dumps({"http": r.status_code, "success": True, "sid": sess["sid"],
                      "user_id": sess["user_id"], "nickname": sess["nickname"],
                      "ssk_decrypted": len(ssk) == 32, "out": args.out,
                      "cluster": cluster, "data_ctry": sess["data_ctry"],
                      "holder_ctry": sess["holder_ctry"]},
                     ensure_ascii=False))
    return 0


def _boot_from_args(args):
    """Return (sid, id_token, k64, main_hmac) of an optional bootstrap session."""
    sid, idt = getattr(args, "bootstrap_sid", "") or "", getattr(args, "bootstrap_id_token", "") or ""
    k64, mh = None, None
    bs = getattr(args, "bootstrap_session", None) or getattr(args, "session", None)
    if bs:
        b = load_session(bs)
        sid, idt = b["sid"], b["id_token"]
        k64, mh = b.get("k64"), b.get("main_hmac")
    return sid, idt, k64, mh


def _save_login_session(d: dict, ssk: bytes, zone: str, source: str, args, *,
                        env_profile: dict | None = None,
                        extra: dict | None = None) -> dict:
    geo = str(d.get("account_geographic_zone") or "").upper()
    holder = str(d.get("account_holder_country") or "").upper()
    cf = derive_cluster_fields(geo, holder, zone,
                               intl_data_default="US", intl_holder_default="US")
    cluster = cf["cluster"]
    ue = d.get("user_extra_info") if isinstance(d.get("user_extra_info"), dict) else {}
    id_token = ue.get("id_token") or d.get("id_token") or ""
    sess = {
        "sid": str(d.get("session") or ""), "id_token": id_token,
        "ssk_b64": base64.b64encode(ssk).decode("ascii"), "user_id": d.get("userid", ""),
        "nickname": d.get("nickname", ""), "device_id": DEFAULT_DEVICE_ID,
        "source": source, "created_at": int(time.time()),
        "cluster": cluster,
        "data_ctry": cf["data_ctry"],
        "holder_ctry": cf["holder_ctry"],
        "active_ctry": cf["active_ctry"],
    }
    for _k in ("device_password", "secure_session", "user_token", "red_id"):
        if d.get(_k):
            sess[_k] = d[_k]
    _, _, bk64, bmh = _boot_from_args(args)
    if bmh:
        sess["main_hmac"] = bmh
    if bk64:
        sess["k64"] = bk64 if isinstance(bk64, str) else bk64.hex()
    bs_path = getattr(args, "session", None) or getattr(args, "bootstrap_session", None)
    bb = None
    if bs_path and os.path.exists(bs_path):
        bb = load_session(bs_path)
        if bb.get("device_id"):
            sess["device_id"] = bb["device_id"]
        for _k in ("gid", "device_seed", "device_now_ms", "territory_hmac",
                   "android_id", "did", "tt_identity", "build", "cpu_abi", "launch_id",
                   "tiny_k32", "tiny_key16", "tiny_iv16", "tiny_s64", "tiny_s_hex",
                   "tiny_counter") + ENV_SESSION_KEYS + MODEL_SESSION_KEYS:
            if bb.get(_k) is not None:
                sess[_k] = bb[_k]
    # Persist the resolved fingerprint mode so later CLI calls on this session
    # never drift when the environment variable changes (explicit CLI flag wins).
    sess["fingerprint_mode"] = _resolve_fp_mode(args, bb)
    if isinstance(env_profile, dict):
        for _k in ("env_region", "channel", "origin_channel", "overseas_channel",
                   "tz", "lang", "dlang", "mlanguage", "build", "cpu_abi"):
            if env_profile.get(_k) is not None and env_profile.get(_k) != "":
                sess[_k] = env_profile[_k]
    if isinstance(extra, dict):
        for _k, _v in extra.items():
            if _v is not None:
                sess[_k] = _v
    if args.out:
        _write_json(args.out, sess)
    return sess


def _boot_identity(args):
    """Resolve bootstrap + (virtual) device identity for SMS endpoints.

    Keeps send-code/sms-login on the same virtual device as the bootstrap
    guest session instead of silently using the old Pixel 5 device.
    """
    sid, idt, k64, mh = _boot_from_args(args)
    device_id = DEFAULT_DEVICE_ID
    device_seed = None
    device_now_ms = None
    model_preset = None
    boot_gid = None
    boot_uid = None
    boot = None
    android_id = _fallback_android_id(device_id)
    install_time = _fallback_install_time(device_id)
    android_version = "34"
    bs = getattr(args, "bootstrap_session", None) or getattr(args, "session", None)
    tiny = None
    fp_mode = _resolve_fp_mode(args, None)
    if bs and os.path.exists(bs):
        b = load_session(bs)
        boot = b
        fp_mode = _resolve_fp_mode(args, b)
        device_id = b.get("device_id") or device_id
        device_seed = b.get("device_seed")
        device_now_ms = b.get("device_now_ms")
        model_preset = b.get("model_preset")
        boot_gid = b.get("gid")
        boot_uid = b.get("user_id")
        boot_ep = _session_env_profile(b)
        android_id = b.get("android_id") or _fallback_android_id(device_id)
        install_time = _fallback_install_time(device_id)
        if b.get("android_sdk"):
            android_version = str(b["android_sdk"])
        elif model_preset:
            try:
                android_version = VD.get_model_profile(model_preset)["android_version"]
            except Exception:
                pass
        if device_seed:
            try:
                from xhs_virtual_device import VirtualDevice
                _dev = VirtualDevice.generate(
                    seed=device_seed, model_preset=model_preset,
                    now_ms=device_now_ms or int(time.time() * 1000),
                    env_region=(boot_ep or {}).get("env_region"),
                    channel=(boot_ep or {}).get("channel"),
                    holder_ctry=b.get("holder_ctry"),
                    uis=b.get("uis"),
                    fingerprint_mode=fp_mode,
                    build_code=(b.get("build") or getattr(args, "build_code", None) or None),
                    cpu_abi=(b.get("cpu_abi") or getattr(args, "cpu_abi", None) or None),
                    android_version=b.get("android_version_override") or None)
                android_id = b.get("android_id") or _dev.android_id
                android_version = str(b.get("android_sdk") or _dev.android_version_str)
                if _dev.install_ms:
                    install_time = time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.gmtime(_dev.install_ms / 1000.0))
            except Exception:
                pass
        if device_seed or boot_gid or device_id != DEFAULT_DEVICE_ID or model_preset:
            _b_keys, _b_shex, _b_cnt = extract_session_keys(b)
            tiny = PureTinyAdapter(device_id=device_id, gid=boot_gid, seed=device_seed,
                                   logged_in=True,
                                   counter_start=(_b_cnt if _b_cnt is not None else 165),
                                   device_now_ms=device_now_ms,
                                   u=b.get("profile_u") or boot_uid or None,
                                   model_preset=model_preset,
                                   env_region=(boot_ep or {}).get("env_region"),
                                   channel=(boot_ep or {}).get("channel"),
                                   holder_ctry=b.get("holder_ctry"),
                                   uis=b.get("uis"),
                                   fingerprint_mode=fp_mode,
                                   build_code=(b.get("build") or getattr(args, "build_code", None) or None),
                                   cpu_abi=(b.get("cpu_abi") or getattr(args, "cpu_abi", None) or None),
                                   android_version=b.get("android_version_override") or None,
                                   keys=_b_keys, s_hex=_b_shex)
    if tiny is None:
        tiny = PureTinyAdapter(device_id=device_id, logged_in=True,
                               fingerprint_mode=fp_mode)
    return {"sid": sid, "idt": idt, "k64": k64, "mh": mh, "tiny": tiny,
            "device_id": device_id, "android_id": android_id,
            "android_version": android_version, "model_preset": model_preset,
            "install_time": install_time, "boot": boot, "device_seed": device_seed,
            "device_now_ms": device_now_ms, "gid": boot_gid, "user_id": boot_uid,
            "fingerprint_mode": fp_mode}


def cmd_activate(args) -> int:
    """纯 PC 虚拟设备冷启动激活（复用 xhs_pure_virtual_activate.run_virtual_activate）。

    W10：参数语义与 ``xhs_pure_virtual_activate.main()`` 完全一致 —— ``--gp-preset``
    只填充仍处于缺省占位态的字段，显式参数优先覆盖；未传时零变化。
    摘要输出不含明文 sid/ssk/k64/main_hmac（仅长度/布尔）。
    """
    import xhs_pure_virtual_activate as xva

    gp_preset = bool(getattr(args, "gp_preset", False))
    env_mode = args.env_mode
    host_cluster = args.host_cluster
    build_code = args.build_code
    cpu_abi = args.cpu_abi
    cold_ctry_source = args.cold_ctry_source
    include_s2_raw = args.include_s2
    omit_bp = bool(getattr(args, "omit_business_params", False))
    cookie_policy = args.cookie_policy
    if gp_preset:
        if env_mode in ("auto", ""):
            env_mode = "overseas"
        if not host_cluster:
            host_cluster = "intl"
        if not build_code:
            build_code = "9570903"
        if not cpu_abi:
            cpu_abi = "arm64-v8a"
        if not cold_ctry_source:
            cold_ctry_source = "sg_ae"
        if include_s2_raw == "auto":
            include_s2_raw = "off"
        omit_bp = True
        if cookie_policy == "session":
            cookie_policy = "none"
    include_s2 = False if include_s2_raw == "off" else (True if include_s2_raw == "on" else None)
    activate_channel = str(getattr(args, "activate_channel", "") or "")
    act_impersonate = "chrome131_android" if gp_preset else ""
    act_fp_mode = args.fingerprint_mode
    if gp_preset and act_fp_mode is None:
        act_fp_mode = "diverse"
    report, guest_session = xva.run_virtual_activate(
        seed=args.seed, model_preset=args.model_preset,
        android_version=getattr(args, "android_version", None),
        proxy=args.proxy, timeout=args.timeout, verbose=False,
        env_mode=env_mode, zone=args.zone,
        upload_profile=not args.no_profile_upload,
        fingerprint_mode=act_fp_mode,
        cookie_policy=cookie_policy,
        host_cluster=host_cluster,
        build_code=build_code,
        cpu_abi=cpu_abi,
        cold_ctry_source=cold_ctry_source,
        include_s2=include_s2,
        omit_business_params=omit_bp,
        activate_channel=activate_channel,
        impersonate=act_impersonate,
    )
    if args.out:
        _write_json(args.out, report)
    if report.get("ok") and guest_session:
        if args.session_out:
            _write_json(args.session_out, guest_session)
        _sid = str(guest_session.get("sid") or "")
        print(json.dumps({
            "ok": True, "seed": report["seed"],
            "model_preset": report.get("model_preset"),
            "device_label": report.get("device_label"),
            "device_model": report.get("device_model"),
            "device_id": report["device_id"],
            "gid": report.get("gid"),
            "sid_len": len(_sid), "has_sid": bool(_sid),
            "userid": guest_session.get("user_id"),
            "cluster": guest_session.get("cluster"),
            "build": guest_session.get("build"),
            "cpu_abi": guest_session.get("cpu_abi"),
            "gp_preset": gp_preset,
            "activate_channel": report.get("activate_channel", activate_channel),
            "fingerprint_mode": report.get("fingerprint_mode"),
            "profile_uploaded": report.get("profile_uploaded"),
            "territory_acquired": bool(report.get("territory_str")),
            "steps": {s["label"]: s["http"] for s in report.get("steps", [])},
            "session_out": args.session_out,
            "out": args.out,
        }, ensure_ascii=False))
        return 0
    print(json.dumps({"ok": False, "error": report.get("error"),
                      "steps": {s["label"]: s["http"] for s in report.get("steps", [])},
                      "out": args.out}, ensure_ascii=False))
    return 1


def cmd_relogin(args) -> int:
    """SID silent renewal: POST /api/sns/v4/user/login/device_password.

    Uses the session's stored ``user_id`` + current ``device_password`` (override with
    --user-id / --device-password) and the session itself as bootstrap context.
    On success saves the rotated session (new SID + new device_password).
    """
    import requests
    from xhs_login import decrypt_ssk, generate_keypair, is_decoy_406

    b = load_session(args.session)
    user_id = args.user_id or b.get("user_id") or ""
    dp = args.device_password or b.get("device_password") or ""
    if not user_id or not dp:
        print(json.dumps({"ok": False, "error": "session needs user_id + device_password "
                          "(or pass --user-id/--device-password)"}))
        return 2
    re_ep = _session_env_profile(b)
    dev_id_rl = b.get("device_id") or DEFAULT_DEVICE_ID
    fp_mode = _resolve_fp_mode(args, b)
    _rl_keys, _rl_shex, _rl_cnt = extract_session_keys(b)
    tiny = PureTinyAdapter(device_id=dev_id_rl,
                           gid=b.get("gid"), seed=b.get("device_seed"),
                           logged_in=True,
                           counter_start=(_rl_cnt if _rl_cnt is not None else 165),
                           device_now_ms=b.get("device_now_ms"),
                           u=b.get("profile_u") or user_id or None,
                           model_preset=b.get("model_preset"),
                           env_region=(re_ep or {}).get("env_region"),
                           channel=(re_ep or {}).get("channel"),
                           holder_ctry=b.get("holder_ctry"), uis=b.get("uis"),
                           fingerprint_mode=fp_mode,
                           build_code=b.get("build") or None,
                           cpu_abi=b.get("cpu_abi") or None,
                           android_version=b.get("android_version_override") or None,
                           keys=_rl_keys, s_hex=_rl_shex)
    priv, pub = generate_keypair()
    form = {
        "user_id": user_id, "device_password": dp,
        "idfa": "", "idfv": "", "android_id": b.get("android_id") or _fallback_android_id(dev_id_rl), "gaid": "",
        "oaid": "noNeedOnCreate", "pasteboard": "", "category": "",
        "android_version": str(b.get("android_sdk") or tiny.device.android_version_str), "mac": "",
        "attribution_id": "", "imei_encrypted": "",
        "ruleId": "1", "after_register": "false", "acct_group_id": "", "source": "unknown",
        "client_public_key_base64": pub,
    }
    body = urllib.parse.urlencode(form)
    cluster_rl = str(b.get("cluster") or "cn").strip().lower()
    edith_base_rl, base_source_rl = _resolve_edith_base(cluster_rl)
    host_warnings_rl: list[str] = []
    _append_host_warnings(host_warnings_rl, edith_base_rl, cluster_rl,
                          data_ctry=b.get("data_ctry"), active_ctry=b.get("active_ctry"))
    url = edith_base_rl + "/api/sns/v4/user/login/device_password"
    h = build_signed_headers(
        tiny, "POST", url, body, device_id=b["device_id"], sid=b["sid"], id_token=b["id_token"],
        xy_scene="fs=0&point=0", x_trace_page_current="app_loading_page",
        content_type="application/x-www-form-urlencoded",
        data_ctry=b["data_ctry"], holder_ctry=b["holder_ctry"], active_ctry=b["active_ctry"],
        k64=b.get("k64"), main_hmac=b.get("main_hmac"),
        did=b.get("did"), env_profile=re_ep, fingerprint_mode=fp_mode)
    r = requests.post(url, data=body.encode(), headers=h, timeout=args.timeout,
                      proxies=({"http": args.proxy, "https": args.proxy} if args.proxy else None))
    try:
        p = r.json()
    except Exception:
        p = {"_raw": r.text[:300]}
    d = p.get("data") if isinstance(p, dict) and isinstance(p.get("data"), dict) else {}
    ok = r.status_code == 200 and p.get("success") is True and bool(d.get("session"))
    relogin_diag, relogin_signals = _diag_fields(p if isinstance(p, dict) else {"_raw": p},
                                                 r.status_code, getattr(r, "headers", None),
                                                 phase="relogin")

    def _relogin_meta(step: str) -> dict:
        return {
            "step": step,
            "device_id": b.get("device_id") or "",
            "gid": b.get("gid") or "",
            "device_seed": b.get("device_seed") or "",
            "model_preset": b.get("model_preset") or "",
            "env_mode": (re_ep or {}).get("env_region") or "",
            "proxy": args.proxy or "",
            "fingerprint_mode": fp_mode,
        }

    relogin_identity = _identity_check([
        _relogin_meta("session_bootstrap"),
        _relogin_meta("device_password_relogin"),
    ])
    if not ok:
        rl_out = {"http": r.status_code, "decoy_406": is_decoy_406(r.status_code, r.text),
                  "code": p.get("code"), "success": p.get("success"), "msg": p.get("msg"),
                  "data_keys": list(d)[:8],
                  "cluster": cluster_rl, "edith_base": edith_base_rl,
                  "host_warnings": host_warnings_rl,
                  "response_signals": relogin_signals,
                  "risk_diagnosis": relogin_diag,
                  "identity_check": relogin_identity}
        code_val = p.get("code")
        try:
            code_int = int(code_val) if code_val is not None else None
        except Exception:
            code_int = None
        if relogin_diag.get("category") == "relogin_need_password_login" or code_int == -9143:
            rl_out["fallback_action"] = "password_login"
            rl_out["degraded_state"] = "RELOGIN_FALLBACK_PASSWORD"
            rl_out["hint"] = ("-9143 换设备请验证码登录：已标记降级 fallback_action=sms_login；"
                              "请重新使用密码登录（login），不要继续静默续期。")
        print(json.dumps(rl_out, ensure_ascii=False))
        return 2
    ssk = decrypt_ssk(priv, d["ssk"])
    zone = args.zone or ("1" if b.get("cluster") == "intl" else "86")
    sess = _save_login_session(d, ssk, zone, "offline_device_password_relogin", args)
    print(json.dumps({"http": r.status_code, "success": True, "sid": sess["sid"],
                      "user_id": sess["user_id"], "nickname": sess["nickname"],
                      "ssk_decrypted": len(ssk) == 32, "out": args.out,
                      "new_device_password": bool(d.get("device_password")),
                      "cluster": sess["cluster"],
                      "edith_base": edith_base_rl, "host_warnings": host_warnings_rl,
                      "response_signals": relogin_signals,
                      "risk_diagnosis": relogin_diag,
                      "identity_check": relogin_identity}, ensure_ascii=False))
    return 0


def _dp_relogin(sess: dict, timeout: float = 25.0, proxy: str | None = None) -> dict:
    """Silent SID renewal via device_password.  Returns {"ok":bool, "session": new dict|None, ...}."""
    import requests
    from xhs_login import decrypt_ssk, generate_keypair, is_decoy_406

    b = dict(sess)
    user_id = b.get("user_id") or ""
    dp = b.get("device_password") or ""
    if not user_id or not dp:
        return {"ok": False, "error": "session needs user_id + device_password"}
    re_ep = _session_env_profile(b)
    dev_id_rl = b.get("device_id") or DEFAULT_DEVICE_ID
    fp_mode = _resolve_fp_mode(None, b)
    _rl_keys, _rl_shex, _rl_cnt = extract_session_keys(b)
    tiny = PureTinyAdapter(device_id=dev_id_rl,
                           gid=b.get("gid"), seed=b.get("device_seed"),
                           logged_in=True,
                           counter_start=(_rl_cnt if _rl_cnt is not None else 165),
                           device_now_ms=b.get("device_now_ms"),
                           u=b.get("profile_u") or user_id or None,
                           model_preset=b.get("model_preset"),
                           env_region=(re_ep or {}).get("env_region"),
                           channel=(re_ep or {}).get("channel"),
                           holder_ctry=b.get("holder_ctry"), uis=b.get("uis"),
                           fingerprint_mode=fp_mode,
                           build_code=b.get("build") or None,
                           cpu_abi=b.get("cpu_abi") or None,
                           android_version=b.get("android_version_override") or None,
                           keys=_rl_keys, s_hex=_rl_shex)
    priv, pub = generate_keypair()
    form = {
        "user_id": user_id, "device_password": dp,
        "idfa": "", "idfv": "", "android_id": b.get("android_id") or _fallback_android_id(dev_id_rl), "gaid": "",
        "oaid": "noNeedOnCreate", "pasteboard": "", "category": "",
        "android_version": str(b.get("android_sdk") or tiny.device.android_version_str), "mac": "",
        "attribution_id": "", "imei_encrypted": "",
        "ruleId": "1", "after_register": "false", "acct_group_id": "", "source": "unknown",
        "client_public_key_base64": pub,
    }
    body = urllib.parse.urlencode(form)
    cluster_dp = str(b.get("cluster") or "cn").strip().lower()
    edith_base_dp, _base_src_dp = _resolve_edith_base(cluster_dp)
    host_warnings_dp: list[str] = []
    _append_host_warnings(host_warnings_dp, edith_base_dp, cluster_dp,
                          data_ctry=b.get("data_ctry"), active_ctry=b.get("active_ctry"))
    url = edith_base_dp + "/api/sns/v4/user/login/device_password"
    h = build_signed_headers(
        tiny, "POST", url, body, device_id=b["device_id"], sid=b.get("sid", ""), id_token=b.get("id_token", ""),
        xy_scene="fs=0&point=0", x_trace_page_current="app_loading_page",
        content_type="application/x-www-form-urlencoded",
        data_ctry=b.get("data_ctry", "CN"), holder_ctry=b.get("holder_ctry", "CN"),
        active_ctry=b.get("active_ctry", "CN"),
        k64=b.get("k64"), main_hmac=b.get("main_hmac"),
        did=b.get("did"), env_profile=re_ep, fingerprint_mode=fp_mode)
    try:
        r = requests.post(url, data=body.encode(), headers=h, timeout=timeout,
                          proxies=({"http": proxy, "https": proxy} if proxy else None))
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}",
                "host_warnings": host_warnings_dp}
    try:
        p = r.json()
    except Exception:
        p = {"_raw": r.text[:300]}
    d = p.get("data") if isinstance(p, dict) and isinstance(p.get("data"), dict) else {}
    ok = r.status_code == 200 and p.get("success") is True and bool(d.get("session"))
    if not ok:
        return {"ok": False, "http": r.status_code, "code": p.get("code"), "success": p.get("success"),
                "msg": p.get("msg"), "decoy_406": is_decoy_406(r.status_code, r.text),
                "edith_base": edith_base_dp, "host_warnings": host_warnings_dp}
    ssk = decrypt_ssk(priv, d["ssk"])
    geo = str(d.get("account_geographic_zone") or "").upper()
    holder = str(d.get("account_holder_country") or "").upper()
    cf = derive_cluster_fields(
        geo, holder, "",
        fallback_cluster=b.get("cluster"),
        fallback_data_ctry=b.get("data_ctry"),
        fallback_holder_ctry=b.get("holder_ctry"),
        intl_data_default="US", intl_holder_default="US",
    )
    cluster = cf["cluster"]
    ns = {
        "sid": str(d["session"]), "id_token": d["user_extra_info"]["id_token"],
        "ssk_b64": base64.b64encode(ssk).decode("ascii"), "user_id": d.get("userid", ""),
        "nickname": d.get("nickname", ""), "device_id": b.get("device_id") or DEFAULT_DEVICE_ID,
        "source": "offline_device_password_relogin", "created_at": int(time.time()),
        "cluster": cluster, "data_ctry": cf["data_ctry"],
        "holder_ctry": cf["holder_ctry"], "active_ctry": cf["active_ctry"],
        "fingerprint_mode": fp_mode,
    }
    for _k in ("device_password", "secure_session", "user_token"):
        if d.get(_k):
            ns[_k] = d[_k]
    for _k in ("k64", "main_hmac", "gid", "device_seed", "device_now_ms",
               "territory_hmac", "android_id", "did", "tt_identity",
               "build", "cpu_abi") + ENV_SESSION_KEYS + MODEL_SESSION_KEYS:
        if b.get(_k) is not None:
            ns[_k] = b[_k]
    return {"ok": True, "http": r.status_code, "session": ns, "ssk_decrypted": len(ssk) == 32,
            "edith_base": edith_base_dp, "host_warnings": host_warnings_dp}


def cmd_tt(args) -> int:
    s = OfflineSession(load_session(args.session), snap=args.snap, timeout=args.timeout,
                       proxy=args.proxy, session_path=args.session, impersonate=args.impersonate,
                       fingerprint_mode=getattr(args, "fingerprint_mode", None),
                       tt_policy=getattr(args, "tt_policy", None),
                       cookie_policy=getattr(args, "cookie_policy", "session"),
                       backend=getattr(args, "transport", "requests"))
    _apply_tt_device_id(s, args)
    p = s.fetch_tt(1 if args.force else 0, reason="force" if args.force else "manual")
    if args.out:
        _write_json(args.out, s.as_dict())
    # xy-tt is a credential: expose only a hash prefix + length (never token_head).
    print(json.dumps({"http": 200, "token_len": len(s.xy_tt), "expire_time": s.xy_tt_expire,
                      "expires_in_s": s.xy_tt_expire - int(time.time()),
                      "fresh_8h": is_fresh(s.xy_tt_expire),
                      "token_sha256_8": hashlib.sha256(s.xy_tt.encode("utf-8")).hexdigest()[:8]
                      if s.xy_tt else "",
                      "host_warnings": s.host_warnings,
                      "tt_policy": s.tt_policy,
                      "cookie_policy": s.cookie_policy,
                      "cookie_summary": s.cookie_summary_view()},
                     ensure_ascii=False))
    return 0


def cmd_api(args) -> int:
    s = OfflineSession(load_session(args.session), snap=args.snap, timeout=args.timeout,
                       proxy=args.proxy, session_path=args.session, impersonate=args.impersonate,
                       skip_tt=getattr(args, "skip_tt", False),
                       tt_policy=getattr(args, "tt_policy", None),
                       cookie_policy=getattr(args, "cookie_policy", "session"),
                       backend=getattr(args, "transport", "requests"),
                       fingerprint_mode=getattr(args, "fingerprint_mode", None))
    _apply_tt_device_id(s, args)
    preload_results = _preload_config_results(s, args)
    if args.command == "refresh-session":
        bases = [args.base] if args.base else None
        attempts = s.refresh_session(args.rule_id, bases)
        ok = any(a.get("status") == 200 and (a.get("summary") or {}).get("success") for a in attempts)
        print(json.dumps({
            "ok": ok, "attempts": attempts,
            "deprecated": True,
            "deprecated_note": ("[DEPRECATED: 404/500 死接口，真实 SID 续期请用 relogin "
                                "(/api/sns/v4/user/login/device_password)]"),
        }, ensure_ascii=False, indent=1))
        return 0 if ok else 1
    try:
        if args.command == "homefeed":
            r, p = s.homefeed(args.num, args.start)
            ids = extract_note_ids(p)
            summary = {"http": r.status_code, **_api_summary(p),
                       "count": len(p.get("data") or []) if isinstance(p, dict) else 0,
                       "note_ids": ids[:5]}
        elif args.command == "search":
            r, p = s.search(args.keyword, args.page, args.page_size)
            ids = extract_note_ids(p)
            summary = {"http": r.status_code, **_api_summary(p), "note_ids": ids[:8],
                       "items": len((p.get("data") or {}).get("items") or []) if isinstance(p, dict) and isinstance(p.get("data"), dict) else None}
        elif args.command == "detail":
            r, p = s.detail(args.note_id)
            summary = {"http": r.status_code, **_api_summary(p), "note_id": args.note_id}
        else:
            return 2
    except Exception as e:
        summary = {"ok": False, "error": f"{type(e).__name__}: {e}",
                   "host_warnings": s.host_warnings}
        if args.out:
            _write_json(args.out, {"summary": summary})
        print(json.dumps(summary, ensure_ascii=False, indent=1))
        return 1
    summary["host_warnings"] = s.host_warnings
    summary["tt_policy"] = s.tt_policy
    summary["cookie_policy"] = s.cookie_policy
    summary["cookie_summary"] = s.cookie_summary_view()
    if preload_results:
        summary["preload"] = preload_results
    if args.out:
        _write_json(args.out, {"summary": summary, "response": p})
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0 if r.status_code == 200 and summary.get("code") == 0 and summary.get("success") is True else 1


def cmd_soak(args) -> int:
    s = OfflineSession(load_session(args.session), snap=args.snap, timeout=args.timeout,
                       proxy=args.proxy, session_path=args.session, impersonate=args.impersonate,
                       skip_tt=getattr(args, "skip_tt", False),
                       tt_policy=getattr(args, "tt_policy", None),
                       cookie_policy=getattr(args, "cookie_policy", "session"),
                       backend=getattr(args, "transport", "requests"),
                       fingerprint_mode=getattr(args, "fingerprint_mode", None))
    _apply_tt_device_id(s, args)
    preload_results = _preload_config_results(s, args)
    report = {"started_at": int(time.time()), "sid": s.sid, "device_id": s.device_id,
              "cycles": [], "tt_refresh_events": s.tt_refresh_events, "summary": {}}
    keywords = ["咖啡", "美食", "旅行", "摄影", "健身"]
    tt_auto_event = None
    for i in range(args.cycles):
        cyc = {"cycle": i + 1, "ts": int(time.time()), "steps": []}
        if i == 1:
            # Force the normal freshness branch (not a full force-refresh): make
            # the cached token look within the 8h renewal window; the next
            # business call must call /api/sc/tt by itself.
            s.xy_tt_expire = int(time.time()) + 60
            cyc["simulate_tt_near_expiry"] = True
        before_events = len(s.tt_refresh_events)

        def step(name, fn, predicate):
            t0 = time.time()
            try:
                r, p = fn()
                ok = r.status_code == 200 and predicate(p)
                rec = {"step": name, "http": r.status_code, "ok": bool(ok), "ms": int((time.time() - t0) * 1000),
                       "summary": _api_summary(p)}
                return r, p, rec
            except Exception as e:
                rec = {"step": name, "ok": False, "error": f"{type(e).__name__}: {e}",
                       "ms": int((time.time() - t0) * 1000)}
                return None, None, rec

        _, hf, rec = step("homefeed", lambda: s.homefeed(args.num), lambda p: p.get("code") == 0 and p.get("success") is True)
        hf_ids = extract_note_ids(hf or {})
        rec["note_ids"] = hf_ids[:3]
        cyc["steps"].append(rec)
        if i == 1 and len(s.tt_refresh_events) > before_events:
            ev = s.tt_refresh_events[-1]
            tt_auto_event = {"cycle": i + 1, "trigger": "automatic_ensure_tt", **ev}
        kw = keywords[i % len(keywords)]
        _, sp, rec = step(f"search:{kw}", lambda: s.search(kw), lambda p: p.get("code") == 0 and p.get("success") is True)
        sp_ids = extract_note_ids(sp or {})
        rec["note_ids"] = sp_ids[:5]
        cyc["steps"].append(rec)
        nid = (hf_ids[0] if hf_ids else None) or (sp_ids[0] if sp_ids else None) or args.fallback_note
        rec = {"step": "detail", "note_id": nid, "ok": False}
        if nid:
            _, dp, rec = step("detail", lambda: s.detail(nid), lambda p: p.get("code") == 0 and p.get("success") is True)
        cyc["steps"].append(rec)
        if i == 0 or args.refresh_every_cycle:
            if getattr(s, "device_password", "") and getattr(s, "user_id", ""):
                # Real silent renewal: device_password relogin rotates SID + device_password.
                t0 = time.time()
                res = _dp_relogin(s.as_dict(), timeout=args.timeout, proxy=args.proxy)
                if res.get("ok"):
                    s = OfflineSession(res["session"], snap=args.snap, timeout=args.timeout,
                                       proxy=args.proxy, session_path=args.session,
                                       impersonate=args.impersonate,
                                       skip_tt=getattr(args, "skip_tt", False),
                                       tt_policy=getattr(args, "tt_policy", None),
                                       cookie_policy=getattr(args, "cookie_policy", "session"),
                                       backend=getattr(args, "transport", "requests"),
                                       fingerprint_mode=getattr(args, "fingerprint_mode", None))
                    # Persist the rotated SID/device_password immediately.  With
                    # --skip-tt no later fetch_tt() save would flush it.
                    s.save(args.session)
                    cyc["steps"].append({"step": "relogin", "ok": True,
                                         "ms": int((time.time() - t0) * 1000),
                                         "new_sid": s.sid,
                                         "new_device_password": bool(getattr(s, "device_password", ""))})
                else:
                    cyc["steps"].append({"step": "relogin", "ok": False,
                                         "ms": int((time.time() - t0) * 1000),
                                         "code": res.get("code"), "msg": res.get("msg"),
                                         "error": res.get("error")})
            else:
                ref = s.refresh_session(args.rule_id)
                cyc["refresh_session"] = ref
                cyc["steps"].append({"step": "refresh_session", "ok": any(a.get("status") == 200 and (a.get("summary") or {}).get("success") for a in ref), "attempts": ref})
        # Optional explicit periodic POST /api/sc/tt.  Even without this flag
        # the automatic branch is exercised on cycle 2 via ensure_tt().
        if args.tt_each_cycle and i % max(1, args.tt_every) == 0:
            t0 = time.time()
            try:
                parsed = s.fetch_tt(0, reason="scheduled_cycle")
                cyc["steps"].append({"step": "tt", "ok": True, "ms": int((time.time() - t0) * 1000),
                                     "token_len": len(s.xy_tt), "expire_time": s.xy_tt_expire,
                                     "expire_raw": parsed.get("expire_raw")})
            except Exception as e:
                cyc["steps"].append({"step": "tt", "ok": False, "ms": int((time.time() - t0) * 1000),
                                     "error": f"{type(e).__name__}: {e}"})
        report["cycles"].append(cyc)
        print(f"cycle {i+1}/{args.cycles}: " + " ".join(
            f"{x['step']}={'OK' if x.get('ok') else 'FAIL'}" for x in cyc["steps"]), flush=True)
        if i + 1 < args.cycles and args.interval > 0:
            time.sleep(args.interval)
    s.save()
    report["tt_refresh_events"] = s.tt_refresh_events
    report["tt_auto_renewal"] = tt_auto_event
    report["finished_at"] = int(time.time())
    steps = [x for c in report["cycles"] for x in c["steps"]]
    report["summary"] = {
        "cycles": args.cycles, "total_steps": len(steps),
        "ok_steps": sum(bool(x.get("ok")) for x in steps),
        "business_steps": sum(1 for x in steps if x["step"] in ("homefeed", "detail") or x["step"].startswith("search:")),
        "business_ok": sum(1 for x in steps if (x["step"] in ("homefeed", "detail") or x["step"].startswith("search:")) and x.get("ok")),
        "refresh_session_ok": any(x.get("ok") for x in steps if x["step"] == "refresh_session"),
        "relogin_ok": any(x.get("ok") for x in steps if x["step"] == "relogin"),
        "tt_refresh_count": len(s.tt_refresh_events),
        "tt_auto_renewal_verified": bool(tt_auto_event),
        "skip_tt": bool(getattr(s, "skip_tt", False)),
        "tt_policy": s.tt_policy,
        "cookie_policy": s.cookie_policy,
        "host_warnings": s.host_warnings,
        "cookie_summary": s.cookie_summary_view(),
        "preload": preload_results,
        "sign_calls": s.tiny.calls,
    }
    if args.out:
        _write_json(args.out, report)
    print(json.dumps(report["summary"], ensure_ascii=False, indent=1))
    return 0 if report["summary"]["business_ok"] == report["summary"]["business_steps"] and report["summary"]["business_steps"] > 0 else 1


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snap", default=DEFAULT_SNAP, help="已废弃：PureTinySigner 不读快照（保留仅为兼容旧命令行）")
    sub = ap.add_subparsers(dest="command", required=True)

    lg = sub.add_parser("login", help="离线口令登录并保存解密后的会话")
    lg.add_argument("--phone", required=True)
    lg.add_argument("--password", required=True)
    lg.add_argument("--zone", default="86")
    lg.add_argument("--bootstrap-session", default=None, help="已有会话 JSON（main shield 引导）")
    lg.add_argument("--bootstrap-sid", default="")
    lg.add_argument("--bootstrap-id-token", default="")
    lg.add_argument("--out", default=None)
    lg.add_argument("--timeout", type=float, default=25.0)
    lg.add_argument("--proxy", default=None)
    lg.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                    help="设备指纹模式（固定使用全随机独立指纹 diverse）")
    lg.set_defaults(func=cmd_login)

    ac = sub.add_parser(
        "activate",
        help="W10: 纯 PC 虚拟设备冷启动激活（复用 xhs_pure_virtual_activate.run_virtual_activate）")
    ac.add_argument("--seed", default=None,
                    help="虚拟设备种子；缺省=随机新种子（每次都是全新设备）")
    ac.add_argument("--preset", "--model-preset", dest="model_preset", default=None,
                    help="虚拟设备机型预设（默认 pixel5_android14；random/auto 随机挑主流机型）")
    ac.add_argument("--android-version", "--os", dest="android_version", default=None,
                    help="可选覆盖 Android 系统版本（11 / 12 / 12L / 13 / 14 / 15 或 API 30..35）")
    ac.add_argument("--env", dest="env_mode", default="auto",
                    choices=["auto", "cn", "overseas"],
                    help="设备环境模式：auto / cn / overseas(GooglePlay)")
    ac.add_argument("--zone", default="", help="可选目标区号（如 1 / 86），供 auto 判断海外参数")
    ac.add_argument("--proxy", default=None, help="可选 socks5h:// 或 http:// 代理")
    ac.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                    help="设备指纹模式（固定使用全随机独立指纹 diverse）")
    ac.add_argument("--no-profile-upload", action="store_true",
                    help="activate 后不上传 profile/android")
    ac.add_argument("--gp-preset", dest="gp_preset", action="store_true", default=False,
                    help="W10: 应用官方 GP 9570903 预设（rnote.com / build=9570903 / arm64-v8a / sg_ae / 无 s2 / 无 Cookie）")
    ac.add_argument("--host-cluster", "--cluster", dest="host_cluster", default="",
                    choices=["", "cn", "intl"],
                    help="W10: 显式覆盖激活域簇（空=沿用旧 xiaohongshu.com / cn / intl=rnote.com）")
    ac.add_argument("--build-code", dest="build_code", default="",
                    help="W10: 覆盖 build 版本码（如 9570903）")
    ac.add_argument("--cpu-abi", dest="cpu_abi", default="",
                    help="W10: 覆盖 cpu_abi（如 arm64-v8a）")
    ac.add_argument("--cold-ctry-source", dest="cold_ctry_source", default="",
                    choices=["", "sg_ae", "cn", "us", "intl"],
                    help="W10: 冷启动国家三元组来源（如 sg_ae 对应 SG/AE/\"\" → 落盘 AE/US/\"\"）")
    ac.add_argument("--include-s2", dest="include_s2", default="auto",
                    choices=["auto", "on", "off"],
                    help="W10: 激活阶段是否附带 x-mini-s2（auto/on/off）")
    ac.add_argument("--omit-business-params", dest="omit_business_params",
                    action="store_true", default=False,
                    help="W10: 激活请求省略 xy-business-params / xy-direction")
    ac.add_argument("--cookie-policy", dest="cookie_policy", default="session",
                    choices=["off", "none", "session", "persist"],
                    help="CookieStore 策略（默认 session；none/off 不发送 Cookie 请求头）")
    ac.add_argument("--activate-channel", dest="activate_channel", default="",
                    help="W10: user/activate 表单 channel（默认空串；GP 实验可显式传 GooglePlay）")
    ac.add_argument("--out", default=None, help="保存完整 JSON 报告")
    ac.add_argument("--session-out", default=None,
                    help="把 activate 下发的 guest session 存为 CLI bootstrap 会话 JSON")
    ac.add_argument("--timeout", type=float, default=30.0)
    ac.set_defaults(func=cmd_activate)

    rl = sub.add_parser("relogin", help="device_password 静默重登/续期（轮换 SID + device_password）")
    rl.add_argument("--session", required=True, help="含 user_id + device_password 的有效会话")
    rl.add_argument("--out", default=None, help="新会话输出（缺省原地覆盖 --session）")
    rl.add_argument("--zone", default=None, help="缺省按 cluster 推断（intl→1，cn→86）")
    rl.add_argument("--user-id", default=None)
    rl.add_argument("--device-password", default=None)
    rl.add_argument("--timeout", type=float, default=25.0)
    rl.add_argument("--proxy", default=None)
    rl.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                    help="设备指纹模式（固定使用全随机独立指纹 diverse）")
    rl.set_defaults(func=cmd_relogin)

    tt = sub.add_parser("tt", help="获取/强制刷新 xy-tt")
    tt.add_argument("--session", required=True)
    tt.add_argument("--force", action="store_true")
    tt.add_argument("--out", default=None)
    tt.add_argument("--snap", default=DEFAULT_SNAP, help="已废弃（PureTinySigner 不读快照）")
    tt.add_argument("--timeout", type=float, default=25.0)
    tt.add_argument("--proxy", default=None)
    tt.add_argument("--impersonate", default=None, help="curl_cffi TLS 指纹画像，如 safari172_ios")
    tt.add_argument("--tt-policy", dest="tt_policy", default=None,
                    choices=["auto", "off", "require"], help="xy-tt 三态策略（tt 子命令默认 require 语义）")
    tt.add_argument("--cookie-policy", dest="cookie_policy", default="session",
                    choices=["off", "session", "persist"], help="CookieStore 策略（默认 session）")
    tt.add_argument("--transport", dest="transport", default="requests",
                    choices=["requests", "curl_cffi"], help="HTTP 传输后端（默认 requests）")
    tt.add_argument("--tt-device-id", default=None,
                    help="本次 /api/sc/tt 使用的 device_id（真机 DEFAULT_DEVICE_ID 直走 captured；"
                         "其他设备自动 406 Xy-Ter-Str→K64 握手）")
    tt.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                    help="设备指纹模式（固定使用全随机独立指纹 diverse）")
    tt.set_defaults(func=cmd_tt)

    for name in ("refresh-session", "homefeed", "search", "detail"):
        p = sub.add_parser(
            name,
            help=("[DEPRECATED: 404/500 死接口，真实 SID 续期请用 relogin "
                   "(/api/sns/v4/user/login/device_password)]")
            if name == "refresh-session" else None,
        )
        p.add_argument("--session", required=True)
        p.add_argument("--out", default=None)
        p.add_argument("--snap", default=DEFAULT_SNAP, help="已废弃（PureTinySigner 不读快照）")
        p.add_argument("--timeout", type=float, default=25.0)
        p.add_argument("--proxy", default=None)
        p.add_argument("--impersonate", default=None, help="curl_cffi TLS 指纹画像")
        p.add_argument("--skip-tt", action="store_true",
                       help="不调用 /api/sc/tt，业务请求不带 xy-tt（服务端 tt 返回空 ts 的账号可直接跑）")
        p.add_argument("--tt-policy", dest="tt_policy", default=None,
                       choices=["auto", "off", "require"],
                       help="xy-tt 三态策略：auto 按需透传 / off 跳过 / require 无缓存时抓取")
        p.add_argument("--cookie-policy", dest="cookie_policy", default="session",
                       choices=["off", "session", "persist"], help="CookieStore 策略（默认 session）")
        p.add_argument("--transport", dest="transport", default="requests",
                       choices=["requests", "curl_cffi"], help="HTTP 传输后端（默认 requests）")
        p.add_argument("--preload-config", dest="preload_config", action="store_true",
                       help="启动时按预加载钩子请求 /api/sns/v1/system_service/config（默认关闭）")
        p.add_argument("--no-preload-config", dest="preload_config", action="store_false",
                       help="关闭启动预加载（默认）")
        if name == "refresh-session":
            p.add_argument("--rule-id", type=int, default=0)
            p.add_argument("--base", default=None)
        elif name == "homefeed":
            p.add_argument("--num", type=int, default=18)
            p.add_argument("--start", type=int, default=0)
        elif name == "search":
            p.add_argument("--keyword", required=True)
            p.add_argument("--page", type=int, default=1)
            p.add_argument("--page-size", type=int, default=20)
        elif name == "detail":
            p.add_argument("--note-id", required=True)
        if name in ("homefeed", "search", "detail"):
            p.add_argument("--tt-device-id", default=None,
                           help="本次 xy-tt 续期使用的 device_id（自动 406 Xy-Ter-Str→K64 握手）")
        p.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                       help="设备指纹模式（固定使用全随机独立指纹 diverse）")
        p.set_defaults(preload_config=False)
        p.set_defaults(func=cmd_api)

    sk = sub.add_parser("soak", help="持续循环 homefeed/search/detail + xy-tt 自动续期 + relogin"
                                     "（refresh_session 已废弃：404/500 死接口，真实 SID 续期用 relogin）")
    sk.add_argument("--session", required=True)
    sk.add_argument("--cycles", type=int, default=3)
    sk.add_argument("--interval", type=float, default=2.0)
    sk.add_argument("--num", type=int, default=18)
    sk.add_argument("--keyword", default="咖啡")
    sk.add_argument("--fallback-note", default=None)
    sk.add_argument("--rule-id", type=int, default=0)
    sk.add_argument("--refresh-every-cycle", action="store_true")
    sk.add_argument("--tt-each-cycle", action="store_true")
    sk.add_argument("--tt-every", type=int, default=1)
    sk.add_argument("--out", default=None)
    sk.add_argument("--snap", default=DEFAULT_SNAP, help="已废弃（PureTinySigner 不读快照）")
    sk.add_argument("--timeout", type=float, default=25.0)
    sk.add_argument("--proxy", default=None)
    sk.add_argument("--impersonate", default=None, help="curl_cffi TLS 指纹画像")
    sk.add_argument("--skip-tt", action="store_true",
                    help="不调用 /api/sc/tt，业务请求不带 xy-tt（跳过 tt 自动续期，仅验证业务）")
    sk.add_argument("--tt-policy", dest="tt_policy", default=None,
                    choices=["auto", "off", "require"],
                    help="xy-tt 三态策略：auto 按需透传 / off 跳过 / require 无缓存时抓取")
    sk.add_argument("--cookie-policy", dest="cookie_policy", default="session",
                    choices=["off", "session", "persist"], help="CookieStore 策略（默认 session）")
    sk.add_argument("--transport", dest="transport", default="requests",
                    choices=["requests", "curl_cffi"], help="HTTP 传输后端（默认 requests）")
    sk.add_argument("--preload-config", dest="preload_config", action="store_true",
                    help="启动时按预加载钩子请求 /api/sns/v1/system_service/config（默认关闭）")
    sk.add_argument("--no-preload-config", dest="preload_config", action="store_false",
                    help="关闭启动预加载（默认）")
    sk.add_argument("--tt-device-id", default=None,
                    help="xy-tt 续期使用的 device_id（自动 406 Xy-Ter-Str→K64 握手）")
    sk.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                    help="设备指纹模式（固定使用全随机独立指纹 diverse）")
    sk.set_defaults(preload_config=False)
    sk.set_defaults(func=cmd_soak)

    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
