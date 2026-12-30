#!/usr/bin/env python3
"""Session-scoped HTTP transport for the pure-PC client.

Design: analysis/verify_routing_session_transport_2026-12-28.md §5 + §6.2
  * ONE requests.Session / curl_cffi.Session per XhsTransport instance
    (connection-pool reuse + cookie jar).
  * Host-bucketed CookieStore (see xhs_session_jar.py) auto-injects the Cookie
    header for the target host; a caller-supplied Cookie header is always
    respected (cookie_source="caller").
  * Signed-URL fidelity: `preserve_url=True` keeps the exact caller URL bytes
    (`prepare_request` + `prep.url = url`), so shield / x-mini-sig path+query
    ordering is never rewritten.
  * Optional backend plugin: "requests" (default) | "curl_cffi" (TLS
    impersonate), with graceful fallback to requests.
  * No network on import/construction. Preload hooks are DEFAULT OFF and can be
    fully offline-mocked via `_sess` / FakeSession.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from xhs_session_jar import (  # noqa: E402
    DEFAULT_COOKIE_HOST_ALLOWLIST,
    DEFAULT_COOKIE_NAME_ALLOWLIST,
    CookieStore,
    normalize_cookie_host,
)

# Base URLs used by the explicit preload hook (mirrors xhs_login.HOST_CLUSTERS
# without importing the heavy login/sign modules).
_PRELOAD_HOST_CLUSTERS: dict[str, dict[str, str]] = {
    "cn": {
        "edith": "https://edith.xiaohongshu.com",
        "www": "https://www.xiaohongshu.com",
    },
    "intl": {
        "edith": "https://edith.rnote.com",
        "www": "https://www.rnote.com",
    },
}

_TRANSPORT_KEYS = ("backend", "impersonate", "proxy_url", "cookie_policy")


@dataclass
class TransportConfig:
    backend: str = "requests"
    impersonate: str | None = None
    proxy_url: str = ""
    timeout: float = 25.0
    verify: bool = True
    cookie_policy: str = "session"
    cookie_name_allowlist: tuple[str, ...] = DEFAULT_COOKIE_NAME_ALLOWLIST
    cookie_host_allowlist: tuple[str, ...] = DEFAULT_COOKIE_HOST_ALLOWLIST
    max_retries: int = 0
    pool_maxsize: int = 10
    cookie_key_env: str = "XHS_COOKIE_KEY"


@dataclass
class TransportResponse:
    status: int = 0
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    redacted_headers: dict[str, str] = field(default_factory=dict)
    json_data: Any = None
    elapsed_ms: int = 0
    backend: str = "requests"
    url: str = ""


def _proxy_dict(proxy_url: str) -> dict[str, str] | None:
    p = str(proxy_url or "").strip()
    if not p:
        return None
    return {"http": p, "https": p}


def _build_requests_session(cfg: TransportConfig):
    import requests  # type: ignore

    s = requests.Session()
    proxies = _proxy_dict(cfg.proxy_url)
    if proxies:
        s.trust_env = False
        s.proxies = proxies
    if not cfg.verify:
        s.verify = False
    try:
        from requests.adapters import HTTPAdapter

        adapter = HTTPAdapter(
            pool_connections=4,
            pool_maxsize=int(cfg.pool_maxsize or 10),
            max_retries=int(cfg.max_retries or 0),
        )
        s.mount("https://", adapter)
        s.mount("http://", adapter)
    except Exception:
        pass
    return s


def _build_curl_cffi_session(cfg: TransportConfig, warn: Callable[[str], None]):
    """Try the optional curl_cffi backend (probing dynamic/tools/curl_cffi_pkg)."""
    try:
        pkg = os.path.join(_ROOT, "dynamic", "tools", "curl_cffi_pkg")
        if os.path.isdir(pkg) and pkg not in sys.path:
            sys.path.insert(0, pkg)
        from curl_cffi import requests as cffi_requests  # type: ignore

        proxies = _proxy_dict(cfg.proxy_url)
        sess_kw: dict[str, Any] = {}
        if cfg.impersonate:
            sess_kw["impersonate"] = cfg.impersonate
            # Keep TLS/HTTP2 fingerprint of impersonate without injecting desktop/browser
            # HTTP headers (sec-ch-ua / sec-fetch-* / accept-language) into Android API calls.
            sess_kw["default_headers"] = False
        if proxies:
            sess_kw["trust_env"] = False
        try:
            s = cffi_requests.Session(**sess_kw)
        except TypeError:
            sess_kw.pop("default_headers", None)
            sess_kw.pop("trust_env", None)
            s = cffi_requests.Session(**sess_kw)
        if proxies:
            try:
                s.proxies = proxies
            except Exception:
                pass
        return s
    except Exception as exc:
        warn(
            f"xhs_transport: curl_cffi backend unavailable ({type(exc).__name__}); "
            "falling back to requests"
        )
        return None


def _redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    try:
        from xhs_net_utils import redact_response_headers

        return redact_response_headers(headers)
    except Exception:
        return {str(k).lower(): "<redacted>" if "cookie" in str(k).lower() else str(v)
                for k, v in (headers or {}).items()}


class XhsTransport:
    """Unified session-scoped transport (no network at import/construction)."""

    def __init__(
        self,
        cfg: TransportConfig | None = None,
        *,
        _sess=None,
        _jar: CookieStore | None = None,
        on_warn: Callable[[str], None] | None = None,
    ):
        self.cfg = cfg if isinstance(cfg, TransportConfig) else (cfg or TransportConfig())
        self._sess = _sess
        self._own_sess = _sess is None
        self._jar: CookieStore | None = _jar
        self._on_warn = on_warn
        self.warnings: list[str] = []
        self._backend = "curl_cffi" if str(self.cfg.backend or "").strip().lower() == "curl_cffi" else "requests"
        if _sess is not None:
            mod = type(_sess).__module__ or ""
            if "curl_cffi" in mod:
                self._backend = "curl_cffi"
        self._opened = _sess is not None
        self._requests = 0
        self._reused = 0
        self._cookie_sources: dict[str, int] = {"jar": 0, "caller": 0, "none": 0}

    # ---- warnings --------------------------------------------------------
    def _warn(self, msg: str) -> None:
        text = str(msg)
        if text not in self.warnings:
            self.warnings.append(text)
        cb = self._on_warn
        if cb is not None:
            try:
                cb(text)
            except Exception:
                pass

    # ---- lifecycle -------------------------------------------------------
    def open(self) -> "XhsTransport":
        if self._sess is not None:
            self._opened = True
            return self
        backend = str(self.cfg.backend or "requests").strip().lower()
        if backend == "curl_cffi":
            sess = _build_curl_cffi_session(self.cfg, self._warn)
            if sess is not None:
                self._sess = sess
                self._backend = "curl_cffi"
                self._own_sess = True
                self._opened = True
                return self
        self._sess = _build_requests_session(self.cfg)
        self._backend = "requests"
        self._own_sess = True
        self._opened = True
        return self

    def close(self) -> None:
        sess = self._sess
        self._sess = None
        self._opened = False
        if sess is not None and hasattr(sess, "close"):
            try:
                sess.close()
            except Exception:
                pass

    def __enter__(self) -> "XhsTransport":
        return self.open()

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- cookie helpers --------------------------------------------------
    @property
    def jar(self) -> CookieStore | None:
        return self._jar

    def _clear_sess_cookies(self, sess) -> bool:
        """Best-effort clear of the underlying session's cookie jar (Bug B).

        ``requests.Session.cookies`` is a hidden egress channel: even with
        ``cookie_policy="off"`` it remembered Set-Cookie values and replayed
        them on the next request, and in ``session``/``persist`` mode it could
        carry non-allow-listed cookies around the ``CookieStore``.  The
        ``CookieStore`` (or an explicit caller ``Cookie`` header) must be the
        ONLY cookie source, so the underlying jar is wiped before send and
        again after absorbing the response.  FakeSession / adapters without a
        callable ``clear()`` are left untouched.
        """
        try:
            jar = getattr(sess, "cookies", None)
        except Exception:
            return False
        if jar is None:
            return False
        clear = getattr(jar, "clear", None)
        if not callable(clear):
            return False
        try:
            clear()
            return True
        except Exception:
            return False

    def _host_of(self, url: str) -> str:
        try:
            return normalize_cookie_host(urllib.parse.urlsplit(str(url)).hostname or "")
        except Exception:
            return ""

    def _raw_headers_of(self, raw_resp) -> tuple[dict[str, str], list[str]]:
        """Return (lowercase headers dict, list of raw Set-Cookie values)."""
        out: dict[str, str] = {}
        set_cookie_vals: list[str] = []
        rh = getattr(raw_resp, "headers", None)
        items: list[tuple[Any, Any]] = []
        if rh is not None:
            if hasattr(rh, "items"):
                try:
                    items = list(rh.items())
                except Exception:
                    items = []
            elif isinstance(rh, (list, tuple)):
                items = list(rh)
        for k, v in items:
            kl = str(k).lower()
            if kl == "set-cookie":
                if isinstance(v, (list, tuple)):
                    vals = [str(x) for x in v]
                else:
                    vals = [str(v)]
                set_cookie_vals.extend(vals)
                out[kl] = ", ".join(vals)
            else:
                out[kl] = str(v)
        # requests/urllib3: raw.headers supports getlist (true multi Set-Cookie)
        try:
            raw_obj = getattr(raw_resp, "raw", None)
            r_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
            if r_hdrs is not None and hasattr(r_hdrs, "getlist"):
                vals = r_hdrs.getlist("Set-Cookie") or []
                vals = [str(x) for x in vals if x is not None]
                if vals:
                    set_cookie_vals = vals
                    out["set-cookie"] = ", ".join(vals)
        except Exception:
            pass
        return out, set_cookie_vals

    # ---- core ------------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        timeout: float | None = None,
        follow_redirects: bool = True,
        preserve_url: bool = True,
    ) -> TransportResponse:
        t0 = time.perf_counter()
        if self._sess is None:
            self.open()
        sess = self._sess
        req_method = str(method or "GET").upper()
        hdrs: dict[str, str] = dict(headers or {})
        host = self._host_of(url)

        # (1) Cookie header: caller wins; otherwise inject from the host bucket.
        caller_cookie_key = None
        for k in hdrs:
            if str(k).lower() == "cookie":
                caller_cookie_key = k
                break
        if caller_cookie_key is not None:
            cookie_source = "caller"
        else:
            cookie_header = ""
            if self._jar is not None:
                try:
                    cookie_header = self._jar.cookie_header(host)
                except Exception as exc:
                    self._warn(f"cookie_header_failed: {type(exc).__name__}")
                    cookie_header = ""
            if cookie_header:
                hdrs["cookie"] = cookie_header
                cookie_source = "jar"
            else:
                cookie_source = "none"
        self._cookie_sources[cookie_source] = self._cookie_sources.get(cookie_source, 0) + 1

        # (1b) Bug B: wipe the underlying session cookie jar before sending so
        # no implicit cookie can ride along (cookie_policy=="off" or otherwise).
        self._clear_sess_cookies(sess)

        timeout_val = float(self.cfg.timeout if timeout is None else timeout)

        # (2) Send through the ONE shared session.
        raw_resp = None
        if self._backend == "requests" and hasattr(sess, "prepare_request") and hasattr(sess, "send"):
            import requests as _rq  # type: ignore

            req = _rq.Request(method=req_method, url=url, headers=hdrs, data=body)
            prep = sess.prepare_request(req)
            if preserve_url:
                # Keep the exact caller URL string: signed path/query bytes untouched.
                prep.url = url
            send_kwargs: dict[str, Any] = {
                "timeout": timeout_val,
                "allow_redirects": bool(follow_redirects),
            }
            proxies = _proxy_dict(self.cfg.proxy_url)
            if proxies:
                send_kwargs["proxies"] = proxies
            if not self.cfg.verify:
                send_kwargs["verify"] = False
            try:
                raw_resp = sess.send(prep, **send_kwargs)
            except TypeError:
                send_kwargs.pop("proxies", None)
                send_kwargs.pop("verify", None)
                raw_resp = sess.send(prep, **send_kwargs)
        else:
            call_kwargs: dict[str, Any] = {
                "headers": hdrs,
                "data": body,
                "timeout": timeout_val,
                "allow_redirects": bool(follow_redirects),
            }
            if self._backend == "curl_cffi" and "curl_cffi" in (type(sess).__module__ or ""):
                if preserve_url:
                    call_kwargs["quote"] = False
                _ae_val = next(
                    (str(v) for k, v in hdrs.items() if str(k).lower() == "accept-encoding" and v),
                    None,
                )
                if _ae_val:
                    call_kwargs["accept_encoding"] = _ae_val
            try:
                raw_resp = sess.request(req_method, url, **call_kwargs)
            except TypeError:
                call_kwargs.pop("allow_redirects", None)
                call_kwargs.pop("quote", None)
                call_kwargs.pop("accept_encoding", None)
                raw_resp = sess.request(req_method, url, **call_kwargs)

        # (3) Normalize the response.
        status = int(getattr(raw_resp, "status_code", getattr(raw_resp, "status", 0)) or 0)
        text = getattr(raw_resp, "text", None)
        if text is None:
            content = getattr(raw_resp, "content", b"")
            if isinstance(content, (bytes, bytearray)):
                text = content.decode("utf-8", "replace")
            else:
                text = str(content or "")
        text = str(text)
        raw_headers, set_cookie_vals = self._raw_headers_of(raw_resp)
        redacted = _redact_headers(raw_headers)

        # (4) Absorb Set-Cookie into the host-bucketed store, then wipe the
        # underlying session jar again (Bug B: CookieStore is the single source).
        if self._jar is not None:
            try:
                if set_cookie_vals:
                    self._jar.update_from_response(host, set_cookie_vals)
                jar_attr = getattr(sess, "cookies", None)
                if jar_attr is not None and hasattr(jar_attr, "get_dict"):
                    # Only sync real requests-style jars (FakeSession may not have one).
                    type_mod = type(jar_attr).__module__ or ""
                    if "fake" not in type_mod.lower() and not str(type(jar_attr).__name__).lower().startswith("fake"):
                        # Host-filtered (Bug A): a cookie scoped to another host
                        # is rejected instead of leaking into this host's bucket.
                        self._jar.update_from_requests_jar(host, jar_attr)
            except Exception as exc:
                self._warn(f"cookie_update_failed: {type(exc).__name__}")
        self._clear_sess_cookies(sess)

        json_data = None
        stripped = text.lstrip()
        if stripped[:1] in ("{", "["):
            try:
                json_data = json.loads(text)
            except Exception:
                json_data = None

        # (5) Stats: count reuse of the same underlying session.
        if self._requests > 0:
            self._reused += 1
        self._requests += 1

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        return TransportResponse(
            status=status,
            text=text,
            headers=raw_headers,
            redacted_headers=redacted,
            json_data=json_data,
            elapsed_ms=elapsed_ms,
            backend=self._backend,
            url=str(url),
        )

    # ---- observation (redacted) -----------------------------------------
    def stats(self) -> dict:
        jar_hosts: list[str] = []
        if self._jar is not None:
            try:
                jar_hosts = list(self._jar.hosts())
            except Exception:
                jar_hosts = []
        return {
            "backend": self._backend,
            "requests": self._requests,
            "connections_reused": self._reused,
            "session_reused": bool(self._reused > 0),
            "cookie_hosts": jar_hosts,
            "cookie_policy": self.cfg.cookie_policy,
            "impersonate": self.cfg.impersonate,
            "cookie_source_counts": dict(self._cookie_sources),
        }

    def export_jar_summary(self) -> dict:
        if self._jar is None:
            return {}
        try:
            return self._jar.summary_view()
        except Exception:
            return {}


def build_transport(
    cfg: TransportConfig | None = None,
    *,
    on_warn: Callable[[str], None] | None = None,
    cookie_store: CookieStore | None = None,
    _sess=None,
) -> XhsTransport:
    """Build an XhsTransport; curl_cffi unavailable/unsupported -> graceful fallback."""
    cfg = cfg if isinstance(cfg, TransportConfig) else (cfg or TransportConfig())
    warn = on_warn if on_warn is not None else (lambda m: None)

    sess = _sess
    backend = "requests"
    if sess is None:
        if str(cfg.backend or "requests").strip().lower() == "curl_cffi":
            sess = _build_curl_cffi_session(cfg, warn)
            if sess is not None:
                backend = "curl_cffi"
            else:
                sess = _build_requests_session(cfg)
                backend = "requests"
        else:
            sess = _build_requests_session(cfg)
    else:
        mod = type(sess).__module__ or ""
        backend = "curl_cffi" if "curl_cffi" in mod else "requests"

    jar = cookie_store
    if jar is None:
        jar = CookieStore(
            host_allowlist=cfg.cookie_host_allowlist,
            name_allowlist=cfg.cookie_name_allowlist,
            policy=cfg.cookie_policy,
            key_env=cfg.cookie_key_env,
            on_warn=warn,
        )
    tr = XhsTransport(cfg, _sess=sess, _jar=jar, on_warn=warn)
    tr._backend = backend
    return tr


# F11（W2-A §6.2）：启动预热端点表。minimal = 旧默认（仅 config，enabled 默认 False）；
# extended = 真机启动序列 7 个端点（同样 enabled 默认 False，需显式开启）。
PRELOAD_ENDPOINT_CONFIG = "/api/sns/v1/system_service/config?launchtimes=1"
PRELOAD_ENDPOINTS_MINIMAL = (PRELOAD_ENDPOINT_CONFIG,)
PRELOAD_ENDPOINTS_EXTENDED = (
    "/api/sns/v1/system/switch_config",
    "/api/sns/v1/system_service/config?launchtimes=1",
    "/api/sns/v1/system_service/launch",
    "/api/sns/v3/system_service/flag_exp",
    "/api/sns/thoth/decision/result",
    "/api/sns/v1/system_service/signal_report",
    "/api/sns/v2/system_service/device/regist",
)
PRELOAD_PROFILES = ("minimal", "extended")


@dataclass
class PreloadPlan:
    """Offline-declarable list of warm-up requests. Never triggered automatically.

    ``profile``："minimal"（默认，仅 config?launchtimes=1）或 "extended"
    （PRELOAD_ENDPOINTS_EXTENDED 的 7 个端点）。仅当未显式传 ``endpoints`` 时按 profile
    取默认列表；``enabled`` 恒默认 False（不自动触发）。
    """

    endpoints: list[str] = field(default_factory=list)
    host_key: str = "edith"
    cluster: str = "cn"
    timeout: float = 8.0
    enabled: bool = False
    dry_run: bool = True
    profile: str = "minimal"

    def __post_init__(self) -> None:
        prof = str(self.profile or "minimal").strip().lower()
        self.profile = prof if prof in PRELOAD_PROFILES else "minimal"
        if not self.endpoints:
            self.endpoints = list(
                PRELOAD_ENDPOINTS_EXTENDED if self.profile == "extended"
                else PRELOAD_ENDPOINTS_MINIMAL
            )


def preload_endpoints_for(profile: str | None = None) -> list[str]:
    """Return a fresh endpoint list for ``profile`` ('minimal' default / 'extended')."""
    prof = str(profile or "minimal").strip().lower()
    return list(PRELOAD_ENDPOINTS_EXTENDED if prof == "extended" else PRELOAD_ENDPOINTS_MINIMAL)


def _build_preload_url(plan: PreloadPlan, endpoint: str) -> str:
    ep = str(endpoint or "")
    if ep.startswith("http://") or ep.startswith("https://"):
        return ep
    cluster = str(getattr(plan, "cluster", "cn") or "cn").strip().lower()
    host_key = str(getattr(plan, "host_key", "edith") or "edith").strip().lower()
    base = _PRELOAD_HOST_CLUSTERS.get(cluster, _PRELOAD_HOST_CLUSTERS["cn"]).get(
        host_key, "https://edith.xiaohongshu.com"
    )
    if not ep.startswith("/"):
        ep = "/" + ep
    return base + ep


def preload_config_hooks(
    transport: XhsTransport,
    plan: PreloadPlan,
    *,
    sign_fn: Callable[[str, str], dict[str, str]] | None = None,
    url_builder: Callable | None = None,
    on_result: Callable[[str, dict], None] | None = None,
) -> list[dict]:
    """Optional startup preload. Returns [{endpoint, skipped/reason/status/ms}].

    Skipped (no network) unless plan.enabled and not plan.dry_run and sign_fn given.
    """
    results: list[dict] = []
    endpoints = list(getattr(plan, "endpoints", None) or [])
    if not endpoints:
        endpoints = preload_endpoints_for(getattr(plan, "profile", "minimal"))
    for ep in endpoints:
        ep_s = str(ep)
        if not bool(getattr(plan, "enabled", False)):
            results.append({"endpoint": ep_s, "skipped": True, "reason": "disabled"})
            continue
        if bool(getattr(plan, "dry_run", True)):
            results.append({"endpoint": ep_s, "skipped": True, "reason": "dry_run"})
            continue
        if sign_fn is None:
            results.append({"endpoint": ep_s, "skipped": True, "reason": "no_signer"})
            continue
        url = ""
        try:
            if url_builder is not None:
                try:
                    url = str(url_builder(plan, ep_s) or "")
                except TypeError:
                    url = str(url_builder(ep_s) or "")
            if not url:
                url = _build_preload_url(plan, ep_s)
            headers = sign_fn("GET", url) or {}
            timeout = float(getattr(plan, "timeout", 8.0) or 8.0)
            resp = transport.request("GET", url, headers=headers, timeout=timeout)
            item = {
                "endpoint": ep_s,
                "url": url,
                "skipped": False,
                "status": resp.status,
                "elapsed_ms": resp.elapsed_ms,
                "redacted_headers": resp.redacted_headers,
            }
        except Exception as exc:
            item = {
                "endpoint": ep_s,
                "url": url,
                "skipped": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
        results.append(item)
        if on_result is not None:
            try:
                on_result(item.get("url") or ep_s, item)
            except Exception:
                pass
    return results


__all__ = [
    "TransportConfig",
    "TransportResponse",
    "XhsTransport",
    "build_transport",
    "PreloadPlan",
    "preload_config_hooks",
    "PRELOAD_ENDPOINT_CONFIG",
    "PRELOAD_ENDPOINTS_MINIMAL",
    "PRELOAD_ENDPOINTS_EXTENDED",
    "PRELOAD_PROFILES",
    "preload_endpoints_for",
]
