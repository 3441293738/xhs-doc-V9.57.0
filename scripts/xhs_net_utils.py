#!/usr/bin/env python3
"""Pure-Python network, proxy, and session-naming helpers (zero ADB / zero Frida).

Provides clean HTTP/HTTPS/SOCKS proxy parsing, masking, sending, exit-IP probing,
ISO timestamps, and safe filename sanitization for the pure-protocol Web Console
and CLI without importing any ADB, Frida, or device-profile modules.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BUNDLED_PY = Path(sys.executable)

VALID_PROXY_SCHEMES: frozenset[str] = frozenset({
    "http", "https", "socks4", "socks4a", "socks5", "socks5h",
})

_PROXY_SCHEME_ALIASES: dict[str, str] = {
    "socks": "socks5h",
    "socks5-dns": "socks5h",
    "socks5_dns": "socks5h",
    "http+socks": "http",
}

_HOST_LABEL_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_PCT_ENCODED_RE = re.compile(r"%[0-9A-Fa-f]{2}")

# Redaction red lines (analysis/verify_routing_session_transport_2026-12-28.md §4.3.3)
_ACW_COOKIE_LITERAL_RE = re.compile(r"acw_tc=[0-9A-Za-z]{8,}")
_ACW_PLAIN_LITERAL_RE = re.compile(r"0a00d0[0-9a-f]{10,}")
_SET_COOKIE_SPLIT_RE = re.compile(r",\s*(?=[^;,=\s]+=)")
_SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset({
    "cookie", "acw_tc", "authorization", "x-legacy-sid", "shield", "xy-tt",
})


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def sanitize_name(name: str, default: str = "session") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    return cleaned.strip("._-") or default


# Backwards-compatible alias for pure-console callers
sanitize_profile_name = sanitize_name


def _is_valid_port(port_s: str) -> bool:
    return port_s.isdigit() and 1 <= int(port_s) <= 65535


def _is_valid_host(host: str) -> bool:
    h = host.strip()
    if not h or len(h) > 253:
        return False
    if h.startswith("[") and h.endswith("]"):
        inner = h[1:-1]
        return bool(inner) and all(c in "0123456789abcdefABCDEF:." for c in inner) and ":" in inner
    if not _HOST_LABEL_RE.match(h):
        return False
    parts = h.split(".")
    if all(p.isdigit() for p in parts):
        return len(parts) == 4 and all(0 <= int(p) <= 255 for p in parts)
    return True


def _split_host_port(text: str) -> tuple[str, int] | None:
    s = text.strip()
    if not s:
        return None
    if s.startswith("["):
        idx = s.rfind("]:")
        if idx == -1:
            return None
        host = s[: idx + 1]
        port_s = s[idx + 2 :]
    else:
        if s.count(":") != 1:
            return None
        host, port_s = s.split(":", 1)
    if _is_valid_host(host) and _is_valid_port(port_s):
        return host, int(port_s)
    return None


def _split_user_pass(userinfo: str) -> tuple[str, str | None]:
    if ":" in userinfo:
        u, p = userinfo.split(":", 1)
        return u, p
    return userinfo, None


def _quote_cred(val: str, had_scheme: bool) -> str:
    if had_scheme and _PCT_ENCODED_RE.search(val):
        val = urllib.parse.unquote(val)
    return urllib.parse.quote(val, safe="")


def _build_proxy_url(
    scheme: str,
    host: str,
    port: int,
    user: str = "",
    password: str | None = None,
    had_scheme: bool = False,
) -> str:
    if user or password is not None:
        u_enc = _quote_cred(user, had_scheme)
        if password is not None:
            auth = f"{u_enc}:{_quote_cred(password, had_scheme)}@"
        else:
            auth = f"{u_enc}@"
    else:
        auth = ""
    return f"{scheme}://{auth}{host}:{port}"


def _parse_proxy_body(body: str, had_scheme: bool) -> tuple[str, int, str, str | None] | None:
    s = body.strip()
    if not s:
        return None

    if "/" in s:
        at_idx = s.rfind("@")
        slash_idx = s.find("/", at_idx + 1 if at_idx != -1 else 0)
        if slash_idx != -1:
            s = s[:slash_idx]

    if "@" in s:
        left, right = s.rsplit("@", 1)
        hp_right = _split_host_port(right)
        if hp_right:
            u, p = _split_user_pass(left)
            return hp_right[0], hp_right[1], u, p
        left_first, right_rest = s.split("@", 1)
        hp_left = _split_host_port(left_first)
        if hp_left:
            u, p = _split_user_pass(right_rest)
            return hp_left[0], hp_left[1], u, p
        return None

    hp = _split_host_port(s)
    if hp:
        return hp[0], hp[1], "", None

    if re.search(r"[\s,;]", s):
        toks = [t for t in re.split(r"[\s,;]+", s) if t]
        if len(toks) == 2:
            hp0 = _split_host_port(toks[0])
            hp1 = _split_host_port(toks[1])
            if hp0 and not hp1:
                u, p = _split_user_pass(toks[1])
                return hp0[0], hp0[1], u, p
            if hp1 and not hp0:
                u, p = _split_user_pass(toks[0])
                return hp1[0], hp1[1], u, p
            if _is_valid_host(toks[0]) and _is_valid_port(toks[1]):
                return toks[0], int(toks[1]), "", None
        elif len(toks) == 3 and _is_valid_host(toks[0]) and _is_valid_port(toks[1]):
            u, p = _split_user_pass(toks[2])
            return toks[0], int(toks[1]), u, p
        elif len(toks) == 4:
            if _is_valid_host(toks[0]) and _is_valid_port(toks[1]):
                return toks[0], int(toks[1]), toks[2], toks[3]
            if _is_valid_host(toks[2]) and _is_valid_port(toks[3]):
                return toks[2], int(toks[3]), toks[0], toks[1]
        return None

    if ":" in s:
        parts_l = s.split(":", 3)
        if len(parts_l) == 4 and _is_valid_host(parts_l[0]) and _is_valid_port(parts_l[1]):
            return parts_l[0], int(parts_l[1]), parts_l[2], parts_l[3]
        parts_r = s.rsplit(":", 3)
        if (
            len(parts_r) == 4
            and _is_valid_host(parts_r[2])
            and _is_valid_port(parts_r[3])
            and ("." in parts_r[2] or parts_r[2].lower() == "localhost")
        ):
            return parts_r[2], int(parts_r[3]), parts_r[0], parts_r[1]
        parts_3 = s.split(":", 2)
        if len(parts_3) == 3 and _is_valid_host(parts_3[0]) and _is_valid_port(parts_3[1]):
            return parts_3[0], int(parts_3[1]), parts_3[2], None

    return None


def normalize_proxy_url(raw: str | None, default_scheme: str = "http") -> str:
    """Validate and normalize common proxy formats into a standard URL."""
    s = (raw or "").strip().strip("'\"`").strip()
    if not s:
        return ""

    m_env = re.match(r"^(?:https?_proxy|all_proxy|proxy)\s*=\s*(.+)$", s, flags=re.IGNORECASE)
    if m_env:
        s = m_env.group(1).strip().strip("'\"`").strip()
        if not s:
            return ""

    if "://" in s:
        scheme_raw, rest = s.split("://", 1)
        scheme = _PROXY_SCHEME_ALIASES.get(scheme_raw.strip().lower(), scheme_raw.strip().lower())
        if scheme not in VALID_PROXY_SCHEMES:
            raise ValueError(f"不支持的代理协议 {scheme_raw!r}（支持: http, https, socks5, socks5h, socks, socks4）")
        parsed = _parse_proxy_body(rest, had_scheme=True)
        if not parsed:
            raise ValueError("代理地址格式无效，请检查主机名、端口及认证信息")
        host, port, user, pwd = parsed
        return _build_proxy_url(scheme, host, port, user, pwd, had_scheme=True)

    scheme = _PROXY_SCHEME_ALIASES.get(default_scheme.lower(), default_scheme.lower())
    if scheme not in VALID_PROXY_SCHEMES:
        scheme = "http"
    parsed = _parse_proxy_body(s, had_scheme=False)
    if not parsed:
        raise ValueError(
            "代理格式无效，支持：user:pass@host:port、http://user:pass@host:port、"
            "socks5h://user:pass@host:port、host:port、host:port:user:pass、host port user pass"
        )
    host, port, user, pwd = parsed
    return _build_proxy_url(scheme, host, port, user, pwd, had_scheme=False)


def mask_proxy_url(proxy_url: str | None) -> str:
    """Return a display-safe proxy string with any password redacted."""
    s = (proxy_url or "").strip()
    if not s:
        return ""
    try:
        p = urllib.parse.urlsplit(s)
        host = p.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        hostport = f"{host}:{p.port}" if p.port else host
        if p.username is not None:
            auth = f"{p.username}:***@" if p.password is not None else f"{p.username}@"
        else:
            auth = ""
        return f"{p.scheme.lower()}://{auth}{hostport}"
    except Exception:
        return re.sub(r"://([^:@/\s]+):([^@/\s]+)@", r"://\1:***@", s)


def mask_cookie_value(v: str | None) -> dict:
    """Return a redacted cookie summary (presence, length, prefix8, sha256_8)."""
    s = "" if v is None else str(v)
    if not s:
        return {"present": False, "len": 0, "prefix8": "", "sha256_8": ""}
    return {
        "present": True,
        "len": len(s),
        "prefix8": s[:8] if len(s) > 8 else "",
        "sha256_8": hashlib.sha256(s.encode("utf-8")).hexdigest()[:8],
    }


def _summarize_set_cookie_header(raw: str | None) -> tuple[str, list[str]]:
    """Summarize one (possibly combined) Set-Cookie value -> (redacted text, cookie names)."""
    names: list[str] = []
    parts: list[str] = []
    for chunk in _SET_COOKIE_SPLIT_RE.split(str(raw or "")):
        chunk = chunk.strip()
        if not chunk:
            continue
        first = chunk.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, val = first.split("=", 1)
        name = name.strip()
        if not name:
            continue
        val = val.strip().strip('"')
        info = mask_cookie_value(val)
        names.append(name)
        parts.append(f"{name} len={info['len']} sha256_8={info['sha256_8']}")
    if not parts:
        return "<redacted: set-cookie empty>", []
    return "<redacted: " + "; ".join(parts) + ">", names


def redact_response_headers(headers: dict | None) -> dict:
    """Return a JSON-safe redacted view of response headers (no plaintext cookie values).

    * ``set-cookie`` (any case) -> summary string + ``x-redacted-set-cookie-names``
    * ``acw_tc`` / ``cookie`` / other auth headers -> ``<redacted:len=..,sha256_8=..>``
    * diagnostic headers (cat-msg-id / request-id / xhs-real-ip / content-type ...) kept.
    """
    out: dict[str, str] = {}
    if not headers:
        return out
    try:
        items = list(headers.items())
    except Exception:
        try:
            items = list(dict(headers).items())
        except Exception:
            return out
    for k, v in items:
        kl = str(k).strip().lower()
        sval = "" if v is None else str(v)
        if kl == "set-cookie":
            summary, names = _summarize_set_cookie_header(sval)
            out["set-cookie"] = summary
            if names:
                out["x-redacted-set-cookie-names"] = ",".join(names)
            continue
        if kl in _SENSITIVE_HEADER_NAMES:
            info = mask_cookie_value(sval)
            out[kl] = f"<redacted:len={info['len']},sha256_8={info['sha256_8']}>"
            continue
        out[kl] = sval
    return out


def strip_cookie_literals(text: str | None) -> str:
    """Replace any ``acw_tc=<value>`` / ``0a00d0<hex>`` literal in text with a placeholder."""
    s = "" if text is None else str(text)
    s = _ACW_COOKIE_LITERAL_RE.sub("acw_tc=<redacted>", s)
    s = _ACW_PLAIN_LITERAL_RE.sub("<redacted>", s)
    return s


def _import_requests():
    try:
        import requests  # type: ignore
        return requests
    except ImportError:
        bundled_sp = str(BUNDLED_PY.parent / "Lib" / "site-packages")
        if os.path.isdir(bundled_sp) and bundled_sp not in sys.path:
            sys.path.append(bundled_sp)
        try:
            import requests  # type: ignore
            return requests
        except ImportError:
            return None


def http_send(
    method: str,
    url: str,
    headers: dict[str, str],
    body_bytes: bytes | None = None,
    timeout: float = 25.0,
    proxy_url: str = "",
    session=None,
) -> tuple[int, str, dict[str, str]]:
    """Send an HTTP/HTTPS request with optional HTTP/HTTPS/SOCKS proxy support.

    ``session``: an existing ``requests.Session`` to reuse (it is NEVER closed
    here); when omitted, the legacy one-shot ``Session() + close()`` behaviour
    is kept 100% unchanged.
    """
    norm_proxy = normalize_proxy_url(proxy_url) if proxy_url else ""
    masked = mask_proxy_url(norm_proxy)
    requests_mod = _import_requests()

    if requests_mod is not None:
        if norm_proxy.startswith(("socks4", "socks5")):
            try:
                import socks  # noqa: F401  # type: ignore
            except ImportError as exc:
                raise RuntimeError(
                    "SOCKS 代理需要 PySocks（未在当前 Python 环境中找到 socks 模块）"
                ) from exc

        own_session = session is None
        sess = session if session is not None else requests_mod.Session()
        try:
            if norm_proxy and own_session:
                sess.trust_env = False
                sess.proxies = {"http": norm_proxy, "https": norm_proxy}
            req = requests_mod.Request(
                method=method.upper(),
                url=url,
                headers=headers,
                data=body_bytes,
            )
            prep = sess.prepare_request(req)
            # Preserve exact caller URL string so percent-encoding signed by shield/x-mini-sig is untouched
            prep.url = url
            send_kwargs: dict[str, Any] = {"timeout": timeout, "allow_redirects": True}
            if norm_proxy and not own_session:
                send_kwargs["proxies"] = {"http": norm_proxy, "https": norm_proxy}
            resp = sess.send(prep, **send_kwargs)
            text = resp.content.decode("utf-8", "replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status_code), text, resp_headers
        except requests_mod.exceptions.ProxyError as exc:
            raise RuntimeError(f"代理连接失败 ({masked}): {exc}") from exc
        except requests_mod.exceptions.ConnectTimeout as exc:
            label = f"代理 {masked} " if masked else ""
            raise RuntimeError(f"{label}连接超时 ({timeout}s)") from exc
        except requests_mod.exceptions.ReadTimeout as exc:
            label = f"经代理 {masked} " if masked else ""
            raise RuntimeError(f"{label}读取响应超时 ({timeout}s)") from exc
        except requests_mod.exceptions.RequestException as exc:
            err_txt = str(exc)
            if norm_proxy and masked:
                err_txt = err_txt.replace(norm_proxy, masked)
            raise RuntimeError(f"请求失败: {err_txt}") from exc
        finally:
            if own_session:
                sess.close()

    if norm_proxy.startswith(("socks4", "socks5")):
        raise RuntimeError("SOCKS 代理需要 requests + PySocks 运行环境")
    req_u = urllib.request.Request(url, data=body_bytes, headers=headers, method=method.upper())
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({"http": norm_proxy, "https": norm_proxy}))
        if norm_proxy
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req_u, timeout=timeout) as r:
            status = int(r.status)
            raw_text = r.read().decode("utf-8", "replace")
            resp_headers = {k.lower(): v for k, v in r.headers.items()}
            return status, raw_text, resp_headers
    except urllib.error.HTTPError as e:
        status = int(e.code)
        raw_text = e.read().decode("utf-8", "replace")
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return status, raw_text, resp_headers


def _is_proxy_protocol_or_timeout_err(err: str) -> bool:
    s = (err or "").lower()
    return any(tok in s for tok in (
        "代理连接失败", "连接超时", "读取响应超时", "proxyerror", "connecttimeout",
        "readtimeout", "timed out", "remotedisconnected", "badstatusline",
        "connection reset", "connection aborted", "cannot connect to proxy",
    ))


def _probe_single_proxy(
    norm: str,
    timeout: float = 12.0,
    *,
    fast_fail_on_proxy_err: bool = False,
) -> dict[str, Any]:
    masked = mask_proxy_url(norm)
    probes = [
        ("ip-api", "http://ip-api.com/json/?lang=zh-CN&fields=status,message,country,regionName,city,isp,query"),
        ("ipify", "https://api.ipify.org?format=json"),
    ]
    last_err = ""
    t0 = time.perf_counter()
    for idx, (name, url) in enumerate(probes):
        try:
            st, txt, _ = http_send(
                "GET",
                url,
                headers={"user-agent": "curl/8.5.0", "accept": "application/json"},
                body_bytes=None,
                timeout=timeout,
                proxy_url=norm,
            )
            ms = int((time.perf_counter() - t0) * 1000)
            if st == 200:
                data = json.loads(txt)
                if name == "ip-api" and data.get("status") == "success":
                    loc = " ".join(x for x in (data.get("country"), data.get("regionName"), data.get("city")) if x)
                    return {
                        "ok": True,
                        "proxy_masked": masked or "直连",
                        "exit_ip": data.get("query") or "",
                        "location": loc,
                        "isp": data.get("isp") or "",
                        "latency_ms": ms,
                        "probe": name,
                    }
                if name == "ipify" and data.get("ip"):
                    return {
                        "ok": True,
                        "proxy_masked": masked or "直连",
                        "exit_ip": data.get("ip") or "",
                        "location": "",
                        "isp": "",
                        "latency_ms": ms,
                        "probe": name,
                    }
            last_err = f"{name} returned HTTP {st}"
        except Exception as exc:
            last_err = str(exc)
            if fast_fail_on_proxy_err and norm and idx == 0 and _is_proxy_protocol_or_timeout_err(last_err):
                break
    return {
        "ok": False,
        "proxy_masked": masked or "直连",
        "error": last_err or "代理连通性探测失败",
        "latency_ms": int((time.perf_counter() - t0) * 1000),
    }


def test_proxy_connectivity(proxy_url: str = "", timeout: float = 12.0) -> dict[str, Any]:
    """Probe proxy (or direct connection) exit IP, location/ISP, and latency.

    When an ``http://`` proxy (either defaulted from a schemeless input or saved
    with ``http://`` on a SOCKS5 port) fails connectivity, automatically retries
    over ``socks5h://`` and reports ``auto_detected_socks=True`` on success.
    """
    raw = (proxy_url or "").strip()
    if not raw:
        res = _probe_single_proxy("", timeout=timeout)
        res["detected_scheme"] = ""
        return res

    norm_primary = normalize_proxy_url(raw, default_scheme="http")
    primary_scheme = urllib.parse.urlsplit(norm_primary).scheme.lower()
    can_fallback_socks = primary_scheme == "http"
    res = _probe_single_proxy(
        norm_primary,
        timeout=min(timeout, 6.0) if can_fallback_socks else timeout,
        fast_fail_on_proxy_err=can_fallback_socks,
    )
    if res.get("ok") or not can_fallback_socks:
        res["detected_scheme"] = primary_scheme
        return res

    norm_socks = "socks5h://" + norm_primary[len("http://"):]
    res_socks = _probe_single_proxy(norm_socks, timeout=min(timeout, 10.0))
    if res_socks.get("ok"):
        res_socks["detected_scheme"] = "socks5h"
        res_socks["auto_detected_socks"] = True
        return res_socks

    res["detected_scheme"] = ""
    res["error"] = f"HTTP 失败 ({res.get('error')})；SOCKS5 亦失败 ({res_socks.get('error')})"
    return res
