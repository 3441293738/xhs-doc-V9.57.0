#!/usr/bin/env python3
"""Host-bucketed, redacted session Cookie store for the pure-PC client.

Design: analysis/verify_routing_session_transport_2026-12-28.md §4 + §6.1
  * bucket key = lowercase host (port stripped); `edith.xiaohongshu.com` and
    `edith.rnote.com` never share a bucket and are never copied across.
  * only allow-listed cookie names (default ``acw_tc``) enter the store.
  * policy:
      - "off"     : store nothing, cookie_header() always ""
      - "session" : in-memory reuse only (never persisted)   [default]
      - "persist" : AES-256-GCM encrypted view (key derived from env via
                    SHA-256); falls back to "session" + on_warn when no key.
  * exports are always redacted: summary_view()/persist_view() contain no
    plaintext cookie value (persist_view only ciphertext).
  * every operation is exception-safe (never raises to the caller).
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import time
import urllib.parse
from email.utils import parsedate_to_datetime

DEFAULT_COOKIE_HOST_ALLOWLIST: tuple[str, ...] = (
    "edith.xiaohongshu.com",
    "edith.rnote.com",
    "www.xiaohongshu.com",
    "www.rnote.com",
)
DEFAULT_COOKIE_NAME_ALLOWLIST: tuple[str, ...] = ("acw_tc",)

COOKIE_POLICIES: tuple[str, ...] = ("off", "session", "persist")

# Split a combined Set-Cookie header into individual cookies: a comma starts a
# new cookie only when it is immediately followed by `name=`.  This keeps
# `Expires=Wed, 21 Oct 2015 07:28:00 GMT` intact (after the comma comes `21`,
# not `token=`).
_SET_COOKIE_SPLIT_RE = re.compile(r",\s*(?=[^;,=\s]+=)")

_AES_GCM_SCHEMA = {"policy": "host_bucket", "redaction": "aes_gcm_v1", "schema": 1}


def _sha256_8(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:8] if value else ""


def derive_cookie_key(env_val: str | None = None, *, env_name: str = "XHS_COOKIE_KEY") -> bytes | None:
    """Derive a 32-byte AES-256-GCM key from ``env_val`` (or env ``env_name``).

    Empty / missing -> ``None`` (persist policy must then downgrade to session).
    """
    raw = env_val
    if raw is None:
        raw = os.environ.get(env_name, "")
    s = str(raw or "").strip()
    if not s:
        return None
    return hashlib.sha256(s.encode("utf-8")).digest()


def normalize_cookie_host(host: str | None) -> str:
    """Lower-case, port-stripped host key for a cookie bucket."""
    s = str(host or "").strip()
    if not s:
        return ""
    try:
        if "://" in s:
            s = urllib.parse.urlsplit(s).hostname or ""
        else:
            s = s.split("/", 1)[0]
            if s.startswith("["):
                idx = s.rfind("]")
                s = s[: idx + 1] if idx != -1 else s
            elif ":" in s:
                s = s.split(":", 1)[0]
    except Exception:
        pass
    return s.strip().strip(".").lower()


def _split_set_cookie_values(values: list[str] | str | None) -> list[str]:
    if values is None:
        return []
    if isinstance(values, (list, tuple)):
        raw_items = [str(v) for v in values if v is not None]
    else:
        raw_items = [str(values)]
    out: list[str] = []
    for item in raw_items:
        for chunk in _SET_COOKIE_SPLIT_RE.split(item):
            chunk = chunk.strip()
            if chunk:
                out.append(chunk)
    return out


def _parse_one_set_cookie(raw: str, now: float) -> dict | None:
    """Parse one ``name=value; Attr=...`` cookie string. Returns None if malformed."""
    s = str(raw or "").strip()
    if not s:
        return None
    parts = s.split(";")
    first = parts[0].strip()
    if "=" not in first:
        return None
    name, value = first.split("=", 1)
    name = name.strip()
    if not name:
        return None
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]

    path = "/"
    secure = False
    httponly = False
    domain = ""
    max_age: int | None = None
    expires_ts: int | None = None
    for attr in parts[1:]:
        attr = attr.strip()
        if not attr:
            continue
        if "=" in attr:
            k, v = attr.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if k == "path":
                path = v or "/"
            elif k == "domain":
                domain = v.lstrip(".").lower()
            elif k == "max-age":
                try:
                    max_age = int(v)
                except Exception:
                    pass
            elif k == "expires":
                try:
                    dt = parsedate_to_datetime(v)
                    if dt is not None:
                        if dt.tzinfo is None:
                            expires_ts = int(dt.replace(tzinfo=None).timestamp())
                        else:
                            expires_ts = int(dt.timestamp())
                except Exception:
                    pass
        else:
            k = attr.lower()
            if k == "secure":
                secure = True
            elif k == "httponly":
                httponly = True

    if max_age is not None:
        expires = int(now + max_age)
        if max_age <= 0:
            expires = int(now) - 1
    elif expires_ts is not None:
        expires = int(expires_ts)
    else:
        expires = 0
    return {
        "name": name,
        "value": value,
        "expires": int(expires),
        "path": path or "/",
        "secure": bool(secure),
        "httponly": bool(httponly),
        "domain": domain,
    }


def _iter_jar_cookies(req_jar):
    """Yield (name, value, expires, path, secure, httponly, domain) from a requests jar or dict.

    ``domain`` is the normalized cookie ``Domain`` attribute (``""`` when the jar
    entry carries none).  Callers use it to enforce host-bucket isolation: a
    cookie scoped to another host must never be copied into the target host's
    bucket (Bug A: cross-host sync between ``edith.xiaohongshu.com`` and
    ``edith.rnote.com``).
    """
    if req_jar is None:
        return
    try:
        cookies = list(req_jar)
    except TypeError:
        cookies = []
    if cookies:
        for c in cookies:
            name = getattr(c, "name", None)
            if name is None and isinstance(c, dict):
                name = c.get("name")
            if name is None:
                continue
            value = getattr(c, "value", None)
            if value is None and isinstance(c, dict):
                value = c.get("value")
            exp = getattr(c, "expires", None)
            if exp is None and isinstance(c, dict):
                exp = c.get("expires")
            path = getattr(c, "path", None) or (c.get("path") if isinstance(c, dict) else None) or "/"
            secure = bool(getattr(c, "secure", None) if not isinstance(c, dict) else c.get("secure"))
            httponly = False
            try:
                httponly = bool(c.has_nonstandard_attr("HttpOnly"))  # type: ignore[union-attr]
            except Exception:
                httponly = bool(c.get("httponly") if isinstance(c, dict) else False)
            raw_domain = getattr(c, "domain", None)
            if raw_domain is None and isinstance(c, dict):
                raw_domain = c.get("domain")
            domain = normalize_cookie_host(raw_domain)
            try:
                exp_i = int(exp) if exp else 0
            except Exception:
                exp_i = 0
            yield (str(name), ("" if value is None else str(value)), exp_i, str(path),
                   secure, httponly, domain)
        return
    items = None
    if hasattr(req_jar, "items"):
        try:
            items = list(req_jar.items())
        except Exception:
            items = None
    elif isinstance(req_jar, dict):
        items = list(req_jar.items())
    for name, value in items or []:
        yield str(name), ("" if value is None else str(value)), 0, "/", False, False, ""


class CookieStore:
    """Host-bucketed cookie store with redacted persistence and exports."""

    def __init__(
        self,
        *,
        host_allowlist: tuple[str, ...] | list[str] = DEFAULT_COOKIE_HOST_ALLOWLIST,
        name_allowlist: tuple[str, ...] | list[str] = DEFAULT_COOKIE_NAME_ALLOWLIST,
        policy: str = "session",
        key_env: str = "XHS_COOKIE_KEY",
        on_warn=None,
    ):
        self.host_allowlist: tuple[str, ...] = tuple(
            normalize_cookie_host(h) for h in (host_allowlist or ()) if str(h or "").strip()
        )
        self.name_allowlist: tuple[str, ...] = tuple(str(n) for n in (name_allowlist or ()) if str(n))
        self.key_env = str(key_env or "XHS_COOKIE_KEY")
        self.on_warn = on_warn
        self.warnings: list[str] = []

        requested = str(policy or "session").strip().lower()
        if requested not in COOKIE_POLICIES:
            self._warn(f"cookie_policy_unknown: {policy!r} -> session")
            requested = "session"
        self.policy_requested = requested
        self._key: bytes | None = None
        self.policy = requested
        if requested == "persist":
            self._key = derive_cookie_key(None, env_name=self.key_env)
            if self._key is None:
                self.policy = "session"
                self._warn(f"cookie_persist_disabled_no_key: env {self.key_env} is empty -> session")
        # host -> name -> {"value","expires","path","secure","httponly","updated_at"}
        self._buckets: dict[str, dict[str, dict]] = {}

    # ---- helpers ---------------------------------------------------------
    def _warn(self, msg: str) -> None:
        text = str(msg)
        if text not in self.warnings:
            self.warnings.append(text)
        cb = self.on_warn
        if cb is not None:
            try:
                cb(text)
            except Exception:
                pass

    def _now(self, now: float | None) -> float:
        return float(time.time() if now is None else now)

    def _host_allowed(self, host_norm: str) -> bool:
        return bool(host_norm) and host_norm in self.host_allowlist

    def _name_allowed(self, name: str) -> bool:
        return name in self.name_allowlist

    def _purge_host(self, host_norm: str, now: float) -> None:
        bucket = self._buckets.get(host_norm)
        if not bucket:
            return
        dead = [n for n, rec in bucket.items() if int(rec.get("expires") or 0) and int(rec["expires"]) <= int(now)]
        for n in dead:
            bucket.pop(n, None)
        if not bucket:
            self._buckets.pop(host_norm, None)

    def _purge_all(self, now: float) -> None:
        for host_norm in list(self._buckets):
            self._purge_host(host_norm, now)

    # ---- ingestion -------------------------------------------------------
    def update_from_response(self, host: str, set_cookie_values: list[str] | str,
                             now: float | None = None) -> dict:
        """Parse Set-Cookie values and accept allow-listed cookies into the host bucket."""
        now_ts = self._now(now)
        host_norm = normalize_cookie_host(host)
        raw_list = _split_set_cookie_values(set_cookie_values)
        accepted = 0
        rejected = 0
        if self.policy == "off":
            return {"accepted": 0, "rejected": len(raw_list), "host": host_norm}
        if not self._host_allowed(host_norm):
            if raw_list:
                self._warn(f"cookie_host_rejected: {host_norm or '<empty>'} not in host_allowlist")
            return {"accepted": 0, "rejected": len(raw_list), "host": host_norm}
        for raw in raw_list:
            parsed = _parse_one_set_cookie(raw, now_ts)
            if parsed is None:
                rejected += 1
                continue
            if not self._name_allowed(parsed["name"]):
                rejected += 1
                continue
            exp = int(parsed["expires"] or 0)
            if exp and exp <= int(now_ts):
                rejected += 1
                continue
            bucket = self._buckets.setdefault(host_norm, {})
            bucket[parsed["name"]] = {
                "value": parsed["value"],
                "expires": exp,
                "path": parsed["path"],
                "secure": parsed["secure"],
                "httponly": parsed["httponly"],
                "updated_at": int(now_ts),
            }
            accepted += 1
        self._purge_host(host_norm, now_ts)
        return {"accepted": accepted, "rejected": rejected, "host": host_norm}

    def update_from_requests_jar(self, host: str, req_jar, now: float | None = None) -> dict:
        """Sync allow-listed cookies from a requests.Session.cookies jar into the host bucket."""
        now_ts = self._now(now)
        host_norm = normalize_cookie_host(host)
        accepted = 0
        rejected = 0
        if self.policy == "off":
            try:
                total = len(list(req_jar)) if req_jar is not None else 0
            except Exception:
                total = 0
            return {"accepted": 0, "rejected": total, "host": host_norm}
        if not self._host_allowed(host_norm):
            return {"accepted": 0, "rejected": 0, "host": host_norm}
        try:
            iterable = list(_iter_jar_cookies(req_jar))
        except Exception as exc:
            self._warn(f"cookie_jar_read_failed: {type(exc).__name__}")
            iterable = []
        for name, value, expires, path, secure, httponly, domain in iterable:
            # Bug A fix: a cookie scoped to a different host must never cross into
            # this host's bucket (edith.xiaohongshu.com <-> edith.rnote.com etc.).
            if domain and domain != host_norm:
                rejected += 1
                continue
            if not self._name_allowed(name):
                rejected += 1
                continue
            if expires and int(expires) <= int(now_ts):
                rejected += 1
                continue
            bucket = self._buckets.setdefault(host_norm, {})
            bucket[name] = {
                "value": value,
                "expires": int(expires or 0),
                "path": path or "/",
                "secure": bool(secure),
                "httponly": bool(httponly),
                "updated_at": int(now_ts),
            }
            accepted += 1
        self._purge_host(host_norm, now_ts)
        return {"accepted": accepted, "rejected": rejected, "host": host_norm}

    # ---- egress ----------------------------------------------------------
    def cookie_header(self, host: str, now: float | None = None) -> str:
        """Return ``k=v; k2=v2`` for the host bucket (expired entries purged)."""
        if self.policy == "off":
            return ""
        now_ts = self._now(now)
        host_norm = normalize_cookie_host(host)
        self._purge_host(host_norm, now_ts)
        bucket = self._buckets.get(host_norm) or {}
        return "; ".join(f"{name}={rec.get('value', '')}" for name, rec in bucket.items())

    def has_cookie(self, host: str, name: str, now: float | None = None) -> bool:
        if self.policy == "off":
            return False
        now_ts = self._now(now)
        host_norm = normalize_cookie_host(host)
        self._purge_host(host_norm, now_ts)
        return name in (self._buckets.get(host_norm) or {})

    def hosts(self) -> list[str]:
        return sorted(self._buckets.keys())

    def clear(self, host: str | None = None) -> None:
        if host is None:
            self._buckets.clear()
            return
        self._buckets.pop(normalize_cookie_host(host), None)

    # ---- exports ---------------------------------------------------------
    def _encrypt_value(self, host_norm: str, name: str, value: str) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        aad = f"{host_norm}|{name}".encode("utf-8")
        ct = AESGCM(self._key).encrypt(nonce, value.encode("utf-8"), aad)
        return base64.b64encode(nonce + ct).decode("ascii")

    def _decrypt_value(self, host_norm: str, name: str, b64: str) -> str:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        raw = base64.b64decode(str(b64 or ""))
        if len(raw) < 12 + 16:
            raise ValueError("ciphertext too short")
        aad = f"{host_norm}|{name}".encode("utf-8")
        return AESGCM(self._key).decrypt(raw[:12], raw[12:], aad).decode("utf-8")

    def persist_view(self, now: float | None = None) -> dict:
        """Encrypted persistence view (only for policy=="persist" with a valid key)."""
        if self.policy != "persist" or not self._key:
            return {}
        now_ts = self._now(now)
        self._purge_all(now_ts)
        cookies: dict[str, dict] = {}
        try:
            for host_norm, bucket in self._buckets.items():
                if not bucket:
                    continue
                host_out: dict[str, dict] = {}
                for name, rec in bucket.items():
                    try:
                        enc = self._encrypt_value(host_norm, name, str(rec.get("value", "")))
                    except Exception as exc:
                        self._warn(f"cookie_encrypt_failed: {type(exc).__name__}")
                        continue
                    host_out[name] = {
                        "v": enc,
                        "expires": int(rec.get("expires") or 0),
                        "path": str(rec.get("path") or "/"),
                        "secure": bool(rec.get("secure")),
                        "httponly": bool(rec.get("httponly")),
                        "updated_at": int(rec.get("updated_at") or now_ts),
                    }
                if host_out:
                    cookies[host_norm] = host_out
        except Exception as exc:
            self._warn(f"cookie_persist_view_failed: {type(exc).__name__}")
            return {}
        return {"cookies": cookies, "cookie_meta": dict(_AES_GCM_SCHEMA)}

    def load_view(self, data: dict | None, now: float | None = None) -> int:
        """Safely load a persistence view. Decryption/expiry failures are dropped + warned."""
        if not isinstance(data, dict):
            return 0
        cookies = data.get("cookies")
        if not isinstance(cookies, dict):
            return 0
        now_ts = self._now(now)
        if not self._key:
            self._key = derive_cookie_key(None, env_name=self.key_env)
        if not self._key:
            self._warn("cookie_load_no_key")
            return 0
        loaded = 0
        for raw_host, bucket in cookies.items():
            host_norm = normalize_cookie_host(raw_host)
            if not self._host_allowed(host_norm) or not isinstance(bucket, dict):
                continue
            for name, entry in bucket.items():
                if not self._name_allowed(str(name)) or not isinstance(entry, dict):
                    continue
                try:
                    exp = int(entry.get("expires") or 0)
                    if exp and exp <= int(now_ts):
                        continue
                    value = self._decrypt_value(host_norm, str(name), entry.get("v"))
                except Exception as exc:
                    self._warn(f"cookie_load_entry_dropped: {host_norm}/{name}: {type(exc).__name__}")
                    continue
                dst = self._buckets.setdefault(host_norm, {})
                dst[str(name)] = {
                    "value": value,
                    "expires": exp,
                    "path": str(entry.get("path") or "/"),
                    "secure": bool(entry.get("secure")),
                    "httponly": bool(entry.get("httponly")),
                    "updated_at": int(entry.get("updated_at") or now_ts),
                }
                loaded += 1
        return loaded

    def summary_view(self, now: float | None = None) -> dict:
        """Redacted per-host summary: never contains a plaintext cookie value."""
        now_ts = self._now(now)
        self._purge_all(now_ts)
        out: dict[str, dict] = {}
        for host_norm, bucket in self._buckets.items():
            host_out: dict[str, dict] = {}
            for name, rec in bucket.items():
                val = str(rec.get("value", ""))
                host_out[name] = {
                    "present": True,
                    "len": len(val),
                    "prefix8": val[:8] if len(val) > 8 else "",
                    "sha256_8": _sha256_8(val),
                    "expires": int(rec.get("expires") or 0),
                }
            if host_out:
                out[host_norm] = host_out
        return out


__all__ = [
    "DEFAULT_COOKIE_HOST_ALLOWLIST",
    "DEFAULT_COOKIE_NAME_ALLOWLIST",
    "COOKIE_POLICIES",
    "derive_cookie_key",
    "normalize_cookie_host",
    "CookieStore",
]
