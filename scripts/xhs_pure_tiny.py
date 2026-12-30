#!/usr/bin/env python3
"""Unified pure-Python x-mini (mua / sig / s2 / s1) + d + shield engine.

Assembles every closed pure-Python protocol component into one offline signer:

  * x-mini-mua  : xhs_virtual_device.build_mua_inner_plain + xhs_xminimua_tail
  * x-mini-sig  : xhs_xminisig
  * x-mini-s2   : xhs_xminis2 + xhs_s2sig_general (auto N and lane order)
  * x-mini-s1   : xhs_xminis1 (mode=1 closed; mode=0 auto-detected if merged)
  * d encryption: xhs_d_crypto
  * shield      : xhs_offline_sign (main / guest)
  * device      : xhs_virtual_device

Session key material is pluggable:

  * explicit ``(k32, key16, iv16, s64)`` (bytes or hex/dict)
  * default: first tuple from ``dynamic/tools/bss_tuples_303_round16.json``
    (s64 is the companion 32-byte meta.s value)
  * ``key_mode="ecdh"``: if parallel-task module ``scripts/xhs_tiny_ecdh.py``
    exists and exposes ``generate_session_keys()``, a fresh per-session
    (k32, key16, iv16[, s64]) is generated locally on the PC.

No Unicorn, no ADB, no device, no network.  CLI only reads local fixtures /
parameters and prints offline structure summaries.

CLI::

    python xhs_pure_tiny.py --selftest
    python xhs_pure_tiny.py sign --method GET --url https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1
    python xhs_pure_tiny.py build-register --seed t4 --login --gid <56hex>
    python xhs_pure_tiny.py build-profile  --seed t4 --login --gid <56hex>
    python xhs_pure_tiny.py build-prb      --seed t4 --gid <56hex> --u <40hex>
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import xhs_d_crypto as DC  # noqa: E402
import xhs_mini_format as FMT  # noqa: E402
import xhs_offline_sign as OFFLINE  # noqa: E402
import xhs_virtual_device as VD  # noqa: E402
import xhs_xminimua_tail as MT  # noqa: E402
import xhs_xminis1 as S1  # noqa: E402
import xhs_xminis2 as S2  # noqa: E402
import xhs_xminisig as SIG  # noqa: E402
try:
    import xhs_tiny_ecdh as _TINY_ECDH  # noqa: E402
    _TINY_ECDH_IMPORT_ERROR: str | None = None
except Exception as _ecdh_exc:  # pragma: no cover - optional / dependency error
    _TINY_ECDH = None
    _TINY_ECDH_IMPORT_ERROR = repr(_ecdh_exc)

TOOLS = _ROOT / "dynamic" / "tools"

META_A = "ECFAAF01"
META_P = "a"
META_V = "2.10.7"
# Observed x-mini-mua meta "t" descriptor (host/tiny context, not a credential).
META_T_TEMPLATE = {"c": 213, "d": 4, "f": 32, "s": 4098, "t": 171543856, "tt": [1]}
# Real-device guest (cold-start, not logged in) x-mini-mua meta "t" shape.
GUEST_META_T = {"c": 0, "d": 0, "f": 0, "s": 4098, "t": 0, "tt": []}

# Synthetic offline defaults: never real captured SIDs / id_tokens / SSKs.
# Shield main payload length = 140 + len(sid), so the offline placeholder is a
# 22-digit numeric session id (device format); request envelopes prefix it
# with "session.".
DEFAULT_SID = "0000000000000000000000"
DEFAULT_UID = "000000000000000000000001"
SFP_PREFIX = b"XYRD\x01\x01\x00\x00"

S1_MODES = ("mode1", "mode0")
_UNSET = object()


# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------

def _hex_or_bytes(v, n: int, name: str) -> bytes:
    if isinstance(v, str):
        b = bytes.fromhex(v)
    elif isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
    else:
        raise TypeError("%s must be bytes or hex string" % name)
    if len(b) != n:
        raise ValueError("%s must be %d bytes, got %d" % (name, n, len(b)))
    return b


def normalize_keys(keys) -> tuple[bytes, bytes, bytes, bytes]:
    """Normalise explicit key material to (k32, key16, iv16, s64)."""
    if isinstance(keys, dict):
        def pick(*names):
            for n in names:
                if n in keys and keys[n] is not None:
                    return keys[n]
            return None
        k = pick("k32", "k", "meta_k")
        key = pick("key16", "key", "aes_key")
        iv = pick("iv16", "iv", "aes_iv")
        s = pick("s64", "s", "meta_s")
    elif isinstance(keys, (tuple, list)) and len(keys) in (3, 4):
        k, key, iv = keys[:3]
        s = keys[3] if len(keys) == 4 else None
    else:
        raise TypeError("keys must be dict or (k32,key16,iv16[,s64])")
    if k is None or key is None or iv is None:
        raise ValueError("keys require k32, key16 and iv16")
    k32 = _hex_or_bytes(k, 32, "k32")
    key16 = _hex_or_bytes(key, 16, "key16")
    iv16 = _hex_or_bytes(iv, 16, "iv16")
    if s is None:
        s64 = hashlib.sha256(b"xhs-pure-tiny-s64|" + k32).digest()
    else:
        s64 = _hex_or_bytes(s, 32, "s64")
    return k32, key16, iv16, s64


def load_303_tuple(index: int = 0) -> dict | None:
    """Load one saved BSS [key16][iv16][k32] tuple (offline fixture)."""
    path = TOOLS / "bss_tuples_303_round16.json"
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    tuples = data.get("tuples", data if isinstance(data, list) else [])
    if not tuples:
        return None
    return dict(tuples[index % len(tuples)])


def default_keys() -> tuple[bytes, bytes, bytes, bytes]:
    """Default keys: first 303 BSS tuple + deterministic companion s64.

    If the 303-tuple fixture is absent, fall back to fixed synthetic keys.
    """
    t = load_303_tuple(0)
    if t is not None:
        return normalize_keys({"k": t["k"], "key": t["key"], "iv": t["iv"]})
    k32 = hashlib.sha256(b"xhs-pure-tiny-default-k32").digest()
    key16 = hashlib.sha256(b"xhs-pure-tiny-default-key16").digest()[:16]
    iv16 = hashlib.sha256(b"xhs-pure-tiny-default-iv16").digest()[:16]
    return normalize_keys((k32, key16, iv16))


def _import_tiny_ecdh():
    """Import xhs_tiny_ecdh in both source trees and frozen (PyInstaller/Nuitka) bundles."""
    global _TINY_ECDH, _TINY_ECDH_IMPORT_ERROR
    if _TINY_ECDH is not None:
        return _TINY_ECDH, None
    try:
        mod = __import__("xhs_tiny_ecdh")
        _TINY_ECDH = mod
        _TINY_ECDH_IMPORT_ERROR = None
        return mod, None
    except Exception as exc:  # pragma: no cover - depends on external module / deps
        _TINY_ECDH_IMPORT_ERROR = repr(exc)
        return None, _TINY_ECDH_IMPORT_ERROR


def ecdh_available() -> dict:
    """Inspect whether the xhs_tiny_ecdh module is importable and complete.

    Works in both source checkouts (loose ``scripts/xhs_tiny_ecdh.py``) and
    frozen bundles (PyInstaller PYZ / Nuitka / ``.pyc``) where loose ``.py``
    source files do not exist on disk beside ``__file__``.
    """
    path = _HERE / "xhs_tiny_ecdh.py"
    mod, err = _import_tiny_ecdh()
    mod_file = getattr(mod, "__file__", None) if mod is not None else None
    fn = getattr(mod, "generate_session_keys", None) if mod is not None else None
    info = {
        "path": str(mod_file or path),
        "exists": bool(mod is not None or path.exists()),
        "frozen": bool(getattr(sys, "frozen", False)),
        "generate_session_keys": callable(fn),
    }
    if err:
        info["import_error"] = err
    return info


def generate_ecdh_keys() -> tuple[bytes, bytes, bytes, bytes]:
    """Generate fresh session keys with xhs_tiny_ecdh if it is available."""
    info = ecdh_available()
    if not info.get("generate_session_keys"):
        detail = (
            "import_error=%s" % info["import_error"]
            if info.get("import_error")
            else "path=%s exists=%s" % (info["path"], info["exists"])
        )
        raise RuntimeError(
            "xhs_tiny_ecdh.generate_session_keys() is unavailable (%s)" % detail)
    mod, _ = _import_tiny_ecdh()
    result = mod.generate_session_keys()
    return normalize_keys(result)


# ---------------------------------------------------------------------------
# x-mini-s1 mode handling (mode=1 pure; mode=0 auto-detected)
# ---------------------------------------------------------------------------

def s1_mode0_available() -> bool:
    return callable(getattr(S1, "build_mode0", None)) or \
        callable(getattr(S1, "header_mode0", None))


def _call_with_counter(fn, counter: int):
    try:
        return fn(counter)
    except TypeError:
        return fn(counter=counter)


def _s1_result_to_header(res, counter: int) -> str:
    if isinstance(res, str):
        # Assume the plugin returns the header string directly.
        return res
    if isinstance(res, (bytes, bytearray)):
        b = bytes(res)
        if len(b) == 62 and b[0] in (0, 1):
            return base64.b64encode(b).decode("ascii")
        if len(b) == 57:
            return base64.b64encode(b"\x00" + int(counter).to_bytes(4, "little") + b).decode("ascii")
    raise TypeError("unsupported mode0 builder result: %r" % (type(res),))


def build_s1_header(counter: int, s1_mode: str = "mode1", *,
                    method: str | None = None, path: str | None = None,
                    query: str | None = None, body: bytes | str = b"",
                    mua: str | None = None, ts: int | None = None,
                    rand_kind: str = "glibc") -> str:
    """Return the x-mini-s1 header for ``counter`` in the requested mode.

    mode=0 request binding
    ----------------------
    When ``s1_mode == "mode0"`` and ``mua`` (plus the request fields) are
    supplied, the full request-bound pure computation is forwarded to
    ``xhs_xminis1.header_mode0(...)``:

        header_mode0(counter, method=..., path=..., query=..., body=...,
                     mua=..., ts=..., rand_kind=rand_kind)

    ``ts`` defaults to the current wall-clock second when omitted.  Calling
    only ``build_s1_header(counter, "mode0")`` (no ``mua``) keeps the
    backward-compatible frozen-snapshot profile (``build_mode0(counter)``).
    """
    if s1_mode in ("mode1", 1, "1"):
        return S1.header_mode1(counter)
    if s1_mode in ("mode0", 0, "0"):
        for attr in ("header_mode0", "build_mode0"):
            fn = getattr(S1, attr, None)
            if not callable(fn):
                continue
            if mua is None:
                # Legacy single-argument call: frozen snap3 profile.
                res = _call_with_counter(fn, counter)
                return _s1_result_to_header(res, counter)
            body_b = body.encode("utf-8") if isinstance(body, str) else bytes(body or b"")
            ts_use = int(ts) if ts is not None else int(time.time())
            kw = {
                "method": method or "GET",
                "path": path or "",
                "query": query or "",
                "body": body_b,
                "mua": mua,
                "ts": ts_use,
                "rand_kind": rand_kind,
            }
            res = fn(counter, **kw)
            return _s1_result_to_header(res, counter)
        raise RuntimeError(
            "xhs_xminis1.build_mode0/header_mode0 is not available; "
            "use s1_mode='mode1'")
    raise ValueError("s1 mode must be 'mode1' or 'mode0', got %r" % (s1_mode,))


# ---------------------------------------------------------------------------
# PureTinySigner
# ---------------------------------------------------------------------------

def extract_session_keys(sess: dict | None):
    """Restore persisted per-activation ECDH session keys from a session dict.

    Returns ``(keys_tuple_or_None, s_hex_or_None, counter_or_None)``.
    All 4 hex blobs (``tiny_k32``, ``tiny_key16``, ``tiny_iv16``, ``tiny_s64``)
    must be present and valid length to restore; otherwise returns ``(None, None, None)``.
    """
    if not isinstance(sess, dict):
        return None, None, None
    k32_h = str(sess.get("tiny_k32") or "").strip()
    key16_h = str(sess.get("tiny_key16") or "").strip()
    iv16_h = str(sess.get("tiny_iv16") or "").strip()
    s64_h = str(sess.get("tiny_s64") or "").strip()
    if not (len(k32_h) == 64 and len(key16_h) == 32 and len(iv16_h) == 32 and len(s64_h) == 64):
        return None, None, None
    try:
        keys = (
            bytes.fromhex(k32_h),
            bytes.fromhex(key16_h),
            bytes.fromhex(iv16_h),
            bytes.fromhex(s64_h),
        )
    except ValueError:
        return None, None, None
    s_hex_raw = str(sess.get("tiny_s_hex") or "").strip().lower()
    s_hex = s_hex_raw if (len(s_hex_raw) in (64, 128) and all(c in "0123456789abcdef" for c in s_hex_raw)) else None
    cnt_raw = sess.get("tiny_counter")
    cnt: int | None = None
    if cnt_raw is not None:
        try:
            ci = int(cnt_raw)
            if ci > 0:
                cnt = ci
        except Exception:
            cnt = None
    return keys, s_hex, cnt


class PureTinySigner:
    """Offline signer producing the complete x-mini header set + shield."""

    def __init__(self, device: VD.VirtualDevice | None = None,
                 seed=None, model_preset: str = "pixel5_android14",
                 keys=None, key_mode: str = "ecdh",
                 gid: str | None = None, u: str | None = None,
                 logged_in: bool = False, sid: str = DEFAULT_SID,
                 uid: str = DEFAULT_UID, counter_start: int = 165,
                 s1_mode: str = "mode1", now_ms: int | None = None,
                 s1_rand_kind: str = "glibc",
                 rng: random.Random | None = None,
                 env_region: str | None = None,
                 channel: str | None = None,
                 holder_ctry: str | None = None,
                 uis: str | None = None,
                 fingerprint_mode: str | None = None,
                 guest_coldstart: bool = False,
                 build_code: str | int | None = None,
                 cpu_abi: str | None = None,
                 android_version: str | int | None = None,
                 s_hex: str | None = None):
        if device is None:
            resolved_mode = VD.resolve_fingerprint_mode(fingerprint_mode)
            device = VD.VirtualDevice.generate(
                seed=seed, model_preset=model_preset, now_ms=now_ms,
                env_region=env_region, channel=channel,
                holder_ctry=holder_ctry, uis=uis,
                fingerprint_mode=resolved_mode,
                build_code=build_code, cpu_abi=cpu_abi,
                android_version=android_version,
            )
            self.fingerprint_mode = resolved_mode
        else:
            dev_mode_raw = getattr(device, "fingerprint_mode", None)
            if fingerprint_mode is None:
                # Inherit the VirtualDevice's resolved mode (no regeneration).
                self.fingerprint_mode = VD.resolve_fingerprint_mode(dev_mode_raw)
            else:
                self.fingerprint_mode = VD.resolve_fingerprint_mode(fingerprint_mode)
                if VD.resolve_fingerprint_mode(dev_mode_raw) != self.fingerprint_mode:
                    # Explicit mode differs from the supplied device: rebuild the
                    # device deterministically in the requested mode so device
                    # fields and request fingerprints never mix modes.
                    device = VD.VirtualDevice.generate(
                        seed=getattr(device, "seed", None) if seed is None else seed,
                        model_preset=getattr(device, "model_preset", model_preset),
                        now_ms=getattr(device, "now_ms", now_ms),
                        env_region=getattr(device, "env_region", env_region),
                        channel=getattr(device, "channel", channel),
                        holder_ctry=getattr(device, "holder_ctry", holder_ctry),
                        uis=getattr(device, "uis", uis),
                        fingerprint_mode=self.fingerprint_mode,
                        build_code=(build_code if build_code is not None
                                    else (getattr(device, "build_code", None)
                                          if getattr(device, "_explicit_gp_build", False) else None)),
                        cpu_abi=(cpu_abi if cpu_abi is not None else getattr(device, "cpu_abi", None)),
                        android_version=(android_version if android_version is not None
                                         else getattr(device, "android_version_override", None)),
                    )
        self.device = device
        self.seed = seed if seed is not None else device.seed
        self._seed_material = str(self.seed).encode("utf-8")
        self.gid = gid
        self._default_u = u or ("00000000" + hashlib.sha256(
            b"xhs-pure-tiny-u|" + self._seed_material).hexdigest()[:32])
        self.u = self._default_u
        self.logged_in = bool(logged_in)
        # True only for a fresh guest cold start (register -> activate -> profile):
        # in ``diverse`` mode that cold-start flow still aligns with the real
        # device's x-mini-mua meta.t guest snapshot {c:0,d:0,f:0,s:4098,t:0,tt:[]}.
        # Ordinary signers (logged_in=False, e.g. per-device header probes) keep
        # their per-device ``self._meta_t`` so meta.t varies per seed.
        self.guest_coldstart = bool(guest_coldstart)
        self.sid = sid
        self.uid = uid
        self._counter = int(counter_start)
        if s1_mode not in S1_MODES:
            raise ValueError("s1_mode must be one of %r" % (S1_MODES,))
        if s1_rand_kind not in ("glibc", "emulator"):
            raise ValueError("s1_rand_kind must be 'glibc' or 'emulator'")
        self.s1_mode = s1_mode
        self.s1_rand_kind = s1_rand_kind
        self.rng = rng

        # Per-process realistic x-mini-mua meta.t & x-mini-s2 reader address (ASLR Thumb ptr).
        mt_rng = self._rng_label("meta_t")
        random_meta_t = {
            "c": mt_rng.randrange(12, 420),
            "d": mt_rng.choice((-1, 2, 3, 4, 5, 6)),
            "f": mt_rng.choice((0, 32)),
            "s": 4098,
            "t": mt_rng.randrange(1200000, 260000000),
            "tt": [1],
        }
        s2p_rng = self._rng_label("s2_proc")
        random_s2_kid = s2p_rng.getrandbits(32)
        # Real ARM32 Thumb shared-library function pointer: odd address in 0x90000000..0xbf000000.
        random_s2_sfa = (0x90000000 + (s2p_rng.randrange(0, 0x2f000000) & ~0xFFF) + 0x651) | 1
        self._meta_t = random_meta_t
        self._s2_kid = random_s2_kid or 1  # 32-bit positive integer
        self._s2_sfa = random_s2_sfa

        key_source = "explicit"
        if keys is None:
            if key_mode in ("ecdh", "auto"):
                # Default = the closed real mechanism (X25519 ECDH per-process key).
                # "default"/"303" stay available only as deterministic fixture mode.
                ecdh_info = ecdh_available()
                if not ecdh_info.get("generate_session_keys"):
                    detail = (
                        "import_error=%s" % ecdh_info["import_error"]
                        if ecdh_info.get("import_error")
                        else "path=%s exists=%s" % (ecdh_info["path"], ecdh_info["exists"])
                    )
                    raise RuntimeError(
                        "key_mode='ecdh' requested but xhs_tiny_ecdh.generate_session_keys() "
                        "is unavailable (%s)" % detail)
                keys = generate_ecdh_keys()
                key_source = "ecdh"
            else:
                keys = default_keys()
                key_source = "default-303-tuple"
        self.k32, self.key16, self.iv16, self.s64 = normalize_keys(keys)
        self.key_source = key_source
        # Real-device baselines carry a 128-hex (64-byte) x-mini-mua meta["s"]
        # derived deterministically from session s64 + device seed.
        if s_hex and str(s_hex).strip():
            self.s_hex = str(s_hex).strip().lower()
        else:
            self.s_hex = hashlib.sha512(
                self.s64 + b"|xhs-meta-s64|" + self._seed_material).hexdigest()

    def export_session_keys(self) -> dict:
        """Export current ECDH session key material & next counter for session persistence."""
        return {
            "tiny_k32": self.k32.hex(),
            "tiny_key16": self.key16.hex(),
            "tiny_iv16": self.iv16.hex(),
            "tiny_s64": self.s64.hex(),
            "tiny_s_hex": self.s_hex,
            "tiny_counter": int(self._counter),
        }

    # -- helpers ---------------------------------------------------------
    def _rng_label(self, label: str) -> random.Random:
        h = hashlib.sha256(self._seed_material + b"|" + label.encode("utf-8")).digest()
        return random.Random(int.from_bytes(h, "big"))

    def next_counter(self) -> int:
        c = self._counter
        self._counter += 1
        return c

    @property
    def counter(self) -> int:
        """Next counter value to be used."""
        return self._counter

    def _meta(self, c: int, logged_in: bool, u: str | None) -> dict:
        if (not logged_in
                and (self.guest_coldstart or getattr(self, "meta_mode", None) == "guest")):
            t_val = dict(GUEST_META_T)
        else:
            t_val = dict(self._meta_t)
        meta = {
            "a": META_A,
            "c": int(c),
            "k": self.k32.hex(),
            "p": META_P,
            "s": self.s_hex,
            "t": t_val,
            "v": META_V,
        }
        if logged_in and u:
            meta["u"] = u
        return dict(sorted(meta.items()))

    def _make_mua_header(self, dev, now_ms: int, gid: str | None,
                         c: int, logged_in: bool, u: str | None):
        plain_obj = VD.build_mua_inner_plain(dev, now_ms=now_ms, gid=gid or "")
        plain = VD.dumps_compact(plain_obj)
        tail = MT.build_tail(plain, self.key16, self.iv16)
        meta = self._meta(c, logged_in, u)
        header = FMT.encode_mua_header(meta, tail)
        return header, meta, plain, tail

    def _s2_fields(self, now_ms: int, c: int, rng: random.Random | None) -> dict:
        r = rng or self._rng_label("s2|%d" % c)
        sfp = SFP_PREFIX + r.randbytes(32)
        nonce = r.randbytes(16)
        vm = hashlib.sha256(self._seed_material + b"|vm").hexdigest()
        kid = self._s2_kid if rng is None else r.getrandbits(32)
        sfa = self._s2_sfa if rng is None else (
            (0x90000000 + (r.randrange(0, 0x2f000000) & ~0xFFF) + 0x651) | 1
        )
        return S2.default_fields(rt=int(now_ms), vm=vm, kid=kid, sfa=sfa,
                                 sfp=sfp, nonce=nonce)

    # -- main signing API ------------------------------------------------
    def sign_headers(self, method: str = "GET", url: str = "", body=b"",
                     extra_headers: dict | None = None, *,
                     gid=_UNSET, u=_UNSET, logged_in: bool | None = None,
                     s1_mode: str | None = None, now_ms: int | None = None,
                     include_shield: bool = True, shield_mode: str | None = None,
                     sid: str | None = None, k64=None, main_hmac: str | None = None,
                     device: VD.VirtualDevice | None = None,
                     rng: random.Random | None = None,
                     _counter: int | None = None) -> dict:
        """Generate x-mini-gid/mua/sig/s2/s1 (+ optional shield)."""
        import urllib.parse
        dev = device or self.device
        method = (method or "GET").upper()
        body_b = body.encode("utf-8") if isinstance(body, str) else bytes(body or b"")
        parts = urllib.parse.urlsplit(url or "/")
        path = parts.path or "/"
        query = parts.query or ""
        now = int(now_ms) if now_ms is not None else int(dev.now_ms)

        c = self.next_counter() if _counter is None else int(_counter)
        g = self.gid if gid is _UNSET else gid
        li = self.logged_in if logged_in is None else bool(logged_in)
        uv = self._default_u if u is _UNSET else u
        if li and uv is None:
            uv = self._default_u
        if not li:
            uv = None

        mua_header, meta, plain, tail = self._make_mua_header(
            dev, now, g, c, li, uv)
        sig = SIG.x_mini_sig(method, path, query, body_b, mua_header)

        fields = self._s2_fields(now, c, rng if rng is not None else self.rng)
        s2_header = S2.build_s2_header_from_request(
            method, path, query, body_b, mua_header, fields)

        resolved_s1_mode = s1_mode or self.s1_mode
        s1_hdr = build_s1_header(
            c, resolved_s1_mode,
            method=method, path=path, query=query, body=body_b,
            mua=mua_header, ts=now // 1000, rand_kind=self.s1_rand_kind)

        headers: dict[str, str] = {}
        if g:
            headers["x-mini-gid"] = g
        headers["x-mini-mua"] = mua_header
        headers["x-mini-sig"] = sig
        headers["x-mini-s2"] = s2_header
        headers["x-mini-s1"] = s1_hdr

        if include_shield:
            mode = shield_mode or ("main" if li else "guest")
            hdrs_for_shield = dict(extra_headers or {})
            body_str = body_b.decode("utf-8", errors="surrogateescape")
            sid_use = sid if sid not in (None, "") else self.sid
            sh = OFFLINE.sign(url, headers=hdrs_for_shield, body=body_str,
                              mode=mode, sid=sid_use, device_id=dev.device_id,
                              ms=now, k64=k64, main_hmac=main_hmac)
            headers["shield"] = sh["shield"]
            headers["xy-platform-info"] = sh["xy-platform-info"]
        return headers

    # -- request-envelope helpers ---------------------------------------
    def _session_e(self, dev, now_ms: int, login: bool, sid: str | None,
                   uid: str | None) -> dict:
        sid_default = self.sid if self.sid.startswith("session.") else "session." + self.sid
        if not login:
            return {"device_id": dev.device_id, "rr": "0",
                    "sid": sid or "", "uid": uid or ""}
        r = self._rng_label("tt|%d" % now_ms)
        raw = bytes([0x30, 0x45, 0x02, 0x21, 0x00]) + r.randbytes(32) + \
            bytes([0x02, 0x20]) + r.randbytes(32)
        tt = base64.b64encode(raw).decode("ascii")
        eff_sid = sid_default if sid is None else sid
        eff_uid = self.uid if uid is None else uid
        return {
            "cc": 47,
            "dd": dev.start_ms,
            "device_id": dev.device_id,
            "kk": dev.x302,
            "now": int(now_ms),
            "rr": "0",
            "sid": eff_sid,
            "tt": tt,
            "uid": eff_uid,
            "vv": 2,
        }

    def _request_headers(self, dev, url, body_bytes, extra, gid, u, login,
                         now, c, include_shield, shield_mode, sid, k64, main_hmac):
        base_extra = {"content-type": "application/json",
                      "user-agent": "okhttp/3.14.9.58"}
        if extra:
            base_extra.update(extra)
        xh = self.sign_headers("POST", url, body_bytes, extra_headers=base_extra,
                               gid=gid, u=u, logged_in=login, now_ms=now,
                               include_shield=include_shield,
                               shield_mode=shield_mode, sid=sid,
                               k64=k64, main_hmac=main_hmac,
                               device=dev, _counter=c)
        out = dict(base_extra)
        out["content-length"] = str(len(body_bytes))
        out.update(xh)
        return out

    def build_register_request(self, dev: VD.VirtualDevice | None = None,
                               gid: str | None = None, *,
                               login: bool | None = None,
                               sid: str | None = None, uid: str | None = None,
                               u=_UNSET, now_ms: int | None = None,
                               url: str | None = None,
                               extra_headers: dict | None = None,
                               include_shield: bool = True,
                               **kwargs):
        """Build a complete offline register/android request.

        Returns ``(url, headers, body_bytes)``.  Anonymous by default when
        ``gid`` is None; logged-in when a gid is supplied (22-key plaintext).
        """
        dev = dev or self.device
        now = int(now_ms) if now_ms is not None else int(dev.now_ms)
        eff_login = (gid is not None) if login is None else bool(login)
        eff_gid = gid
        if eff_login and not eff_gid:
            eff_gid = self.gid or dev.gid
        c = self.next_counter()
        plain = VD.build_register_plain(dev, gid=eff_gid if eff_login else None)
        raw = VD.dumps_compact(plain)
        ct = DC.encrypt_d(raw, self.key16, self.iv16)
        d_b64 = base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")
        uv = (self._default_u if u is _UNSET else u) if eff_login else None
        e = self._session_e(dev, now, eff_login, sid, uid)
        env = {
            "a": META_A, "c": c, "d": d_b64, "e": e, "k": self.k32.hex(),
            "p": META_P, "s": self.s_hex, "v": META_V,
        }
        if eff_gid:
            env["g"] = eff_gid
        if eff_login and uv:
            env["u"] = uv
        body = VD.dumps_compact(env)
        url = url or "https://as.xiaohongshu.com/api/v1/register/android"
        headers = self._request_headers(dev, url, body, extra_headers,
                                        eff_gid, uv, eff_login, now, c,
                                        include_shield, kwargs.get("shield_mode"),
                                        sid, kwargs.get("k64"),
                                        kwargs.get("main_hmac"))
        return url, headers, body

    def build_profile_request(self, dev: VD.VirtualDevice | None = None,
                              gid: str | None = None, *,
                              logged_in: bool | None = None,
                              sid: str | None = None, uid: str | None = None,
                              u=_UNSET, now_ms: int | None = None,
                              url: str | None = None,
                              extra_headers: dict | None = None,
                              include_shield: bool = True,
                              overrides: dict | None = None,
                              rich_e: bool | None = None,
                              **kwargs):
        """Build a complete offline profile/android request."""
        dev = dev or self.device
        now = int(now_ms) if now_ms is not None else int(dev.now_ms)
        eff_login = (gid is not None) if logged_in is None else bool(logged_in)
        eff_gid = gid if gid is not None else (self.gid or dev.gid)
        c = self.next_counter()
        plain = VD.build_profile_plain(dev, gid=eff_gid, logged_in=eff_login,
                                       **(overrides or {}))
        raw = VD.dumps_compact(plain)
        ct = DC.encrypt_d(raw, self.key16, self.iv16)
        d_b64 = base64.urlsafe_b64encode(ct).decode("ascii").rstrip("=")
        uv = (self._default_u if u is _UNSET else u) if eff_login else None
        use_rich_e = eff_login if rich_e is None else bool(rich_e)
        e = self._session_e(dev, now, use_rich_e, sid, uid)
        env = {
            "a": META_A, "c": c, "d": d_b64, "e": e, "g": eff_gid,
            "k": self.k32.hex(), "p": META_P, "s": self.s_hex,
            "v": META_V,
        }
        if eff_login and uv:
            env["u"] = uv
        body = VD.dumps_compact(env)
        url = url or "https://as.xiaohongshu.com/api/v1/profile/android"
        headers = self._request_headers(dev, url, body, extra_headers,
                                        eff_gid, uv, eff_login, now, c,
                                        include_shield, kwargs.get("shield_mode"),
                                        sid, kwargs.get("k64"),
                                        kwargs.get("main_hmac"))
        return url, headers, body

    def build_prb_request(self, dev: VD.VirtualDevice | None = None,
                          gid: str | None = None, u=_UNSET, *,
                          logged_in: bool | None = None,
                          sid: str | None = None, uid: str | None = None,
                          now_ms: int | None = None,
                          prb_mode: int = 0,
                          url: str | None = None,
                          extra_headers: dict | None = None,
                          include_shield: bool = True,
                          rng: random.Random | None = None,
                          **kwargs):
        """Build a complete offline prb/android request."""
        dev = dev or self.device
        now = int(now_ms) if now_ms is not None else int(dev.now_ms)
        eff_gid = gid if gid is not None else (self.gid or dev.gid)
        eff_login = bool(eff_gid or u is not _UNSET) if logged_in is None else bool(logged_in)
        c = self.next_counter()
        plain = VD.build_prb_plain(dev, now_ms=now, rng=rng)
        raw = VD.dumps_compact(plain)
        ct = DC.encrypt_d(raw, self.key16, self.iv16)
        d_raw = DC.build_prb_d(prb_mode, ct, self.k32)
        d_b64 = base64.urlsafe_b64encode(d_raw).decode("ascii").rstrip("=")
        uv = (self._default_u if u is _UNSET else u) if eff_login else None
        e = self._session_e(dev, now, eff_login, sid, uid)
        env = {
            "a": META_A, "c": c, "d": d_b64, "e": e, "g": eff_gid,
            "p": META_P, "s": self.s_hex, "v": META_V,
        }
        if eff_login and uv:
            env["u"] = uv
        body = VD.dumps_compact(env)
        url = url or "https://as.xiaohongshu.com/api/v1/prb/android"
        headers = self._request_headers(dev, url, body, extra_headers,
                                        eff_gid, uv, eff_login, now, c,
                                        include_shield, kwargs.get("shield_mode"),
                                        sid, kwargs.get("k64"),
                                        kwargs.get("main_hmac"))
        return url, headers, body

    # -- summary ---------------------------------------------------------
    def summary(self) -> dict:
        return {
            "seed": self.seed,
            "device": self.device.summary(),
            "fingerprint_mode": self.fingerprint_mode,
            "key_source": self.key_source,
            "key_fingerprint": hashlib.sha256(self.k32 + self.key16 + self.iv16).hexdigest()[:16],
            "gid": self.gid,
            "logged_in": self.logged_in,
            "next_counter": self._counter,
            "s1_mode": self.s1_mode,
            "s1_rand_kind": self.s1_rand_kind,
            "meta_s_hex_len": len(self.s_hex),
            "ecdh": ecdh_available(),
            "s1_mode0_available": s1_mode0_available(),
        }


# ---------------------------------------------------------------------------
# End-to-end offline self-test
# ---------------------------------------------------------------------------

def _decode_d_b64(d_b64: str) -> bytes:
    return FMT.b64url_decode(d_b64)


def selftest(seed="t4-pure-tiny-selftest", verbose: bool = False) -> dict:
    """End-to-end offline verification of the unified engine."""
    from xhs_s2sig_general import generate as s2_generate  # local import
    from xhs_s2sig_pure import build_dmac_message

    now = 1798172512618
    dev = VD.VirtualDevice.generate(seed=seed, model_preset="pixel5_android14",
                                    now_ms=now)
    gid = dev.gid
    signer = PureTinySigner(device=dev, gid=None, logged_in=False,
                            sid=DEFAULT_SID, uid=DEFAULT_UID, counter_start=165,
                            s1_mode="mode1")
    key16, iv16, k32, s64 = signer.key16, signer.iv16, signer.k32, signer.s64

    checks = {}

    # 1) Header signing (guest, no gid yet) over a GET request.
    url = ("https://edith.xiaohongshu.com/api/sns/v1/system_service/config"
           "?launchtimes=1")
    h = signer.sign_headers("GET", url, b"", now_ms=now,
                            rng=random.Random(7))
    checks["guest_no_gid_header_absent"] = "x-mini-gid" not in h
    checks["five_mini_headers_present"] = all(
        k in h for k in ("x-mini-mua", "x-mini-sig", "x-mini-s2", "x-mini-s1"))
    checks["shield_present"] = h.get("shield", "").startswith("XY") and \
        "xy-platform-info" in h

    mh = FMT.decode_mua_header(h["x-mini-mua"])
    meta = mh["meta"]
    pt_bytes, _z = MT.decode_tail(mh["tail"], key16, iv16)
    inner = json.loads(pt_bytes.decode("utf-8"))
    expected_inner = VD.build_mua_inner_plain(dev, now_ms=now, gid="")
    checks["mua_inner_96_keys"] = len(inner) == 96
    checks["mua_inner_decrypt_equal"] = VD.dumps_compact(inner) == \
        VD.dumps_compact(expected_inner)
    checks["mua_aligned_constants"] = (inner.get("x131") == "0" and
                                       inner.get("x305") == -3 and
                                       inner.get("x301") == "ABSENT" and
                                       inner.get("x269") == 1230768000000)
    checks["mua_meta_canonical"] = FMT.encode_mua_header(meta, mh["tail"]) == \
        h["x-mini-mua"]
    checks["mua_guest_no_u"] = "u" not in meta
    checks["mua_meta_c_counter"] = meta.get("c") == 165
    want_s_len = 128
    checks["mua_meta_k_s"] = (meta.get("k") == k32.hex() and
                              meta.get("s") == signer.s_hex and
                              len(meta.get("s") or "") == want_s_len)

    # 2) x-mini-sig recomputation.
    import urllib.parse
    pu = urllib.parse.urlsplit(url)
    sig_again = SIG.x_mini_sig("GET", pu.path, pu.query, b"", h["x-mini-mua"])
    checks["xminisig_recomputed_equal"] = sig_again == h["x-mini-sig"]

    # 3) x-mini-s2 decode + full rebuild, incl. external s2.sig check.
    s2_map = FMT.decode_s2_map(h["x-mini-s2"])
    checks["s2_field_order"] = list(s2_map.keys()) == S2.S2_FIELD_ORDER
    checks["s2_sfp_40B_prefix"] = (len(s2_map["sfp"]) == 40 and
                                   s2_map["sfp"][:8] == SFP_PREFIX)
    checks["s2_nonce_16B"] = len(s2_map["nonce"]) == 16
    token = S2.derive_dmac_token("GET", pu.path, pu.query, b"", h["x-mini-mua"])
    fields14 = {k: s2_map[k] for k in S2.PREIMAGE_FIELD_ORDER}
    s2_again = S2.build_s2_header_from_request(
        "GET", pu.path, pu.query, b"", h["x-mini-mua"], fields14)
    checks["s2_header_rebuilt_equal"] = s2_again == h["x-mini-s2"]
    sig_ext, info_ext = s2_generate(build_dmac_message(token, fields14))
    checks["s2_sig_external_equal"] = sig_ext == s2_map["sig"]

    # 4) x-mini-s1 mode1.
    s1_parsed = FMT.parse_s1_header(h["x-mini-s1"])
    checks["s1_mode1_header_equal"] = h["x-mini-s1"] == build_s1_header(165, "mode1")
    checks["s1_mode_and_counter"] = (s1_parsed["mode"] == 1 and
                                     s1_parsed["counter"] == 165 and
                                     len(s1_parsed["raw"]) == 62)

    # 5) Counter increment and logged-in mua (separate signer to keep 165 clean).
    h2 = signer.sign_headers("GET", url, b"", now_ms=now,
                             rng=random.Random(8))
    meta2 = FMT.decode_mua_header(h2["x-mini-mua"])["meta"]
    checks["counter_monotonic"] = meta2["c"] == 166 and \
        FMT.parse_s1_header(h2["x-mini-s1"])["counter"] == 166
    checks["two_headers_differ"] = h["x-mini-mua"] != h2["x-mini-mua"] and \
        h["x-mini-s2"] != h2["x-mini-s2"]

    signer_li = PureTinySigner(device=dev, gid=gid, u="00000000" + "ab" * 16,
                               logged_in=True, counter_start=200,
                               keys=(k32, key16, iv16, s64))
    h_li = signer_li.sign_headers(
        "GET", "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0",
        b"", now_ms=now, rng=random.Random(9))
    m_li = FMT.decode_mua_header(h_li["x-mini-mua"])
    checks["logged_gid_header"] = h_li.get("x-mini-gid") == gid
    checks["logged_meta_has_u"] = m_li["meta"].get("u") == "00000000" + "ab" * 16
    pt_li, _ = MT.decode_tail(m_li["tail"], key16, iv16)
    inner_li = json.loads(pt_li.decode("utf-8"))
    checks["logged_mua_x146_gid"] = inner_li["x146"] == gid
    checks["logged_shield_main_len"] = len(base64.b64decode(h_li["shield"][2:])) == 162

    # 6) Offline request builders + d roundtrips.
    signer2 = PureTinySigner(device=dev, gid=None, logged_in=False,
                             counter_start=300, keys=(k32, key16, iv16, s64))
    r_url, r_hdr, r_body = signer2.build_register_request(
        dev=dev, gid=None, login=False, now_ms=now)
    r_env = json.loads(r_body)
    r_plain_bytes = DC.decrypt_d(_decode_d_b64(r_env["d"]), key16, iv16)
    r_plain = json.loads(r_plain_bytes.decode("utf-8"))
    checks["register_anon_21keys"] = set(r_plain) == set(
        VD.build_register_plain(dev)) and len(r_plain) == 21
    checks["register_anon_roundtrip"] = r_plain_bytes == VD.dumps_compact(
        VD.build_register_plain(dev))
    checks["register_anon_env"] = (r_env["k"] == k32.hex() and
                                   r_env["s"] == signer2.s_hex and
                                   "g" not in r_env and "u" not in r_env and
                                   "x-mini-gid" not in r_hdr)
    checks["register_anon_sig"] = hdr_sig_ok(r_hdr, "POST", r_url, r_body)
    checks["register_anon_meta_c"] = FMT.decode_mua_header(
        r_hdr["x-mini-mua"])["meta"]["c"] == r_env["c"]

    l_url, l_hdr, l_body = signer2.build_register_request(
        dev=dev, gid=gid, login=True, u="00000000" + "cd" * 16, now_ms=now)
    l_env = json.loads(l_body)
    l_plain = json.loads(DC.decrypt_d(_decode_d_b64(l_env["d"]), key16, iv16))
    checks["register_login_22keys"] = len(l_plain) == 22 and \
        l_plain.get("x145") == {"com.xingin.xhs": gid}
    checks["register_login_env_u_gid"] = (l_env.get("g") == gid and
                                          l_env.get("u") == "00000000" + "cd" * 16)
    checks["register_login_header_gid"] = l_hdr.get("x-mini-gid") == gid

    p_url, p_hdr, p_body = signer2.build_profile_request(
        dev=dev, gid=gid, logged_in=False, now_ms=now)
    p_env = json.loads(p_body)
    p_plain = json.loads(DC.decrypt_d(_decode_d_b64(p_env["d"]), key16, iv16))
    checks["profile_guest_199keys"] = len(p_plain) == 199 and "x124" not in p_plain
    checks["profile_guest_env"] = (p_env.get("g") == gid and
                                   "u" not in p_env and "k" in p_env)
    pl_url, pl_hdr, pl_body = signer2.build_profile_request(
        dev=dev, gid=gid, logged_in=True, now_ms=now)
    pl_env = json.loads(pl_body)
    pl_plain = json.loads(DC.decrypt_d(_decode_d_b64(pl_env["d"]), key16, iv16))
    checks["profile_login_200keys"] = (len(pl_plain) == 200 and
                                       "x124" in pl_plain and
                                       pl_plain["x124"] == dev.webview_ua)
    checks["profile_login_u"] = "u" in pl_env and pl_hdr.get("x-mini-gid") == gid

    b_url, b_hdr, b_body = signer2.build_prb_request(
        dev=dev, gid=gid, u="00000000" + "ef" * 16, now_ms=now)
    b_env = json.loads(b_body)
    d_raw = _decode_d_b64(b_env["d"])
    mode, ct, kblob = DC.split_prb_d(d_raw, k32)
    b_plain = json.loads(DC.decrypt_d(ct, key16, iv16))
    checks["prb_mode0"] = mode == 0 and kblob == k32
    checks["prb_9keys"] = set(b_plain) == {"a", "et", "g", "l", "m", "p", "st", "t", "tp"}
    checks["prb_no_k_in_body"] = "k" not in b_env
    checks["prb_roundtrip"] = DC.build_prb_d(mode, ct, kblob) == d_raw

    # 7) Explicit keys and key-mode availability.
    explicit = normalize_keys((k32, key16, iv16, s64))
    checks["explicit_keys_roundtrip"] = explicit == (k32, key16, iv16, s64)
    ecdh = ecdh_available()
    checks["ecdh_probe_ok"] = isinstance(ecdh, dict)
    checks["ecdh_available_now"] = bool(ecdh.get("generate_session_keys"))
    if ecdh.get("generate_session_keys"):
        try:
            ek = generate_ecdh_keys()
            checks["ecdh_generate_ok"] = (len(ek[0]) == 32 and len(ek[1]) == 16
                                          and len(ek[2]) == 16 and len(ek[3]) == 32)
            ek2 = generate_ecdh_keys()
            checks["ecdh_two_groups_differ"] = ek[0] != ek2[0] and ek[1] != ek2[1]
        except Exception as exc:  # pragma: no cover
            checks["ecdh_generate_ok"] = False
            checks["ecdh_error"] = repr(exc)

    # 8) Full-stack ECDH keys + request-bound mode=0 x-mini-s1.
    def _decrypt_mode0_raw(raw: bytes):
        """Decrypt one 62-byte mode=0 raw -> (counter, ct48, tail8, p48)."""
        if len(raw) != 62 or raw[0] != 0 or raw[5] != 0x01:
            raise ValueError("not a mode0 raw 62B value")
        ctr = int.from_bytes(raw[1:5], "little")
        ct = raw[6:54]
        tail = raw[54:62]
        b1, b2, b3 = ct[0:16], ct[16:32], ct[32:48]
        p1 = bytes(a ^ b for a, b in zip(S1.decrypt_block_mode0(b1), S1.IV_MASK))
        p2 = bytes(a ^ b for a, b in zip(S1.decrypt_block_mode0(b2), b1))
        p3 = bytes(a ^ b for a, b in zip(S1.decrypt_block_mode0(b3), b2))
        return ctr, ct, tail, p1 + p2 + p3

    checks["s1_mode0_available_now"] = bool(s1_mode0_available())
    if checks["s1_mode0_available_now"]:
        # Backward-compatible single-arg mode=0 call == frozen snapshot.
        frozen_hdr = build_s1_header(165, "mode0")
        frozen_raw = base64.b64decode(frozen_hdr)
        checks["mode0_legacy_frozen_ok"] = (
            frozen_hdr == S1.header_mode0(165)
            and len(frozen_raw) == 62 and frozen_raw[0] == 0)

        # ECDH-keyed = zero snapshot / zero 303 tuple.
        s_ec = PureTinySigner(device=dev, key_mode="ecdh", s1_mode="mode0",
                              counter_start=400, gid=None, logged_in=False,
                              sid=DEFAULT_SID, uid=DEFAULT_UID)
        checks["ecdh_engine_key_source"] = (s_ec.key_source == "ecdh" and
                                            s_ec.s1_mode == "mode0")
        checks["ecdh_engine_keys_fresh_from_default"] = (
            (s_ec.k32, s_ec.key16, s_ec.iv16) != (k32, key16, iv16))

        reqs = [
            ("GET", "https://edith.xiaohongshu.com/api/sns/v1/system_service/config"
                    "?launchtimes=1", b""),
            ("POST", "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0",
             b'{"source_note_id":"t4-mode0-probe"}'),
        ]
        raws = []
        mode0_field_ok = True
        for idx, (m, u_, b_) in enumerate(reqs):
            hh = s_ec.sign_headers(m, u_, b_, now_ms=now,
                                   rng=random.Random(500 + idx))
            raw = base64.b64decode(hh["x-mini-s1"])
            raws.append(raw)
            parsed = FMT.parse_s1_header(hh["x-mini-s1"])
            pu_ = urllib.parse.urlsplit(u_)
            ctr, ct, tail, p48 = _decrypt_mode0_raw(raw)
            ts = now // 1000
            p44 = p48[:44]
            exp_digest = S1.mode0_digest32(ts, m, pu_.path, pu_.query, b_,
                                           hh["x-mini-mua"], ctr, "glibc")
            src = S1.derive_src32(m, pu_.path, pu_.query, b_, hh["x-mini-mua"], ctr)
            p8, p4 = S1.mode0_perms(ts, "glibc")
            exp_digest2 = S1.mix_src32(src, p8, p4)
            exp_req_raw = S1.build_mode0(
                ctr, method=m, path=pu_.path, query=pu_.query, body=b_,
                mua=hh["x-mini-mua"], ts=ts, rand_kind="glibc")
            exp_hdr = S1.header_mode0(
                ctr, method=m, path=pu_.path, query=pu_.query, body=b_,
                mua=hh["x-mini-mua"], ts=ts, rand_kind="glibc")
            ok = (
                parsed["mode"] == 0 and parsed["counter"] == ctr and len(raw) == 62
                and raw[5] == 0x01
                and p44[0:4] == ts.to_bytes(4, "little")          # P1
                and p44[4:8] == S1.mode0_w1(ts, "glibc")          # P2
                and p44[8:10] == b"\x00\x00"                       # P3
                and p44[10:42] == exp_digest == exp_digest2        # P4
                and p44[42:44] == S1.mode0_p42(ts, "glibc")        # P5
                and p48[44:48] == b"\x04\x04\x04\x04"              # P6
                and tail == S1.mode0_tail8(p44, ct)                # tail8 (dual CRC32)
                and S1.mode0_cbc_encrypt(p48) == ct
                and raw == exp_req_raw and hh["x-mini-s1"] == exp_hdr
            )
            mode0_field_ok = mode0_field_ok and ok
            # per-request signature still binds the request + mua
            if not hdr_sig_ok(hh, m, u_, b_):
                mode0_field_ok = False
        checks["mode0_request_bound_fields_ok"] = mode0_field_ok
        checks["mode0_two_requests_differ"] = (
            raws[0] != raws[1] and raws[0][6:54] != raws[1][6:54])

        # ECDH fresh keys: mua tail roundtrip + d crypto roundtrips.
        h_ec = s_ec.sign_headers(reqs[0][0], reqs[0][1], reqs[0][2],
                                 now_ms=now, rng=random.Random(520))
        mh_ec = FMT.decode_mua_header(h_ec["x-mini-mua"])
        checks["ecdh_mua_meta_k"] = mh_ec["meta"]["k"] == s_ec.k32.hex()
        pt_ec, _z = MT.decode_tail(mh_ec["tail"], s_ec.key16, s_ec.iv16)
        checks["ecdh_mua_tail_roundtrip"] = (
            pt_ec == VD.dumps_compact(
                VD.build_mua_inner_plain(dev, now_ms=now, gid="")))

        s_ec2 = PureTinySigner(device=dev, key_mode="ecdh", s1_mode="mode0",
                               counter_start=450, gid=dev.gid, logged_in=True,
                               sid=DEFAULT_SID, uid=DEFAULT_UID)
        _, rh, rb = s_ec2.build_register_request(
            dev=dev, gid=None, login=False, now_ms=now, include_shield=False)
        renv = json.loads(rb)
        rplain = DC.decrypt_d(_decode_d_b64(renv["d"]), s_ec2.key16, s_ec2.iv16)
        checks["ecdh_register_d_roundtrip"] = (
            rplain == VD.dumps_compact(VD.build_register_plain(dev)))
        _, ph, pb = s_ec2.build_profile_request(
            dev=dev, gid=dev.gid, logged_in=True, now_ms=now, include_shield=False)
        penv = json.loads(pb)
        pplain = DC.decrypt_d(_decode_d_b64(penv["d"]), s_ec2.key16, s_ec2.iv16)
        checks["ecdh_profile_d_roundtrip"] = (
            pplain == VD.dumps_compact(
                VD.build_profile_plain(dev, gid=dev.gid, logged_in=True)))
        _, bh, bb = s_ec2.build_prb_request(
            dev=dev, gid=dev.gid, u="00000000" + "12" * 16, now_ms=now,
            include_shield=False)
        benv = json.loads(bb)
        bmode, bct, bk = DC.split_prb_d(_decode_d_b64(benv["d"]), s_ec2.k32)
        bplain = DC.decrypt_d(bct, s_ec2.key16, s_ec2.iv16)
        checks["ecdh_prb_d_roundtrip"] = (
            bmode == 0 and bk == s_ec2.k32
            and json.loads(bplain).keys() == {
                "a", "et", "g", "l", "m", "p", "st", "t", "tp"})

    failed = [k for k, v in checks.items() if not v]
    summary = {
        "ok": not failed,
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failed),
        "failed": failed,
        "fingerprint_mode": signer.fingerprint_mode,
        "meta_s_hex_len": len(signer.s_hex),
        "key_source": signer.key_source,
        "ecdh_available": ecdh,
        "s1_mode0_available": s1_mode0_available(),
        "ecdh_engine": checks.get("ecdh_engine_key_source", False),
        "mode0_request_bound": checks.get("mode0_request_bound_fields_ok", False),
        "header_lengths": {
            "mua": len(h["x-mini-mua"]), "s2": len(h["x-mini-s2"]),
            "s1": len(h["x-mini-s1"]), "sig": len(h["x-mini-sig"]),
            "shield_guest": len(h["shield"]),
            "shield_main": len(h_li["shield"]),
        },
        "plaintext_sizes": {
            "register21": len(VD.dumps_compact(VD.build_register_plain(dev))),
            "register22": len(VD.dumps_compact(VD.build_register_plain(dev, gid=gid))),
            "profile199": len(VD.dumps_compact(VD.build_profile_plain(dev, gid=gid))),
            "profile200": len(VD.dumps_compact(VD.build_profile_plain(dev, gid=gid, logged_in=True))),
            "mua96": len(VD.dumps_compact(VD.build_mua_inner_plain(dev, now_ms=now, gid=gid))),
        },
        "checks": checks,
    }
    if failed:
        raise AssertionError("pure tiny selftest failed: %r" % failed)
    if verbose:
        print(json.dumps(summary, ensure_ascii=False, indent=1))
    return summary


def hdr_sig_ok(headers: dict, method: str, url: str, body: bytes) -> bool:
    import urllib.parse
    p = urllib.parse.urlsplit(url)
    want = SIG.x_mini_sig(method, p.path, p.query, body, headers["x-mini-mua"])
    return want == headers["x-mini-sig"]


# ---------------------------------------------------------------------------
# Module-level convenience request builders (bind a signer to the device)
# ---------------------------------------------------------------------------

def build_register_request(dev: VD.VirtualDevice, gid: str | None = None,
                           **kwargs):
    """Convenience wrapper: PureTinySigner(device=dev).build_register_request(...)."""
    signer = PureTinySigner(device=dev, gid=None, logged_in=False)
    return signer.build_register_request(dev=dev, gid=gid, **kwargs)


def build_profile_request(dev: VD.VirtualDevice, gid: str | None = None,
                          **kwargs):
    """Convenience wrapper: PureTinySigner(device=dev).build_profile_request(...)."""
    signer = PureTinySigner(device=dev, gid=None, logged_in=False)
    return signer.build_profile_request(dev=dev, gid=gid, **kwargs)


def build_prb_request(dev: VD.VirtualDevice, gid: str | None = None,
                      u=_UNSET, **kwargs):
    """Convenience wrapper: PureTinySigner(device=dev).build_prb_request(...)."""
    signer = PureTinySigner(device=dev, gid=None, logged_in=False)
    return signer.build_prb_request(dev=dev, gid=gid, u=u, **kwargs)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _make_signer(args) -> PureTinySigner:
    keys = None
    if getattr(args, "keys", None):
        keys = json.loads(args.keys)
    return PureTinySigner(
        device=None, seed=getattr(args, "seed", None),
        model_preset=getattr(args, "preset", "pixel5_android14"),
        keys=keys, key_mode=getattr(args, "key_mode", "auto"),
        gid=getattr(args, "gid", None), u=getattr(args, "u", None),
        logged_in=bool(getattr(args, "login", False)),
        counter_start=getattr(args, "counter_start", 165),
        s1_mode=getattr(args, "s1_mode", "mode1"),
        s1_rand_kind=getattr(args, "s1_rand_kind", "glibc"),
        now_ms=getattr(args, "now_ms", None),
        fingerprint_mode=getattr(args, "fingerprint_mode", None))


def _print(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=1))


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("--selftest", "selftest"):
        summary = selftest()
        _print({k: v for k, v in summary.items() if k != "checks"})
        return 0

    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    for name in ("sign", "build-register", "build-profile", "build-prb", "selftest"):
        sp = sub.add_parser(name)
        sp.add_argument("--seed", default=None)
        sp.add_argument("--preset", default="pixel5_android14",
                        choices=["random"] + sorted(VD.MODEL_PRESETS))
        sp.add_argument("--now-ms", type=int, default=None)
        sp.add_argument("--counter-start", type=int, default=165)
        sp.add_argument("--keys", default=None,
                        help='JSON dict {"k":hex,"key":hex,"iv":hex,"s":hex}')
        sp.add_argument("--key-mode", default="auto", choices=("auto", "ecdh", "default"))
        sp.add_argument("--gid", default=None)
        sp.add_argument("--u", default=None)
        sp.add_argument("--login", action="store_true")
        sp.add_argument("--sid", default=DEFAULT_SID)
        sp.add_argument("--uid", default=DEFAULT_UID)
        sp.add_argument("--s1-mode", default="mode1", choices=S1_MODES)
        sp.add_argument("--s1-rand-kind", default="glibc",
                        choices=("glibc", "emulator"))
        sp.add_argument("--fingerprint-mode", default="diverse",
                        choices=("diverse",))
        sp.add_argument("--no-shield", action="store_true")
        sp.add_argument("--method", default="GET")
        sp.add_argument("--url", default=(
            "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1"))
        sp.add_argument("--body", default="")
        sp.add_argument("--json-only", action="store_true")
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 0
    if args.cmd == "selftest":
        summary = selftest()
        _print({k: v for k, v in summary.items() if k != "checks"})
        return 0

    signer = _make_signer(args)
    if args.cmd == "sign":
        h = signer.sign_headers(
            args.method, args.url, args.body.encode("utf-8"),
            gid=args.gid, u=args.u, logged_in=bool(args.login),
            include_shield=not args.no_shield, sid=args.sid, now_ms=args.now_ms)
        summary = {
            "offline_only": True,
            "method": args.method,
            "url": args.url,
            "headers": h,
            "lengths": {k: len(v) for k, v in h.items()},
            "signer": signer.summary(),
        }
        _print(summary)
        return 0
    if args.cmd == "build-register":
        url, hdr, body = signer.build_register_request(
            gid=args.gid, login=None, sid=args.sid, uid=args.uid,
            now_ms=args.now_ms, include_shield=not args.no_shield)
        env = json.loads(body)
        plain = json.loads(DC.decrypt_d(
            _decode_d_b64(env["d"]), signer.key16, signer.iv16))
        _print({
            "offline_only": True, "url": url, "body_len": len(body),
            "body_keys": sorted(env), "envelope_c": env["c"],
            "plaintext_keys": len(plain), "plaintext_x145": plain.get("x145"),
            "header_names": sorted(hdr),
            "x_mini": {k: len(v) for k, v in hdr.items() if k.startswith("x-mini-")},
            "signer": signer.summary(),
        })
        return 0
    if args.cmd == "build-profile":
        url, hdr, body = signer.build_profile_request(
            gid=args.gid, logged_in=bool(args.login) if args.login else None,
            sid=args.sid, uid=args.uid, now_ms=args.now_ms,
            include_shield=not args.no_shield)
        env = json.loads(body)
        plain = json.loads(DC.decrypt_d(
            _decode_d_b64(env["d"]), signer.key16, signer.iv16))
        _print({
            "offline_only": True, "url": url, "body_len": len(body),
            "body_keys": sorted(env), "envelope_c": env["c"],
            "plaintext_keys": len(plain), "has_x124": "x124" in plain,
            "header_names": sorted(hdr),
            "x_mini": {k: len(v) for k, v in hdr.items() if k.startswith("x-mini-")},
            "signer": signer.summary(),
        })
        return 0
    if args.cmd == "build-prb":
        url, hdr, body = signer.build_prb_request(
            gid=args.gid, u=args.u if args.u is not None else _UNSET,
            logged_in=bool(args.login) if args.login else None,
            sid=args.sid, uid=args.uid, now_ms=args.now_ms,
            include_shield=not args.no_shield)
        env = json.loads(body)
        mode, ct, kblob = DC.split_prb_d(_decode_d_b64(env["d"]), signer.k32)
        plain = json.loads(DC.decrypt_d(ct, signer.key16, signer.iv16))
        _print({
            "offline_only": True, "url": url, "body_len": len(body),
            "body_keys": sorted(env), "envelope_c": env["c"],
            "prb_mode": mode, "plaintext_keys": len(plain),
            "header_names": sorted(hdr),
            "x_mini": {k: len(v) for k, v in hdr.items() if k.startswith("x-mini-")},
            "signer": signer.summary(),
        })
        return 0
    ap.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
