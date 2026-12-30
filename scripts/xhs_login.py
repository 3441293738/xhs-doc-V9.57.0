#!/usr/bin/env python3
"""小红书 9.57.0 纯协议密码登录与 SSK 密钥交换客户端（不依赖手机 / App / Frida）。

整条链纯 Python：
  1. 口令摘要：`MD5(password.encode("utf-8")).hexdigest().lower()`；
  2. 客户端 X25519 临时密钥对 -> `client_public_key_base64` 随登录表单上送；
  3. 公共参数 `xy-common-params` + `xy-platform-info` + `shield`；
  4. `POST /api/sns/v4/user/login/password`（form-urlencoded: password, zone, phone + 设备字段）；
  5. 响应里取 `sid` / `id_token` / `ssk`（服务端用共享密钥 AES-256-GCM 加密的 32 字节 SSK），
     用 `X25519(client_priv, SERVER_PUBLIC_KEY)` 派生的共享密钥解密，得到 SID + SSK 会话。

说明：本开源版本仅提供密码登录、设备激活与会话续期，不包含短信验证码登录与账号注册链路。
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import warnings

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from common_params import common_params  # noqa: E402
from xhs_offline_sign import sign as shield_sign, VERSION_CODE  # noqa: E402
from xhs_session_fields import assemble as assemble_fields  # noqa: E402

BASE = "https://edith.xiaohongshu.com"
LOGIN_PATH = "/api/sns/v4/user/login/password"
ACTIVATE_PATH = "/api/sns/v1/user/activate"

ANDROID_APP_UA = (
    "Dalvik/2.1.0 (Linux; U; Android 14; Pixel 5 Build/UP1A.231105.001.B2) "
    "Resolution/1080*2340 Version/9.57.0 Build/9570805 Device/(Google;Pixel 5) "
    "discover/9.57.0 NetType/WiFi"
)
HOST_CLUSTERS: dict[str, dict[str, str]] = {
    "cn": {"edith": "https://edith.xiaohongshu.com"},
    "intl": {"edith": "https://edith.rnote.com"},
}
SERVER_PUBLIC_KEY = bytes.fromhex("2abd22ca0b02bb78a760935708be24e09bb369843669f235c5bc1cec11fab26f")
DEFAULT_DEVICE_ID = "00000000-0000-4000-8000-000000000001"
DEFAULT_GID = "7f450000111122223333444455556666777788889999aaaabbbbcccc"

ENV_PROFILE_COMMON_KEYS = (
    "channel", "origin_channel", "overseas_channel", "lang", "dlang", "mlanguage",
    "tz", "data_ctry", "holder_ctry", "active_ctry",
)
SIGNED_HEADERS = (
    "xy-business-params", "xy-common-params", "xy-direction", "xy-live-net-bandwidth",
    "xy-live-net-networktype", "xy-platform-info", "xy-scene", "xy-tt",
)
DECOY_BODY = '{"code":0,"success":true,"msg":"成功","data":{}}'


def clean_zone(zone: str | int | None, default: str = "86") -> str:
    """规范化国家区号：去空格、去前导 '+' 及非数字字符。"""
    digits = re.sub(r"\D+", "", str(zone if zone is not None else "").strip().lstrip("+"))
    return digits or default


def clean_phone(phone: str | int | None) -> str:
    """规范化手机号：去除空格、横杠与括号，保留纯号码串。"""
    return re.sub(r"[\s\-()]+", "", str(phone if phone is not None else "").strip())


_TRUE_STRINGS = ("true", "1", "yes", "on")
_FALSE_STRINGS = ("false", "0", "no", "off")


def parse_tristate_bool(val) -> bool | None:
    """三态布尔解析：None/'' -> None；bool/0/1/常见真假串 -> True/False。"""
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        if val == 1:
            return True
        if val == 0:
            return False
        return None
    if isinstance(val, str):
        s = val.strip().lower()
        if s == "":
            return None
        if s in _TRUE_STRINGS:
            return True
        if s in _FALSE_STRINGS:
            return False
        return None
    return None


def resolve_edith_base(cluster: str | None = None, *, legacy_base: str | None = None) -> tuple[str, str]:
    """Return (base_url, source): 'cluster:cn' | 'cluster:intl' | 'legacy'."""
    c = str(cluster or "").strip().lower()
    lb = str(legacy_base or "").strip()
    if lb:
        if c == "intl" and "xiaohongshu.com" in lb.lower():
            warnings.warn(
                "xhs_login: intl cluster but legacy xiaohongshu.com base given; "
                "pass base=resolve_edith_base('intl')[0]",
                DeprecationWarning,
                stacklevel=2,
            )
        return lb, "legacy"
    if c in HOST_CLUSTERS:
        return HOST_CLUSTERS[c]["edith"], f"cluster:{c}"
    return BASE, "legacy"


def _resolve_base_arg(base: str | None, cluster: str | None) -> str:
    b = str(base).strip() if base is not None else ""
    if b:
        return b.rstrip("/")
    return str(resolve_edith_base(cluster)[0]).rstrip("/")


def build_activate_url(*, cluster=None, base=None) -> str:
    return _resolve_base_arg(base, cluster) + ACTIVATE_PATH


def password_digest(password: str) -> str:
    """MD5(password.encode('utf-8')) 小写 hex。"""
    return hashlib.md5(password.encode("utf-8")).hexdigest().lower()


def generate_keypair() -> tuple[bytes, str]:
    """X25519 临时密钥对；返回 (private_raw_32, client_public_key_base64)。"""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    priv = X25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw, base64.b64encode(pub).decode("ascii")


def decrypt_ssk(private_raw: bytes, encrypted_b64: str, server_pub: bytes = SERVER_PUBLIC_KEY) -> bytes:
    """AES-256-GCM(key=X25519(priv, serverPub), nonce=wire[:12], ct+tag=wire[12:], aad=None) -> 32B SSK。"""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    wire = base64.b64decode(encrypted_b64)
    if len(wire) < 28:
        raise ValueError("encrypted ssk envelope too short")
    shared = X25519PrivateKey.from_private_bytes(private_raw).exchange(X25519PublicKey.from_public_bytes(server_pub))
    if shared == bytes(32):
        raise ValueError("X25519 shared key is all zero")
    ssk = AESGCM(shared).decrypt(wire[:12], wire[12:], None)
    if len(ssk) != 32:
        raise ValueError("ssk must be 32 bytes")
    return ssk


def default_common_values(device_id: str, gid: str, sid: str = "", id_token: str = "",
                          now: int | None = None, env_profile: dict | None = None,
                          build_code: str = "", cpu_abi: str = "") -> dict:
    """按 9.57.0 公共参数形状填值（支持 env_profile / build_code / cpu_abi 对齐）。"""
    t = int(time.time()) if now is None else int(now)
    values = {
        "platform": "android", "deviceId": device_id, "versionName": "9.57.0", "channel": "YingYongBao",
        "origin_channel": "YingYongBao", "sid": sid, "lang": "zh-Hans", "dlang": "zh", "t": str(t),
        "fid": "", "uis": "light", "project_id": "ECFAAF", "app_id": "ECFAAF01", "build": VERSION_CODE,
        "launch_id": str(t), "teenager": "0", "identifier_flag": "4", "x_trace_page_current": "",
        "tz": "Asia/Shanghai", "unit_sys": "", "cpu_name": "Qualcomm Technologies, Inc LITO",
        "device_model": "phone", "device_level": "", "cpu_abi": "", "nqe_score": "", "gid": gid,
        "overseas_channel": "0", "did": "default-currentDid", "holder_ctry": "CN", "data_ctry": "CN",
        "active_ctry": "CN", "auto_trans": "0", "mlanguage": "zh_cn", "SUE": "1", "id_token": id_token,
        "folder_type": "none",
    }
    if isinstance(env_profile, dict):
        for _k in ENV_PROFILE_COMMON_KEYS:
            _v = env_profile.get(_k)
            if _v is not None:
                values[_k] = str(_v)
    _b_raw = build_code if str(build_code or "").strip() else (
        env_profile.get("build") if isinstance(env_profile, dict) else "")
    _b = str(_b_raw or "").strip()
    if _b.isdigit() and 5 <= len(_b) <= 9:
        values["build"] = _b
    _abi_raw = cpu_abi if str(cpu_abi or "").strip() else (
        env_profile.get("cpu_abi") if isinstance(env_profile, dict) else "")
    _abi = str(_abi_raw or "").strip()
    if _abi:
        values["cpu_abi"] = _abi
    return values


def build_login_form(phone: str, password: str, zone: str = "86", device_id: str = DEFAULT_DEVICE_ID,
                     gid: str = DEFAULT_GID, client_pub_b64: str = "", extra: dict | None = None) -> dict:
    """构造 POST /api/sns/v4/user/login/password 表单字段（password 自动做 MD5）。"""
    form = {
        "password": password_digest(password),
        "zone": clean_zone(zone),
        "phone": clean_phone(phone),
        "android_id": "", "gaid": "", "oaid": "", "mac": "", "android_version": "34",
        "attribution_id": "", "imei_encrypted": "", "pasteboard": "", "category": "",
        "ruleId": "0", "after_register": "false", "acct_group_id": "", "source": "",
    }
    if client_pub_b64:
        form["client_public_key_base64"] = client_pub_b64
    if extra:
        form.update(extra)
    return form


def extract_header_pack(log_path: str, path_suffix: str, require: tuple[str, ...] = ("x-mini-sig",)) -> dict:
    """从日志抽取最后一次命中 path_suffix 的请求头（去掉 shield）。"""
    req = extract_request(log_path, path_suffix, require)
    h = dict(req["h"])
    h.pop("shield", None)
    return h


def extract_request(log_path: str, path_suffix: str, require: tuple[str, ...] = ("x-mini-sig",)) -> dict:
    """返回最后一次命中 path_suffix 的请求：{'method','url','h'}。"""
    cur = None
    last_url = None
    hit = None
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r"\[REQ\] (\w+) (\S+) \| ([^:]+): (.*)$", line.rstrip("\n"))
            if not m:
                continue
            method, url, h, v = m.groups()
            h = h.strip().lower()
            if url != last_url:
                cur = {"method": method, "url": url, "h": {}}
                last_url = url
            cur["h"][h] = v.strip()
            if url.split("?", 1)[0].endswith(path_suffix) and all(k in cur["h"] for k in require):
                hit = {"method": cur["method"], "url": cur["url"], "h": dict(cur["h"])}
    if hit is None:
        raise KeyError(f"no request for {path_suffix!r} (require={require}) in {log_path}")
    return hit


def build_headers(device_id: str, gid: str, sid: str = "", id_token: str = "",
                  url: str | None = None, ms: int | None = None, pack: dict | None = None,
                  mode: str | None = None, body: str = "", *, cluster: str | None = None,
                  env_profile: dict | None = None, build_code: str = "") -> tuple[dict, dict]:
    """返回 (headers, shield_result)。"""
    ms = int(time.time() * 1000) if ms is None else ms
    if url is None:
        url = _resolve_base_arg(None, cluster) + LOGIN_PATH
    _b_raw = build_code if str(build_code or "").strip() else (
        env_profile.get("build") if isinstance(env_profile, dict) else "")
    _b = str(_b_raw or "").strip()
    eff_build = _b if (_b.isdigit() and 5 <= len(_b) <= 9) else VERSION_CODE
    headers: dict[str, str] = {}
    if pack:
        headers.update({k.lower(): v for k, v in pack.items() if k.lower() != "shield"})
    if "xy-common-params" not in headers:
        values = default_common_values(device_id, gid, sid, id_token, env_profile=env_profile,
                                       build_code=eff_build if eff_build != VERSION_CODE else "")
        pairs = assemble_fields({k: v for k, v in values.items() if v != ""})
        headers["xy-common-params"] = common_params(pairs)
    headers.setdefault("user-agent", ANDROID_APP_UA)
    if eff_build != VERSION_CODE:
        headers["user-agent"] = headers["user-agent"].replace(
            f"Build/{VERSION_CODE}", f"Build/{eff_build}")
    if "xy-platform-info" not in headers:
        headers["xy-platform-info"] = f"platform=android&build={eff_build}&deviceId={device_id}"
    if mode is None:
        mode = "main" if (pack and sid) else "guest"
    res = shield_sign(url, headers, body=body, mode=mode, sid=sid or "0", device_id=device_id, ms=ms)
    headers["shield"] = res["shield"]
    return headers, res


def find_key(obj, names: tuple[str, ...]):
    """在嵌套响应里按候选键名找第一个非空字符串值。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in names and isinstance(v, (str, int)) and str(v) != "":
                return str(v)
        for v in obj.values():
            r = find_key(v, names)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = find_key(v, names)
            if r is not None:
                return r
    return None


def parse_login_response(payload: dict, private_raw: bytes) -> dict:
    """从密码登录响应里抽 sid / id_token / ssk（若带密文则解密），返回会话字典。"""
    sid = find_key(payload, ("sid", "session", "session_id", "sessionId"))
    id_token = find_key(payload, ("id_token", "idToken"))
    enc = find_key(payload, ("ssk", "encrypted_ssk_base64", "encryptedSskBase64", "ssk_base64", "encrypted_ssk"))
    out = {"sid": sid, "id_token": id_token, "ssk_b64": None}
    if enc:
        try:
            ssk = decrypt_ssk(private_raw, enc)
            out["ssk_b64"] = base64.b64encode(ssk).decode("ascii")
        except Exception as e:
            out["ssk_error"] = f"{type(e).__name__}: {e}"
            out["ssk_raw"] = enc
    return out


def is_decoy_406(status: int, text: str) -> bool:
    """网关风控拒绝形态：HTTP 406 + 假成功空 data（不是登录业务错误）。"""
    return status == 406 and '"success":true' in text.replace(" ", "") and '"data":{}' in text.replace(" ", "")


def login_password(phone: str, password: str, zone: str = "86", device_id: str = DEFAULT_DEVICE_ID,
                   gid: str = DEFAULT_GID, timeout: float = 20.0, extra: dict | None = None,
                   pack: dict | None = None, sid: str = "", id_token: str = "",
                   *, base: str | None = None, cluster: str | None = None, transport=None) -> dict:
    """发起口令登录（需合法账号）。返回会话 + 原始响应。"""
    priv, pub_b64 = generate_keypair()
    form = build_login_form(phone, password, zone, device_id, gid, pub_b64, extra)
    eff_base = _resolve_base_arg(base, cluster)
    url = eff_base + LOGIN_PATH
    headers, shield_res = build_headers(device_id, gid, sid=sid, id_token=id_token,
                                        url=url, pack=pack, body="")
    headers["content-type"] = "application/x-www-form-urlencoded"
    if transport is not None:
        body = urllib.parse.urlencode(form)
        resp = transport.request("POST", url, headers=headers, body=body, timeout=timeout)
        status = int(getattr(resp, "status", 0) or 0)
        text = str(getattr(resp, "text", "") or "")
        payload = getattr(resp, "json_data", None)
        if not isinstance(payload, dict):
            try:
                payload = json.loads(text)
            except ValueError:
                payload = {"_raw": text[:500]}
        decoy = is_decoy_406(status, text)
        if status >= 400 and not decoy:
            raise RuntimeError(f"login request failed: HTTP {status}")
    else:
        import requests

        r = requests.post(url, data=form, headers=headers, timeout=timeout)
        status = int(r.status_code)
        decoy = is_decoy_406(status, r.text)
        if status >= 400 and not decoy:
            r.raise_for_status()
        try:
            payload = r.json()
        except ValueError:
            payload = {"_raw": r.text[:500]}
    session = parse_login_response(payload, priv)
    return {"session": session, "status": status, "response": payload, "decoy_406": decoy,
            "shield_payload_len": shield_res["payload_len"]}


def selftest() -> int:
    assert password_digest("password") == "5f4dcc3b5aa765d61d8327deb882cf99"
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives import serialization

    priv_raw, pub_b64 = generate_keypair()
    assert len(priv_raw) == 32 and len(base64.b64decode(pub_b64)) == 32
    srv_priv = X25519PrivateKey.generate()
    srv_pub = srv_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = srv_priv.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)))
    ssk = bytes(range(32))
    nonce = bytes(range(12))
    wire = nonce + AESGCM(shared).encrypt(nonce, ssk, None)
    assert len(wire) == 60
    assert decrypt_ssk(priv_raw, base64.b64encode(wire).decode(), srv_pub) == ssk

    form = build_login_form("13800138000", "password", client_pub_b64=pub_b64)
    assert form["password"] == "5f4dcc3b5aa765d61d8327deb882cf99" and form["client_public_key_base64"] == pub_b64
    headers, res = build_headers(DEFAULT_DEVICE_ID, DEFAULT_GID, ms=1797907923000)
    assert headers["shield"].startswith("XY") and res["payload_len"] == 90
    assert headers["xy-platform-info"] == f"platform=android&build=9570805&deviceId={DEFAULT_DEVICE_ID}"
    assert "xy-common-params" in headers and "gid=" in headers["xy-common-params"]

    assert parse_tristate_bool("false") is False and parse_tristate_bool("true") is True
    assert resolve_edith_base("intl") == ("https://edith.rnote.com", "cluster:intl")
    assert resolve_edith_base("cn") == ("https://edith.xiaohongshu.com", "cluster:cn")
    assert build_activate_url(cluster="cn").startswith("https://edith.xiaohongshu.com")
    print("login selftest OK: md5 password, X25519+AES-GCM ssk envelope, guest shield, host clusters")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--phone")
    ap.add_argument("--password")
    ap.add_argument("--zone", default="86")
    ap.add_argument("--device-id", default=DEFAULT_DEVICE_ID)
    ap.add_argument("--gid", default=DEFAULT_GID)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--out", default=None, help="会话 JSON 输出路径")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.phone or not args.password:
        ap.error("--phone 与 --password 必填（或 --selftest）")
    res = login_password(args.phone, args.password, args.zone, args.device_id, args.gid, args.timeout)
    if res.get("decoy_406"):
        print("# HTTP 406 假成功空 data：网关风控拒绝", file=sys.stderr)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(res["session"], f, ensure_ascii=False, indent=1)
    print(json.dumps(res["session"], ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
