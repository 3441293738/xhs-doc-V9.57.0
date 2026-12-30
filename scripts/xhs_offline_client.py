#!/usr/bin/env python3
"""纯 PC 离线小红书客户端：x-mini-*（Unicorn 快照）+ shield（纯 Python）+ 本地请求头。

运行期不需要手机 / App / Frida / 云手机：
  * x-mini-gid / x-mini-mua / x-mini-s1 / x-mini-s2 / x-mini-sig
      -> dynamic/snap3 快照在 Unicorn 里重放 libtiny.so 的 native t.a(99202932, Object[5])
  * shield / xy-platform-info
      -> scripts/xhs_offline_sign.py（纯 Python 复现 libxyass.so）
  * user-agent / x-b3-traceid / x-xray-traceid / xy-common-params / x-legacy-*
      -> 本模块本地构造，不再依赖 MITM header pack

用法（命令行自测，不联网）：
    python scripts/xhs_offline_client.py --url "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0" --method GET --no-send
    python scripts/xhs_offline_client.py --url ... --method GET --send      # 真正发到 edith
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import re
import sys
import threading
import time
import urllib.parse
import uuid

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from common_params import common_params  # noqa: E402
from xhs_offline_sign import (  # noqa: E402
    sign as shield_sign, VERSION_CODE, DEFAULT_DEVICE_ID, DEFAULT_SID,
)
import xhs_virtual_device as VD  # noqa: E402

DEFAULT_GID = "7f450000111122223333444455556666777788889999aaaabbbbcccc"
DEFAULT_SNAP = os.path.join(_ROOT, "dynamic", "snap3")
UA_ANDROID = ("Dalvik/2.1.0 (Linux; U; Android 14; Pixel 5 Build/UP1A.231105.001.B2) "
              "Resolution/1080*2340 Version/9.57.0 Build/9570805 Device/(Google;Pixel 5) "
              "discover/9.57.0 NetType/WiFi")
# W9 / W8 官方 GP 9570903 真机线缆常量（Wave 9 对齐；不改旧 VERSION_CODE="9570805" 默认）
VERSION_CODE_CN = "9570805"
VERSION_CODE_GP = "9570903"
GP9570903_PRESET = {
    "build": "9570903",
    "cpu_abi": "arm64-v8a",
    "host_cluster": "intl",
    "ctry_source": "intl",
    "cold_ctry_source": "sg_ae",
    "include_s2": False,
    "omit_business_params": True,
    "cookie_policy": "none",
    "nqe_score": "88",
    "stable_launch_id": True,
    "impersonate": "chrome131_android",
}


def _clean_build_code(value) -> str:
    """Return a valid numeric build code (e.g. '9570903'), else ''."""
    s = str(value if value is not None else "").strip()
    return s if (s.isdigit() and 5 <= len(s) <= 9) else ""


def effective_build_code(env_profile: dict | None = None, build_code: str = "") -> str:
    """Explicit build_code wins, then env_profile['build'], else VERSION_CODE (9570805)."""
    b = _clean_build_code(build_code)
    if b:
        return b
    if isinstance(env_profile, dict):
        b = _clean_build_code(env_profile.get("build"))
        if b:
            return b
    return VERSION_CODE


def effective_cpu_abi(env_profile: dict | None = None, cpu_abi: str = "") -> str:
    """Explicit cpu_abi wins, then env_profile['cpu_abi'], else the legacy default."""
    c = str(cpu_abi or "").strip()
    if c:
        return c
    if isinstance(env_profile, dict):
        c = str(env_profile.get("cpu_abi") or "").strip()
        if c:
            return c
    return "armeabi-v7a"


def apply_build_to_user_agent(user_agent: str, build: str) -> str:
    """Rewrite the ``Build/<ver>`` segment of an Android App UA to ``build``."""
    ua = str(user_agent or "")
    b = _clean_build_code(build)
    if not ua or not b or b == VERSION_CODE:
        return ua
    return ua.replace(f"Build/{VERSION_CODE}", f"Build/{b}")
XY_COMMON_ORDER = (
    "fid", "gid", "device_model", "tz", "channel", "versionName", "deviceId", "platform",
    "sid", "identifier_flag", "cpu_abi", "nqe_score", "project_id", "x_trace_page_current",
    "lang", "app_id", "uis", "teenager", "active_ctry", "cpu_name", "dlang", "data_ctry",
    "SUE", "launch_id", "id_token", "device_level", "origin_channel", "overseas_channel",
    "mlanguage", "folder_type", "auto_trans", "t", "build", "holder_ctry", "did",
)

# APK 9.57.0 海外/国内环境参数映射（Lyxd/n lang="en"|"zh-Hans"，Ltr/b GP_RELEASE="gp_release"，
# Lon6/e GOOGLEPLAY，channel="GooglePlay"，overseas_channel="1"|"0"，mlanguage="en_us"|"zh_cn"）
ZONE_ENV_HINTS: dict[str, tuple[str, str]] = {
    "1": ("US", "America/New_York"),
    "44": ("GB", "Europe/London"),
    "61": ("AU", "Australia/Sydney"),
    "64": ("NZ", "Pacific/Auckland"),
    "65": ("SG", "Asia/Singapore"),
    "60": ("MY", "Asia/Kuala_Lumpur"),
    "66": ("TH", "Asia/Bangkok"),
    "81": ("JP", "Asia/Tokyo"),
    "82": ("KR", "Asia/Seoul"),
    "852": ("HK", "Asia/Hong_Kong"),
    "853": ("MO", "Asia/Macau"),
    "886": ("TW", "Asia/Taipei"),
    "33": ("FR", "Europe/Paris"),
    "49": ("DE", "Europe/Berlin"),
    "39": ("IT", "Europe/Rome"),
    "34": ("ES", "Europe/Madrid"),
    "31": ("NL", "Europe/Amsterdam"),
    "7": ("RU", "Europe/Moscow"),
    "971": ("AE", "Asia/Dubai"),
}
PROXY_COUNTRY_TZ: dict[str, str] = {
    "US": "America/New_York", "CA": "America/Toronto", "GB": "Europe/London",
    "UK": "Europe/London", "AU": "Australia/Sydney", "NZ": "Pacific/Auckland",
    "SG": "Asia/Singapore", "MY": "Asia/Kuala_Lumpur", "JP": "Asia/Tokyo",
    "KR": "Asia/Seoul", "HK": "Asia/Hong_Kong", "TW": "Asia/Taipei",
    "MO": "Asia/Macau", "DE": "Europe/Berlin", "FR": "Europe/Paris",
    "IT": "Europe/Rome", "ES": "Europe/Madrid", "NL": "Europe/Amsterdam",
    "AE": "Asia/Dubai", "TH": "Asia/Bangkok", "VN": "Asia/Ho_Chi_Minh",
    "PH": "Asia/Manila", "ID": "Asia/Jakarta", "IN": "Asia/Kolkata",
    "RU": "Europe/Moscow",
}
_PROXY_CTRY_RE = re.compile(
    r"(?:^|[-_.:/=@])(US|CA|GB|UK|AU|NZ|SG|MY|JP|KR|HK|TW|MO|DE|FR|IT|ES|NL|AE|TH|VN|PH|ID|IN|RU|CN)(?=$|[-_.:/=@0-9])",
    re.IGNORECASE,
)


def infer_proxy_country(proxy_url: str | None) -> str:
    """从代理用户名或主机名中启发式识别地区代码（如 ...-US-2700@... -> 'US'）。"""
    raw = str(proxy_url or "").strip()
    if not raw:
        return ""
    try:
        u = urllib.parse.urlsplit(raw if "://" in raw else "socks5h://" + raw)
        # 仅检查用户名与主机名，避免匹配密码随机串
        user = urllib.parse.unquote(u.username or "")
        host = u.hostname or ""
    except Exception:
        user, host = raw.split("@", 1)[0], ""
    for part in (user, host):
        if not part:
            continue
        for m in _PROXY_CTRY_RE.finditer(part):
            code = m.group(1).upper()
            if code in PROXY_COUNTRY_TZ or code == "CN":
                return code
    return ""


# ---------------------------------------------------------------------------
# 账号数据簇（cluster）判定：CN 数据区 -> xiaohongshu.com，海外数据区 -> rnote.com
# ---------------------------------------------------------------------------
# 2026-12-27 实测（海外号码短信登录）：登录响应
#   account_geographic_zone="CN"，account_holder_country="CN"
# 账号数据区在 CN 簇（edith.xiaohongshu.com），即使手机号是 +1、设备/代理环境在海外。
# 只按手机区号（zone != "86"）判定会把该会话错发到 edith.rnote.com，得到 HTTP 200、
# code=-1、msg="viewerUserId is empty"，被误判为"已过期"。
#
# 统一规则：
#   1. 服务端明确返回的 account_geographic_zone（geo）优先：
#        "CN" -> cn 簇；其它非空国家代码 -> intl 簇；
#   2. geo 为空时才回退：已有会话 cluster（如 device_password 续期）/
#      手机区号 zone != "86" -> intl，zone == "86" -> cn；
#   3. active_ctry 与 cluster 绑定：cn -> "CN"，intl -> ""。
def classify_account_cluster(geo: str | None = None, zone: str | int | None = "",
                             fallback: str | None = None) -> str:
    """Return 'cn' or 'intl' for an account, preferring server account_geographic_zone."""
    g = str(geo or "").strip().upper()
    if g:
        return "cn" if g == "CN" else "intl"
    fb = str(fallback or "").strip().lower()
    if fb in ("cn", "intl"):
        return fb
    z = re.sub(r"\D+", "", str(zone if zone is not None else "").strip().lstrip("+"))
    if z:
        return "cn" if z == "86" else "intl"
    return "cn"


def derive_cluster_fields(geo: str | None = None, holder: str | None = None,
                          zone: str | int | None = "", *,
                          fallback_cluster: str | None = None,
                          fallback_data_ctry: str | None = None,
                          fallback_holder_ctry: str | None = None,
                          intl_data_default: str = "AE",
                          intl_holder_default: str = "US") -> dict:
    """Build coherent {cluster, data_ctry, holder_ctry, active_ctry} for a session.

    data_ctry/holder_ctry prefer the server-reported geo/holder and never
    contradict the cluster (a CN-data account stays CN even on a +1 phone /
    overseas device). active_ctry is "" for intl and "CN" for cn.
    """
    g = str(geo or "").strip().upper()
    h = str(holder or "").strip().upper()
    cluster = classify_account_cluster(g, zone, fallback_cluster)
    if cluster == "cn":
        return {
            "cluster": "cn",
            "data_ctry": g or "CN",
            "holder_ctry": h or "CN",
            "active_ctry": "CN",
        }
    return {
        "cluster": "intl",
        "data_ctry": g or str(fallback_data_ctry or "").strip().upper() or intl_data_default,
        "holder_ctry": h or str(fallback_holder_ctry or "").strip().upper() or intl_holder_default,
        "active_ctry": "",
    }


def normalize_session_cluster_fields(sess: dict | None) -> dict:
    """Repair/derive {cluster, data_ctry, holder_ctry, active_ctry} of a saved session.

    The saved data_ctry was written from the login response's
    account_geographic_zone, so it outranks a possibly stale/misclassified
    stored cluster (e.g. old sms_* sessions saved as intl with data_ctry CN).
    """
    d = sess if isinstance(sess, dict) else {}
    data = str(d.get("data_ctry") or "").strip().upper()
    holder = str(d.get("holder_ctry") or "").strip().upper()
    stored = str(d.get("cluster") or "").strip().lower()
    if data:
        cluster = "cn" if data == "CN" else "intl"
    elif stored in ("cn", "intl"):
        cluster = stored
    else:
        cluster = "cn"
    return derive_cluster_fields(
        geo=data, holder=holder, zone="",
        fallback_cluster=cluster,
        fallback_data_ctry=data, fallback_holder_ctry=holder,
        intl_data_default="AE", intl_holder_default="US",
    )


# ---------------------------------------------------------------------------
# Host 簇路由表（12 项，对齐 HotSwitchConfig sgHostMapping / cnHostMapping）
# 依据：analysis/verify_routing_session_transport_2026-12-28.md §2 / §6.4
# ---------------------------------------------------------------------------
HOST_KEYS = (
    "edith", "rec", "so", "mall", "search", "live-room", "live-go",
    "live-feed", "live-mall", "ad", "vesta", "www",
)
HOST_CLUSTER_MAP: dict[str, dict[str, str]] = {
    "intl": {
        "edith": "edith.rnote.com",
        "rec": "rec.rnote.com",
        "so": "so.rnote.com",
        "mall": "mall.rnote.com",
        "search": "search.rnote.com",
        "live-room": "live-room.rnote.com",
        "live-go": "live-go.rnote.com",
        "live-feed": "live-feed.rnote.com",
        "live-mall": "live-mall.rnote.com",
        "ad": "ad.rnote.com",
        "vesta": "vesta.rnote.com",
        "www": "www.rnote.com",
    },
}
HOST_CLUSTER_MAP["cn"] = {
    k: v.replace(".rnote.com", ".xiaohongshu.com") for k, v in HOST_CLUSTER_MAP["intl"].items()
}

APP_TYPE_POLICIES = ("env", "apk", "off")
TT_POLICIES = ("auto", "off", "require")

# F5（W2-A §6.2）：真机 fresh 流 640 条样本里 auth 端点 0 命中 x-mini-s2。
# build_signed_headers(..., auth_omit_s2=True) 时，命中这些前缀的请求默认不合入 s2。
AUTH_OMIT_S2_PATHS = (
    "/api/v1/register/android",
    "/api/sns/v1/user/activate",
    "/api/sns/v4/user/login/",
)


def is_auth_omit_s2_path(path: str) -> bool:
    """True when ``path`` matches one of :data:`AUTH_OMIT_S2_PATHS` prefixes."""
    p = str(path or "").strip()
    return any(p.startswith(pref) for pref in AUTH_OMIT_S2_PATHS)


def _normalize_host_token(host) -> str:
    s = str(host or "").strip()
    if not s:
        return ""
    try:
        if "://" in s:
            s = urllib.parse.urlsplit(s).hostname or s
        s = s.split("/", 1)[0].split("?", 1)[0]
        if s.startswith("["):
            idx = s.rfind("]")
            s = s[: idx + 1] if idx != -1 else s
        elif ":" in s:
            s = s.split(":", 1)[0]
    except Exception:
        pass
    return s.strip().strip(".").lower()


def host_for_cluster(cluster: str | None, host: str | None) -> str:
    """Resolve a host key (``"edith"``) or full hostname into the cluster hostname."""
    c = str(cluster or "").strip().lower()
    h = _normalize_host_token(host)
    if not h or c not in HOST_CLUSTER_MAP:
        return h
    mapping = HOST_CLUSTER_MAP[c]
    if h in mapping:
        return mapping[h]
    for cc in ("intl", "cn"):
        for key, val in HOST_CLUSTER_MAP[cc].items():
            if h == val:
                return mapping[key]
    if c == "intl" and h.endswith(".xiaohongshu.com"):
        return h.replace(".xiaohongshu.com", ".rnote.com")
    if c == "cn" and h.endswith(".rnote.com"):
        return h.replace(".rnote.com", ".xiaohongshu.com")
    return h


def cluster_for_host(host: str | None) -> str:
    """"intl" for *.rnote.com, "cn" for *.xiaohongshu.com, "" otherwise."""
    h = _normalize_host_token(host)
    if not h:
        return ""
    if h.endswith("rnote.com"):
        return "intl"
    if h.endswith("xiaohongshu.com"):
        return "cn"
    return ""


def build_cluster_url(cluster: str | None, host_key: str, path: str) -> str:
    host = host_for_cluster(cluster, host_key)
    if not host:
        return ""
    p = str(path or "")
    if p and not p.startswith("/"):
        p = "/" + p
    return f"https://{host}{p}"


def assert_host_cluster_consistency(url: str, cluster: str | None, *,
                                    data_ctry: str | None = None,
                                    active_ctry: str | None = None) -> list[str]:
    """Return readable warnings when the request host / cluster / country fields conflict.

    Never raises; an empty list means consistent.
    """
    out: list[str] = []
    try:
        c = str(cluster or "").strip().lower()
        host = _normalize_host_token(url)
        hc = cluster_for_host(host)
        dc = str(data_ctry or "").strip().upper()
        ac = str(active_ctry or "").strip().upper()
        if c in ("cn", "intl"):
            if hc and hc != c:
                out.append(
                    f"host_cluster_mismatch: url host {host} belongs to {hc} cluster but cluster={c}"
                )
            if c == "intl":
                if dc == "CN":
                    out.append("data_ctry_cn_with_intl_cluster: data_ctry=CN conflicts with cluster=intl")
                    out.append(
                        "ctry_cn_with_intl_cluster: data_ctry=CN with cluster=intl "
                        "(CN territory data on the intl host cluster)"
                    )
                if ac == "CN":
                    out.append("active_ctry_cn_with_intl_cluster: active_ctry=CN conflicts with cluster=intl")
            else:
                if dc and dc != "CN":
                    out.append(f"data_ctry_non_cn_with_cn_cluster: data_ctry={dc} conflicts with cluster=cn")
                if ac and ac != "CN":
                    out.append(f"active_ctry_non_cn_with_cn_cluster: active_ctry={ac} conflicts with cluster=cn")
        elif hc and c:
            out.append(f"unknown_cluster_param: cluster={cluster!r} not in ('cn','intl')")
        if dc == "CN" and not c and hc == "intl":
            out.append(
                "ctry_cn_with_intl_cluster: data_ctry=CN with intl host cluster "
                f"({host}) territory conflict"
            )
    except Exception:
        return []
    return out


def get_app_type_policy(explicit: str | None = None) -> str:
    """Resolve app_type policy: explicit > XHS_APP_TYPE_POLICY > "env" (default).

    "env" keeps the current overseas behaviour (gp_release); "apk"/"off" omit app_type
    (aligns with APK s49/m.java:274-280 & ds/q.java:48,55, empty app_type is omitted).
    """
    for raw in (explicit, os.environ.get("XHS_APP_TYPE_POLICY")):
        if raw is None:
            continue
        v = str(raw).strip().lower()
        if v in APP_TYPE_POLICIES:
            return v
    return "env"


def app_type_for_request(env_profile: dict | None, explicit: str | None = None,
                         policy: str | None = None) -> str:
    """Decide app_type for a request: explicit value wins, else the policy decides."""
    pol = get_app_type_policy(policy)
    gp = "gp_release" if isinstance(env_profile, dict) and env_profile.get("is_overseas") else ""
    if explicit is not None:
        s = str(explicit).strip()
        low = s.lower()
        if low == "none":
            return ""
        if s == "" or low == "auto":
            return gp if pol == "env" else ""
        return s
    return gp if pol == "env" else ""


def normalize_tt_policy(skip_tt: bool | None = None, tt_policy: str | None = None) -> str:
    """xy-tt policy: explicit tt_policy wins; skip_tt=True -> "off"; else "auto"."""
    if tt_policy is not None:
        v = str(tt_policy).strip().lower()
        if v in TT_POLICIES:
            return v
    if skip_tt is True:
        return "off"
    return "auto"


def is_tt_allowed_path(path: str) -> bool:
    """APK bbd.p semantics: every path except /api/sc/tt itself and /api/v1/ may carry xy-tt."""
    p = str(path or "").strip().lower()
    if "/api/sc/tt" in p:
        return False
    if p.startswith("/api/v1/"):
        return False
    return True


def resolve_env_profile(
    env_mode: str = "auto",
    *,
    zone: str | int | None = "",
    proxy_url: str | None = "",
    session: dict | None = None,
    app_type_policy: str | None = None,
    host_cluster: str | None = None,
    ctry_source: str = "",
    build_code: str = "",
    cpu_abi: str = "",
) -> dict:
    """根据 env_mode('auto'|'cn'|'overseas')、区号、代理地区及会话元数据解析国内/海外参数集。

    ``ctry_source``（F10）："" 保持原行为（返回字典记录 ctry_source="env"）；
    "cn" -> CN/CN/CN；"us" -> US/US/US；"intl" -> AE/US/""；
    "sg_ae"（W8 L12–L40 海外冷启动预激活三元组）-> data_ctry="SG", holder_ctry="AE", active_ctry=""。

    ``build_code`` / ``cpu_abi``（W9）：非空且合法时写入 ``profile["build"]`` /
    ``profile["cpu_abi"]``；未传（且 session 未带 build）时返回字典与旧行为完全一致。
    """
    mode = str(env_mode or "auto").strip().lower()
    if mode in ("intl", "gp", "googleplay", "global", "en"):
        mode = "overseas"
    elif mode not in ("auto", "cn", "overseas"):
        mode = "auto"

    z = re.sub(r"\D+", "", str(zone if zone is not None else "").strip().lstrip("+"))
    proxy_ctry = infer_proxy_country(proxy_url)
    sess = session if isinstance(session, dict) else {}
    sess_holder = str(sess.get("holder_ctry") or "").strip().upper()
    sess_data = str(sess.get("data_ctry") or "").strip().upper()
    sess_is_overseas = (
        str(sess.get("env_region") or "").strip().lower() == "overseas"
        or str(sess.get("overseas_channel") or "").strip() == "1"
        or str(sess.get("cluster") or "").strip().lower() == "intl"
        or (sess_holder not in ("", "CN"))
    )

    is_overseas = False
    reason = "default=cn"
    holder_ctry = "CN"
    tz = "Asia/Shanghai"

    def _pick_overseas_geo() -> tuple[str, str]:
        if z and z != "86":
            if z in ZONE_ENV_HINTS:
                return ZONE_ENV_HINTS[z]
            if proxy_ctry and proxy_ctry != "CN":
                c = "GB" if proxy_ctry == "UK" else proxy_ctry
                return c, PROXY_COUNTRY_TZ.get(proxy_ctry, "America/New_York")
            return "US", "America/New_York"
        if proxy_ctry and proxy_ctry != "CN":
            c = "GB" if proxy_ctry == "UK" else proxy_ctry
            return c, PROXY_COUNTRY_TZ.get(proxy_ctry, "America/New_York")
        if sess_holder and sess_holder != "CN":
            return sess_holder, str(sess.get("tz") or PROXY_COUNTRY_TZ.get(sess_holder, "America/New_York"))
        return "US", str(sess.get("tz") or "America/New_York")

    if mode == "overseas":
        is_overseas = True
        reason = "manual=overseas"
        holder_ctry, tz = _pick_overseas_geo()
    elif mode == "cn":
        is_overseas = False
        reason = "manual=cn"
    else:
        if z and z != "86":
            is_overseas = True
            reason = f"zone=+{z}"
            holder_ctry, tz = _pick_overseas_geo()
        elif z == "86":
            is_overseas = False
            reason = "zone=+86"
        elif proxy_ctry and proxy_ctry != "CN":
            is_overseas = True
            reason = f"proxy={proxy_ctry}"
            holder_ctry, tz = _pick_overseas_geo()
        elif sess_is_overseas:
            is_overseas = True
            reason = "session=overseas"
            holder_ctry, tz = _pick_overseas_geo()
        else:
            is_overseas = False
            reason = "default=cn"

    if is_overseas:
        data_ctry = sess_data if (sess_data and sess_data != "CN") else "AE"
        profile = {
            "env_mode": mode,
            "is_overseas": True,
            "env_region": "overseas",
            "reason": reason,
            "channel": "GooglePlay",
            "origin_channel": "GooglePlay",
            "overseas_channel": "1",
            "tz": tz,
            "lang": "en",
            "dlang": "en",
            "mlanguage": "en_us",
            "xy_business_params": "preferred_content_language=en_us",
            "data_ctry": data_ctry,
            "holder_ctry": holder_ctry,
            "active_ctry": "",
        }
    else:
        profile = {
            "env_mode": mode,
            "is_overseas": False,
            "env_region": "cn",
            "reason": reason,
            "channel": "YingYongBao",
            "origin_channel": "YingYongBao",
            "overseas_channel": "0",
            "tz": "Asia/Shanghai",
            "lang": "zh-Hans",
            "dlang": "zh",
            "mlanguage": "zh_cn",
            "xy_business_params": "preferred_content_language=zh_cn",
            "data_ctry": "CN",
            "holder_ctry": "CN",
            "active_ctry": "CN",
        }
    cs = str(ctry_source or "").strip().lower()
    ctry_key = cs if cs in ("cn", "us", "intl", "sg_ae") else ""
    ctry_source_effective = "env"
    if ctry_key == "cn":
        profile["data_ctry"], profile["holder_ctry"], profile["active_ctry"] = "CN", "CN", "CN"
        ctry_source_effective = "cn"
    elif ctry_key == "us":
        profile["data_ctry"], profile["holder_ctry"], profile["active_ctry"] = "US", "US", "US"
        ctry_source_effective = "us"
    elif ctry_key == "intl":
        profile["data_ctry"], profile["holder_ctry"], profile["active_ctry"] = "AE", "US", ""
        ctry_source_effective = "intl"
    elif ctry_key == "sg_ae":
        profile["data_ctry"], profile["holder_ctry"], profile["active_ctry"] = "SG", "AE", ""
        ctry_source_effective = "sg_ae"
    elif cs == "session":
        # W6-A / W10: ``ctry_source="session"`` keeps the session's own country triple
        # (e.g. a CN/CN/CN sample) instead of letting the overseas profile overwrite it.
        _s_data = str(sess.get("data_ctry") or "").strip()
        _s_holder = str(sess.get("holder_ctry") or "").strip()
        _s_active_raw = sess.get("active_ctry")
        _s_active = str(_s_active_raw).strip() if _s_active_raw is not None else ""
        if _s_data or _s_holder or _s_active:
            profile["data_ctry"] = _s_data
            profile["holder_ctry"] = _s_holder
            profile["active_ctry"] = _s_active
            ctry_source_effective = "session"
    profile["ctry_source"] = ctry_key or ("session" if cs == "session" else "env")
    profile["ctry_source_effective"] = ctry_source_effective
    sess_build_raw = sess.get("build_code") if sess.get("build_code") is not None else sess.get("build")
    eff_build = _clean_build_code(build_code) or _clean_build_code(sess_build_raw)
    if eff_build:
        profile["build"] = eff_build
    eff_abi = str(cpu_abi or "").strip()
    if eff_abi:
        profile["cpu_abi"] = eff_abi
    policy = get_app_type_policy(app_type_policy)
    gp_default = "gp_release" if is_overseas else ""
    warnings_list: list[str] = []
    if host_cluster:
        hc = str(host_cluster).strip().lower()
        if hc in ("cn", "intl"):
            if hc == "intl" and not is_overseas:
                warnings_list.append("host_cluster_intl_but_env_cn")
            if hc == "cn" and is_overseas:
                warnings_list.append("host_cluster_cn_but_env_overseas")
            dc = str(profile.get("data_ctry") or "").upper()
            if hc == "intl" and dc == "CN":
                warnings_list.append("host_cluster_intl_data_ctry_cn")
            if hc == "cn" and dc not in ("", "CN"):
                warnings_list.append("host_cluster_cn_data_ctry_non_cn")
            if hc == "intl" and str(profile.get("active_ctry") or "").upper() == "CN":
                warnings_list.append("host_cluster_intl_active_ctry_cn")
    profile.update({
        "app_type": gp_default if policy == "env" else "",
        "app_type_policy": policy,
        "app_type_apk_default": "",
        "app_type_gp_default": gp_default,
        "warnings": warnings_list,
    })
    return profile


class OfflineTinySigner:
    """常驻单 Unicorn 实例：快照只加载一次，x-mini-mua 的计数器 c 在多次调用间自然递增。"""

    def __init__(self, snap_dir: str = DEFAULT_SNAP):
        if _ROOT not in sys.path:
            sys.path.insert(0, _ROOT)
        from dynamic import tiny_emu as T  # noqa: E402
        self.T = T
        self.snap_dir = snap_dir
        self.emu = T.Emu(trace=False, snap_dir=snap_dir)
        self.uc = self.emu.uc
        self._lock = threading.Lock()
        self.calls = 0
        self._sentinel = T.SENTINEL | 1

    def sign(self, method: str, host: str, path: str, query: str = "", body: bytes = b"") -> dict:
        """生成 5 个 x-mini-* 头。method 大写；query 不带 '?'；body 为原始字节。"""
        T = self.T
        uc = self.uc
        e = self.emu
        with self._lock:
            hs = e.mk_string(method.upper())
            hh = e.mk_string(host)
            hp = e.mk_string(path)
            hq = e.mk_string(query or "")
            hb = e.mk_bytes(body or b"")
            arr = e.mk_array([hs, hh, hp, hq, hb])
            sp = T.STACK_BASE + T.STACK_SIZE - 0x1000
            uc.reg_write(T.UC_ARM_REG_SP, sp)
            uc.reg_write(T.UC_ARM_REG_LR, self._sentinel)
            uc.reg_write(T.UC_ARM_REG_R0, T.ENV_PTR)
            uc.reg_write(T.UC_ARM_REG_R1, 0x12345678)
            uc.reg_write(T.UC_ARM_REG_R2, 99202932)
            uc.reg_write(T.UC_ARM_REG_R3, arr)
            uc.emu_start(e.base + T.TARGET_OFF, self._sentinel, count=200_000_000)
            ret = uc.reg_read(T.UC_ARM_REG_R0)
            ro = e.objects.get(ret, {})
            headers = dict(ro.get("fields", {})) if ro.get("kind") == "instance" else {}
            self.calls += 1
            return headers


# ---------------------------------------------------------------------------
# 非 x-mini 请求头：全部本地构造
# ---------------------------------------------------------------------------
def make_trace_ids() -> tuple[str, str]:
    """x-b3-traceid (16 hex) / x-xray-traceid (32 hex)。"""
    return os.urandom(8).hex(), os.urandom(16).hex()


def derive_fallback_did(device_id: str | None) -> str:
    """Return a per-device deterministic ``did`` when the session omits one.

    Only the legacy real Pixel 5 ``DEFAULT_DEVICE_ID`` retains its original
    captured ``did``; every virtual/non-default device derives its own 32-hex
    md5 so unrelated virtual devices never collide on Pixel 5's ``did``.
    """
    dev = str(device_id or "").strip()
    if not dev or dev == DEFAULT_DEVICE_ID:
        return "5c24ccb19001871c5c21112e256b3e30"
    return hashlib.md5((dev + "|did").encode("utf-8")).hexdigest()


def build_common_params(device_id: str, gid: str, sid: str = "", id_token: str = "",
                        x_trace_page_current: str = "explore_feed", now: int | None = None,
                        launch_id: str | None = None, nqe_score: str = "0",
                        did: str | None = None, extra: dict | None = None,
                        data_ctry: str = "CN", holder_ctry: str = "CN",
                        active_ctry: str = "CN", env_profile: dict | None = None,
                        model_preset: str | None = None, cpu_name: str | None = None,
                        uis: str | None = None,
                        fingerprint_mode: str | None = None,
                        stage: str | None = None, ctry_override: dict | None = None,
                        stable_launch_id: bool = False) -> str:
    """构造 xy-common-params。

    F6 新增（全部带向后兼容默认值）：
      * ``stage=="register"`` -> identifier_flag="0" / device_level="0"（其余恒 "4"/"4"）；
      * ``ctry_override`` 非空时覆写 data_ctry/holder_ctry/active_ctry（允许空串 ""）；
      * ``stable_launch_id=True`` 时 compat 模式也复用传入的固定 launch_id（session 级不变）。
    """
    t = int(time.time()) if now is None else int(now)
    sid_val = ("session." + sid) if sid and not sid.startswith("session.") else sid
    ep = env_profile if isinstance(env_profile, dict) else {}
    stage_l = str(stage or "").strip().lower()
    is_register = stage_l == "register"
    flag_val = "0" if is_register else "4"
    level_val = "0" if is_register else "4"
    ov = ctry_override if isinstance(ctry_override, dict) else {}
    if "data_ctry" in ov and ov.get("data_ctry") is not None:
        data_ctry = str(ov.get("data_ctry"))
    if "holder_ctry" in ov and ov.get("holder_ctry") is not None:
        holder_ctry = str(ov.get("holder_ctry"))
    if "active_ctry" in ov and ov.get("active_ctry") is not None:
        active_ctry = str(ov.get("active_ctry"))
    eff_cpu = cpu_name
    if not eff_cpu:
        if model_preset:
            try:
                eff_cpu = VD.get_model_profile(model_preset)["cpu_name"]
            except Exception:
                eff_cpu = "Qualcomm Technologies, Inc LITO"
        else:
            eff_cpu = "Qualcomm Technologies, Inc LITO"
    eff_uis = str(uis or ep.get("uis") or "light").strip().lower()
    if eff_uis not in ("light", "dark"):
        eff_uis = "light"
    launch_val = str(t) if launch_id is None else str(launch_id)
    vals = {
        "fid": "",
        "gid": gid,
        "device_model": "phone",
        "tz": ep.get("tz") or "Asia/Shanghai",
        "channel": ep.get("channel") or "YingYongBao",
        "versionName": "9.57.0",
        "deviceId": device_id,
        "platform": "android",
        "sid": sid_val,
        "identifier_flag": flag_val,
        "cpu_abi": effective_cpu_abi(ep),
        "nqe_score": nqe_score,
        "project_id": "ECFAAF",
        "x_trace_page_current": x_trace_page_current,
        "lang": ep.get("lang") or "zh-Hans",
        "app_id": "ECFAAF01",
        "uis": eff_uis,
        "teenager": "0",
        "active_ctry": active_ctry,
        "cpu_name": eff_cpu,
        "dlang": ep.get("dlang") or "zh",
        "data_ctry": data_ctry,
        "SUE": "1",
        "launch_id": launch_val,
        "id_token": id_token,
        "device_level": level_val,
        "origin_channel": ep.get("origin_channel") or ep.get("channel") or "YingYongBao",
        "overseas_channel": str(ep.get("overseas_channel") if ep.get("overseas_channel") is not None else "0"),
        "mlanguage": ep.get("mlanguage") or "zh_cn",
        "folder_type": "none",
        "auto_trans": "0",
        "t": str(t),
        "build": effective_build_code(ep),
        "holder_ctry": holder_ctry,
        "did": did or derive_fallback_did(device_id),
    }
    if extra:
        vals.update(extra)
    # 注意：fid / active_ctry / id_token 为空串时 App 仍会发送该键
    # （W8 L415 真机实测 xy-common-params 35 键含 `id_token=`；W0 离线渲染纯 PC
    #  曾因省略空 id_token 只有 34 键 / 673 字符，对齐后 35 键）。
    # 其余空值按 App 行为省略。
    pairs = [[k, vals[k]] for k in XY_COMMON_ORDER
             if k in vals and vals[k] is not None
             and (vals[k] != "" or k in ("fid", "active_ctry", "id_token"))]
    if "fid" in vals and all(k != "fid" for k, _ in pairs):
        pairs.insert(0, ["fid", ""])
    return common_params(pairs)


# Real-device wire order of the 20 HTTP request headers (captured header pack).
# Only dict key order is touched; header values are never rewritten.
REAL_HEADER_ORDER = [
    "xy-direction",
    "xy-business-params",
    "x-b3-traceid",
    "x-xray-traceid",
    "xy-scene",
    "xy-tt",
    "x-legacy-did",
    "x-legacy-fid",
    "x-legacy-sid",
    "x-mini-gid",
    "x-mini-s1",
    "x-mini-sig",
    "x-mini-s2",
    "x-mini-mua",
    "xy-common-params",
    "user-agent",
    "shield",
    "xy-platform-info",
    "content-type",
    "referer",
]


def reorder_headers_real_order(headers: dict) -> dict:
    """Return ``headers`` re-keyed into the real-device wire order.

    Matching is case-insensitive but each header keeps its original key name.
    Keys outside :data:`REAL_HEADER_ORDER` stay in their original insertion
    order after the canonical 20.  Values are passed through untouched.
    """
    first_by_lower = {}
    for k in headers:
        first_by_lower.setdefault(k.lower(), k)
    out = {}
    for canon in REAL_HEADER_ORDER:
        k = first_by_lower.get(canon.lower())
        if k is not None and k not in out:
            out[k] = headers[k]
    for k, v in headers.items():
        if k not in out:
            out[k] = v
    return out


# W8 L415（官方 GP 9570903，edith.rnote.com 认证链路）实测 16 个请求头有序形态：
# 无 xy-business-params / 无 x-mini-s2 / 无 xy-direction / 无 xy-tt，末尾 accept-encoding=gzip。
L415_HEADER_ORDER = (
    "x-b3-traceid",
    "x-xray-traceid",
    "xy-scene",
    "x-legacy-did",
    "x-legacy-fid",
    "x-legacy-sid",
    "x-mini-gid",
    "x-mini-s1",
    "x-mini-sig",
    "x-mini-mua",
    "xy-common-params",
    "user-agent",
    "referer",
    "shield",
    "xy-platform-info",
    "accept-encoding",
)


def reorder_headers_l415(headers: dict) -> dict:
    """Return ``headers`` re-keyed into the W8 L415 16-header wire order.

    Matching is case-insensitive; keys outside :data:`L415_HEADER_ORDER` are kept
    in original insertion order after the canonical 16. Values pass through.
    """
    first_by_lower = {}
    for k in headers:
        first_by_lower.setdefault(k.lower(), k)
    out = {}
    for canon in L415_HEADER_ORDER:
        k = first_by_lower.get(canon.lower())
        if k is not None and k not in out:
            out[k] = headers[k]
    for k, v in headers.items():
        if k not in out:
            out[k] = v
    return out


def build_local_headers(device_id: str, gid: str, sid: str = "", id_token: str = "",
                        x_trace_page_current: str = "explore_feed", xy_scene: str = "fs=0&point=0",
                        xy_tt: str | None = None, xy_direction: str = "80",
                        xy_business_params: str | None = None,
                        now: int | None = None, launch_id: str | None = None,
                        data_ctry: str = "CN", holder_ctry: str = "CN",
                        active_ctry: str = "CN", nqe_score: str = "0",
                        did: str | None = None, env_profile: dict | None = None,
                        model_preset: str | None = None, user_agent: str | None = None,
                        cpu_name: str | None = None, uis: str | None = None,
                        fingerprint_mode: str | None = None,
                        stage: str | None = None, ctry_override: dict | None = None,
                        stable_launch_id: bool = False,
                        omit_business_params: bool = False) -> dict:
    """本地构造除 x-mini-* / shield 之外的全部请求头。

    W9：``env_profile["build"]`` / ``env_profile["cpu_abi"]`` 存在时联动
    ``xy-common-params.build``、``xy-platform-info`` 的 ``build=`` 与 UA 的
    ``Build/<ver>`` 段；``omit_business_params=True`` 时按 W8 L415 线缆形态
    省略 ``xy-business-params`` 与 ``xy-direction`` 并补 ``accept-encoding: gzip``。
    默认参数与旧行为 100% 一致。
    """
    t = int(time.time()) if now is None else int(now)
    b3, xray = make_trace_ids()
    ep = env_profile if isinstance(env_profile, dict) else {}
    eff_bp = xy_business_params or ep.get("xy_business_params") or "preferred_content_language=zh_cn"
    eff_ua = user_agent
    eff_build = effective_build_code(ep)
    eff_cpu = cpu_name
    if model_preset and (not eff_ua or not eff_cpu):
        try:
            mp = VD.get_model_profile(model_preset)
            eff_ua = eff_ua or mp["user_agent"]
            eff_cpu = eff_cpu or mp["cpu_name"]
        except Exception:
            pass
    eff_ua = eff_ua or UA_ANDROID
    eff_ua = apply_build_to_user_agent(eff_ua, eff_build)
    eff_nqe = ("88" if (str(nqe_score) == "0" and eff_build == VERSION_CODE_GP) else nqe_score)
    headers = {
        "x-b3-traceid": b3,
        "x-xray-traceid": xray,
        "xy-scene": xy_scene,
        "x-legacy-did": device_id,
        "x-legacy-fid": "",
        "x-legacy-sid": ("session." + sid) if sid else "",
        "xy-common-params": build_common_params(
            device_id, gid, sid, id_token, x_trace_page_current, now=now, launch_id=launch_id,
            nqe_score=eff_nqe, did=did, data_ctry=data_ctry, holder_ctry=holder_ctry,
            active_ctry=active_ctry, env_profile=env_profile,
            model_preset=model_preset, cpu_name=eff_cpu, uis=uis,
            fingerprint_mode=fingerprint_mode, stage=stage, ctry_override=ctry_override,
            stable_launch_id=stable_launch_id),
        "user-agent": eff_ua,
        "xy-platform-info": "platform=android&build=%s&deviceId=%s" % (eff_build, device_id),
        "referer": "https://app.xhs.cn/",
    }
    if omit_business_params:
        headers["accept-encoding"] = "gzip"
    else:
        headers = {"xy-direction": xy_direction,
                   "xy-business-params": eff_bp, **headers}
    if xy_tt:
        headers["xy-tt"] = xy_tt
    return headers


def build_signed_headers(tiny: OfflineTinySigner, method: str, url: str, body: bytes | str = b"",
                         device_id: str = DEFAULT_DEVICE_ID, sid: str = "", id_token: str = "",
                         xy_scene: str = "fs=0&point=0", xy_tt: str | None = None,
                         x_trace_page_current: str = "explore_feed",
                         launch_id: str | None = None, content_type: str | None = None,
                         extra_headers: dict | None = None, now_ms: int | None = None,
                         data_ctry: str = "CN", holder_ctry: str = "CN",
                         active_ctry: str = "CN", nqe_score: str = "0",
                         k64: bytes | str | None = None, main_hmac: str | None = None,
                         did: str | None = None, env_profile: dict | None = None,
                         model_preset: str | None = None, user_agent: str | None = None,
                         cpu_name: str | None = None, uis: str | None = None,
                         fingerprint_mode: str | None = None,
                         include_s2: bool | None = None, auth_omit_s2: bool = False,
                         stage: str | None = None, ctry_override: dict | None = None,
                         stable_launch_id: bool = False,
                         omit_business_params: bool = False) -> dict:
    """组装一次真实请求的完整请求头：x-mini-* + 本地头 + shield。

    F5：``include_s2=False`` 时不合并 x-mini-s2；``include_s2=None``（默认）时仅在
    ``auth_omit_s2=True`` 且 path 命中 :data:`AUTH_OMIT_S2_PATHS` 前缀才省略；
    ``include_s2=True`` 强制保留。默认参数组合与旧行为 100% 一致。

    W9：``omit_business_params=True`` 时按 W8 L415 线缆形态省略
    ``xy-business-params`` / ``xy-direction`` 并补 ``accept-encoding: gzip``，
    返回键序为 :data:`L415_HEADER_ORDER`（与 ``include_s2=False`` 组合精确 16 头）。
    """
    parts = urllib.parse.urlsplit(url)
    host = parts.netloc
    path = parts.path or "/"
    query = parts.query
    if isinstance(body, str):
        body_bytes = body.encode("utf-8")
        body_text = body
    else:
        body_bytes = body or b""
        body_text = body_bytes.decode("utf-8", "replace")

    # Auto-align User-Agent / cpu_name / uis / launch_id with the VirtualDevice bound to ``tiny``.
    dev = getattr(tiny, "device", None) or getattr(getattr(tiny, "signer", None), "device", None)
    eff_preset = model_preset or (getattr(dev, "model_preset", None) if dev is not None else None)
    eff_ua = user_agent or (getattr(dev, "xhs_user_agent", None) if dev is not None else None)
    eff_cpu = cpu_name or (getattr(dev, "cpu_name", None) if dev is not None else None)
    eff_uis = uis or (getattr(dev, "uis", None) if dev is not None else None)
    eff_launch_id = launch_id if launch_id is not None else getattr(tiny, "launch_id", None)
    eff_fp = fingerprint_mode or (getattr(dev, "fingerprint_mode", None) if dev is not None else None)

    # 1) x-mini-*（绑定 method/host/path/query/body）
    xm = tiny.sign(method, host, path, query, body_bytes)
    gid = xm.get("x-mini-gid") or DEFAULT_GID

    # 2) 本地非 x-mini 头
    h = build_local_headers(device_id, gid, sid, id_token, x_trace_page_current, xy_scene,
                            xy_tt, now=None if now_ms is None else now_ms // 1000,
                            launch_id=eff_launch_id, data_ctry=data_ctry, holder_ctry=holder_ctry,
                            active_ctry=active_ctry, nqe_score=nqe_score, did=did,
                            env_profile=env_profile, model_preset=eff_preset,
                            user_agent=eff_ua, cpu_name=eff_cpu, uis=eff_uis,
                            fingerprint_mode=eff_fp, stage=stage, ctry_override=ctry_override,
                            stable_launch_id=stable_launch_id,
                            omit_business_params=omit_business_params)
    if content_type:
        h["content-type"] = content_type
    if extra_headers:
        h.update(extra_headers)

    # 3) shield（纯 Python；覆盖 8 个 xy-* 头 + path/query/body）
    mode = "main" if (sid and device_id) else "guest"
    ms = int(time.time() * 1000) if now_ms is None else now_ms
    sr = shield_sign(url, h, body=body_text, mode=mode, sid=sid or "0",
                     device_id=device_id, ms=ms, k64=k64, main_hmac=main_hmac)
    h["shield"] = sr["shield"]
    h["xy-platform-info"] = sr["xy-platform-info"]

    # 4) x-mini-* 头（HTTP 头名小写发送）
    omit_s2 = include_s2 is False or (
        include_s2 is None and bool(auth_omit_s2) and is_auth_omit_s2_path(path)
    )
    for k, v in xm.items():
        if omit_s2 and str(k).lower() == "x-mini-s2":
            continue
        h[k.lower()] = v
    if omit_s2:
        h.pop("x-mini-s2", None)
    # 5) 线缆顺序对齐真机抓包（仅重排键序，不改任何值）
    if omit_business_params:
        return reorder_headers_l415(h)
    return reorder_headers_real_order(h)


def send_request(url: str, method: str = "GET", body: bytes | str = b"", headers: dict | None = None,
                 timeout: float = 20.0, proxy: str | None = None, session=None, transport=None):
    """用 requests 发送请求（可选 curl_cffi 由调用方替换 session）。

    * transport（XhsTransport）传入时走统一传输层，返回 ``(status, text, headers)``。
    * session 传入时复用该 ``requests.Session``（不关闭），返回 ``(status, text)``。
    * 均未传时保持旧行为，返回 ``(status, text)``。
    """
    if transport is not None:
        resp = transport.request(method.upper(), url, headers=headers,
                                 body=body if body else None, timeout=timeout)
        return int(getattr(resp, "status", 0) or 0), str(getattr(resp, "text", "") or ""), dict(
            getattr(resp, "headers", {}) or {})
    if session is not None:
        r = session.request(method.upper(), url, data=body if body else None, headers=headers, timeout=timeout)
        return r.status_code, r.text
    import requests
    proxies = {"http": proxy, "https": proxy} if proxy else None
    r = requests.request(method.upper(), url, data=body if body else None, headers=headers,
                         timeout=timeout, proxies=proxies)
    return r.status_code, r.text


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--method", default="GET")
    ap.add_argument("--body", default="")
    ap.add_argument("--device-id", default=DEFAULT_DEVICE_ID)
    ap.add_argument("--sid", default="")
    ap.add_argument("--id-token", default="")
    ap.add_argument("--scene", default="fs=0&point=0")
    ap.add_argument("--tt", default=None)
    ap.add_argument("--page", default="explore_feed")
    ap.add_argument("--content-type", default=None)
    ap.add_argument("--snap", default=DEFAULT_SNAP)
    ap.add_argument("--no-send", action="store_true", help="只生成请求头，不联网")
    ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--proxy", default=None)
    args = ap.parse_args()

    tiny = OfflineTinySigner(args.snap)
    t0 = time.time()
    h = build_signed_headers(tiny, args.method, args.url, args.body, args.device_id, args.sid,
                             args.id_token, args.scene, args.tt, args.page,
                             content_type=args.content_type)
    gen_ms = (time.time() - t0) * 1000
    summary = {
        "url": args.url, "method": args.method, "generate_ms": round(gen_ms, 1),
        "headers": {k: (v if len(v) <= 200 else v[:200] + "...(%d)" % len(v)) for k, v in h.items()},
    }
    if not args.no_send:
        status, text = send_request(args.url, args.method, args.body, h, args.timeout, args.proxy)
        summary["status"] = status
        summary["response"] = text[:2000]
        print(status, text[:600].replace("\n", " "))
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    if args.out:
        json.dump({"headers": h, "summary": summary}, open(args.out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
