#!/usr/bin/env python3
"""纯 PC 无限创建全新虚拟设备并完成小红书 9.57.0 ``user/activate``。

为什么之前的虚拟设备 activate 一直 406
---------------------------------------
对真机 fresh 启动全量抓包（``dynamic/tools/mitm_full_round2.jsonl``）做逐字节
diff 后，406 不是“设备指纹/风控黑盒”：

1. 新进程的 guest shield（90B）初始带的是未绑定请求的 guard：
   ``8dfe0007 | device_block(prefix=9a89, guest) | KEY16 | 4f4b | time | GUEST_TAIL``。
2. 网关对需要 territory 的请求返回 **HTTP 406 诱饵**，响应头
   ``xy-ter-str``（96B base64，128 字符）是本设备本次安装的 territory string
   （即 native 存进 ``s.xml/main_hmac`` 的值）。真机全量包 flow 7/9 的
   406 与 flow 12/14 的 200 重试就是这套握手。
3. 拿到 territory 后重试：同一条请求的 shield 变为
   ``8dfe0007 | device_block(prefix=9e8a, main) | (source16 XOR KEY16) | 4f4b | time | GUEST_TAIL``，
   其中 ``K64 = derive_k64(xy-ter-str, device_id)``，
   ``source16 = source16_from_k64(K64, 规范化请求源)``。
   这一步已可逆放真机 3/3 200 样本的 [0:82] 字节；``xhs_offline_sign.sign_guest_territory``。
4. 此后该进程所有 guest shield 都按 territory 对请求绑定 digest；带着它再
   走 ``pre_activate_bind -> register/android -> cfg/android ->
   dvf/gch/android -> user/activate``，完全由随机虚拟设备生成的请求全部 200，
   ``user/activate`` 直接下发 guest session / userid / ssk / user_token。

全流程只用 ``PureTinySigner``（per-process X25519 ECDH + x-mini-s1 mode0）和
纯 Python shield；不加载 snap、不用 Unicorn、不依赖 Pixel 5 的任何设备字段或
真实 main_hmac。每次 ``--seed`` 缺省生成随机新种子，即一台全新虚拟设备。

用法::

    python scripts/xhs_pure_virtual_activate.py
    python scripts/xhs_pure_virtual_activate.py --seed my-fresh-device-001 \
        --out dynamic/tools/pure_virtual_activate.json \
        --session-out dynamic/tools/guest_session_virtual.json
    python scripts/xhs_pure_virtual_activate.py --proxy socks5h://user:pass@host:port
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

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import requests  # noqa: E402

import xhs_virtual_device as VD  # noqa: E402
from common_params import common_params  # noqa: E402
from xhs_k64_chain import derive_k64  # noqa: E402
from xhs_login import generate_keypair, resolve_edith_base  # noqa: E402
from xhs_offline_client import host_for_cluster, resolve_env_profile  # noqa: E402
from xhs_offline_sign import (VERSION_CODE, sign as shield_sign,  # noqa: E402
                              sign_guest_territory)
from xhs_pure_tiny import PureTinySigner  # noqa: E402
from xhs_session_jar import CookieStore  # noqa: E402

UA_ANDROID = ("Dalvik/2.1.0 (Linux; U; Android 14; Pixel 5 Build/UP1A.231105.001.B2) "
              "Resolution/1080*2340 Version/9.57.0 Build/9570805 Device/(Google;Pixel 5) "
              "discover/9.57.0 NetType/WiFi")
GUEST_T = {"c": 0, "d": 0, "f": 0, "s": 4098, "t": 0, "tt": []}
CP_ORDER = (
    "fid", "gid", "device_model", "tz", "channel", "versionName", "deviceId", "platform",
    "sid", "identifier_flag", "cpu_abi", "nqe_score", "project_id", "x_trace_page_current",
    "lang", "app_id", "uis", "teenager", "active_ctry", "cpu_name", "dlang", "data_ctry",
    "SUE", "launch_id", "id_token", "device_level", "origin_channel", "overseas_channel",
    "mlanguage", "folder_type", "auto_trans", "t", "build", "holder_ctry", "did",
)
# F3/F4（W2-A §6.2）：各步路径 + 旧（CN 默认）host 基址。
# host_cluster 为空 -> 100% 沿用旧基址；"cn"/"intl" -> resolve_edith_base /
# HOST_CLUSTER_MAP 同源推导；override_base 优先级最高（全部步骤统一该 base）。
FLOW_PATHS: dict[str, str] = {
    "territory_probe": "/api/sns/v1/system/device_type",
    "pre_activate_bind": "/api/sns/v1/system_service/pre_activate_bind",
    "register": "/api/v1/register/android",
    "cfg": "/api/v1/cfg/android",
    "dvf_gch": "/api/v1/dvf/gch/android",
    "activate": "/api/sns/v1/user/activate",
}
FLOW_LEGACY_HOSTS: dict[str, str] = {
    "territory_probe": "https://edith.xiaohongshu.com",
    "pre_activate_bind": "https://www.xiaohongshu.com",
    "register": "https://as.xiaohongshu.com",
    "cfg": "https://as.xiaohongshu.com",
    "dvf_gch": "https://as.xiaohongshu.com",
    "activate": "https://edith.xiaohongshu.com",
}
EDITH_FLOW_STEPS = ("territory_probe", "activate")
TERRITORY_PROBE_URL = (FLOW_LEGACY_HOSTS["territory_probe"] + FLOW_PATHS["territory_probe"]
                       + "?device_model=Pixel%205")
PRE_ACTIVATE_URL = FLOW_LEGACY_HOSTS["pre_activate_bind"] + FLOW_PATHS["pre_activate_bind"]
REGISTER_URL = FLOW_LEGACY_HOSTS["register"] + FLOW_PATHS["register"]
CFG_URL = FLOW_LEGACY_HOSTS["cfg"] + FLOW_PATHS["cfg"]
DVF_URL = FLOW_LEGACY_HOSTS["dvf_gch"] + FLOW_PATHS["dvf_gch"]
ACTIVATE_URL = FLOW_LEGACY_HOSTS["activate"] + FLOW_PATHS["activate"]


def resolve_host_plan(host_cluster: str = "", override_base: str = "") -> dict[str, str]:
    """Return ``{step: base_url}`` for the virtual activate flow.

    * ``host_cluster=""``（缺省）且无 ``override_base`` -> 旧 xiaohongshu.com 基址（100% 兼容）；
    * ``host_cluster="intl"`` -> edith/www/as 走 rnote.com；``"cn"`` -> xiaohongshu.com；
    * ``override_base`` 非空 -> 优先级最高，所有步骤统一使用该 base。
    """
    cluster = str(host_cluster or "").strip().lower()
    if cluster not in ("cn", "intl"):
        cluster = ""
    ov = str(override_base or "").strip().rstrip("/")
    if ov:
        if "://" not in ov:
            ov = "https://" + ov
        return {step: ov for step in FLOW_PATHS}
    if not cluster:
        return dict(FLOW_LEGACY_HOSTS)
    edith_base = str(resolve_edith_base(cluster)[0]).rstrip("/")
    plan: dict[str, str] = {}
    for step, legacy_base in FLOW_LEGACY_HOSTS.items():
        if step in EDITH_FLOW_STEPS:
            plan[step] = edith_base
        else:
            legacy_host = urllib.parse.urlsplit(legacy_base).netloc
            plan[step] = "https://" + host_for_cluster(cluster, legacy_host)
    return plan


def build_flow_urls(host_plan: dict[str, str]) -> dict[str, str]:
    """Expand ``resolve_host_plan`` base urls with each step's path."""
    out: dict[str, str] = {}
    for step, path in FLOW_PATHS.items():
        base = str((host_plan or {}).get(step) or FLOW_LEGACY_HOSTS[step]).rstrip("/")
        out[step] = base + path
    return out


class MetaSigner(PureTinySigner):
    """PureTinySigner with the two real guest ``meta.t`` shapes.

    * ``bare``  — anonymous register/pre-activate calls: no ``t`` key.
    * ``guest`` — post-register/activate: ``{c:0,d:0,f:0,s:4098,t:0,tt:[]}``.
    """

    meta_mode = "bare"

    def _meta(self, c, logged_in, u):
        m = super()._meta(c, logged_in, u)
        if self.meta_mode == "bare":
            m.pop("t", None)
        else:
            m["t"] = dict(GUEST_T)
        return dict(sorted(m.items()))


def _common_params(dev, gid: str, did: str, now_i: int,
                   env_profile: dict | None = None,
                   launch_id: str | None = None,
                   sid: str = "",
                   stage: str = "") -> str:
    """xy-common-params for the activate flow.

    F7：``stage=="register"`` 时 identifier_flag="0" / device_level="0"（其余步骤恒 "4"/"4"）。
    """
    ep = env_profile if isinstance(env_profile, dict) else {}
    sid_val = ("session." + sid) if sid and not sid.startswith("session.") else sid
    is_register = str(stage or "").strip().lower() == "register"
    flag_val = "0" if is_register else "4"
    level_val = "0" if is_register else "4"
    eff_cp_build = ep.get("build") or VERSION_CODE
    eff_nqe_score = "88" if str(eff_cp_build) == "9570903" else "0"
    vals = {
        "fid": "", "gid": gid, "device_model": "phone",
        "tz": ep.get("tz") or "Asia/Shanghai",
        "channel": ep.get("channel") or "YingYongBao",
        "versionName": "9.57.0", "deviceId": dev.device_id,
        "platform": "android", "sid": sid_val, "identifier_flag": flag_val,
        "cpu_abi": ep.get("cpu_abi") or "armeabi-v7a",
        "nqe_score": eff_nqe_score, "project_id": "ECFAAF", "x_trace_page_current": "",
        "lang": ep.get("lang") or "zh-Hans", "app_id": "ECFAAF01",
        "uis": getattr(dev, "uis", "light") or "light",
        "teenager": "0",
        "active_ctry": "", "cpu_name": "",
        "dlang": ep.get("dlang") or "zh",
        "data_ctry": ep.get("data_ctry") or "CN", "SUE": "1",
        "launch_id": str(launch_id) if launch_id else str(now_i), "id_token": "",
        "device_level": level_val,
        "origin_channel": ep.get("origin_channel") or ep.get("channel") or "YingYongBao",
        "overseas_channel": str(ep.get("overseas_channel") if ep.get("overseas_channel") is not None else "0"),
        "mlanguage": ep.get("mlanguage") or "zh_cn",
        "folder_type": "none", "auto_trans": "0", "t": str(now_i),
        "build": eff_cp_build,
        "holder_ctry": ep.get("holder_ctry") or "CN", "did": did,
    }
    pairs = [[k, vals[k]] for k in CP_ORDER
             if vals[k] != "" or k in ("fid", "active_ctry", "cpu_name", "sid", "id_token",
                                       "x_trace_page_current", "gid")]
    return common_params(pairs)


def _guest_shield(url: str, headers: dict, body: bytes, dev, now_ms: int,
                  territory: str | None) -> str:
    if territory:
        return sign_guest_territory(url, headers, body.decode("utf-8", "replace"),
                                    dev.device_id, now_ms, main_hmac=territory)["shield"]
    return shield_sign(url, headers, body=body.decode("utf-8", "replace"), mode="guest",
                       sid="0", device_id=dev.device_id, ms=now_ms)["shield"]


def _guest_headers(signer: MetaSigner, dev, gid: str, did: str, url: str, body: bytes,
                   now_ms: int, territory: str | None, *, form: bool = True,
                   get: bool = False, env_profile: dict | None = None,
                   launch_id: str | None = None,
                   include_s2: bool | None = None,
                   omit_business_params: bool = False) -> dict:
    """Guest headers for the activate flow.

    W9：``env_profile["build"]`` 联动 UA 的 ``Build/<ver>``、``xy-platform-info``
    的 ``build=`` 与 ``xy-common-params.build``；``include_s2=False`` 时不发
    ``x-mini-s2``（默认 ``None`` 与旧行为一致：不发）；``omit_business_params=True``
    时确保不发 ``xy-business-params``（本链路本就从不发送该头）。
    """
    now_i = now_ms // 1000
    ep = env_profile if isinstance(env_profile, dict) else {}
    eff_build = str(ep.get("build") or VERSION_CODE)
    cp = _common_params(dev, gid, did, now_i, env_profile=env_profile, launch_id=launch_id)
    platform_info = "platform=android&build=%s&deviceId=%s" % (eff_build, dev.device_id)
    content_type = ("application/x-www-form-urlencoded" if form else "application/json")
    ua = getattr(dev, "xhs_user_agent", UA_ANDROID)
    if eff_build != VERSION_CODE:
        ua = str(ua).replace("Build/" + VERSION_CODE, "Build/" + eff_build)
    h = {
        "x-b3-traceid": os.urandom(8).hex(),
        "x-xray-traceid": os.urandom(16).hex(),
        "xy-scene": "fs=0&point=-1",
        "x-legacy-did": dev.device_id,
        "x-legacy-fid": "",
        "x-legacy-sid": "",
        "xy-common-params": cp,
        "user-agent": ua,
        "referer": "https://app.xhs.cn/",
        "xy-platform-info": platform_info,
        "accept-encoding": "gzip",
    }
    if not get:
        h["content-type"] = content_type
    extra = {"user-agent": ua, "xy-common-params": cp,
             "xy-scene": h["xy-scene"], "xy-platform-info": platform_info}
    if not get:
        extra["content-type"] = content_type
    xh = signer.sign_headers("GET" if get else "POST", url, b"" if get else body,
                             extra_headers=extra, gid=gid, logged_in=False,
                             include_shield=False, now_ms=now_ms, device=dev)
    for k in ("x-mini-gid", "x-mini-mua", "x-mini-s1", "x-mini-sig"):
        if k in xh and (k != "x-mini-gid" or gid):
            h[k] = xh[k]
    if include_s2 is True and "x-mini-s2" in xh:
        h["x-mini-s2"] = xh["x-mini-s2"]
    if omit_business_params:
        h.pop("xy-business-params", None)
    h["shield"] = _guest_shield(url, h, b"" if get else body, dev, now_ms, territory)
    h["xy-platform-info"] = platform_info
    if not get:
        h["content-length"] = str(len(body))
    return h


def _now_ms() -> int:
    return int(time.time() * 1000)


def _normalize_uuid_v3(value: str) -> str:
    """Make an 8-4-4-4-12 identifier look like the real device's UUIDv3.

    Delegates to ``xhs_virtual_device.normalize_uuid_v3`` (VirtualDevice now
    normalises ``device_id`` / ``x180`` at generation time, so this call is
    idempotent and kept for back-compat).

    Example UUIDv3 device_id is 00000000-0000-3000-8000-000000000001:
    version nibble = 3 (index 14), RFC-4122 variant nibble = 9 (index 19).
    """
    return VD.normalize_uuid_v3(value)


def _make_activate_form(dev, did: str, now_ms: int, channel: str = "") -> dict:
    install_time = time.strftime("%Y-%m-%d %H:%M:%S",
                                 time.gmtime((dev.install_ms or now_ms) / 1000.0))
    _, pub_b64 = generate_keypair()
    return {
        "idfa": "", "idfv": "", "android_id": dev.android_id, "channel": str(channel or ""),
        "pasteboard": "", "category": "", "oaid": "noNeedOnCreate",
        "android_version": getattr(dev, "android_version_str", "34"), "mac": "", "gaid": "",
        "attribution_id": "", "imei_encrypted": "", "install_time": install_time,
        "install_first_open": "true", "open_url": "", "after_register": "true",
        "last_login_user_id": "", "extra_data": '{"systemFontSize":1,"em":-1}', "source": "0",
        "did_cur_value": did, "did_last_value": "default-currentDid",
        "did_cur_source": "LOCAL_GEN", "client_public_key_base64": pub_b64,
    }


def _resp_json(r):
    try:
        return r.json()
    except Exception:
        return {"_raw": r.text[:400]}


class _TransportRespAdapter:
    """Adapt xhs_transport.TransportResponse to the tiny surface _send() uses."""

    def __init__(self, resp):
        self._resp = resp
        self.status_code = int(getattr(resp, "status", 0) or 0)
        self.text = str(getattr(resp, "text", "") or "")
        hdrs = getattr(resp, "headers", None)
        self.headers = hdrs if isinstance(hdrs, dict) else {}

    def json(self):
        jd = getattr(self._resp, "json_data", None)
        if jd is not None:
            return jd
        try:
            return json.loads(self.text)
        except Exception:
            raise ValueError("not json")


class _TransportSessionAdapter:
    """Session-shaped view over an XhsTransport (get/request + cookie names)."""

    def __init__(self, transport):
        self._transport = transport
        self.cookies = self

    def get_dict(self):
        out = {}
        jar = getattr(self._transport, "_jar", None)
        if jar is not None:
            try:
                for _host, bucket in (jar.summary_view() or {}).items():
                    if isinstance(bucket, dict):
                        for name in bucket:
                            out[str(name)] = ""
            except Exception:
                pass
        return out

    def get(self, url, headers=None, timeout=None, proxies=None):
        return self.request("GET", url, headers=headers, timeout=timeout, proxies=proxies)

    def request(self, method, url, data=None, headers=None, timeout=None, proxies=None,
                allow_redirects=True):
        resp = self._transport.request(
            method, url, headers=headers, body=data, timeout=timeout,
            follow_redirects=allow_redirects,
        )
        return _TransportRespAdapter(resp)


def _set_cookie_values_of(r) -> list[str]:
    vals: list[str] = []
    try:
        raw = getattr(r, "raw", None)
        r_hdrs = getattr(raw, "headers", None) if raw is not None else None
        if r_hdrs is not None and hasattr(r_hdrs, "getlist"):
            vals = [str(x) for x in (r_hdrs.getlist("Set-Cookie") or []) if x is not None]
    except Exception:
        vals = []
    if not vals:
        try:
            hdrs = r.headers
            items = hdrs.items() if hasattr(hdrs, "items") else []
            for k, v in items:
                if str(k).lower() == "set-cookie":
                    if isinstance(v, (list, tuple)):
                        vals.extend(str(x) for x in v)
                    else:
                        vals.append(str(v))
        except Exception:
            pass
    return vals


def _send(sess, label: str, method: str, url: str, body, headers: dict,
          proxies, timeout: float, report: dict, *, compact_config: bool = False,
          verbose: bool = True, cookie_store=None):
    if body is None and method == "GET":
        r = sess.get(url, headers=headers, timeout=timeout, proxies=proxies)
    else:
        r = sess.request(method, url, data=body, headers=headers, timeout=timeout,
                         proxies=proxies)
    pj = _resp_json(r)
    shown = pj
    if compact_config and isinstance(pj.get("data"), str):
        data = pj["data"]
        shown = {"result": pj.get("result"), "success": pj.get("success"),
                 "data_len": len(data), "data_prefix": data[:24],
                 "data_sha256": hashlib.sha256(data.encode()).hexdigest()}
    if cookie_store is not None:
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
            sc_vals = _set_cookie_values_of(r)
            if sc_vals:
                cookie_store.update_from_response(host, sc_vals)
            jar = getattr(sess, "cookies", None)
            if jar is not None and hasattr(jar, "get_dict") and not isinstance(sess, _TransportSessionAdapter):
                cookie_store.update_from_requests_jar(host, jar)
        except Exception:
            pass
    cookie_summary = {}
    if cookie_store is not None:
        try:
            cookie_summary = cookie_store.summary_view()
        except Exception:
            cookie_summary = {}
    entry = {"label": label, "method": method, "url": url, "http": r.status_code,
             "json": shown, "cat_msg_id": r.headers.get("cat-msg-id") or r.headers.get("Cat-Msg-Id"),
             "xy_ter_str_len": len(r.headers.get("xy-ter-str") or ""),
             "set_cookie_present": bool(r.headers.get("set-cookie")),
             "cookies": sorted(sess.cookies.get_dict()),
             "cookie_summary": cookie_summary}
    report["steps"].append(entry)
    if verbose:
        short = json.dumps(shown, ensure_ascii=False)[:180]
        print(f"[{label}] HTTP {r.status_code} {short}", flush=True)
    return r, pj


def _require(cond: bool, message: str):
    if not cond:
        raise RuntimeError(message)


def run_virtual_activate(
    *,
    seed: str | None = None,
    model_preset: str | None = None,
    android_version: str | int | None = None,
    proxy: str | None = None,
    timeout: float = 30.0,
    verbose: bool = True,
    upload_profile: bool = True,
    env_mode: str = "auto",
    zone: str = "",
    fingerprint_mode: str | None = None,
    transport=None,
    cookie_policy: str = "session",
    cookie_key_env: str = "XHS_COOKIE_KEY",
    host_cluster: str = "",
    override_base: str = "",
    build_code: str = "",
    cpu_abi: str = "",
    cold_ctry_source: str = "",
    include_s2: bool | None = None,
    omit_business_params: bool = False,
    activate_channel: str = "",
    impersonate: str = "",
) -> tuple[dict, dict | None]:
    """Run the full pure-PC virtual device territory handshake + user/activate flow.

    Returns ``(report, guest_session)`` where ``guest_session`` is a CLI-compatible
    session dict on success, or ``None`` on failure.

    F3/F4：``host_cluster``（""/"cn"/"intl"）推导各步 Host；``override_base`` 优先级最高。
    空串保持 100% 旧行为；``report["host_plan"]`` 记录各步实际 host 基址。

    W9（W8 官方 GP 9570903 真机线缆对齐；全部可选，默认零改变）：
      * ``build_code`` 非空 -> 全链路 UA ``Build/``、cp.build、``xy-platform-info``
        的 ``build=`` 与落盘 session ``"build"`` 同步；
      * ``cpu_abi`` 非空 -> 全链路 cp.cpu_abi 与落盘 session ``"cpu_abi"`` 同步；
      * ``cold_ctry_source`` 非空（如 ``"sg_ae"``）-> 全链路国家三元组按该口径
        （SG/AE/""）发送；激活完成后若为海外环境，落盘 session 归一为 intl
        （AE/US/""），模拟 W8 L12–L40 → L42 的 SG/AE -> AE/US 跃迁；
      * ``include_s2=False`` -> 激活链路不发 ``x-mini-s2``；``omit_business_params=True``
        -> 不发 ``xy-business-params``。
    """
    _ep_extra: dict = {}
    if cold_ctry_source:
        _ep_extra["ctry_source"] = cold_ctry_source
    if build_code:
        _ep_extra["build_code"] = build_code
    if cpu_abi:
        _ep_extra["cpu_abi"] = cpu_abi
    env_profile = resolve_env_profile(env_mode=env_mode, zone=zone, proxy_url=proxy or "",
                                      **_ep_extra)
    eff_build = str(env_profile.get("build") or VERSION_CODE)
    eff_abi = str(env_profile.get("cpu_abi") or "")
    host_plan = resolve_host_plan(host_cluster, override_base)
    flow_urls = build_flow_urls(host_plan)
    seed = seed or ("xhs-pure-virtual-%d-%s" % (int(time.time()), os.urandom(4).hex()))
    resolved_preset = VD.resolve_model_preset(
        model_preset, env_region=env_profile.get("env_region"), seed=seed,
    )
    now_ms = _now_ms()
    launch_id = str(now_ms // 1000)
    # W8 GP 真机在 SG/AE 冷启动阶段，设备系统 Locale 仍是 US（x238="us"），
    # 与激活后落盘的 AE/US 会话保持完全一致，避免后续登录重建 VirtualDevice 时 x238 漂移。
    dev_holder_ctry = (
        "US"
        if (str(cold_ctry_source or "").strip().lower() == "sg_ae" and env_profile.get("is_overseas"))
        else env_profile.get("holder_ctry")
    )
    resolved_os = VD.resolve_android_version(android_version)
    dev = VD.VirtualDevice.generate(
        seed=seed, model_preset=resolved_preset, now_ms=now_ms,
        env_region=env_profile.get("env_region"),
        channel=env_profile.get("channel"),
        holder_ctry=dev_holder_ctry,
        fingerprint_mode=fingerprint_mode,
        build_code=(build_code or None),
        cpu_abi=(cpu_abi or None),
        android_version=resolved_os,
    )
    dev.device_id = _normalize_uuid_v3(dev.device_id)
    dev.x180 = _normalize_uuid_v3(dev.x180)
    if isinstance(getattr(dev, "static", None), dict) and "x180" in dev.static:
        dev.static["x180"] = dev.x180
    did = hashlib.md5((seed + "|did").encode("utf-8")).hexdigest()
    signer = MetaSigner(device=dev, key_mode="ecdh", s1_mode="mode0", counter_start=5,
                        guest_coldstart=True)
    eff_jar_policy = (
        "off"
        if str(cookie_policy or "session").strip().lower() in ("off", "none")
        else str(cookie_policy or "session").strip().lower()
    )
    cookie_store = None
    owned_transport = None
    transport_warning = ""
    imp_eff = str(impersonate or "").strip()
    if transport is not None:
        cookie_store = getattr(transport, "_jar", None)
        if cookie_store is None:
            cookie_store = CookieStore(policy=eff_jar_policy, key_env=cookie_key_env)
        sess = _TransportSessionAdapter(transport)
        proxies = None
    else:
        cookie_store = CookieStore(policy=eff_jar_policy, key_env=cookie_key_env)
        if imp_eff:
            try:
                import xhs_transport as xt
                cfg = xt.TransportConfig(
                    backend="curl_cffi",
                    impersonate=imp_eff,
                    proxy_url=proxy or "",
                    timeout=timeout,
                    cookie_policy=eff_jar_policy,
                    cookie_key_env=cookie_key_env,
                )
                owned_transport = xt.build_transport(cfg, cookie_store=cookie_store)
                sess = _TransportSessionAdapter(owned_transport)
                proxies = None
            except Exception as exc:
                transport_warning = f"curl_cffi_init_failed:{type(exc).__name__}:{exc}"
                owned_transport = None
                proxies = {"http": proxy, "https": proxy} if proxy else None
                sess = requests.Session()
                if proxy:
                    sess.trust_env = False
        else:
            proxies = {"http": proxy, "https": proxy} if proxy else None
            sess = requests.Session()
            if proxy:
                sess.trust_env = False
    probe_url = (
        flow_urls["territory_probe"] + "?device_model="
        + urllib.parse.quote(dev.model, safe="")
    )
    report = {
        "seed": seed, "created_at": int(time.time()), "device_now_ms": now_ms,
        "model_preset": dev.model_preset, "device_model": dev.model,
        "device_brand": dev.brand, "device_manufacturer": dev.manufacturer,
        "device_label": dev.display_label, "device_short_label": dev.short_label,
        "android_release": str(dev.params["release"]), "android_sdk": int(dev.params["sdk"]),
        "android_version_override": resolved_os or "",
        "soc_model": str(dev.params["soc_model"]),
        "gpu_renderer": str(dev.params["renderer"]),
        "resolution": "%d×%d" % (int(dev.params["width"]), int(dev.params["height"])),
        "ram_gb": VD._round_memory_gb(int(dev.params["mem_total"])),
        "storage_gb": VD._round_storage_gb(int(dev.params["storage_total"])),
        "refresh_rate": int(round(float(dev.params.get("refresh_rate") or 90.0))),
        "uis": dev.uis, "usb_config": dev.usb_config, "battery_level": dev.battery_level,
        "user_agent": dev.xhs_user_agent,
        "device_id": dev.device_id,
        "android_id": dev.android_id, "did": did, "key_source": signer.key_source,
        "s1_mode": signer.s1_mode, "counter_start": 5, "env_profile": env_profile,
        "fingerprint_mode": dev.fingerprint_mode, "profile_uploaded": False,
        "host_cluster": str(host_cluster or "").strip().lower(),
        "host_plan": dict(host_plan),
        "build_code": eff_build,
        "cpu_abi": eff_abi,
        "cold_ctry_source": str(cold_ctry_source or ""),
        "include_s2": include_s2,
        "omit_business_params": bool(omit_business_params),
        "activate_channel": str(activate_channel or ""),
        "impersonate": imp_eff,
        "launch_id": launch_id,
        "steps": [],
    }
    if transport_warning:
        report["transport_warning"] = transport_warning
    territory = None
    gid = None
    guest_session: dict | None = None
    profile_uploaded = False
    try:
        # 1) 406 -> xy-ter-str handshake.
        signer.meta_mode = "bare"
        now = _now_ms()
        h = _guest_headers(signer, dev, "", did, probe_url, b"", now, None,
                           get=True, env_profile=env_profile, launch_id=launch_id,
                           include_s2=include_s2, omit_business_params=omit_business_params)
        r, pj = _send(sess, "territory_probe", "GET", probe_url, None, h,
                      proxies, timeout, report, verbose=verbose, cookie_store=cookie_store)
        territory = r.headers.get("xy-ter-str") or r.headers.get("Xy-Ter-Str")
        if r.status_code == 406 and territory:
            report["territory_str"] = territory
            h2 = dict(h)
            h2["shield"] = sign_guest_territory(
                probe_url, h2, "", dev.device_id, now, main_hmac=territory)["shield"]
            r2, pj2 = _send(sess, "territory_retry", "GET", probe_url, None, h2,
                            proxies, timeout, report, verbose=verbose, cookie_store=cookie_store)
            _require(r2.status_code == 200 and pj2.get("success") is True,
                     "territory retry failed: HTTP %s %s" % (r2.status_code, str(pj2)[:200]))
        elif r.status_code == 200:
            # A gateway that does not require territory: keep going with raw guest shields.
            territory = None
        else:
            _require(False, "territory probe failed: HTTP %s %s" %
                     (r.status_code, str(pj)[:200]))

        # 2) pre_activate_bind
        signer.meta_mode = "bare"
        now = _now_ms()
        install_time = time.strftime("%Y-%m-%d %H:%M:%S",
                                     time.gmtime((dev.install_ms or now) / 1000.0))
        body = urllib.parse.urlencode([
            ("install_time", install_time), ("android_version", dev.android_version_str),
            ("android_id", dev.android_id), ("uuid", ""), ("deviceId", dev.device_id),
        ]).encode()
        pre_activate_url = flow_urls["pre_activate_bind"]
        h = _guest_headers(signer, dev, "", did, pre_activate_url, body, now, territory,
                           env_profile=env_profile, launch_id=launch_id,
                           include_s2=include_s2, omit_business_params=omit_business_params)
        r, pj = _send(sess, "pre_activate_bind", "POST", pre_activate_url, body, h,
                      proxies, timeout, report, verbose=verbose, cookie_store=cookie_store)
        _require(r.status_code == 200 and pj.get("success") is True,
                 "pre_activate_bind failed")

        # 3) register/android -> fresh gid
        signer.meta_mode = "bare"
        now = _now_ms()
        cp_reg = _common_params(dev, "", did, now // 1000, env_profile=env_profile,
                                launch_id=launch_id, stage="register")
        u, rh, rb = signer.build_register_request(
            dev=dev, sid="", uid="", include_shield=False, now_ms=now,
            url=flow_urls["register"],
            extra_headers={"xy-common-params": cp_reg, "accept-encoding": "gzip"},
        )
        rh.pop("x-mini-s2", None)
        rh.pop("shield", None)
        rh.pop("xy-platform-info", None)
        if not rh.get("x-mini-gid"):
            rh.pop("x-mini-gid", None)
        if eff_build != VERSION_CODE:
            _rh_ua = str(rh.get("user-agent") or "")
            if _rh_ua:
                rh["user-agent"] = _rh_ua.replace("Build/" + VERSION_CODE,
                                                  "Build/" + eff_build)
            _rh_pi = str(rh.get("xy-platform-info") or "")
            if _rh_pi:
                rh["xy-platform-info"] = _rh_pi.replace("build=" + VERSION_CODE,
                                                        "build=" + eff_build)
        r, pj = _send(sess, "register", "POST", u, rb, rh, proxies, timeout, report,
                      verbose=verbose, cookie_store=cookie_store)
        gid = (pj.get("data") or {}).get("g") if isinstance(pj.get("data"), dict) else None
        _require(r.status_code == 200 and pj.get("success") is True and bool(gid),
                 "register failed")
        report["gid"] = gid

        # 4) cfg/android
        signer.meta_mode = "bare"
        now = _now_ms()
        cfg_url = flow_urls["cfg"]
        cp = _common_params(dev, gid, did, now // 1000, env_profile=env_profile, launch_id=launch_id)
        cfg_body = json.dumps({"appid": "ECFAAF01", "channel": env_profile["channel"], "did": "",
                               "ext": "1", "magic": 716274913, "model": dev.model,
                               "os": "android", "os_preview_version": 0,
                               "os_version": int(dev.params["sdk"]),
                               "sdk_version": "2.10.7"}, separators=(",", ":")).encode()
        xh = signer.sign_headers("POST", cfg_url, cfg_body,
                                 extra_headers={"content-type": "application/json",
                                                "user-agent": "okhttp/3.14.9.58",
                                                "xy-common-params": cp},
                                 gid=gid, logged_in=False, include_shield=False,
                                 now_ms=now, device=dev)
        hh = {"x-mini-gid": gid, "x-mini-s1": xh["x-mini-s1"],
              "x-mini-sig": xh["x-mini-sig"], "x-mini-mua": xh["x-mini-mua"],
              "xy-common-params": cp, "content-type": "application/json",
              "content-length": str(len(cfg_body)), "accept-encoding": "gzip",
              "user-agent": "okhttp/3.14.9.58"}
        r, pj = _send(sess, "cfg", "POST", cfg_url, cfg_body, hh, proxies, timeout,
                      report, compact_config=True, verbose=verbose, cookie_store=cookie_store)
        _require(r.status_code == 200 and pj.get("success") is True, "cfg failed")

        # 5) dvf/gch/android (complex login-shaped e, as the real anonymous device sends)
        signer.meta_mode = "guest"
        now = _now_ms()
        dvf_url = flow_urls["dvf_gch"]
        e = signer._session_e(dev, now, True, "", "")
        env = {"a": "ECFAAF01", "c": signer.counter,
               "d": base64.urlsafe_b64encode(os.urandom(16)).decode().rstrip("="),
               "e": e, "g": gid, "k": signer.k32.hex(), "p": "a", "s": signer.s_hex,
               "v": "2.10.7", "x": 2}
        dvf_body = json.dumps(env, separators=(",", ":"), sort_keys=True).encode()
        cp = _common_params(dev, gid, did, now // 1000, env_profile=env_profile, launch_id=launch_id)
        xh = signer.sign_headers("POST", dvf_url, dvf_body,
                                 extra_headers={"content-type": "application/json",
                                                "user-agent": "okhttp/3.14.9.58",
                                                "xy-common-params": cp},
                                 gid=gid, logged_in=False, include_shield=False,
                                 now_ms=now, device=dev)
        hh = {"x-mini-gid": gid, "x-mini-s1": xh["x-mini-s1"],
              "x-mini-sig": xh["x-mini-sig"], "x-mini-mua": xh["x-mini-mua"],
              "xy-common-params": cp, "content-type": "application/json",
              "content-length": str(len(dvf_body)), "accept-encoding": "gzip",
              "user-agent": "okhttp/3.14.9.58"}
        r, pj = _send(sess, "dvf_gch", "POST", dvf_url, dvf_body, hh, proxies, timeout,
                      report, verbose=verbose, cookie_store=cookie_store)
        _require(r.status_code == 200 and pj.get("success") is True, "dvf/gch failed")
        _dvf_d = pj.get("data") if isinstance(pj.get("data"), dict) else {}
        report["dvf_gch_summary"] = {
            "result": pj.get("result"),
            "success": pj.get("success"),
            "data_keys": sorted(_dvf_d.keys()),
            "c_len": len(str(_dvf_d.get("c") or "")),
            "d_len": len(str(_dvf_d.get("d") or "")),
            "s": _dvf_d.get("s"),
            "k": _dvf_d.get("k"),
            "t": _dvf_d.get("t"),
            "has_challenge": bool(_dvf_d.get("c") or _dvf_d.get("d")),
        }

        # 6) user/activate with the territory-bound guest shield -> 200 + session
        signer.meta_mode = "guest"
        now = _now_ms()
        form = _make_activate_form(dev, did, now, channel=str(activate_channel or ""))
        body = urllib.parse.urlencode(list(form.items())).encode("utf-8")
        activate_url = flow_urls["activate"]
        h = _guest_headers(signer, dev, gid, did, activate_url, body, now, territory,
                           env_profile=env_profile, launch_id=launch_id,
                           include_s2=include_s2, omit_business_params=omit_business_params)
        r, pj = _send(sess, "activate", "POST", activate_url, body, h, proxies, timeout,
                      report, verbose=verbose, cookie_store=cookie_store)
        data = pj.get("data") if isinstance(pj, dict) else None
        _require(r.status_code == 200 and pj.get("code") == 0 and pj.get("success") is True
                 and isinstance(data, dict) and bool(data.get("session")),
                 "activate failed: HTTP %s %s" % (r.status_code, str(pj)[:300]))
        report["activate_headers_summary"] = {
            "shield_len": len(h["shield"]),
            "shield_prefix": h["shield"][:14],
            "meta_s_hex_len": len(signer.s_hex),
            "body_len": len(body),
        }
        report["activate_result"] = {
            "http": r.status_code, "success": True, "code": pj.get("code"),
            "session": str(data.get("session")), "userid": data.get("userid"),
            "secure_session": data.get("secure_session"),
            "user_token": data.get("user_token"), "ssk_len": len(data.get("ssk") or ""),
            "did_cur_value": data.get("did_cur_value"),
            "after_register": data.get("after_register"),
            "register_time": data.get("register_time"),
            "app_first_time": data.get("app_first_time"),
            "last_login_type": data.get("last_login_type"),
        }
        sess_data_ctry = env_profile["data_ctry"]
        sess_holder_ctry = env_profile["holder_ctry"]
        sess_active_ctry = env_profile["active_ctry"]
        if cold_ctry_source and env_profile.get("is_overseas"):
            # W8 L42：冷启动 SG/AE/"" 在激活后落定到 intl 三元组 AE/US/""。
            sess_data_ctry, sess_holder_ctry, sess_active_ctry = "AE", "US", ""
        guest_session = {
            "sid": str(data.get("session")),
            "id_token": "",
            "user_id": data.get("userid", ""),
            "ssk_b64": data.get("ssk", ""),
            "secure_session": data.get("secure_session", ""),
            "user_token": data.get("user_token", ""),
            "source": "pure_pc_virtual_activate",
            "created_at": int(time.time()),
            "cluster": "intl" if env_profile.get("is_overseas") else "cn",
            "data_ctry": sess_data_ctry,
            "holder_ctry": sess_holder_ctry,
            "active_ctry": sess_active_ctry,
            "env_region": env_profile["env_region"],
            "channel": env_profile["channel"],
            "origin_channel": env_profile["origin_channel"],
            "overseas_channel": env_profile["overseas_channel"],
            "tz": env_profile["tz"],
            "lang": env_profile["lang"],
            "dlang": env_profile["dlang"],
            "mlanguage": env_profile["mlanguage"],
            "device_id": dev.device_id, "device_seed": seed, "gid": gid,
            "device_now_ms": now_ms, "android_id": dev.android_id, "did": did,
            "model_preset": dev.model_preset, "device_model": dev.model,
            "device_brand": dev.brand, "device_manufacturer": dev.manufacturer,
            "device_label": dev.display_label, "device_short_label": dev.short_label,
            "android_release": str(dev.params["release"]), "android_sdk": int(dev.params["sdk"]),
            "android_version_override": resolved_os or "",
            "soc_model": str(dev.params["soc_model"]),
            "gpu_renderer": str(dev.params["renderer"]),
            "resolution": "%d×%d" % (int(dev.params["width"]), int(dev.params["height"])),
            "ram_gb": VD._round_memory_gb(int(dev.params["mem_total"])),
            "storage_gb": VD._round_storage_gb(int(dev.params["storage_total"])),
            "refresh_rate": int(round(float(dev.params.get("refresh_rate") or 90.0))),
            "uis": dev.uis,
            "territory_hmac": territory,
            "fingerprint_mode": dev.fingerprint_mode,
            "launch_id": launch_id,
        }
        if build_code:
            guest_session["build"] = eff_build
        if cpu_abi:
            guest_session["cpu_abi"] = eff_abi
        if territory:
            # Alias compatible with the CLI's main-mode bootstrap inputs.
            # K64 is bound to this virtual device's device_id.
            guest_session["main_hmac"] = territory
            guest_session["k64"] = derive_k64(territory, dev.device_id).hex()
        if upload_profile:
            as_base = str(host_plan.get("register") or "https://as.xiaohongshu.com").rstrip("/")
            post_env = dict(env_profile)
            if cold_ctry_source and env_profile.get("is_overseas"):
                post_env["data_ctry"] = "AE"
                post_env["holder_ctry"] = "US"
                post_env["active_ctry"] = ""
            guest_sid_raw = str(data.get("session") or "")
            guest_sid_prefixed = (
                guest_sid_raw if not guest_sid_raw or guest_sid_raw.startswith("session.")
                else ("session." + guest_sid_raw)
            )
            # W8 L44: GP 9570903 真机在 user/activate 200 后，用 AE/US + sid + gid
            # 向 as.rnote.com/api/v1/register/android 做二次绑定（identifier_flag=4/device_level=4）。
            if eff_build == "9570903":
                try:
                    signer.meta_mode = "guest"
                    now_r2 = _now_ms()
                    cp_r2 = _common_params(
                        dev, gid, did, now_r2 // 1000,
                        env_profile=post_env, launch_id=launch_id, sid=guest_sid_raw,
                    )
                    ru2, rh2, rb2 = signer.build_register_request(
                        dev=dev, gid=gid, login=True,
                        sid=guest_sid_prefixed, uid="", u=None,
                        url=as_base + "/api/v1/register/android",
                        extra_headers={"xy-common-params": cp_r2, "accept-encoding": "gzip"},
                        include_shield=False, now_ms=now_r2,
                    )
                    rh2.pop("x-mini-s2", None)
                    rh2.pop("shield", None)
                    rh2.pop("xy-platform-info", None)
                    _send(sess, "register_post", "POST", ru2, rb2, rh2, proxies, timeout,
                          report, verbose=verbose, cookie_store=cookie_store)
                except Exception as r2exc:
                    report["register_post_warning"] = f"{type(r2exc).__name__}: {r2exc}"
            try:
                signer.meta_mode = "guest"
                now_p = _now_ms()
                cp_prof = _common_params(
                    dev, gid, did, now_p // 1000,
                    env_profile=post_env, launch_id=launch_id, sid=guest_sid_raw,
                )
                pu, ph, pb = signer.build_profile_request(
                    dev=dev, gid=gid, logged_in=False,
                    sid=guest_sid_prefixed, uid="", rich_e=True,
                    url=as_base + "/api/v1/profile/android",
                    extra_headers={"xy-common-params": cp_prof, "accept-encoding": "gzip"},
                    include_shield=False, now_ms=now_p,
                )
                ph.pop("x-mini-s2", None)
                ph.pop("shield", None)
                ph.pop("xy-platform-info", None)
                rp, ppj = _send(sess, "profile", "POST", pu, pb, ph, proxies, timeout,
                                report, verbose=verbose, cookie_store=cookie_store)
                if rp.status_code == 200 and isinstance(ppj, dict):
                    profile_uploaded = bool(ppj.get("success") is not False)
                    pdata = ppj.get("data") if isinstance(ppj.get("data"), dict) else {}
                    if pdata.get("u"):
                        guest_session["profile_u"] = str(pdata["u"])
                        report["profile_u"] = str(pdata["u"])
            except Exception as pexc:
                report["profile_warning"] = f"{type(pexc).__name__}: {pexc}"
            # W8 L240: GP 9570903 真机在 profile/android 后向 as.rnote.com/api/v1/prb/android 上报探测。
            if eff_build == "9570903":
                try:
                    signer.meta_mode = "guest"
                    now_prb = _now_ms()
                    cp_prb = _common_params(
                        dev, gid, did, now_prb // 1000,
                        env_profile=post_env, launch_id=launch_id, sid=guest_sid_raw,
                    )
                    _prof_u = guest_session.get("profile_u") or None
                    prbu, prbh, prbb = signer.build_prb_request(
                        dev=dev, gid=gid, u=_prof_u,
                        logged_in=bool(_prof_u),
                        sid=guest_sid_prefixed, uid="",
                        url=as_base + "/api/v1/prb/android",
                        extra_headers={"xy-common-params": cp_prb, "accept-encoding": "gzip"},
                        include_shield=False, now_ms=now_prb,
                    )
                    prbh.pop("x-mini-s2", None)
                    prbh.pop("shield", None)
                    prbh.pop("xy-platform-info", None)
                    _send(sess, "prb", "POST", prbu, prbb, prbh, proxies, timeout,
                          report, verbose=verbose, cookie_store=cookie_store)
                except Exception as prbexc:
                    report["prb_warning"] = f"{type(prbexc).__name__}: {prbexc}"
        guest_session["profile_uploaded"] = bool(profile_uploaded)
        report["profile_uploaded"] = bool(profile_uploaded)
        # Persist the exact activation ECDH session keypair & next counter so
        # subsequent password login / API calls reuse the registered (k, s) bound to profile_u.
        guest_session.update(signer.export_session_keys())
        report["tiny_counter_after"] = int(signer.counter)
        if cookie_store is not None:
            try:
                guest_session["cookie_summary"] = cookie_store.summary_view()
                if str(cookie_policy or "").strip().lower() == "persist":
                    pview = cookie_store.persist_view()
                    if pview:
                        guest_session["cookies"] = pview.get("cookies", {})
                        guest_session["cookie_meta"] = pview.get("cookie_meta", {})
            except Exception as cexc:
                report["cookie_warning"] = f"{type(cexc).__name__}: {cexc}"
        report["guest_session_file_fields"] = [k for k, v in guest_session.items() if v]
        report["ok"] = True
        report["finished_at"] = int(time.time())
    except Exception as exc:
        report["ok"] = False
        report["error"] = f"{type(exc).__name__}: {exc}"
        report["finished_at"] = int(time.time())
        guest_session = None
    finally:
        if owned_transport is not None:
            try:
                owned_transport.close()
            except Exception:
                pass
    return report, guest_session


# W9 规格命名别名：``activate_pure_virtual(...)`` 即 ``run_virtual_activate(...)``。
activate_pure_virtual = run_virtual_activate


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", default=None,
                    help="虚拟设备种子；缺省=随机新种子（每次都是全新设备）")
    ap.add_argument("--preset", "--model-preset", dest="model_preset", default=None,
                    choices=["random", "auto"] + sorted(VD.MODEL_PRESETS),
                    help="虚拟设备机型预设（默认 pixel5_android14；传 random 按 CN/海外随机挑主流机型）")
    ap.add_argument("--android-version", "--os", dest="android_version", default=None,
                    help="可选覆盖 Android 系统版本（11 / 12 / 12L / 13 / 14 / 15 或 API 30..35）")
    ap.add_argument("--out", default=None, help="保存完整 JSON 报告")
    ap.add_argument("--session-out", default=None,
                    help="把 activate 下发的 guest session 存为 CLI bootstrap 会话 JSON")
    ap.add_argument("--proxy", default=None, help="可选 socks5h:// 或 http:// 代理")
    ap.add_argument("--env", dest="env_mode", default="auto",
                    choices=["auto", "cn", "overseas"],
                    help="设备环境模式：auto(按区号/代理自动判断) / cn / overseas(GooglePlay)")
    ap.add_argument("--zone", default="", help="可选目标区号（如 1 / 86），供 auto 判断海外参数")
    ap.add_argument("--fingerprint-mode", default="diverse", choices=["diverse"],
                    help="设备指纹模式（固定使用全随机独立指纹 diverse）")
    ap.add_argument("--no-profile-upload", action="store_true",
                    help="activate 后不上传 profile/android（默认上传，保证同源一致）")
    ap.add_argument("--gp-preset", dest="gp_preset", action="store_true", default=False,
                    help="W9: 应用官方 GP 9570903 预设（rnote.com / build=9570903 / arm64-v8a / sg_ae / 无 s2 / 无 Cookie）")
    ap.add_argument("--host-cluster", "--cluster", dest="host_cluster", default="",
                    choices=["", "cn", "intl"],
                    help="W9: 显式覆盖激活域簇（空=沿用旧 xiaohongshu.com / cn / intl=rnote.com）")
    ap.add_argument("--build-code", dest="build_code", default="",
                    help="W9: 覆盖 build 版本码（如 9570903）")
    ap.add_argument("--cpu-abi", dest="cpu_abi", default="",
                    help="W9: 覆盖 cpu_abi（如 arm64-v8a）")
    ap.add_argument("--cold-ctry-source", dest="cold_ctry_source", default="",
                    choices=["", "sg_ae", "cn", "us", "intl"],
                    help="W9: 冷启动国家三元组来源（如 sg_ae 对应真机 SG/AE/\"\" → 落盘 AE/US/\"\"）")
    ap.add_argument("--include-s2", dest="include_s2", default="auto",
                    choices=["auto", "on", "off"],
                    help="W9: 激活阶段是否附带 x-mini-s2（auto/on/off）")
    ap.add_argument("--omit-business-params", dest="omit_business_params",
                    action="store_true", default=False,
                    help="W9: 激活请求省略 xy-business-params / xy-direction")
    ap.add_argument("--cookie-policy", dest="cookie_policy", default="session",
                    choices=["off", "none", "session", "persist"],
                    help="CookieStore 策略（默认 session；none/off 不发送 Cookie 请求头）")
    ap.add_argument("--activate-channel", dest="activate_channel", default="",
                    help="W10: user/activate 表单 channel（默认空串；GP 实验可显式传 GooglePlay）")
    ap.add_argument("--impersonate", dest="impersonate", default="",
                    help="可选 curl_cffi TLS/HTTP2 模拟指纹（如 chrome131_android；--gp-preset 默认启用）")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args(argv)

    gp_preset = bool(getattr(args, "gp_preset", False))
    env_mode = args.env_mode
    host_cluster = args.host_cluster
    build_code = args.build_code
    cpu_abi = args.cpu_abi
    cold_ctry_source = args.cold_ctry_source
    include_s2_raw = args.include_s2
    omit_bp = bool(args.omit_business_params)
    cookie_policy = args.cookie_policy
    impersonate = str(getattr(args, "impersonate", "") or "").strip()
    fp_mode = args.fingerprint_mode
    if gp_preset:
        if env_mode == "auto":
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
        if not impersonate:
            impersonate = "chrome131_android"
        if fp_mode is None:
            fp_mode = "diverse"
    include_s2 = False if include_s2_raw == "off" else (True if include_s2_raw == "on" else None)

    report, guest_session = run_virtual_activate(
        seed=args.seed, model_preset=args.model_preset,
        android_version=args.android_version,
        proxy=args.proxy, timeout=args.timeout, verbose=True,
        env_mode=env_mode, zone=args.zone,
        upload_profile=not args.no_profile_upload,
        fingerprint_mode=fp_mode,
        cookie_policy=cookie_policy,
        host_cluster=host_cluster,
        build_code=build_code,
        cpu_abi=cpu_abi,
        cold_ctry_source=cold_ctry_source,
        include_s2=include_s2,
        omit_business_params=omit_bp,
        activate_channel=str(getattr(args, "activate_channel", "") or ""),
        impersonate=impersonate,
    )
    if report.get("ok") and guest_session:
        if args.session_out:
            os.makedirs(os.path.dirname(os.path.abspath(args.session_out)), exist_ok=True)
            with open(args.session_out, "w", encoding="utf-8") as f:
                json.dump(guest_session, f, ensure_ascii=False, indent=1)
        print(json.dumps({"ok": True, "seed": report["seed"],
                          "model_preset": report.get("model_preset"),
                          "device_label": report.get("device_label"),
                          "device_model": report.get("device_model"),
                          "device_id": report["device_id"],
                          "gid": report.get("gid"), "sid": guest_session["sid"],
                          "userid": guest_session.get("user_id"),
                          "cluster": guest_session.get("cluster"),
                          "build": guest_session.get("build"),
                          "cpu_abi": guest_session.get("cpu_abi"),
                          "gp_preset": gp_preset,
                          "activate_channel": report.get("activate_channel", ""),
                          "fingerprint_mode": report.get("fingerprint_mode"),
                          "profile_uploaded": report.get("profile_uploaded"),
                          "territory_acquired": bool(report.get("territory_str")),
                          "steps": {s["label"]: s["http"] for s in report["steps"]},
                          "session_out": args.session_out}, ensure_ascii=False), flush=True)
        code = 0
    else:
        print(json.dumps({"ok": False, "error": report.get("error"),
                          "steps": {s["label"]: s["http"] for s in report["steps"]}},
                         ensure_ascii=False), flush=True)
        code = 1
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=1)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
