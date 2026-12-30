#!/usr/bin/env python3
"""`xy-common-params` 字段来源清单（yvd.e，classes14.dex）——离线/在线边界.

从 `yvd.e`（`yvd/e.java` 行 36-72 的字段声明 + 行 1060/1172/1284/1396/1508 的 map 绑定）恢复：

    sid        -> IUserService 登录态（服务端签发；格式 session.<digits>）
    id_token   -> IUserService.getIdToken()（服务端登录后签发，存 login_user_id_token_key）
    gid        -> ekc.f.b() -> com.xingin.tiny.internal.k3.b() -> t.b(2065943045, ...)（tiny SDK 虚拟化方法）
    did / fid  -> 本地设备/指纹标识（o1.a.e() / gdd.b.a.d() 等）
    deviceId   -> ContextHolder.sDeviceId（设备本地）

本模块只做字段装配与来源标注：**不生成** SID / id_token / gid，也不伪造它们。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common_params import common_params  # noqa: E402

# 顺序 = yvd.e 字段声明顺序（a..L）
FIELDS: list[tuple[str, str]] = [
    ("platform", "local"), ("deviceId", "local"), ("versionName", "config"), ("channel", "config"),
    ("origin_channel", "config"), ("sid", "server"), ("lang", "local"), ("dlang", "local"),
    ("t", "time"), ("fid", "local"), ("uis", "local"), ("project_id", "config"),
    ("app_id", "config"), ("build", "config"), ("launch_id", "local"), ("teenager", "local"),
    ("identifier_flag", "local"), ("x_trace_page_current", "local"), ("tz", "local"),
    ("unit_sys", "local"), ("cpu_name", "local"), ("device_model", "local"), ("device_level", "local"),
    ("cpu_abi", "local"), ("nqe_score", "local"), ("gid", "tiny_sdk"), ("overseas_channel", "local"),
    ("did", "local"), ("holder_ctry", "local"), ("data_ctry", "local"), ("active_ctry", "local"),
    ("auto_trans", "local"), ("mlanguage", "local"), ("preferred_content_language", "local"),
    ("SUE", "local"), ("id_token", "server"), ("folder_type", "local"),
]
SERVER_ISSUED = {"sid", "id_token"}
SDK_ISSUED = {"gid"}


def assemble(values: dict[str, str], *, require_session: bool = False) -> list[list[str]]:
    """按 yvd.e 字段顺序装配有序 [key, value] 对；缺失字段跳过（APK 侧为动态 provider）。

    require_session=True 时，缺失 sid/id_token/gid 直接抛错（fail closed）——提示必须由
    合法客户端会话/环境提供，而不是本模块能算出来的。
    """
    if require_session:
        missing = [k for k in (SERVER_ISSUED | SDK_ISSUED) if not values.get(k)]
        if missing:
            raise ValueError("server/sdk-issued fields required, not derivable offline: " + ", ".join(sorted(missing)))
    return [[k, str(values[k])] for k, _src in FIELDS if k in values and values[k] is not None]


def selftest() -> int:
    v = {"platform": "android", "versionName": "9.57.0", "build": "9570805", "sid": "session.1", "id_token": "tok", "gid": "g", "lang": "zh Hans"}
    pairs = assemble(v)
    assert [p[0] for p in pairs] == ["platform", "versionName", "sid", "lang", "build", "gid", "id_token"]
    assert common_params(pairs).startswith("platform=android&versionName=9.57.0&sid=session.1&lang=zh+Hans")
    try:
        assemble({"platform": "android"}, require_session=True)
    except ValueError as e:
        assert "sid" in str(e) and "id_token" in str(e) and "gid" in str(e)
    else:
        raise AssertionError("require_session must fail closed")
    print("session fields selftest OK; server-issued:", sorted(SERVER_ISSUED), "sdk-issued:", sorted(SDK_ISSUED))
    return 0


if __name__ == "__main__":
    raise SystemExit(selftest())
