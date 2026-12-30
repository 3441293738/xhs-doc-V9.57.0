#!/usr/bin/env python3
"""小红书 9.57.0 纯 Python 离线 shield 签名器（不依赖设备 / App / libxyass / Unicorn）.

复现 `libxyass.so` 的 `Native.intercept` 生成的 `shield` 请求头：

    shield = "XY" + base64(payload)

两种模式
--------
* ``main``（已登录账号，162 字节 payload）::

      [0:4]    8d fe 00 07
      [4:54]   50 字节设备/上下文常量（C_4_54）
      [54:70]  source16 XOR key16            # source16 = 两段式 MD5 变体摘要
      [70:72]  4c 57
      [72:92]  v20 XOR key20                 # v20: 每次调用 20 字节随机
      [92:94]  4d 6a
      [94:118] v24 XOR key24                 # v24: 每次调用 24 字节随机
      [118:120] [0xFE, len(SID) ^ 0x52]
      [120:120+n] SID ^ KS[0:n]
      [120+n:122+n] (07 08) ^ KS[n:n+2]
      [122+n:126+n] (epoch_ms & 0xffffffff, LE) ^ KS[n+2:n+6]
      [126+n:140+n] TAIL ^ KS[n+6:n+20]

* ``guest``（游客 / 无账号，90 字节 payload，请求内容不参与）::

      [0:4]    8d fe 00 07
      [4:54]   GUEST_BLOCK
      [54:70]  key16                          # source16 恒为 0
      [70:72]  4f 4b
      [72:76]  (epoch_ms & 0xffffffff) ^ 0x1408179f
      [76:90]  GUEST_TAIL

被签名串（source）::

    source = encodedPath + encodedQuery
           + 按名字升序的 8 个 xy-* header value 拼接
           + body

用法示例::

    python xhs_offline_sign.py --mode guest \\
        --url "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0"

    python xhs_offline_sign.py --mode main --sid 0000000000000000000000 \\
        --url "https://edith.xiaohongshu.com/api/sns/v10/search/notes?keyword=cat&page=1&page_size=20" \\
        --header "xy-common-params:fid=&gid=...&sid=session.0000000000000000000000&..."

输出 JSON：``shield``、``xy-platform-info``、``source_len`` 等。

注意（2026-12-25 修正）：KEY16/KEY20/KEY24/KS 是静态 72 字节 key 的标准 RC4
keystream 切片（xhs_kdf.py），不随 K64 变化。K64 真正进入 payload 的路径是
K64 XOR 0x36/0x5c 后经原生 MD5-like 压缩得到 FCA/D33 两个摘要初始状态，再
source16 = H_D33(H_FCA(source))。传入 k64= 或 main_hmac= 即走该纯算路径；
不传时为兼容旧 CLI 保留 9.57.0 真机捕获的 FCA/D33 固定值。C_4_54/GUEST_* 仍为
9.57.0 的捕获常量。主模式支持任意长度 SID（受 KS 120B 限制，n<=100）。
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import struct
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xhs_compress import source16 as _source16  # noqa: E402
from xhs_kdf import KEY16, KEY20, KEY24, KS, source16_from_k64  # noqa: E402
from shield_source import build_source, make_platform_info  # noqa: E402

# ---------------------------------------------------------------------------
# 捕获常量（Android 9.57.0/9570805）
# ---------------------------------------------------------------------------
# KEY16/KEY20/KEY24/KS now come from xhs_kdf.rc4_keystream() slices.
C_4_54 = bytes.fromhex(
    "55699e8aa6d7a44b959cf9644d02f1895e85fac8c559c6b33ce372808f7cc4a"
    "1a4187f3cdf849d945c26ff1d86e528d34ffe"
)
TAIL_PLAIN = bytes.fromhex("a201000008086eeaffffffffffff")
GUEST_BLOCK = bytes.fromhex(
    "55699a89a6d7a44b959cf9644d02f1895e85fac8c559c6b33ce372808f7cc4a"
    "1a4187f3cdf849d945c26ff1d86e528d34ffe"
)
GUEST_TAIL = bytes.fromhex("de94aafa528e1e0a7ceb63af72ff")
GUEST_TIME_XOR = 0x1408179F

# --- 50 字节设备块 = prefix(13) + (deviceId XOR PAD)(36) + 0xFE ---
# 用两个不同 deviceId 及 main/guest 两种模式交叉验证：
# block[13:49] XOR deviceId 结果一致（PAD），prefix 仅字节 2-3 因 main/guest 而不同。
DEVICE_BLOCK_PAD = bytes.fromhex(
    "31c4bc67b098aaa174f5865e865fb3b84ff78c9d7a460af2b1a9f63944cc2fb4d74bea2e"
)
DEVICE_BLOCK_PREFIX = {
    "main": bytes.fromhex("55699e8aa6d7a44b959cf9644d"),
    "guest": bytes.fromhex("55699a89a6d7a44b959cf9644d"),
}
DEVICE_BLOCK_SUFFIX = b"\xfe"

DEFAULT_SID = "0000000000000000000000"
DEFAULT_DEVICE_ID = "00000000-0000-4000-8000-000000000001"
VERSION_CODE = "9570805"

# 常见接口（路径与 APK 中 Retrofit 声明一致；参数为常用最小集合，按需追加）
PRESETS: dict[str, dict] = {
    "homefeed": {
        "url": "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0",
        "method": "GET", "mode": "guest", "headers": {},
    },
    "homefeed_auth": {
        "url": "https://edith.xiaohongshu.com/api/sns/v6/homefeed?num=18&start=0",
        "method": "GET", "mode": "main", "headers": {},
    },
    "search_notes": {
        "url": "https://so.xiaohongshu.com/api/sns/v10/search/notes?keyword=cat&page=1&page_size=20&sort=general&search_id=2hbn50qk1qxg8z7uukvsw&source=explore_feed",
        "method": "GET", "mode": "main", "headers": {},
    },
    "search_common": {
        "url": "https://edith.xiaohongshu.com/api/search/v11/common?keyword=cat&page=1&page_size=20",
        "method": "GET", "mode": "guest", "headers": {},
    },
    "note_detail": {
        "url": "https://edith.xiaohongshu.com/api/sns/v1/note/imagefeed?note_id=PLACEHOLDER&source=explore",
        "method": "GET", "mode": "main", "headers": {},
    },
    "comment_list": {
        "url": "https://edith.xiaohongshu.com/api/sns/v5/note/comment/list?note_id=PLACEHOLDER&start=&num=20&show_priority_sub_comments=1&source=explore_feed",
        "method": "GET", "mode": "guest", "headers": {},
    },
    "user_info": {
        "url": "https://edith.xiaohongshu.com/api/sns/v3/user/info?user_id=PLACEHOLDER",
        "method": "GET", "mode": "guest", "headers": {},
    },
    "system_config": {
        "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
        "method": "GET", "mode": "guest", "headers": {},
    },
}


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _resolve_k64(k64=None, main_hmac=None, device_id: str = DEFAULT_DEVICE_ID) -> bytes | None:
    """Normalize an explicit K64 (64B bytes/hex) or derive it from main_hmac+deviceId."""
    if k64 is not None:
        kb = bytes.fromhex(k64) if isinstance(k64, str) else bytes(k64)
        if len(kb) != 64:
            raise ValueError(f"K64 must be 64 bytes, got {len(kb)}")
        return kb
    if main_hmac is not None:
        from xhs_k64_chain import derive_k64
        return derive_k64(str(main_hmac), device_id)
    return None


def build_device_block(device_id: str, mode: str = "guest") -> bytes:
    """由 deviceId 构造 50 字节设备块（已用两个 deviceId 与 main/guest 验证）。"""
    raw = device_id.encode("utf-8")
    if len(raw) != 36:
        raise ValueError("deviceId must be 36 bytes for the 50-byte device block")
    if mode not in DEVICE_BLOCK_PREFIX:
        raise ValueError("mode must be 'main' or 'guest'")
    return DEVICE_BLOCK_PREFIX[mode] + _xor(raw, DEVICE_BLOCK_PAD) + DEVICE_BLOCK_SUFFIX


def build_main_payload(source16: bytes, sid: str, v20: bytes, v24: bytes, ms: int,
                       device_id: str = DEFAULT_DEVICE_ID) -> bytes:
    """装配已登录账号 payload（162 字节；长度 = 140 + len(SID)）。"""
    n = len(sid)
    if len(source16) != 16 or len(v20) != 20 or len(v24) != 24:
        raise ValueError("source16=16B, v20=20B, v24=24B required")
    if n > len(KS) - 20:
        raise ValueError("SID too long for captured keystream")
    out = bytearray()
    out += bytes.fromhex("8dfe0007")
    out += build_device_block(device_id, "main")
    out += _xor(source16, KEY16)
    out += bytes.fromhex("4c57")
    out += _xor(v20, KEY20)
    out += bytes.fromhex("4d6a")
    out += _xor(v24, KEY24)
    out += bytes([0xFE, n ^ 0x52])
    out += _xor(sid.encode("utf-8"), KS[:n])
    out += _xor(b"\x07\x08", KS[n:n + 2])
    out += _xor(struct.pack("<I", ms & 0xFFFFFFFF), KS[n + 2:n + 6])
    out += _xor(TAIL_PLAIN, KS[n + 6:n + 20])
    return bytes(out)


def build_guest_payload(ms: int, device_id: str = DEFAULT_DEVICE_ID) -> bytes:
    """装配 90 字节游客/无账号 payload（与请求内容无关）。"""
    return (
        bytes.fromhex("8dfe0007")
        + build_device_block(device_id, "guest")
        + KEY16
        + bytes.fromhex("4f4b")
        + struct.pack("<I", (ms & 0xFFFFFFFF) ^ GUEST_TIME_XOR)
        + GUEST_TAIL
    )


def build_guest_payload_bound(source16_digest: bytes, ms: int,
                              device_id: str = DEFAULT_DEVICE_ID) -> bytes:
    """90B guest payload after the ``xy-ter-str`` handshake (200-retry form).

    Real fresh-start capture (mitm_full_round2 flows 7/9 406 -> 12/14 200):
    once the gateway returns ``xy-ter-str``, the retry keeps the 90B guest
    layout but switches [4:54] to the *main* device-block prefix and sets
    [54:70] = source16(request) XOR KEY16 (instead of raw KEY16 / source16=0).
    ``source16`` is computed under the territory string via K64 ->
    ``xhs_kdf.source16_from_k64``.
    """
    if len(source16_digest) != 16:
        raise ValueError("source16_digest must be 16 bytes")
    return (
        bytes.fromhex("8dfe0007")
        + build_device_block(device_id, "main")
        + _xor(source16_digest, KEY16)
        + bytes.fromhex("4f4b")
        + struct.pack("<I", (ms & 0xFFFFFFFF) ^ GUEST_TIME_XOR)
        + GUEST_TAIL
    )


def sign_guest_territory(url: str, headers: dict[str, str] | None = None, body: str = "",
                         device_id: str = DEFAULT_DEVICE_ID, ms: int | None = None,
                         k64: bytes | str | None = None,
                         main_hmac: str | None = None) -> dict:
    """Request-bound 90B guest shield after the ``xy-ter-str`` handshake.

    Use only after the gateway has issued a territory string for this virtual
    device (``main_hmac`` here is that per-device territory value).  The
    request must otherwise be the retry of a guest request signed the normal
    way; source is the same canonical path/query + 8 xy-* headers + body.
    """
    headers = dict(headers or {})
    if not any(k.lower() == "xy-platform-info" for k in headers):
        headers["xy-platform-info"] = make_platform_info(device_id, VERSION_CODE)
    if ms is None:
        ms = int(time.time() * 1000)
    kb = _resolve_k64(k64, main_hmac, device_id)
    if kb is None:
        raise ValueError("sign_guest_territory requires k64 or main_hmac (xy-ter-str)")
    src = build_source(url, headers, body or "")
    s16 = source16_from_k64(kb, src)
    payload = build_guest_payload_bound(s16, int(ms), device_id)
    return {
        "shield": shield_of(payload),
        "xy-platform-info": headers["xy-platform-info"],
        "mode": "guest_territory",
        "payload_len": len(payload),
        "source_len": len(src),
        "kdf": "k64",
        "time_ms": int(ms),
    }


def shield_of(payload: bytes) -> str:
    return "XY" + base64.b64encode(payload).decode("ascii")


def sign(url: str, headers: dict[str, str] | None = None, body: str = "",
         mode: str = "guest", sid: str = DEFAULT_SID,
         device_id: str = DEFAULT_DEVICE_ID, ms: int | None = None,
         k64: bytes | str | None = None, main_hmac: str | None = None) -> dict:
    """生成 Shield 请求头。

    headers: 将参与签名的 8 个 xy-* 头（同名小写匹配）；缺省的 xy-platform-info
             由本函数自动补上。返回 dict（shield / xy-platform-info 等）。
    """
    headers = dict(headers or {})
    if not any(k.lower() == "xy-platform-info" for k in headers):
        headers["xy-platform-info"] = make_platform_info(device_id, VERSION_CODE)
    if ms is None:
        ms = int(time.time() * 1000)

    if mode == "guest":
        payload = build_guest_payload(ms, device_id)
        kdf_source = "guest_static"
    elif mode == "main":
        src = build_source(url, headers, body)
        kb = _resolve_k64(k64, main_hmac, device_id)
        if kb is not None:
            s16 = source16_from_k64(kb, src)
            kdf_source = "k64"
        else:
            s16 = _source16(src)
            kdf_source = "captured_fca_d33"
        payload = build_main_payload(s16, sid, os.urandom(20), os.urandom(24), ms, device_id)
    else:
        raise ValueError("mode must be 'main' or 'guest'")

    return {
        "shield": shield_of(payload),
        "xy-platform-info": headers["xy-platform-info"],
        "mode": mode,
        "payload_len": len(payload),
        "source_len": len(build_source(url, headers, body)) if mode == "main" else None,
        "kdf": kdf_source,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--preset", choices=sorted(PRESETS), help="使用常见接口预设（可被 --url 覆盖）")
    ap.add_argument("--url")
    ap.add_argument("--method", default=None)
    ap.add_argument("--mode", choices=("guest", "main"), default=None)
    ap.add_argument("--header", action="append", default=[], metavar="NAME:VALUE")
    ap.add_argument("--body", default="")
    ap.add_argument("--sid", default=DEFAULT_SID, help="会话 SID（main 模式，长度任意）")
    ap.add_argument("--device-id", default=DEFAULT_DEVICE_ID)
    ap.add_argument("--time-ms", type=int, default=None, help="强制时间戳（毫秒，复现样本用）")
    ap.add_argument("--k64", default=None, help="显式 64 字节 K64（128 hex）：跨设备纯算 source16")
    ap.add_argument("--main-hmac", default=None, help="真实 main_hmac（base64）；与 deviceId 纯算 K64")
    ap.add_argument("--json", action="store_true", help="只输出 JSON")
    args = ap.parse_args()

    preset = PRESETS.get(args.preset or "", {})
    url = args.url or preset.get("url")
    if not url:
        ap.error("--url 或 --preset 必填")
    mode = args.mode or preset.get("mode", "guest")
    headers = dict(preset.get("headers", {}))
    for item in args.header:
        if ":" not in item:
            ap.error("--header 需要 NAME:VALUE")
        k, v = item.split(":", 1)
        headers[k.strip()] = v

    out = sign(url, headers, args.body, mode, args.sid, args.device_id, args.time_ms,
               k64=args.k64, main_hmac=args.main_hmac)
    out["method"] = (args.method or preset.get("method") or "GET").upper()
    out["url"] = url
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
