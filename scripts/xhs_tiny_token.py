#!/usr/bin/env python3
"""小红书 9.57.0 `xy-tt`（TinyToken）获取与缓存协议还原.

结论（来自 classes13.dex 的 TinyTokenApi / TinyTokenHelper）：

  * `xy-tt` **不是客户端可计算的签名**，而是服务端下发的 token 字符串；
  * 客户端以 Retrofit 接口获取::

        @o("/api/sc/tt")                       # POST
        Observable<b> getTinyToken(@bre.a TinyTokenApi.a body)

    body 字段（@c 注解）：
        preview_type : int      -> Random().nextInt(100)
        cursor_score : str      -> UUID.randomUUID().toString()
        user_id      : str      -> 当前登录 userId（未登录为 "null"）
        user_action  : str      -> Random().nextInt(100) 的十进制串
        refresh_type : str      -> 调用方传入的刷新类型 i（0 = 普通刷新；1 = 强制刷新）

    响应::

        TinyTokenBean { "ts": { "xy-tt": "<token>", ... } }     # @c("ts") Map<String,String>

    客户端把整个 `ts` map 以 Gson 存到 `tiny_token_sign`，取 `ts["xy-tt"]`，
    过期时间 = 按逗号切分后最后一个非空字段的 long 值，存 `tiny_token_valid_time`（秒）。
    有效期内（valid_time > now_s + refresh_token_time*3600，默认 refresh=8h / force=23h）
    不再请求；首页可在有效期内带缓存 map 的 xy-tt 等头（homeFeedSkipTinySignEnable）。

本脚本还原该协议：请求构造、响应解析、有效期判断、缓存读写，可选真实发起请求
（--request，需要合法登录 Cookie；脚本不签发登录态）。
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import time
import uuid

TINY_TOKEN_PATH = "/api/sc/tt"
DEFAULT_BASE = "https://edith.xiaohongshu.com"
# TinyTokenHelper 默认值（SharedPreferences: refresh_token_time / force_refresh_token_time，单位小时）
DEFAULT_REFRESH_HOURS = 8
DEFAULT_FORCE_REFRESH_HOURS = 23


def build_body(refresh_type: int = 0, user_id: str | None = None,
               preview_type: int | None = None, user_action: int | None = None,
               cursor_score: str | None = None) -> dict:
    """构造 TinyTokenApi.a 请求体，字段顺序与 Kotlin data class 一致。"""
    return {
        "preview_type": random.randint(0, 99) if preview_type is None else int(preview_type),
        "cursor_score": cursor_score if cursor_score is not None else str(uuid.uuid4()),
        "user_id": str(user_id) if user_id is not None else "null",
        "user_action": str(random.randint(0, 99) if user_action is None else int(user_action)),
        "refresh_type": str(refresh_type),
    }


def extract_expire_time(token: str) -> int:
    """TinyTokenHelper.extractExpireTime：按逗号切分，取最后一个非空字段转 long（秒）。"""
    parts = token.split(",")
    last = ""
    for p in reversed(parts):
        if len(p) != 0:
            last = p
            break
    if last == "":
        raise ValueError("xy-tt token has no non-empty comma-separated field")
    return int(last)


def parse_response(payload: dict) -> dict:
    """解析 TinyTokenBean：{"ts": {..., "xy-tt": "..."}}。

    返回 {"ts": dict, "xy-tt": str|None, "expire_time": int|None, "expire_raw": str|None}。
    """
    ts = payload.get("ts") if isinstance(payload, dict) else None
    if not isinstance(ts, dict):
        return {"ts": {}, "xy-tt": None, "expire_time": None, "expire_raw": None}
    token = ts.get("xy-tt")
    if not isinstance(token, str) or token == "":
        return {"ts": ts, "xy-tt": None, "expire_time": None, "expire_raw": None}
    # 原始实现：最后一个非空字段整体 Long.parseLong；若带前缀/后缀会抛 NumberFormatException，
    # 由 getTinyTokenFromNet 的 catch 吞掉（仅打日志），这里同样返回 None 而不是崩溃。
    raw = next((p for p in reversed(token.split(",")) if p), "")
    try:
        exp = extract_expire_time(token)
    except ValueError:
        return {"ts": ts, "xy-tt": token, "expire_time": None, "expire_raw": raw}
    return {"ts": ts, "xy-tt": token, "expire_time": exp, "expire_raw": raw}


def is_fresh(valid_time_s: int | None, refresh_type: int = 0, now: float | None = None,
             refresh_hours: int = DEFAULT_REFRESH_HOURS,
             force_hours: int = DEFAULT_FORCE_REFRESH_HOURS) -> bool:
    """TinyTokenHelper.getTinyTokenFromNet 的缓存判断：
    valid_time > now_s + (force? force_refresh_token_time : refresh_token_time) * 3600。"""
    if not valid_time_s:
        return False
    now_s = time.time() if now is None else now
    hours = force_hours if refresh_type else refresh_hours
    return valid_time_s > now_s + hours * 3600


def fetch_xy_tt(cookie: str, *, base: str = DEFAULT_BASE, refresh_type: int = 0,
                user_id: str | None = None, extra_headers: dict | None = None,
                timeout: float = 15.0) -> dict:
    """真实请求 POST /api/sc/tt 并返回 parse_response 的结果。

    cookie 为合法客户端登录态（web_session 等）；extra_headers 可传 shield / x-s 等，
    由调用方用自己的签名器补齐。本函数只负责 tiny token 协议本身。
    """
    import requests

    body = build_body(refresh_type=refresh_type, user_id=user_id)
    headers = {
        "User-Agent": "okhttp/4.12.0",
        "Content-Type": "application/json; charset=utf-8",
        "Cookie": cookie,
    }
    if extra_headers:
        headers.update(extra_headers)
    r = requests.post(base.rstrip("/") + TINY_TOKEN_PATH, data=json.dumps(body, separators=(",", ":")),
                      headers=headers, timeout=timeout)
    r.raise_for_status()
    return parse_response(r.json())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--request", action="store_true", help="真实发起 POST /api/sc/tt（需 --cookie）")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--user-id", default=None)
    ap.add_argument("--refresh-type", type=int, default=0)
    ap.add_argument("--token", help="仅解析一个已有 xy-tt 字符串并打印过期时间")
    args = ap.parse_args()
    if args.token:
        print(json.dumps({"token": args.token, "expire_time": extract_expire_time(args.token),
                          "now": int(time.time())}, ensure_ascii=False))
        return 0
    if args.request:
        if not args.cookie:
            ap.error("--request 需要 --cookie（合法登录态）")
        res = fetch_xy_tt(args.cookie, refresh_type=args.refresh_type, user_id=args.user_id)
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0
    # selftest
    b = build_body(0, user_id="5f1a2b3c4d5e6f7a8b9c0d1e", preview_type=7, user_action=42, cursor_score="uuid-x")
    assert b == {"preview_type": 7, "cursor_score": "uuid-x", "user_id": "5f1a2b3c4d5e6f7a8b9c0d1e",
                 "user_action": "42", "refresh_type": "0"}
    assert set(build_body(1)) == {"preview_type", "cursor_score", "user_id", "user_action", "refresh_type"}
    tok = "abc123,def,1798000000,"
    assert extract_expire_time(tok) == 1798000000
    assert extract_expire_time("a,b,c,123") == 123
    p = parse_response({"ts": {"xy-tt": tok, "other": "x"}})
    assert p["xy-tt"] == tok and p["expire_time"] == 1798000000 and p["expire_raw"] == "1798000000"
    assert is_fresh(1798000000, now=1797900000) is True
    assert is_fresh(1798000000, now=1797900000, refresh_type=1) is True
    assert is_fresh(1797000000, now=1797900000) is False
    assert is_fresh(0) is False
    print("tiny token protocol selftest OK:", json.dumps(b, ensure_ascii=False), p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
