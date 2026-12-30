#!/usr/bin/env python3
"""Desktop / Standalone EXE Launcher for XHS 9.57.0 Pure-Protocol Web Console.

Designed both for direct Python execution (`python app-web/launcher.py`) and
for PyInstaller frozen builds (`dist/XHS-Console.exe`):
  * Automatically resolves bundled read-only templates/static/analysis from
    ``sys._MEIPASS`` while persisting writable runtime state (sessions,
    proxies.json, SQLite cache) in ``./dynamic/`` right beside the executable.
  * Automatically picks an available loopback port starting at ``--port``
    (default 8787) so double-clicking never crashes with WinError 10048.
  * Opens the user's default browser once Flask is accepting connections
    (pass ``--no-browser`` to disable).
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path


def _configure_stdio_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _is_port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def _pick_port(host: str, preferred: int, strict: bool = False) -> int:
    if _is_port_free(host, preferred):
        return preferred
    if strict:
        raise OSError(f"端口 {host}:{preferred} 已被占用，请更换 --port 参数后重试。")
    for candidate in range(preferred + 1, preferred + 20):
        if _is_port_free(host, candidate):
            return candidate
    raise OSError(f"端口 {preferred}–{preferred + 19} 均被占用，请使用 --port 指定空闲端口。")


def _open_browser_when_ready(host: str, port: int, timeout: float = 15.0) -> None:
    url = f"http://{host}:{port}/"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.35):
                break
        except OSError:
            time.sleep(0.15)
    try:
        webbrowser.open(url)
    except Exception:
        pass


def _pause_if_frozen() -> None:
    if getattr(sys, "frozen", False) and sys.stdin and sys.stdin.isatty():
        try:
            input("\n按回车键关闭窗口...")
        except EOFError:
            pass


def main(argv: list[str] | None = None) -> int:
    _configure_stdio_utf8()

    ap = argparse.ArgumentParser(description="XHS 9.57.0 Pure-Protocol Web Console Launcher")
    ap.add_argument("--host", default="127.0.0.1", help="监听地址（默认仅本机 127.0.0.1）")
    ap.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787，占用时自动顺延）")
    ap.add_argument("--strict-port", action="store_true", help="端口占用时不自动顺延，直接报错退出")
    ap.add_argument("--no-browser", action="store_true", help="启动后不自动打开浏览器")
    ap.add_argument("--data-dir", default="", help="自定义运行时数据目录（默认 ./dynamic）")
    args = ap.parse_args(argv)

    if args.data_dir:
        os.environ["XHS_DATA_DIR"] = str(Path(args.data_dir).resolve())

    # Ensure source-mode sibling imports work cleanly
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))

    try:
        import server as web_server  # noqa: E402

        web_server.DATA_DIR.mkdir(parents=True, exist_ok=True)
        web_server.SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

        port = _pick_port(args.host, int(args.port), strict=bool(args.strict_port))
        url = f"http://{args.host}:{port}/"

        print("=" * 64, flush=True)
        print("  XHS 9.57.0 Pure-Protocol Web Console", flush=True)
        print("=" * 64, flush=True)
        print(f"  运行模式 : {'Windows 独立 EXE' if web_server.IS_FROZEN else 'Python 源码模式'}", flush=True)
        print(f"  访问地址 : {url}", flush=True)
        if port != args.port:
            print(f"  端口提示 : 默认端口 {args.port} 已被占用，已自动切换至 {port}", flush=True)
        print(f"  数据目录 : {web_server.DATA_DIR}", flush=True)
        print("  退出方式 : 在本窗口按 Ctrl+C 即可停止服务", flush=True)
        print("=" * 64, flush=True)

        if not args.no_browser:
            threading.Thread(
                target=_open_browser_when_ready,
                args=(args.host, port),
                daemon=True,
            ).start()

        web_server.app.run(host=args.host, port=port, debug=False, threaded=True, use_reloader=False)
        return 0
    except KeyboardInterrupt:
        print("\n[XHS-Console] 服务已停止。", flush=True)
        return 0
    except Exception as exc:
        print(f"\n[XHS-Console] 启动失败: {exc}", file=sys.stderr, flush=True)
        _pause_if_frozen()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
