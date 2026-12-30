#!/usr/bin/env python3
"""Build a standalone Windows EXE for XHS 9.57.0 Pure-Protocol Web Console.

Usage:
    python build_exe.py                  # Build dist/XHS-Console.exe (onefile)
    python build_exe.py --onedir         # Build dist/XHS-Console/ (faster cold start)
    python build_exe.py --smoke-test     # Build AND verify the EXE via live HTTP probes

Privacy guarantee:
    The ``dynamic/`` directory (sessions, proxies.json, console_cache.db) is NEVER
    bundled into the executable. Users get a completely clean runtime directory
    created automatically beside ``XHS-Console.exe`` on first launch.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
APP_WEB_DIR = ROOT_DIR / "app-web"
SCRIPTS_DIR = ROOT_DIR / "scripts"
ANALYSIS_DIR = ROOT_DIR / "analysis"
LAUNCHER_PATH = APP_WEB_DIR / "launcher.py"

APP_NAME = "XHS-Console"

ANALYSIS_DATA_FILES = (
    "api_endpoints.jsonl",
    "api_dto_schemas.jsonl",
    "api_dto_schemas.summary.json",
    "api_map_merged_2026-12-28.json",
    "im_longlink_schema.json",
)

# All pure-Python protocol modules (excludes verify_* test suites)
EXCLUDE_SCRIPT_PREFIXES = ("verify_", "extract_")

EXTRA_HIDDEN_IMPORTS = (
    "flask",
    "werkzeug",
    "werkzeug.serving",
    "jinja2",
    "markupsafe",
    "itsdangerous",
    "click",
    "blinker",
    "requests",
    "urllib3",
    "charset_normalizer",
    "idna",
    "certifi",
    "socks",
    "sockshandler",
    "cryptography",
    "cryptography.x509",
    "cryptography.hazmat.primitives.padding",
    "cryptography.hazmat.primitives.serialization",
    "cryptography.hazmat.primitives.ciphers",
    "cryptography.hazmat.primitives.ciphers.aead",
    "cryptography.hazmat.primitives.asymmetric.x25519",
    "cryptography.hazmat.primitives.asymmetric.ec",
    "cryptography.hazmat.backends.openssl",
    "sqlite3",
    "cache_db",
    "server",
)


def _collect_script_modules() -> list[str]:
    mods: list[str] = []
    for pyf in sorted(SCRIPTS_DIR.glob("*.py")):
        stem = pyf.stem
        if stem.startswith(EXCLUDE_SCRIPT_PREFIXES) or stem == "__init__":
            continue
        mods.append(stem)
    return mods


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _kill_proc_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=3.0)
        except Exception:
            pass


def _smoke_test_exe(exe_path: Path) -> None:
    print(f"\n[smoke-test] Launching {exe_path} in isolated temp data directory...", flush=True)
    port = _pick_free_port()
    with tempfile.TemporaryDirectory(prefix="xhs_exe_smoke_", ignore_cleanup_errors=True) as tmp:
        data_dir = Path(tmp) / "dynamic"
        proc = subprocess.Popen(
            [str(exe_path), "--host", "127.0.0.1", "--port", str(port), "--strict-port", "--no-browser", "--data-dir", str(data_dir)],
            cwd=str(exe_path.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        try:
            base = f"http://127.0.0.1:{port}"
            ready = False
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out = proc.stdout.read() if proc.stdout else ""
                    raise RuntimeError(f"EXE exited prematurely (code={proc.returncode}):\n{out}")
                try:
                    with urllib.request.urlopen(f"{base}/api/overview", timeout=2.0) as resp:
                        if resp.status == 200:
                            ready = True
                            break
                except Exception:
                    time.sleep(0.35)
            if not ready:
                raise RuntimeError("Timed out waiting for XHS-Console.exe to listen")

            checks: list[tuple[str, bool, str]] = []

            # 1. HTML index page
            with urllib.request.urlopen(f"{base}/", timeout=5.0) as r:
                html = r.read().decode("utf-8", "replace")
                checks.append(("GET /", r.status == 200 and "XHS Console" in html and 'data-tab="proxies"' in html, f"len={len(html)}"))

            # 2. Static CSS + JS
            with urllib.request.urlopen(f"{base}/static/app.js", timeout=5.0) as r:
                js = r.read().decode("utf-8", "replace")
                checks.append(("GET /static/app.js", r.status == 200 and "renderProxies" in js, f"len={len(js)}"))

            # 3. Clean isolated overview (ZERO personal sessions leaked)
            with urllib.request.urlopen(f"{base}/api/overview", timeout=5.0) as r:
                ov = json.loads(r.read().decode("utf-8"))
                sess_cnt = len(ov.get("sessions") or [])
                checks.append(("GET /api/overview (clean)", ov.get("ok") is True and sess_cnt == 0, f"sessions={sess_cnt}"))

            # 4. Clean empty proxy pool (ZERO personal proxies leaked)
            with urllib.request.urlopen(f"{base}/api/proxies", timeout=5.0) as r:
                px = json.loads(r.read().decode("utf-8"))
                px_cnt = len(px.get("proxies") or [])
                checks.append(("GET /api/proxies (clean)", px.get("ok") is True and px_cnt == 0, f"proxies={px_cnt}"))

            # 5. Bundled Retrofit catalog (2,598 deduplicated endpoints) + DTO schema summary + IM 25-msg schema
            with urllib.request.urlopen(f"{base}/api/xhs/catalog?q=homefeed&limit=5", timeout=5.0) as r:
                cat = json.loads(r.read().decode("utf-8"))
                checks.append(("GET /api/xhs/catalog", cat.get("ok") is True and int(cat.get("total_catalog") or 0) >= 2000, f"total={cat.get('total_catalog')}"))

            with urllib.request.urlopen(f"{base}/api/xhs/schema/summary", timeout=5.0) as r:
                dto = json.loads(r.read().decode("utf-8"))
                checks.append(("GET /api/xhs/schema/summary", dto.get("ok") is True, f"keys={list(dto.keys())[:5]}"))

            with urllib.request.urlopen(f"{base}/api/im/schema", timeout=5.0) as r:
                ims = json.loads(r.read().decode("utf-8"))
                checks.append(("GET /api/im/schema", ims.get("ok") is True and int(ims.get("message_count") or 0) >= 25, f"messages={ims.get('message_count')}"))

            # 6. PureTinySigner ECDH + x-mini-s1 mode0 + shield dry-run signing inside frozen EXE
            dry_req = urllib.request.Request(
                f"{base}/api/xhs/call",
                data=json.dumps({
                    "method": "GET",
                    "url": "https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
                    "guest_mode": True,
                    "sign_mode": "pure",
                    "dry_run": True,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(dry_req, timeout=10.0) as r:
                dry = json.loads(r.read().decode("utf-8"))
                hdrs = dry.get("request_headers") or {}
                has_mini = all(hdrs.get(k) for k in ("x-mini-mua", "x-mini-s1", "x-mini-sig", "shield"))
                checks.append((
                    "POST /api/xhs/call (pure ECDH dry-run)",
                    dry.get("ok") is True and dry.get("dry_run") is True and has_mini,
                    f"ok={dry.get('ok')} err={dry.get('error') or 'none'} shield_len={len(hdrs.get('shield') or '')}",
                ))

            # 7. Writable dynamic/ created in isolated temp folder
            checks.append(("isolated dynamic/ created", (data_dir / "sessions").is_dir(), str(data_dir)))

            failed = [c for c in checks if not c[1]]
            for name, ok, detail in checks:
                print(f"  [{'PASS' if ok else 'FAIL'}] {name} ({detail})", flush=True)
            if failed:
                raise RuntimeError(f"Smoke test failed: {failed}")
            print("[smoke-test] ALL EXE SMOKE CHECKS PASSED!", flush=True)
        finally:
            _kill_proc_tree(proc)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build standalone Windows EXE for XHS 9.57.0 Web Console")
    ap.add_argument("--onedir", action="store_true", help="Build a folder bundle (dist/XHS-Console/) instead of single-file EXE")
    ap.add_argument("--name", default=APP_NAME, help=f"Executable name (default {APP_NAME})")
    ap.add_argument("--clean", action="store_true", help="Clean previous build/ and dist/ artifacts before building")
    ap.add_argument("--smoke-test", action="store_true", help="Launch built EXE in isolated temp dir and run HTTP verification")
    ap.add_argument("--smoke-only", action="store_true", help="Skip PyInstaller build and smoke-test an existing dist/ executable")
    args = ap.parse_args(argv)

    exe_ext = ".exe" if os.name == "nt" else ""
    exe_path = (
        (ROOT_DIR / "dist" / args.name / f"{args.name}{exe_ext}")
        if args.onedir
        else (ROOT_DIR / "dist" / f"{args.name}{exe_ext}")
    )

    if args.smoke_only:
        if not exe_path.is_file():
            print(f"[build_exe] Executable not found: {exe_path}", file=sys.stderr)
            return 1
        _smoke_test_exe(exe_path)
        return 0

    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("错误：未安装 PyInstaller，请先运行：pip install pyinstaller", file=sys.stderr)
        return 1

    if args.clean:
        for d in (ROOT_DIR / "build", ROOT_DIR / "dist"):
            if d.is_dir():
                shutil.rmtree(d)

    sep = ";" if os.name == "nt" else ":"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--console",
        "--name", args.name,
        "--onefile" if not args.onedir else "--onedir",
        "--paths", str(APP_WEB_DIR),
        "--paths", str(SCRIPTS_DIR),
        "--paths", str(ROOT_DIR),
        "--add-data", f"{APP_WEB_DIR / 'templates'}{sep}app-web/templates",
        "--add-data", f"{APP_WEB_DIR / 'static'}{sep}app-web/static",
        "--exclude-module", "tkinter",
        "--exclude-module", "matplotlib",
        "--exclude-module", "numpy",
        "--exclude-module", "pandas",
        "--exclude-module", "scipy",
        "--exclude-module", "pytest",
        "--exclude-module", "unicorn",
        "--exclude-module", "frida",
    ]

    for fname in ANALYSIS_DATA_FILES:
        fp = ANALYSIS_DIR / fname
        if fp.is_file():
            cmd += ["--add-data", f"{fp}{sep}analysis"]
        else:
            print(f"[warn] optional analysis file missing: {fp}", flush=True)

    hidden = list(EXTRA_HIDDEN_IMPORTS) + _collect_script_modules()
    seen: set[str] = set()
    for mod in hidden:
        if mod not in seen:
            seen.add(mod)
            cmd += ["--hidden-import", mod]

    cmd += [
        "--distpath", str(ROOT_DIR / "dist"),
        "--workpath", str(ROOT_DIR / "build" / "pyinstaller"),
        "--specpath", str(ROOT_DIR / "build"),
        str(LAUNCHER_PATH),
    ]

    print(f"[build_exe] Building {args.name} ({'onedir' if args.onedir else 'onefile'})...", flush=True)
    print(f"[build_exe] Bundling {len(_collect_script_modules())} core pure-Python modules + templates/static + analysis catalogs", flush=True)
    t0 = time.perf_counter()
    res = subprocess.run(cmd, cwd=str(ROOT_DIR))
    if res.returncode != 0:
        return res.returncode

    exe_ext = ".exe" if os.name == "nt" else ""
    exe_path = (
        (ROOT_DIR / "dist" / args.name / f"{args.name}{exe_ext}")
        if args.onedir
        else (ROOT_DIR / "dist" / f"{args.name}{exe_ext}")
    )
    if not exe_path.is_file():
        print(f"[build_exe] Build finished but executable not found at {exe_path}", file=sys.stderr)
        return 1

    size_mb = exe_path.stat().st_size / (1024 * 1024)
    print(f"[build_exe] SUCCESS in {time.perf_counter() - t0:.1f}s -> {exe_path} ({size_mb:.2f} MB)", flush=True)

    if args.smoke_test:
        _smoke_test_exe(exe_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
