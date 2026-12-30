#!/usr/bin/env python3
"""Pure-Python virtual Android device profile + plaintext generators.

Replaces the old "one hard-coded Pixel 5 JSON" fixtures with a seedable,
internally consistent virtual device.  No Unicorn, no ADB, no device, no
network.  Only the standard library is used.

The generator produces four plaintext schemas that match the real captures in
``dynamic/tools``:

  * ``build_register_plain``       21 keys (anonymous) / 22 keys (+ x145)
  * ``build_profile_plain``        199 keys (guest)   / 200 keys (+ x124)
  * ``build_prb_plain``            9 sensor-probe keys (a,et,g,l,m,p,st,t,tp)
  * ``build_mua_inner_plain``      96 keys (x-mini-mua inner JSON)

Shared device fields (x110, x123, x165, x189, x20, x21, x46, x47, x49, x76,
x77, x85, x86, ...) come from the same ``VirtualDevice`` instance and are
therefore identical across the register / profile / mua builders.

Serialisation convention matches the captured device plaintext exactly:
``json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))``
encoded as UTF-8.

CLI::

    python xhs_virtual_device.py                     # device summary
    python xhs_virtual_device.py --validate          # schema validation
    python xhs_virtual_device.py --preset pixel7_android14 --seed 42 --json
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime
import hashlib
import json
import os
import random
import re
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "dynamic" / "tools"

PKG = "com.xingin.xhs"
APP_VERSION = "9.57.0"
APP_VERSION_CODE = 9570805
APP_VERSION_CODE_GP = 9570903
GP_APK_CERT_MD5 = "8D4F943FB3E3B98FB28A8892F50D3D34"
GP_APK_CERT_SHA1 = "F7D449BCDD96E14809906BDD0084F46EC9B9B558"
TINY_SDK_VERSION = "2.10.7"
CHANNEL = "YingYongBao"
VERSION_CODE_TEXT = "9570805"


def fingerprint_compat_enabled() -> bool:
    """Compat mode has been removed; always returns False (full unique diverse fingerprints)."""
    return False


def resolve_fingerprint_mode(mode=None, compat: bool | None = None) -> str:
    """Resolve the fingerprint generation mode (always ``"diverse"``; compat mode removed).

    Accepts ``None`` / ``""`` / ``"auto"`` / ``"diverse"`` / ``"new"`` / ``False`` / ``"0"``.
    Rejects removed ``"compat"`` or unknown mode values with ``ValueError``.
    """
    if compat is True:
        raise ValueError("compat fingerprint mode has been removed; only 'diverse' is supported")
    if mode is None:
        return "diverse"
    if isinstance(mode, bool):
        if mode:
            raise ValueError("compat fingerprint mode has been removed; only 'diverse' is supported")
        return "diverse"
    raw = str(mode).strip().lower()
    if raw in ("", "auto", "diverse", "new", "0", "false", "no", "off"):
        return "diverse"
    if raw in ("compat", "legacy", "1", "true", "yes", "on"):
        raise ValueError("compat fingerprint mode has been removed; only 'diverse' is supported")
    raise ValueError("unknown fingerprint_mode %r (only 'diverse' is supported)" % (mode,))


LEGACY_LOAD_FRACTIONS = {
    "0": 71.42857142857143,
    "1": 0.0,
    "2": 0.0,
    "3": 0.0,
    "4": 85.71428571428571,
    "5": 0.0,
}

# Schema key sets observed in the real device captures.
REGISTER_KEYS = [
    "x110", "x123", "x128", "x137", "x165", "x180", "x189", "x20", "x21",
    "x231", "x232", "x236", "x237", "x25", "x46", "x47", "x49", "x76",
    "x77", "x85", "x86",
]

MUA_KEYS = [
    "x0", "x1", "x10", "x11", "x12", "x120", "x13", "x131", "x14", "x146",
    "x15", "x16", "x17", "x18", "x185", "x186", "x187", "x19", "x194", "x2",
    "x20", "x202", "x203", "x206", "x207", "x21", "x22", "x23", "x231",
    "x232", "x234", "x235", "x236", "x237", "x238", "x24", "x242", "x243",
    "x247", "x25", "x258", "x259", "x26", "x260", "x261", "x263", "x264",
    "x267", "x269", "x27", "x272", "x28", "x289", "x29", "x290", "x293",
    "x296", "x3", "x30", "x301", "x302", "x303", "x304", "x305", "x31",
    "x32", "x33", "x34", "x35", "x36", "x37", "x38", "x4", "x40", "x41",
    "x42", "x43", "x44", "x45", "x5", "x6", "x7", "x70", "x72", "x73",
    "x78", "x79", "x8", "x80", "x87", "x9", "x92", "x93", "x97", "x98",
    "x99",
]

# Keys that the x-mini-mua snapshot reports with a different (runtime) value
# than the full profile; everything else present in both must match exactly.
MUA_OVERRIDE_KEYS = {"x185", "x186", "x187", "x98"}

# Real-device x185 constants (both taken verbatim from captured artifacts):
#   * profile plaintext (guest + login captures) -> 16 chars, ends with "cp"
#   * x-mini-mua snapshot (11/11 samples)       -> 15 chars, ends with "p"
X185_PROFILE_CONST = "IiGgSsKkCVvEePcp"
X185_MUA_CONST = "IiGgSsKkCVvEePp"

# Shared device fields that must agree wherever they appear (register /
# profile / mua).
SHARED_DEVICE_KEYS = [
    "x110", "x123", "x165", "x189", "x20", "x21", "x46", "x47", "x49",
    "x76", "x77", "x85", "x86",
]

# Stable device fingerprint keys: must be identical across requests, restarts
# and any ``now_ms`` for the same (seed, preset, env_region, fingerprint_mode).
STABLE_DEVICE_KEYS = (
    "x0", "x1", "x2", "x5", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
    "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
    "x24", "x25", "x26", "x27", "x28", "x29", "x30", "x37", "x40", "x41",
    "x42", "x43", "x45", "x46", "x47", "x48", "x49", "x50", "x51", "x53",
    "x54", "x55", "x56", "x57", "x58", "x59", "x65", "x67", "x70", "x75",
    "x76", "x77", "x81", "x85", "x86", "x89", "x90", "x92", "x93", "x97",
    "x98", "x99", "x100", "x102", "x103", "x104", "x105", "x110", "x112",
    "x113", "x114", "x115", "x118", "x120", "x122", "x123", "x125", "x126",
    "x127", "x128", "x129", "x131", "x135", "x136", "x137", "x138", "x143",
    "x144", "x180", "x185", "x193", "x194", "x198", "x199", "x202", "x203",
    "x205", "x206", "x207", "x208", "x209", "x210", "x213", "x214", "x215",
    "x226", "x227", "x227b", "x228", "x230", "x231", "x232", "x238", "x239",
    "x240", "x241", "x242", "x244", "x248", "x249", "x251", "x256", "x261",
    "x263", "x264", "x265", "x267", "x268", "x269", "x272", "x273", "x274",
    "x276", "x277", "x278", "x279", "x280", "x281", "x283", "x284", "x287",
    "x288", "x290", "x291", "x293", "x294", "x295", "x296", "x301", "x302",
    "x303", "x304", "x305", "x306", "x307", "x308", "x312", "x313", "x314",
    "x316",
)

# Volatile runtime keys: timestamps, battery/load, counters, process stats.
VOLATILE_RUNTIME_KEYS = (
    "x3", "x4", "x6", "x31", "x32", "x33", "x34", "x35", "x36", "x38",
    "x44", "x66", "x71", "x72", "x73", "x78", "x79", "x80", "x82", "x87",
    "x145", "x146", "x165", "x186", "x187", "x189", "x234", "x235", "x236",
    "x237", "x243", "x247", "x258", "x259", "x260", "x266", "x282", "x289",
)

# The 96-key x-mini-mua inner plaintext (MUA_KEYS) partitions cleanly into two
# disjoint layers:
#   * STABLE_MUA_KEYS   (66 keys): hardware/build/identity fields that must be
#     bit-identical for a given (seed, model_preset, env_region, channel,
#     holder_ctry, fingerprint_mode) across repeated loads, reloads with a
#     shifted ``now_ms``, ``uis`` overrides and activate/relogin round-trips.
#   * VOLATILE_MUA_KEYS (30 keys): battery/load/timestamps/counters/process and
#     network runtime statistics that legitimately change per request.
# STABLE_MUA_KEYS + VOLATILE_MUA_KEYS == MUA_KEYS, disjoint, 66 + 30 = 96.
STABLE_MUA_KEYS = tuple(k for k in MUA_KEYS if k in STABLE_DEVICE_KEYS)
VOLATILE_MUA_KEYS = tuple(k for k in MUA_KEYS if k in VOLATILE_RUNTIME_KEYS)
_MUA_KEY_PARTITION_OK = (
    len(STABLE_MUA_KEYS) == 66
    and len(VOLATILE_MUA_KEYS) == 30
    and set(STABLE_MUA_KEYS).isdisjoint(VOLATILE_MUA_KEYS)
    and set(STABLE_MUA_KEYS) | set(VOLATILE_MUA_KEYS) == set(MUA_KEYS)
)
if not _MUA_KEY_PARTITION_OK:  # pragma: no cover - structural guard
    raise AssertionError(
        "MUA key partition drift: stable=%d volatile=%d missing=%s extra=%s" % (
            len(STABLE_MUA_KEYS), len(VOLATILE_MUA_KEYS),
            sorted(set(MUA_KEYS) - set(STABLE_MUA_KEYS) - set(VOLATILE_MUA_KEYS)),
            sorted((set(STABLE_MUA_KEYS) | set(VOLATILE_MUA_KEYS)) - set(MUA_KEYS))),
    )

_PROFILE_GUEST_KEY_COUNT = 199
_MUA_KEY_COUNT = 96

# ---------------------------------------------------------------------------
# Model presets (public Android device constants; no credentials, no private
# data).  A preset is just a bag of build/display/hardware facts; every
# device-specific identifier is generated from the seed.
# ---------------------------------------------------------------------------

DEFAULT_MODEL_PRESET = "pixel5_android14"

_BASE_PRESET = {
    "display_label": "Google Pixel 5",
    "short_label": "Pixel 5",
    "region": "global",
    "brand": "google",
    "manufacturer": "Google",
    "ua_manufacturer": "Google",
    "model": "Pixel 5",
    "device": "redfin",
    "product": "redfin",
    "board": "redfin",
    "hardware": "lito",
    "build_hardware": "redfin",
    "soc_model": "SM7250",
    "soc_manufacturer": "Qualcomm",
    "cpu_name": "Qualcomm Technologies, Inc LITO",
    "cpu_core": "AArch64 Processor rev 14 (aarch64)",
    "cpu_arch": "armv8l",
    "cpu_abi": "armeabi-v7a",
    "cpu_abi2": "armv8l",
    "abi_string": "arm64-v8a,armeabi-v7a,armeabi",
    "supported_abis": ["arm64-v8a", "armeabi-v7a", "armeabi"],
    "supported_64": ["arm64-v8a"],
    "supported_32": ["armeabi-v7a", "armeabi"],
    "build_id": "UP1A.231105.001.B2",
    "incremental": "11260668",
    "build_type": "user",
    "tags": "release-keys",
    "sdk": 34,
    "release": "14",
    "initial_sdk": 30,
    "media_perf_class": 30,
    "security_patch": "2023-11-05",
    "build_date": "2023-11-05",
    "build_time_ms": 1703829142000,
    "kernel_release": "4.19.278-g7b0944645172-ab10812814",
    "kernel_version": "#1 SMP PREEMPT Thu Sep 7 05:43:03 UTC 2023",
    "host": "abfarm-release-rbe-64-2004-0057",
    "bootloader": "r3-0.6-10489834",
    "bootloader_state": "locked",
    "verified_boot_state": "green",
    "radio": "unknown",
    "odm_sku": "GD1YQ",
    "sku": "GD1YQ",
    "fingerprint": "google/redfin/redfin:14/UP1A.231105.001.B2/11260668:user/release-keys",
    "width": 1080,
    "height": 2340,
    "density": 440,
    "sw_dp": 393,
    "w_dp": 393,
    "h_dp": 777,
    "xdpi": 435.4280090332031,
    "ydpi": 433.8389892578125,
    "refresh_rate": 90.0,
    "refresh_rates": [60.000003814697266, 90],
    "cutout_insets": {"g": 66, "n": 66, "s": 136, "w": 66},
    "renderer": "Adreno (TM) 620",
    "gpu_vendor": "Qualcomm",
    "gpu_vendor_id": 20803,
    "gpu_device_id": 100794368,
    "egl": "adreno",
    "gpu_version": "OpenGL ES 3.2 V@0490.0 (GIT@4783c89, I46ff5fc46f, 1606807783) (Date:11/30/20)",
    "glsl": "OpenGL ES GLSL ES 3.20",
    "gpu_mem": 8090812416,
    "cpu_count": 8,
    "mem_total": 7823970304,
    "mem_avail": 3731025920,
    "storage_total": 117153181696,
    "storage_free": 108404633600,
    "charge_counter": 4169000,
    "brightness": 84,
    "adb_enabled": 0,
    "usb_config": "mtp",
    "accessibility": 0,
    "location_mode": 3,
    "brightness_mode": 1,
    "phone_type": 1,
    "battery_status": 3,
    "battery_scale": 100,
    "battery_level": 78,
    "battery_plugged": 0,
    "battery_present": 1,
    "keyboard": "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
    "ringtone": "The_big_adventure.ogg",
    "ril": "Qualcomm RIL 1.0",
    "sensor_vendor": "Google",
    "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"],
    "network": "wifi",
    "dns": "223.6.6.6",
    "ip": "10.10.13.5",
    "gateway": "10.10.13.1",
    "mac": "28:c9:7a:fb:07:89",
    "modem_tag": "g7250-00264-230619-B-10346159",
    "certs": [
        "O=\u884c\u541f\u4fe1\u606f\u79d1\u6280\uff08\u4e0a\u6d77\uff09\u6709\u9650\u516c\u53f8, CN=*.xiaohongshu.com",
        "unknown",
        "CN=*.rnote.com",
    ],
}

MODEL_PRESETS = {
    "huawei_mate60_pro": {
        "display_label": "华为 Mate 60 Pro (ALN-AL00)",
        "short_label": "华为 Mate 60 Pro",
        "region": "cn",
        "brand": "HUAWEI",
        "manufacturer": "HUAWEI",
        "ua_manufacturer": "HUAWEI",
        "model": "ALN-AL00",
        "device": "HWALN",
        "product": "ALN-AL00",
        "board": "ALN",
        "hardware": "kirin9000s",
        "soc_model": "Kirin 9000S",
        "soc_manufacturer": "HiSilicon",
        "cpu_name": "HiSilicon Kirin9000S",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "HUAWEIALN-AL00",
        "incremental": "104.0.0.158C00",
        "sdk": 31,
        "release": "12",
        "initial_sdk": 31,
        "media_perf_class": 31,
        "security_patch": "2024-05-01",
        "build_date": "2024-05-01",
        "build_time_ms": 1715040000000,
        "kernel_release": "5.10.43-android12-9-00012-g8a3e71b4c201",
        "kernel_version": "#1 SMP PREEMPT Mon May 6 14:22:10 CST 2024",
        "host": "cn-central-hcd-2a-3f91",
        "bootloader": "ALN-AL00-4.0.0.158",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "ALN-AL00",
        "sku": "ALN-AL00",
        "fingerprint": "HUAWEI/ALN-AL00/HWALN:12/HUAWEIALN-AL00/104.0.0.158C00:user/release-keys",
        "width": 1260,
        "height": 2720,
        "density": 560,
        "sw_dp": 360,
        "w_dp": 360,
        "h_dp": 738,
        "xdpi": 440.125,
        "ydpi": 440.25,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Maleoon 910",
        "gpu_vendor": "Huawei",
        "gpu_vendor_id": 6565,
        "gpu_device_id": 168430090,
        "cutout_insets": {"g": 0, "n": 132, "s": 132, "w": 0},
        "egl": "maleoon",
        "gpu_version": "OpenGL ES 3.2 v1.r38p0-01eac0.4a9c2e1f8d03b716",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 12,
        "mem_total": 12412456960,
        "mem_avail": 5842108416,
        "storage_total": 512110190592,
        "storage_free": 438920142848,
        "charge_counter": 4850000,
        "brightness": 86,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_huawei/.ImeService",
        "ringtone": "Huawei_Tune_Living.ogg",
        "ril": "Huawei RIL 1.0",
        "sensor_vendor": "HUAWEI",
        "input_device_names": ["Virtual", "fingerprint", "gpio-keys", "hisi_on", "huawei,ts_kit"],
        "dns": "223.5.5.5",
        "ip": "192.168.3.18",
        "gateway": "192.168.3.1",
        "mac": "48:7b:6b:2c:91:04",
        "modem_tag": "balong.v7r65-240501-C00",
    },
    "huawei_p60_pro": {
        "display_label": "华为 P60 Pro (MNA-AL00)",
        "short_label": "华为 P60 Pro",
        "region": "cn",
        "brand": "HUAWEI",
        "manufacturer": "HUAWEI",
        "ua_manufacturer": "HUAWEI",
        "model": "MNA-AL00",
        "device": "HWMNA",
        "product": "MNA-AL00",
        "board": "MNA",
        "hardware": "qcom",
        "soc_model": "SM8475",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8475",
        "cpu_core": "AArch64 Processor rev 14 (aarch64)",
        "build_id": "HUAWEIMNA-AL00",
        "incremental": "103.1.0.165C00",
        "sdk": 31,
        "release": "12",
        "initial_sdk": 31,
        "media_perf_class": 31,
        "security_patch": "2024-03-01",
        "build_date": "2024-03-01",
        "build_time_ms": 1709683200000,
        "kernel_release": "5.10.101-android12-9-00018-g6c1f2e9a",
        "kernel_version": "#1 SMP PREEMPT Wed Mar 6 09:15:00 CST 2024",
        "host": "cn-central-hcd-2a-1c08",
        "bootloader": "MNA-AL00-3.1.0.165",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "MNA-AL00",
        "sku": "MNA-AL00",
        "fingerprint": "HUAWEI/MNA-AL00/HWMNA:12/HUAWEIMNA-AL00/103.1.0.165C00:user/release-keys",
        "width": 1220,
        "height": 2700,
        "density": 480,
        "sw_dp": 407,
        "w_dp": 407,
        "h_dp": 860,
        "xdpi": 444.0,
        "ydpi": 444.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 730",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117506048,
        "cutout_insets": {"g": 0, "n": 118, "s": 118, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0676.0 (GIT@4c9d1e, I6a2f8c31, 1698410212) (Date:10/27/23)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 8262778880,
        "mem_avail": 3918274560,
        "storage_total": 257698037760,
        "storage_free": 209312481280,
        "charge_counter": 4620000,
        "brightness": 78,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_huawei/.ImeService",
        "ringtone": "Huawei_Tune_Living.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "HUAWEI",
        "input_device_names": ["Virtual", "fingerprint", "gpio-keys", "qpnp_pon", "huawei,ts_kit"],
        "dns": "114.114.114.114",
        "ip": "192.168.31.42",
        "gateway": "192.168.31.1",
        "mac": "70:8a:09:4f:11:b3",
        "modem_tag": "mpss.taro-3.1-00412-240220-C00",
    },
    "xiaomi_14_android14": {
        "display_label": "小米 14 (23127PN0CC)",
        "short_label": "小米 14",
        "region": "cn",
        "brand": "Xiaomi",
        "manufacturer": "Xiaomi",
        "ua_manufacturer": "Xiaomi",
        "model": "23127PN0CC",
        "device": "houji",
        "product": "houji",
        "board": "houji",
        "hardware": "qcom",
        "soc_model": "SM8650",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UKQ1.230804.001",
        "incremental": "OS1.0.38.0.UNCCNXM",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-04-01",
        "build_date": "2024-04-01",
        "build_time_ms": 1712620800000,
        "kernel_release": "6.1.25-android14-11-g91c4e28a3f01",
        "kernel_version": "#1 SMP PREEMPT Tue Apr 9 11:30:00 CST 2024",
        "host": "pangu-build-component-system-218944-l82rk",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "23127PN0CC",
        "sku": "23127PN0CC",
        "fingerprint": "Xiaomi/houji/houji:14/UKQ1.230804.001/OS1.0.38.0.UNCCNXM:user/release-keys",
        "width": 1200,
        "height": 2670,
        "density": 480,
        "sw_dp": 400,
        "w_dp": 400,
        "h_dp": 845,
        "xdpi": 460.0,
        "ydpi": 460.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 114, "s": 114, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@8b2c4e9f, Ia1d7e23c, 1709812345) (Date:03/07/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 6214809600,
        "storage_total": 257698037760,
        "storage_free": 218491230208,
        "charge_counter": 4480000,
        "brightness": 72,
        "adb_enabled": 0,
        "keyboard": "com.sohu.inputmethod.sogou.xiaomi/.SogouIME",
        "ringtone": "MiRemix.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Xiaomi",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "xiaomi_touch"],
        "dns": "223.5.5.5",
        "ip": "192.168.1.36",
        "gateway": "192.168.1.1",
        "mac": "64:cc:2e:8a:19:c4",
        "modem_tag": "mpss.pineapple-4.0-00821-240318",
    },
    "redmi_k60_android13": {
        "display_label": "小米 Redmi K60",
        "short_label": "Redmi K60",
        "region": "cn",
        "brand": "Redmi",
        "manufacturer": "Xiaomi",
        "ua_manufacturer": "Xiaomi",
        "model": "Redmi K60",
        "device": "socrates",
        "product": "socrates",
        "board": "socrates",
        "hardware": "qcom",
        "soc_model": "SM8475",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8475",
        "cpu_core": "AArch64 Processor rev 14 (aarch64)",
        "build_id": "TKQ1.221013.002",
        "incremental": "V14.0.6.0.TMNCNXM",
        "build_type": "user",
        "tags": "release-keys",
        "sdk": 33,
        "release": "13",
        "initial_sdk": 33,
        "media_perf_class": 33,
        "security_patch": "2023-11-01",
        "build_date": "2023-11-01",
        "build_time_ms": 1699000000000,
        "kernel_release": "5.10.101-android12-9-g4d2e1a3b-c0000000",
        "kernel_version": "#1 SMP PREEMPT Wed Nov 1 10:00:00 UTC 2023",
        "host": "builder",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "Redmi/socrates/socrates:13/TKQ1.221013.002/V14.0.6.0.TMNCNXM:user/release-keys",
        "width": 1440,
        "height": 3200,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 914,
        "xdpi": 526.0,
        "ydpi": 526.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 730",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117506048,
        "cutout_insets": {"g": 0, "n": 118, "s": 118, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0676.0 (GIT@2a3b1f, I7f3c1f2a, 1690514243) (Date:07/28/23)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 12725469184,
        "mem_avail": 6123456789,
        "storage_total": 274877906944,
        "storage_free": 257698037760,
        "charge_counter": 3987120,
        "brightness": 64,
        "adb_enabled": 0,
        "ril": "Qualcomm RIL 1.0",
        "keyboard": "com.baidu.input_mi/com.baidu.input.ImeService",
        "ringtone": "MiRemix.ogg",
        "sensor_vendor": "Xiaomi",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "xiaomi_touch"],
        "dns": "114.114.114.114",
        "ip": "192.168.1.23",
        "gateway": "192.168.1.1",
        "mac": "9c:99:a0:4d:23:8e",
        "modem_tag": "mpss.holi-3.0-00264-230619-B-10346159",
    },
    "oppo_find_x7_android14": {
        "display_label": "OPPO Find X7 (PHZ110)",
        "short_label": "OPPO Find X7",
        "region": "cn",
        "brand": "OPPO",
        "manufacturer": "OPPO",
        "ua_manufacturer": "OPPO",
        "model": "PHZ110",
        "device": "OP5929L1",
        "product": "PHZ110",
        "board": "k6989v1_64",
        "hardware": "mt6989",
        "soc_model": "MT6989",
        "soc_manufacturer": "Mediatek",
        "cpu_name": "Mediatek MT6989",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UP1A.231005.007",
        "incremental": "U.183e54c-1-2",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-04-05",
        "build_date": "2024-04-05",
        "build_time_ms": 1712880000000,
        "kernel_release": "6.1.25-android14-11-g3d7b9c210e4a",
        "kernel_version": "#1 SMP PREEMPT Fri Apr 12 06:40:00 CST 2024",
        "host": "dg02-pool03-kvm78",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "PHZ110",
        "sku": "PHZ110",
        "fingerprint": "OPPO/PHZ110/OP5929L1:14/UP1A.231005.007/U.183e54c-1-2:user/release-keys",
        "width": 1264,
        "height": 2780,
        "density": 480,
        "sw_dp": 421,
        "w_dp": 421,
        "h_dp": 880,
        "xdpi": 450.0,
        "ydpi": 450.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Immortalis-G720 MC12",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 181402012,
        "cutout_insets": {"g": 0, "n": 116, "s": 116, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r47p0-01eac0.7d1f3a8c9b04e221",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12490129408,
        "mem_avail": 6032195584,
        "storage_total": 257698037760,
        "storage_free": 221983412224,
        "charge_counter": 4910000,
        "brightness": 80,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_oppo/.ImeService",
        "ringtone": "Calm.ogg",
        "ril": "MTK RIL 2.0",
        "sensor_vendor": "OPPO",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "mtk-pmic-keys", "oplus_tp"],
        "dns": "223.6.6.6",
        "ip": "192.168.10.27",
        "gateway": "192.168.10.1",
        "mac": "bc:3d:85:92:10:6a",
        "modem_tag": "moly.nr17.r1.mp2-240402",
    },
    "vivo_x100_android14": {
        "display_label": "vivo X100 (V2309A)",
        "short_label": "vivo X100",
        "region": "cn",
        "brand": "vivo",
        "manufacturer": "vivo",
        "ua_manufacturer": "vivo",
        "model": "V2309A",
        "device": "PD2309",
        "product": "PD2309",
        "board": "k6989v1_64",
        "hardware": "mt6989",
        "soc_model": "MT6989",
        "soc_manufacturer": "Mediatek",
        "cpu_name": "Mediatek MT6989",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UP1A.231005.007",
        "incremental": "compiler01201655",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-04-01",
        "build_date": "2024-04-01",
        "build_time_ms": 1712188800000,
        "kernel_release": "6.1.25-android14-11-g5a8e1c4d9f12",
        "kernel_version": "#1 SMP PREEMPT Thu Apr 4 16:55:00 CST 2024",
        "host": "compiler-20240404-12",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "V2309A",
        "sku": "V2309A",
        "fingerprint": "vivo/PD2309/PD2309:14/UP1A.231005.007/compiler01201655:user/release-keys",
        "width": 1260,
        "height": 2800,
        "density": 480,
        "sw_dp": 420,
        "w_dp": 420,
        "h_dp": 887,
        "xdpi": 452.0,
        "ydpi": 452.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Immortalis-G720 MC12",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 181402012,
        "cutout_insets": {"g": 0, "n": 116, "s": 116, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r47p0-01eac0.3e9c8b12a0f4d118",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12490129408,
        "mem_avail": 5912485888,
        "storage_total": 257698037760,
        "storage_free": 215843921920,
        "charge_counter": 4950000,
        "brightness": 76,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_vivo/.ImeService",
        "ringtone": "Blue_Ocean.ogg",
        "ril": "MTK RIL 2.0",
        "sensor_vendor": "vivo",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "mtk-pmic-keys", "vivo_ts"],
        "dns": "114.114.114.114",
        "ip": "192.168.1.58",
        "gateway": "192.168.1.1",
        "mac": "88:d5:0c:31:74:e2",
        "modem_tag": "moly.nr17.r1.mp2-240328",
    },
    "galaxy_s23_android14": {
        "display_label": "三星 Galaxy S23 Ultra (SM-S918B)",
        "short_label": "三星 S23 Ultra",
        "region": "global",
        "brand": "samsung",
        "manufacturer": "samsung",
        "ua_manufacturer": "samsung",
        "model": "SM-S918B",
        "device": "dm3q",
        "product": "dm3qxxx",
        "board": "dm3q",
        "hardware": "qcom",
        "soc_model": "SM8550-AC",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8550",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UP1A.231005.007",
        "incremental": "S918BXXS3AWFC",
        "initial_sdk": 33,
        "media_perf_class": 33,
        "security_patch": "2023-12-01",
        "build_date": "2023-12-01",
        "build_time_ms": 1701000000000,
        "kernel_release": "5.15.104-android14-11-g2f9d8c1e",
        "kernel_version": "#1 SMP PREEMPT Thu Nov 30 08:00:00 UTC 2023",
        "host": "SRSL12",
        "bootloader": "S918BXXS3AWFC",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "samsung/dm3qxxx/dm3q:14/UP1A.231005.007/S918BXXS3AWFC:user/release-keys",
        "width": 1440,
        "height": 3088,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 881,
        "xdpi": 500.0,
        "ydpi": 500.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 740",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117571584,
        "cutout_insets": {"g": 0, "n": 108, "s": 108, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0718.0 (GIT@1a2b3c4d, I5e6f7a8b, 1700000000) (Date:11/14/23)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 12725469184,
        "mem_avail": 7000000000,
        "storage_total": 274877906944,
        "storage_free": 250000000000,
        "charge_counter": 4100221,
        "brightness": 128,
        "adb_enabled": 0,
        "keyboard": "com.samsung.android.honeyboard/.service.HoneyBoardService",
        "ringtone": "Over_the_Horizon.ogg",
        "ril": "Samsung RIL 2.0",
        "sensor_vendor": "Samsung",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.15",
        "gateway": "192.168.0.1",
        "mac": "a4:5e:60:7c:d2:11",
        "modem_tag": "g5300b-00041-231101-B-11792226",
    },
    "galaxy_s24_android14": {
        "display_label": "三星 Galaxy S24 (SM-S921U)",
        "short_label": "三星 S24",
        "region": "global",
        "brand": "samsung",
        "manufacturer": "samsung",
        "ua_manufacturer": "samsung",
        "model": "SM-S921U",
        "device": "e1q",
        "product": "e1qsqw",
        "board": "pineapple",
        "hardware": "qcom",
        "soc_model": "SM8650-AC",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UP1A.231005.007",
        "incremental": "S921USQS2AXD1",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-05-01",
        "build_date": "2024-05-01",
        "build_time_ms": 1714521600000,
        "kernel_release": "6.1.25-android14-11-g7b4a9d2f",
        "kernel_version": "#1 SMP PREEMPT Wed May 1 07:12:00 UTC 2024",
        "host": "SRSL24",
        "bootloader": "S921USQS2AXD1",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "samsung/e1qsqw/e1q:14/UP1A.231005.007/S921USQS2AXD1:user/release-keys",
        "width": 1080,
        "height": 2340,
        "density": 450,
        "sw_dp": 384,
        "w_dp": 384,
        "h_dp": 796,
        "xdpi": 416.0,
        "ydpi": 416.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 114, "s": 114, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@5c4d3e2f, I8b7a6c5d, 1712000000) (Date:04/01/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 8246337536,
        "mem_avail": 4102348800,
        "storage_total": 257698037760,
        "storage_free": 225485783040,
        "charge_counter": 3920000,
        "brightness": 112,
        "adb_enabled": 0,
        "keyboard": "com.samsung.android.honeyboard/.service.HoneyBoardService",
        "ringtone": "Over_the_Horizon.ogg",
        "ril": "Samsung RIL 2.0",
        "sensor_vendor": "Samsung",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.22",
        "gateway": "192.168.0.1",
        "mac": "38:01:95:b2:4c:19",
        "modem_tag": "mpss.pineapple-4.0-00912-240415",
    },
    "pixel7_android14": {
        "display_label": "Google Pixel 7",
        "short_label": "Pixel 7",
        "region": "global",
        "model": "Pixel 7",
        "device": "panther",
        "product": "panther",
        "board": "panther",
        "hardware": "panther",
        "soc_model": "gs201",
        "soc_manufacturer": "Google",
        "cpu_name": "Google Tensor G2",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP2A.240605.024",
        "incremental": "11792226",
        "initial_sdk": 33,
        "media_perf_class": 33,
        "security_patch": "2024-06-05",
        "build_date": "2024-06-05",
        "build_time_ms": 1717560000000,
        "kernel_release": "5.10.198-android13-4-00008-g9f0e6cf5f3a1-ab11792226",
        "kernel_version": "#1 SMP PREEMPT Tue Jun 4 12:00:00 UTC 2024",
        "host": "abfarm-release-rbe-64-2004-0070",
        "bootloader": "panther-1.4-10130000",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "GQ6AE",
        "sku": "GQ6AE",
        "fingerprint": "google/panther/panther:14/AP2A.240605.024/11792226:user/release-keys",
        "width": 1080,
        "height": 2400,
        "density": 420,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 914,
        "xdpi": 416.0,
        "ydpi": 416.0,
        "refresh_rate": 90.0,
        "refresh_rates": [60.0, 90.0],
        "renderer": "Mali-G710",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 180401001,
        "cutout_insets": {"g": 0, "n": 112, "s": 112, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r44p0-01eac0.2f0d3f3c4a6b7c8d",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 7823970304,
        "mem_avail": 3731025920,
        "storage_total": 257698037760,
        "storage_free": 241591910400,
        "charge_counter": 4402183,
        "brightness": 32,
        "adb_enabled": 0,
        "ril": "Google RIL 3.0",
        "mac": "3c:5a:b4:11:9e:02",
        "modem_tag": "g5300b-00041-240401-B-11792226",
    },
    "pixel5_android14": {},
    "huawei_pura70_pro": {
        "display_label": "华为 Pura 70 Pro (HBN-AL00)",
        "short_label": "华为 Pura 70 Pro",
        "region": "cn",
        "brand": "HUAWEI",
        "manufacturer": "HUAWEI",
        "ua_manufacturer": "HUAWEI",
        "model": "HBN-AL00",
        "device": "HWHBN",
        "product": "HBN-AL00",
        "board": "HBN",
        "hardware": "kirin9010",
        "soc_model": "Kirin 9010",
        "soc_manufacturer": "HiSilicon",
        "cpu_name": "HiSilicon Kirin9010",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "HUAWEIHBN-AL00",
        "incremental": "104.2.0.172C00",
        "sdk": 31,
        "release": "12",
        "initial_sdk": 31,
        "media_perf_class": 31,
        "security_patch": "2024-06-01",
        "build_date": "2024-06-01",
        "build_time_ms": 1717632000000,
        "kernel_release": "5.10.43-android12-9-00024-g4c91f2a7e310",
        "kernel_version": "#1 SMP PREEMPT Thu Jun 6 10:18:00 CST 2024",
        "host": "cn-central-hcd-2a-5b14",
        "bootloader": "HBN-AL00-4.2.0.172",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "HBN-AL00",
        "sku": "HBN-AL00",
        "fingerprint": "HUAWEI/HBN-AL00/HWHBN:12/HUAWEIHBN-AL00/104.2.0.172C00:user/release-keys",
        "width": 1260,
        "height": 2844,
        "density": 560,
        "sw_dp": 360,
        "w_dp": 360,
        "h_dp": 770,
        "xdpi": 460.0,
        "ydpi": 460.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Maleoon 910",
        "gpu_vendor": "Huawei",
        "gpu_vendor_id": 6565,
        "gpu_device_id": 168430092,
        "cutout_insets": {"g": 0, "n": 128, "s": 128, "w": 0},
        "egl": "maleoon",
        "gpu_version": "OpenGL ES 3.2 v1.r40p0-01eac0.7f2b4c1d9e04a623",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 12,
        "mem_total": 12490129408,
        "mem_avail": 6048215040,
        "storage_total": 512110190592,
        "storage_free": 446182047744,
        "charge_counter": 5050000,
        "brightness": 88,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_huawei/.ImeService",
        "ringtone": "Huawei_Tune_Living.ogg",
        "ril": "Huawei RIL 1.0",
        "sensor_vendor": "HUAWEI",
        "input_device_names": ["Virtual", "fingerprint", "gpio-keys", "hisi_on", "huawei,ts_kit"],
        "dns": "223.5.5.5",
        "ip": "192.168.3.29",
        "gateway": "192.168.3.1",
        "mac": "48:7b:6b:5d:3a:81",
        "modem_tag": "balong.v7r68-240602-C00",
    },
    "honor_magic6_pro_android14": {
        "display_label": "荣耀 Magic6 Pro (BVL-AN16)",
        "short_label": "荣耀 Magic6 Pro",
        "region": "cn",
        "brand": "HONOR",
        "manufacturer": "HONOR",
        "ua_manufacturer": "HONOR",
        "model": "BVL-AN16",
        "device": "HNBVL",
        "product": "BVL-AN16",
        "board": "pineapple",
        "hardware": "qcom",
        "soc_model": "SM8650",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "HONORBVL-AN16",
        "incremental": "8.0.0.162C00",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-06-01",
        "build_date": "2024-06-01",
        "build_time_ms": 1717718400000,
        "kernel_release": "6.1.25-android14-11-g6b3d8f120c45",
        "kernel_version": "#1 SMP PREEMPT Fri Jun 7 11:20:00 CST 2024",
        "host": "cn-sz-honor-bld-41",
        "bootloader": "BVL-AN16-8.0.0.162",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "BVL-AN16",
        "sku": "BVL-AN16",
        "fingerprint": "HONOR/BVL-AN16/HNBVL:14/HONORBVL-AN16/8.0.0.162C00:user/release-keys",
        "width": 1280,
        "height": 2800,
        "density": 480,
        "sw_dp": 427,
        "w_dp": 427,
        "h_dp": 886,
        "xdpi": 453.0,
        "ydpi": 453.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 126, "s": 126, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@9a3c5d7e, Ib4f2a81c, 1713421000) (Date:04/18/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16642998272,
        "mem_avail": 8412938240,
        "storage_total": 512110190592,
        "storage_free": 442918207488,
        "charge_counter": 5600000,
        "brightness": 84,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_honor/.ImeService",
        "ringtone": "Honor_Tune.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "HONOR",
        "input_device_names": ["Virtual", "fingerprint", "gpio-keys", "qpnp_pon", "honor,ts_kit"],
        "dns": "223.5.5.5",
        "ip": "192.168.1.48",
        "gateway": "192.168.1.1",
        "mac": "7c:a1:77:2b:83:e1",
        "modem_tag": "mpss.pineapple-4.0-00945-240520",
    },
    "xiaomi_15_android15": {
        "display_label": "小米 15 (24129PN74C)",
        "short_label": "小米 15",
        "region": "cn",
        "brand": "Xiaomi",
        "manufacturer": "Xiaomi",
        "ua_manufacturer": "Xiaomi",
        "model": "24129PN74C",
        "device": "dada",
        "product": "dada",
        "board": "sun",
        "hardware": "qcom",
        "soc_model": "SM8750",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8750",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AQ3A.240912.001",
        "incremental": "OS2.0.105.0.VOCCNXM",
        "sdk": 35,
        "release": "15",
        "initial_sdk": 35,
        "media_perf_class": 35,
        "security_patch": "2025-02-01",
        "build_date": "2025-02-01",
        "build_time_ms": 1738800000000,
        "kernel_release": "6.6.30-android15-8-g7a4c91e0b214",
        "kernel_version": "#1 SMP PREEMPT Thu Feb 6 09:40:00 CST 2025",
        "host": "pangu-build-component-system-542109-k73xp",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "24129PN74C",
        "sku": "24129PN74C",
        "fingerprint": "Xiaomi/dada/dada:15/AQ3A.240912.001/OS2.0.105.0.VOCCNXM:user/release-keys",
        "width": 1200,
        "height": 2670,
        "density": 480,
        "sw_dp": 400,
        "w_dp": 400,
        "h_dp": 845,
        "xdpi": 460.0,
        "ydpi": 460.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 830",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117768192,
        "cutout_insets": {"g": 0, "n": 112, "s": 112, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0819.0 (GIT@4e2f7a1c, Ic9a3d52e, 1736812800) (Date:01/14/25)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 6481203200,
        "storage_total": 512110190592,
        "storage_free": 448712302592,
        "charge_counter": 5400000,
        "brightness": 78,
        "adb_enabled": 0,
        "keyboard": "com.sohu.inputmethod.sogou.xiaomi/.SogouIME",
        "ringtone": "MiRemix.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Xiaomi",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "xiaomi_touch"],
        "dns": "223.5.5.5",
        "ip": "192.168.31.64",
        "gateway": "192.168.31.1",
        "mac": "64:cc:2e:9c:41:a8",
        "modem_tag": "mpss.sun-5.0-00419-250112",
    },
    "xiaomi_13_android13": {
        "display_label": "小米 13 (2211133C)",
        "short_label": "小米 13",
        "region": "cn",
        "brand": "Xiaomi",
        "manufacturer": "Xiaomi",
        "ua_manufacturer": "Xiaomi",
        "model": "2211133C",
        "device": "fuxi",
        "product": "fuxi",
        "board": "kalama",
        "hardware": "qcom",
        "soc_model": "SM8550",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8550",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "TKQ1.220905.001",
        "incremental": "V14.0.32.0.TMCCNXM",
        "sdk": 33,
        "release": "13",
        "initial_sdk": 33,
        "media_perf_class": 33,
        "security_patch": "2023-12-01",
        "build_date": "2023-12-01",
        "build_time_ms": 1701820800000,
        "kernel_release": "5.15.78-android13-8-g1a8c3f20d914",
        "kernel_version": "#1 SMP PREEMPT Wed Dec 6 14:10:00 CST 2023",
        "host": "pangu-build-component-system-104218-m91qk",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "2211133C",
        "sku": "2211133C",
        "fingerprint": "Xiaomi/fuxi/fuxi:13/TKQ1.220905.001/V14.0.32.0.TMCCNXM:user/release-keys",
        "width": 1080,
        "height": 2400,
        "density": 440,
        "sw_dp": 393,
        "w_dp": 393,
        "h_dp": 828,
        "xdpi": 414.0,
        "ydpi": 414.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 740",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117571584,
        "cutout_insets": {"g": 0, "n": 108, "s": 108, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0702.0 (GIT@5c1a8d2e, I9b3f1c7a, 1699123400) (Date:11/04/23)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 5892104192,
        "storage_total": 257698037760,
        "storage_free": 208419237888,
        "charge_counter": 4500000,
        "brightness": 74,
        "adb_enabled": 0,
        "keyboard": "com.sohu.inputmethod.sogou.xiaomi/.SogouIME",
        "ringtone": "MiRemix.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Xiaomi",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "xiaomi_touch"],
        "dns": "223.5.5.5",
        "ip": "192.168.31.52",
        "gateway": "192.168.31.1",
        "mac": "64:cc:2e:73:21:0f",
        "modem_tag": "mpss.kalama-3.2-00718-231115",
    },
    "xiaomi_11_android11": {
        "display_label": "小米 11 (M2011K2C)",
        "short_label": "小米 11",
        "region": "cn",
        "brand": "Xiaomi",
        "manufacturer": "Xiaomi",
        "ua_manufacturer": "Xiaomi",
        "model": "M2011K2C",
        "device": "venus",
        "product": "venus",
        "board": "lahaina",
        "hardware": "qcom",
        "soc_model": "SM8350",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8350",
        "cpu_core": "AArch64 Processor rev 14 (aarch64)",
        "build_id": "RKQ1.200928.002",
        "incremental": "V12.5.20.0.RKBCNXM",
        "sdk": 30,
        "release": "11",
        "initial_sdk": 30,
        "media_perf_class": 30,
        "security_patch": "2022-08-01",
        "build_date": "2022-08-01",
        "build_time_ms": 1659657600000,
        "kernel_release": "5.4.147-qgki-g3b7a10d4e920",
        "kernel_version": "#1 SMP PREEMPT Fri Aug 5 11:12:00 CST 2022",
        "host": "c5-miui-ota-bd121.bj",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "M2011K2C",
        "sku": "M2011K2C",
        "fingerprint": "Xiaomi/venus/venus:11/RKQ1.200928.002/V12.5.20.0.RKBCNXM:user/release-keys",
        "width": 1440,
        "height": 3200,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 870,
        "xdpi": 515.0,
        "ydpi": 515.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 660",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 101056512,
        "cutout_insets": {"g": 0, "n": 118, "s": 118, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0530.0 (GIT@7b1c4e9d, I2a8d3f6b, 1654120000) (Date:06/01/22)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 8262778880,
        "mem_avail": 3741294592,
        "storage_total": 257698037760,
        "storage_free": 196214890496,
        "charge_counter": 4600000,
        "brightness": 70,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_mi/com.baidu.input.ImeService",
        "ringtone": "MiRemix.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Xiaomi",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "xiaomi_touch"],
        "dns": "114.114.114.114",
        "ip": "192.168.31.19",
        "gateway": "192.168.31.1",
        "mac": "9c:99:a0:2c:51:7d",
        "modem_tag": "mpss.lahaina-2.1-00521-220718",
    },
    "redmi_k70_android14": {
        "display_label": "Redmi K70 (23113RKC6C)",
        "short_label": "Redmi K70",
        "region": "cn",
        "brand": "Redmi",
        "manufacturer": "Xiaomi",
        "ua_manufacturer": "Xiaomi",
        "model": "23113RKC6C",
        "device": "vermeer",
        "product": "vermeer",
        "board": "kalama",
        "hardware": "qcom",
        "soc_model": "SM8550",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8550",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UKQ1.230804.001",
        "incremental": "OS1.0.17.0.UNKCNXM",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-05-01",
        "build_date": "2024-05-01",
        "build_time_ms": 1715299200000,
        "kernel_release": "5.15.123-android13-8-g8d2e1c4a9f03",
        "kernel_version": "#1 SMP PREEMPT Thu May 9 16:20:00 CST 2024",
        "host": "pangu-build-component-system-294811-q31zn",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "23113RKC6C",
        "sku": "23113RKC6C",
        "fingerprint": "Redmi/vermeer/vermeer:14/UKQ1.230804.001/OS1.0.17.0.UNKCNXM:user/release-keys",
        "width": 1440,
        "height": 3200,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 872,
        "xdpi": 526.0,
        "ydpi": 526.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 740",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117571584,
        "cutout_insets": {"g": 0, "n": 116, "s": 116, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0744.0 (GIT@4c9a1d7f, I3e2b8c1d, 1711820000) (Date:03/30/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 6084190208,
        "storage_total": 257698037760,
        "storage_free": 219481239552,
        "charge_counter": 5000000,
        "brightness": 75,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_mi/com.baidu.input.ImeService",
        "ringtone": "MiRemix.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Xiaomi",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "xiaomi_touch"],
        "dns": "223.5.5.5",
        "ip": "192.168.1.41",
        "gateway": "192.168.1.1",
        "mac": "9c:99:a0:7e:42:9b",
        "modem_tag": "mpss.kalama-3.5-00891-240422",
    },
    "oppo_find_x8_android15": {
        "display_label": "OPPO Find X8 (PKB110)",
        "short_label": "OPPO Find X8",
        "region": "cn",
        "brand": "OPPO",
        "manufacturer": "OPPO",
        "ua_manufacturer": "OPPO",
        "model": "PKB110",
        "device": "OP5D2BL1",
        "product": "PKB110",
        "board": "k6991v1_64",
        "hardware": "mt6991",
        "soc_model": "MT6991",
        "soc_manufacturer": "Mediatek",
        "cpu_name": "Mediatek MT6991",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP3A.240617.008",
        "incremental": "V.1b4f72a-1-2",
        "sdk": 35,
        "release": "15",
        "initial_sdk": 35,
        "media_perf_class": 35,
        "security_patch": "2025-02-05",
        "build_date": "2025-02-05",
        "build_time_ms": 1739059200000,
        "kernel_release": "6.6.30-android15-8-g2e8c4a19f0b3",
        "kernel_version": "#1 SMP PREEMPT Sun Feb 9 08:25:00 CST 2025",
        "host": "dg02-pool05-kvm42",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "PKB110",
        "sku": "PKB110",
        "fingerprint": "OPPO/PKB110/OP5D2BL1:15/AP3A.240617.008/V.1b4f72a-1-2:user/release-keys",
        "width": 1256,
        "height": 2760,
        "density": 480,
        "sw_dp": 419,
        "w_dp": 419,
        "h_dp": 876,
        "xdpi": 460.0,
        "ydpi": 460.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Immortalis-G925 MC12",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 182450588,
        "cutout_insets": {"g": 0, "n": 114, "s": 114, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r51p0-01eac0.9c2e4a7b1f08d312",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16642998272,
        "mem_avail": 8321499136,
        "storage_total": 512110190592,
        "storage_free": 452189233152,
        "charge_counter": 5630000,
        "brightness": 82,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_oppo/.ImeService",
        "ringtone": "Calm.ogg",
        "ril": "MTK RIL 2.0",
        "sensor_vendor": "OPPO",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "mtk-pmic-keys", "oplus_tp"],
        "dns": "223.6.6.6",
        "ip": "192.168.10.39",
        "gateway": "192.168.10.1",
        "mac": "bc:3d:85:a4:29:1c",
        "modem_tag": "moly.nr17.r2.mp1-250119",
    },
    "vivo_x200_android15": {
        "display_label": "vivo X200 (V2415A)",
        "short_label": "vivo X200",
        "region": "cn",
        "brand": "vivo",
        "manufacturer": "vivo",
        "ua_manufacturer": "vivo",
        "model": "V2415A",
        "device": "PD2415",
        "product": "PD2415",
        "board": "k6991v1_64",
        "hardware": "mt6991",
        "soc_model": "MT6991",
        "soc_manufacturer": "Mediatek",
        "cpu_name": "Mediatek MT6991",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP3A.240905.015.A2",
        "incremental": "compiler01181940",
        "sdk": 35,
        "release": "15",
        "initial_sdk": 35,
        "media_perf_class": 35,
        "security_patch": "2025-02-01",
        "build_date": "2025-02-01",
        "build_time_ms": 1738713600000,
        "kernel_release": "6.6.30-android15-8-g6c1f9b3a4e21",
        "kernel_version": "#1 SMP PREEMPT Wed Feb 5 19:40:00 CST 2025",
        "host": "compiler-20250205-08",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "V2415A",
        "sku": "V2415A",
        "fingerprint": "vivo/PD2415/PD2415:15/AP3A.240905.015.A2/compiler01181940:user/release-keys",
        "width": 1260,
        "height": 2800,
        "density": 480,
        "sw_dp": 420,
        "w_dp": 420,
        "h_dp": 888,
        "xdpi": 460.0,
        "ydpi": 460.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Immortalis-G925 MC12",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 182450588,
        "cutout_insets": {"g": 0, "n": 115, "s": 115, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r51p0-01eac0.5b8d2c1e7a04f920",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16642998272,
        "mem_avail": 8112485888,
        "storage_total": 512110190592,
        "storage_free": 445843921920,
        "charge_counter": 5800000,
        "brightness": 78,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_vivo/.ImeService",
        "ringtone": "Blue_Ocean.ogg",
        "ril": "MTK RIL 2.0",
        "sensor_vendor": "vivo",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "mtk-pmic-keys", "vivo_ts"],
        "dns": "114.114.114.114",
        "ip": "192.168.1.73",
        "gateway": "192.168.1.1",
        "mac": "88:d5:0c:49:21:c7",
        "modem_tag": "moly.nr17.r2.mp1-250115",
    },
    "iqoo_12_android14": {
        "display_label": "iQOO 12 (V2307A)",
        "short_label": "iQOO 12",
        "region": "cn",
        "brand": "iQOO",
        "manufacturer": "vivo",
        "ua_manufacturer": "vivo",
        "model": "V2307A",
        "device": "PD2307",
        "product": "PD2307",
        "board": "pineapple",
        "hardware": "qcom",
        "soc_model": "SM8650",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UP1A.231005.007",
        "incremental": "compiler03211412",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-05-01",
        "build_date": "2024-05-01",
        "build_time_ms": 1715040000000,
        "kernel_release": "6.1.25-android14-11-g4d9e2b18c07a",
        "kernel_version": "#1 SMP PREEMPT Mon May 6 14:12:00 CST 2024",
        "host": "compiler-20240506-19",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "V2307A",
        "sku": "V2307A",
        "fingerprint": "iQOO/PD2307/PD2307:14/UP1A.231005.007/compiler03211412:user/release-keys",
        "width": 1260,
        "height": 2800,
        "density": 480,
        "sw_dp": 420,
        "w_dp": 420,
        "h_dp": 887,
        "xdpi": 452.0,
        "ydpi": 452.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 114, "s": 114, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@7b1c2e4f, Id4a8e31b, 1712100000) (Date:04/02/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16642998272,
        "mem_avail": 8241920000,
        "storage_total": 512110190592,
        "storage_free": 438192046080,
        "charge_counter": 5000000,
        "brightness": 84,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_vivo/.ImeService",
        "ringtone": "Monster_Beat.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "vivo",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "vivo_ts"],
        "dns": "114.114.114.114",
        "ip": "192.168.1.82",
        "gateway": "192.168.1.1",
        "mac": "88:d5:0c:63:18:4a",
        "modem_tag": "mpss.pineapple-4.0-00874-240410",
    },
    "oneplus_12_cn_android14": {
        "display_label": "一加 12 (PJD110)",
        "short_label": "一加 12",
        "region": "cn",
        "brand": "OnePlus",
        "manufacturer": "OnePlus",
        "ua_manufacturer": "OnePlus",
        "model": "PJD110",
        "device": "OP594DL1",
        "product": "PJD110",
        "board": "pineapple",
        "hardware": "qcom",
        "soc_model": "SM8650",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UKQ1.230924.001",
        "incremental": "U.192c4e1-1-2",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-05-05",
        "build_date": "2024-05-05",
        "build_time_ms": 1715385600000,
        "kernel_release": "6.1.25-android14-11-g9a3e5c10b72d",
        "kernel_version": "#1 SMP PREEMPT Fri May 10 10:15:00 CST 2024",
        "host": "dg02-pool02-kvm61",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "PJD110",
        "sku": "PJD110",
        "fingerprint": "OnePlus/PJD110/OP594DL1:14/UKQ1.230924.001/U.192c4e1-1-2:user/release-keys",
        "width": 1440,
        "height": 3168,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 862,
        "xdpi": 510.0,
        "ydpi": 510.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 118, "s": 118, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@6c8a2f1e, I5b2d9a4c, 1712600000) (Date:04/08/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16642998272,
        "mem_avail": 8512901120,
        "storage_total": 512110190592,
        "storage_free": 441827164160,
        "charge_counter": 5400000,
        "brightness": 86,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_oppo/.ImeService",
        "ringtone": "OnePlus_Tune.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "OnePlus",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "oplus_tp"],
        "dns": "223.6.6.6",
        "ip": "192.168.10.44",
        "gateway": "192.168.10.1",
        "mac": "c0:ee:fb:4a:71:22",
        "modem_tag": "mpss.pineapple-4.0-00902-240418",
    },
    "realme_gt5_pro_android14": {
        "display_label": "真我 GT5 Pro (RMX3888)",
        "short_label": "真我 GT5 Pro",
        "region": "cn",
        "brand": "realme",
        "manufacturer": "realme",
        "ua_manufacturer": "realme",
        "model": "RMX3888",
        "device": "RE5C4FL1",
        "product": "RMX3888",
        "board": "pineapple",
        "hardware": "qcom",
        "soc_model": "SM8650",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UKQ1.230924.001",
        "incremental": "U.17a8c2d-1-2",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-04-05",
        "build_date": "2024-04-05",
        "build_time_ms": 1712793600000,
        "kernel_release": "6.1.25-android14-11-g1e4c7a90d82b",
        "kernel_version": "#1 SMP PREEMPT Thu Apr 11 09:30:00 CST 2024",
        "host": "dg02-pool04-kvm33",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "RMX3888",
        "sku": "RMX3888",
        "fingerprint": "realme/RMX3888/RE5C4FL1:14/UKQ1.230924.001/U.17a8c2d-1-2:user/release-keys",
        "width": 1264,
        "height": 2780,
        "density": 480,
        "sw_dp": 421,
        "w_dp": 421,
        "h_dp": 882,
        "xdpi": 450.0,
        "ydpi": 450.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 116, "s": 116, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@3b7d9c2a, I8a1f4c7e, 1711000000) (Date:03/21/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 6120419328,
        "storage_total": 257698037760,
        "storage_free": 216921407488,
        "charge_counter": 5400000,
        "brightness": 80,
        "adb_enabled": 0,
        "keyboard": "com.baidu.input_oppo/.ImeService",
        "ringtone": "Realme_Tune.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "realme",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "oplus_tp"],
        "dns": "223.5.5.5",
        "ip": "192.168.10.51",
        "gateway": "192.168.10.1",
        "mac": "bc:3d:85:77:4e:20",
        "modem_tag": "mpss.pineapple-4.0-00838-240325",
    },
    "pixel9_pro_android15": {
        "display_label": "Google Pixel 9 Pro",
        "short_label": "Pixel 9 Pro",
        "region": "global",
        "model": "Pixel 9 Pro",
        "device": "caiman",
        "product": "caiman",
        "board": "caiman",
        "hardware": "caiman",
        "soc_model": "gs401",
        "soc_manufacturer": "Google",
        "cpu_name": "Google Tensor G4",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP3A.241105.008",
        "incremental": "12485368",
        "sdk": 35,
        "release": "15",
        "initial_sdk": 34,
        "media_perf_class": 35,
        "security_patch": "2025-02-05",
        "build_date": "2025-02-05",
        "build_time_ms": 1738972800000,
        "kernel_release": "6.1.99-android14-11-g5c9a1e30b812-ab12485368",
        "kernel_version": "#1 SMP PREEMPT Wed Feb 5 12:00:00 UTC 2025",
        "host": "abfarm-release-rbe-64-2004-0118",
        "bootloader": "caiman-15.2-12485368",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "GR83Y",
        "sku": "GR83Y",
        "fingerprint": "google/caiman/caiman:15/AP3A.241105.008/12485368:user/release-keys",
        "width": 1280,
        "height": 2856,
        "density": 480,
        "sw_dp": 427,
        "w_dp": 427,
        "h_dp": 906,
        "xdpi": 495.0,
        "ydpi": 495.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Mali-G715",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 181402104,
        "cutout_insets": {"g": 0, "n": 122, "s": 122, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r49p0-01eac0.8a3e1c4b9d02f715",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16384000000,
        "mem_avail": 8419287040,
        "storage_total": 257698037760,
        "storage_free": 231482916864,
        "charge_counter": 4700000,
        "brightness": 78,
        "adb_enabled": 0,
        "ril": "Google RIL 3.0",
        "dns": "8.8.8.8",
        "ip": "192.168.0.34",
        "gateway": "192.168.0.1",
        "mac": "3c:5a:b4:42:8c:17",
        "modem_tag": "g5400c-00062-250115-B-12485368",
    },
    "pixel8_pro_android14": {
        "display_label": "Google Pixel 8 Pro",
        "short_label": "Pixel 8 Pro",
        "region": "global",
        "model": "Pixel 8 Pro",
        "device": "husky",
        "product": "husky",
        "board": "husky",
        "hardware": "husky",
        "soc_model": "gs301",
        "soc_manufacturer": "Google",
        "cpu_name": "Google Tensor G3",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP2A.240805.005",
        "incremental": "12025142",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-08-05",
        "build_date": "2024-08-05",
        "build_time_ms": 1722816000000,
        "kernel_release": "5.15.148-android14-11-g4d8e2c1a9f03-ab12025142",
        "kernel_version": "#1 SMP PREEMPT Mon Aug 5 09:00:00 UTC 2024",
        "host": "abfarm-release-rbe-64-2004-0089",
        "bootloader": "ripcurrent-14.4-12025142",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "GC3VE",
        "sku": "GC3VE",
        "fingerprint": "google/husky/husky:14/AP2A.240805.005/12025142:user/release-keys",
        "width": 1344,
        "height": 2992,
        "density": 480,
        "sw_dp": 448,
        "w_dp": 448,
        "h_dp": 950,
        "xdpi": 489.0,
        "ydpi": 489.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Immortalis-G715s",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 181401990,
        "cutout_insets": {"g": 0, "n": 124, "s": 124, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r47p0-01eac0.4a2c8f1d9e03b610",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 9,
        "mem_total": 12348030976,
        "mem_avail": 6214809600,
        "storage_total": 257698037760,
        "storage_free": 224192045056,
        "charge_counter": 5050000,
        "brightness": 72,
        "adb_enabled": 0,
        "ril": "Google RIL 3.0",
        "dns": "8.8.8.8",
        "ip": "192.168.0.29",
        "gateway": "192.168.0.1",
        "mac": "3c:5a:b4:31:7b:09",
        "modem_tag": "g5300q-00051-240710-B-12025142",
    },
    "pixel6_android13": {
        "display_label": "Google Pixel 6",
        "short_label": "Pixel 6",
        "region": "global",
        "model": "Pixel 6",
        "device": "oriole",
        "product": "oriole",
        "board": "oriole",
        "hardware": "oriole",
        "soc_model": "gs101",
        "soc_manufacturer": "Google",
        "cpu_name": "Google Tensor",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "TQ3A.230901.001",
        "incremental": "10750268",
        "sdk": 33,
        "release": "13",
        "initial_sdk": 31,
        "media_perf_class": 31,
        "security_patch": "2023-09-05",
        "build_date": "2023-09-05",
        "build_time_ms": 1693872000000,
        "kernel_release": "5.10.157-android13-4-00001-g7b2c9a1e4d08-ab10750268",
        "kernel_version": "#1 SMP PREEMPT Tue Sep 5 08:30:00 UTC 2023",
        "host": "abfarm-release-rbe-64-2004-0041",
        "bootloader": "slider-1.2-10750268",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "GB7N6",
        "sku": "GB7N6",
        "fingerprint": "google/oriole/oriole:13/TQ3A.230901.001/10750268:user/release-keys",
        "width": 1080,
        "height": 2400,
        "density": 420,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 868,
        "xdpi": 411.0,
        "ydpi": 411.0,
        "refresh_rate": 90.0,
        "refresh_rates": [60.0, 90.0],
        "renderer": "Mali-G78",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 179400812,
        "cutout_insets": {"g": 0, "n": 112, "s": 112, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r38p1-01eac0.3c9d1a4b7e02f518",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 7823970304,
        "mem_avail": 3918274560,
        "storage_total": 117153181696,
        "storage_free": 96214890496,
        "charge_counter": 4614000,
        "brightness": 66,
        "adb_enabled": 0,
        "ril": "Google RIL 3.0",
        "dns": "8.8.8.8",
        "ip": "192.168.0.19",
        "gateway": "192.168.0.1",
        "mac": "3c:5a:b4:18:6a:44",
        "modem_tag": "g5123b-108294-230801-B-10750268",
    },
    "pixel4a_android11": {
        "display_label": "Google Pixel 4a 5G",
        "short_label": "Pixel 4a 5G",
        "region": "global",
        "model": "Pixel 4a (5G)",
        "device": "bramble",
        "product": "bramble",
        "board": "bramble",
        "hardware": "lito",
        "build_hardware": "bramble",
        "soc_model": "SM7250",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc LITO",
        "cpu_core": "AArch64 Processor rev 14 (aarch64)",
        "build_id": "RQ3A.211001.001",
        "incremental": "7641976",
        "sdk": 30,
        "release": "11",
        "initial_sdk": 30,
        "media_perf_class": 30,
        "security_patch": "2022-05-05",
        "build_date": "2022-05-05",
        "build_time_ms": 1651708800000,
        "kernel_release": "4.19.160-g9e2a4b7c1d03-ab7641976",
        "kernel_version": "#1 SMP PREEMPT Thu May 5 04:15:00 UTC 2022",
        "host": "abfarm-release-rbe-64-2004-0019",
        "bootloader": "b5-0.4-7641976",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "G025E",
        "sku": "G025E",
        "fingerprint": "google/bramble/bramble:11/RQ3A.211001.001/7641976:user/release-keys",
        "width": 1080,
        "height": 2340,
        "density": 440,
        "sw_dp": 393,
        "w_dp": 393,
        "h_dp": 804,
        "xdpi": 413.0,
        "ydpi": 413.0,
        "refresh_rate": 60.0,
        "refresh_rates": [60.0],
        "renderer": "Adreno (TM) 620",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 100794368,
        "cutout_insets": {"g": 64, "n": 64, "s": 132, "w": 64},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0490.0 (GIT@2a1b4c8d, I7f2c9a1b, 1638000000) (Date:11/27/21)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 6039797760,
        "cpu_count": 8,
        "mem_total": 6039797760,
        "mem_avail": 2841927680,
        "storage_total": 117153181696,
        "storage_free": 92412919808,
        "charge_counter": 3885000,
        "brightness": 62,
        "adb_enabled": 0,
        "ril": "Qualcomm RIL 1.0",
        "dns": "8.8.8.8",
        "ip": "192.168.0.14",
        "gateway": "192.168.0.1",
        "mac": "3c:5a:b4:09:4e:21",
        "modem_tag": "g7250-00148-211001-B-7641976",
    },
    "galaxy_s25_ultra_android15": {
        "display_label": "三星 Galaxy S25 Ultra (SM-S938U)",
        "short_label": "三星 S25 Ultra",
        "region": "global",
        "brand": "samsung",
        "manufacturer": "samsung",
        "ua_manufacturer": "samsung",
        "model": "SM-S938U",
        "device": "pa3q",
        "product": "pa3qsqw",
        "board": "sun",
        "hardware": "qcom",
        "soc_model": "SM8750-AC",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8750",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP3A.240905.015.A2",
        "incremental": "S938USQU1AYB3",
        "sdk": 35,
        "release": "15",
        "initial_sdk": 35,
        "media_perf_class": 35,
        "security_patch": "2025-02-01",
        "build_date": "2025-02-01",
        "build_time_ms": 1738800000000,
        "kernel_release": "6.6.30-android15-8-g9c2a4f1b0d73",
        "kernel_version": "#1 SMP PREEMPT Thu Feb 6 07:30:00 UTC 2025",
        "host": "SRSL25",
        "bootloader": "S938USQU1AYB3",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "samsung/pa3qsqw/pa3q:15/AP3A.240905.015.A2/S938USQU1AYB3:user/release-keys",
        "width": 1440,
        "height": 3120,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 848,
        "xdpi": 505.0,
        "ydpi": 505.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 830",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117768192,
        "cutout_insets": {"g": 0, "n": 112, "s": 112, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0819.0 (GIT@8a4b2c1d, I3f7e9a2b, 1737120000) (Date:01/17/25)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12725469184,
        "mem_avail": 6812942336,
        "storage_total": 512110190592,
        "storage_free": 456192045056,
        "charge_counter": 5000000,
        "brightness": 118,
        "adb_enabled": 0,
        "keyboard": "com.samsung.android.honeyboard/.service.HoneyBoardService",
        "ringtone": "Over_the_Horizon.ogg",
        "ril": "Samsung RIL 2.0",
        "sensor_vendor": "Samsung",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.45",
        "gateway": "192.168.0.1",
        "mac": "38:01:95:d7:8a:41",
        "modem_tag": "mpss.sun-5.0-00512-250120",
    },
    "galaxy_s24_ultra_android14": {
        "display_label": "三星 Galaxy S24 Ultra (SM-S928B)",
        "short_label": "三星 S24 Ultra",
        "region": "global",
        "brand": "samsung",
        "manufacturer": "samsung",
        "ua_manufacturer": "samsung",
        "model": "SM-S928B",
        "device": "e3q",
        "product": "e3qxxx",
        "board": "pineapple",
        "hardware": "qcom",
        "soc_model": "SM8650-AC",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8650",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "UP1A.231005.007",
        "incremental": "S928BXXS3AXFE",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-07-01",
        "build_date": "2024-07-01",
        "build_time_ms": 1719792000000,
        "kernel_release": "6.1.25-android14-11-g4c8e2a1f",
        "kernel_version": "#1 SMP PREEMPT Mon Jul 1 08:20:00 UTC 2024",
        "host": "SRSL24",
        "bootloader": "S928BXXS3AXFE",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "samsung/e3qxxx/e3q:14/UP1A.231005.007/S928BXXS3AXFE:user/release-keys",
        "width": 1440,
        "height": 3120,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 848,
        "xdpi": 505.0,
        "ydpi": 505.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 750",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117637120,
        "cutout_insets": {"g": 0, "n": 112, "s": 112, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0762.10 (GIT@9d2a4c7e, I1c4b8e2a, 1716000000) (Date:05/18/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12725469184,
        "mem_avail": 6612942336,
        "storage_total": 512110190592,
        "storage_free": 448192045056,
        "charge_counter": 5000000,
        "brightness": 116,
        "adb_enabled": 0,
        "keyboard": "com.samsung.android.honeyboard/.service.HoneyBoardService",
        "ringtone": "Over_the_Horizon.ogg",
        "ril": "Samsung RIL 2.0",
        "sensor_vendor": "Samsung",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.28",
        "gateway": "192.168.0.1",
        "mac": "38:01:95:c4:72:0e",
        "modem_tag": "mpss.pineapple-4.0-00988-240615",
    },
    "galaxy_a54_android13": {
        "display_label": "三星 Galaxy A54 5G (SM-A546E)",
        "short_label": "三星 A54 5G",
        "region": "global",
        "brand": "samsung",
        "manufacturer": "samsung",
        "ua_manufacturer": "samsung",
        "model": "SM-A546E",
        "device": "a54x",
        "product": "a54xnsxx",
        "board": "s5e8835",
        "hardware": "s5e8835",
        "soc_model": "s5e8835",
        "soc_manufacturer": "Samsung",
        "cpu_name": "Samsung Exynos 1380",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "TP1A.220624.014",
        "incremental": "A546EXXU5AWJ2",
        "sdk": 33,
        "release": "13",
        "initial_sdk": 33,
        "media_perf_class": 33,
        "security_patch": "2023-10-01",
        "build_date": "2023-10-01",
        "build_time_ms": 1696464000000,
        "kernel_release": "5.15.74-android13-5-27392814-abA546EXXU5AWJ2",
        "kernel_version": "#1 SMP PREEMPT Thu Oct 5 06:10:00 UTC 2023",
        "host": "SWDK9114",
        "bootloader": "A546EXXU5AWJ2",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "samsung/a54xnsxx/a54x:13/TP1A.220624.014/A546EXXU5AWJ2:user/release-keys",
        "width": 1080,
        "height": 2340,
        "density": 450,
        "sw_dp": 384,
        "w_dp": 384,
        "h_dp": 790,
        "xdpi": 403.0,
        "ydpi": 403.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Mali-G68",
        "gpu_vendor": "ARM",
        "gpu_vendor_id": 5045,
        "gpu_device_id": 178401204,
        "cutout_insets": {"g": 0, "n": 106, "s": 106, "w": 0},
        "egl": "mali",
        "gpu_version": "OpenGL ES 3.2 v1.r38p1-01eac0.2a8e4c1b7d03f912",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 8246337536,
        "mem_avail": 4120485888,
        "storage_total": 257698037760,
        "storage_free": 212485783040,
        "charge_counter": 5000000,
        "brightness": 104,
        "adb_enabled": 0,
        "keyboard": "com.samsung.android.honeyboard/.service.HoneyBoardService",
        "ringtone": "Over_the_Horizon.ogg",
        "ril": "Samsung RIL 2.0",
        "sensor_vendor": "Samsung",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "s2mpu15-keys", "sec_touchscreen"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.31",
        "gateway": "192.168.0.1",
        "mac": "a4:5e:60:42:9b:17",
        "modem_tag": "s5308-00019-230918",
    },
    "galaxy_s21_android12": {
        "display_label": "三星 Galaxy S21 5G (SM-G991U)",
        "short_label": "三星 S21 5G",
        "region": "global",
        "brand": "samsung",
        "manufacturer": "samsung",
        "ua_manufacturer": "samsung",
        "model": "SM-G991U",
        "device": "o1q",
        "product": "o1qsqw",
        "board": "lahaina",
        "hardware": "qcom",
        "soc_model": "SM8350",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8350",
        "cpu_core": "AArch64 Processor rev 14 (aarch64)",
        "build_id": "SP1A.210812.016",
        "incremental": "G991USQS5CVI8",
        "sdk": 31,
        "release": "12",
        "initial_sdk": 30,
        "media_perf_class": 31,
        "security_patch": "2023-03-01",
        "build_date": "2023-03-01",
        "build_time_ms": 1678060800000,
        "kernel_release": "5.4.147-24921840-abG991USQS5CVI8",
        "kernel_version": "#1 SMP PREEMPT Mon Mar 6 05:20:00 UTC 2023",
        "host": "SWDJ7209",
        "bootloader": "G991USQS5CVI8",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "unknown",
        "sku": "unknown",
        "fingerprint": "samsung/o1qsqw/o1q:12/SP1A.210812.016/G991USQS5CVI8:user/release-keys",
        "width": 1080,
        "height": 2400,
        "density": 420,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 870,
        "xdpi": 421.0,
        "ydpi": 421.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 660",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 101056512,
        "cutout_insets": {"g": 0, "n": 104, "s": 104, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0530.0 (GIT@4c1d8a9e, I3f2a7b4c, 1672000000) (Date:12/25/22)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 8090812416,
        "cpu_count": 8,
        "mem_total": 8246337536,
        "mem_avail": 3912485888,
        "storage_total": 117153181696,
        "storage_free": 94182715392,
        "charge_counter": 4000000,
        "brightness": 98,
        "adb_enabled": 0,
        "keyboard": "com.samsung.android.honeyboard/.service.HoneyBoardService",
        "ringtone": "Over_the_Horizon.ogg",
        "ril": "Samsung RIL 2.0",
        "sensor_vendor": "Samsung",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.18",
        "gateway": "192.168.0.1",
        "mac": "a4:5e:60:19:3d:88",
        "modem_tag": "mpss.lahaina-2.4-00612-230210",
    },
    "oneplus_13_android15": {
        "display_label": "OnePlus 13 (CPH2655)",
        "short_label": "OnePlus 13",
        "region": "global",
        "brand": "OnePlus",
        "manufacturer": "OnePlus",
        "ua_manufacturer": "OnePlus",
        "model": "CPH2655",
        "device": "OP5D0DL1",
        "product": "CPH2655EEA",
        "board": "sun",
        "hardware": "qcom",
        "soc_model": "SM8750",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8750",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "AP3A.240617.008",
        "incremental": "V.1c9e4a2-1-2",
        "sdk": 35,
        "release": "15",
        "initial_sdk": 35,
        "media_perf_class": 35,
        "security_patch": "2025-02-05",
        "build_date": "2025-02-05",
        "build_time_ms": 1739059200000,
        "kernel_release": "6.6.30-android15-8-g3d7a1c90e4b2",
        "kernel_version": "#1 SMP PREEMPT Sun Feb 9 04:15:00 UTC 2025",
        "host": "dg02-pool06-kvm19",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "CPH2655",
        "sku": "CPH2655",
        "fingerprint": "OnePlus/CPH2655EEA/OP5D0DL1:15/AP3A.240617.008/V.1c9e4a2-1-2:user/release-keys",
        "width": 1440,
        "height": 3168,
        "density": 560,
        "sw_dp": 411,
        "w_dp": 411,
        "h_dp": 860,
        "xdpi": 510.0,
        "ydpi": 510.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 830",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117768192,
        "cutout_insets": {"g": 0, "n": 116, "s": 116, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0819.0 (GIT@7c2a9e4b, I4d1f8a3c, 1737400000) (Date:01/20/25)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 16106127360,
        "cpu_count": 8,
        "mem_total": 16642998272,
        "mem_avail": 8612942336,
        "storage_total": 512110190592,
        "storage_free": 454192045056,
        "charge_counter": 6000000,
        "brightness": 88,
        "adb_enabled": 0,
        "keyboard": "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
        "ringtone": "OnePlus_Tune.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "OnePlus",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "oplus_tp"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.52",
        "gateway": "192.168.0.1",
        "mac": "c0:ee:fb:82:1a:64",
        "modem_tag": "mpss.sun-5.0-00528-250122",
    },
    "sony_xperia_1v_android14": {
        "display_label": "Sony Xperia 1 V (XQ-DQ72)",
        "short_label": "Xperia 1 V",
        "region": "global",
        "brand": "Sony",
        "manufacturer": "Sony",
        "ua_manufacturer": "Sony",
        "model": "XQ-DQ72",
        "device": "XQ-DQ72",
        "product": "XQ-DQ72_SEA",
        "board": "kalama",
        "hardware": "qcom",
        "soc_model": "SM8550",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM8550",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "67.1.A.2.256",
        "incremental": "067001A002025600204192817",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 33,
        "media_perf_class": 33,
        "security_patch": "2024-06-01",
        "build_date": "2024-06-01",
        "build_time_ms": 1717545600000,
        "kernel_release": "5.15.123-android13-8-g2a8e4c10d93f",
        "kernel_version": "#1 SMP PREEMPT Wed Jun 5 06:45:00 UTC 2024",
        "host": "BuildHost-Tokyo-07",
        "bootloader": "unknown",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "XQ-DQ72",
        "sku": "XQ-DQ72",
        "fingerprint": "Sony/XQ-DQ72_SEA/XQ-DQ72:14/67.1.A.2.256/067001A002025600204192817:user/release-keys",
        "width": 1096,
        "height": 2560,
        "density": 440,
        "sw_dp": 399,
        "w_dp": 399,
        "h_dp": 886,
        "xdpi": 428.0,
        "ydpi": 428.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 120.0],
        "renderer": "Adreno (TM) 740",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117571584,
        "cutout_insets": {"g": 0, "n": 96, "s": 96, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0744.0 (GIT@5a1c8e2d, I4b9d2a1c, 1714200000) (Date:04/27/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 6312942336,
        "storage_total": 257698037760,
        "storage_free": 222485783040,
        "charge_counter": 5000000,
        "brightness": 84,
        "adb_enabled": 0,
        "keyboard": "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
        "ringtone": "Xperia_Theme.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Sony",
        "input_device_names": ["Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_ts"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.61",
        "gateway": "192.168.0.1",
        "mac": "00:eb:2d:48:91:3c",
        "modem_tag": "mpss.kalama-3.5-00912-240515",
    },
    "moto_edge50_android14": {
        "display_label": "Motorola Edge 50 Pro (XT2403-2)",
        "short_label": "Moto Edge 50 Pro",
        "region": "global",
        "brand": "motorola",
        "manufacturer": "motorola",
        "ua_manufacturer": "motorola",
        "model": "XT2403-2",
        "device": "eqe",
        "product": "eqe_g",
        "board": "crow",
        "hardware": "qcom",
        "soc_model": "SM7550-AB",
        "soc_manufacturer": "Qualcomm",
        "cpu_name": "Qualcomm Technologies, Inc SM7550-AB",
        "cpu_core": "AArch64 Processor rev 0 (aarch64)",
        "build_id": "U2UM34.27-38-1",
        "incremental": "a9c184",
        "sdk": 34,
        "release": "14",
        "initial_sdk": 34,
        "media_perf_class": 34,
        "security_patch": "2024-06-01",
        "build_date": "2024-06-01",
        "build_time_ms": 1717632000000,
        "kernel_release": "6.1.57-android14-11-g7b2e1c4a0d83",
        "kernel_version": "#1 SMP PREEMPT Thu Jun 6 05:30:00 UTC 2024",
        "host": "ilclbld142",
        "bootloader": "MBM-3.0-eqe_g-a9c184",
        "bootloader_state": "locked",
        "verified_boot_state": "green",
        "odm_sku": "XT2403-2",
        "sku": "XT2403-2",
        "fingerprint": "motorola/eqe_g/eqe:14/U2UM34.27-38-1/a9c184:user/release-keys",
        "width": 1220,
        "height": 2712,
        "density": 450,
        "sw_dp": 434,
        "w_dp": 434,
        "h_dp": 918,
        "xdpi": 446.0,
        "ydpi": 446.0,
        "refresh_rate": 120.0,
        "refresh_rates": [60.0, 90.0, 120.0],
        "renderer": "Adreno (TM) 720",
        "gpu_vendor": "Qualcomm",
        "gpu_vendor_id": 20803,
        "gpu_device_id": 117440512,
        "cutout_insets": {"g": 0, "n": 108, "s": 108, "w": 0},
        "egl": "adreno",
        "gpu_version": "OpenGL ES 3.2 V@0744.0 (GIT@2c8e1a4f, I6b3d9e1a, 1713900000) (Date:04/23/24)",
        "glsl": "OpenGL ES GLSL ES 3.20",
        "gpu_mem": 12348030976,
        "cpu_count": 8,
        "mem_total": 12456820736,
        "mem_avail": 6412942336,
        "storage_total": 257698037760,
        "storage_free": 226192045056,
        "charge_counter": 4500000,
        "brightness": 86,
        "adb_enabled": 0,
        "keyboard": "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME",
        "ringtone": "Hello_Moto.ogg",
        "ril": "Qualcomm RIL 1.0",
        "sensor_vendor": "Motorola",
        "input_device_names": ["Virtual", "uinput-goodix", "gpio-keys", "qpnp_pon", "goodix_ts"],
        "dns": "8.8.8.8",
        "ip": "192.168.0.67",
        "gateway": "192.168.0.1",
        "mac": "e0:75:7d:5a:31:90",
        "modem_tag": "mpss.crow-3.1-00412-240510",
    },
}

CN_RANDOM_PRESETS = (
    "huawei_mate60_pro",
    "huawei_p60_pro",
    "huawei_pura70_pro",
    "honor_magic6_pro_android14",
    "xiaomi_15_android15",
    "xiaomi_14_android14",
    "xiaomi_13_android13",
    "redmi_k70_android14",
    "redmi_k60_android13",
    "oppo_find_x8_android15",
    "oppo_find_x7_android14",
    "vivo_x200_android15",
    "vivo_x100_android14",
    "iqoo_12_android14",
    "oneplus_12_cn_android14",
    "realme_gt5_pro_android14",
    "galaxy_s23_android14",
)
OVERSEAS_RANDOM_PRESETS = (
    "pixel9_pro_android15",
    "pixel8_pro_android14",
    "pixel7_android14",
    "pixel6_android13",
    "pixel5_android14",
    "galaxy_s25_ultra_android15",
    "galaxy_s24_ultra_android14",
    "galaxy_s24_android14",
    "galaxy_s23_android14",
    "galaxy_a54_android13",
    "galaxy_s21_android12",
    "oneplus_13_android15",
    "sony_xperia_1v_android14",
    "moto_edge50_android14",
)

# Public Android OS profiles (Android 11 / API 30 .. Android 15 / API 35).
# Used when a caller explicitly overrides ``android_version`` on any device preset.
ANDROID_OS_PROFILES = {
    "15": {
        "id": "15",
        "label": "Android 15 (API 35)",
        "release": "15",
        "sdk": 35,
        "codename": "VanillaIceCream",
        "build_id_google": "AP3A.241105.008",
        "build_id_aosp": "AP3A.240905.015.A2",
        "security_patch": "2025-02-05",
        "build_date": "2025-02-05",
        "build_time_ms": 1738972800000,
        "kernel_base": "6.6.30-android15-8",
        "media_perf_class": 35,
    },
    "14": {
        "id": "14",
        "label": "Android 14 (API 34)",
        "release": "14",
        "sdk": 34,
        "codename": "UpsideDownCake",
        "build_id_google": "AP2A.240805.005",
        "build_id_aosp": "UP1A.231005.007",
        "security_patch": "2024-08-05",
        "build_date": "2024-08-05",
        "build_time_ms": 1722902400000,
        "kernel_base": "6.1.57-android14-11",
        "media_perf_class": 34,
    },
    "13": {
        "id": "13",
        "label": "Android 13 (API 33)",
        "release": "13",
        "sdk": 33,
        "codename": "Tiramisu",
        "build_id_google": "TQ3A.230901.001",
        "build_id_aosp": "TP1A.220624.014",
        "security_patch": "2023-12-01",
        "build_date": "2023-12-01",
        "build_time_ms": 1701820800000,
        "kernel_base": "5.15.104-android13-8",
        "media_perf_class": 33,
    },
    "12L": {
        "id": "12L",
        "label": "Android 12L (API 32)",
        "release": "12",
        "sdk": 32,
        "codename": "Sv2",
        "build_id_google": "SP2A.220505.008",
        "build_id_aosp": "SP2A.220505.008",
        "security_patch": "2023-06-05",
        "build_date": "2023-06-05",
        "build_time_ms": 1686009600000,
        "kernel_base": "5.10.157-android12-9",
        "media_perf_class": 32,
    },
    "12": {
        "id": "12",
        "label": "Android 12 (API 31)",
        "release": "12",
        "sdk": 31,
        "codename": "S",
        "build_id_google": "SQ3A.220705.004",
        "build_id_aosp": "SP1A.210812.016",
        "security_patch": "2023-06-01",
        "build_date": "2023-06-01",
        "build_time_ms": 1685664000000,
        "kernel_base": "5.10.101-android12-9",
        "media_perf_class": 31,
    },
    "11": {
        "id": "11",
        "label": "Android 11 (API 30)",
        "release": "11",
        "sdk": 30,
        "codename": "R",
        "build_id_google": "RQ3A.211001.001",
        "build_id_aosp": "RKQ1.200928.002",
        "security_patch": "2022-08-01",
        "build_date": "2022-08-01",
        "build_time_ms": 1659657600000,
        "kernel_base": "5.4.147-android11-2",
        "media_perf_class": 30,
    },
}

_ANDROID_VERSION_ALIASES = {
    "15": "15", "android15": "15", "android 15": "15", "api35": "15", "sdk35": "15", "35": "15",
    "14": "14", "android14": "14", "android 14": "14", "api34": "14", "sdk34": "14", "34": "14",
    "13": "13", "android13": "13", "android 13": "13", "api33": "13", "sdk33": "13", "33": "13",
    "12l": "12L", "12.1": "12L", "android12l": "12L", "api32": "12L", "sdk32": "12L", "32": "12L",
    "12": "12", "android12": "12", "android 12": "12", "api31": "12", "sdk31": "12", "31": "12",
    "11": "11", "android11": "11", "android 11": "11", "api30": "11", "sdk30": "11", "30": "11",
}

_CN_ROUTER_OUIS = (
    "50:d2:f5", "c8:3a:35", "34:ce:00", "48:7b:6b", "88:25:93",
    "e4:d3:32", "d4:ee:07", "9c:9d:7e", "f4:83:cd", "b0:95:8e",
)
_GLOBAL_ROUTER_OUIS = (
    "04:d4:c4", "a0:63:91", "c0:56:27", "e0:46:9a", "18:e8:29",
    "b0:be:76", "2c:f0:5d", "74:da:38", "3c:37:86", "ec:08:6b",
)
_LAN_SUBNETS = (
    "192.168.0", "192.168.1", "192.168.3", "192.168.31",
    "192.168.50", "192.168.100", "10.0.0",
)
_WIFI_FREQS = (2412, 2437, 2462, 5180, 5200, 5220, 5240, 5260, 5745, 5765, 5785, 5805)
_DHCP_LEASES = (3600, 7200, 43200, 86400)
_OVERSEAS_LOCALE_MAP = {
    "US": "en-rUS", "GB": "en-rGB", "UK": "en-rGB", "AU": "en-rAU",
    "CA": "en-rCA", "NZ": "en-rNZ", "SG": "en-rSG", "MY": "en-rMY",
    "JP": "ja-rJP", "KR": "ko-rKR", "DE": "de-rDE", "FR": "fr-rFR",
    "IT": "it-rIT", "ES": "es-rES", "NL": "nl-rNL", "HK": "b+zh+Hant+HK",
    "TW": "b+zh+Hant+TW", "MO": "b+zh+Hant+MO", "AE": "en-rAE",
}
_SDK14_ONLY_APEX = (
    "/apex/com.android.adservices/",
    "/apex/com.android.appsearch/",
    "/apex/com.android.configinfrastructure/",
    "/apex/com.android.devicelock/",
    "/apex/com.android.healthfitness/",
    "/apex/com.android.ondevicepersonalization/",
    "/apex/com.android.permission/javalib/framework-permission-s.jar",
    "/apex/com.android.uwb/",
    "/apex/com.android.virt/",
)
_SDK11_EXTRA_FILTER_APEX = (
    "/apex/com.android.btservices/",
    "/apex/com.android.scheduling/",
    "/apex/com.android.tethering/javalib/framework-connectivity-t.jar",
)
_LEGACY_FRAMEWORK_JARS = (
    "/system/framework/android.hidl.base-V1.0-java.jar",
    "/system/framework/android.hidl.manager-V1.0-java.jar",
    "/system/framework/android.test.base.jar",
    "/system/framework/apache-xml.jar",
    "/system/framework/com.android.location.provider.jar",
    "/system/framework/org.apache.http.legacy.jar",
    "/system/framework/framework-minus-apex.jar",
    "/system/framework/services.jar",
    "/system/framework/telephony-ext.jar",
    "/system/framework/javax.obex.jar",
    "/system/framework/com.android.media.remotedisplay.jar",
    "/system/framework/com.android.mediadrm.signer.jar",
    "/system/framework/android.test.mock.jar",
    "/system/framework/android.test.runner.jar",
)


def resolve_android_version(android_version: str | int | None = None) -> str | None:
    """Resolve an optional Android OS version/API level to canonical key ('11'..'15', '12L') or None."""
    if android_version is None:
        return None
    if isinstance(android_version, bool):
        raise ValueError("invalid android_version %r" % (android_version,))
    raw = str(android_version).strip()
    if not raw or raw.lower() in ("auto", "default", "preset"):
        return None
    key = _ANDROID_VERSION_ALIASES.get(raw.lower().replace("_", "").replace("-", ""))
    if key is None:
        key = _ANDROID_VERSION_ALIASES.get(raw.lower())
    if key is None:
        raise ValueError(
            "unknown android_version %r (supported: 15, 14, 13, 12L, 12, 11 or API 30..35)"
            % (android_version,)
        )
    return key


def list_android_versions() -> list[dict]:
    """Return ordered metadata for supported Android OS versions (newest first)."""
    out = []
    for k in ("15", "14", "13", "12L", "12", "11"):
        p = ANDROID_OS_PROFILES[k]
        out.append({
            "id": p["id"],
            "label": p["label"],
            "release": p["release"],
            "sdk": int(p["sdk"]),
            "codename": p["codename"],
            "security_patch": p["security_patch"],
        })
    return out


def _apply_android_version_override(params: dict, android_version: str | int | None) -> tuple[dict, str | None]:
    """Coherently rewrite Android release/SDK/Build/Fingerprint/Kernel when explicitly overridden."""
    resolved = resolve_android_version(android_version)
    if not resolved:
        return params, None
    prof = ANDROID_OS_PROFILES[resolved]
    target_sdk = int(prof["sdk"])
    target_rel = str(prof["release"])
    if int(params.get("sdk", 34)) == target_sdk and str(params.get("release", "14")) == target_rel:
        return params, resolved
    p = dict(params)
    p["sdk"] = target_sdk
    p["release"] = target_rel
    p["media_perf_class"] = int(prof["media_perf_class"])
    p["initial_sdk"] = min(int(p.get("initial_sdk") or target_sdk), target_sdk)
    brand_low = str(p.get("brand") or "").lower()
    if brand_low == "google":
        p["build_id"] = prof["build_id_google"]
    elif brand_low == "huawei":
        p["build_id"] = "HUAWEI" + str(p["model"])
    elif brand_low == "honor":
        p["build_id"] = "HONOR" + str(p["model"])
    else:
        p["build_id"] = prof["build_id_aosp"]
    p["security_patch"] = prof["security_patch"]
    p["build_date"] = prof["build_date"]
    p["build_time_ms"] = int(prof["build_time_ms"])
    p["fingerprint"] = "%s/%s/%s:%s/%s/%s:%s/%s" % (
        p["brand"], p["product"], p["device"],
        p["release"], p["build_id"], p["incremental"],
        p.get("build_type", "user"), p.get("tags", "release-keys"),
    )
    # Keep kernel release coherent (never advertise a kernel androidN newer than target release)
    kr = str(p.get("kernel_release") or "")
    am = re.search(r"-android(\d+)", kr)
    target_rel_num = int(target_rel)
    if (am and int(am.group(1)) > target_rel_num) or (target_rel_num >= 15 and not am):
        suffix_h = hashlib.sha256((str(p["model"]) + "|" + resolved).encode("utf-8")).hexdigest()[:12]
        p["kernel_release"] = "%s-g%s" % (prof["kernel_base"], suffix_h)
    return p, resolved


def _preset_params(model_preset: str | dict | None = None,
                   android_version: str | int | None = None) -> tuple[str, dict]:
    if isinstance(model_preset, dict):
        params = dict(_BASE_PRESET)
        params.update(model_preset)
        params, _ = _apply_android_version_override(params, android_version)
        return "custom", params
    name = str(model_preset or "").strip() or DEFAULT_MODEL_PRESET
    if name not in MODEL_PRESETS:
        raise ValueError("unknown model_preset %r (available: %s)" % (
            name, ", ".join(sorted(MODEL_PRESETS))))
    params = dict(_BASE_PRESET)
    params.update(MODEL_PRESETS[name])
    params, _ = _apply_android_version_override(params, android_version)
    return name, params


def build_xhs_user_agent(params: dict, build_code: int | str | None = None) -> str:
    """Build the exact Xiaohongshu Android User-Agent matching a device preset."""
    ua_mfr = params.get("ua_manufacturer") or params.get("manufacturer") or "Google"
    try:
        eff_bc = int(str(build_code).strip()) if build_code not in (None, "") else APP_VERSION_CODE
    except (TypeError, ValueError):
        eff_bc = APP_VERSION_CODE
    return (
        "Dalvik/2.1.0 (Linux; U; Android %s; %s Build/%s) "
        "Resolution/%d*%d Version/%s Build/%d Device/(%s;%s) "
        "discover/%s NetType/WiFi"
        % (
            params["release"],
            params["model"],
            params["build_id"],
            int(params["width"]),
            int(params["height"]),
            APP_VERSION,
            eff_bc,
            ua_mfr,
            params["model"],
            APP_VERSION,
        )
    )


def resolve_model_preset(
    model_preset: str | None = None,
    *,
    env_region: str | None = None,
    seed: str | int | None = None,
    default: str = DEFAULT_MODEL_PRESET,
) -> str:
    """Resolve ``model_preset`` (including ``'random'``/``'auto'``) to a concrete preset key."""
    raw = str(model_preset or "").strip()
    if not raw:
        return default
    low = raw.lower()
    if low in ("random", "auto"):
        reg = str(env_region or "").strip().lower()
        if reg in ("overseas", "intl", "global"):
            pool = OVERSEAS_RANDOM_PRESETS
        elif reg == "cn":
            pool = CN_RANDOM_PRESETS
        else:
            pool = tuple(MODEL_PRESETS.keys())
        if seed is not None and str(seed) != "":
            h = hashlib.sha256(("model-preset|" + str(seed)).encode("utf-8")).digest()
            return pool[int.from_bytes(h[:8], "big") % len(pool)]
        return secrets.choice(pool)
    if raw in MODEL_PRESETS:
        return raw
    for k in MODEL_PRESETS:
        if k.lower() == low:
            return k
    raise ValueError("unknown model_preset %r (available: random, %s)" % (
        raw, ", ".join(sorted(MODEL_PRESETS))))


def _round_memory_gb(total_bytes: int) -> int:
    gb = float(total_bytes) / (1024.0 ** 3)
    for tier in (4, 6, 8, 12, 16, 24):
        if gb <= tier + 0.8:
            return tier
    return max(4, int(round(gb)))


def _round_storage_gb(total_bytes: int) -> int:
    gb = float(total_bytes) / (1000.0 ** 3)
    for tier in (64, 128, 256, 512, 1024):
        if gb <= tier * 1.15:
            return tier
    return max(64, int(round(gb)))


def get_model_profile(model_preset: str | dict | None = None,
                      android_version: str | int | None = None) -> dict:
    """Return lightweight public metadata + User-Agent + hardware profile for a preset."""
    name, p = _preset_params(model_preset, android_version=android_version)
    resolved_os = resolve_android_version(android_version)
    rel_disp = "12L" if int(p["sdk"]) == 32 else str(p["release"])
    return {
        "id": name,
        "label": p.get("display_label") or ("%s %s" % (p["manufacturer"], p["model"])),
        "short_label": p.get("short_label") or p["model"],
        "region": p.get("region") or "global",
        "brand": p["brand"],
        "manufacturer": p["manufacturer"],
        "model": p["model"],
        "device": p["device"],
        "release": str(p["release"]),
        "sdk": int(p["sdk"]),
        "os_label": "Android %s (API %d)" % (rel_disp, int(p["sdk"])),
        "android_version": str(int(p["sdk"])),
        "android_version_override": resolved_os or "",
        "soc_model": p["soc_model"],
        "soc_manufacturer": p["soc_manufacturer"],
        "cpu_name": p.get("cpu_name") or ("%s %s" % (p["soc_manufacturer"], p["soc_model"])),
        "cpu_count": int(p["cpu_count"]),
        "renderer": p["renderer"],
        "gpu_vendor": p["gpu_vendor"],
        "ram_gb": _round_memory_gb(int(p["mem_total"])),
        "storage_gb": _round_storage_gb(int(p["storage_total"])),
        "refresh_rate": int(round(float(p.get("refresh_rate") or 90.0))),
        "resolution": "%d×%d" % (int(p["width"]), int(p["height"])),
        "width": int(p["width"]),
        "height": int(p["height"]),
        "density": int(p["density"]),
        "security_patch": str(p["security_patch"]),
        "user_agent": build_xhs_user_agent(p),
    }


def list_model_presets() -> list[dict]:
    """Return ordered metadata for all built-in device presets (for UI / CLI)."""
    return [get_model_profile(k) for k in MODEL_PRESETS]

# Sensor catalog (names/types/vendors) modelled on Android sensor HAL listings.
_SENSOR_CATALOG = [
    ("LSM6DSR Accelerometer", 1, "STMicro", 142856),
    ("LIS2MDL Magnetometer", 2, "STMicro", 262),
    ("LSM6DSR Gyroscope", 4, "STMicro", 142856),
    ("TCS3701 Ambient Light Sensor", 5, "AMS", 1),
    ("BMP380 Pressure Sensor", 6, "Bosch", 8709),
    ("TCS3701 Proximity Sensor (wake-up)", 8, "AMS", 1),
    ("LIS2MDL Magnetometer-Uncalibrated", 14, "STMicro", 262),
    ("LSM6DSR Gyroscope-Uncalibrated", 16, "STMicro", 142856),
    ("LSM6DSR Accelerometer-Uncalibrated", 35, "STMicro", 142856),
    ("LSM6DSR Temperature", 33172002, "STMicro", 142856),
    ("BMP380 Temperature", 33172003, "Bosch", 8709),
    ("LIS2MDL Temperature", 33172004, "STMicro", 262),
    ("camera v-sync 0", 33172005, "Google", 1),
    ("camera v-sync 1", 33172005, "Google", 1),
    ("camera v-sync 2", 33172005, "Google", 1),
    ("VD6282 Rear Light", 33172009, "STMicro", 1),
    ("Combo Light", 33172010, "Google", 2),
    ("Binned Brightness", 65541, "Google", 2),
    ("Device Pickup Sensor", 25, "Google", 1),
    ("Proximity Gated Single Tap Gesture", 65547, "Google", 1),
    ("Double Twist", 65537, "Google", 1),
    ("Game Rotation Vector Sensor", 15, "Google", 1),
    ("Geomagnetic Rotation Vector Sensor", 20, "Google", 1),
    ("Gravity Sensor", 9, "Google", 1),
    ("Linear Acceleration Sensor", 10, "Google", 1),
    ("Orientation Sensor", 3, "Google", 1),
    ("Rotation Vector Sensor", 11, "Google", 1),
    ("Significant Motion", 17, "Google", 1),
    ("Step Counter", 19, "Google", 1),
    ("Step Detector", 18, "Google", 1),
    ("Tilt Sensor", 22, "Google", 1),
    ("Device Orientation", 27, "Google", 1),
    ("Device Orientation Debug", 65548, "Google", 1),
    ("Rotation preindication", 65553, "Google", 1),
]

# Android SDK version-code table (public constants).
_VERSION_CODES = {
    "BASE": 1, "BASE_1_1": 2, "CUPCAKE": 3, "DONUT": 4, "ECLAIR": 5,
    "ECLAIR_0_1": 6, "ECLAIR_MR1": 7, "FROYO": 8, "GINGERBREAD": 9,
    "GINGERBREAD_MR1": 10, "HONEYCOMB": 11, "HONEYCOMB_MR1": 12,
    "HONEYCOMB_MR2": 13, "ICE_CREAM_SANDWICH": 14,
    "ICE_CREAM_SANDWICH_MR1": 15, "JELLY_BEAN": 16, "JELLY_BEAN_MR1": 17,
    "JELLY_BEAN_MR2": 18, "KITKAT": 19, "KITKAT_WATCH": 20, "LOLLIPOP": 21,
    "LOLLIPOP_MR1": 22, "M": 23, "N": 24, "N_MR1": 25, "O": 26, "O_MR1": 27,
    "P": 28, "Q": 29, "R": 30, "S": 31, "S_V2": 32, "TIRAMISU": 33,
    "UPSIDE_DOWN_CAKE": 34, "VANILLA_ICE_CREAM": 35, "CUR_DEVELOPMENT": 10000,
}

# OEM/SoC physical sensor chip sets (keeps exact 34-entry schema & sensor types).
_OEM_SENSOR_SWAPS = {
    "samsung": {
        "LSM6DSR": ("LSM6DSO", "STMicro"),
        "LIS2MDL": ("AK09918C", "AKM"),
        "TCS3701": ("TCS3407", "AMS"),
        "BMP380": ("LPS22DF", "STMicro"),
        "VD6282": ("TCS3408", "AMS"),
    },
    "huawei": {
        "LSM6DSR": ("ICM20690", "TDK-Invensense"),
        "LIS2MDL": ("AKM09918", "AKM"),
        "TCS3701": ("AMS_TMD3725", "AMS"),
        "BMP380": ("BMP280", "Bosch"),
        "VD6282": ("TMD2755", "AMS"),
    },
    "mediatek": {
        "LSM6DSR": ("ICM42632M", "TDK-Invensense"),
        "LIS2MDL": ("MMC5603", "MEMSIC"),
        "TCS3701": ("TCS3720", "AMS"),
        "BMP380": ("ICP10101", "TDK-Invensense"),
        "VD6282": ("TCS3720", "AMS"),
    },
    "qcom_oem": {
        "LSM6DSR": ("BMI260", "Bosch"),
        "LIS2MDL": ("AK09918", "AKM"),
        "TCS3701": ("TCS3707", "AMS"),
        "BMP380": ("BMP390", "Bosch"),
        "VD6282": ("STK33562", "Sensortek"),
    },
}

_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def dumps_compact(obj) -> bytes:
    """Device plaintext serialisation: UTF-8 compact JSON, sorted keys."""
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _rand_uuid_like(rng: random.Random, tail_hex_len: int) -> str:
    """Return an 8-4-4-4-<tail> lowercase hex identifier.

    Real devices report 11-char tails for x110/x47 (35 chars total) and a
    12-char tail for device_id/x180 (36 chars total).
    """
    h = rng.randbytes(32).hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20],
                               h[20:20 + tail_hex_len])


def normalize_uuid_v3(value: str) -> str:
    """Make an 8-4-4-4-12 identifier look like the real device's UUIDv3.

    The real Pixel 5 ``device_id`` is
    ``00000000-0000-3000-8000-000000000001``: version nibble = 3 (index 14)
    and RFC-4122 variant nibble = 9 (index 19).  ``_rand_uuid_like`` only
    draws random hex, so the version/variant nibbles would otherwise be
    arbitrary -- an obvious "not a real UUID" tell.  Normalising here (at the
    source) keeps every consumer -- profile 199/200, register, mua, CLI and
    Web sessions -- consistent.  Non-36-char values are returned unchanged.
    """
    s = str(value)
    if len(s) != 36:
        return s
    chars = list(s)
    chars[14] = "3"
    chars[19] = "9"
    return "".join(chars)


def _rand_b64url_bytes(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _ecdsa_der_b64(rng: random.Random) -> str:
    """Synthetic DER-like ECDSA signature (72 bytes) as standard base64."""
    raw = bytes([0x30, 0x45, 0x02, 0x21, 0x00]) + rng.randbytes(32) + \
        bytes([0x02, 0x20]) + rng.randbytes(32)
    return base64.b64encode(raw).decode("ascii")


def _status_json() -> str:
    # Real-device x97 (identical across all 11 device mua captures).
    return '{"d1":"","d11":"","d12":"","d13":"","d18":"","d19":"","d4":"","d6":"","d9":"","s1":"0|0|1|0|*|0|-","s10":"0|*|0|*|*","s11":"*|0|0","s2":"1|*|0","s3":"*|0|0|0|0|0|0","s4":"*|*|*|*","s5":"0|*|*|*|0|0|0|0|0|*|0|0","s6":"*|0|*|*|0|0|0|0|0|*|0|0","s7":"0|0|0|0","s8":"0|0|0|0|0|0|0","s9":"*|0|0|0"}'


# ---------------------------------------------------------------------------
# VirtualDevice
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Minimal pure-ASN.1 DER / X.509 builder for the Android KeyStore TEE chain
# (x274.c).  Deterministic per device seed, zero RSA key generation, < 5 ms.
# ---------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(n: int) -> bytes:
    if n < 0:
        raise ValueError("DER INTEGER must be non-negative")
    if n == 0:
        return _der_tlv(0x02, b"\x00")
    raw = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return _der_tlv(0x02, raw)


def _der_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        body.extend(reversed(chunk))
    return _der_tlv(0x06, bytes(body))


def _der_seq(*items: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der_tlv(0x31, b"".join(items))


def _der_bool(value: bool) -> bytes:
    return _der_tlv(0x01, b"\xff" if value else b"\x00")


def _der_null() -> bytes:
    return b"\x05\x00"


def _der_bitstring(data: bytes, unused: int = 0) -> bytes:
    return _der_tlv(0x03, bytes([unused]) + data)


def _der_octets(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


def _der_printable(text: str) -> bytes:
    return _der_tlv(0x13, text.encode("ascii"))


def _der_utf8(text: str) -> bytes:
    return _der_tlv(0x0C, text.encode("utf-8"))


def _der_time(parts: tuple) -> bytes:
    y, mo, d, h, mi, sec = parts
    if 1950 <= y < 2050:
        text = "%02d%02d%02d%02d%02d%02dZ" % (y % 100, mo, d, h, mi, sec)
        return _der_tlv(0x17, text.encode("ascii"))
    text = "%04d%02d%02d%02d%02d%02dZ" % (y, mo, d, h, mi, sec)
    return _der_tlv(0x18, text.encode("ascii"))


def _der_name(attrs: list) -> bytes:
    rdns = []
    for oid, value, kind in attrs:
        encoded = _der_printable(value) if kind == "p" else _der_utf8(value)
        rdns.append(_der_set(_der_seq(_der_oid(oid), encoded)))
    return _der_seq(*rdns)


def _der_alg_id(oid: str, with_null: bool = True) -> bytes:
    if with_null:
        return _der_seq(_der_oid(oid), _der_null())
    return _der_seq(_der_oid(oid))


def _der_extensions(exts: list) -> bytes:
    items = []
    for oid, critical, value in exts:
        parts = [_der_oid(oid)]
        if critical:
            parts.append(_der_bool(True))
        parts.append(_der_octets(value))
        items.append(_der_seq(*parts))
    return _der_tlv(0xA3, _der_seq(*items))


_EC_CURVE_PARAMS = {
    "secp256r1": {
        "oid": "1.2.840.10045.3.1.7",
        "size": 32,
        "p": 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        "b": 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    },
    "secp384r1": {
        "oid": "1.3.132.0.34",
        "size": 48,
        "p": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        "b": 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    },
}


def _ec_spki(rng: random.Random, curve: str) -> bytes:
    """SubjectPublicKeyInfo holding an uncompressed on-curve ECDSA point."""
    c = _EC_CURVE_PARAMS[curve]
    p, b, size = c["p"], c["b"], c["size"]
    while True:
        x = int.from_bytes(rng.randbytes(size), "big") % p
        if x == 0:
            continue
        rhs = (pow(x, 3, p) - 3 * x + b) % p
        y = pow(rhs, (p + 1) // 4, p)   # both curves have p % 4 == 3
        if (y * y) % p == rhs:
            point = b"\x04" + x.to_bytes(size, "big") + y.to_bytes(size, "big")
            break
    alg = _der_seq(_der_oid("1.2.840.10045.2.1"), _der_oid(c["oid"]))
    return _der_seq(alg, _der_bitstring(point))


def _rsa_spki(rng: random.Random, bits: int = 4096) -> tuple:
    """RSA SubjectPublicKeyInfo with a random odd modulus (no key generation)."""
    n = int.from_bytes(rng.randbytes(bits // 8), "big") | (1 << (bits - 1)) | 1
    pub = _der_seq(_der_int(n), _der_int(65537))
    alg = _der_seq(_der_oid("1.2.840.113549.1.1.1"), _der_null())
    return _der_seq(alg, _der_bitstring(pub)), bits // 8


def _x509_der(serial: int, issuer: bytes, subject: bytes, not_before, not_after,
              spki: bytes, sig_alg: bytes, sig_bytes: bytes,
              extensions=None) -> bytes:
    tbs = [
        _der_tlv(0xA0, _der_int(2)),  # version v3
        _der_int(serial),
        sig_alg,
        issuer,
        _der_seq(_der_time(not_before), _der_time(not_after)),
        subject,
        spki,
    ]
    if extensions:
        tbs.append(_der_extensions(extensions))
    return _der_seq(_der_seq(*tbs), sig_alg, _der_bitstring(sig_bytes))


def _ecdsa_signature_der(rng: random.Random, size: int) -> bytes:
    r = int.from_bytes(rng.randbytes(size), "big") | 1
    s = int.from_bytes(rng.randbytes(size), "big") | 1
    return _der_seq(_der_int(r), _der_int(s))


def _cert_extensions(spki: bytes, is_ca: bool) -> list:
    ski = hashlib.sha1(spki).digest()
    return [
        ("2.5.29.14", False, _der_octets(ski)),
        ("2.5.29.19", True, _der_seq(_der_bool(True)) if is_ca else _der_seq()),
    ]


def build_keystore_cert_chain(dev: "VirtualDevice") -> list:
    """Return the 4-cert Android KeyStore TEE chain as ``[{"k": base64 DER}]``.

    Mirrors a real Android key-attestation chain:

    0. RSA-4096 self-signed root, subject ``2.5.4.5=<16 hex>``
    1. EC-P384 ``2.5.4.5=<32 hex>, 2.5.4.12=TEE``, issued by 0
    2. EC-P256 ``2.5.4.5=<32 hex>, 2.5.4.12=TEE``, issued by 1
    3. EC-P256 ``CN=Android Keystore Key``, serial 1, issued by 2
    """
    rng = dev._rng("x274-chain")
    out = []

    # Cert 0: RSA-4096 self-signed root.
    root_name = _der_name([("2.5.4.5", rng.randbytes(8).hex(), "p")])
    rsa_spki, rsa_bytes = _rsa_spki(rng)
    rsa_sig_alg = _der_alg_id("1.2.840.113549.1.1.11")
    root_der = _x509_der(
        serial=int.from_bytes(rng.randbytes(8), "big") | 1,
        issuer=root_name,
        subject=root_name,
        not_before=(2019, 11, 22, 20, 37, 58),
        not_after=(2034, 11, 18, 20, 37, 58),
        spki=rsa_spki,
        sig_alg=rsa_sig_alg,
        sig_bytes=rng.randbytes(rsa_bytes),
        extensions=_cert_extensions(rsa_spki, True),
    )
    out.append({"k": base64.b64encode(root_der).decode("ascii")})

    ec_sig_alg = _der_alg_id("1.2.840.10045.4.3.2", with_null=False)

    # Cert 1: EC-P384 TEE intermediate, issued by the RSA root.
    tee1_name = _der_name([("2.5.4.5", rng.randbytes(16).hex(), "p"),
                           ("2.5.4.12", "TEE", "p")])
    spki1 = _ec_spki(rng, "secp384r1")
    der1 = _x509_der(
        serial=int.from_bytes(rng.randbytes(9), "big") | 1,
        issuer=root_name,
        subject=tee1_name,
        not_before=(2020, 4, 28, 18, 55, 7),
        not_after=(2030, 4, 26, 18, 55, 7),
        spki=spki1,
        sig_alg=ec_sig_alg,
        sig_bytes=_ecdsa_signature_der(rng, 48),
        extensions=_cert_extensions(spki1, True),
    )
    out.append({"k": base64.b64encode(der1).decode("ascii")})

    # Cert 2: EC-P256 TEE intermediate, issued by cert 1.
    tee2_name = _der_name([("2.5.4.5", rng.randbytes(16).hex(), "p"),
                           ("2.5.4.12", "TEE", "p")])
    spki2 = _ec_spki(rng, "secp256r1")
    der2 = _x509_der(
        serial=int.from_bytes(rng.randbytes(9), "big") | 1,
        issuer=tee1_name,
        subject=tee2_name,
        not_before=(2020, 4, 28, 18, 55, 27),
        not_after=(2030, 4, 26, 18, 55, 27),
        spki=spki2,
        sig_alg=ec_sig_alg,
        sig_bytes=_ecdsa_signature_der(rng, 32),
        extensions=_cert_extensions(spki2, True),
    )
    out.append({"k": base64.b64encode(der2).decode("ascii")})

    # Cert 3: EC-P256 leaf, CN=Android Keystore Key, serial 1.
    leaf_name = _der_name([("2.5.4.3", "Android Keystore Key", "u")])
    spki3 = _ec_spki(rng, "secp256r1")
    der3 = _x509_der(
        serial=1,
        issuer=tee2_name,
        subject=leaf_name,
        not_before=(1970, 1, 1, 0, 0, 0),
        not_after=(2106, 2, 7, 6, 28, 15),
        spki=spki3,
        sig_alg=ec_sig_alg,
        sig_bytes=_ecdsa_signature_der(rng, 32),
        extensions=_cert_extensions(spki3, False),
    )
    out.append({"k": base64.b64encode(der3).decode("ascii")})
    return out

class VirtualDevice:
    """Seedable, internally consistent virtual Android device."""

    def __init__(self):
        raise TypeError("use VirtualDevice.generate(...)")

    # -- deterministic per-label RNG ------------------------------------
    def _rng(self, label: str) -> random.Random:
        h = hashlib.sha256(self._seed_material + b"|" + label.encode("utf-8")).digest()
        return random.Random(int.from_bytes(h, "big"))

    @classmethod
    def generate(cls, seed=None, model_preset: str | dict | None = DEFAULT_MODEL_PRESET,
                 now_ms: int | None = None, *,
                 env_region: str | None = None,
                 channel: str | None = None,
                 holder_ctry: str | None = None,
                 uis: str | None = None,
                 fingerprint_mode: str | None = None,
                 fingerprint_compat: bool | None = None,
                 build_code: str | int | None = None,
                 cpu_abi: str | None = None,
                 android_version: str | int | None = None,
                 **overrides) -> "VirtualDevice":
        """Create a virtual device.

        ``seed`` may be an int/str for reproducibility; when omitted a fresh
        64-bit seed is drawn from the OS CSPRNG and stored on the object.
        ``model_preset`` names one of the built-in models, ``"random"``/``"auto"``,
        or may be a dict of parameters.  Optional ``android_version`` (``"11"``..
        ``"15"``, ``"12L"`` or API ``30``..``35``) coherently overrides Android
        release/SDK/Build/Fingerprint/Kernel/APEX/WebView.  Optional ``env_region``
        (``"cn"`` | ``"overseas"``), ``channel``, ``holder_ctry``, and ``uis`` align
        inner encrypted fingerprint fields (x5 / x51 / x112 / x128 / x238) with outer
        request parameters.  ``fingerprint_mode`` ("compat" / "diverse") or the
        explicit boolean ``fingerprint_compat`` override the
        ``XHS_FINGERPRINT_COMPAT`` environment variable (mode wins over the
        boolean, which wins over the env flag).  Keyword ``**overrides`` patch
        preset fields.
        """
        if seed is None:
            seed = secrets.randbits(64)
        eff_region = str(env_region or "").strip().lower()
        if not eff_region and str(channel or "").strip().lower() == "googleplay":
            eff_region = "overseas"
        if eff_region in ("overseas", "intl", "global"):
            eff_region = "overseas"
        else:
            eff_region = "cn"
        eff_channel = str(channel or "").strip() or (
            "GooglePlay" if eff_region == "overseas" else CHANNEL
        )
        eff_holder = str(holder_ctry or "").strip().upper() or (
            "US" if eff_region == "overseas" else "CN"
        )
        resolved_os = resolve_android_version(android_version)
        if isinstance(model_preset, dict):
            preset_name, params = _preset_params(model_preset, android_version=resolved_os)
        else:
            resolved = resolve_model_preset(model_preset, env_region=eff_region, seed=seed)
            preset_name, params = _preset_params(resolved, android_version=resolved_os)
        params.update(overrides)

        dev = cls.__new__(cls)
        dev.model_preset = preset_name
        dev.android_version_override = resolved_os
        dev.params = params
        dev.seed = seed
        dev._seed_material = str(seed).encode("utf-8")
        dev.now_ms = int(now_ms) if now_ms is not None else int(time.time() * 1000)
        dev.env_region = eff_region
        dev.channel = eff_channel
        dev.holder_ctry = eff_holder
        dev._fingerprint_mode = resolve_fingerprint_mode(
            fingerprint_mode, fingerprint_compat)
        dev._uis_override = str(uis).strip().lower() if uis in ("light", "dark") else None
        bc_clean = str(build_code).strip() if build_code not in (None, "") else ""
        if bc_clean.isdigit():
            dev.build_code = int(bc_clean)
            dev._explicit_gp_build = (dev.build_code == APP_VERSION_CODE_GP)
        else:
            dev.build_code = APP_VERSION_CODE
            dev._explicit_gp_build = False
        abi_clean = str(cpu_abi or "").strip()
        dev.cpu_abi = abi_clean or None
        dev._explicit_overrides = set(overrides.keys())
        dev._init_identity()
        dev._init_times()
        dev.static = dev._make_static()
        if len(dev.static) != _PROFILE_GUEST_KEY_COUNT:
            raise AssertionError("static profile schema has %d keys, expected %d" % (
                len(dev.static), _PROFILE_GUEST_KEY_COUNT))
        return dev

    @property
    def model(self) -> str:
        return str(self.params["model"])

    @property
    def brand(self) -> str:
        return str(self.params["brand"])

    @property
    def manufacturer(self) -> str:
        return str(self.params["manufacturer"])

    @property
    def display_label(self) -> str:
        return str(self.params.get("display_label") or ("%s %s" % (self.manufacturer, self.model)))

    @property
    def short_label(self) -> str:
        return str(self.params.get("short_label") or self.model)

    @property
    def cpu_name(self) -> str:
        return str(self.params.get("cpu_name") or ("%s %s" % (
            self.params["soc_manufacturer"], self.params["soc_model"])))

    @property
    def android_version_str(self) -> str:
        return str(int(self.params["sdk"]))

    # -- explicit, observable fingerprint-mode metadata -------------------
    @property
    def fingerprint_mode(self) -> str:
        """Active fingerprint mode (always ``"diverse"``)."""
        return self._fingerprint_mode

    @property
    def fingerprint_compat(self) -> bool:
        """Always ``False`` (compat mode removed)."""
        return False

    @property
    def stable_mua_keys(self) -> tuple[str, ...]:
        return STABLE_MUA_KEYS

    @property
    def volatile_mua_keys(self) -> tuple[str, ...]:
        return VOLATILE_MUA_KEYS

    @property
    def fingerprint_metadata(self) -> dict:
        """Read-only summary of the active fingerprint configuration."""
        return {
            "fingerprint_mode": self._fingerprint_mode,
            "fingerprint_compat": self._fingerprint_mode == "compat",
            "model_preset": self.model_preset,
            "env_region": self.env_region,
            "channel": self.channel,
            "holder_ctry": self.holder_ctry,
            "stable_mua_keys": len(STABLE_MUA_KEYS),
            "volatile_mua_keys": len(VOLATILE_MUA_KEYS),
            "env_flag": fingerprint_compat_enabled(),
        }

    # -- identity --------------------------------------------------------
    def _init_identity(self):
        p = self.params
        r = self._rng("identity")
        self.device_id = normalize_uuid_v3(_rand_uuid_like(r, 12))  # 36 chars UUIDv3
        self.x110 = _rand_uuid_like(r, 11)             # 35 chars (device layout)
        self.x180 = normalize_uuid_v3(_rand_uuid_like(r, 12))       # 36 chars UUIDv3
        self.x47 = _rand_uuid_like(r, 11)              # 35 chars
        self.android_id = r.randbytes(8).hex()         # 16 hex
        self.gid = r.randbytes(28).hex()               # 56 hex (server issues in practice)
        self.x137 = r.randbytes(16).hex().upper()
        self.x143 = r.randbytes(16).hex().upper()
        self.x85 = r.randbytes(32).hex()
        self.x86 = r.randbytes(20).hex().upper()
        self.x104 = r.randbytes(30).hex()              # 60 hex
        self.x185 = X185_MUA_CONST  # real-device mua constant (11/11 samples, 15 chars)
        self.x302 = r.randbytes(16).hex().upper()
        self.x308_1 = r.randbytes(16).hex().upper()
        # Deterministic per-device x208 login counter and keystore generation time.
        self.x208_t = 1000000 + self._rng("x208").randrange(0, 8000000)
        self.keystore_gen_ms = (1704067200000
                                + self._rng("keystore-gen").randrange(0, 180 * 86400000))

        # APK install path + derived jar/dex list.
        token1 = "~~" + base64.urlsafe_b64encode(r.randbytes(16)).decode("ascii")
        token2 = base64.urlsafe_b64encode(r.randbytes(16)).decode("ascii")
        self.apk_path = "/data/app/%s/%s-%s/base.apk" % (token1, PKG, token2)

        # Display-derived strings + per-device randomized runtime/network/battery traits.
        re_rng = self._rng("runtime-env")
        explicit = getattr(self, "_explicit_overrides", set())
        is_overseas = getattr(self, "env_region", "cn") == "overseas"
        holder_ctry = getattr(self, "holder_ctry", "US" if is_overseas else "CN")

        # UI theme (draw unconditionally so passing uis=... never shifts re_rng!).
        default_uis = "light" if re_rng.random() < 0.72 else "dark"
        if getattr(self, "_explicit_gp_build", False):
            self.uis = self._uis_override or "light"
        else:
            self.uis = self._uis_override or default_uis

        # Per-device realistic battery, brightness, USB mode, RAM & storage free.
        # Every re_rng draw runs unconditionally so explicit overrides cannot desync later fields.
        default_usb = "mtp" if re_rng.random() < 0.75 else "none"
        self.adb_enabled = int(p["adb_enabled"]) if "adb_enabled" in explicit else 0
        if "usb_config" in explicit:
            self.usb_config = str(p["usb_config"])
        elif self.adb_enabled:
            self.usb_config = "adb"
        else:
            self.usb_config = default_usb

        batt_roll = re_rng.random()
        batt_unplugged = re_rng.randint(24, 93)
        batt_ac = re_rng.randint(36, 96)
        if "battery_level" in explicit:
            self.battery_level = int(p["battery_level"])
            self.battery_status = int(p["battery_status"])
            self.battery_plugged = int(p["battery_plugged"])
        elif batt_roll < 0.85:
            # 85%: unplugged discharging (normal handheld phone, not USB-farm plugged)
            self.battery_plugged = 0
            self.battery_status = 3
            self.battery_level = batt_unplugged
        else:
            # 15%: AC wall charger (plugged=1, NOT USB plugged=2)
            self.battery_plugged = 1
            self.battery_status = 2
            self.battery_level = batt_ac

        base_cap = int(p["charge_counter"])
        charge_jitter = re_rng.uniform(0.96, 1.03)
        self.charge_counter = (
            base_cap if "charge_counter" in explicit
            else max(500000, int(base_cap * (self.battery_level / 100.0) * charge_jitter))
        )
        default_brightness = re_rng.randint(28, 196)
        self.brightness = int(p["brightness"]) if "brightness" in explicit else default_brightness
        mem_total = int(p["mem_total"])
        mem_ratio = re_rng.uniform(0.32, 0.58)
        self.mem_avail = (
            int(p["mem_avail"]) if "mem_avail" in explicit
            else (int(mem_total * mem_ratio) & ~4095)
        )
        sto_total = int(p["storage_total"])
        sto_ratio = re_rng.uniform(0.45, 0.86)
        self.storage_free = (
            int(p["storage_free"]) if "storage_free" in explicit
            else (int(sto_total * sto_ratio) & ~4095)
        )

        # Unique per-device LAN IP, router gateway, router ARP MAC, DNS, Wi-Fi channel & DHCP lease.
        subnet = re_rng.choice(_LAN_SUBNETS)
        host_octet = re_rng.randint(2, 245)
        self.ip = str(p["ip"]) if "ip" in explicit else "%s.%d" % (subnet, host_octet)
        self.gateway = str(p["gateway"]) if "gateway" in explicit else "%s.1" % subnet
        oui_pool = _GLOBAL_ROUTER_OUIS if is_overseas else _CN_ROUTER_OUIS
        oui = re_rng.choice(oui_pool)
        mb = re_rng.randbytes(3)
        self.router_mac = str(p["mac"]) if "mac" in explicit else "%s:%02x:%02x:%02x" % (oui, mb[0], mb[1], mb[2])
        dns_pool = (
            ("8.8.8.8", "1.1.1.1", "9.9.9.9", self.gateway)
            if is_overseas
            else ("223.5.5.5", "223.6.6.6", "114.114.114.114", "119.29.29.29", self.gateway)
        )
        default_dns = re_rng.choice(dns_pool)
        self.dns = str(p["dns"]) if "dns" in explicit else default_dns
        self.wifi_freq = re_rng.choice(_WIFI_FREQS)
        self.dhcp_lease = re_rng.choice(_DHCP_LEASES)

        # Locale, country code, keyboard, and WebView Chrome version aligned to env_region & SDK.
        if is_overseas:
            locale_tag = _OVERSEAS_LOCALE_MAP.get(holder_ctry, "en-rUS")
            self.country_code_lower = holder_ctry.lower()
            raw_kb = str(p["keyboard"])
            if "keyboard" not in explicit and ("baidu.input" in raw_kb or "sogou" in raw_kb):
                self.keyboard = "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME"
            else:
                self.keyboard = raw_kb
        else:
            locale_tag = "b+zh+Hans+CN"
            self.country_code_lower = "cn"
            self.keyboard = str(p["keyboard"])
        self.locale_tag = locale_tag

        sdk_int = int(p["sdk"])
        if sdk_int <= 30:
            chrome_ver = re_rng.choice(("116.0.5845.172", "118.0.5993.111"))
        elif sdk_int <= 32:
            chrome_ver = re_rng.choice(("120.0.6099.230", "121.0.6167.178"))
        elif sdk_int == 33:
            chrome_ver = re_rng.choice(("122.0.6261.119", "123.0.6312.118"))
        elif sdk_int == 34:
            chrome_ver = re_rng.choice(("124.0.6367.179", "125.0.6422.165", "126.0.6478.122"))
        else:
            chrome_ver = re_rng.choice(("130.0.6723.107", "131.0.6778.200", "132.0.6834.163"))

        self.dalvik_ua = "Dalvik/2.1.0 (Linux; U; Android %s; %s Build/%s)" % (
            p["release"], p["model"], p["build_id"])
        self.xhs_user_agent = build_xhs_user_agent(p, build_code=self.build_code)
        self.webview_ua = (
            "Mozilla/5.0 (Linux; Android %s; %s Build/%s; wv) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
            "Chrome/%s Mobile Safari/537.36" % (
                p["release"], p["model"], p["build_id"], chrome_ver))
        # Use the real native height-pixel rule (scaled display height).
        self.config_str = (
            "config: {loc}-ldltr-sw{s}dp-w{w}dp-h{h}dp-normal-long-"
            "notround-widecg-highdr-port-notnight-{dpi}dpi-finger-keysexposed-"
            "nokeys-navhidden-nonav-{ph}x{px}-v{sdk}\nabi: {abi}\n".format(
                loc=locale_tag,
                s=p["sw_dp"], w=p["w_dp"], h=p["h_dp"], dpi=p["density"],
                ph=int(round(p["height"] * 0.9137)), px=int(p["width"]),
                sdk=p["sdk"], abi=p["abi_string"]))
        eff_k_arch = "aarch64" if self.cpu_abi == "arm64-v8a" else p["cpu_arch"]
        self.kernel_full = "Linux localhost %s %s %s Toybox\n" % (
            p["kernel_release"], p["kernel_version"], eff_k_arch)

        # x126 jar/dex list (67 entries as on device).
        self.jars = self._make_jars(r)
        # Sensor list (34 entries) and input devices (5 entries), vendor-aligned per preset.
        self.sensors = self._make_sensors()
        self.input_devices = self._make_input_devices(r)
        # x274.c: deterministic 4-cert DER X.509 KeyStore TEE chain.  Consume
        # the same identity-RNG stream length as the legacy random blobs so
        # every downstream field keeps its historical value.
        for _i in range(4):
            r.randbytes(720 + _i * 180)
        self.cert_blobs = build_keystore_cert_chain(self)
        self.x295_blob = base64.b64encode(r.randbytes(4300)).decode("ascii")
        self.x255_etc = None

    def _make_jars(self, r: random.Random) -> list[str]:
        apex = [
            "/apex/com.android.adservices/javalib/framework-adservices.jar",
            "/apex/com.android.adservices/javalib/framework-sdksandbox.jar",
            "/apex/com.android.appsearch/javalib/framework-appsearch.jar",
            "/apex/com.android.art/javalib/bouncycastle.jar",
            "/apex/com.android.art/javalib/core-libart.jar",
            "/apex/com.android.art/javalib/core-oj.jar",
            "/apex/com.android.art/javalib/okhttp.jar",
            "/apex/com.android.btservices/javalib/framework-bluetooth.jar",
            "/apex/com.android.configinfrastructure/javalib/framework-configinfrastructure.jar",
            "/apex/com.android.conscrypt/javalib/conscrypt.jar",
            "/apex/com.android.devicelock/javalib/framework-devicelock.jar",
            "/apex/com.android.healthfitness/javalib/framework-healthfitness.jar",
            "/apex/com.android.i18n/javalib/core-icu4j.jar",
            "/apex/com.android.ipsec/javalib/android.net.ipsec.ike.jar",
            "/apex/com.android.media/javalib/updatable-media.jar",
            "/apex/com.android.mediaprovider/javalib/framework-mediaprovider.jar",
            "/apex/com.android.ondevicepersonalization/javalib/framework-ondevicepersonalization.jar",
            "/apex/com.android.os.statsd/javalib/framework-statsd.jar",
            "/apex/com.android.permission/javalib/framework-permission-s.jar",
            "/apex/com.android.permission/javalib/framework-permission.jar",
            "/apex/com.android.scheduling/javalib/framework-scheduling.jar",
            "/apex/com.android.sdkext/javalib/framework-sdkextensions.jar",
            "/apex/com.android.tethering/javalib/framework-connectivity-t.jar",
            "/apex/com.android.tethering/javalib/framework-connectivity.jar",
            "/apex/com.android.tethering/javalib/framework-tethering.jar",
            "/apex/com.android.uwb/javalib/framework-uwb.jar",
            "/apex/com.android.virt/javalib/framework-virtualization.jar",
            "/apex/com.android.wifi/javalib/framework-wifi.jar",
        ]
        sdk_int = int(self.params["sdk"])
        if sdk_int <= 31:
            apex = [j for j in apex if not any(j.startswith(p) for p in _SDK14_ONLY_APEX)]
        if sdk_int <= 30:
            apex = [j for j in apex if not any(j.startswith(p) for p in _SDK11_EXTRA_FILTER_APEX)]
        jars = list(apex)
        jars.append(self.apk_path)
        # ART enumerates split dex entries in lexicographic name order:
        # classes10..classes19, classes2, classes20..classes23, classes3..classes9
        # (22 entries, deterministic, zero RNG).
        for i in sorted(range(2, 24), key=lambda n: "classes%d.dex" % n):
            jars.append("%s!classes%d.dex" % (self.apk_path, i))
        # Static asset DEX bundled inside the base APK
        # (assets/c4d121c215evx1s51d.dex) and extracted to app_cache on first
        # launch.  Same file name on every install, not per-device random and
        # consumes no RNG.
        jars.append("/data/user/0/%s/app_cache/c4d121c215evx1s51d.dex" % PKG)
        for name in ("animation_widgets", "dingding_proxy", "hey",
                     "redscanner", "xymap"):
            jars.append("/data/user/0/%s/app_petal/%s/9570.60.1/%s-%d.apk" % (
                PKG, name, name, int(getattr(self, "build_code", APP_VERSION_CODE))))
        for tail in ("ext.jar", "framework-graphics.jar", "framework.jar",
                     "framework.jar!classes2.dex", "framework.jar!classes3.dex",
                     "framework.jar!classes4.dex", "framework.jar!classes5.dex",
                     "ims-common.jar", "telephony-common.jar",
                     "voip-common.jar"):
            jars.append("/system/framework/" + tail)
        for extra_jar in _LEGACY_FRAMEWORK_JARS:
            if len(jars) >= 67:
                break
            jars.append(extra_jar)
        # Pad with deterministic cache dex entries if a future preset differs.
        while len(jars) < 67:
            jars.append("/data/user/0/%s/app_cache/%s.dex" % (
                PKG, r.randbytes(8).hex()))
        return jars[:67]

    def _make_sensors(self) -> list[dict]:
        vendor = str(self.params.get("sensor_vendor") or self.params.get("manufacturer") or "Google")
        is_google = vendor.lower() == "google"
        soc_man = str(self.params.get("soc_manufacturer") or "").lower()
        brand_low = str(self.params.get("brand") or "").lower()
        if is_google:
            swaps = {}
        elif brand_low == "samsung":
            swaps = _OEM_SENSOR_SWAPS["samsung"]
        elif brand_low in ("huawei", "honor") and "hisilicon" in soc_man:
            swaps = _OEM_SENSOR_SWAPS["huawei"]
        elif "mediatek" in soc_man:
            swaps = _OEM_SENSOR_SWAPS["mediatek"]
        else:
            swaps = _OEM_SENSOR_SWAPS["qcom_oem"]
        rename_non_google = {
            "Double Twist": "Wake Up Gesture Sensor",
            "Proximity Gated Single Tap Gesture": "Tap Gesture Sensor",
            "Device Orientation Debug": "Device Orientation Secondary",
            "Rotation preindication": "Screen Rotation Sensor",
        }
        out = []
        for (n, t, v, ve) in _SENSOR_CATALOG:
            sv = v if (is_google or v != "Google") else vendor
            sn = n if is_google else rename_non_google.get(n, n)
            if swaps:
                for src_chip, (dst_chip, dst_vendor) in swaps.items():
                    if sn.startswith(src_chip):
                        sn = dst_chip + sn[len(src_chip):]
                        sv = dst_vendor
                        break
            out.append({"n": sn, "t": t, "v": sv, "ve": ve})
        return out

    def _make_input_devices(self, r: random.Random) -> list[dict]:
        names = list(self.params.get("input_device_names") or [
            "Virtual", "uinput-fpc", "gpio-keys", "qpnp_pon", "sec_touchscreen"
        ])
        out = []
        for i, name in enumerate(names):
            out.append({
                "a": True,
                "d": r.randbytes(20).hex(),
                "e": False,
                "k": 2 if i == 0 else 1,
                "n": name,
                "pi": 1 if name == "gpio-keys" else 0,
                "s": "0x301" if i == 0 else "0x1000111" if i == 1 else "0x101",
                "v": bool(i == 0),
                "vi": 1 if name == "gpio-keys" else 0,
            })
        return out

    # -- timing ----------------------------------------------------------
    def _init_times(self):
        r = self._rng("times")
        self.boot_epoch_s = max(0, self.now_ms // 1000 - r.randrange(180000, 900000))
        self.boot_time_ms = self.boot_epoch_s * 1000 + r.randrange(0, 1000)
        self.install_ms = self.now_ms - r.randrange(100 * 86400000, 400 * 86400000)
        self.start_ms = self.now_ms - r.randrange(15000, 900000)
        self.first_launch_ms = max(self.install_ms,
                                   self.start_ms - r.randrange(86400000, 864000000))
        self.build_time_ms = int(self.params["build_time_ms"])

    # -- static profile payload ------------------------------------------
    def _make_static(self) -> dict:
        p = self.params
        r = self._rng("profile-static")
        s: dict = {}

        # --- build / identity constants (shared with register/mua) ------
        s["x0"] = PKG
        s["x1"] = APP_VERSION
        s["x2"] = int(getattr(self, "build_code", APP_VERSION_CODE))
        s["x3"] = self.install_ms
        s["x4"] = self.install_ms
        _use_gp_inner = bool(getattr(self, "_explicit_gp_build", False))
        s["x5"] = getattr(self, "channel", CHANNEL)
        s["x6"] = self.boot_time_ms
        s["x7"] = p["hardware"]
        s["x8"] = self.build_time_ms
        s["x9"] = p["build_id"]
        s["x10"] = p["fingerprint"]
        s["x11"] = p["host"]
        s["x12"] = p["build_id"]
        s["x13"] = p["tags"]
        s["x14"] = p["build_type"]
        s["x15"] = p["incremental"]
        s["x16"] = p["release"]
        s["x17"] = int(p["sdk"])
        s["x18"] = p["security_patch"]
        s["x19"] = p["device"]
        s["x20"] = p["brand"]
        s["x21"] = p["abi_string"]
        s["x22"] = p["product"]
        s["x23"] = p["manufacturer"]
        s["x24"] = p["model"]
        s["x25"] = p["board"]
        s["x26"] = "aarch64" if getattr(self, "cpu_abi", None) == "arm64-v8a" else p["cpu_abi2"]
        s["x27"] = p["kernel_release"]
        s["x28"] = p["kernel_version"]
        s["x29"] = p["modem_tag"]
        s["x30"] = "%d,%d,%d" % (p["width"], p["height"], p["density"])
        s["x31"] = int(self.brightness)
        s["x32"] = int(p["battery_present"])
        s["x33"] = int(self.battery_status)
        s["x34"] = int(p["battery_scale"])
        s["x35"] = int(self.battery_level)
        s["x36"] = int(self.battery_plugged)
        s["x37"] = int(p["accessibility"])
        s["x38"] = int(self.adb_enabled)
        s["x40"] = 1
        s["x41"] = ""
        s["x42"] = ""
        s["x43"] = p["network"]
        s["x44"] = self.now_ms
        s["x45"] = r.randrange(2, 9)   # real-device captures: 2..8
        s["x46"] = self.android_id
        s["x47"] = self.x47
        s["x48"] = "/data/user/0/" + PKG
        s["x49"] = self.apk_path
        s["x50"] = 1
        s["x51"] = self.keyboard
        s["x53"] = 1
        s["x54"] = 0
        s["x55"] = 0
        s["x56"] = "<unknown ssid>"
        s["x57"] = "02:00:00:00:00:00"
        s["x58"] = copy.deepcopy(self.sensors)
        s["x59"] = 0
        s["x65"] = 1
        s["x66"] = self.usb_config
        s["x67"] = self.x104
        s["x70"] = 150
        s["x71"] = self.start_ms
        s["x72"] = self.start_ms
        s["x73"] = self.start_ms
        s["x75"] = p["cpu_core"]
        s["x76"] = int(p["cpu_count"])
        s["x77"] = p["board"]
        s["x78"] = r.randrange(10000, 19999)
        s["x79"] = r.randrange(10000, 39999)
        s["x80"] = r.randrange(500, 2999)
        s["x81"] = int(p["mem_total"])
        s["x82"] = int(self.mem_avail)
        s["x85"] = self.x85
        s["x86"] = self.x86
        s["x87"] = min(self.now_ms, self.start_ms + 14)
        s["x89"] = self.ip
        s["x90"] = 3
        s["x92"] = 36
        s["x93"] = int(p["location_mode"])
        s["x97"] = _status_json()
        s["x98"] = "30"
        s["x99"] = "3632504597"  # real-device constant (11/11 samples)
        s["x100"] = "0"
        s["x102"] = "0"
        s["x103"] = p["ril"]
        s["x104"] = self.x104
        s["x105"] = p.get("ringtone") or "The_big_adventure.ogg"
        s["x110"] = self.x110
        s["x112"] = [self.dns]
        s["x113"] = False
        s["x114"] = float(p.get("refresh_rate") or 90.0)
        s["x115"] = TINY_SDK_VERSION
        s["x118"] = "running"
        s["x120"] = "0"
        s["x122"] = "0"
        s["x123"] = self.dalvik_ua
        s["x125"] = r.randrange(1 << 31, 1 << 32)
        s["x126"] = list(self.jars)
        s["x127"] = "."
        s["x128"] = self.config_str
        s["x129"] = "Cannot bind netlink socket: Permission denied\n"
        s["x131"] = "0"
        s["x135"] = {
            "1": r.randbytes(16).hex().upper(),
            "7": r.randbytes(16).hex().upper(),
        }
        s["x136"] = "0"
        s["x137"] = self.x137
        s["x138"] = self.x137
        s["x143"] = self.x143
        s["x144"] = [p["fingerprint"]] * 5
        # x145/x146 are gid dependent; filled by build_all_fields().
        s["x145"] = {"com.xingin.xhs": ""}
        s["x146"] = ""
        s["x165"] = self._make_x165(r)
        s["x180"] = self.x180
        s["x185"] = self.x185
        s["x186"] = max(self.start_ms + 100, min(self.now_ms, self.now_ms - 2727))
        s["x187"] = max(self.start_ms + 200, min(self.now_ms, self.now_ms - 98123))
        s["x189"] = s["x165"]["4"]
        s["x193"] = {"1": ""}
        s["x194"] = "1"
        s["x198"] = {}
        s["x199"] = ""
        s["x202"] = "1"
        s["x203"] = "1"
        _rand_x205 = r.randbytes(20).hex().upper()
        s["x205"] = {"x3": GP_APK_CERT_SHA1 if _use_gp_inner else _rand_x205}
        s["x206"] = 0
        s["x207"] = 0
        # Guest cold-start descriptor; build_profile_plain() swaps in the
        # logged-in shape ({"c":16,"d":-1,...,"tt":[1]}) when logged_in=True.
        _x208_t = r.randrange(1000000, 9000000)  # keeps the RNG stream aligned
        s["x208"] = {"c": 0, "d": 0, "f": 0, "s": 4098, "t": 0, "tt": []}
        s["x209"] = "unknown"
        s["x210"] = p["build_id"]
        s["x213"] = p.get("bootloader_state") or "unlocked"
        s["x214"] = p.get("verified_boot_state") or "orange"
        s["x215"] = "enforcing"
        s["x226"] = "Cannot bind netlink socket: Permission denied\n"
        if _use_gp_inner and self.env_region == "overseas":
            s["x227"] = [p["certs"][2], p["certs"][1], p["certs"][0]]
        else:
            s["x227"] = list(p["certs"])
        _p227_0 = r.randbytes(20).hex()
        _p227_1 = r.randbytes(20).hex()
        if _use_gp_inner and self.env_region == "overseas":
            s["x227b"] = [
                {"p": _p227_0, "s": p["certs"][2]},
                {"p": _p227_1, "s": p["certs"][0]},
            ]
        else:
            s["x227b"] = [
                {"p": _p227_0, "s": p["certs"][0]},
                {"p": _p227_1, "s": p["certs"][2]},
            ]
        s["x228"] = []
        s["x230"] = copy.deepcopy(self.input_devices)
        s["x231"] = int(p["storage_total"])
        s["x232"] = int(p["storage_total"])
        s["x234"] = {
            "1": self.install_ms + r.randrange(0, 500000),
            "2": self.install_ms + r.randrange(0, 500000),
            "3": self.install_ms + r.randrange(0, 500000),
        }
        s["x235"] = int(self.charge_counter)
        s["x236"] = int(self.storage_free)
        s["x237"] = int(self.storage_free)
        s["x238"] = self.country_code_lower
        s["x239"] = True
        s["x240"] = {"wlan0": [{"i": self.gateway, "m": self.router_mac}]}
        s["x241"] = {str(i): r.randbytes(16).hex().upper() for i in range(1, 11)}
        s["x242"] = []
        s["x243"] = self.first_launch_ms
        s["x244"] = 0
        s["x247"] = self._make_load(r)
        s["x248"] = self._build_system_json()
        s["x249"] = PKG
        s["x251"] = ""
        s["x256"] = self.kernel_full
        _x258 = r.randrange(1, 40)   # real-device captures mostly 1..38
        _x259 = 1 if r.random() < 0.8 else r.randrange(2, 12)   # mostly 1
        s["x258"] = _x258
        s["x259"] = _x259
        s["x260"] = self.now_ms
        s["x261"] = int(p["phone_type"])
        s["x263"] = 0
        s["x264"] = 0
        s["x265"] = "%d:%d" % (r.randrange(10, 99), r.randrange(10, 99))
        s["x266"] = r.randrange(-(1 << 31), 0)
        s["x267"] = int(p["brightness_mode"])
        s["x268"] = 0
        s["x269"] = 1230768000000
        s["x272"] = 0
        s["x273"] = "1"
        s["x274"] = {
            "a": 103,
            "c": copy.deepcopy(self.cert_blobs),
            "f": 1,
            "g": "%d_%s" % (self.keystore_gen_ms, self.device_id),
            "h": 1,
            "v": 0,
            "z": 1,
        }
        s["x276"] = ("5:schedtune:/top-app\n4:memory:/\n3:cpuset:/top-app\n"
                     "2:cpu:/system\n1:blkio:/\n0::/uid_%d/pid_%d" % (
                         s["x78"], s["x79"]))
        s["x277"] = 1.0
        s["x278"] = "0x804"
        s["x279"] = "0x51"
        s["x280"] = "0x0000000051df805e"
        s["x281"] = "0x000000000000000f"
        s["x282"] = {
            "x1": self.start_ms,
            "x3": self.now_ms - 1123,
            "x4": self.now_ms - 90,
            "x5": r.randbytes(32).hex(),
            "x6": "android_default_ok",
            "x7": "android_default_v1",
            "x8": self.now_ms // 1000,
            "x9": PKG,
            "xv": 8,
        }
        s["x283"] = 18
        s["x284"] = 49
        s["x287"] = [0, 1, 2]
        s["x288"] = [0, 1, 2]
        s["x289"] = self.now_ms
        s["x290"] = 1
        s["x291"] = 0
        _x293 = r.randrange(2000000, 7000000)   # real captures: 2.1M..14.7M, mostly ~6.3M
        s["x293"] = _x293
        s["x294"] = ""
        s["x295"] = self.x295_blob
        s["x296"] = ""
        s["x301"] = "ABSENT"
        s["x302"] = self.x302
        s["x303"] = _ecdsa_der_b64(self._rng("x303"))
        s["x304"] = 2
        s["x305"] = -3
        s["x306"] = {
            "deviceID": int(p.get("gpu_device_id") or 100794368),
            "eglImplementation": p["egl"],
            "error": "",
            "maxRenderbufferSize": 0,
            "maxTextureSize": 0,
            "renderer": p["renderer"],
            "shadingLanguageVersion": p["glsl"],
            "success": True,
            "totalMemory": int(p["gpu_mem"]),
            "vendor": p["gpu_vendor"],
            "vendorID": int(p["gpu_vendor_id"]),
            "version": p["gpu_version"],
        }
        s["x307"] = 3
        s["x308"] = {"1": self.x308_1, "s": 3}
        s["x312"] = [r.choice([0, 1, 136, 145]) for _ in range(20)]
        s["x313"] = [PKG]
        s["x314"] = {
            "d": ("ipaddr %s gateway %s netmask 0.0.0.0 dns1 %s dns2 0.0.0.0 "
                  "DHCP server %s lease %d seconds" % (
                      self.ip, self.gateway, self.dns, self.gateway, self.dhcp_lease)),
            "f": int(self.wifi_freq),
            "h": 0,
            "l": int(self.dhcp_lease),
            "r": 0,
            "s": 2,
        }
        density_scale = round(float(p["density"]) / 160.0, 4)
        xdpi = float(p.get("xdpi") or p["density"])
        ydpi = float(p.get("ydpi") or p["density"])
        rrates = list(p.get("refresh_rates") or [60.0, float(p.get("refresh_rate") or 90.0)])
        insets = dict(p.get("cutout_insets") or {"g": 0, "n": 112, "s": 112, "w": 0})
        s["x316"] = {
            "c": density_scale,
            "d": insets,
            "e": density_scale,
            "l": 268435810,
            "p": xdpi,
            "q": ydpi,
            "r": rrates,
            "u": "local:%d" % r.randrange(1, 1 << 62),
            "x": xdpi,
            "y": ydpi,
        }
        return s

    def _make_x165(self, r: random.Random) -> dict:
        def fmt(ts_ns: int, b: int, c: int, mid: str, last: int) -> str:
            return "%d-%d-%d-%s-%d" % (int(ts_ns), b, c, mid, last)

        data_dev = r.randrange(64500, 65200)
        data_mid = "0000%04x00000000" % r.randrange(0xfc00, 0xfeff)
        data_last = r.randrange(3200000000, 4200000000)
        sys_last = r.randrange(12000000, 28000000)
        prop_last = r.randrange(1600000000, 1790000000)

        # Anchor nanosecond filesystem timestamps to this device's real now/install/start times.
        t_recent_ns = max(1, self.now_ms - r.randrange(5000, 35000)) * 1_000_000 + r.randrange(0, 999999)
        t_install_ns = max(1, self.install_ms - r.randrange(0, 12_000_000)) * 1_000_000 + r.randrange(0, 999999)
        t_data_ns = max(1, self.now_ms - r.randrange(120_000, 900_000)) * 1_000_000 + r.randrange(0, 999999)
        t_uptime_ns = r.randrange(200_000_000_000_000, 950_000_000_000_000)  # 15-digit monotonic stat
        t_uptime2_ns = t_uptime_ns - r.randrange(1_000_000, 15_000_000)
        t_start1_ns = max(1, self.start_ms + r.randrange(50, 600)) * 1_000_000 + r.randrange(0, 999999)
        t_start2_ns = max(1, self.start_ms - r.randrange(10, 400)) * 1_000_000 + r.randrange(0, 999999)
        return {
            "1": fmt(t_recent_ns, r.randrange(80, 300), data_dev, data_mid, data_last),
            "2": fmt(t_recent_ns, r.randrange(800000, 1500000),
                     r.randrange(110, 180), "0000000000000000", sys_last),
            "4": fmt(t_install_ns, r.randrange(800, 2000), data_dev, data_mid, data_last),
            "6": fmt(t_data_ns, r.randrange(2500, 6000), data_dev, data_mid, data_last),
            "7": fmt(t_uptime_ns, r.randrange(10000, 20000),
                     r.randrange(12, 24), "0000000000000000", sys_last),
            "9": fmt(t_uptime2_ns, r.randrange(10000, 20000),
                     r.randrange(12, 24), "0000000000000000", sys_last),
            "10": fmt(t_start1_ns, r.randrange(900000, 1300000),
                      r.randrange(3, 9), "0000000000000000", sys_last),
            "11": fmt(t_start2_ns, r.randrange(900000, 1300000),
                      r.randrange(3, 9), "0000000000000000", sys_last),
            "12": "1230768000000000000-%d-%d-0000000000000000-%d" % (
                r.randrange(40, 80), r.randrange(64500, 65200), prop_last),
        }

    def _make_load(self, r: random.Random) -> dict:
        # Per-device plausible CPU cluster utilization snapshot (matching device float dict schema).
        c0 = round(r.uniform(14.0, 78.0), 12)
        c4 = round(r.uniform(18.0, 88.0), 12)
        c1 = round(r.uniform(0.0, 22.0), 12) if r.random() < 0.35 else 0.0
        c5 = round(r.uniform(0.0, 18.0), 12) if r.random() < 0.25 else 0.0
        return {"0": c0, "1": c1, "2": 0.0, "3": 0.0, "4": c4, "5": c5}

    def _build_system_json(self) -> str:
        p = self.params
        is_64 = getattr(self, "cpu_abi", None) == "arm64-v8a"
        obj = {
            "BOARD": p["board"],
            "SOC_MANUFACTURER": p["soc_manufacturer"],
            "CPU_ABI2": ("armeabi-v7a" if is_64 else p["cpu_abi2"]),
            "HOST": p["host"],
            "IS_TREBLE_ENABLED": True,
            "SUPPORTED_64_BIT_ABIS": list(p["supported_64"]),
            "CPU_ABI": ("arm64-v8a" if is_64 else p["cpu_abi"]),
            "PERMISSIONS_REVIEW_REQUIRED": True,
            "IS_USERDEBUG": p["build_type"] == "userdebug",
            "DISPLAY": p["build_id"],
            "HW_TIMEOUT_MULTIPLIER": 1,
            "IS_ARC": False,
            "SUPPORTED_ABIS": list(p["supported_abis"]),
            "FINGERPRINT": p["fingerprint"],
            "MODEL_FOR_ATTESTATION": p["model"],
            "PRODUCT": p["product"],
            "DEVICE_FOR_ATTESTATION": p["device"],
            "BRAND_FOR_ATTESTATION": p["brand"],
            "ID": p["build_id"],
            "SOC_MODEL": p["soc_model"],
            "TYPE": p["build_type"],
            "MANUFACTURER_FOR_ATTESTATION": p["manufacturer"],
            "SERIAL": "unknown",
            "Partition": {
                "PARTITION_NAME_OEM": "oem",
                "PARTITION_NAME_ODM": "odm",
                "PARTITION_NAME_SYSTEM": "system",
                "PARTITION_NAME_PRODUCT": "product",
                "PARTITION_NAME_SYSTEM_EXT": "system_ext",
                "PARTITION_NAME_VENDOR": "vendor",
                "PARTITION_NAME_BOOTIMAGE": "bootimage",
            },
            "IS_ENG": p["build_type"] == "eng",
            "DEVICE": p["device"],
            "ODM_SKU": p["odm_sku"],
            "TIME": int(p["build_time_ms"]),
            "IS_USER": p["build_type"] == "user",
            "MODEL": p["model"],
            "PRODUCT_FOR_ATTESTATION": p["product"],
            "MANUFACTURER": p["manufacturer"],
            "USER": "android-build",
            "BRAND": p["brand"],
            "VERSION_CODES": (
                {k: v for k, v in _VERSION_CODES.items() if k != "VANILLA_ICE_CREAM"}
                if int(p["sdk"]) < 35 else dict(_VERSION_CODES)
            ),
            "SUPPORTED_32_BIT_ABIS": list(p["supported_32"]),
            "HARDWARE": (
                p["build_hardware"]
                if (p.get("build_hardware") and (self.model_preset == DEFAULT_MODEL_PRESET or p["build_hardware"] != "redfin"))
                else p["hardware"]
            ),
            "IS_DEBUGGABLE": p["build_type"] == "userdebug",
            "BOOTLOADER": p["bootloader"],
            "VERSION": {
                "ALL_CODENAMES": ["REL"],
                "ACTIVE_CODENAMES": [],
                "MIN_SUPPORTED_TARGET_SDK_INT": 28,
                "RESOURCES_SDK_INT": int(p["sdk"]),
                "SECURITY_PATCH": p["security_patch"],
                "BASE_OS": "",
                "RELEASE": p["release"],
                "MEDIA_PERFORMANCE_CLASS": int(p.get("media_perf_class") or 30),
                "CODENAME": "REL",
                "RELEASE_OR_CODENAME": p["release"],
                "RELEASE_OR_PREVIEW_DISPLAY": p["release"],
                "KNOWN_CODENAMES": [
                    "HoneycombMr1", "HoneycombMr2", "Lollipop", "Kitkat",
                    "Tiramisu", "Gingerbread", "Cupcake", "IceCreamSandwichMr1",
                    "JellyBean", "IceCreamSandwich", "LollipopMr1", "M", "N",
                    "O", "P", "Q", "R", "S", "Sv2", "Base", "NMr1", "OMr1",
                    "JellyBeanMr1", "JellyBeanMr2", "Donut", "Froyo",
                    "GingerbreadMr1", "EclairMr1", "UpsideDownCake", "Honeycomb",
                    "Eclair01", "KitkatWatch", "Base11", "Eclair",
                ] + (["VanillaIceCream"] if int(p["sdk"]) >= 35 else []),
                "SDK_INT": int(p["sdk"]),
                "PREVIEW_SDK_FINGERPRINT": "REL",
                "DEVICE_INITIAL_SDK_INT": int(p.get("initial_sdk") or 30),
                "PREVIEW_SDK_INT": 0,
                "SDK": str(p["sdk"]),
                "INCREMENTAL": p["incremental"],
            },
            "RADIO": p["radio"],
            "TAG": "Build",
            "UNKNOWN": "unknown",
            "IS_EMULATOR": False,
            "SKU": p["sku"],
            "TAGS": p["tags"],
        }
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))

    # -- public summary --------------------------------------------------
    def summary(self) -> dict:
        return {
            "seed": self.seed,
            "model_preset": self.model_preset,
            "display_label": self.display_label,
            "short_label": self.short_label,
            "region": self.params.get("region") or "global",
            "env_region": getattr(self, "env_region", "cn"),
            "channel": getattr(self, "channel", CHANNEL),
            "fingerprint_mode": getattr(self, "fingerprint_mode", "diverse"),
            "uis": getattr(self, "uis", "light"),
            "ip": getattr(self, "ip", self.params["ip"]),
            "router_mac": getattr(self, "router_mac", self.params["mac"]),
            "battery_level": getattr(self, "battery_level", self.params["battery_level"]),
            "usb_config": getattr(self, "usb_config", "mtp"),
            "model": self.params["model"],
            "device": self.params["device"],
            "brand": self.params["brand"],
            "manufacturer": self.params["manufacturer"],
            "cpu_name": self.cpu_name,
            "soc_model": self.params["soc_model"],
            "renderer": self.params["renderer"],
            "ram_gb": _round_memory_gb(int(self.params["mem_total"])),
            "storage_gb": _round_storage_gb(int(self.params["storage_total"])),
            "refresh_rate": int(round(float(self.params.get("refresh_rate") or 90.0))),
            "android": self.params["release"],
            "sdk": self.params["sdk"],
            "android_version_override": getattr(self, "android_version_override", None) or "",
            "build_id": self.params["build_id"],
            "fingerprint": self.params["fingerprint"],
            "user_agent": self.xhs_user_agent,
            "device_id": self.device_id,
            "x110": self.x110,
            "x180": self.x180,
            "android_id": self.android_id,
            "gid": self.gid,
            "width": self.params["width"],
            "height": self.params["height"],
            "density": self.params["density"],
            "boot_time_ms": self.boot_time_ms,
            "build_time_ms": self.build_time_ms,
            "now_ms": self.now_ms,
        }


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def _build_all_fields(dev: VirtualDevice, now_ms: int | None = None,
                      gid: str | None = None) -> dict:
    now = dev.now_ms if now_ms is None else int(now_ms)
    d = copy.deepcopy(dev.static)
    g = gid or ""
    d["x44"] = now
    d["x260"] = now
    d["x289"] = now
    d["x186"] = max(dev.start_ms + 100, min(now, now - 2727))
    d["x187"] = max(dev.start_ms + 200, min(now, now - 98123))
    d["x145"] = {"com.xingin.xhs": g}
    d["x146"] = g
    x282 = d["x282"]
    x282["x1"] = dev.start_ms
    x282["x3"] = max(dev.start_ms, now - 1123)
    x282["x4"] = max(x282["x3"], now - 90)
    x282["x8"] = now // 1000
    return d


def build_register_plain(dev: VirtualDevice, gid: str | None = None) -> dict:
    """21-key anonymous register plaintext, or 22 keys with x145 when gid set."""
    allf = _build_all_fields(dev, dev.now_ms, gid)
    out = {k: copy.deepcopy(allf[k]) for k in REGISTER_KEYS}
    if gid:
        out["x145"] = {PKG: gid}
    return out


def build_profile_plain(dev: VirtualDevice, gid: str | None = None,
                        logged_in: bool = False, **overrides) -> dict:
    """199-key guest profile plaintext; 200 keys (+x124) when logged_in."""
    allf = _build_all_fields(dev, dev.now_ms, gid)
    if logged_in:
        allf["x124"] = dev.webview_ua
        allf["x208"] = {"c": 16, "d": -1, "f": 0, "s": 4098,
                        "t": int(getattr(dev, "x208_t", 0)), "tt": [1]}
    else:
        allf["x208"] = {"c": 0, "d": 0, "f": 0, "s": 4098, "t": 0, "tt": []}
        # Guest profile aligns with the captured guest profile shapes:
        #   * x185 is the 16-char real profile constant (mua keeps its own
        #     15-char constant from build_mua_inner_plain).
        #   * x227 carries the 2-entry cert subject list (the 3rd entry,
        #     "CN=*.rnote.com", only shows up after login).
        allf["x185"] = X185_PROFILE_CONST
        allf["x227"] = list(allf["x227"])[:2]
    out = allf
    if overrides:
        out.update(overrides)
    if not logged_in and "x124" not in overrides:
        out.pop("x124", None)
    return out


def build_prb_plain(dev: VirtualDevice, now_ms: int | None = None,
                    rng: random.Random | None = None) -> dict:
    """9-key sensor probe plaintext with plausible physical ranges."""
    now = dev.now_ms if now_ms is None else int(now_ms)
    r = rng if rng is not None else dev._rng("prb:%d" % now)
    et = int(now)
    st = et - 20009

    # Per-device resting tilt (keeps |g| ~= 9.81 m/s^2 and gz within 9.55..9.81),
    # magnetometer vector, and ambient barometric pressure.
    base_gx = r.uniform(-1.1, 1.1)
    base_gy = r.uniform(-1.1, 1.1)
    base_gz = max(9.55, (9.81 ** 2 - base_gx ** 2 - base_gy ** 2) ** 0.5)
    base_mx = r.uniform(-42.0, 42.0)
    base_my = r.uniform(-42.0, 42.0)
    base_mz = r.uniform(-42.0, 42.0)
    base_p = r.uniform(996.0, 1028.0)

    def accel_triples(n, gz_offset=0.0):
        out = []
        for _ in range(n):
            out.append([
                round(base_gx + r.uniform(-0.004, 0.004), 12),
                round(base_gy + r.uniform(-0.004, 0.004), 12),
                round(base_gz + gz_offset + r.uniform(-0.008, 0.008), 12),
            ])
        return out

    a = accel_triples(17, 0.025)
    g = accel_triples(16, 0.0)
    m = [[round(base_mx + r.uniform(-1.0, 1.0), 9),
          round(base_my + r.uniform(-0.9, 0.9), 9),
          round(base_mz + r.uniform(-0.9, 0.9), 9)] for _ in range(17)]
    p = [round(base_p + r.uniform(-0.05, 0.05), 9) for _ in range(18)]

    # Touch trajectory: 4 down/up pairs, monotone timestamps, coords inside
    # the virtual display.
    w = float(dev.params["width"])
    h = float(dev.params["height"])
    t = []
    offset = int(st)
    for i in range(4):
        bx = round(r.uniform(0.10, 0.45) * w, 1)
        cx = round(r.uniform(0.45, 0.90) * h, 1)
        gy = round(r.uniform(0.10, 0.45) * w, 1)
        cy = round(r.uniform(0.45, 0.90) * h, 1)
        for up, e in ((0, 1.0), (1, 0.0)):
            offset += int(r.randrange(300, 3000))
            b = bx if up == 0 else gy
            c = cx if up == 0 else cy
            t.append({
                "a": up,
                "b": float(b),
                "c": float(c),
                "d": 1.0,
                "e": float(e),
                "f": -1,
                "g": offset,
                "h": offset * 1000,
                "i": [1],
                "j": 4098,
                "k": 0,
            })
    out = {
        "a": a,
        "et": et,
        "g": g,
        "l": [],
        "m": m,
        "p": p,
        "st": int(st),
        "t": t,
        "tp": "1",
    }
    return out


def build_mua_inner_plain(dev: VirtualDevice, now_ms: int | None = None,
                          gid: str | None = None, **overrides) -> dict:
    """96-key x-mini-mua inner plaintext (x131='0', x305=-3, ...)."""
    allf = _build_all_fields(dev, now_ms, gid)
    out = {k: copy.deepcopy(allf[k]) for k in MUA_KEYS}
    out["x185"] = X185_MUA_CONST  # real mua constant (15 chars, 11/11 samples)
    out["x186"] = -1
    out["x187"] = -1
    out["x98"] = "0"
    out["x146"] = gid or ""
    if overrides:
        out.update(overrides)
    return out


# ---------------------------------------------------------------------------
# Device constraint validation (FP-RISK)
# ---------------------------------------------------------------------------

def _is_ipv4(value: str) -> bool:
    parts = str(value).split(".")
    return len(parts) == 4 and all(
        p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _is_private_ipv4(value: str) -> bool:
    if not _is_ipv4(value):
        return False
    parts = str(value).split(".")
    a, b = int(parts[0]), int(parts[1])
    return a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31)


def _expected_x128_config(dev: VirtualDevice) -> str:
    p = dev.params
    return (
        "config: {loc}-ldltr-sw{s}dp-w{w}dp-h{h}dp-normal-long-"
        "notround-widecg-highdr-port-notnight-{dpi}dpi-finger-keysexposed-"
        "nokeys-navhidden-nonav-{ph}x{px}-v{sdk}\nabi: {abi}\n".format(
            loc=getattr(dev, "locale_tag", "b+zh+Hans+CN"),
            s=p["sw_dp"], w=p["w_dp"], h=p["h_dp"], dpi=p["density"],
            ph=int(round(p["height"] * 0.9137)), px=int(p["width"]),
            sdk=p["sdk"], abi=p["abi_string"]))


def _x274_cert_errors(item, idx: int) -> list[str]:
    errs: list[str] = []
    if not isinstance(item, dict) or not isinstance(item.get("k"), str):
        return ["x274.c[%d] must be {'k': <base64 DER>}" % idx]
    try:
        der = base64.b64decode(item["k"], validate=True)
    except Exception as exc:
        return ["x274.c[%d] invalid base64: %s" % (idx, exc)]
    if not der.startswith((b"\x30\x82", b"\x30\x81")):
        errs.append("x274.c[%d] DER is not a SEQUENCE (MII...)" % idx)
    try:
        from cryptography import x509
    except Exception as exc:
        errs.append("x274.c[%d] cryptography unavailable: %s" % (idx, exc))
        return errs
    try:
        cert = x509.load_der_x509_certificate(der)
        _ = cert.serial_number
        _ = cert.subject.rfc4514_string()
        _ = cert.issuer.rfc4514_string()
        if cert.not_valid_after_utc <= cert.not_valid_before_utc:
            errs.append("x274.c[%d] not_valid_after <= not_valid_before" % idx)
        _ = cert.public_key()
        if cert.serial_number <= 0:
            errs.append("x274.c[%d] serial_number must be positive" % idx)
    except Exception as exc:
        errs.append("x274.c[%d] unparsable X.509: %s: %s" % (
            idx, type(exc).__name__, exc))
    return errs


def validate_device_constraints(dev: "VirtualDevice", logged_in: bool = False) -> list[str]:
    """Return the list of violated fingerprint constraints ([] == PASS)."""
    p = dev.params
    errs: list[str] = []
    prof = build_profile_plain(dev, gid=dev.gid, logged_in=logged_in)

    # 1. x274.c: 4-level DER X.509 KeyStore TEE certificate chain.
    x274 = prof.get("x274")
    if not isinstance(x274, dict) or x274.get("a") != 103:
        errs.append("x274.a must be 103")
    chain = x274.get("c") if isinstance(x274, dict) else None
    if not isinstance(chain, list) or len(chain) != 4:
        errs.append("x274.c must contain 4 certificates")
    else:
        for i, item in enumerate(chain):
            errs.extend(_x274_cert_errors(item, i))

    # 2. x208: guest cold-start descriptor vs logged-in descriptor.
    x208 = prof.get("x208")
    if not isinstance(x208, dict):
        errs.append("x208 must be a dict")
    elif logged_in:
        if not (isinstance(x208.get("c"), int) and x208["c"] > 0
                and x208.get("d") == -1 and x208.get("f") == 0
                and x208.get("s") == 4098
                and isinstance(x208.get("t"), int) and x208["t"] > 0
                and x208.get("tt") == [1]):
            errs.append("x208 login shape invalid: %r" % (x208,))
    else:
        expected = {"c": 0, "d": 0, "f": 0, "s": 4098, "t": 0, "tt": []}
        if x208 != expected:
            errs.append("x208 guest shape %r != %r" % (x208, expected))

    # 3. x247: per-cluster load fractions inside [0.0, 100.0].
    x247 = prof.get("x247")
    if not isinstance(x247, dict) or set(x247) != {str(i) for i in range(6)}:
        errs.append("x247 must be a dict with keys 0..5")
    else:
        for key in sorted(x247):
            val = x247[key]
            if (isinstance(val, bool) or not isinstance(val, (int, float))
                    or not (0.0 <= float(val) <= 100.0)):
                errs.append("x247[%s]=%r outside [0.0, 100.0]" % (key, val))

    # 4. Display geometry and x128 config string aligned to the preset.
    try:
        width = int(p["width"])
        height = int(p["height"])
        density = int(p["density"])
        sw_dp = int(p["sw_dp"])
        w_dp = int(p["w_dp"])
        if prof.get("x30") != "%d,%d,%d" % (width, height, density):
            errs.append("x30 != width,height,density (%r)" % (prof.get("x30"),))
        expected_sw = round(width * 160.0 / density)
        if abs(sw_dp - w_dp) > 1:
            errs.append("w_dp %d != sw_dp %d" % (w_dp, sw_dp))
        if abs(sw_dp - expected_sw) > 1:
            errs.append("sw_dp %d inconsistent with %dx%d@%d (expected ~%d)" % (
                sw_dp, width, height, density, expected_sw))
        cfg = prof.get("x128")
        expected_cfg = _expected_x128_config(dev)
        if cfg != expected_cfg:
            errs.append("x128 != preset config (%r vs %r)" % (
                str(cfg)[:80], expected_cfg[:80]))
    except Exception as exc:
        errs.append("display/x128 validation error: %s" % exc)

    # 5. x314: private LAN IPv4, gateway, DNS, Wi-Fi band and DHCP lease.
    x314 = prof.get("x314")
    if not isinstance(x314, dict) or not isinstance(x314.get("d"), str):
        errs.append("x314 missing or malformed")
    else:
        desc = x314["d"]
        m = re.match(
            r"^ipaddr (\S+) gateway (\S+) netmask 0\.0\.0\.0 dns1 (\S+) "
            r"dns2 0\.0\.0\.0 DHCP server (\S+) lease (\d+) seconds$", desc)
        if not m:
            errs.append("x314.d malformed: %r" % (desc[:80],))
        else:
            ipaddr, gateway, dns1, dhcp_server, lease = m.groups()
            if not _is_private_ipv4(ipaddr):
                errs.append("x314 ipaddr %s is not a private IPv4" % ipaddr)
            if not _is_private_ipv4(gateway):
                errs.append("x314 gateway %s is not a private IPv4" % gateway)
            if ipaddr.rsplit(".", 1)[0] != gateway.rsplit(".", 1)[0]:
                errs.append("x314 ip/gateway different subnets (%s/%s)" % (
                    ipaddr, gateway))
            if not gateway.endswith(".1"):
                errs.append("x314 gateway %s is not .1" % gateway)
            if not _is_ipv4(dns1):
                errs.append("x314 dns1 %s malformed" % dns1)
            if dhcp_server != gateway:
                errs.append("x314 DHCP server %s != gateway %s" % (
                    dhcp_server, gateway))
            if int(lease) != int(x314.get("l", -1)):
                errs.append("x314 lease %s != l %r" % (lease, x314.get("l")))
            if int(lease) not in _DHCP_LEASES:
                errs.append("x314 lease %s not in %s" % (
                    lease, list(_DHCP_LEASES)))
        if int(x314.get("f", 0)) not in _WIFI_FREQS:
            errs.append("x314 frequency %r not in _WIFI_FREQS" % (x314.get("f"),))
        if x314.get("s") != 2:
            errs.append("x314.s must be 2 (wifi)")

    # 6. Cross-endpoint SHARED_DEVICE_KEYS consistency.
    gid = dev.gid
    reg = build_register_plain(dev, gid=gid)
    mua = build_mua_inner_plain(dev, now_ms=dev.now_ms, gid=gid)
    for key in SHARED_DEVICE_KEYS:
        values = []
        if key in reg:
            values.append(("register", reg[key]))
        if key in prof:
            values.append(("profile", prof[key]))
        if key in mua:
            values.append(("mua", mua[key]))
        if len(values) >= 2:
            serialised = {json.dumps(v, sort_keys=True, ensure_ascii=False)
                          for _, v in values}
            if len(serialised) != 1:
                errs.append("SHARED_DEVICE_KEYS %s inconsistent across %s" % (
                    key, [name for name, _ in values]))
    if reg.get("x110") != dev.x110 or prof.get("x110") != dev.x110:
        errs.append("x110 not wired to device identity")
    if reg.get("x145") != {PKG: gid}:
        errs.append("register x145 gid mismatch")
    return errs


# ---------------------------------------------------------------------------
# MODEL_PRESETS consistency / legal-range validation (all 10 presets)
# ---------------------------------------------------------------------------

_PRESET_REQUIRED_FIELDS = (
    "brand", "manufacturer", "model", "device", "product", "board",
    "soc_model", "soc_manufacturer", "cpu_name", "cpu_core", "cpu_arch",
    "cpu_abi", "cpu_abi2", "abi_string", "supported_abis", "supported_64",
    "supported_32", "sdk", "release", "density", "width", "height",
    "w_dp", "h_dp", "sw_dp", "renderer", "gpu_vendor", "kernel_release",
    "kernel_version", "fingerprint", "keyboard", "sensor_vendor",
    "network", "ip", "gateway", "dns", "mac", "certs",
)

_SDK_RELEASE = {11: (30,), 12: (31, 32), 13: (33,), 14: (34,), 15: (35,)}
_GPU_VENDOR_BY_RENDERER = (
    ("Adreno", "Qualcomm"),
    ("Mali", "ARM"),
    ("Immortalis", "ARM"),
    ("Maleoon", "Huawei"),
    ("Xclipse", "Samsung"),
)


def _fp_release_rules(fp: str, p: dict, errs: list[str]) -> None:
    """Validate ``brand/product/device:release/id/incremental:type/tags``."""
    parts = fp.split("/")
    if len(parts) != 6 or ":" not in parts[2] or ":" not in parts[4]:
        errs.append("fingerprint not in brand/product/device:rel/id/incr:type/tags form: %r" % fp)
        return
    brand, product, dev_rel, build_id, incr_type, tags = parts
    device, rel = dev_rel.split(":", 1)
    incr, btype = incr_type.split(":", 1)
    fields = (
        ("brand", brand, p["brand"]),
        ("product", product, p["product"]),
        ("device", device, p["device"]),
        ("release", rel, p["release"]),
        ("build_id", build_id, p["build_id"]),
        ("incremental", incr, p["incremental"]),
        ("build_type", btype, p["build_type"]),
    )
    for name, got, want in fields:
        if got != want:
            errs.append("fingerprint.%s=%r != preset %s=%r" % (name, got, name, want))
    if btype not in ("user", "userdebug", "eng", "test-keys"):
        errs.append("fingerprint build_type %r invalid" % btype)
    if tags != str(p.get("tags", "release-keys")):
        errs.append("fingerprint tags=%r != preset tags=%r" % (tags, p.get("tags")))


def validate_preset_params(preset_name: str, p: dict) -> list[str]:
    """Validate one preset dict for internal consistency and legal ranges."""
    errs: list[str] = []
    missing = [k for k in _PRESET_REQUIRED_FIELDS if k not in p]
    if missing:
        errs.append("%s: missing fields %s" % (preset_name, missing))
        return errs

    # -- display geometry / density -------------------------------------
    w, h, d = int(p["width"]), int(p["height"]), int(p["density"])
    w_dp, h_dp, sw_dp = int(p["w_dp"]), int(p["h_dp"]), int(p["sw_dp"])
    if not (320 <= d <= 700 and d % 10 == 0):
        errs.append("%s: density=%d outside 320..700 (10dpi steps)" % (preset_name, d))
    if not (720 <= w <= 1600 and 1280 <= h <= 3400):
        errs.append("%s: resolution %dx%d outside sane phone range" % (preset_name, w, h))
    if w % 2 or h % 2:
        errs.append("%s: resolution %dx%d must be even" % (preset_name, w, h))
    ratio = h / float(w)
    if not (1.9 <= ratio <= 2.4):
        errs.append("%s: aspect ratio %.3f outside [1.9, 2.4]" % (preset_name, ratio))
    calc_w = round(w / float(d) * 160)
    calc_h = round(h / float(d) * 160)
    if abs(w_dp - calc_w) > 1:
        errs.append("%s: w_dp=%d != round(w/d*160)=%d" % (preset_name, w_dp, calc_w))
    if sw_dp > w_dp or sw_dp != w_dp:
        errs.append("%s: sw_dp=%d must equal w_dp=%d" % (preset_name, sw_dp, w_dp))
    if not (calc_h - 110 <= h_dp <= calc_h):
        errs.append("%s: h_dp=%d outside [calc_h-110, calc_h]=[%d,%d]" % (
            preset_name, h_dp, calc_h - 110, calc_h))
    if not (320 <= sw_dp <= 480):
        errs.append("%s: sw_dp=%d outside 320..480" % (preset_name, sw_dp))
    if not (640 <= h_dp <= 1000):
        errs.append("%s: h_dp=%d outside 640..1000" % (preset_name, h_dp))

    # -- android version / sdk / security patch --------------------------
    sdk, rel = int(p["sdk"]), int(str(p["release"]).split(".")[0])
    allowed = _SDK_RELEASE.get(rel)
    if not allowed or sdk not in allowed:
        errs.append("%s: sdk=%d inconsistent with Android %d" % (preset_name, sdk, rel))
    rel_num = {"11": 11, "12": 12, "13": 13, "14": 14, "15": 15}.get(str(p["release"]), rel)
    for key in ("security_patch", "build_date"):
        val = str(p.get(key, ""))
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", val):
            errs.append("%s: %s=%r not YYYY-MM-DD" % (preset_name, key, val))
        try:
            dd = datetime.date.fromisoformat(val)
        except ValueError:
            errs.append("%s: %s=%r invalid calendar date" % (preset_name, key, val))
            continue
        if dd < datetime.date(2021, 1, 1) or dd > datetime.date(2026, 12, 31):
            errs.append("%s: %s=%s outside 2021-01-01..2026-12-31" % (preset_name, key, val))
    sp, bd = str(p.get("security_patch", "")), str(p.get("build_date", ""))
    if sp and bd and sp > bd:
        errs.append("%s: security_patch=%s is after build_date=%s" % (preset_name, sp, bd))

    # -- fingerprint string vs preset fields -----------------------------
    _fp_release_rules(str(p["fingerprint"]), p, errs)

    # -- kernel release ---------------------------------------------------
    kr = str(p["kernel_release"])
    m = re.match(r"^(\d+)\.(\d+)\.", kr)
    if not m:
        errs.append("%s: kernel_release %r unparsable" % (preset_name, kr))
    else:
        kmaj, kmin = int(m.group(1)), int(m.group(2))
        if (kmaj, kmin) < (4, 14):
            errs.append("%s: kernel %d.%d too old (>= 4.14)" % (preset_name, kmaj, kmin))
        am = re.search(r"-android(\d+)", kr)
        if am and int(am.group(1)) > rel_num:
            errs.append("%s: kernel tag android%s newer than Android %s" % (
                preset_name, am.group(1), p["release"]))
    if not str(p["kernel_version"]).startswith("#1 SMP PREEMPT"):
        errs.append("%s: kernel_version %r unexpected" % (preset_name, p["kernel_version"]))

    # -- ABI / CPU --------------------------------------------------------
    abis = list(p["supported_abis"])
    if p["abi_string"] != ",".join(abis):
        errs.append("%s: abi_string %r != join(supported_abis) %r" % (
            preset_name, p["abi_string"], ",".join(abis)))
    for key in ("cpu_abi", "cpu_abi2"):
        if key == "cpu_abi2" and p[key] == "armv8l":
            # ro.product.cpu.abi2 is the legacy 32-bit prop; "armv8l" is the
            # common value on arm64 phones even though it is not enumerated
            # in SUPPORTED_ABIS.
            continue
        if p[key] not in abis:
            errs.append("%s: %s=%r not in supported_abis %s" % (
                preset_name, key, p[key], abis))
    if list(p["supported_64"]) != ["arm64-v8a"] or "arm64-v8a" not in abis:
        errs.append("%s: supported_64 must be ['arm64-v8a'] present in abis" % preset_name)
    if p["cpu_arch"] not in ("armv8l", "aarch64", "armv7l"):
        errs.append("%s: cpu_arch=%r invalid" % (preset_name, p["cpu_arch"]))
    if not str(p["cpu_core"]).startswith("AArch64 Processor rev "):
        errs.append("%s: cpu_core=%r malformed" % (preset_name, p["cpu_core"]))
    if int(p["cpu_count"]) not in (8, 9, 10, 12):
        errs.append("%s: cpu_count=%r outside (8, 9, 10, 12)" % (preset_name, p["cpu_count"]))
    soc_man = str(p["soc_manufacturer"])
    cpu_name = str(p["cpu_name"])
    man_words = {
        "Qualcomm": ("Qualcomm",),
        "MediaTek": ("Mediatek", "MediaTek"),
        "Mediatek": ("Mediatek", "MediaTek"),
        "HiSilicon": ("HiSilicon", "Kirin"),
        "Google": ("Google", "Tensor"),
        "Samsung": ("Samsung", "Exynos", "S5E"),
    }.get(soc_man, (soc_man,))
    if not any(w.lower() in cpu_name.lower() for w in man_words):
        errs.append("%s: cpu_name=%r does not name soc_manufacturer %r" % (
            preset_name, cpu_name, soc_man))
    if not str(p["soc_model"]).strip():
        errs.append("%s: empty soc_model" % preset_name)

    # -- GPU ---------------------------------------------------------------
    renderer, gpu_vendor = str(p["renderer"]), str(p["gpu_vendor"])
    expect_vendor = None
    for needle, vendor in _GPU_VENDOR_BY_RENDERER:
        if needle.lower() in renderer.lower():
            expect_vendor = vendor
            break
    if expect_vendor is None:
        errs.append("%s: renderer=%r not a known mobile GPU family" % (preset_name, renderer))
    elif expect_vendor != gpu_vendor:
        errs.append("%s: gpu_vendor=%r mismatches renderer %r (expected %r)" % (
            preset_name, gpu_vendor, renderer, expect_vendor))

    # -- language / keyboard / sensors ------------------------------------
    if not str(p["keyboard"]).count(".") >= 2 or " " in str(p["keyboard"]):
        errs.append("%s: keyboard=%r malformed" % (preset_name, p["keyboard"]))
    if not str(p["sensor_vendor"]).strip():
        errs.append("%s: empty sensor_vendor" % preset_name)
    if not isinstance(p.get("input_device_names"), list) or len(p["input_device_names"]) < 3:
        errs.append("%s: input_device_names missing/too short" % preset_name)

    # -- network ------------------------------------------------------------
    if str(p.get("network")) not in ("wifi",):
        errs.append("%s: network=%r must be 'wifi'" % (preset_name, p.get("network")))
    ip, gw, dns = str(p.get("ip")), str(p.get("gateway")), str(p.get("dns"))
    if not _is_private_ipv4(ip):
        errs.append("%s: ip=%r not private IPv4" % (preset_name, ip))
    if not _is_private_ipv4(gw):
        errs.append("%s: gateway=%r not private IPv4" % (preset_name, gw))
    if ip.split(".")[:3] != gw.split(".")[:3] or not gw.endswith(".1"):
        errs.append("%s: gateway %s/ip %s not in same /24 (.1)" % (preset_name, gw, ip))
    if not _is_ipv4(dns) or _is_private_ipv4(dns):
        errs.append("%s: dns=%r not a public IPv4" % (preset_name, dns))
    if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", str(p.get("mac", ""))):
        errs.append("%s: mac=%r malformed" % (preset_name, p.get("mac")))
    if not isinstance(p.get("certs"), list) or len(p["certs"]) != 3:
        errs.append("%s: certs must be a 3-element list" % preset_name)
    return errs


def validate_preset_constraints(target=None) -> dict[str, list[str]]:
    """Return ``{preset_name: [errors]}`` for all presets (or one ``target``)."""
    names = [target] if isinstance(target, str) else sorted(MODEL_PRESETS)
    out: dict[str, list[str]] = {}
    for name in names:
        if name not in MODEL_PRESETS:
            out[name] = ["unknown preset %r" % (name,)]
            continue
        _n, params = _preset_params(name)
        out[name] = validate_preset_params(name, params)
    return out


# ---------------------------------------------------------------------------
# Schema validation
# ---------------------------------------------------------------------------

def _type_name(v) -> str:
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict):
        return "dict"
    if v is None:
        return "none"
    return type(v).__name__


def _compare_schema(name: str, got: dict, base: dict) -> list[str]:
    errs = []
    gk, bk = set(got), set(base)
    if gk != bk:
        errs.append("%s keyset mismatch: missing=%s extra=%s" % (
            name, sorted(bk - gk), sorted(gk - bk)))
    for k in sorted(gk & bk):
        tg, tb = _type_name(got[k]), _type_name(base[k])
        if tg != tb:
            errs.append("%s[%s] type %s != baseline %s" % (name, k, tg, tb))
    return errs


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate_schemas(tools_dir: Path | None = None, verbose: bool = False) -> dict:
    """Validate generated plaintexts against the five real captures + mua.

    Checks exact key-set equality, top-level value types, fixed aligned MUA
    fields, cross-endpoint shared fields over several presets/seeds, and
    lossless serialisation roundtrips through xhs_d_crypto / xhs_xminimua_tail.
    Raises AssertionError on any failure and returns a summary dict.
    """
    tools = Path(tools_dir) if tools_dir else TOOLS
    if str(Path(__file__).resolve().parent) not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    import xhs_d_crypto as DC
    import xhs_xminimua_tail as MT

    base_reg21 = _load_json(tools / "mitm_round4_1_register_122150_plain.json")
    base_reg22 = _load_json(tools / "mitm_round4_4_register_122229_plain.json")
    base_prof199 = _load_json(tools / "mitm_round4_2_profile_122201_plain.json")
    base_prof200 = _load_json(tools / "mitm_round4_5_profile_122232_plain.json")
    base_prb = _load_json(tools / "mitm_round4_3_prb_122224_plain.json")
    mua_dev = _load_json(tools / "mua_deflate_dev.json")
    base_mua = (json.loads(mua_dev["plaintext_json"])
                if isinstance(mua_dev.get("plaintext_json"), str)
                else mua_dev.get("plaintext_json"))
    if base_mua is None:
        base_mua = _load_json(tools / "mua_deflate_input_latest.bin")
    if isinstance(base_mua, str):
        base_mua = json.loads(base_mua)

    now = 1798172512618
    dev = VirtualDevice.generate(seed="t4-schema-seed",
                                 model_preset="pixel5_android14", now_ms=now)
    gid = dev.gid

    reg21 = build_register_plain(dev)
    reg22 = build_register_plain(dev, gid=gid)
    prof199 = build_profile_plain(dev, gid=None, logged_in=False)
    prof200 = build_profile_plain(dev, gid=gid, logged_in=True)
    prb = build_prb_plain(dev, now_ms=now, rng=random.Random(0x9570))
    mua = build_mua_inner_plain(dev, now_ms=now, gid=gid)

    errs = []
    errs += _compare_schema("register21", reg21, base_reg21)
    errs += _compare_schema("register22", reg22, base_reg22)
    errs += _compare_schema("profile199", prof199, base_prof199)
    errs += _compare_schema("profile200", prof200, base_prof200)
    errs += _compare_schema("prb", prb, base_prb)
    errs += _compare_schema("mua96", mua, base_mua)

    # Additional structural checks.
    if len(reg21) != 21 or "x145" in reg21:
        errs.append("register anonymous must have 21 keys without x145")
    if len(reg22) != 22 or "x145" not in reg22:
        errs.append("register logged-in must have 22 keys with x145")
    if reg22.get("x145") != {"com.xingin.xhs": gid}:
        errs.append("register x145 must be {'com.xingin.xhs': gid}")
    if len(prof199) != 199 or "x124" in prof199:
        errs.append("profile guest must have 199 keys without x124")
    if len(prof200) != 200 or "x124" not in prof200:
        errs.append("profile logged-in must have 200 keys with x124")
    if mua.get("x131") != "0" or mua.get("x305") != -3:
        errs.append("mua x131/x305 not aligned (0 / -3)")
    if mua.get("x301") != "ABSENT" or mua.get("x269") != 1230768000000:
        errs.append("mua x301/x269 not aligned (ABSENT / 1230768000000)")
    if len(mua) != _MUA_KEY_COUNT:
        errs.append("mua key count %d != %d" % (len(mua), _MUA_KEY_COUNT))
    if prb["t"] and _type_name(prb["t"][0]) != "dict":
        errs.append("prb touch entries must be dict")
    if base_prb.get("t"):
        tkeys = set(prb["t"][0])
        btkeys = set(base_prb["t"][0])
        if tkeys != btkeys:
            errs.append("prb touch keyset mismatch: %s" % sorted(tkeys ^ btkeys))
        for k in sorted(tkeys & btkeys):
            if _type_name(prb["t"][0][k]) != _type_name(base_prb["t"][0][k]):
                errs.append("prb touch[%s] type mismatch" % k)
    # monotonic timestamps / ranges
    if not (prb["st"] <= prb["et"]):
        errs.append("prb st must be <= et")
    if not all(prb["t"][i]["g"] < prb["t"][i + 1]["g"]
               for i in range(len(prb["t"]) - 1)):
        errs.append("prb touch timestamps must be strictly increasing")
    gz = prb["g"][0][2] if prb["g"] else 0.0
    if not (0.8 * 9.8 < abs(gz) < 1.2 * 9.8):
        errs.append("prb gravity z magnitude out of range")
    try:
        json.loads(mua["x97"])
    except Exception:
        errs.append("mua x97 is not valid JSON text")
    if "u" in ("x" + "145") and not isinstance(prof199["x145"], dict):
        errs.append("profile x145 must be dict")

    # Serialisation + crypto roundtrips.
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    k32 = hashlib.sha256(b"t4-validate-k").digest()
    rt_details = {}
    for name, obj in (("register21", reg21), ("register22", reg22),
                      ("profile199", prof199), ("profile200", prof200)):
        raw = dumps_compact(obj)
        ct = DC.encrypt_d(raw, key, iv)
        if DC.decrypt_d(ct, key, iv) != raw:
            errs.append("%s d encrypt/decrypt roundtrip failed" % name)
        rt_details[name] = {"plain": len(raw), "cipher": len(ct)}
    prb_raw = dumps_compact(prb)
    prb_ct = DC.encrypt_d(prb_raw, key, iv)
    prb_d = DC.build_prb_d(0, prb_ct, k32)
    mode, blobs = DC.parse_prb_d(prb_d)
    if mode != 0 or blobs[0] != k32 or blobs[1] != prb_ct:
        errs.append("prb d pack/unpack mismatch")
    if DC.decrypt_d(blobs[1], key, iv) != prb_raw:
        errs.append("prb d decrypt roundtrip failed")
    rt_details["prb"] = {"plain": len(prb_raw), "cipher": len(prb_ct),
                         "d_raw": len(prb_d)}
    mua_raw = dumps_compact(mua)
    tail = MT.build_tail(mua_raw, key, iv)
    back, _z = MT.decode_tail(tail, key, iv)
    if back != mua_raw:
        errs.append("mua tail roundtrip failed")
    rt_details["mua"] = {"plain": len(mua_raw), "tail": len(tail)}

    # Cross-endpoint shared-field consistency over several presets/seeds.
    cross_checked = 0
    for preset in sorted(MODEL_PRESETS):
        for seed in (1, "t4-cross-%s" % preset):
            d2 = VirtualDevice.generate(seed=seed, model_preset=preset, now_ms=now)
            g2 = d2.gid
            r2 = build_register_plain(d2, gid=g2)
            p2 = build_profile_plain(d2, gid=g2, logged_in=True)
            m2 = build_mua_inner_plain(d2, now_ms=now, gid=g2)
            cross_checked += 1
            for k in SHARED_DEVICE_KEYS:
                vals = []
                if k in r2:
                    vals.append(("register", r2[k]))
                if k in p2:
                    vals.append(("profile", p2[k]))
                if k in m2:
                    vals.append(("mua", m2[k]))
                if len({json.dumps(v, sort_keys=True) for _, v in vals}) != 1:
                    errs.append("shared %s inconsistent for %s/%s: %s" % (
                        k, preset, seed, [n for n, _ in vals]))
            # All overlapping common keys except the documented MUA overrides.
            for k in (set(r2) | set(m2)) & set(p2):
                if k in MUA_OVERRIDE_KEYS or k in ("x145", "x146"):
                    continue
                if k in r2 and r2[k] != p2[k]:
                    errs.append("register/profile %s mismatch (%s/%s)" % (k, preset, seed))
                if k in m2 and m2[k] != p2[k]:
                    errs.append("mua/profile %s mismatch (%s/%s)" % (k, preset, seed))
            # device_id / gid internal wiring
            if r2["x110"] != d2.x110 or p2["x110"] != d2.x110:
                errs.append("x110 not wired to device identity")
            if m2["x146"] != g2 or p2["x145"] != {PKG: g2}:
                errs.append("gid not wired into x145/x146")

    summary = {
        "baseline_keys": {
            "register21": len(base_reg21), "register22": len(base_reg22),
            "profile199": len(base_prof199), "profile200": len(base_prof200),
            "prb": len(base_prb), "mua96": len(base_mua),
        },
        "generated_keys": {
            "register21": len(reg21), "register22": len(reg22),
            "profile199": len(prof199), "profile200": len(prof200),
            "prb": len(prb), "mua96": len(mua),
        },
        "roundtrips": rt_details,
        "cross_endpoint_cases": cross_checked,
        "presets": sorted(MODEL_PRESETS),
        "errors": errs,
    }
    if errs:
        raise AssertionError("schema validation failed:\n  " + "\n  ".join(errs))
    if verbose:
        print(json.dumps(summary, ensure_ascii=False, indent=1))
    return summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", default=None, help="seed (int/str) for deterministic device")
    ap.add_argument("--preset", "--model-preset", dest="preset", default=DEFAULT_MODEL_PRESET,
                    choices=["random"] + sorted(MODEL_PRESETS))
    ap.add_argument("--android-version", "--os", dest="android_version", default=None,
                    help="override Android version (11, 12, 12L, 13, 14, 15 or API 30..35)")
    ap.add_argument("--now-ms", type=int, default=None)
    ap.add_argument("--validate", action="store_true",
                    help="run schema validation against all baseline captures")
    ap.add_argument("--json", action="store_true", help="print JSON")
    args = ap.parse_args(argv)

    if args.validate:
        summary = validate_schemas(verbose=False)
        print(json.dumps(summary, ensure_ascii=False, indent=1))
        return 0

    dev = VirtualDevice.generate(seed=args.seed, model_preset=args.preset,
                                 android_version=args.android_version,
                                 now_ms=args.now_ms)
    summary = dev.summary()
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=1))
    else:
        print("VirtualDevice seed=%r preset=%s" % (dev.seed, dev.model_preset))
        for k, v in summary.items():
            print("  %-16s %s" % (k, v))
        print("  register keys    : %d (gid -> %d)" % (
            len(build_register_plain(dev)), len(build_register_plain(dev, dev.gid))))
        print("  profile keys     : %d (logged_in -> %d)" % (
            len(build_profile_plain(dev)), len(build_profile_plain(dev, logged_in=True))))
        print("  prb keys         : %d" % len(build_prb_plain(dev)))
        print("  mua keys         : %d" % len(build_mua_inner_plain(dev, gid=dev.gid)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
