#!/usr/bin/env python3
"""FP-RISK Task FP-1C — offline verification of the fingerprint_mode full chain.

Covers seven assertion groups, completely offline (zero network, zero device,
zero Unicorn/Frida):

  1. mode_resolution   — explicit ``compat``/``diverse`` in both directions
                         override XHS_FINGERPRINT_COMPAT; CLI helper priority.
  2. presets_30_devices — 10 MODEL_PRESETS x 3 seeds (30 devices per combo)
                         across diverse/compat x cn/overseas: 0 constraint
                         violations, 4/4 x274 DER certs parse, x208 guest/login.
  3. mua_meta_and_headers — meta["s"] 128/64 lowercase hex, guest_coldstart
                         meta.t == GUEST_META_T vs per-seed meta.t, s2 sfa/kid
                         distribution + odd Thumb address, xy-common-params
                         uis/launch_id compat vs diverse, 5 x-mini headers +
                         shield generation + mua decrypt roundtrip.
  4. cross_endpoint_and_profile_source — one VirtualDevice + PureTinySigner
                         emits register/profile/mua/xy-common-params whose
                         shared fields are 100% identical.
  5. lifecycle_and_cli_zero_drift — 161 STABLE_DEVICE_KEYS zero drift after
                         repeated load + now_ms+3600s + reversed uis; and
                         PureTinyAdapter + normalize_session + OfflineSession
                         preserve fingerprint_mode without drift.
  6. x126_structure    — x126 is always 67 entries across all 10 presets; dex
                         members follow ART lexicographic order (classes10..19,
                         classes2, classes20..23, classes3..9); index 51 is the
                         static app_cache asset dex; sdk<=31 presets still reach
                         67; _make_jars consumes 0 RNG calls for every preset.
  7. offline_only      — unicorn and frida are never loaded.

Exit code 0 only when every check in every group passes.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import tempfile
import urllib.parse
from contextlib import contextmanager

_SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

import xhs_virtual_device as VD  # noqa: E402
import xhs_pure_tiny as T  # noqa: E402
import xhs_offline_client as C  # noqa: E402

from cryptography import x509  # noqa: E402

URL = "https://edith.xiaohongshu.com/api/sns/v1/system_service/config"
NOW_MS = 1798172512618
NOW_S = NOW_MS // 1000
GID = "6660f0a1b2c3d4e5f6a7b8c9d0e1f2a3"
UID = "00000000" + "ab" * 16
GUEST_X208 = {"c": 0, "d": 0, "f": 0, "s": 4098, "t": 0, "tt": []}
GROUPS = (
    "mode_resolution",
    "presets_30_devices",
    "mua_meta_and_headers",
    "cross_endpoint_and_profile_source",
    "lifecycle_and_cli_zero_drift",
    "x126_structure",
    "offline_only",
)


@contextmanager
def env_var(name: str, value: str | None):
    old = os.environ.get(name)
    try:
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
        yield
    finally:
        if old is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = old


class Runner:
    def __init__(self):
        self.group = "init"
        self.results: list[dict] = []
        self.errors: list[str] = []
        self.counters: dict[str, int] = {}

    def set_group(self, name: str) -> None:
        self.group = name

    def chk(self, name: str, cond: bool, detail: str = "") -> None:
        ok = bool(cond)
        self.results.append({
            "group": self.group, "name": name, "ok": ok,
            "detail": "" if ok else str(detail)[:400],
        })
        if not ok:
            msg = f"CHECK FAILED: {self.group}/{name}" + (f" ({str(detail)[:400]})" if detail else "")
            self.errors.append(msg)
            raise AssertionError(msg)


def _shim_for_signer(signer, gid=GID, logged_in=True, u=UID, launch_id="777777"):
    """Minimal ``build_signed_headers`` tiny object wrapping a PureTinySigner."""
    class _Shim:
        def __init__(self):
            self.signer = signer
            self.device = signer.device
            self.gid = gid
            self.logged_in = logged_in
            self.u = u
            self.launch_id = launch_id

        def sign(self, method, host, path, query="", body=b""):
            url = "https://" + (host or "") + (path or "/") + (("?" + query) if query else "")
            h = self.signer.sign_headers(
                method.upper(), url, body or b"", gid=self.gid, u=self.u,
                logged_in=self.logged_in, include_shield=False, now_ms=NOW_MS)
            return {k: v for k, v in h.items() if k.startswith("x-mini-")}

    return _Shim()


# ---------------------------------------------------------------------------
# 1. mode_resolution
# ---------------------------------------------------------------------------
def group_mode_resolution(r: Runner) -> None:
    r.set_group("mode_resolution")
    import xhs_offline_cli as cli

    r.chk("compat_flag_always_false", VD.fingerprint_compat_enabled() is False)
    for env_val in ("1", "0", None):
        with env_var("XHS_FINGERPRINT_COMPAT", env_val):
            r.chk(f"env_{env_val}_resolves_diverse", VD.resolve_fingerprint_mode(None) == "diverse")
            r.chk(f"explicit_diverse_{env_val}", VD.resolve_fingerprint_mode("diverse") == "diverse")
            r.chk(f"auto_resolves_diverse_{env_val}", VD.resolve_fingerprint_mode("auto") == "diverse")
            compat_rejected = False
            try:
                VD.resolve_fingerprint_mode("compat")
            except ValueError:
                compat_rejected = True
            r.chk(f"compat_rejected_{env_val}", compat_rejected)

    A = lambda fp=None: argparse.Namespace(fingerprint_mode=fp)  # noqa: E731
    with env_var("XHS_FINGERPRINT_COMPAT", "1"):
        r.chk("cli_diverse_default", cli._resolve_fp_mode(A(None), None) == "diverse")
        r.chk("cli_diverse_explicit", cli._resolve_fp_mode(A("diverse"), None) == "diverse")
        r.chk("cli_legacy_session_normalized_diverse",
              cli._resolve_fp_mode(A(None), {"fingerprint_mode": "compat"}) == "diverse")
        r.chk("cli_legacy_helper_diverse", cli._fingerprint_mode(A(None)) == "diverse")

    ad = cli.PureTinyAdapter(device_id="00000000-0000-3000-8000-000000000002",
                             seed="fp-mode-adapter-diverse", logged_in=True,
                             fingerprint_mode="diverse", model_preset=VD.DEFAULT_MODEL_PRESET)
    r.chk("adapter_mode_diverse",
          ad.fingerprint_mode == "diverse" and ad.signer.fingerprint_mode == "diverse"
          and ad.device.fingerprint_mode == "diverse" and ad.device.fingerprint_compat is False)


# ---------------------------------------------------------------------------
# 2. presets_30_devices
# ---------------------------------------------------------------------------
def group_presets_30_devices(r: Runner) -> None:
    r.set_group("presets_30_devices")
    presets = list(VD.MODEL_PRESETS.keys())
    preset_count = len(presets)
    r.chk("model_presets_count_ge_30", preset_count >= 30, str(presets))
    preset_errs = {k: v for k, v in VD.validate_preset_constraints().items() if v}
    r.chk("all_presets_param_constraints_0_errors", not preset_errs, str(preset_errs))
    devs_total = 0
    certs_total = 0
    certs_ok = 0
    combos = []
    mode = "diverse"
    for region, channel, holder in (("cn", "YingYongBao", "CN"),
                                    ("overseas", "GooglePlay", "US")):
        combo_devs = 0
        for preset in presets:
            for si in range(3):
                seed = f"fp-div|{mode}|{region}|{preset}|{si}"
                tag = f"{mode}|{region}|{preset}|{si}"
                dev = VD.VirtualDevice.generate(
                    seed=seed, model_preset=preset, fingerprint_mode=mode,
                    env_region=region, channel=channel, holder_ctry=holder)
                devs_total += 1
                combo_devs += 1

                r.chk(f"fp_mode_{tag}",
                      dev.fingerprint_mode == "diverse" and dev.fingerprint_compat is False,
                      f"mode={dev.fingerprint_mode} compat={dev.fingerprint_compat}")

                v_guest = VD.validate_device_constraints(dev)
                v_login = VD.validate_device_constraints(dev, logged_in=True)
                r.chk(f"validate_0_violations_{tag}",
                      not v_guest and not v_login,
                      f"guest={v_guest[:2]} login={v_login[:2]}")

                pg = VD.build_profile_plain(dev, logged_in=False)
                pl = VD.build_profile_plain(dev, logged_in=True)
                r.chk(f"x208_guest_{tag}",
                      pg.get("x208") == GUEST_X208, str(pg.get("x208")))
                x208l = pl.get("x208") or {}
                r.chk(f"x208_login_{tag}",
                      x208l.get("tt") == [1] and int(x208l.get("t") or 0) != 0
                      and x208l.get("s") == 4098,
                      str(x208l))

                certs = ((pl.get("x274") or {}).get("c") or [])
                r.chk(f"x274_4_certs_{tag}", len(certs) == 4,
                      f"len={len(certs)}")
                for ci, cert in enumerate(certs):
                    certs_total += 1
                    try:
                        der = base64.b64decode(cert.get("k") or "")
                        x509.load_der_x509_certificate(der)
                        ok = bool(der)
                        err = ""
                    except Exception as exc:  # noqa: BLE001
                        ok = False
                        err = f"{type(exc).__name__}: {exc}"
                    if ok:
                        certs_ok += 1
                    r.chk(f"x274_cert{ci}_{tag}", ok, err)
        combos.append({"mode": mode, "region": region, "devices": combo_devs})
        r.chk(f"combo_all_presets_{mode}_{region}", combo_devs == preset_count * 3,
              f"devices={combo_devs}")
    r.counters["presets_30_devices"] = {
        "presets": preset_count,
        "devices": devs_total, "combos": combos,
        "certs_parsed": certs_ok, "certs_total": certs_total,
    }
    r.chk("total_all_devices", devs_total == preset_count * 6, f"devices={devs_total}")
    r.chk("certs_all_parsed", certs_ok == certs_total == devs_total * 4,
          f"{certs_ok}/{certs_total}")

    # Two distinct random devices from the same preset have unique identities & runtime traits.
    du1 = VD.VirtualDevice.generate(seed="uniq-a", model_preset="xiaomi_15_android15")
    du2 = VD.VirtualDevice.generate(seed="uniq-b", model_preset="xiaomi_15_android15")
    pu1, pu2 = VD.build_profile_plain(du1, logged_in=True), VD.build_profile_plain(du2, logged_in=True)
    r.chk("distinct_seeds_unique_fingerprints",
          du1.device_id != du2.device_id and du1.android_id != du2.android_id
          and pu1["x110"] != pu2["x110"] and pu1["x240"] != pu2["x240"]
          and pu1["x247"] != pu2["x247"] and pu1["x274"] != pu2["x274"]
          and pu1["x38"] == 0 and pu1["x66"] != "adb" and pu1["x36"] != 2)

    # Android 11..15 explicit OS version overrides stay 100% consistent across all fields.
    for os_ver in ("11", "12", "12L", "13", "14", "15"):
        d_os = VD.VirtualDevice.generate(
            seed=f"fp-os-ov-{os_ver}", model_preset="pixel7_android14",
            android_version=os_ver, fingerprint_mode="diverse",
            env_region="overseas", channel="GooglePlay", holder_ctry="US")
        prof_os = VD.build_profile_plain(d_os, logged_in=True)
        b_os = json.loads(prof_os["x248"])
        exp = VD.ANDROID_OS_PROFILES[os_ver]
        r.chk(f"os_override_constraints_{os_ver}",
              not VD.validate_device_constraints(d_os, logged_in=True)
              and not VD.validate_preset_params(f"pixel7@{os_ver}", d_os.params),
              f"os={os_ver}")
        r.chk(f"os_override_sdk_release_ua_{os_ver}",
              b_os["VERSION"]["SDK_INT"] == exp["sdk"]
              and b_os["VERSION"]["RELEASE"] == exp["release"]
              and prof_os["x17"] == exp["sdk"]
              and prof_os["x16"] == exp["release"]
              and f"Android {exp['release']};" in d_os.xhs_user_agent
              and len(prof_os["x126"]) == 67,
              f"sdk={b_os['VERSION']['SDK_INT']} rel={b_os['VERSION']['RELEASE']}")


# ---------------------------------------------------------------------------
# 6. x126_structure
# ---------------------------------------------------------------------------
class _CountingRandom:
    """Stand-in RNG that records (never performs) any random consumption."""

    def __init__(self) -> None:
        self.calls = 0
        self.names: list[str] = []

    def randbytes(self, n: int) -> bytes:
        self.calls += 1
        self.names.append("randbytes")
        return b"\x00" * n

    def __getattr__(self, name: str):
        def _stub(*args, **kwargs):
            self.calls += 1
            self.names.append(name)
            return 0
        return _stub


X126_APP_CACHE_ASSET = "/data/user/0/com.xingin.xhs/app_cache/c4d121c215evx1s51d.dex"
# Suffixes after the "!classes" split, in ART lexicographic order.
X126_EXPECTED_DEX = (
    ["%d.dex" % n for n in range(10, 20)]
    + ["2.dex"]
    + ["%d.dex" % n for n in range(20, 24)]
    + ["%d.dex" % n for n in range(3, 10)]
)


def group_x126_structure(r: Runner) -> None:
    r.set_group("x126_structure")
    presets = list(VD.MODEL_PRESETS.keys())
    r.chk("x126_presets_ge_30", len(presets) >= 30, str(presets))
    sdk_le_31_presets = []
    mode = "diverse"
    for preset in presets:
        dev = VD.VirtualDevice.generate(
            seed=f"fp-x126|{mode}|{preset}", model_preset=preset,
            fingerprint_mode=mode, env_region="cn",
            channel="YingYongBao", holder_ctry="CN")
        prof = VD.build_profile_plain(dev, logged_in=False)
        jars = prof.get("x126") or []
        sdk = int(dev.params["sdk"])
        r.chk(f"x126_len67_{mode}_{preset}", len(jars) == 67,
              f"len={len(jars)}")
        dex = [j.rsplit("!classes", 1)[1] for j in jars if "base.apk!classes" in j]
        r.chk(f"x126_dex_art_lexicographic_{mode}_{preset}",
              len(dex) == 22 and dex == sorted(dex) and dex == X126_EXPECTED_DEX,
              str(dex))
        if len(dex) == 22 and "19.dex" in dex and "2.dex" in dex and "20.dex" in dex:
            r.chk(f"x126_dex_classes19_lt_classes2_lt_classes20_{mode}_{preset}",
                  dex.index("19.dex") < dex.index("2.dex") < dex.index("20.dex"),
                  "idx19=%d idx2=%d idx20=%d" % (
                      dex.index("19.dex"), dex.index("2.dex"), dex.index("20.dex")))
        if sdk > 31:
            r.chk(f"x126_index51_app_cache_asset_{mode}_{preset}",
                  len(jars) > 51 and jars[51] == X126_APP_CACHE_ASSET,
                  str(jars[51]) if len(jars) > 51 else "missing")
        else:
            sdk_le_31_presets.append(preset)
            r.chk(f"x126_sdk_le_31_len67_{mode}_{preset}",
                  sdk <= 31 and len(jars) == 67,
                  f"sdk={sdk} len={len(jars)}")
        counter = _CountingRandom()
        made = dev._make_jars(counter)
        r.chk(f"x126_make_jars_zero_rng_{mode}_{preset}",
              counter.calls == 0 and not counter.names and len(made) == 67,
              f"calls={counter.calls} names={counter.names[:5]} len={len(made)}")
    r.chk("x126_sdk_le_31_presets_covered", len(sdk_le_31_presets) >= 2,
          str(sdk_le_31_presets))


# ---------------------------------------------------------------------------
# 3. mua_meta_and_headers
# ---------------------------------------------------------------------------
def group_mua_meta_and_headers(r: Runner) -> None:
    r.set_group("mua_meta_and_headers")

    # meta["s"]: always 128 lowercase hex (diverse-only).
    s = T.PureTinySigner(seed="fp-s-meta-diverse", key_mode="ecdh",
                         s1_mode="mode0", fingerprint_mode="diverse")
    h = s.sign_headers("GET", URL, b"", now_ms=NOW_MS, include_shield=True)
    meta = T.FMT.decode_mua_header(h["x-mini-mua"])["meta"]
    s_val = meta.get("s") or ""
    r.chk("meta_s_len_diverse_128", len(s_val) == 128, f"len={len(s_val)}")
    r.chk("meta_s_lower_hex_diverse",
          bool(re.fullmatch(r"[0-9a-f]+", s_val)), s_val[:24])
    r.chk("meta_s_equals_signer_diverse", s_val == s.s_hex)

    # guest_coldstart=True + not logged_in -> GUEST_META_T.
    cold = T.PureTinySigner(seed="fp-cold-a", key_mode="ecdh", s1_mode="mode0",
                            fingerprint_mode="diverse", guest_coldstart=True)
    r.chk("coldstart_flag_stored", cold.guest_coldstart is True)
    h_cold = cold.sign_headers("GET", URL, b"", now_ms=NOW_MS, logged_in=False)
    meta_cold = T.FMT.decode_mua_header(h_cold["x-mini-mua"])["meta"]
    r.chk("coldstart_diverse_guest_meta_t", meta_cold.get("t") == GUEST_X208,
          str(meta_cold.get("t")))

    # Regular diverse guest_coldstart=False: per-seed meta.t (not GUEST_META_T) varies.
    sa = T.PureTinySigner(seed="fp-meta-seed-a", key_mode="ecdh", s1_mode="mode0",
                          fingerprint_mode="diverse")
    sb = T.PureTinySigner(seed="fp-meta-seed-b", key_mode="ecdh", s1_mode="mode0",
                          fingerprint_mode="diverse")
    ha = sa.sign_headers("GET", URL, b"", now_ms=NOW_MS, logged_in=False)
    hb = sb.sign_headers("GET", URL, b"", now_ms=NOW_MS, logged_in=False)
    ta = T.FMT.decode_mua_header(ha["x-mini-mua"])["meta"]["t"]
    tb = T.FMT.decode_mua_header(hb["x-mini-mua"])["meta"]["t"]
    r.chk("regular_diverse_meta_t_is_signer_meta_t",
          ta == sa._meta_t and tb == sb._meta_t and ta.get("tt") == [1],
          f"ta={ta} tb={tb}")
    r.chk("regular_diverse_meta_t_not_guest_shaped",
          ta != GUEST_X208 and tb != GUEST_X208 and ta.get("t") != 0,
          f"ta={ta}")
    r.chk("regular_diverse_meta_t_varies_per_seed", ta != tb, f"{ta} vs {tb}")

    # s2.sfa / s2.kid distribution + odd Thumb address constraint.
    div_sfas, div_kids = set(), set()
    for i in range(8):
        s = T.PureTinySigner(seed=f"fp-s2-div-{i}", key_mode="ecdh",
                             s1_mode="mode0", fingerprint_mode="diverse")
        h1 = s.sign_headers("GET", URL, b"", now_ms=NOW_MS)
        h2 = s.sign_headers("GET", URL, b"", now_ms=NOW_MS)
        m1 = T.FMT.decode_s2_map(h1["x-mini-s2"])
        m2 = T.FMT.decode_s2_map(h2["x-mini-s2"])
        r.chk(f"s2_diverse_odd_thumb_{i}",
              0x90000000 <= m1["sfa"] < 0xbf000000 and (m1["sfa"] & 1) == 1,
              hex(m1["sfa"]))
        r.chk(f"s2_diverse_kid_positive_{i}", 0 < m1["kid"] < 2 ** 32, str(m1["kid"]))
        r.chk(f"s2_diverse_per_proc_stable_{i}",
              m1["sfa"] == m2["sfa"] and m1["kid"] == m2["kid"],
              f"{hex(m1['sfa'])}/{hex(m2['sfa'])}")
        div_sfas.add(m1["sfa"])
        div_kids.add(m1["kid"])
    r.chk("s2_diverse_sfa_varies", len(div_sfas) >= 2, str(len(div_sfas)))
    r.chk("s2_diverse_kid_varies", len(div_kids) >= 2, str(len(div_kids)))

    # xy-common-params honours device uis & explicit launch_id.
    import xhs_offline_cli as cli
    ad = cli.PureTinyAdapter(
        device_id="11111111-2222-3333-4444-555555555566",
        gid=GID, seed="fp-cp-diverse", logged_in=True, u=UID,
        model_preset="pixel5_android14", uis="light",
        device_now_ms=NOW_MS, fingerprint_mode="diverse")
    r.chk("cp_adapter_uis_light_diverse", ad.device.uis == "light", str(ad.device.uis))
    h = C.build_signed_headers(
        ad, "GET", URL, b"", device_id=ad.device_id, sid="session.s1",
        id_token="idt", launch_id="777777", now_ms=NOW_MS,
        data_ctry="CN", holder_ctry="CN", active_ctry="CN",
        fingerprint_mode="diverse")
    cp = dict(urllib.parse.parse_qsl(h["xy-common-params"], keep_blank_values=True))
    r.chk("cp_diverse_uis_device", cp.get("uis") == "light", str(cp.get("uis")))
    r.chk("cp_diverse_launch_id_explicit",
          cp.get("launch_id") == "777777", str(cp.get("launch_id")))

    # 5 x-mini headers + shield + mua decrypt roundtrip.
    s = T.PureTinySigner(seed="fp-hdr-diverse", model_preset="xiaomi_14_android14",
                         key_mode="ecdh", s1_mode="mode0", gid=GID,
                         logged_in=True, u=UID, fingerprint_mode="diverse")
    h = s.sign_headers("GET", URL, b"", now_ms=NOW_MS, include_shield=True)
    for hk in ("x-mini-gid", "x-mini-s1", "x-mini-sig", "x-mini-s2",
               "x-mini-mua", "shield", "xy-platform-info"):
        r.chk(f"header_present_{hk}_diverse", bool(h.get(hk)), str(list(h.keys())))
    r.chk("header_gid_value_diverse", h.get("x-mini-gid") == GID)
    s1p = T.FMT.parse_s1_header(h["x-mini-s1"])
    r.chk("s1_mode0_diverse", s1p.get("mode") == 0 and bool(s1p.get("raw")),
          f"mode={s1p.get('mode')} rawlen={len(s1p.get('raw') or b'')}")
    r.chk("shield_prefix_diverse", str(h.get("shield", "")).startswith("XY"),
          str(h.get("shield", ""))[:12])
    mh = T.FMT.decode_mua_header(h["x-mini-mua"])
    r.chk("mua_meta_s_len_diverse", len(mh["meta"].get("s") or "") == 128)
    pt, _z = T.MT.decode_tail(mh["tail"], s.key16, s.iv16)
    inner = json.loads(pt.decode("utf-8"))
    expected = VD.build_mua_inner_plain(s.device, now_ms=NOW_MS, gid=GID)
    r.chk("mua_decrypt_roundtrip_diverse",
          VD.dumps_compact(inner) == VD.dumps_compact(expected)
          and len(inner) == 96,
          f"keys={len(inner)}")
    r.chk("mua_meta_canonical_diverse",
          T.FMT.encode_mua_header(mh["meta"], mh["tail"]) == h["x-mini-mua"])


# ---------------------------------------------------------------------------
# 4. cross_endpoint_and_profile_source
# ---------------------------------------------------------------------------
def group_cross_endpoint_and_profile_source(r: Runner) -> None:
    r.set_group("cross_endpoint_and_profile_source")
    combos = (
        ("diverse", "cn", "YingYongBao", "CN", "pixel5_android14"),
        ("diverse", "overseas", "GooglePlay", "US", "xiaomi_14_android14"),
        ("diverse", "cn", "YingYongBao", "CN", "huawei_mate60_pro"),
        ("diverse", "overseas", "GooglePlay", "US", "galaxy_s23_android14"),
    )
    for mode, region, channel, holder, preset in combos:
        tag = f"{mode}|{region}|{preset}"
        dev = VD.VirtualDevice.generate(
            seed=f"fp-cross|{tag}", model_preset=preset, now_ms=NOW_MS,
            env_region=region, channel=channel, holder_ctry=holder,
            fingerprint_mode=mode)
        signer = T.PureTinySigner(
            device=dev, gid=GID, logged_in=True, u=UID, key_mode="ecdh",
            s1_mode="mode0", fingerprint_mode=mode)

        r_url, r_hdrs, r_body = signer.build_register_request(
            dev=dev, gid=GID, login=True, include_shield=False, now_ms=NOW_MS)
        p_url, p_hdrs, p_body = signer.build_profile_request(
            dev=dev, gid=GID, logged_in=True, include_shield=False, now_ms=NOW_MS)
        renv = json.loads(r_body.decode("utf-8"))
        penv = json.loads(p_body.decode("utf-8"))
        rplain = json.loads(T.DC.decrypt_d(
            T.FMT.b64url_decode(renv["d"]), signer.key16, signer.iv16).decode("utf-8"))
        pplain = json.loads(T.DC.decrypt_d(
            T.FMT.b64url_decode(penv["d"]), signer.key16, signer.iv16).decode("utf-8"))

        mh = T.FMT.decode_mua_header(r_hdrs["x-mini-mua"])
        mplain = json.loads(T.MT.decode_tail(
            mh["tail"], signer.key16, signer.iv16)[0].decode("utf-8"))

        r.chk(f"register_plain_eq_device_{tag}",
              rplain == json.loads(VD.dumps_compact(
                  VD.build_register_plain(dev, gid=GID))), "register plaintext")
        r.chk(f"profile_plain_eq_device_{tag}",
              pplain == json.loads(VD.dumps_compact(
                  VD.build_profile_plain(dev, gid=GID, logged_in=True))),
              "profile plaintext")

        shared = sorted(set(rplain) & set(pplain) & set(mplain))
        r.chk(f"shared_fields_nonempty_{tag}", len(shared) >= 7, str(shared))
        bad = [k for k in shared
               if not (rplain[k] == pplain[k] == mplain[k])]
        r.chk(f"shared_fields_identical_{tag}", not bad,
              f"diverged={bad[:4]}")

        # Identity anchors across endpoints.
        r.chk(f"x180_register_profile_{tag}",
              rplain.get("x180") == pplain.get("x180") == dev.x180,
              f"r={rplain.get('x180')} p={pplain.get('x180')} dev={dev.x180}")
        r.chk(f"x185_profile_mua_{tag}",
              pplain.get("x185") == mplain.get("x185") == dev.x185,
              f"p={pplain.get('x185')} m={mplain.get('x185')} dev={dev.x185}")
        r.chk(f"x0_profile_mua_{tag}",
              pplain.get("x0") == mplain.get("x0") == "com.xingin.xhs")
        r.chk(f"profile_x274_source_{tag}",
              pplain.get("x274") == dev.static.get("x274"),
              "profile x274 differs from device source")
        r.chk(f"profile_x208_login_{tag}",
              (pplain.get("x208") or {}).get("tt") == [1],
              str(pplain.get("x208")))

        # Envelope shared fields (a/k/p/s/g) identical across register/profile.
        env_shared = ("a", "k", "p", "s", "v", "g")
        bad_env = [k for k in env_shared if renv.get(k) != penv.get(k)]
        r.chk(f"envelope_shared_identical_{tag}", not bad_env, f"{bad_env}")
        r.chk(f"envelope_e_device_id_{tag}",
              (renv.get("e") or {}).get("device_id") == dev.device_id
              and (penv.get("e") or {}).get("device_id") == dev.device_id,
              f"r={(renv.get('e') or {}).get('device_id')} p={(penv.get('e') or {}).get('device_id')} dev={dev.device_id}")
        r.chk(f"envelope_e_login_tt_{tag}",
              "tt" in (renv.get("e") or {}) and "tt" in (penv.get("e") or {}),
              "logged-in e must carry login tt")

        # xy-common-params from the same signer/device.
        shim = _shim_for_signer(signer, gid=GID, logged_in=True, u=UID,
                                launch_id="777777")
        ep = {"tz": "Asia/Shanghai" if region == "cn" else "America/Los_Angeles",
              "channel": channel, "origin_channel": channel,
              "overseas_channel": "0" if region == "cn" else "1",
              "lang": "zh-Hans" if region == "cn" else "en-rUS",
              "dlang": "zh" if region == "cn" else "en",
              "mlanguage": "zh_cn" if region == "cn" else "en_us"}
        h = C.build_signed_headers(
            shim, "GET", URL, b"", device_id=dev.device_id, sid="session.s1",
            id_token="", launch_id="777777", now_ms=NOW_MS,
            data_ctry="CN" if region == "cn" else "US",
            holder_ctry=holder, active_ctry="CN" if region == "cn" else "",
            did=dev.did if hasattr(dev, "did") else None,
            env_profile=ep, fingerprint_mode=mode)
        cp = dict(urllib.parse.parse_qsl(h["xy-common-params"], keep_blank_values=True))
        r.chk(f"cp_device_id_{tag}", cp.get("deviceId") == dev.device_id,
              f"{cp.get('deviceId')} vs {dev.device_id}")
        r.chk(f"cp_gid_{tag}", cp.get("gid") == GID, str(cp.get("gid")))
        r.chk(f"cp_cpu_name_{tag}", cp.get("cpu_name") == dev.cpu_name,
              f"{cp.get('cpu_name')} vs {dev.cpu_name}")
        r.chk(f"cp_channel_tz_{tag}",
              cp.get("channel") == channel and cp.get("tz") == ep["tz"],
              f"ch={cp.get('channel')} tz={cp.get('tz')}")
        want_uis = "dark" if mode == "compat" else str(dev.uis).strip().lower()
        r.chk(f"cp_uis_{tag}", cp.get("uis") == want_uis,
              f"{cp.get('uis')} vs {want_uis}")
        want_launch = str(NOW_S) if mode == "compat" else "777777"
        r.chk(f"cp_launch_id_{tag}", cp.get("launch_id") == want_launch,
              f"{cp.get('launch_id')} vs {want_launch}")
        r.chk(f"cp_matches_register_device_{tag}",
              cp.get("deviceId") == dev.device_id
              and cp.get("deviceId") == (renv.get("e") or {}).get("device_id")
              and cp.get("deviceId") == (penv.get("e") or {}).get("device_id"),
              "device_id consistency")


# ---------------------------------------------------------------------------
# 5. lifecycle_and_cli_zero_drift
# ---------------------------------------------------------------------------
def group_lifecycle_and_cli_zero_drift(r: Runner) -> None:
    r.set_group("lifecycle_and_cli_zero_drift")
    stable = tuple(VD.STABLE_DEVICE_KEYS)
    r.chk("stable_keys_count_161", len(stable) == 161, f"len={len(stable)}")
    presets = list(VD.MODEL_PRESETS.keys())
    for preset in presets:
        seed = f"fp-life|{preset}"
        dev = VD.VirtualDevice.generate(seed=seed, model_preset=preset,
                                        fingerprint_mode="diverse")
        prof = VD.build_profile_plain(dev, logged_in=True)
        missing = [k for k in stable if k not in prof]
        r.chk(f"stable_keys_present_{preset}", not missing, str(missing[:4]))
        rev_uis = "dark" if str(dev.uis).strip().lower() == "light" else "light"
        dev_reload = VD.VirtualDevice.generate(
            seed=seed, model_preset=preset, fingerprint_mode="diverse",
            now_ms=int(dev.now_ms) + 3600_000, uis=rev_uis)
        prof_reload = VD.build_profile_plain(dev_reload, logged_in=True)
        drifted = [k for k in stable if prof.get(k) != prof_reload.get(k)]
        r.chk(f"stable_161_zero_drift_reload_now_uis_{preset}", not drifted,
              f"drifted={drifted[:6]}")
        r.chk(f"reload_uis_reversed_{preset}",
              str(dev_reload.uis).strip().lower() == rev_uis
              and str(dev.uis).strip().lower() != rev_uis,
              f"{dev.uis}->{dev_reload.uis}")
        r.chk(f"reload_now_shifted_{preset}",
              int(dev_reload.now_ms) == int(dev.now_ms) + 3600_000,
              f"{dev.now_ms}->{dev_reload.now_ms}")

    # PureTinyAdapter + normalize_session + OfflineSession.as_dict() zero drift (diverse-only).
    import xhs_offline_cli as cli
    dev_id = "aaaaaaaa-bbbb-3ccc-8ddd-eeeeeeeeee22"
    ad = cli.PureTinyAdapter(device_id=dev_id, gid=GID, seed="fp-sess-diverse",
                             logged_in=True, u=UID, model_preset="pixel5_android14",
                             device_now_ms=NOW_MS, uis="light", fingerprint_mode="diverse")
    r.chk("adapter_chain_mode_diverse",
          ad.fingerprint_mode == "diverse" and ad.signer.fingerprint_mode == "diverse"
          and ad.device.fingerprint_mode == "diverse")
    raw_session = {
        "sid": "sess-fp-diverse", "id_token": "idt-fp",
        "ssk_b64": base64.b64encode(bytes(32)).decode("ascii"),
        "user_id": "user-0001", "nickname": "fp-tester",
        "device_id": dev_id, "source": "offline_password_login",
        "cluster": "cn", "data_ctry": "CN", "holder_ctry": "CN", "active_ctry": "CN",
        "device_seed": "fp-sess-diverse", "device_now_ms": NOW_MS,
        "gid": GID, "model_preset": "pixel5_android14", "uis": "light",
        "env_region": "cn", "channel": "YingYongBao", "tz": "Asia/Shanghai",
        "lang": "zh-Hans", "dlang": "zh", "mlanguage": "zh_cn",
        "fingerprint_mode": "diverse",
    }
    norm = cli.normalize_session(raw_session)
    r.chk("normalize_session_keeps_mode_diverse",
          norm.get("fingerprint_mode") == "diverse", str(norm.get("fingerprint_mode")))
    with env_var("XHS_FINGERPRINT_COMPAT", "1"):
        s = cli.OfflineSession(norm)
        r.chk("offline_session_always_diverse",
              s.fingerprint_mode == "diverse" and s.tiny.fingerprint_mode == "diverse"
              and s.tiny.signer.fingerprint_mode == "diverse"
              and s.tiny.device.fingerprint_mode == "diverse",
              f"sess={s.fingerprint_mode} tiny={s.tiny.fingerprint_mode}")
        d1 = s.as_dict()
        r.chk("as_dict_keeps_mode_diverse", d1.get("fingerprint_mode") == "diverse",
              str(d1.get("fingerprint_mode")))
        norm2 = cli.normalize_session(d1)
        r.chk("renormalize_keeps_mode_diverse",
              norm2.get("fingerprint_mode") == "diverse")
        s2 = cli.OfflineSession(norm2)
        r.chk("second_load_zero_drift_diverse",
              s2.fingerprint_mode == "diverse" and s2.as_dict().get("fingerprint_mode") == "diverse")
        # Legacy saved session JSON containing "compat" upgrades cleanly to "diverse".
        legacy_raw = dict(raw_session, fingerprint_mode="compat")
        s_leg = cli.OfflineSession(legacy_raw)
        r.chk("legacy_compat_session_upgrades_to_diverse",
              s_leg.fingerprint_mode == "diverse" and s_leg.tiny.fingerprint_mode == "diverse")

    # _save_login_session persists diverse fingerprint_mode.
    fake_args = argparse.Namespace(out=None, session=None, bootstrap_session=None,
                                   fingerprint_mode="diverse")
    with env_var("XHS_FINGERPRINT_COMPAT", "1"):
        st = cli._save_login_session(
            {"session": "sess-save-1", "userid": "u1", "nickname": "n1",
             "user_extra_info": {"id_token": "idt1"},
             "account_geographic_zone": "CN", "account_holder_country": "CN"},
            bytes(32), "86", "offline_password_login", fake_args)
        r.chk("save_login_session_persists_diverse",
              st.get("fingerprint_mode") == "diverse", str(st.get("fingerprint_mode")))

    with tempfile.TemporaryDirectory() as td:
        boot_path = os.path.join(td, "boot.json")
        with open(boot_path, "w", encoding="utf-8") as f:
            json.dump({"sid": "sess-boot", "id_token": "idt-boot",
                       "device_id": "99999999-8888-3777-8666-555555555555",
                       "device_seed": "fp-boot-seed", "device_now_ms": NOW_MS,
                       "gid": GID, "model_preset": "pixel5_android14",
                       "fingerprint_mode": "diverse", "did": "aa" * 16}, f)
        args_boot = argparse.Namespace(bootstrap_sid="", bootstrap_id_token="",
                                       bootstrap_session=boot_path, session=None,
                                       fingerprint_mode=None)
        bi = cli._boot_identity(args_boot)
        r.chk("boot_identity_diverse_mode",
              bi.get("fingerprint_mode") == "diverse"
              and bi["tiny"].fingerprint_mode == "diverse"
              and bi["tiny"].signer.device.fingerprint_mode == "diverse",
              f"{bi.get('fingerprint_mode')}/{bi['tiny'].fingerprint_mode}")

    # --fingerprint-mode parser wiring defaults to diverse (compat removed).
    parser = cli.build_parser()
    sub_cases = {
        "login": ["login", "--phone", "13800000000", "--password", "pw"],
        "relogin": ["relogin", "--session", "s.json"],
        "tt": ["tt", "--session", "s.json"],
        "homefeed": ["homefeed", "--session", "s.json"],
        "search": ["search", "--session", "s.json", "--keyword", "coffee"],
        "detail": ["detail", "--session", "s.json", "--note-id", "note123"],
        "soak": ["soak", "--session", "s.json"],
    }
    for name, base in sub_cases.items():
        ns_default = parser.parse_args(base)
        r.chk(f"cli_fp_default_diverse_{name}",
              getattr(ns_default, "fingerprint_mode", "MISSING") == "diverse",
              str(getattr(ns_default, "fingerprint_mode", "MISSING")))
        ns = parser.parse_args(base + ["--fingerprint-mode", "diverse"])
        r.chk(f"cli_fp_diverse_{name}", ns.fingerprint_mode == "diverse",
              str(ns.fingerprint_mode))


# ---------------------------------------------------------------------------
# 6. offline_only
# ---------------------------------------------------------------------------
def group_offline_only(r: Runner) -> None:
    r.set_group("offline_only")
    for mod in ("unicorn", "frida", "dynamic.tiny_emu"):
        r.chk(f"not_loaded_{mod}", mod not in sys.modules,
              "module unexpectedly loaded")
    loaded_bad = [m for m in sys.modules
                  if m.split(".")[0] in ("unicorn", "frida")]
    r.chk("no_unicorn_frida_any_submodule", not loaded_bad, str(loaded_bad[:5]))


def main() -> int:
    runner = Runner()
    group_fns = (
        ("mode_resolution", group_mode_resolution),
        ("presets_30_devices", group_presets_30_devices),
        ("mua_meta_and_headers", group_mua_meta_and_headers),
        ("cross_endpoint_and_profile_source", group_cross_endpoint_and_profile_source),
        ("lifecycle_and_cli_zero_drift", group_lifecycle_and_cli_zero_drift),
        ("x126_structure", group_x126_structure),
        ("offline_only", group_offline_only),
    )
    for name, fn in group_fns:
        try:
            fn(runner)
        except AssertionError:
            pass
        except Exception as exc:  # noqa: BLE001
            runner.set_group(name)
            runner.errors.append(f"{name}: {type(exc).__name__}: {exc}")

    groups = {}
    for g in GROUPS:
        rows = [x for x in runner.results if x["group"] == g]
        passed = sum(1 for x in rows if x["ok"])
        groups[g] = {"passed": passed, "total": len(rows),
                     "ok": passed == len(rows) and len(rows) > 0}
    all_ok = all(g["ok"] for g in groups.values()) and not runner.errors
    report = {
        "ok": all_ok,
        "suite": "verify_fingerprint_diverse",
        "task": "FP-RISK FP-1C",
        "checks_passed": sum(1 for x in runner.results if x["ok"]),
        "checks_total": len(runner.results),
        "groups": groups,
        "counters": runner.counters,
        "errors": runner.errors[:20],
        "unicorn_loaded": "unicorn" in sys.modules,
        "frida_loaded": "frida" in sys.modules,
    }
    print(json.dumps(report, ensure_ascii=False, indent=1))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
