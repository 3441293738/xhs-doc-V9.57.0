# 02 · 全套参数规范、路由策略与随机虚拟设备指纹

本文档完整列出 Android **9.57.0** 线缆级请求头顺序、35 键公共参数、国内外 12 域集群路由与随机虚拟设备指纹生成机制。

---

## 1. HTTP 请求头与严格线缆序

对应实现：`scripts/xhs_offline_client.py`（`REAL_HEADER_ORDER` / `L415_HEADER_ORDER` / `build_local_headers` / `build_signed_headers`）

真机抓包表明，OkHttp / 拦截器按固定顺序写入请求头。项目提供两套精确对齐真机的请求头序：

### 1.1 标准业务请求 20 头序（`REAL_HEADER_ORDER`，CN 9570805 基线）

| # | 请求头 | 生成来源 | 参与 `shield` | 说明 |
|---:|---|---|:-:|---|
| 1 | `xy-direction` | 本地 | ✓ | CN 常规为 `"80"`；海外 GP 认证可省略 |
| 2 | `xy-business-params` | 本地 | ✓ | 如 `preferred_content_language=zh_cn`；GP 认证可省略 |
| 3 | `x-b3-traceid` | 本地 | — | 16 位随机小写 Hex |
| 4 | `x-xray-traceid` | 本地 | — | 32 位小写 Hex 链路追踪 ID |
| 5 | `xy-scene` | 本地 | ✓ | 场景埋点，如 `fs=0&point=0` |
| 6 | `xy-tt` | 服务端 `/api/sc/tt` | ✓ | TinyToken，按 `tt_policy`（`auto/off/require`）附带 |
| 7 | `x-legacy-did` | 设备画像 | — | 32 位小写 Hex 设备摘要 ID |
| 8 | `x-legacy-fid` | 本地 | — | 空串或指纹 ID |
| 9 | `x-legacy-sid` | 会话 | — | 登录/激活态为 `session.<SID>`；未激活为空 |
| 10 | `x-mini-gid` | 服务端 `register` | — | 56 位小写 Hex，与 `mua.x146` / `cp.gid` 同源 |
| 11 | `x-mini-s1` | `xhs_xminis1.py` | — | 84 字符 Base64（62B，`mode=0` 白盒 SPN） |
| 12 | `x-mini-sig` | `xhs_xminisig.py` | — | 64 位小写 Hex（双 SHA-256 + GF(2) 仿射） |
| 13 | `x-mini-s2` | `xhs_xminis2.py` | — | 396 字符 Base64URL（297B CBOR）；认证路径默认省略（`AUTH_OMIT_S2_PATHS`） |
| 14 | `x-mini-mua` | `xhs_pure_tiny.py` | — | `b64url(meta).b64url(tail).`（约 1860+ 字符） |
| 15 | `xy-common-params` | 本地 | ✓ | 35 键 URL 编码公共参数（见 §2） |
| 16 | `user-agent` | 设备画像 | — | `Dalvik/2.1.0 (Linux; U; Android <ver>; <model> Build/<id>) Resolution/<w>*<h> Version/9.57.0 Build/<build> Device/(<mfr>;<model>) discover/9.57.0 NetType/WiFi` |
| 17 | `shield` | `xhs_offline_sign.py` | — | `"XY" + Base64(payload)`（主模式 218 字符 / 游客 122 字符） |
| 18 | `xy-platform-info` | 本地 | ✓ | `platform=android&build=<build>&deviceId=<deviceId>` |
| 19 | `content-type` | 请求层 | — | POST 表单或 JSON 时携带 |
| 20 | `referer` | 本地 | — | 固定 `https://app.xhs.cn/` |

### 1.2 海外 GP 9570903 认证 16 头序（`L415_HEADER_ORDER`）

实测官方 Google Play `9570903` 在海外 `edith.rnote.com` 认证阶段精确发出 16 个请求头（无 `xy-direction`、无 `xy-business-params`、无 `xy-tt`、无 `x-mini-s2`、无 `Cookie`）：

```text
1. x-b3-traceid      2. x-xray-traceid    3. xy-scene          4. x-legacy-did
5. x-legacy-fid      6. x-legacy-sid      7. x-mini-gid        8. x-mini-s1
9. x-mini-sig       10. x-mini-mua       11. xy-common-params 12. user-agent
13. referer         14. shield           15. xy-platform-info 16. accept-encoding (=gzip)
```

配套 GP 预设（`xhs_offline_client.py::GP9570903_PRESET`）：

| 字段 | 预设值 | 说明 |
|---|---|---|
| `build` / `cpu_abi` | `"9570903"` / `"arm64-v8a"` | 同步联动 `cp.build`、`xy-platform-info` 与 UA `Build/9570903` |
| `host_cluster` | `"intl"` | `*.rnote.com` 集群 |
| `cold_ctry_source` / `ctry_source` | `"sg_ae"` → `"intl"` | 冷启动 `SG/AE/""`，激活后跃迁为 `AE/US/""` |
| `include_s2` / `omit_business_params` | `False` / `True` | 收敛为精确 16 头 |
| `cookie_policy` | `"none"` | 仅接收响应 `set-cookie: acw_tc`，请求侧不强发 `Cookie` 头 |
| `nqe_score` / `stable_launch_id` | `"88"` / `True` | 会话期内复用稳定 `launch_id` |
| `impersonate` | `"chrome131_android"` | 通过 `curl_cffi` 模拟 Android HTTP/2 + TLS 指纹 |

---

## 2. 35 键 `xy-common-params` 完整清单

对应实现：`scripts/xhs_offline_client.py::XY_COMMON_ORDER` + `build_common_params()`

所有参数按如下 **35 键固定顺序** 拼接（`k=url_encode(v)&...`），其中 **`fid`、`active_ctry`、`id_token` 即使为空串也必须保留键名（`k=`）**，避免键数退化为 34 键：

| # | 键名 | 示例值（CN / GP 海外） | 说明 |
|---:|---|---|---|
| 1 | `fid` | `""` | 空值保留 |
| 2 | `gid` | `<56位hex>` | 与 `x-mini-gid` 一致 |
| 3 | `device_model` | `Pixel 5` / `Pixel 7` | 与虚拟设备预设一致 |
| 4 | `tz` | `Asia/Shanghai` / `America/New_York` | 按地区/代理自动对齐 |
| 5 | `channel` | `YingYongBao` / `GooglePlay` | 渠道名 |
| 6 | `versionName` | `9.57.0` | App 版本号 |
| 7 | `deviceId` | `<36位UUID>` | 设备主 UUID |
| 8 | `platform` | `android` | 固定平台标识 |
| 9 | `sid` | `session.<SID>` | 激活或登录后携带 |
| 10 | `identifier_flag` | `4`（`register` 阶段为 `0`） | 激活首次注册阶段必须为 `0` |
| 11 | `cpu_abi` | `armeabi-v7a` / `arm64-v8a` | ABI |
| 12 | `nqe_score` | `0` / `88` | 网络质量评分 |
| 13 | `project_id` | `ECFAAF` | 固定项目 ID |
| 14 | `x_trace_page_current` | `explore_feed` / `app_loading_page` / `search_result` | 当前页面路由名 |
| 15 | `lang` | `zh-Hans` / `en` | 应用语言 |
| 16 | `app_id` | `ECFAAF01` | 固定应用 ID |
| 17 | `uis` | `light` | 主题外观 |
| 18 | `teenager` | `0` | 青少年模式标记 |
| 19 | `active_ctry` | `CN` / `""` | **空值保留**；Intl 簇固定空串 |
| 20 | `cpu_name` | `Qualcomm Technologies, Inc LITO` / `Google Tensor G2` | 与机型预设一致 |
| 21 | `dlang` | `zh` / `en` | 设备语言简码 |
| 22 | `data_ctry` | `CN` / `SG` / `AE` | 数据区国家码 |
| 23 | `SUE` | `1` | 固定标志 |
| 24 | `launch_id` | `<10位秒级时间戳>` | 开启 `stable_launch_id` 后同会话恒定 |
| 25 | `id_token` | `""` 或 `<登录态token>` | **空值保留**；登录成功由服务端下发 |
| 26 | `device_level` | `4`（`register` 阶段为 `0`） | 与 `identifier_flag` 同步 |
| 27 | `origin_channel` | `YingYongBao` / `GooglePlay` | 原始安装渠道 |
| 28 | `overseas_channel` | `0` / `1` | 海外渠道开关 |
| 29 | `mlanguage` | `zh_cn` / `en_us` | 内容偏好语言 |
| 30 | `folder_type` | `none` | 折叠屏状态 |
| 31 | `auto_trans` | `0` | 自动翻译标志 |
| 32 | `t` | `<10位Unix秒>` | 当前请求秒级时间戳 |
| 33 | `build` | `9570805` / `9570903` | `versionCode` |
| 34 | `holder_ctry` | `CN` / `AE` / `US` | 归属地国家码 |
| 35 | `did` | `<32位hex>` | 与 `x-legacy-did` 一致 |

---

## 3. 国内外 12 域簇路由与国家三元组规则

对应实现：`scripts/xhs_offline_client.py`（`HOST_CLUSTER_MAP`、`classify_account_cluster`、`derive_cluster_fields`、`assert_host_cluster_consistency`）

### 3.1 12 项 Host 映射表

| Host Key | CN 簇（`cluster="cn"`） | 海外 Intl 簇（`cluster="intl"`） | 典型用途 |
|---|---|---|---|
| `edith` | `edith.xiaohongshu.com` | `edith.rnote.com` | 业务主 API、密码登录、评论、详情、`/api/sc/tt` |
| `rec` | `rec.xiaohongshu.com` | `rec.rnote.com` | 首页推荐流 `homefeed` |
| `so` | `so.xiaohongshu.com` | `so.rnote.com` | 笔记搜索 `v10/search/notes` |
| `www` | `www.xiaohongshu.com` | `www.rnote.com` | `pre_activate_bind` 等冷启动接口 |
| `as`（激活专用） | `as.xiaohongshu.com` | `as.rnote.com` | `register`、`cfg`、`dvf/gch`、`profile`、`prb` |
| 其余 8 域 | `mall` / `search` / `live-room` / `live-go` / `live-feed` / `live-mall` / `ad` / `vesta` `.xiaohongshu.com` | 同前缀 `.rnote.com` | 电商、直播、广告、配置等服务 |

### 3.2 数据簇判定优先级（避免跨簇误判）

1. **服务端返回优先**：登录响应若含 `account_geographic_zone`（`geo`），`"CN"` 强制归 `cn` 簇，其它非空国家码归 `intl` 簇（即使海外手机号 `+1` 绑定了国内数据区账号，仍必须走 `*.xiaohongshu.com`，否则 `edith.rnote.com` 会报 `viewerUserId is empty`）。
2. **回退策略**：仅当服务端未返回 `geo` 时，依次回退已有会话 `cluster` → 手机区号（`86 → cn`，非 `86 → intl`）。
3. **三元组一致性约束**：
   - `cn` 簇：`data_ctry="CN", holder_ctry="CN", active_ctry="CN"`
   - `intl` 冷启动（`sg_ae`）：`data_ctry="SG", holder_ctry="AE", active_ctry=""`
   - `intl` 激活稳定态：`data_ctry="AE", holder_ctry="US", active_ctry=""`（`active_ctry` 恒为空串）
   - `assert_host_cluster_consistency()` 会在 Host 域名与 `data_ctry`/`active_ctry` 冲突时给出结构化告警。

---

## 4. 随机虚拟设备指纹架构

对应实现：`scripts/xhs_virtual_device.py`、`scripts/verify_fingerprint_diverse.py`

### 4.1 四套明文画像与键分层

每个由 `VirtualDevice.generate(seed=..., model_preset=..., fingerprint_mode=...)` 生成的虚拟设备，均按同一随机种子确定性派生 4 套互洽的紧凑 JSON（`sort_keys=True, separators=(",", ":")`）：

| 明文画像 | 键数 | 承载位置 | 关键特征 |
|---|---:|---|---|
| `build_register_plain` | 21（匿名）/ 22（`+x145`） | `POST /api/v1/register/android` 的 `d` | 含 `SHARED_DEVICE_KEYS`（13 个共享硬件/构建键），与 `profile` / `mua` 严格一致 |
| `build_profile_plain` | 199（游客）/ 200（`+x124`） | `POST /api/v1/profile/android` 的 `d` | 完整设备画像，拆分为 **161 个 `STABLE_DEVICE_KEYS`** + **38 个 `VOLATILE_RUNTIME_KEYS`** |
| `build_mua_inner_plain` | 96 | `x-mini-mua` 加密尾段 | 拆分为 **66 个 `STABLE_MUA_KEYS`** + **30 个 `VOLATILE_MUA_KEYS`**；除 `x185/x186/x187/x98` 4 个运行时覆写键外，与 `profile` 逐键同值 |
| `build_prb_plain` | 9 | `POST /api/v1/prb/android` 的 `d` | 传感器探测 JSON（`a, et, g, l, m, p, st, t, tp`） |

**核心保真设计（离线审计 1452/1452 PASS，四组 D 类残余全部归零）**：
- **零漂移稳定层**：同一 `(seed, model_preset, env_region, fingerprint_mode)` 在不同时间 `now_ms`、不同 `uis`、跨激活/重登全周期内，161 个稳定设备键与 66 个稳定 `mua` 键比特级一致；仅电池/负载/时间戳/进程计数等易变键随运行演进。
- **合法 4 级 DER X.509 证书链（`x274.c`）**：按设备种子确定性构造 RSA-4096 自签根证 + 中间证 + 终端证 4 级有效 DER 证书链（可通过 `cryptography.x509` 完整解析）。
- **ART 类加载列表精确对齐（`x126`）**：67/67 条目结构对齐真机，按 ART 字典序排列 `classes10..19, classes2, classes20..23, classes3..9` 并在 index 51 补齐 APK 内置静态资产路径 `/data/user/0/com.xingin.xhs/app_cache/c4d121c215evx1s51d.dex`。
- **干净无痕环境**：默认 `adb_enabled=0`、`usb_config="mtp"`、无 root/Magisk/Frida/Xposed 特征、合理 ASLR Thumb 指针与按机型对齐的 `x248.HARDWARE`。
- **全维度独立随机指纹（`diverse`）**：统一使用独立随机设备指纹（已移除旧兼容常量模式，无 ADB / USB 充电群控特征，`mua.meta.s` 128-hex、按设备与进程唯一化标识、硬件、电量/负载、`x-mini-s2` 与 X.509 证书链）。

### 4.2 内置 32 套多品牌机型预设（`MODEL_PRESETS`）与 Android 11–15 系统版本

`xhs_virtual_device.py` 内置 **32 款**覆盖国内（17 款）与海外/全球（15 款）的主流 Android 机型，横跨 **Qualcomm Snapdragon、MediaTek Dimensity、HiSilicon Kirin、Google Tensor、Samsung Exynos** 五大 SoC 平台与 **Android 11–15（API 30–35）**，并按厂商/SoC 自动匹配差异化传感器芯片、GPU 渲染器、分辨率/DPI/刷新率、RAM/存储与输入设备：

#### 支持的 Android 系统版本（`ANDROID_OS_PROFILES` / `android_version` 参数）

任意机型均支持默认系统版本或显式传入 `android_version`（`"15"` / `"14"` / `"13"` / `"12L"` / `"12"` / `"11"` 或 API `30..35`），联动重写 `Build` JSON（`x248`）、`FINGERPRINT`、`security_patch`、内核版本标签、WebView Chrome 版本号、`x126` APEX 列表与 `User-Agent`：

| 版本 ID | 展示名称 | `RELEASE` | `SDK_INT` | Codename | 默认安全补丁 |
|---|---|---|---|---|---|
| `15` | Android 15 (API 35) | `15` | `35` | `VanillaIceCream` | `2025-02-05` |
| `14` | Android 14 (API 34) | `14` | `34` | `UpsideDownCake` | `2024-08-05` |
| `13` | Android 13 (API 33) | `13` | `33` | `Tiramisu` | `2023-12-01` |
| `12L` | Android 12L (API 32) | `12` | `32` | `Sv2` | `2023-06-05` |
| `12` | Android 12 (API 31) | `12` | `31` | `S` | `2023-06-01` |
| `11` | Android 11 (API 30) | `11` | `30` | `R` | `2022-08-01` |

#### 内置 32 套机型预设清单

| 预设 ID | 机型 | 适用地区 | 默认系统 | SoC / GPU | 分辨率 |
|---|---|---|---|---|---|
| `pixel9_pro_android15` | Google Pixel 9 Pro | 全球 | Android 15 (35) | Google Tensor G4 / Mali-G715 | 1280×2856 |
| `pixel8_pro_android14` | Google Pixel 8 Pro | 全球 | Android 14 (34) | Google Tensor G3 / Immortalis-G715s | 1344×2992 |
| `pixel7_android14` | Google Pixel 7 | 全球 | Android 14 (34) | Google Tensor G2 / Mali-G710 | 1080×2400 |
| `pixel6_android13` | Google Pixel 6 | 全球 | Android 13 (33) | Google Tensor / Mali-G78 | 1080×2400 |
| `pixel5_android14`（默认） | Google Pixel 5 | 全球（基线） | Android 14 (34) | Qualcomm SM7250 / Adreno 620 | 1080×2340 |
| `pixel4a_android11` | Google Pixel 4a 5G | 全球 | Android 11 (30) | Qualcomm SM7250 / Adreno 620 | 1080×2340 |
| `galaxy_s25_ultra_android15` | Samsung Galaxy S25 Ultra (`SM-S938U`) | 全球 | Android 15 (35) | Qualcomm SM8750 / Adreno 830 | 1440×3120 |
| `galaxy_s24_ultra_android14` | Samsung Galaxy S24 Ultra (`SM-S928B`) | 全球 | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1440×3120 |
| `galaxy_s24_android14` | Samsung Galaxy S24 (`SM-S921U`) | 全球 | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1080×2340 |
| `galaxy_s23_android14` | Samsung Galaxy S23 Ultra (`SM-S918B`) | 全球 | Android 14 (34) | Qualcomm SM8550 / Adreno 740 | 1440×3088 |
| `galaxy_a54_android13` | Samsung Galaxy A54 5G (`SM-A546E`) | 全球 | Android 13 (33) | Samsung Exynos 1380 / Mali-G68 | 1080×2340 |
| `galaxy_s21_android12` | Samsung Galaxy S21 5G (`SM-G991U`) | 全球 | Android 12 (31) | Qualcomm SM8350 / Adreno 660 | 1080×2400 |
| `oneplus_13_android15` | OnePlus 13 (`CPH2655`) | 全球 | Android 15 (35) | Qualcomm SM8750 / Adreno 830 | 1440×3168 |
| `sony_xperia_1v_android14` | Sony Xperia 1 V (`XQ-DQ72`) | 全球 | Android 14 (34) | Qualcomm SM8550 / Adreno 740 | 1096×2560 |
| `moto_edge50_android14` | Motorola Edge 50 Pro (`XT2403-2`) | 全球 | Android 14 (34) | Qualcomm SM7550-AB / Adreno 720 | 1220×2712 |
| `huawei_mate60_pro` | 华为 Mate 60 Pro (`ALN-AL00`) | CN | Android 12 (31) | HiSilicon Kirin 9000S / Maleoon 910 | 1260×2720 |
| `huawei_pura70_pro` | 华为 Pura 70 Pro (`HBN-AL00`) | CN | Android 12 (31) | HiSilicon Kirin 9010 / Maleoon 910 | 1260×2844 |
| `huawei_p60_pro` | 华为 P60 Pro (`MNA-AL00`) | CN | Android 12 (31) | Qualcomm SM8475 / Adreno 730 | 1220×2700 |
| `honor_magic6_pro_android14` | 荣耀 Magic6 Pro (`BVL-AN16`) | CN | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1280×2800 |
| `xiaomi_15_android15` | 小米 15 (`24129PN74C`) | CN | Android 15 (35) | Qualcomm SM8750 / Adreno 830 | 1200×2670 |
| `xiaomi_14_android14` | 小米 14 (`23127PN0CC`) | CN | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1200×2670 |
| `xiaomi_13_android13` | 小米 13 (`2211133C`) | CN | Android 13 (33) | Qualcomm SM8550 / Adreno 740 | 1080×2400 |
| `xiaomi_11_android11` | 小米 11 (`M2011K2C`) | CN | Android 11 (30) | Qualcomm SM8350 / Adreno 660 | 1440×3200 |
| `redmi_k70_android14` | Redmi K70 (`23113RKC6C`) | CN | Android 14 (34) | Qualcomm SM8550 / Adreno 740 | 1440×3200 |
| `redmi_k60_android13` | 小米 Redmi K60 | CN | Android 13 (33) | Qualcomm SM8475 / Adreno 730 | 1440×3200 |
| `oppo_find_x8_android15` | OPPO Find X8 (`PKB110`) | CN | Android 15 (35) | MediaTek MT6991 / Immortalis-G925 | 1256×2760 |
| `oppo_find_x7_android14` | OPPO Find X7 (`PHZ110`) | CN | Android 14 (34) | MediaTek MT6989 / Immortalis-G720 | 1264×2780 |
| `vivo_x200_android15` | vivo X200 (`V2415A`) | CN | Android 15 (35) | MediaTek MT6991 / Immortalis-G925 | 1260×2800 |
| `vivo_x100_android14` | vivo X100 (`V2309A`) | CN | Android 14 (34) | MediaTek MT6989 / Immortalis-G720 | 1260×2800 |
| `iqoo_12_android14` | iQOO 12 (`V2307A`) | CN | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1260×2800 |
| `oneplus_12_cn_android14` | 一加 12 (`PJD110`) | CN | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1440×3168 |
| `realme_gt5_pro_android14` | 真我 GT5 Pro (`RMX3888`) | CN | Android 14 (34) | Qualcomm SM8650 / Adreno 750 | 1264×2780 |
