# 05 · 脱敏实测样例、调用示例与离线验证矩阵

> 本文档所有示例均使用**合成占位符**（`deviceId`、`sid`、`gid`、手机号、代理地址与令牌），可直接安全用于开源发布与离线复现。

---

## 1. 纯 Python 最小调用示例（零真机 / 零网络）

### 1.1 生成随机虚拟设备并计算全套签名头

```python
import sys
sys.path.insert(0, "scripts")

import xhs_virtual_device as VD
from xhs_offline_cli import PureTinyAdapter
from xhs_offline_client import build_signed_headers

# 1. 基于种子确定性生成独立随机虚拟设备（内置 32 套机型预设与 Android 11-15）
dev = VD.VirtualDevice.generate(
    seed="demo-seed-001",
    model_preset="pixel5_android14",
    fingerprint_mode="diverse",
)

# 2. 初始化纯 Python 签名适配器（动态生成 X25519 会话密钥对，x-mini-s1 走 mode0）
synthetic_gid = "7f450000111122223333444455556666777788889999aaaabbbbcccc"
synthetic_k64 = bytes(range(64))
tiny = PureTinyAdapter(
    device_id=dev.device_id,
    gid=synthetic_gid,
    seed="demo-seed-001",
    key_mode="ecdh",
    s1_mode="mode0",
    model_preset="pixel5_android14",
    fingerprint_mode="diverse",
)

# 3. 构造完整线缆有序请求头（以公开系统配置接口为例，离线仅渲染不发网）
headers = build_signed_headers(
    tiny=tiny,
    method="GET",
    url="https://edith.xiaohongshu.com/api/sns/v1/system_service/config?launchtimes=1",
    body="",
    device_id=dev.device_id,
    sid="0000000000000000000000",
    k64=synthetic_k64,
)

print("header count:", len(headers))
print("header order:", list(headers.keys()))
print("shield len  :", len(headers["shield"]))       # 218
print("s1 len      :", len(headers["x-mini-s1"]))    # 84
print("sig len     :", len(headers["x-mini-sig"]))   # 64
print("mua len     :", len(headers["x-mini-mua"]))   # ~1860
```

### 1.2 密码登录表单与 SSK 密钥对生成

```python
import sys
sys.path.insert(0, "scripts")

from xhs_login import build_login_form, generate_keypair, password_digest

dev_id = "00000000-0000-4000-8000-000000000001"
priv32, client_pub_b64 = generate_keypair()
form = build_login_form(
    phone="13800138000",
    password="demo_password",
    zone="86",
    device_id=dev_id,
    client_pub_b64=client_pub_b64,
)
assert form["password"] == password_digest("demo_password")
print("client_pub_b64 len:", len(client_pub_b64), "form keys:", len(form))
```

### 1.3 `xy-ter-str` → `K64` → `source16` 离线推导

```python
import sys
sys.path.insert(0, "scripts")

from xhs_k64_chain import derive_k64, inspect_k64_header, cbc_decrypt, decode_main_hmac
from xhs_f553cc import f553cc
from xhs_kdf import source16_from_k64
from shield_source import build_source

# 将网关 406 响应头中的 xy-ter-str（96B Base64）传入 derive_k64：
# k64 = derive_k64(xy_ter_str_b64, device_id=dev_id, allow_intl_header=True)
# src = build_source(url, headers, body="")
# digest16 = source16_from_k64(k64, src)
```

---

## 2. CLI 常用执行命令速查

所有 CLI 命令通过 `scripts/xhs_offline_cli.py` 统一调度（以下路径、号码、代理均为占位示例）：

```bash
# 1. 纯 PC 虚拟设备冷启动激活（输出本地会话文件，勿提交版本库）
python -X utf8 scripts/xhs_offline_cli.py activate \
    --seed demo-device-001 \
    --preset pixel5_android14 \
    --fingerprint-mode diverse \
    --out ./local_sessions/guest_cn.json

# 2. 海外 GP 9570903 预设激活（走 rnote.com 簇、冷启动 SG/AE -> 稳定 AE/US）
python -X utf8 scripts/xhs_offline_cli.py activate \
    --gp-preset \
    --proxy socks5h://user:pass@proxy.example.com:1080 \
    --out ./local_sessions/guest_gp.json

# 3. 密码登录（基于已激活游客会话 bootstrap）
python -X utf8 scripts/xhs_offline_cli.py login \
    --phone 13800138000 --zone 86 --password "<your_password>" \
    --bootstrap-session ./local_sessions/guest_cn.json \
    --out ./local_sessions/account_cn.json

# 4. 静默续期（device_password 轮换 SID）与刷新 xy-tt
python -X utf8 scripts/xhs_offline_cli.py relogin --session ./local_sessions/account_cn.json
python -X utf8 scripts/xhs_offline_cli.py tt      --session ./local_sessions/account_cn.json

# 5. 业务接口调用（首页推荐 / 笔记搜索 / 笔记详情 / 长期保活压测）
python -X utf8 scripts/xhs_offline_cli.py homefeed --session ./local_sessions/account_cn.json --num 18
python -X utf8 scripts/xhs_offline_cli.py search   --session ./local_sessions/account_cn.json --keyword "咖啡" --page 1
python -X utf8 scripts/xhs_offline_cli.py detail   --session ./local_sessions/account_cn.json --note-id 000000000000000000000001
python -X utf8 scripts/xhs_offline_cli.py soak     --session ./local_sessions/account_cn.json --rounds 3
```

---

## 3. 脱敏线缆实测样例（结构骨架）

### 3.1 海外 GP 9570903 认证请求线缆骨架（16 头有序形态）

```http
POST /api/sns/v4/user/login/password HTTP/2
Host: edith.rnote.com
x-b3-traceid: <16_hex>
x-xray-traceid: <32_hex>
xy-scene: fs=0&point=0
x-legacy-did: <32_hex>
x-legacy-fid: 
x-legacy-sid: session.<22_digits>
x-mini-gid: <56_hex>
x-mini-s1: <84_chars_base64>
x-mini-sig: <64_hex>
x-mini-mua: <b64url_meta>.<b64url_tail>.
xy-common-params: fid=&gid=<56_hex>&device_model=Pixel+5&tz=America%2FNew_York&channel=GooglePlay&versionName=9.57.0&deviceId=<36_uuid>&platform=android&sid=session.<22_digits>&identifier_flag=4&cpu_abi=arm64-v8a&nqe_score=88&project_id=ECFAAF&x_trace_page_current=app_loading_page&lang=en&app_id=ECFAAF01&uis=light&teenager=0&active_ctry=&cpu_name=Qualcomm+Technologies%2C+Inc+LITO&dlang=en&data_ctry=AE&SUE=1&launch_id=<10_digits>&id_token=&device_level=4&origin_channel=GooglePlay&overseas_channel=1&mlanguage=en_us&folder_type=none&auto_trans=0&t=<10_digits>&build=9570903&holder_ctry=US&did=<32_hex>
user-agent: Dalvik/2.1.0 (Linux; U; Android 14; Pixel 5 Build/UP1A.231105.001.B2) Resolution/1080*2340 Version/9.57.0 Build/9570903 Device/(Google;Pixel 5) discover/9.57.0 NetType/WiFi
referer: https://app.xhs.cn/
shield: XY<216_chars_base64>
xy-platform-info: platform=android&build=9570903&deviceId=<36_uuid>
accept-encoding: gzip
```

### 3.2 典型密码登录成功响应骨架（脱敏）

```json
{
  "code": 0,
  "success": true,
  "msg": "",
  "data": {
    "userid": "000000000000000000000001",
    "nickname": "demo_user",
    "session": "0000000000000000000001",
    "ssk": "<base64_nonce12_ct32_tag16>",
    "device_password": "<redacted>",
    "account_geographic_zone": "CN",
    "account_holder_country": "CN",
    "user_extra_info": {
      "id_token": "<redacted>"
    }
  }
}
```

---

## 4. 本目录独立离线验证矩阵（零网络 / 零设备）

本开源包内置 5 套独立离线回归验证脚本 + 密码学/登录/IM 自检（无需外部 `dynamic/` 抓取样本），可在 CI 中直接执行：

| 类别 | 验证脚本 | 覆盖内容 |
|---|---|---|
| 一键总检 | `scripts/verify_open_source_bundle.py` | Shield / K64 / `x-mini-*` / `d` / 虚拟设备 / 密码登录 SSK / TinyToken / IM 长链全栈合成校验 |
| 密码学原语 | `scripts/xhs_f553cc.py`、`scripts/xhs_k64_forward.py`、`scripts/xhs_k64_chain.py`、`scripts/xhs_kdf.py`、`scripts/xhs_compress.py` | 密钥扩展、CBC 双领地头（CN & Intl）、自定义压缩与 RC4 密钥流 |
| 设备指纹 | `scripts/verify_fingerprint_diverse.py` | 32 款机型预设、Android 11–15 覆盖、稳定/易变键分层、X.509 链、`x126` 67/67、跨 seed 唯一性 |
| 协议对齐 | `scripts/verify_protocol_alignment.py` | 12 域簇路由、GP 9570903 预设、16/20 头序、Cookie 分桶、Preload 钩子、虚拟设备冷启动 |
| 密码登录与 SSK | `scripts/xhs_login.py --selftest` | MD5 口令摘要、SSK X25519 + AES-256-GCM 解密、密码登录表单与响应解析 |
| IM 长链 | `scripts/xhs_im_longlink.py --selftest` | 10B 帧头、P-256 ECDH、AES-256-CBC + GZIP + 25 个 Protobuf 消息 |
| CLI 全链路 | `scripts/verify_cli_pure.py` | CLI 子命令、激活/密码登录/静默续期/`xy-tt`/Cookie 脱敏离线回归 |
| Web 控制台 | `scripts/verify_web_console.py`、`node --check app-web/static/app.js`、`node --check app-web/static/visualizer.js` | Flask 全路由（含校验已移除短信/注册路由返回 404）、SSRF 媒体代理、本地缓存库隔离、前端合约与 JS 语法检查 |

---

## 5. 开源发布前脱敏与仓库卫生规范

若计划公开发布代码与文档，建议在每次提交前执行以下检查，确保零敏感泄露：

1. **禁止入库的目录与文件**：
   - 运行期会话文件（`dynamic/sessions/*.json`、`*.session.json`）；
   - SQLite 运行库与本地缓存（`dynamic/console_cache.db`）；
   - 原始抓包流量、代理配置与临时探索脚本（`*.jsonl`、`*.pcap`、`mitm*`、`seen_hosts.log`）；
   - 官方安装包与反编译产物（`*.apk`、`*.xapk`、`*.so`、`analysis/jadx/`）。
2. **必须扫描清零的敏感模式**：
   - 完整登录令牌：`session.<15+位数字>`、明文 `id_token`、`user_token`、`secure_session`、`device_password`、`acw_tc`；
   - 密钥原值：真实 `main_hmac`（96B Base64）、真实 `k64`（128-hex）、真实 `ssk`（32B Base64）；
   - 真实个人/网络标识：真实手机号、带凭据代理 URL（`socks5://user:pass@...`）、真实公网出口 IP 与本机绝对路径。
3. **日志与文档记录原则**：
   - 所有令牌类字段仅记录 `{present, len, sha256_8}` 脱敏摘要；
   - 文档中的 `deviceId`、`sid`、`gid`、`note_id`、`phone` 统一采用合成占位值。
