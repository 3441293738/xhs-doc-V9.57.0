# 03 · 核心执行链路全解

本文档按实际执行顺序梳理 5 条核心端到端协议链路（本开源版本聚焦虚拟设备激活、密码登录、静默续期、`xy-tt` 刷新与 IM 长链，不包含短信验证码登录与账号注册链路）。

---

## 1. 纯 PC 冷启动虚拟设备激活链（游客会话获取）

对应实现：`scripts/xhs_pure_virtual_activate.py::run_virtual_activate`

全新随机设备不带任何历史会话，必须先完成 **领地握手（406 → `xy-ter-str` → `K64`）** 与 **Tiny 注册**，才能让 `user/activate` 返回 200 并下发有效游客 `sid / userid / ssk / user_token`：

```mermaid
sequenceDiagram
    autonumber
    participant C as Pure-Python Client
    participant E as edith / www (CN · rnote)
    participant A as as Tiny 网关 (CN · rnote)

    rect rgba(99, 102, 241, 0.08)
        Note over C,E: 阶段 1 · 随机设备生成与 406 领地握手（离线派生 K64）
        Note over C: VirtualDevice.generate(seed, preset)<br/>PureTinySigner(key_mode="ecdh") 生成 (k32, key16, iv16)
        C->>E: GET /api/sns/v1/system/device_type (guest shield 90B)
        E-->>C: HTTP 406 + 响应头 xy-ter-str (96B Base64)
        Note over C: derive_k64(xy-ter-str, deviceId)<br/>兼容 CN [4,4,0,80] 与 Intl [4,4,0,0] 双头
        C->>E: 重发 device_type (guest_territory shield 90B 绑定 K64)
        E-->>C: HTTP 200 (领地确认)
        C->>E: POST /api/sns/v1/system_service/pre_activate_bind
        E-->>C: HTTP 200
    end

    rect rgba(225, 29, 72, 0.07)
        Note over C,A: 阶段 2 · Tiny 首次匿名注册与配置下发（获取 56-hex gid）
        C->>A: POST /api/v1/register/android (stage=register: flag=0, level=0, 加密 d=21 键)
        A-->>C: HTTP 200 -> data.g = 56-hex x-mini-gid
        C->>A: POST /api/v1/cfg/android (携带新 gid)
        A-->>C: HTTP 200
        C->>A: POST /api/v1/dvf/gch/android
        A-->>C: HTTP 200
    end

    rect rgba(217, 119, 6, 0.08)
        Note over C,E: 阶段 3 · 游客激活（下发 SID / userid / SSK / user_token）
        C->>E: POST /api/sns/v1/user/activate (携带 X25519 client_public_key_base64)
        E-->>C: HTTP 200 -> session(SID), userid, ssk, user_token
    end

    rect rgba(5, 150, 105, 0.08)
        Note over C,A: 阶段 4 · 二次绑定 · 画像上报 · 持久化会话
        Note over C: 若 GP/Intl 簇：切稳定三元组 AE/US/""，带 sid+gid 追加上报
        C->>A: POST /api/v1/register/android (二次绑定, flag=4, level=4)
        C->>A: POST /api/v1/profile/android (加密 d=199 键 -> 返回 profile_u)
        C->>A: POST /api/v1/prb/android (加密 d=传感器 9 键)
        Note over C: 持久化会话 JSON（固定 device_seed/gid/sid/k64/main_hmac 及 ECDH 与计数器 c）
    end
```

关键工程要点：
- **跨请求密钥复用**：激活结束后持久化当前会话的 ECDH `(k32, key16, iv16)`、`profile_u` 与计数器 `c`，确保后续密码登录与业务调用与服务端已注册的设备会话上下文保持连续。
- **阶段标志位**：首次匿名 `register/android` 必须传 `stage="register"`（`identifier_flag=0, device_level=0`），其余全部步骤为 `4/4`。

---

## 2. 密码登录链路

对应实现：`scripts/xhs_login.py` + `scripts/xhs_offline_cli.py::cmd_login`

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 28, "rankSpacing": 38, "padding": 14}}}%%
flowchart TB
    L1("1. 复用或自动激活 Bootstrap 游客会话<br/>提供 device_id · gid · main_hmac/K64 · 游客 SID · ECDH 上下文")
    L2("2. 本地密码学准备<br/>生成临时 X25519 密钥对 (priv32, client_public_key_base64)<br/>password = MD5(pwd).lower() + zone + phone + 设备字段")
    L3("3. 提交密码登录请求<br/>POST /api/sns/v4/user/login/password<br/>23 字段对齐表单 + main shield + x-mini-*")
    L4("4. 解析响应与本地解密 SSK<br/>AES-256-GCM decrypt_ssk(priv32, data.ssk) -> 32B SSK<br/>提取新 SID · id_token · userid · device_password · user_token")
    L5{"按 account_geographic_zone<br/>判定账号归属集群"}
    L6(["国内 CN 簇 · *.xiaohongshu.com<br/>data_ctry=CN / holder_ctry=CN"])
    L7(["海外 Intl 簇 · *.rnote.com<br/>按 geo 推导三元组并自动重写 12 域"])
    L8[("5. 落盘加密会话 JSON<br/>严禁提交至版本库")]

    L1 ==> L2 ==> L3 ==> L4 ==> L5
    L5 ==>|"CN"| L6 ==> L8
    L5 ==>|"Intl / GP"| L7 ==> L8

    classDef step fill:#eef2ff,stroke:#4f46e5,stroke-width:1.5px,color:#1e1b4b
    classDef hero fill:#fff1f2,stroke:#e11d48,stroke-width:1.8px,color:#881337
    classDef gate fill:#fffbeb,stroke:#d97706,stroke-width:1.6px,color:#78350f
    classDef cloud fill:#f5f3ff,stroke:#7c3aed,stroke-width:1.5px,color:#3b0764
    classDef store fill:#ecfdf5,stroke:#059669,stroke-width:1.6px,color:#064e3b

    class L1,L2,L4 step
    class L3 hero
    class L5 gate
    class L6,L7 cloud
    class L8 store
```

---

## 3. 会话续期链路（`device_password` 静默重登）

对应实现：`scripts/xhs_offline_cli.py::cmd_relogin`

> 注意：历史接口 `POST /api/sns/v1/user/refresh_session` 已为服务端 404/500 死接口；真实有效的无感续期路径是 `device_password` 静默重登。

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 28, "rankSpacing": 38, "padding": 14}}}%%
flowchart TB
    R1("1. 读取已有登录会话<br/>user_id + device_password + 同设备指纹 / gid / K64")
    R2("2. 生成新临时 X25519 密钥对<br/>组装 17 键 Form (client_public_key_base64)")
    R3("3. 请求静默重登<br/>POST /api/sns/v4/user/login/device_password<br/>携带 main shield + x-mini-*")
    R4{"服务端响应状态?"}
    R5("4. 成功轮换凭证<br/>解密新 32B SSK · 覆盖新 SID + 新 device_password<br/>旧 SID 立即失效并写回会话文件")
    R6("返回 -9143 设备上下文漂移<br/>回退执行完整密码登录链路")

    R1 ==> R2 ==> R3 ==> R4
    R4 ==>|"HTTP 200 / success"| R5
    R4 -.->|"-9143"| R6

    classDef step fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px,color:#0c4a6e
    classDef hero fill:#fff1f2,stroke:#e11d48,stroke-width:1.8px,color:#881337
    classDef gate fill:#fffbeb,stroke:#d97706,stroke-width:1.6px,color:#78350f
    classDef ok fill:#ecfdf5,stroke:#059669,stroke-width:1.6px,color:#064e3b
    classDef warn fill:#fef2f2,stroke:#dc2626,stroke-width:1.5px,color:#7f1d1d

    class R1,R2 step
    class R3 hero
    class R4 gate
    class R5 ok
    class R6 warn
```

---

## 4. `xy-tt`（TinyToken）签发与自动续期

对应实现：`scripts/xhs_tiny_token.py`、`scripts/xhs_offline_cli.py::cmd_tt`

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 28, "rankSpacing": 38, "padding": 14}}}%%
flowchart TB
    T1{"检查 tt_policy 策略<br/>& 本地 expire_time 新鲜度"}
    T2("直接跳过或透传<br/>off: 不携带 / auto: 新鲜缓存直接复用")
    T3("发起签发请求<br/>POST /api/sc/tt<br/>preview_type · cursor_score · user_id · refresh_type")
    T4{"返回 HTTP 406<br/>且带 xy-ter-str?"}
    T5("领地自愈重试<br/>离线派生新 K64 → 重签并重发一次")
    T6("解析 ts.xy-tt & 过期时间戳<br/>按逗号末位取 expire_time 并更新本地会话")

    T1 ==>|"off / 缓存有效"| T2
    T1 ==>|"require 或即将过期"| T3 ==> T4
    T4 -.->|"是 (406)"| T5 ==> T6
    T4 ==>|"否 (200)"| T6

    classDef gate fill:#fffbeb,stroke:#d97706,stroke-width:1.6px,color:#78350f
    classDef step fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px,color:#0c4a6e
    classDef heal fill:#fff1f2,stroke:#e11d48,stroke-width:1.8px,color:#881337
    classDef ok fill:#ecfdf5,stroke:#059669,stroke-width:1.6px,color:#064e3b

    class T1,T4 gate
    class T2,T3 step
    class T5 heal
    class T6 ok
```

1. `xy-tt` 是**服务端签发**的动态令牌，而非本地计算签名。
2. 申请请求：`POST /api/sc/tt`，JSON 体包含 `preview_type`（0..99）、`cursor_score`（UUID）、`user_id`、`user_action`（0..99 串）、`refresh_type`（`"0"` 普通 / `"1"` 强制）。
3. 解析响应 `{"ts": {"xy-tt": "<token>"}}`，按逗号切分取末位非空整数即过期时间戳 `expire_time`（秒）。
4. 刷新判定：`valid_time > now + refresh_hours * 3600`（普通 8h，强制 23h）。
5. **已知策略边界**：CN 域新账号或非历史绑定设备可能触发服务端粘性发券门（返回空 `ts`），业务接口可通过 `tt_policy="auto"`（有则带、无则不主动触发）或 `"off"` 跳过。

---

## 5. IM 长连接握手与加密收发链路

对应实现：`scripts/xhs_im_longlink.py`

```mermaid
sequenceDiagram
    autonumber
    participant C as Pure-Python IM Client
    participant S as XHS Longlink Server

    rect rgba(13, 148, 136, 0.08)
        Note over C,S: 阶段 1 · NIST P-256 ECDH 密钥协商与首包登录帧
        Note over C: 生成 P-256 (secp256r1) 临时密钥对 -> 66-hex 压缩公钥<br/>ECDH(priv, server_pub) -> 原始 32B 会话密钥 (零 KDF)
        C->>S: Frame b0=0x61 (C->S), b1=0x02 (SignalFrame), task_id<br/>ext=Options{mid, is_compress=1, is_encrypt=1, #4/#5=客户端公钥}<br/>body=AES-256-CBC(key32, IV_0x2f0f0, GZIP(SignalFrame{#100=LoginPacket}))
        S-->>C: Frame b0=0x60 (S->C), b1=0x02 (SignalFrame)<br/>AES-256-CBC 解密 -> GZIP 解压 -> AckStreamData{#2="success", #3=LoginAckPacket}
    end

    rect rgba(99, 102, 241, 0.08)
        Note over C,S: 阶段 2 · 复用会话密钥收发业务帧与心跳
        C->>S: Data / Sync / Heartbeat (b1=0x00, task_id=0xFFFFFFFF)
        S-->>C: Pong / 下行推送帧 (复用同一 key32 与 IV_0x2f0f0)
    end
```
