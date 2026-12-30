# 01 · 核心算法与密码学实现详解

本文档总结小红书 Android **9.57.0** 协议栈中全部纯 Python 实现的签名、密钥派生与加解密算法。所有模块均不依赖 Frida、Unicorn、Android 真机或原生 `.so`。

---

## 1. Shield 签名体系（`libxyass.so` 纯 Python 复现）

`shield` 请求头格式固定为：

```text
shield = "XY" + Base64Std(payload)
```

典型长度：
- **已登录主模式（`main`）**：`payload = 140 + len(SID)` 字节（22 位数字 SID 对应 162 字节 → Base64 后 **218 字符**）
- **游客 / 领地绑定模式（`guest` / `guest_territory`）**：`payload = 90` 字节 → Base64 后 **122 字符**

### 1.1 规范化待签名串 `source`

对应实现：`scripts/shield_source.py::build_source(url, headers, body)`

```text
source = encodedPath + encodedQuery
       + concat(header_values sorted ascending by lowercase header name)
       + body_utf8
```

仅以下 **8 个 `xy-*` 请求头**参与拼接（按小写名称严格字典升序，缺失或空值直接跳过，值之间**无分隔符**）：

1. `xy-business-params`
2. `xy-common-params`
3. `xy-direction`
4. `xy-live-net-bandwidth`
5. `xy-live-net-networktype`
6. `xy-platform-info`（默认 `platform=android&build=<versionCode>&deviceId=<deviceId>`）
7. `xy-scene`
8. `xy-tt`

> **不参与 `source`**：HTTP Method、Scheme、Host、`User-Agent`、`Referer`、`x-legacy-*`、`x-mini-*`、`Content-Type`。

### 1.2 `xy-ter-str` / `main_hmac` → `K64` 密钥链

对应实现：`scripts/xhs_f553cc.py`、`scripts/xhs_f56cd4.py`、`scripts/xhs_k64_chain.py`

网关在首次领地握手（HTTP `406`）响应头下发 `xy-ter-str`（客户端持久化为 `main_hmac`，Base64 解码后固定 **96 字节**）。离线派生 64 字节 `K64` 的完整链路如下：

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 30, "rankSpacing": 40, "padding": 14}}}%%
flowchart LR
    A("deviceId[0:16]<br/>不足右侧补 0x00") ==> B("每 4B 小端字 bswap<br/>XOR SEED_K")
    B ==> C("seed16 (16B)")
    C ==> D("自定义轮常量 AES-128 扩展<br/>ROUND_CONST[0..9]")
    D ==> E("Kdev256 (256B)<br/>rk10 || InvMix(rk9..1) || rk0 || 10")
    F("main_hmac<br/>Base64 -> 96B 密文") ==> G("CBC 解密 · f56cd4<br/>IV0 · 6 个 16B 分组")
    E ==> G
    G ==> H(["96B 明文<br/>16B 双领地头 || 64B K64 || 16B Padding"])

    classDef inp fill:#eef2ff,stroke:#4f46e5,stroke-width:1.5px,color:#1e1b4b
    classDef proc fill:#f0f9ff,stroke:#0284c7,stroke-width:1.5px,color:#0c4a6e
    classDef hero fill:#fff1f2,stroke:#e11d48,stroke-width:1.8px,color:#881337
    classDef out fill:#ecfdf5,stroke:#059669,stroke-width:1.8px,color:#064e3b

    class A,F inp
    class B,C,D,E proc
    class G hero
    class H out
```

关键算法细节：
1. **`seed16` 映射**（`xhs_f553cc.py::seed16`）：取 `deviceId` UTF-8 前 16 字节（不足补 0），每 4 字节做字节序翻转后与 `SEED_K = 312189f1231100ff561300f1904823f1` 异或。
2. **自定义密钥扩展**（`xhs_f553cc.py::expand_words`）：与标准 AES-128 同构（`SubWord(RotL8(w[-1])) ^ ROUND_CONST[i]`），但 10 轮轮常量为 `libxyass` 自定义数组 `ROUND_CONST`（`.rodata 0x114dc`），输出 256 字节缓冲 `Kdev256`（含 Equivalent Inverse Cipher 解密轮密钥顺序及偏移 `0xF0` 处的轮数 `10`）。
3. **分组 CBC 解密**（`xhs_f56cd4.py::f56cd4` + `xhs_k64_chain.py::cbc_decrypt`）：使用固定初始向量 `IV0 = 3101323404020861667a666607176639`，逐块执行 10 轮 FIPS-197 逆轮运算（`InvShiftRows + InvSubBytes + InvMixColumns + AddRoundKey`）。
4. **双领地明文头校验**（`xhs_k64_chain.py::extract_k64`）：
   - `plain[0:16]`（4 个小端 `uint32`）：
     - 国内 CN 簇：`[4, 4, 0, 80]`（`04000000040000000000000050000000`）
     - 海外 Intl 簇（`*.rnote.com`）：`[4, 4, 0, 0]`（`04000000040000000000000000000000`）
   - `plain[16:80]`：即 **64 字节 `K64`**。
   - `plain[80:96]`：固定填充 `000f0f0f0f0f0f0f0f0f0f0f0f0f0f0f`。

### 1.3 `K64` → `(FCA, D33)` → `source16`（两段式自定义 MD5）

对应实现：`scripts/xhs_compress.py`、`scripts/xhs_kdf.py`

1. **自定义 64 步压缩函数**（`libxyass+0x5212c`）：与标准 MD5 同构，差异在于：
   - 使用 `.data` 段的自定义 64 词常量表 `O`，且其中 3 处带位掩码：`K16 = O[16] & 0xff00ff00`、`K19 = O[19] & 0xff0011ff`、`K29 = O[29] & 0xff110011`；
   - 第 39↔40、41↔42 步的常量索引互换；
   - 完整 64 步调度表内嵌于 `xhs_compress.py::SCHEDULE`。
2. **HMAC 式两段派生**（`xhs_kdf.py::derive_chain_states` / `source16_from_k64`）：
   ```text
   NATIVE_IV = 76543210fedcba9889abcdef01234567   (4 个 LE u32)
   FCA       = Compress(NATIVE_IV, K64 XOR 0x36 * 64)
   D33       = Compress(NATIVE_IV, K64 XOR 0x5C * 64)
   inner     = Hash(FCA, source, bit_len = 512 + len(source) * 8)
   source16  = Hash(D33, inner,  bit_len = 512 + 128)
   ```

### 1.4 RC4 静态密钥流与 Payload 装配

对应实现：`scripts/xhs_kdf.py`、`scripts/xhs_offline_sign.py`

- **RC4 密钥流**：标准 RC4（`drop=0`），密钥为 `libxyass.so` 偏移 `0xf194` 处的 72 字节 UTF-8 字符串，截取切片得到：
  - `KEY16 = stream[52:68]`（16B）
  - `KEY20 = stream[70:90]`（20B）
  - `KEY24 = stream[92:116]`（24B）
  - `KS    = stream[118:238]`（120B）
- **50 字节设备块**：
  ```text
  raw_tlv = prefix5 + ASCII(versionCode) + "$" + ASCII(deviceId[0:36]) + 0x10
            # main:  prefix5 = fa ec 04 06 07
            # guest: prefix5 = fa ec 00 05 07
  device_block = raw_tlv XOR stream[2:52]
  ```
  > 注：当前 `xhs_offline_sign.py` 的预计算 `DEVICE_BLOCK_PREFIX` 对应 `versionCode="9570805"`；如需按 `9570903` 重建，可直接使用上述 `raw_tlv XOR stream[2:52]` 公式（已在 `extract_libxyass_constants.py` 中校验通过）。

**主模式 `payload` 结构（`140 + n` 字节，`n = len(SID)`）**：

| 偏移 | 长度 | 内容 |
|---|---:|---|
| `0..3` | 4 | 固定魔数 `8d fe 00 07` |
| `4..53` | 50 | `device_block(deviceId, "main")` |
| `54..69` | 16 | `source16 XOR KEY16` |
| `70..71` | 2 | 固定标记 `4c 57` |
| `72..91` | 20 | `rand(20) XOR KEY20` |
| `92..93` | 2 | 固定标记 `4d 6a` |
| `94..117` | 24 | `rand(24) XOR KEY24` |
| `118..119` | 2 | `[0xFE, n ^ 0x52]` |
| `120..120+n` | `n` | `ASCII(SID) XOR KS[0:n]` |
| `120+n..122+n` | 2 | `07 08 XOR KS[n:n+2]` |
| `122+n..126+n` | 4 | `u32_le(epoch_ms & 0xFFFFFFFF) XOR KS[n+2:n+6]` |
| `126+n..140+n` | 14 | `TAIL_PLAIN XOR KS[n+6:n+20]`（`TAIL_PLAIN = a201000008086eeaffffffffffff`） |

**游客模式 / 领地绑定模式 `payload` 结构（固定 90 字节）**：

| 偏移 | 长度 | `guest`（握手前） | `guest_territory`（406 握手后重发） |
|---|---:|---|---|
| `0..3` | 4 | `8d fe 00 07` | `8d fe 00 07` |
| `4..53` | 50 | `device_block(deviceId, "guest")` | `device_block(deviceId, "main")` |
| `54..69` | 16 | `KEY16`（`source16=0`） | `source16_from_k64(K64, source) XOR KEY16` |
| `70..71` | 2 | `4f 4b` | `4f 4b` |
| `72..75` | 4 | `u32_le(epoch_ms) XOR 0x1408179F` | `u32_le(epoch_ms) XOR 0x1408179F` |
| `76..89` | 14 | `GUEST_TAIL`（14B 常量） | `GUEST_TAIL`（14B 常量） |

---

## 2. Tiny 签名体系（`libtiny.so` 五头 + `d` 密文）

统一封装入口：`scripts/xhs_pure_tiny.py::PureTinySigner`。

```mermaid
%%{init: {"flowchart": {"curve": "basis", "nodeSpacing": 28, "rankSpacing": 40, "padding": 14}}}%%
flowchart TB
    ECDH("X25519 会话密钥协商 · xhs_tiny_ecdh.py<br/>k32 = 客户端公钥 A · key16 = S[0:16] · iv16 = S[16:32]")
    REQ("HTTP 请求输入<br/>method · path · query · body + 96 键设备上下文")

    MUA("x-mini-mua<br/>Base64URL(meta) . AES-128-CBC(zlib(96键)) .")
    DENC("d 密文容器<br/>zlib(memLevel=9) + AES-128-CBC<br/>register(21键) / profile(199键) / prb(9键)")
    DIG("请求核心摘要 D<br/>SHA256(method · path · query · SHA256(body) · mua)")

    SIG("x-mini-sig<br/>GF(2) 128-bit 仿射变换(D[0:16]) || D[16:32]")
    S1("x-mini-s1 (mode=0)<br/>glibc洗牌 + 3组白盒 10 轮 AES-SPN + 双 CRC32")
    S2("x-mini-s2<br/>15 键 CBOR (297B) + 三阶段动态轮 ARX-DMAC")

    ECDH ==> MUA
    ECDH ==> DENC
    REQ ==> MUA
    REQ ==> DIG
    MUA ==> DIG
    DIG ==> SIG
    DIG ==> S1
    DIG ==> S2

    classDef inp fill:#eef2ff,stroke:#4f46e5,stroke-width:1.5px,color:#1e1b4b
    classDef mid fill:#fffbeb,stroke:#d97706,stroke-width:1.6px,color:#78350f
    classDef hero fill:#fff1f2,stroke:#e11d48,stroke-width:1.8px,color:#881337
    classDef out fill:#ecfdf5,stroke:#059669,stroke-width:1.5px,color:#064e3b

    class ECDH,REQ inp
    class MUA,DIG mid
    class SIG,S1,S2 hero
    class DENC out
```

### 2.1 每次会话 X25519 密钥协商

对应实现：`scripts/xhs_tiny_ecdh.py::generate_session_keys()`

```text
(a, A) = X25519.generate_keypair()          # 32B 私钥 a，32B 公钥 A
k32    = A                                  # 写入 x-mini-mua meta.k 与 register/profile 请求体 k
S      = X25519(a, TINY_SERVER_PUB)         # 32B 共享密钥
key16  = S[0:16]                            # AES-128-CBC 密钥
iv16   = S[16:32]                           # AES-128-CBC IV
```

其中 9.57.0 内置服务端公钥 `TINY_SERVER_PUB = c9b68adc9a607bd108c7b7bba0dd6b5a9eba716fb6027b52c861b838cae63637`。  
同一个设备会话在 `register/android`、`profile/android`、`prb/android` 与后续业务请求中应复用同一套 `(k32, key16, iv16)` 及递增计数器 `c`。

### 2.2 `x-mini-gid`

- 格式：56 位小写 Hex（28 字节），例如 `7f45...`。
- 来源：由冷启动阶段 `POST /api/v1/register/android` 服务端在 `data.g` 下发，并与 `x-mini-mua` 内部 JSON 的 `x146`、公共参数 `gid` 保持一致。

### 2.3 `x-mini-mua`（元数据头 + 压缩加密尾段）

对应实现：`scripts/xhs_mini_format.py`、`scripts/xhs_xminimua_tail.py`、`scripts/xhs_pure_tiny.py`

线缆格式由两个无填充 Base64URL 段和一个尾点组成：

```text
x-mini-mua = Base64URL_NoPad(meta_json) + "." + Base64URL_NoPad(tail_bytes) + "."
```

1. **`meta_json`（Part 0，紧凑 JSON）**：
   - 包含 `a`（`"ECFAAF01"`）、`c`（单调递增请求计数器）、`k`（64-hex `k32`）、`p`（`"a"`）、`s`（128-hex 随机种子签名段）、`t`（运行时上下文描述符，游客态 `{c:0,d:0,f:0,s:4098,t:0,tt:[]}`）、`u`（`profile/android` 下发的用户指纹句柄，登录前可省略）、`v`（`"2.10.7"`）。
2. **`tail_bytes`（Part 1，二进制尾段）**：
   ```text
   inner_json = compact_sorted_json(96_key_mua_plaintext)   # UTF-8
   z          = zlib.compress(inner_json, level=6, wbits=15)
   padded     = PKCS7_pad_16(z)                             # 总是补 1..16 字节
   tail_bytes = AES_128_CBC_Encrypt(key=key16, iv=iv16, padded)
   ```
   长度恒为 16 的倍数（常见 1008 / 1024 / 1040 字节）。

### 2.4 `x-mini-sig`（双 SHA-256 + GF(2) 仿射变换）

对应实现：`scripts/xhs_xminisig.py::x_mini_sig()`

```text
H0  = SHA256(body_bytes).hexdigest()                        # 小写 64-hex
M   = method + "\n" + path + "\n" + query + "\n" + H0 + "\n" + x_mini_mua
D   = SHA256(M.encode("utf-8")).digest()                    # 32 字节摘要
sig = Affine16(D[0:16]) || D[16:32]                         # 输出 64 位小写 hex
```

- `Affine16(x) = AFFINE_C XOR (XOR over bit i=0..127 where x_i==1 of AFFINE_COLS[i])`，是 128-bit → 128-bit 的固定 GF(2) 线性仿射映射（与 `meta.k/s` 无关），常数表内嵌于 `xhs_xminisig.py`。

### 2.5 `x-mini-s1`（`mode=0` 白盒 SPN 与 `mode=1` 兼容帧）

对应实现：`scripts/xhs_xminis1.py`

线缆格式：`Base64Std(raw_62_bytes)`（固定 84 字符，解码 62 字节：`mode(1B) || counter_le(4B) || body(57B)`）。

- **`mode=0`（真机默认形态）**：
  1. 构造 48 字节明文（前 44 字节有效）：
     - `P[0:4]`：`u32_le(time_sec)`
     - `P[4:8]`：由 `time_sec` 作种子的 glibc `random()` 对 8 元素做 Fisher-Yates 洗牌得到的排列编码 `p8`
     - `P[8:10]`：`00 00`
     - `P[10:42]`：`mix_src32(src32, p8, p4)`，其中
       ```text
       src32 = SHA256(method.upper() + "\n" + path + "\n" + query + "\n"
                    + SHA256(body).hexdigest() + "\n" + x_mini_mua + counter_le)
       ```
       再按 `p8` 置换 8 个 dword、按 `p4` 选择 4 种半字节混淆网络变换
     - `P[42:44]`：4 元素洗牌排列编码 `p4`
  2. 分 3 组 16 字节做 CBC 形态白盒 10 轮 AES-SPN 加密（`S(x ^ K_r)` + `ShiftRows` + `MixColumns`，末轮异或 `K10`），得 `B1 || B2 || B3`。
  3. 尾部附 2 个大端 CRC32：`tail[0:4] = CRC32(P[0:44])`，`tail[4:8] = CRC32(0x01 || B1 || B2 || B3 || tail[0:4])`。
  4. `body = 0x01 || B1 || B2 || B3 || tail[0:8]`（57 字节）。
- **`mode=1`（轻量回退形态）**：
  ```text
  H    = SHA256(0x01 || counter_le || 57 04 00 00)
  n    = u32_le((counter & 0xFF) ^ 0xAB)
  body = 57 04 00 00 || H || n || 0x00 || H[0::2]           # 57 字节
  ```

### 2.6 `x-mini-s2`（15 键 CBOR + 动态轮 DMAC）

对应实现：`scripts/xhs_xminis2.py`、`scripts/xhs_s2sig_general.py`

> 注：在海外 GP `9570903` 认证链路中，真机实测**不携带 `x-mini-s2`**；常规业务请求或 CN 场景下按需携带。

线缆格式：`Base64URL_NoPad(CBOR_Map_15)`（固定 297 字节 → 396 字符）。15 键固定顺序：

```text
p, v, fp, rt, vm, app, fpv, gen, kid, pkg, sfa, sfp, sig, nonce, scene
```

其中 32 字节 `sig` 的计算过程：
1. **32B DMAC Token**：直接复用 `x-mini-sig` 的中间摘要 `D = SHA256(signature_message(...))`。
2. **320B Preimage**：
   ```text
   preimage = b"\x58\x2dMINI-S2-DMAC\x00" + D + CBOR(14_fields_without_sig) + DMAC_TAIL
   ```
3. **三阶段 DMAC**（`xhs_s2sig_general.py`）：
   - **Stage A**：对 320B preimage 做 5 块串联 MD5 风格压缩 → `IV5` 与 ARX 初态 `p0`。
   - **Stage B**：第 6 块种子块（含 `"DMAC-SCHED\0"` + `IV5[0], IV5[3]`）→ 16B `seed`。
   - **动态轮数与通道置换**：轮数 `N = 16 + (seed[0] & 0x0F)`（16..31 轮）；ARX 8 通道进位序由 `seed[2..3]` 驱动降序 Fisher-Yates 洗牌派生。
   - **Stage C**：生成 `ceil(N/4)` 个轮常量块 `S[k]`，跑满 `N` 轮 ARX 输出 32 字节 `sig`。

### 2.7 设备上报 `d` 密文容器（`register / profile / prb`）

对应实现：`scripts/xhs_d_crypto.py`

- **`register/android` 与 `profile/android`**：
  ```text
  # 注意：libtiny 内部 zlib 使用 memLevel=9（Python 默认 8 在大 profile 上会分叉）
  z      = deflate(compact_sorted_json, level=6, wbits=15, memLevel=9)
  padded = PKCS7_pad_16(z)
  d_raw  = AES_128_CBC_Encrypt(key=key16, iv=iv16, padded)
  ```
- **`prb/android`（传感器探测）**：
  ```text
  d_raw = u32_be(mode) + [u32_be(len(blob0)) + blob0] + [u32_be(len(blob1)) + blob1]
  # mode=0: blob0 = k32 (32B), blob1 = ciphertext
  # mode=1: blob0 = ciphertext, blob1 = k32 (32B)
  ```

---

## 3. 密码登录与会话密码学（`xhs_login.py`）

### 3.1 口令摘要

- 登录口令表单字段 `password = MD5(password.encode("utf-8")).hexdigest().lower()`（APK `fqc.i0.c`）。

### 3.2 SSK 密钥交换与 AES-256-GCM 解密

对应实现：`scripts/xhs_login.py::generate_keypair` / `decrypt_ssk`（还原 `AccountSskClient`）

1. 激活 / 密码登录 / 静默重登前，客户端生成临时 X25519 密钥对 `(priv32, pub32)`，将 `Base64Std(pub32)` 作为 `client_public_key_base64` 随表单提交。
2. 服务端返回 `data.ssk`（Base64 密文包，解码后 `>= 28` 字节，标准 60 字节 = `12B nonce + 32B ct + 16B tag`）。
3. 客户端本地解密：
   ```text
   shared = X25519(priv32, SERVER_PUBLIC_KEY)               # 32B
   # SERVER_PUBLIC_KEY = 2abd22ca0b02bb78a760935708be24e09bb369843669f235c5bc1cec11fab26f
   wire   = Base64StdDecode(data["ssk"])
   ssk32  = AES_256_GCM_Decrypt(key=shared, nonce=wire[:12], ct_tag=wire[12:], aad=None)
   ```
   解密校验输出长度恰好为 **32 字节**，以 Base64 形式存为 `ssk_b64`。

---

## 4. IM 长连接协议编解码（`xhs_im_longlink.py`）

对应实现：`scripts/xhs_im_longlink.py`（依据 `libxhslonglink.so` 静态反汇编 + 真机 14 帧实抓双向闭合）

### 4.1 10 字节固定帧头

```text
Offset  Size   Field
0       1B     b0        = 0x60 | direction (0x61 = C->S, 0x60 = S->C)
1       1B     b1        = frame_type (0x00 心跳, 0x01 Data, 0x02 Signal, 0x03 Sync)
2..3    2B     packed    : ext_len = (b2 << 4) | (b3 >> 4)  [12-bit]
                           body_len_hi = b3 & 0x0F          [4-bit]
4..5    2B     be16      : body_len_lo                      [总 20-bit body_len]
6..9    4B     be32      : task_id (心跳固定 0xFFFFFFFF)
10..           ext       : Protobuf longlink.packet.Options (ext_len 字节)
10+ext..       body      : 加密载荷 (body_len 字节)
```

### 4.2 会话密钥协商与载荷加解密

- **密钥协商**（`Lo69/d`）：NIST **P-256（secp256r1）** ECDH；公钥采用 33 字节 SEC1 压缩点编码为 66 位大写 Hex，放于首包 `Options.#4/#5`；原始 `generateSecret()` 输出 **32 字节共享密钥，直接作为 AES-256 密钥（零 KDF）**。
- **IV 来源**：`libxhslonglink.so` `.rodata` VA `0x2f0f0` 处 16 字节静态常量。
- **载荷封装**：
  ```text
  # 发送（Options.is_compress=1, is_encrypt=1）
  body = AES_256_CBC_PKCS5_Encrypt(key=ecdh_shared_32B, iv=IV_0x2f0f0, data=GZIP(protobuf_bytes))
  # 接收解密逆序：AES-256-CBC 解密 → 若 Options.is_compress 或命中 GZIP 魔数 1f 8b 则 GZIP 解压 → Protobuf 解码
  ```
- 已完整覆盖 25 个 `longlink::packet::*` 消息定义（含 `Options`、`SignalFrame`、`LoginPacket`、`LoginAckPacket`、`AckStreamData` 等）。
