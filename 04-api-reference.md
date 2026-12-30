# 04 · 常见接口调用手册与错误码参考

本文档整理小红书 Android **9.57.0** 常用官方接口的请求路径、域名簇、核心参数、签名要求与常见响应/错误码说明。

> **域名簇说明**：下表默认写出 CN 簇域名（`*.xiaohongshu.com`）；当会话属于海外 Intl 簇（`cluster="intl"`）时，按 `02-parameters-and-fingerprint.md` §3 替换为对应的 `*.rnote.com`（例如 `edith.rnote.com` / `rec.rnote.com` / `so.rnote.com` / `as.rnote.com`）。

---

## 1. 设备注册与冷启动激活接口

| 步骤 | Method | Host | Path | 请求体 / 关键要求 | 成功响应要点 |
|---:|---|---|---|---|---|
| 1 | `GET` | `edith` | `/api/sns/v1/system/device_type` | 首次发 `guest` shield 触发 `406` 取 `xy-ter-str`；派生 `K64` 后用 `guest_territory` 重发 | `200`（领地绑定成功） |
| 2 | `POST` | `www` | `/api/sns/v1/system_service/pre_activate_bind` | 激活前设备绑定 | `200` |
| 3 | `POST` | `as` | `/api/v1/register/android` | JSON `{"a","c","d","k"}`；首次匿名阶段 `identifier_flag=0, device_level=0`；`d` 为 21 键密文 | `200`，`data.g` 为 56-hex `x-mini-gid` |
| 4 | `POST` | `as` | `/api/v1/cfg/android` | 携带新 `gid` | `200` |
| 5 | `POST` | `as` | `/api/v1/dvf/gch/android` | 设备校验挑战查询 | `200` |
| 6 | `POST` | `edith` | `/api/sns/v1/user/activate` | Form 含 `android_id`、`client_public_key_base64`、`install_first_open=true` 等 | `200`，返回游客 `session(SID)`、`userid`、`ssk`、`user_token` |
| 7 | `POST` | `as` | `/api/v1/profile/android` | `d` 为 199 键设备画像密文（`zlib memLevel=9 + AES-128-CBC`） | `200`，返回 `profile_u` |
| 8 | `POST` | `as` | `/api/v1/prb/android` | `d` 为 `u32BE(mode) + [len+blob]*2`（9 键传感器 JSON 密文 + `k32`） | `200` |

> **说明**：APK 9.57.0 还声明了扩展设备上报表（`device/regist`、`update_device`、`regist/v3`、`uginfo`、`device_params_info` 与 `dvf/vat/android`），其中仅 `device/regist` 包含于可选 `PreloadPlan(profile="extended")`，其余当前未纳入默认激活链。

---

## 2. 密码登录与静默续期接口

> 本开源版本仅提供**手机号密码登录**与 **`device_password` 静默续期**，不包含短信验证码登录与账号注册接口。

| 能力 | Method | Path | 核心 Form 字段 | 响应处理 |
|---|---|---|---|---|
| 密码登录 | `POST` | `/api/sns/v4/user/login/password` | `phone`, `zone`, `password`（MD5 小写）, `client_public_key_base64`, `android_id` 等设备字段 | `decrypt_ssk` 解密 32B SSK；存新 `sid / id_token / device_password`，并按 `account_geographic_zone` 归属 `cn/intl` 簇 |
| 静默续期 | `POST` | `/api/sns/v4/user/login/device_password` | `user_id`, `device_password`, `client_public_key_base64`（17 键 Form） | 轮换下发新 `sid` 与新 `device_password`（替代废弃的 `refresh_session`） |

---

## 3. 核心业务与内容接口

以下接口均需携带完整 `x-mini-*` + `shield` + `xy-common-params`（已登录态使用 `main` shield，218 字符）。

| 接口 | Method | Host | Path & 核心 Query / Body | 注意事项 |
|---|---|---|---|---|
| 系统配置 | `GET` | `edith` | `/api/sns/v1/system_service/config?launchtimes=1` | 游客态即可 200，常用于连通性探活 |
| 当前账号 | `GET` | `edith` | `/api/sns/v3/user/me` | 校验登录态是否有效（`-100` 表示会话过期） |
| 用户资料 | `GET` | `edith` | `/api/sns/v3/user/info?user_id=<24位hex>` | 查询指定用户公开主页资料 |
| 首页推荐流 | `GET` | `rec` | `/api/sns/v6/homefeed?oid=homefeed_recommend&num=18&start=0&source=explore` | 必须使用 `rec` 域名；海外自动切 `rec.rnote.com` |
| 笔记搜索 | `GET` | `so` | `/api/sns/v10/search/notes?keyword=<url编码>&page=1&page_size=20&sort=general&search_id=<随机ID>&source=explore_feed` | 支持 `filters` JSON 做排序/类型/时间筛选；`x_trace_page_current=search_result` |
| 用户搜索 | `GET` | `edith` | `/api/sns/v3/search/user?keyword=<url编码>&page=1&page_size=20&search_id=<随机ID>&source=explore_feed` | 返回匹配用户列表 |
| 图文笔记详情 | `GET` | `edith` | `/api/sns/v1/note/imagefeed?note_id=<24位hex>&source=explore&page=1&num=10` | 返回标题、正文、图片列表与作者信息 |
| 视频笔记详情 | `GET` | `edith` | `/api/sns/v1/note/feed?note_id=<24位hex>&source=explore` | 视频类笔记返回视频流地址与元信息 |
| 一级评论列表 | `GET` | `edith` | `/api/sns/v5/note/comment/list?note_id=<24位hex>&start=&num=20&show_priority_sub_comments=1&source=explore_feed` | **第 1 页 `start` 必须留空**（不可填 `0`）；翻页取响应 `data.cursor` 填入 `start` |
| 二级子评论 | `GET` | `edith` | `/api/sns/v3/note/comment/sub_comments?note_id=<24位hex>&comment_id=<24位hex>&start=&num=10&source=explore_feed` | 第 1 页 `start` 留空，翻页同样传 `cursor` |
| TinyToken 刷新 | `POST` | `edith` | `/api/sc/tt`<br>JSON: `{"preview_type":12,"cursor_score":"<uuid>","user_id":"<uid>","user_action":"34","refresh_type":"0"}` | 返回 `{"ts":{"xy-tt":"..."}}`；若遇 `406 + xy-ter-str` 自动派生 `K64` 重试 |

---

## 4. 本地控制台（`app-web`）常用管理 API

| Method & Route | 用途 |
|---|---|
| `GET /api/overview` | 获取运行态总览、32 款机型预设、Android 11–15 版本列表与已保存会话列表 |
| `GET /api/virtual/models` | 获取可用机型预设与 Android 版本列表 |
| `POST /api/virtual/activate` | 一键纯 PC 虚拟设备冷启动激活（支持 `model_preset`、`android_version`、`gp_preset`、`proxy`） |
| `POST /api/login/password` | 手机号密码登录（MD5 摘要 + X25519/AES-256-GCM SSK 解密并落盘会话） |
| `POST /api/sessions/<name>/relogin` | `device_password` 静默续期，轮换 SID |
| `POST /api/sessions/<name>/tt` | 刷新并持久化该会话的 `xy-tt` |
| `POST /api/sessions/<name>/check` | 校验游客态（`homefeed`）或账号态（`user/me`）是否有效 |
| `GET / POST /api/proxies`、`PUT / DELETE /api/proxies/<id>` | 本地代理池管理（脱敏存储于 `dynamic/proxies.json`，支持 `POST /api/proxies/import` 批量导入、`/<id>/test` / `/test-all` 测速、`<id>/bind` 绑定会话，并在激活/登录/调试支持 `proxy_id` 引用） |
| `POST /api/xhs/call` | 通用签名转发（自动按会话簇重写 Host、支持 `tt_policy` / `cookie_policy`、代理池 `proxy_mode="saved"` 与本地缓存） |
| `POST /api/session/preload` | 冷启动配置预加载预览/执行（默认 `dry_run=true`） |
| `GET /api/im/schema` & `POST /api/im/decode` / `encode` | IM 长链离线编解码工具 |
| `GET /api/media/proxy?url=...` | 白名单媒体代理（含 SSRF/私网阻断、大小上限、`rvif/heif → webp/jpg` 改写与 `Range` 透传） |

---

## 5. 常见状态码与业务错误码诊断表

| HTTP / 业务 `code` | 含义与正确处理方式 | 自动重试 |
|---|---|:-:|
| `200` / `0` | 成功 | — |
| `406`（带 `xy-ter-str`） | 首次设备/领地握手：用 `derive_k64` 解析 `xy-ter-str` 后使用新 `K64` 重发一次 | 仅握手 1 次 |
| `406`（无有效 `xy-ter-str`） | 网关风控诱饵拒绝：检查签名头、集群一致性和 `K64` | 否 |
| `461` | 强安全验证 / 风控拦截：建议更换住宅代理出口 IP 或稍后重试 | 否 |
| `588` | 网关拒绝（常见于激活前签名/设备态异常或代理出口受限） | 否 |
| `-100` | 登录态 `sid` 已失效，触发单次 `device_password` 静默重登 | 续期后 1 次 |
| `-13005` | 账号或密码错误：核对区号、手机号与密码 | 否 |
| `-13013` | 该账号未启用密码登录：需先在官方 App 内设置登录密码 | 否 |
| `-9143` | `device_password` 绑定设备校验不通过（设备身份漂移），请重新执行密码登录 | 否 |
| `-1`（`viewerUserId is empty`） | 账号数据区与请求域名簇不匹配（如 CN 账号发往 `edith.rnote.com`），按 `account_geographic_zone` 纠正集群 | 切簇后重试 |
