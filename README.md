# Fast Note Sync Rust

![Rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust&logoColor=white)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
![Protocol](https://img.shields.io/badge/Protocol-REST%2094%2F94%20%C2%B7%20WS%2029%2F29%20%C2%B7%20MCP%2026%2F26-brightgreen)
![Tests](https://img.shields.io/badge/tests-567%20passing-brightgreen)

> **为 Obsidian Fast Note Sync 打造的高性能 Rust 服务端**：**10× 更省内存**（空闲 11.8 MB / 峰值 34.0 MB，对比 Go 版 121.5 MB / 568.6 MB）、**最高 4.7× 更低延迟与 4.5× 更高吞吐**、**零 GC 停顿**、**31.8 MB 单二进制内嵌 WebGUI**（对比 Go 镜像 429 MB）。
>
> **三方实测领先（Rust vs Go v3.6.1 vs Self-hosted LiveSync / CouchDB 3.5.4）**：同一 9,241 篇笔记数据集上，单篇完整读取 p50 **0.35 ms**（Go 2.39 ms / LiveSync 4.67 ms）、空闲内存 **10.9 MB**（Go 115.8 MB / LiveSync 188.5 MB）；9,241 篇全量冷同步 **2.31 s** 完成，服务端峰值内存仅 **44.9 MB**、CPU **0.73 s**——比 Go 省 **6.3×** 峰值内存与 **4.6×** CPU，比 LiveSync 快 **1.53×** 且省 **5.3×** 峰值内存与 **5.4×** CPU。
>
> **零成本原位替换**：完整实现上游 `haierkeys/fast-note-sync-service`（Go v3.6.1）的 **94/94 REST 路由、29/29 WebSocket action（含 pv2 Protobuf）、26/26 MCP 工具**，对外协议、SQLite Schema、磁盘布局与 JWT 派生完全兼容——现有 Obsidian 插件与数据库无需迁移即可直接切换，并已在 **9,241 篇笔记**的生产库上完成读路径零差异校验、写路径 26/26 全链路验证并稳定承载日常同步；同时新增 `POST /api/note` 防误清空护栏（`FNS_ANTI_WIPE_PREFIXES`）、配置热更新与精简自托管看板。

![Fast Note Sync Rust Embedded WebGUI Dashboard](docs/assets/dashboard.png)

*内嵌 WebGUI 看板：深色自托管 Dashboard，一屏掌握 Vault 管理、系统资源、在线客户端与版本信息。*

## 快速开始

### 3 条命令跑起来

```bash
git clone https://github.com/FEI352/fast-note-sync-rust.git && cd fast-note-sync-rust/fns-rust
cargo build --release
FNS_DATA_DIR=./data FNS_AUTH_TOKEN_KEY='<随机密钥>' FNS_PORT=18092 ./target/release/fns-rust
```

默认监听 `127.0.0.1:18092`，数据目录 `./data`。生产环境建议通过 systemd 或容器运行，并设置强随机 `FNS_AUTH_TOKEN_KEY`、`FNS_SHARE_TOKEN_KEY`。设置 `FNS_UPDATE_CHECK=false` 可完全关闭远端版本检查网络请求。

### 从 Go 原位替换

1. **复用同一数据目录与密钥**：`FNS_DATA_DIR` 指向现有 storage，`FNS_AUTH_TOKEN_KEY`、`FNS_MACHINE_ID` 与 Go 保持一致（JWT 密钥为 `auth_token_key + "_" + machineId`），现有客户端与 JWT 直接可用，无需重新登录或迁移数据。
2. **并行影子验证**：以 `FNS_READONLY=true` 启动 Rust 实例（数据库以 `mode=ro` 打开、不执行 DDL、写端点拒绝），对读路径做实时比对。`FNS_MACHINE_ID` 省略时自动探测，也可用 `FNS_SERVER_UUID_PATH` 指向与 Go 同源的文件。
3. **切换流量**：将反向代理上游指向 Rust 端口。Rust 自建全文索引落独立目录 `storage/rust_fts/`，不修改 Go 的 `vault_fts/`，随时可以切回 Go。

<details>
<summary><b>完整环境变量清单</b></summary>

| 变量 | 默认值 | 说明 |
|---|---|---|
| `FNS_DATA_DIR` | `./data` | 数据目录（SQLite 数据库、vault 文件） |
| `FNS_PORT` | `18092` | 监听端口（绑定 `127.0.0.1`，建议前置反向代理） |
| `FNS_AUTH_TOKEN_KEY` | 开发默认值 | 认证令牌密钥，生产必须修改，且与 Go 一致 |
| `FNS_MACHINE_ID` | 自动探测 | 必须与 Go 一致，参与 JWT 密钥派生 |
| `FNS_SHARE_TOKEN_KEY` | `fns` | 分享令牌 HMAC 密钥，生产必须修改 |
| `FNS_REGISTER_IS_ENABLE` | `false` | 是否开放注册 |
| `FNS_ADMIN_UID` | `0` | 管理员 UID |
| `FNS_READONLY` | `false` | 只读影子模式：库以只读方式打开，不执行 DDL，写端点拒绝 |
| `FNS_HISTORY_MAX_VERSIONS` | `100` | 每篇笔记保留的历史版本上限；`0` 不限，负数回退 100 |
| `FNS_ANTI_WIPE_PREFIXES` | 空（关闭前缀保护） | 防清空护栏的受保护目录前缀，逗号分隔，末尾 `/` 可省略；仅作用于前缀下直属 `.md` 笔记；未设置时跳过短内容覆盖检查，缺 `content` 硬门禁仍始终生效 |
| `FNS_UPDATE_CHECK` | `true` | 远端版本检查总开关；关闭后不发任何网络请求 |
| `FNS_UPDATE_REPO` | `FEI352/fast-note-sync-rust` | 版本检查目标仓库（拼 GitHub Releases API） |
| `FNS_UPDATE_URL` | 空 | 完整版本清单地址（优先级高于 `FNS_UPDATE_REPO`） |
| `FNS_UPDATE_PROBE_URLS` | 空 | `/api/version/probe` 探测地址（逗号分隔，最多 2 个） |
| `FNS_ADMIN_RESTART_MODE` | 空 | 默认禁用管理重启；设为 `exit` 允许退出进程，由 systemd / 容器策略拉起 |

</details>

<details>
<summary><b>版本检查与更新通道</b></summary>

默认（`FNS_UPDATE_URL` 为空）请求：

```text
https://api.github.com/repos/FEI352/fast-note-sync-rust/releases
```

使用自定义更新通道时，将 `FNS_UPDATE_URL` 指向可匿名读取的版本清单（GitHub release 列表 JSON 或自定义清单 JSON）。拉取失败 / 超时（4s）/ 非 2xx 时接口安全降级为零值，不影响 `/api/version` 主流程。

</details>

## 核心实测摘要

同数据、同 JWT、同机，Go 与 Rust 串行实测（完整方法与数据见 [Go vs Rust 基准测试](#go-vs-rust-基准测试)）：

| 维度 | Go v3.6.1 | Rust | 相对 Go |
|---|---:|---:|---:|
| 单请求延迟 p50 | 3.80 ms | **0.81 ms** | **1.9× ~ 4.7× 更低** |
| 尾延迟 p99 | 7.13 ms | **1.62 ms** | **1.4× ~ 8.6× 更低** |
| 吞吐 RPS | 259.5 req/s | **1,178.8 req/s** | **1.7× ~ 4.5× 更高** |
| 单请求 CPU | 4,912 µs/req | **812 µs/req** | **2.2× ~ 6.0× 更省** |
| 空闲 RSS | 121.5 MB | **11.8 MB** | **10.3× 更少** |
| 生命周期峰值内存 HWM | 568.6 MB | **34.0 MB** | **16.7× 更少** |
| 二进制 / 镜像体积 | 429 MB | **31.8 MB**（含约 23 MB 内嵌 WebGUI） | **13.5× 更小** |

> 注：前四行取 `GET /api/note` 串行（serial）代表性实测值；「相对 Go」列为全部 3 个端点 × 4 档并发中的实测区间。

几个最直观的数字：

- **`GET /api/note` 并发 100**：Go p99 **`303.15 ms`** → Rust **`35.29 ms`**（尾延迟 **8.6×**）。
- **弱机交叉验证（5 核 / 10 GB）**：Go 空闲 RSS `123.4 MB` / 峰值 HWM `256.9 MB` → Rust **`7.6 MB` / `23.7 MB`**（16.2× / 10.8×）。
- **代码规模**：Rust 后端源码 **41,133 行** + 测试 **18,128 行**；上游 Go v3.6.1 非测试业务代码 **73,988 行**。

## 功能覆盖与兼容矩阵

| 域 | 能力 | 与 Go v3.6.1 对齐 / 验证 |
|---|---|---|
| REST API | **94 条路由**（Go 87 个操作 + 7 个方法组合） | **94/94 注册，零意外 304**；HTTP 恒 200，业务码在 `code` |
| WebSocket | **29 / 29 action** 收发双向；首帧鉴权、心跳、NoteSync 分页、写通道、广播 | 文本 JSON 帧与 pv2 protobuf `pb` 二进制帧；`00` 附件分片通道互不干扰 |
| MCP | **26 / 26 工具**，含 Streamable HTTP（POST / GET / DELETE）与旧版 SSE `/sse` + `/message` | 与 Go `tool_metadata.go` 逐字段一致 |
| 鉴权与权限 | JWT HS256 + nonce 轮换、client / UA / IP 绑定、三维 RBAC、`FNS_READONLY` 只读闸 | bcrypt cost=10 与 Go 同算法；同一 `auth_token_key + "_" + machine_id` 密钥派生 |
| 笔记 | 增删改查、`append` / `prepend` / `replace` / `rename`、frontmatter patch、软删 / 恢复 / 回收站清空、三方合并与冲突快照 | 写路径 26/26 验证；`POST /api/note` 服务端防清空硬门禁 |
| 历史版本 | `note/history`、`note/histories` 分页、`history/restore`、延迟快照与 `diff_patch` | 从生产抽 60 组真实配对双向验证，**60/60 字节一致**；支持版本数上限清理 |
| 双链 | `backlinks` / `outlinks`、wikilink 与 embed 解析 | 写路径自动挂载派生索引 |
| 全文检索 | 自建倒排索引，复刻 Bleve `cjk` bigram 四段分析链，`searchMode=content` | 独立库 `storage/rust_fts/`；实测全量重建 **535 秒 / 9,255 篇 / 索引 505 MB** |
| 附件 | 上传（1 GB 请求体上限）、下载、元数据、列表、重命名、软删 / 恢复 / 回收站清空、CORS 预检、多区间 Range、静态附件服务 | `00` 分片通道与 multipart 均实现 |
| 文件夹 | CRUD、`folder/tree`、`folder/notes`、`folder/files`、FID 分配、空目录清理 | 与 Go 同语义 |
| Vault / Storage / Setting | 全端点，含 `vault/rebuild-index`、`vault/force-delete-item`、`storage/enabled_types`、`storage/validate` | 配置脱敏与校验对齐 |
| 分享 | 笔记 / 附件分享、密码、短链、`shares` 列表、`notes/share-paths` | 独立 `ShareAuthToken` HMAC-SHA256 鉴权 |
| 管理面 | `admin/config` GET / POST 真实热更新、用户列表 / 创建 / 更新、系统信息、在线客户端与踢出、管理员检查 | `POST /api/admin/config` 校验 → 原子落盘 → 热切换；`DELETE /api/admin/ws_client/:traceId` 真正发送 Close(1000) |
| 运维面 | `backup/*` 5 路由（真实 ZIP 与 `backup_history`）、`git-sync/*` 7 路由（真实 git clone/fetch/commit/push）、`version/probe` | 版本检查后台定时拉取，内存快照只读，永不阻塞请求 |
| WebGUI | 内嵌 Vite 构建产物、`/webgui/`、预压缩 `.br` / `.gz` 协商、`/api/support` 读嵌入 JSON | 自托管看板布局：笔记库管理、服务信息、在线客户端、版本信息 |
| 可观测 | trace_id 全链路、`sync_log` 落库、访问日志、中英错误文案 i18n | 逐字节零差异 |
| 数据库 | 按域分库：`db.sqlite3`、`db_user_<uid>.sqlite3`、vault / history / link / file / folder / setting / share / storage / sync_log / backup / git_sync | schema 与生产库逐列 / 逐索引兼容 |

## 工程亮点

- **原生 Rust 性能工程**：Axum 0.8 + Tokio + SQLx，零追踪式 GC；类型系统承担参数与状态约束，不照搬 GORM 样板与 Go 运行时。
- **零依赖 pv2 Protobuf**：手写 protobuf wire 编解码，不引入 `prost` / `protoc`，离线可构建、二进制零膨胀；覆盖 76 个 message 字段表、27 个上行 typed action 解码与 38 个下行 typed action 编码，恢复 `protocol=protobuf && pb=1` 下的 `protobufAck` 协商，未协商连接按 Go 语义丢弃 pb 帧。
- **生产级防误清空护栏**：`POST /api/note` 的 `content` 缺失或为 `null` 直接返回 HTTP 400，合法空笔记须显式传 `"content": ""`；`FNS_ANTI_WIPE_PREFIXES` 指定受保护目录前缀，阻止极短内容覆盖既有正文（HTTP 400），支持 `forceEmpty: true` / `force_empty: true` / `X-Force-Empty: 1` 显式放行。
- **管理面实时热更新**：`POST /api/admin/config` 校验 → 原子落盘 `<data>/config/rust-admin.json`（0600）→ 内存热切换，重启自动叠加恢复；GET 脱敏 `***` 且 `***` 回传不覆盖真实密钥。`GET /api/admin/ws_clients` 返回真实客户端元数据，`DELETE /api/admin/ws_client/:traceId` 发送 `Close(1000, "kicked by admin")`。
- **无痛回滚与只读影子模式**：`FNS_READONLY=true` 下数据库以只读打开、不执行 DDL、写端点拒绝；Rust 自建检索索引落独立 `storage/rust_fts/`，不触碰 Go 的 `vault_fts/`。
- **历史版本治理**：`cleanupExcessVersions` 按 `FNS_HISTORY_MAX_VERSIONS`（默认 100，`0` 不限，负数回退 100）写入后清理超限行与目录，历史目录不会无限增长。
- **WebSocket 稳定性打磨**：中间批次补发 `NoteSyncBatchAck` 支撑大库首同步；补齐 Go 3.6.1 缺失错误码并接入 303 限流；`ClientInfo` 补齐版本字段并兼容真实插件键名；全局 CORS、短缓存策略与面板改名缓存失效全面对齐。
- **自托管 WebGUI**：内嵌 Vite 构建产物；看板重整为「笔记库管理 + 服务信息 + 在线客户端 + 版本信息」，移除帮助与支持面板；版本检查默认指向本仓库 GitHub Releases，仓库链接与更新探测源均可配置，无硬编码部署域名。
- **单二进制 + 完整测试**：`rust-embed` 内嵌 WebGUI 与多语言支持者数据；`opt-level="z"` + LTO + strip 后约 **31.8 MB**。**567 个测试用例**（`src/` 单元测试 + `tests/` 16 个集成测试文件），源码 41,133 行 + 测试 18,128 行。

## Go vs Rust 基准测试

**测试日期**：2026-12-12  
**被测对象**：
- **Go**：`haierkeys/fast-note-sync-service` v3.6.1，生产同版二进制
- **Rust**：本仓库 `fns-rust` release 构建（`opt-level = "z"` + LTO + strip）

**数据集**：同一份生产数据副本——**9,241 篇笔记**，`database` 264 MB + `vault` 147 MB。

### 测试条件

主力机 12 核 / 30 GB（Debian 12，tmpfs 数据），另在 5 核 / 10 GB 弱机交叉验证；双实现各自独立数据副本与端口、同 JWT、串行执行，正式测试前各 200 次请求预热。

<details>
<summary><b>测试环境与隔离细节</b></summary>

| 项 | 主力测试机 | 弱机交叉验证 |
|---|---|---|
| 规格 | 12 核 / 30 GB | 5 核 / 10 GB |
| 系统 | Debian 12 | Debian 12 |
| 数据位置 | tmpfs（`/dev/shm`） | 同数据 tmpfs |

| 项 | 做法 |
|---|---|
| 数据隔离 | Go 与 Rust 各用一份独立副本，互不影响 |
| 端口隔离 | Go 9301、Rust 9302，不涉及生产端口 |
| 进程隔离 | 每个实现独占一个进程，**串行执行**，不互相争 CPU |
| 数据位置 | 均在 tmpfs，排除磁盘 IO 差异 |
| 鉴权一致 | 同一 JWT（同一 `auth_token_key` 与各自 `machine_id` 签名），完整走鉴权链路 |
| 预热 | 正式测试前各 200 次请求预热 |
| 连接复用 | 串行测试复用单连接；并发测试每线程独立连接 |

</details>

### 延迟与吞吐（主力机 12 核）

单位：延迟 ms，吞吐 req/s。`serial` = keep-alive 单连接串行；`conc N` = N 线程并发。

**`GET /api/note`** — 单篇读取：JWT 验签 + DB 查询 + 磁盘正文读取

| 并发 | Go p50 | Go p99 | Go rps | Rust p50 | Rust p99 | Rust rps | 吞吐倍数 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | 3.80 | 7.13 | 259.5 | **0.81** | **1.62** | **1178.8** | **4.5×** |
| 10 | 8.65 | 16.43 | 1082.1 | **2.31** | **5.48** | **3932.2** | **3.6×** |
| 50 | 50.71 | 113.88 | 896.0 | **6.83** | **43.14** | **3868.9** | **4.3×** |
| 100 | 109.51 | 303.15 | 769.5 | **6.86** | **35.29** | **2363.4** | **3.1×** |

**`GET /api/notes`** — 分页列表：DB 扫描 + 排序

| 并发 | Go p50 | Go p99 | Go rps | Rust p50 | Rust p99 | Rust rps | 吞吐倍数 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | 6.24 | 9.39 | 163.9 | **3.22** | **7.65** | **289.3** | 1.8× |
| 10 | 13.67 | 23.65 | 698.5 | **8.27** | **11.96** | **1179.9** | 1.7× |
| 50 | 128.02 | 588.97 | 342.0 | **64.98** | **82.70** | **760.2** | 2.2× |
| 100 | 246.50 | 750.40 | 342.4 | **128.39** | **136.79** | **768.3** | 2.2× |

**`GET /api/vault`** — vault 列表

| 并发 | Go p50 | Go p99 | Go rps | Rust p50 | Rust p99 | Rust rps | 吞吐倍数 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | 1.15 | 4.50 | 739.1 | **0.36** | **0.78** | **2611.0** | 3.5× |
| 10 | 3.86 | 18.08 | 2062.2 | **1.61** | **8.27** | **4460.3** | 2.2× |
| 50 | 20.67 | 98.67 | 1733.8 | **4.20** | **32.47** | **4120.2** | 2.4× |
| 100 | 23.10 | 113.84 | 2027.5 | **2.42** | **16.69** | **3904.1** | 1.9× |

> 差距最大的是尾延迟：`note_get` 并发 100 时 Go p99 **303 ms**，Rust **35 ms**（8.6×）。  
> 差距最小的是 `notes_list`（1.7–2.2×）：两者都撞在 SQLite 分页扫描上，属存储层瓶颈而非语言开销；但 p99 仍是 Go 750 ms vs Rust 137 ms（5.5×）。

### 内存

| 指标 | Go v3.6.1 | Rust | 倍数 |
|---|---:|---:|---:|
| 空闲 RSS（启动后） | 121.5 MB | **11.8 MB** | **10.3×** |
| 低压后峰值 RSS | 258.0 MB | **28.0 MB** | 9.2× |
| 高压后峰值 RSS（并发 100） | 295.0 MB | **30.9 MB** | 9.5× |
| **进程生命周期峰值 HWM** | **568.6 MB** | **34.0 MB** | **16.7×** |
| 空闲 `RssAnon`（真实堆） | 64.9 MB | **3.2 MB** | **20.3×** |

**弱机交叉验证（5 核 / 10 GB）**：

| 指标 | Go | Rust | 倍数 |
|---|---:|---:|---:|
| 空闲 RSS | 123.4 MB | **7.6 MB** | 16.2× |
| 峰值 HWM | 256.9 MB | **23.7 MB** | 10.8× |
| `note_get` serial p50 | 7.52 ms | **1.47 ms** | 5.1× |
| `note_get` serial rps | 73.4 | **308.6** | 4.2× |

结论方向一致：换到弱机后 Rust 的优势不减，内存倍数甚至更大。

### CPU 消耗

单位 µs/请求（进程级 CPU 时间 ÷ 请求数，含 GC 等后台开销）。

| 场景（serial） | Go | Rust | 倍数 |
|---|---:|---:|---:|
| `note_get` | 4,912 µs | **812 µs** | **6.0×** |
| `notes_list` | 6,888 µs | **3,138 µs** | 2.2× |
| `vault_list` | 1,813 µs | **325 µs** | **5.6×** |

并发时的核心占用（`cores` = CPU 秒 ÷ 墙钟秒）：

| 场景 | 并发 | Go cores | Rust cores | 说明 |
|---|---:|---:|---:|---|
| `note_get` | 50 | 6.32 | 3.33 | Rust 用一半核数跑出 4.3× 吞吐 |
| `note_get` | 100 | 5.75 | 3.03 | Go 核数约为 Rust 的 1.9× |
| `vault_list` | 100 | 4.83 | **1.40** | Rust 几乎单核处理 |
| `notes_list` | 100 | 5.30 | 4.13 | 都受 IO 限制 |

Go 在高并发时会吃到 5–7 核（GC 并行 + goroutine 调度）；Rust 约 3 核即可达到更高吞吐。

### 汇总

| 维度 | Rust 相对 Go |
|---|---|
| 单请求延迟（p50） | **1.9× ~ 4.7× 更快** |
| 尾延迟（p99） | **1.4× ~ 8.6× 更低** |
| 吞吐（RPS） | **1.7× ~ 4.5× 更高** |
| 单请求 CPU | **2.2× ~ 6.0× 更省** |
| 空闲内存 | **10.3× 更少** |
| 峰值内存（HWM） | **16.7× 更少** |
| 二进制 / 镜像体积 | **31.8 MB vs 429 MB（13.5× 更小）** |

<details>
<summary><b>测量口径、边界说明与复现</b></summary>

**测量口径**

- **延迟**：`time.perf_counter()` 包住 request + response + read，单位 ms。
- **CPU**：`/proc/<pid>/stat` 的 `utime + stime` 增量 ÷ `SC_CLK_TCK`，含子进程与全部线程。
- **内存**：`/proc/<pid>/status` 的 `VmRSS`（当前）、`VmHWM`（生命周期峰值）、`RssAnon`（匿名页，近真实堆）。
- **RPS**：请求数 ÷ 墙钟秒；并发场景每线程独立连接。
- **cores**：CPU 秒 ÷ 墙钟秒，即进程实际占用核数。

**口径说明**

1. Go 启动期后台任务 `NoteHistory` / `SyncFIDTask` 会产生 ERROR 日志并占用少量 CPU，属 Go 既有行为，未剔除；Rust 对应后台任务更轻。
2. 数据副本为精简版（264 MB database + 147 MB vault，不含附件与历史）；若用完整数据集，Go 的内存劣势会更大。
3. 弱机节点同时承载多项生产服务，其绝对值仅作方向参考，不与主力机直接比较。
4. Rust 的 FTS 索引在首次 `searchMode=content` 查询时会全量重建（9,255 篇约 535 秒），本次基准未包含该场景，以确保延迟口径纯净。
5. 基准数据采自 2026-12-12 的 release 构建；测量脚本与原始 JSON 包含内部主机与路径信息，未随公开仓库分发；按上述口径可独立复现。

</details>

## 与 Self-hosted LiveSync (CouchDB) 对比基准

**测试日期**：2026-12-16  
**被测对象**：
- **Rust**：本仓库 `fns-rust` release 构建
- **Go**：`haierkeys/fast-note-sync-service` v3.6.1
- **LiveSync**：Self-hosted LiveSync 服务端方案 —— 官方 **Apache CouchDB 3.5.4**（`couchdb:3` 镜像，`single_node=true`），客户端 E2EE 关闭（不把客户端加密 CPU 计入服务端对比）

**数据集**：同一份 **9,241 篇笔记**的只读快照。CouchDB 按 LiveSync 原生明文分块 Schema 灌入——每篇 1 个元数据文档（`type: "plain"` + `children`）+ 按 50 KB 上限 UTF-8 安全分块、SHA-256 内容寻址去重的 `h:` 叶子文档：**9,241 元数据 + 8,903 叶子 = 18,144 文档**，bulk load 2.96 s。  
**测试条件**：同一台 12 核 / 30 GB Debian 12 测试机，数据位于 tmpfs，单实现独占进程、串行测试；每场景正式测量前 50 次预热，每并发档位持续 4 s，keep-alive 连接，三套系统使用同一份 Go 压测客户端；CPU 取服务进程 `/proc/<pid>/stat`（utime + stime + cutime + cstime），内存取 `VmRSS` / `VmHWM`。

### 资源与磁盘占用

| 指标 | Rust | Go v3.6.1 | LiveSync (CouchDB 3.5.4) |
|---|---:|---:|---:|
| 二进制 / 镜像体积 | **31.8 MB**（单二进制） | 429 MB（镜像） | 264 MB（`couchdb:3` 镜像） |
| 空闲 RSS（加载 9,241 篇并静置 10 s） | **10.9 MB** | 115.8 MB | 188.5 MB |
| 本次完整基准峰值 HWM（含 100 并发写） | **204.0 MB** | 623.1 MB | 374.6 MB |
| 9,241 篇笔记在库占用（口径不同） | 263.2 MB（多年生产库：含完整版本历史 + 内置 FTS 索引 + 同步日志） | 同左 | 33.0 MB（仅单次快照 revision，无历史版本、无 FTS 索引） |

> **在库占用不是同一口径**：Rust / Go 的 263.2 MB 是多年生产 SQLite 目录，包含完整版本历史、内置 FTS 全文检索索引与同步日志等完整能力；本次 CouchDB 基准实例只灌入每篇笔记的单个快照 revision，没有任何历史版本与全文检索索引。33.0 MB 是「仅当前快照、无历史无 FTS」的最小数据集合，不能作为 CouchDB 更省空间的依据。
>
> **峰值内存**：Rust 本次 204.0 MB 峰值已包含 100 并发写风暴，仍比 Go（623.1 MB）低 3×、比 CouchDB（374.6 MB）低近 2×；常规只读/同步场景的生命周期 HWM 为 **34.0 MB**。

### 协议延迟与吞吐

单位：延迟 ms，吞吐 req/s。`serial` = 单 keep-alive 连接串行；`10/50/100` = 对应并发线程数。

**单篇笔记完整读取** — FNS：`GET /api/note`（鉴权 + DB 查询 + 磁盘正文）；LiveSync：`GET /obsidian/{meta}` → `POST /obsidian/_bulk_get` 重组正文

| 并发 | Rust p50 | Rust p99 | Rust rps | Go p50 | Go p99 | Go rps | LiveSync p50 | LiveSync p99 | LiveSync rps |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | **0.35** | **1.15** | **2529.8** | 2.39 | 6.24 | 390.7 | 4.67 | 11.63 | 199.6 |
| 10 | **0.99** | **4.52** | **8010.5** | 5.62 | 21.26 | 1494.0 | 7.65 | 20.78 | 1172.8 |
| 50 | **7.48** | **32.46** | **5725.3** | 22.34 | 88.93 | 1860.0 | 28.80 | 56.44 | 1653.6 |
| 100 | **18.63** | **48.34** | **4896.8** | 39.17 | 195.44 | 1982.1 | 60.06 | 109.88 | 1594.0 |

**列表分页 100 条** — FNS：`GET /api/notes?page=1&pageSize=100`；LiveSync：`GET /obsidian/_all_docs?limit=100`

| 并发 | Rust p50 | Rust p99 | Rust rps | Go p50 | Go p99 | Go rps | LiveSync p50 | LiveSync p99 | LiveSync rps |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | 10.02 | 16.62 | 94.2 | 16.89 | 26.20 | 58.1 | 4.32 | 10.93 | 213.5 |
| 10 | 101.68 | 135.32 | 97.7 | 60.02 | 164.83 | 152.4 | 12.91 | 32.71 | 712.8 |
| 50 | 497.53 | 618.15 | 97.5 | 469.15 | 1124.11 | 88.8 | 50.05 | 109.40 | 949.6 |
| 100 | 968.33 | 1038.40 | 102.3 | 1031.88 | 1931.31 | 81.0 | 94.58 | 172.62 | 1020.1 |

> **API 载荷不同，不是同等工作量对比**：CouchDB 的 `_all_docs?limit=100` 只返回裸文档 ID / rev（不含笔记正文与元数据），而 FNS 的 `GET /api/notes?pageSize=100` 返回完整笔记载荷与元数据；该表是两种 API 返回体量的端到端耗时，不应解读为 LiveSync 在列表读取上更快。

**单篇笔记写入** — FNS：`POST /api/note`；LiveSync：`POST /obsidian/_bulk_docs`（1 叶子 + 1 元数据文档）

| 并发 | Rust p50 | Rust p99 | Rust rps | Go p50 | Go p99 | Go rps | LiveSync p50 | LiveSync p99 | LiveSync rps |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| serial | **1.19** | **4.33** | **746.2** | 2.46 | 5.51 | 400.7 | 6.13 | 10.94 | 157.1 |
| 10 | **4.86** | **13.52** | **1834.2** | 13.81 | 55.19 | 647.5 | 18.15 | 43.64 | 522.8 |
| 50 | **26.37** | **43.95** | **1810.0** | 76.50 | 103.35 | 636.7 | 54.84 | 92.22 | 919.2 |
| 100 | **54.12** | **100.50** | **1766.2** | 153.68 | 208.94 | 634.2 | 86.89 | 128.36 | 1157.0 |

**LiveSync 额外协议基线**

| 操作 | serial p50 / p99 / rps / CPU µs/req | 100 并发 p50 / p99 / rps / CPU µs/req |
|---|---|---|
| 原始单文档 `GET /obsidian/{meta}`（基线） | 1.10 ms / 3.91 ms / 765.3 / 1570.9 | 28.96 ms / 110.01 ms / 2927.1 / 2307.4 |
| 增量变更流 `GET /obsidian/_changes?since=0&limit=100` | 6.08 ms / 9.76 ms / 163.6 / 10229.0 | 170.96 ms / 285.39 ms / 571.1 / 14419.4 |

**服务端单请求 CPU（serial，µs/req）**

| 场景 | Rust | Go v3.6.1 | LiveSync |
|---|---:|---:|---:|
| 单篇完整读取 | **358.7** | 3039.0 | 10150.2（原始单文档 1570.9） |
| 列表分页 100 条 | **10185.7** | 18884.1 | 10971.9 |
| 单篇写入 | **3031.8** | 4423.0 | 11971.4 |

### 9,241 篇笔记端到端冷同步（初始全量拉取）

客户端从空状态起步，用真实同步协议把整库正文拉回并重组到内存，逐字节校验内容摘要：

| 指标 | Rust | Go v3.6.1 | LiveSync (CouchDB 3.5.4) |
|---|---:|---:|---:|
| 拉取路径 | WebSocket `NoteSync` 分页（47 页） | WebSocket `NoteSync` 分页（185 页） | `_changes` + `_bulk_get` 批量 |
| 重建笔记数 | 9,237 篇有效正文 + 4 条删除事件（9,241 条快照条目） | 9,241 条 modify（9,237 篇有效正文 + 4 条 0 字节占位行，另 4 条删除事件） | 9,241 / 9,241 篇 |
| 正文摘要校验 | **SHA-256 完全一致**（48,510,857 B） | 字节数一致（48,510,857 B） | SHA-256 完全一致（48,513,453 B） |
| 墙钟时间 | 2.31 s | 1.64 s | 3.53 s |
| 吞吐（笔记/秒） | 3,995 | 5,644 | 2,619 |
| 往返 / 帧数 | 9,294 WS 帧（47 页 ack） | 9,432 WS 帧（185 页 ack） | 274 HTTP 请求（92 `_changes` 页 + 182 `_bulk_get`） |
| 传输量（服务端 → 客户端） | 49.6 MB | 49.6 MB | 56.0 MB |
| 服务端峰值 RSS | **44.9 MB** | 284.4 MB | 237.8 MB |
| 服务端 CPU 耗时 | **0.73 s** | 3.39 s | 3.94 s |

> **口径说明**：9,241 篇快照中有 4 篇在 FNS 业务库内已标记为 `delete`（孤儿文件仍留在快照里），FNS 同步时以 4 条删除事件返回，因此 Rust/Go 实际重建为 9,237 篇有效正文（48,510,857 B）；CouchDB 无业务删除标记，直接重建全部 9,241 个文件（多出的 2,596 B 正是这 4 篇已删除内容）。
>
> **生产自托管视角**：Rust 用 **2.31 s** 完成 9,241 篇笔记重建，服务端峰值仅 **44.9 MB**、CPU 仅 **0.73 s**——比 Go（284.4 MB / 3.39 s）省 **6.3×** 峰值内存与 **4.6×** CPU；比 LiveSync/CouchDB（3.53 s / 237.8 MB / 3.94 s）快 **1.53×**，并省 **5.3×** 峰值内存与 **5.4×** CPU。三者在本机 loopback 上的墙钟时间均处于秒级，0.6 s 级差异在真实自托管环境中远不如内存与 CPU 余量关键：44.9 MB 峰值让 Rust 可以长期稳定跑在最小规格 VPS 上，同时保留零外部数据库、31.8 MB 单二进制与内嵌 WebGUI 的部署优势。

### 定位与测试口径

- **架构定位**：CouchDB 是通用多主文档数据库，LiveSync 提供客户端端到端加密；Fast Note Sync Rust 专为 Obsidian 轻量同步而生——把极低延迟、原生 WebGUI、版本历史、全文检索、MCP 与 Obsidian 兼容协议全部收进一个 31.8 MB 单二进制，零外部数据库依赖。
- **实测效率**：空闲内存 **10.9 MB**（Go 115.8 MB / LiveSync 188.5 MB）、单请求 CPU 读 **358.7 µs**（Go 3,039.0 µs / LiveSync 10,150.2 µs）与写 **3,031.8 µs**（Go 4,423.0 µs / LiveSync 11,971.4 µs）、冷同步峰值内存 **44.9 MB**（Go 284.4 MB / LiveSync 237.8 MB）。
- **关键对比**：9,241 篇冷同步中，Rust 服务端峰值内存与 CPU 分别比 Go 低 **6.3×** 与 **4.6×**，比 LiveSync 快 **1.53×**、峰值内存低 **5.3×**、CPU 低 **5.4×**。Rust 以 47 页完成同步（默认页大小 200），Go 为 185 页（配置模板页大小 50）。
- **测试口径**：数据副本为精简版（不含附件与历史正文）；LiveSync 使用 50 KB 明文分块（平均每篇约 1 个 chunk，符合约 5 KB 的平均笔记体量）；Rust/Go 单节点测试覆盖核心笔记读写与全量同步，不含集群与附件场景。

## 生产验证

上线前，我们在生产库的只读快照与可写副本上完成了四层验证，随后稳定承载日常同步：

| 验证 | 方法 | 结果 |
|---|---|---|
| REST 读路径全量校验 | 生产 9,241 篇笔记，逐字节比对 `content` / `contentHash` / `version` / `ctime` / `mtime` / `size` | **真实差异 0**（另 1 篇在快照窗口内正常写入，跳过比对） |
| pathHash | 9,237 篇路径哈希与 Go 逐项比对 | **全等** |
| WebSocket 全量拉取 | 47 页 / 9,238 篇正文，与 Go 抽样 300 篇比对 | **零差异** |
| 写路径 | 可写副本上运行创建 / 修改 / 重命名 / 软删 / 恢复全链路，核对 HTTP + DB 行 + 磁盘文件 + 派生索引四层 | **26 / 26 通过** |
| 派生副作用 | 双链、FTS 索引、历史快照、同步日志、vault 统计 5 条异步链路 | 全部验证命中 |
| 历史补丁 | 生产抽 60 组真实 `content` ↔ `diff_patch` 配对双向验证 | **60 / 60 字节一致** |
| 数据库 schema | 与生产库逐列 / 逐索引比对 | **全部兼容** |
| WebGUI 初始校验 | `/webgui/` 响应体与 `/assets/main-*.js` | 与 Go 3.6.1 产物 md5 相同；当前构建已升级为自托管看板与链接配置 |

### 数据布局（与 Go 完全一致）

```text
storage/
├── database/
│   ├── db.sqlite3                      # 主库（user / auth_token / auth_token_log）
│   ├── db_user_<uid>.sqlite3           # 用户主库（note）
│   ├── db_user_vault_<uid>.sqlite3
│   ├── db_user_note_history_<uid>.sqlite3
│   ├── db_user_note_link_<uid>.sqlite3
│   ├── db_user_file_<uid>.sqlite3
│   ├── db_user_folder_<uid>.sqlite3
│   ├── db_user_setting_<uid>.sqlite3
│   ├── db_user_share_<uid>.sqlite3
│   ├── db_user_storage_<uid>.sqlite3
│   ├── db_user_sync_log_<uid>.sqlite3
│   ├── db_user_backup_<uid>.sqlite3
│   └── db_user_git_sync_<uid>.sqlite3
├── vault/u_<uid>/
│   ├── note/n_<id>/{content.txt,snapshot.txt}
│   ├── file/f_<id>/file.dat
│   ├── history/h_<id>/{content.txt,diff.patch}
│   └── setting/s_<id>/content.txt
├── rust_fts/db_user_fts_<uid>.sqlite3  # Rust 自建检索索引（不碰 Go 的 vault_fts/）
└── vault_fts/                          # Go 的 Bleve 索引（Rust 只读不写，回滚依赖）
```

**正文不入库**（`content` 列恒空），与 Go 一致：笔记正文存磁盘 `content.txt`。

## 架构决策与运行安全

这些是围绕安全、简单与可预测性做出的刻意工程取舍：

| 端点 / 能力 | 设计决策 |
|---|---|
| `GET /api/admin/upgrade` | **不可变二进制安全模型**：进程绝不下载并替换自身运行中的二进制；升级由 systemd / 容器镜像编排完成，天然具备可审计与原子回滚。 |
| `GET /api/admin/cloudflared_tunnel_download` | 不内置 cloudflared 二进制，保持单二进制最小攻击面；隧道由独立部署层托管。 |
| `GET` / `POST /api/admin/config/cloudflare` | 不持有 Cloudflare 隧道配置；GET 直接说明原因，绝不伪造「隧道已关闭」的假状态。 |
| `GET` / `POST /api/admin/config/user_database`（及 `/test`） | 用户库固定为按 uid 分文件的 SQLite——零外部数据库依赖、部署可预测；`/test` 对 SQLite 执行真实只读 `SELECT 1`，其他类型返回错误说明。 |
| `GET /api/admin/gc` | Rust 无追踪式 GC，不存在手工 GC 需求；返回 not-applicable 说明而非无意义的假成功。 |
| `GET /api/admin/restart` | 默认禁止进程自我退出；设置 `FNS_ADMIN_RESTART_MODE=exit` 后由 systemd / 容器策略自动拉起。 |
| `POST /api/oauth/stytch/authorize/{start,submit}` | 按 Go 契约完整实现；默认关闭（`FNS_OAUTH_STYTCH_ENABLED=false` 返回 305），配置真实 Stytch 凭据后启用。 |

**协议细节与兼容约定**：

- **pv2 下行**：采用 stop-and-wait 单页发送 + `NoteSyncBatchAck` 中间批次确认，协议语义与客户端完全兼容，同时避免多余的窗口流水线复杂度。
- **校验错误字段名**：5 个端点 6 个无 json tag 参数保留 Go 的大小写回退行为（`ID` / `Vault` / `Path` / `Type` / `AccessURLPrefix`），与上游错误载荷逐字段一致，并由测试固定。
- **审计字段**：`sync_log` 的 `client_name` / `client_version` 在 REST / MCP 路径为空（WS 路径有值），与 Go 生产表现一致。
- **兼容性细节**：`folder_delete` 返回更新前时间戳、MCP `file_recycle_clear` 空 `path` 为 no-op，均与 Go 逐项一致并用测试固定，确保现有客户端零感知。

## 技术栈

| 层 | 选型 |
|---|---|
| HTTP / 路由 | `axum 0.8` |
| 异步运行时 | `tokio 1` |
| 数据库 | `sqlx 0.8`（SQLite，按域分库） |
| 序列化 | `serde` / `serde_json` |
| 认证 | `jsonwebtoken 9`（HS256 + nonce 轮换）+ `bcrypt 0.15` |
| WebSocket | `axum ws` + `futures-util` |
| Protobuf（pv2 `pb`） | 零依赖手写 wire 编解码（不引入 `prost` / `protoc`） |
| 全文检索 | 自建倒排索引，复刻 Bleve `cjk` bigram 分析器，独立库 `storage/rust_fts/` |
| 三方合并 | `diff_match_patch 0.3`（与 Go `sergi/go-diff` 默认参数一致） |
| 静态资源 | `rust-embed 8`（预压缩 `.br` / `.gz` 协商） |
| HTTP 客户端 | `reqwest 0.12`（rustls） |

## WebGUI

WebGUI 基于上游 `haierkeys/fast-note-sync-webgui` 的构建产物，经自托管化改版后通过 `rust-embed` 内嵌进单二进制。界面预览见顶部 [docs/assets/dashboard.png](docs/assets/dashboard.png)。

- **精简看板**：笔记库管理、服务信息、在线客户端、版本信息四块布局，移除帮助与支持面板。
- **完全自托管**：版本检查默认指向本仓库 `FEI352/fast-note-sync-rust`，仓库链接与更新探测源均可配置；已移除 CNB 镜像入口；侧栏站点域名来自 `window.location.hostname`，无硬编码部署域名。
- **重新构建**：构建产物 `dist/` 覆盖到 `fns-rust/frontend/` 后重新 `cargo build --release` 即可重新内嵌；`rust-embed` 为编译期嵌入，必须重编译二进制。
- **链接配置**：仓库链接集中于前端源码 `src/config/repo.ts`，构建时可用 `VITE_REPO_URL` / `VITE_UPSTREAM_REPO_URL` / `VITE_PLUGIN_URL` 覆盖。

## 测试与契约比对

```bash
cd fns-rust
cargo test
```

**567 个测试用例**（`src/` 单元测试 + `tests/` 16 个集成测试文件），覆盖 REST、WS、protobuf、MCP、分享、历史、附件、文件夹、备份、Git 同步、管理面、版本检查与反清空护栏。

上游契约追踪使用 `tools/upstream-diff.py`（将上游源码检出到 gitignored 的 `sources/server/`）：

```bash
./tools/upstream-diff.py selftest
./tools/upstream-diff.py check --repo https://github.com/haierkeys/fast-note-sync-service.git --since 3.6.1
```

更多流程见 [`UPSTREAM.md`](UPSTREAM.md)。

## 目录结构

```text
.
├── README.md
├── UPSTREAM.md              # 上游契约比对流程
├── LICENSE                  # Apache License 2.0
├── fns-rust/
│   ├── src/                 # Rust 源码（Axum 路由、WS、WS protobuf、DB、配置、版本检查等）
│   ├── tests/               # 集成测试
│   ├── frontend/            # 内嵌 WebGUI 构建产物（Vite dist）
│   ├── docs/                # /api/support 使用的多语言公开支持者数据
│   ├── Cargo.toml
│   └── Cargo.lock
└── tools/
    ├── upstream-diff.py     # 上游契约提取与比对（路由 / DTO / WS / 错误码 / MCP）
    ├── build-win.ps1        # Windows 构建脚本
    └── run-win.ps1          # Windows 运行脚本
```

## 上游与致谢

感谢原作者 HaierKeys 的贡献。本项目基于以下开源项目进行重写与集成：

| 上游项目 | 用途 | 协议 |
|---|---|---|
| [`haierkeys/fast-note-sync-service`](https://github.com/haierkeys/fast-note-sync-service) | 原 Go 服务端（协议契约基线 v3.6.1） | Apache License 2.0 |
| [`haierkeys/fast-note-sync-webgui`](https://github.com/haierkeys/fast-note-sync-webgui) | WebGUI 前端源（内嵌 `fns-rust/frontend/` 构建产物） | 上游未声明独立许可证（保留原署名与页脚链接） |
| [`haierkeys/obsidian-fast-note-sync`](https://github.com/haierkeys/obsidian-fast-note-sync) | Obsidian 客户端插件 | 遵循其自身许可证 |

## 许可证

本项目后端代码采用 **Apache License 2.0**，与上游 Go 服务许可证保持一致，详见 [`LICENSE`](LICENSE)。上游 WebGUI 仓库未声明独立许可证文件，其前端产物按原样内嵌并保留原署名与插件链接。
