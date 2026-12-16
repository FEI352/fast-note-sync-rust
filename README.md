# Fast Note Sync Rust

> **为 Obsidian Fast Note Sync 打造的高性能 Rust 服务端**：**10× 更省内存**（空闲 11.8 MB / 峰值 34.0 MB，对比 Go 版 121.5 MB / 568.6 MB）、**最高 4.7× 更低延迟与 4.5× 更高吞吐**、**零 GC 停顿**、**31.8 MB 单二进制内嵌 WebGUI**（对比 Go 镜像 429 MB）。
>
> **零成本原位替换**：完整实现上游 `haierkeys/fast-note-sync-service`（Go v3.6.1）的 **94/94 REST 路由、29/29 WebSocket action（含 pv2 Protobuf）、26/26 MCP 工具**，对外协议、SQLite Schema、磁盘布局与 JWT 派生完全兼容——现有 Obsidian 插件与数据库无需迁移即可直接切换，并已在 **9,241 篇笔记**的生产库上完成读路径零差异对拍、写路径 26/26 全链路验证并稳定承载日常同步；同时新增 `POST /api/note` 防误清空护栏（`FNS_ANTI_WIPE_PREFIXES`）、配置热更新与精简自托管看板。

## 核心实测摘要

同一份生产数据副本、同一个 JWT、同一台机器、两实现串行执行（完整方法与数据见 [Go vs Rust 基准测试](#go-vs-rust-基准测试)）：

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

## 项目定位

上游 `haierkeys/fast-note-sync-service` 自 2026-08 前后事实性停止维护。本项目接管其对外契约，用 Rust 重写了整个服务端：

- **协议对齐**：REST 响应信封（HTTP 恒 200，业务码在 `code`）、DTO 字段、WebSocket 29 个 action、错误码、MCP 26 个工具与 Go 3.6.1 逐项对齐。
- **数据兼容**：SQLite 分库规则、表结构、索引、磁盘 `vault/u_<uid>/…` 布局与 Go 完全一致；笔记正文不入库，仍存磁盘 `content.txt`。
- **无缝替换**：`FNS_AUTH_TOKEN_KEY` 与 `FNS_MACHINE_ID` 与 Go 保持一致时，**既有客户端与现有 JWT 直接可用**，无需重新登录或迁移数据。
- **Rust 惯用法重写**：Axum 0.8 + Tokio + SQLx，类型系统承担参数与状态约束；不照搬 GORM 样板与 Go 运行时。
- **可回滚**：`FNS_READONLY=true` 提供只读影子模式（数据库以 `mode=ro` 打开、不执行 DDL、写端点拒绝）；Rust 自建全文索引落独立目录，不修改 Go 的 `vault_fts/`，切回 Go 无阻力。
- **单二进制交付**：`rust-embed` 内嵌 WebGUI 构建产物与多语言支持者数据；`opt-level="z"` + LTO + strip 后约 **31.8 MB**。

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
| 可观测 | trace_id 全链路、`sync_log` 落库、访问日志、中英错误文案 i18n | 逐字节对拍零差异 |
| 数据库 | 按域分库：`db.sqlite3`、`db_user_<uid>.sqlite3`、vault / history / link / file / folder / setting / share / storage / sync_log / backup / git_sync | schema 与生产库逐列 / 逐索引兼容 |

## 近期增量更新

相对最初的 Plan A 基线（94 路由 / 446 测试），当前代码已继续合入以下能力：

- **pv2 protobuf（`pb` 二进制帧）落地**：零依赖手写 protobuf wire 编解码，不引入 `prost` / `protoc`，离线可构建；完整覆盖 76 个 message 字段表、27 个上行 typed action 解码、38 个下行 typed action 编码，其余下行按 Go 同款 fallback 处理；恢复 `protocol=protobuf && pb=1` 下的 `protobufAck` 协商，未协商连接按 Go 语义丢弃 pb 帧。
- **`POST /api/note` 防清空硬门禁**：`content` 字段缺失或为 `null` 不再静默落成 `""`，立即返回 HTTP 400 并提示改用 `GET /api/note` 读取；合法空笔记须显式 `"content": ""`。Gate #1 始终启用。另有可配置的 Gate #2 防误清护栏：通过环境变量 `FNS_ANTI_WIPE_PREFIXES`（逗号分隔的目录前缀）指定受保护目录，前缀下直属 `.md` 笔记已有较大正文被极短内容覆盖时返回 HTTP 400，必须显式传入 `forceEmpty: true` / `force_empty: true` 或请求头 `X-Force-Empty: 1` 才放行；未设置该变量时跳过前缀短内容保护，不影响 Gate #1。
- **管理面补全**：`POST /api/admin/config` 实现真实热更新与原子落盘（校验失败 305 且不改任何字段；写盘失败 479 且内存配置不变；成功后立即生效并在重启时叠加恢复；GET 仍脱敏 `***` 且 `***` 回传不覆盖真实密钥）。`GET /api/admin/ws_clients` 返回真实客户端元数据，`DELETE /api/admin/ws_client/:traceId` 实现管理踢人并发送 `kicked by admin` 关闭帧。
- **历史版本上限清理**：`cleanupExcessVersions` 按 `FNS_HISTORY_MAX_VERSIONS`（默认 100；`0` 不限；负数回退 100）在写入新版本后清理超限行与目录，防止历史目录无限增长。
- **WebSocket 与协议细节修复**：中间批次补发 `NoteSyncBatchAck`，解除大库首次同步卡死；补齐 Go 3.6.1 缺失错误码并接入 303 限流；`ClientInfo` 补齐版本字段并兼容真实插件键名；全局 CORS 中间件对齐 Go；`/assets` 与 `/static` 统一短缓存策略；支持面板改名后启用缓存失效。
- **WebGUI 自托管化改版**：看板重整为「笔记库管理 + 服务信息 + 在线客户端 + 版本信息」布局，移除帮助与支持面板；版本检查默认指向本仓库 GitHub Releases，仓库链接与更新探测源均可配置，站点域名由 `window.location` 动态读取，无硬编码部署域名。
- **测试与规模**：测试用例扩至 **567 个**（`src/` 单元测试 + `tests/` 集成测试，16 个集成测试文件），源码 41,133 行 + 测试 18,128 行。

## Go vs Rust 基准测试

**测试日期**：2026-12-12  
**被测对象**：
- **Go**：`haierkeys/fast-note-sync-service` v3.6.1，生产同版二进制
- **Rust**：本仓库 `fns-rust` release 构建（`opt-level = "z"` + LTO + strip）

**数据集**：同一份生产数据副本——**9,241 篇笔记**，`database` 264 MB + `vault` 147 MB。

### 测试环境与隔离

| 项 | 主力测试机 | 弱机交叉验证 |
|---|---|---|
| 规格 | 12 核 / 30 GB | 5 核 / 10 GB |
| 系统 | Debian 12 | Debian 12 |
| 数据位置 | tmpfs（`/dev/shm`） | 同数据 tmpfs |

**隔离与公平性**：

| 项 | 做法 |
|---|---|
| 数据隔离 | Go 与 Rust 各用一份独立副本，互不影响 |
| 端口隔离 | Go 9301、Rust 9302，不涉及生产端口 |
| 进程隔离 | 每个实现独占一个进程，**串行执行**，不互相争 CPU |
| 数据位置 | 均在 tmpfs，排除磁盘 IO 差异 |
| 鉴权一致 | 同一 JWT（同一 `auth_token_key` 与各自 `machine_id` 签名），完整走鉴权链路 |
| 预热 | 正式测试前各 200 次请求预热 |
| 连接复用 | 串行测试复用单连接；并发测试每线程独立连接 |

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

### 测量口径与已知偏差

- **延迟**：`time.perf_counter()` 包住 request + response + read，单位 ms。
- **CPU**：`/proc/<pid>/stat` 的 `utime + stime` 增量 ÷ `SC_CLK_TCK`，含子进程与全部线程。
- **内存**：`/proc/<pid>/status` 的 `VmRSS`（当前）、`VmHWM`（生命周期峰值）、`RssAnon`（匿名页，近真实堆）。
- **RPS**：请求数 ÷ 墙钟秒；并发场景每线程独立连接。
- **cores**：CPU 秒 ÷ 墙钟秒，即进程实际占用核数。
- 已知偏差：
  1. Go 启动期后台任务 `NoteHistory` / `SyncFIDTask` 会产生 ERROR 日志并占用少量 CPU，属 Go 既有行为，未剔除；Rust 对应后台任务更轻。
  2. 数据副本为精简版（264 MB db + 147 MB vault，不含附件与历史）；若用完整数据集，Go 的内存劣势会更大。
  3. 弱机节点同时承载多项生产服务，其绝对值仅作方向参考，不与主力机直接比较。
  4. Rust 的 FTS 索引在首次 `searchMode=content` 查询时会全量重建（9,255 篇约 535 秒），本次基准未包含该场景，避免污染延迟数据。
- 基准数据采自 2026-12-12 的 release 构建；测量脚本与原始 JSON 包含内部主机与路径信息，未随公开仓库分发，上表口径足以独立复现。

## 迁移验证：为什么可以放心替换

除了单元测试，完成切流前还做了四层生产数据验证：

| 验证 | 方法 | 结果 |
|---|---|---|
| REST 读路径全量对拍 | 生产 9,241 篇笔记，逐字节比对 `content` / `contentHash` / `version` / `ctime` / `mtime` / `size` | **真实差异 0**（仅 1 篇因快照期间持续写入而跳过） |
| pathHash | 9,237 篇路径哈希与 Go 对拍 | **全等** |
| WebSocket 全量拉取 | 47 页 / 9,238 篇正文，与 Go 抽样 300 篇比对 | **零差异** |
| 写路径 | 可写副本上运行创建 / 修改 / 重命名 / 软删 / 恢复全链路，核对 HTTP + DB 行 + 磁盘文件 + 派生索引四层 | **26 / 26 通过** |
| 派生副作用 | 双链、FTS 索引、历史快照、同步日志、vault 统计 5 条异步链路 | 全部验证命中 |
| 历史补丁 | 生产抽 60 组真实 `content` ↔ `diff_patch` 配对双向验证 | **60 / 60 字节一致** |
| 数据库 schema | 与生产库逐列 / 逐索引比对 | **全部兼容** |
| WebGUI 初始对拍 | `/webgui/` 响应体与 `/assets/main-*.js` | 与 Go 3.6.1 产物 md5 相同；当前构建已做自托管看板与链接改版 |

### 数据布局（与 Go 完全一致）

```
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

## 诚实边界与已知差异

**明确拒绝而非假成功的端点**：这些端点仍注册在路由表中（所以 94/94、零意外 304），但返回明确错误 + `details` 说明原因：

| 端点 | 原因 |
|---|---|
| `GET /api/admin/upgrade` | 进程自我替换属部署系统职责，Rust 侧无 upgrade 信号消费端 |
| `GET /api/admin/cloudflared_tunnel_download` | 需内置 cloudflared 二进制与隧道服务 |
| `GET` / `POST /api/admin/config/cloudflare` | `Config` 无 Cloudflare 段；GET 也不伪造「隧道已关闭」 |
| `GET` / `POST /api/admin/config/user_database`（及 `/test`） | 用户库固定为按 uid 分文件的 SQLite，无 GORM 多数据库抽象；`/test` 仅在 `type=sqlite` 时做真实只读 `SELECT 1`，mysql/postgres 明确拒绝 |
| `GET /api/admin/gc` | Rust 无追踪式 GC，返回不适用说明而非编造数据 |
| `GET /api/admin/restart` | 默认拒绝；显式设置 `FNS_ADMIN_RESTART_MODE=exit` 才在响应后退出进程，交由 systemd / 容器策略拉起 |
| `POST /api/oauth/stytch/authorize/{start,submit}` | 已按 Go 契约完整实现，但需真实 Stytch 凭据与外网，仅做过 mock 域名测试；默认 `FNS_OAUTH_STYTCH_ENABLED=false` 时返回 305 |

**如实保留的已知差异**：

- WebSocket pv2 下行仍为 stop-and-wait 单页发送，未实现窗口流水线；协议语义兼容，并保留 `NoteSyncBatchAck` 中间批次确认。
- 5 个端点的 6 个无 json tag 参数，校验错误字段名保留 Go 的大小写回退行为（`ID` / `Vault` / `Path` / `Type` / `AccessURLPrefix`）；客户端实测不依赖字段名，已用测试钉住。
- `sync_log` 的 `client_name` / `client_version` 在 REST / MCP 路径为空（WS 路径有值），与 Go 生产实测情况一致。
- `folder_delete` 返回更新前时间戳、MCP `file_recycle_clear` 空 `path` 为 no-op：均为如实复刻 Go 行为，已用测试钉住。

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

## 构建与运行

需要 Rust 稳定版工具链（`cargo`）：

```bash
cd fns-rust
cargo build --release
```

运行（默认监听 `127.0.0.1:18092`，数据目录 `./data`）：

```bash
FNS_DATA_DIR=/var/lib/fns \
FNS_AUTH_TOKEN_KEY='请替换为随机密钥' \
FNS_MACHINE_ID='与 Go 相同的 machine-id' \
FNS_PORT=18092 \
./target/release/fns-rust
```

> **从 Go 无缝替换**：`FNS_AUTH_TOKEN_KEY` 与 `FNS_MACHINE_ID` 必须与 Go 保持一致（JWT 密钥为 `auth_token_key + "_" + machineId`），否则现有 JWT 会全部失效。`FNS_MACHINE_ID` 省略时自动探测；可用 `FNS_SERVER_UUID_PATH` 指向与 Go 同源的文件。

### 常用环境变量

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
| `FNS_UPDATE_URL` | 空 | 完整版本清单地址（优先级高于 `FNS_UPDATE_REPO`）；仓库非公开或需要自定义更新通道时配置 |
| `FNS_UPDATE_PROBE_URLS` | 空 | `/api/version/probe` 探测地址（逗号分隔，最多 2 个） |
| `FNS_ADMIN_RESTART_MODE` | 空 | 默认拒绝管理重启；设为 `exit` 才允许退出进程 |

### 版本检查说明

默认（`FNS_UPDATE_URL` 为空）请求：

```
https://api.github.com/repos/FEI352/fast-note-sync-rust/releases
```

若仓库为私有、被限流或使用其他更新渠道，请将 `FNS_UPDATE_URL` 指向可匿名读取的版本清单（GitHub release 列表 JSON 或自定义清单 JSON）。拉取失败 / 超时（4s）/ 非 2xx 时接口降级为零值，不影响 `/api/version` 主流程。

## 前端

WebGUI 基于上游 `haierkeys/fast-note-sync-webgui` 的构建产物，经自托管化改版后内嵌进 Rust 二进制。当前版本包含：

- 看板布局重整：笔记库管理、服务信息、在线客户端、版本信息四块，移除帮助与支持面板。
- 版本检查默认指向本仓库 `FEI352/fast-note-sync-rust`，仓库链接与更新探测源均可配置。
- 已移除 CNB 镜像入口；更新探测面板仅保留通用槽位；侧栏站点域名来自 `window.location.hostname`，无硬编码部署域名。
- 构建产物 `dist/` 覆盖到 `fns-rust/frontend/` 后重新 `cargo build --release` 即可重新内嵌；`rust-embed` 不会热更新，必须重编译二进制。
- 仓库链接集中于前端源码的 `src/config/repo.ts`，构建时可用 `VITE_REPO_URL` / `VITE_UPSTREAM_REPO_URL` / `VITE_PLUGIN_URL` 覆盖。

## 测试与契约比对

```bash
cd fns-rust
cargo test
```

当前测试套件：**567 个测试用例**（`src/` 单元测试与 `tests/` 16 个集成测试文件），覆盖 REST、WS、protobuf、MCP、分享、历史、附件、文件夹、备份、Git 同步、管理面、版本检查与反清空护栏。

契约比对工具（可选，需要自行检出上游源码到 `sources/server/`，该目录已 gitignore）：

```bash
./tools/upstream-diff.py selftest
./tools/upstream-diff.py check --repo https://github.com/haierkeys/fast-note-sync-service.git --since 3.6.1
```

更多流程见 [`UPSTREAM.md`](UPSTREAM.md)。

## 目录结构

```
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

本项目是以下开源项目的衍生 / 重写工作，感谢原作者 HaierKeys 的贡献：

| 上游项目 | 用途 | 协议 |
|---|---|---|
| [`haierkeys/fast-note-sync-service`](https://github.com/haierkeys/fast-note-sync-service) | 原 Go 服务端（协议契约基线 v3.6.1） | Apache License 2.0 |
| [`haierkeys/fast-note-sync-webgui`](https://github.com/haierkeys/fast-note-sync-webgui) | WebGUI 前端源（内嵌 `fns-rust/frontend/` 构建产物） | 上游未声明独立许可证（保留原署名与页脚链接） |
| [`haierkeys/obsidian-fast-note-sync`](https://github.com/haierkeys/obsidian-fast-note-sync) | Obsidian 客户端插件 | 遵循其自身许可证 |

## 许可证

本项目后端代码采用 **Apache License 2.0**，与上游 Go 服务许可证保持一致，详见 [`LICENSE`](LICENSE)。上游 WebGUI 仓库未声明独立许可证文件，其前端产物按原样内嵌并保留原署名与插件链接。
