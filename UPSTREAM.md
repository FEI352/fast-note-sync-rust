# 跟随上游：契约比对流程

上游 `haierkeys/fast-note-sync-service`（Go）在 2026-08 前后事实性停止维护。
本仓库是它的 Rust 重写，**所以「跟上游」不是 `git merge`，而是比对它对外承诺的契约。**

工具：`tools/upstream-diff.py`

---

## 为什么不是 merge

两侧语言不同（Go → Rust），代码没有可比性。
真正需要同步的是**对外可见的东西**：路由、DTO 字段、WS action、错误码、MCP 工具。
这些合起来就是「契约」。上游改代码但契约不变 → 我们什么都不用做；
上游改契约 → 我们照着清单改。

---

## 日常三条命令

```bash
# 1. 上游有没有新 tag（有更新时退出码 1，可直接挂进定时任务）
./tools/upstream-diff.py check \
  --repo https://github.com/haierkeys/fast-note-sync-service.git --since 3.6.1

# 2. 两个 tag 之间契约变了什么
./tools/upstream-diff.py upstream \
  --repo https://github.com/haierkeys/fast-note-sync-service.git \
  --from 3.6.1 --to 3.7.0

# 3. 当前上游契约 vs 我们的实现（覆盖率 / 尚未对齐的部分）
./tools/upstream-diff.py extract go sources/server -o /tmp/go.json
./tools/upstream-diff.py extract rust fns-rust        -o /tmp/rust.json
./tools/upstream-diff.py diff /tmp/go.json /tmp/rust.json --labels "Go 3.6.1,Rust"
```

解析器健康自检（改过工具后必跑）：

```bash
./tools/upstream-diff.py selftest
```

---

## 上游发版后的处置规则

| 上游变更 | 做法 |
|---|---|
| 新增路由 | 实现；漏了会被 `selftest` 与路由覆盖测试抓到 |
| DTO 加字段 | 加；输出保留旧字段（客户端可能还没升级） |
| DTO 删字段 | 先标 deprecated 一个版本再删 |
| WS 新增 action | 上行 → 加进 `WRITE_ACTIONS` 分发；下行 → 加进发送侧 |
| 错误码新增/改值 | 码值必须对齐（`FNS` 的 HTTP 恒 200，客户端靠 `code` 分支） |
| MCP 新增工具 | 加进 `tool_defs()` 与分发 `match` |
| 纯 Go 实现细节（GORM、channel、goroutine 模型） | **不跟**，按 Rust 惯用法重写，行为等价即可 |
| 修 bug 类行为变更 | 跟 |
| 口味类行为变更（文案、默认值微调） | **不跟**，记录到发布说明 |

---

## 静态分析的已知盲区

读比对结果时必须知道这四条，否则会把误报当缺口：

1. **动态注册的路由抓不到**
   Go 有 `add("/user/auth/oidc/callback/:providerID")` 这类辅助函数注册，
   Rust 有 `nest_service`。这类路由在静态扫描里表现为「只在某侧出现」，需人工确认。

2. **Rust 没有集中 DTO**
   响应体是 `json!({...})` 内联构造。所以 DTO 维度只有 Go↔Go 比对可靠；
   `--weak-dto` 是启发式（查 Go 的 json 键有没有在 Rust 源码里出现过），噪声大，默认关闭。

3. **错误码按码值比对，不按常量名**
   Go 用 `ErrorX`、Rust 用 `ERR_X`，名字差异属风格问题，不计入差异。

4. **静态挂载做前缀覆盖归一**
   Go 的 `Group("/assets").StaticFS("/")` 与 Rust 的 `/assets` + `/assets/{*path}` 等价。

---

## 边界：我们跟到哪里为止

上游已经不维护，所以我们**不为上游的假设负责**。
判定标准：**Obsidian 插件 + MCP + WebGUI 实际调用的东西必须对齐**，
其余（运维端点、云存储后端、GORM 特有行为）按需实现，缺了则记录到发布说明。

---

## 附：基线

| 项 | 值 |
|---|---|
| 对齐的上游版本 | `3.6.1`（revision `7a6c787`，与生产容器一致） |
| 上游源码快照 | 自行检出上游源码到 `sources/server/`（已 gitignore） |
| 上游历史 tag 数 | 204（截至 2026-12-12，无 3.6.1 之后的更新） |
