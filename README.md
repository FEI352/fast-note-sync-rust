# FNS Rust — Fast Note Sync 服务端（Rust 重写版）

Fast Note Sync 服务端的 Rust 重写实现，与上游 Go v3.6.1（`haierkeys/fast-note-sync-service`）的对外协议契约对齐，内置 WebGUI 静态资源（`rust-embed`），可直接替代 Go 服务运行。

- 协议兼容：REST / WebSocket / MCP / Share / OAuth / 附件 / Git 同步等与 Go 3.6.1 契约对齐（`code` 分支、DTO 字段、WS action、错误码）。
- 单二进制部署：Rust（Axum + Tokio + SQLx SQLite）内嵌 WebGUI 前端产物。
- 版本检查：默认指向本仓库的 GitHub Releases（`FEI352/fast-note-sync-rust`），不硬编码部署域名；可通过环境变量覆盖。
- 前端仓库链接、更新探测源均可配置；站点域名由浏览器 `window.location` 动态读取。

## 上游与致谢

本项目是以下开源项目的衍生/重写工作，感谢原作者 HaierKeys 的贡献：

| 上游项目 | 用途 | 协议 |
|---|---|---|
| [`haierkeys/fast-note-sync-service`](https://github.com/haierkeys/fast-note-sync-service) | 原 Go 服务端（协议契约基线 v3.6.1） | Apache License 2.0 |
| [`haierkeys/fast-note-sync-webgui`](https://github.com/haierkeys/fast-note-sync-webgui) | WebGUI 前端源（内嵌 `fns-rust/frontend/` 构建产物） | 上游未声明独立许可证（保留原署名与页脚链接） |
| [`haierkeys/obsidian-fast-note-sync`](https://github.com/haierkeys/obsidian-fast-note-sync) | Obsidian 客户端插件 | 遵循其自身许可证 |

## 目录结构

```
fns-rust/
  src/            Rust 源码（Axum 路由、WS、DB、配置、版本检查等）
  tests/          集成测试
  frontend/       内嵌的 WebGUI 构建产物（Vite dist）
  docs/           /api/support 使用的公开支持者数据
tools/
  upstream-diff.py  上游契约比对工具（路由/DTO/WS/错误码/MCP）
UPSTREAM.md       上游契约比对流程
LICENSE           Apache License 2.0（与上游 Go 服务一致）
```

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
FNS_PORT=18092 \
./target/release/fns-rust
```

生产环境请通过 systemd 或容器运行，并设置强随机 `FNS_AUTH_TOKEN_KEY`、`FNS_SHARE_TOKEN_KEY` 等密钥。

### 常用环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `FNS_DATA_DIR` | `./data` | 数据目录（SQLite 数据库、vault 文件） |
| `FNS_PORT` | `18092` | 监听端口（绑定 `127.0.0.1`，建议前置反向代理） |
| `FNS_AUTH_TOKEN_KEY` | 开发默认值 | 认证令牌密钥，生产必须修改 |
| `FNS_SHARE_TOKEN_KEY` | `fns` | 分享令牌 HMAC 密钥，生产必须修改 |
| `FNS_REGISTER_IS_ENABLE` | `false` | 是否开放注册 |
| `FNS_ADMIN_UID` | `0` | 管理员 UID |
| `FNS_READONLY` | `false` | 只读影子模式 |
| `FNS_UPDATE_CHECK` | `true` | 远端版本检查总开关；关闭后不发任何网络请求 |
| `FNS_UPDATE_REPO` | `FEI352/fast-note-sync-rust` | 版本检查目标仓库（拼 GitHub Releases API） |
| `FNS_UPDATE_URL` | 空 | 完整版本清单地址（优先级高于 `FNS_UPDATE_REPO`）；仓库非公开或需要自定义更新通道时配置 |
| `FNS_UPDATE_PROBE_URLS` | 空 | `/api/version/probe` 探测地址（逗号分隔，最多 2 个） |

### 版本检查说明

默认（`FNS_UPDATE_URL` 为空）请求：

```
https://api.github.com/repos/FEI352/fast-note-sync-rust/releases
```

若仓库为私有、被限流或使用其他更新渠道，请将 `FNS_UPDATE_URL` 指向可匿名读取的版本清单（GitHub release 列表 JSON 或自定义清单 JSON）。拉取失败/超时（4s）/非 2xx 时接口降级为零值，不影响 `/api/version` 主流程。

## 前端

WebGUI 源码维护在独立仓库/分支，构建产物（`dist/`）覆盖到 `fns-rust/frontend/` 后重新 `cargo build --release` 即可内嵌进二进制。

- 仓库链接集中于 `src/config/repo.ts`，构建时可用 `VITE_REPO_URL` / `VITE_UPSTREAM_REPO_URL` / `VITE_PLUGIN_URL` 覆盖。
- 已移除 CNB 镜像入口；更新探测面板仅保留通用槽位。
- 侧栏展示的站点域名来自 `window.location.hostname`，无硬编码部署域名。

## 测试

```bash
cd fns-rust
cargo test
```

契约比对工具（可选，需要自行检出上游源码到 `sources/server/`，该目录已 gitignore）：

```bash
./tools/upstream-diff.py selftest
./tools/upstream-diff.py check --repo https://github.com/haierkeys/fast-note-sync-service.git --since 3.6.1
```

更多流程见 [`UPSTREAM.md`](UPSTREAM.md)。

## 许可证

本项目后端代码采用 **Apache License 2.0**，与上游 Go 服务许可证保持一致，详见 [`LICENSE`](LICENSE)。上游 WebGUI 仓库未声明独立许可证文件，其前端产物按原样内嵌并保留原署名与插件链接。
