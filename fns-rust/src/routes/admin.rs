//! `/api/admin/*`：管理面端点（运维自检 + WebGUI 管理台）。
//!
//! ## 逐条对齐的 Go 权威实现
//!
//! 路由注册 `internal/routers/router_api.go`，处理器 `internal/routers/api_router/handler_admin_control.go`：
//!
//! | 端点 | Go 路由 | Go 处理器 | 本模块 |
//! |---|---|---|---|
//! | `GET /api/admin/check` | `router_api.go:111`（**auth 组**，不带 WebGUI 门禁） | `:83` | [`check`] |
//! | `GET /api/admin/ws_clients` | `router_api.go:112`（**auth 组**） | `:1330` | [`ws_clients`] |
//! | `GET /api/admin/config` | `router_api.go:194`（webguiGroup） | `:111` | [`get_config`] |
//! | `POST /api/admin/config` | `router_api.go:195`（webguiGroup） | `:191` | [`update_config`] |
//! | `GET /api/admin/systeminfo` | `router_api.go:201`（webguiGroup） | `:962` | [`systeminfo`] |
//! | `GET /api/admin/gc` | `router_api.go:203`（webguiGroup） | `:1275` | [`gc`] |
//! | `GET /api/admin/restart` | `router_api.go:202`（webguiGroup） | `:1244` | [`restart`] |
//! | `GET /api/admin/users/list` | `router_api.go:207`（webguiGroup） | `:803` | [`users_list`] |
//! | `POST /api/admin/users/create` | `router_api.go:208`（webguiGroup） | `:858` | [`users_create`] |
//! | `POST /api/admin/users/update` | `router_api.go:209`（webguiGroup） | `:921` | [`users_update`] |
//! | `GET /api/admin/upgrade` | `router_api.go:110`（auth 组） | `:1125` | [`upgrade`]（明确拒绝） |
//! | `DELETE /api/admin/ws_client/:traceId` | `router_api.go:113`（auth 组） | `:1359` | [`kick_ws_client`] |
//! | `GET/POST /api/admin/config/cloudflare` | `router_api.go:199/200`（webguiGroup） | `:711/:739` | [`get_cloudflare_config`] / [`update_cloudflare_config`]（明确拒绝写） |
//! | `GET/POST /api/admin/config/user_database` | `router_api.go:196/197`（webguiGroup） | `:457/:507` | [`get_user_database_config`] / [`update_user_database_config`]（明确拒绝） |
//! | `POST /api/admin/config/user_database/test` | `router_api.go:198`（webguiGroup） | `:582` | [`test_user_database_config`]（sqlite 真测试 / 其它拒绝） |
//! | `GET /api/admin/cloudflared_tunnel_download` | `router_api.go:204`（webguiGroup） | `:1480` | [`cloudflared_tunnel_download`]（明确拒绝） |
//!
//! **注意 HTTP 方法**：Go 的 `gc` / `restart` / `upgrade` 都是 **GET**
//! （`router_api.go:202-204`、`:110`），不是 POST；`admin/config` 才是 POST。
//! 本实现照 Go 注册，未按「语义更好看」重排方法。
//!
//! ## 门禁顺序（照抄 Go 的中间件链）
//!
//! 1. 无令牌 → 307 `ErrorNotUserAuthToken`（`auth.rs::AuthUser` 提取器）；
//! 2. webguiGroup 的端点 → 314 `ErrorAuthTokenClientRestricted`
//!    （`internal/middleware/webgui_auth.go:32-71`，见 [`crate::webgui`]）；
//! 3. `uid == 0` → 308 `ErrorInvalidUserAuthToken`（如 `handler_admin_control.go:116-121`）；
//! 4. `admin_uid != 0 && uid != admin_uid` → 411 `ErrorUserIsNotAdmin`
//!    （如 `handler_admin_control.go:123-128`；码值见 `pkg/code/common.go:41`）。
//!
//! `/api/admin/check` 与 `/api/admin/ws_clients` 在 Go 里**只**要求令牌认证，
//! 不在 `webguiGroup` 内 —— 所以这里也**不**挂 `require_webgui`。
//! （任务书原文要求「所有 admin 端点都 RequireWebGUI」，与 Go 实况不符，以 Go 为准。）
//!
//! ## 已知偏差（全部为「诚实降级」，逐条理由见各处理器注释）
//!
//! - `GET /api/admin/config`：**脱敏** `authTokenKey` / `shareTokenKey` → `***`。
//!   Go 明文返回（`handler_admin_control.go:140-143`，其单测
//!   `handler_admin_control_test.go:149-172` 明确断言安全字段原样回传），这是本实现**有意**
//!   的安全收紧，不是对齐失误。
//! - `GET /api/admin/config`：**只返回 Rust 配置模型真实拥有的字段**。Go 的 `dto.AdminConfig`
//!   全部字段都是带 `omitempty` 的指针（`internal/dto/admin_dto.go:21-66`），缺字段是合法形状。
//!   缺失清单见 [`admin_config_value`]。
//! - `POST /api/admin/config`：**真实热更新**。临时旧实现曾以 479 拒绝；现改为
//!   `Arc<RwLock<Config>>` + `<data_dir>/config/rust-admin.json` 原子落盘，校验序照 Go。
//! - `GET /api/admin/systeminfo`：`runtimeStatus` 里 Go 的 GC/堆统计量在 Rust 无对应量，
//!   一律 `0`（`numGc: 0` 是**真值**：Rust 无 GC 周期）；`memAlloc`/`memSys` 填进程 RSS。
//! - `GET /api/admin/gc`：返回 `code: 0`（`Failed`）+ details 说明「不适用」，不返回假的回收量。
//! - `GET /api/admin/restart`：默认**拒绝**并说明原因；需显式 `FNS_ADMIN_RESTART_MODE=exit`
//!   才真的退出进程（详见 [`restart`]）。
//! - `GET /api/admin/ws_clients`：已按 Go `WSClientInfo` 返回元数据（uid/nickname/clientName/clientType/clientVersion/platformInfo/remoteAddr/startTime/traceId/tokenId）并保留 `connId`（向后兼容）。
//!
//! ## 明确「不做」的端点（Go 有、本实现没有；理由均为读代码所得，非猜测）
//!
//! | 端点 | Go 位置 | 不做的理由 |
//! |---|---|---|
//! | `GET /api/admin/upgrade?version=` | `router_api.go:110` / `handler_admin_control.go:1125-1234` | 真实动作是「探测 github/cnb 源 → 下载 tar.gz → 解包出二进制 → 交给 `App.TriggerUpgrade` 换掉自己」。属于部署系统职责，且 Rust 侧没有 `UpgradeSignal` 消费端（Go 的消费端在 `cmd/`，本仓库快照缺失，无法核对语义）。 |
//! | `GET /api/admin/cloudflared_tunnel_download` | `:1480-1501` | 依赖 `App.CloudflareService.DownloadBinary()`（下载 cloudflared 可执行文件到磁盘）。Rust 侧没有 Cloudflare 隧道服务。 |
//! | `GET/POST /api/admin/config/cloudflare` | `:711-790` | 写入 `cfg.Cloudflare.{Enabled,Token,LogEnabled}` 并 `cfg.Save()`；POST 还要求 cloudflared 二进制已存在。依赖外部服务 + 配置文件热写，两者 Rust 都没有。 |
//! | `GET/POST /api/admin/config/user_database`、`POST /api/admin/config/user_database/test` | `:457-700` | 用户库可在 mysql/postgres/sqlite 间切换，靠 GORM `dao.NewEngine` 建连、`sqlDB.Ping()`、MySQL `CREATE DATABASE` 权限探测。Rust 的用户库是按 uid 分文件的 SQLite（`Config::user_db_path`），没有数据库类型抽象，无法表达这套语义。 |
//! | `DELETE /api/admin/ws_client/:traceId` | `router_api.go:113` / `:1359-1386` | **本轮已实现**：注册表保存 traceId + kick 通道，handle_socket select 收到后 Close(1000, "kicked by admin")。 |
//! | `GET /api/admin/users/{list,create,update}` | `:803/:858/:921` | **本轮已实现**（真实 SQLite CRUD + bcrypt）；此前为「不在范围」。 |
//! | `/api/backup/*`（5 个） | `router_api.go:221-225` | 依赖 5 个存储 SDK 客户端（oss/s3/r2/minio/webdav）与备份任务编排。 |
//! | `/api/git-sync/*`（7 个） | `router_api.go:229-235` | 需要真实 git 进程与 workspace 管理。 |
//! | `POST /api/oauth/stytch/authorize/{start,submit}` | `router_api.go:120-121` | Stytch 第三方 OAuth，需要外部服务与 SDK。 |
//! | `GET /api/support` | `router_api.go:75` | 赞助列表，读远端接口（`handler_version.go`），非核心。 |
//! | `GET /api/webgui/config` | `router_api.go:63` | 免认证 + WebGUI 门禁的公开配置；需要 `fontSet` 等 Rust 配置模型里不存在的项，不在本轮任务清单内。 |

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::Row;

use crate::auth::AuthUser;
use crate::code::*;
use crate::config::Config;
use crate::i18n::ReqLang;
use crate::routes::login::fmt_naive;
use crate::routes::register::{is_valid_email_field, is_valid_username};
use crate::routes::vault::{body_to_map, get_i64, get_str};
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webgui::require_webgui;

/// 脱敏占位符（`GET /api/admin/config`）。
const REDACTED: &str = "***";

/// `GET /api/admin/gc` 的固定细节文案。
const DETAIL_GC_NOT_APPLICABLE: &str = "Manual GC is not applicable: Rust has no tracing \
garbage collector, so there is no GC cycle to trigger and no released-bytes figure to report. \
Memory is reclaimed deterministically when values are dropped (no-op).";

/// `GET /api/admin/restart` 的固定细节文案（未开启退出开关时）。
const DETAIL_RESTART_REFUSED: &str = "Restart is not supported by default: this process has no \
supervisor (no systemd unit or container restart policy is configured for the Rust build), so \
exiting would leave the service down. Set FNS_ADMIN_RESTART_MODE=exit to opt in; the process \
then exits with code 75 so that both Restart=always and Restart=on-failure recover it.";

// ---------------------------------------------------------------------------
// 门禁
// ---------------------------------------------------------------------------

/// 管理员的公共前置校验（对齐 Go 各处理器开头的两段判断）。
///
/// - `uid == 0` → 308：Go `response.ToResponse(code.ErrorInvalidUserAuthToken)`
///   （如 `handler_admin_control.go:116-121`）；
/// - `admin_uid != 0 && uid != admin_uid` → 411
///   （`handler_admin_control.go:123-128`）。`admin_uid == 0` 表示**不限制**，
///   任何已登录用户都算管理员 —— 这是 Go 的语义，照抄。
async fn must_admin(state: &AppState, auth: &AuthUser) -> FnsResult<()> {
    if auth.uid == 0 {
        return Err(FnsError::new(ERR_INVALID_USER_AUTH_TOKEN));
    }
    if state.cfg().admin_uid != 0 && auth.uid != state.cfg().admin_uid {
        return Err(FnsError::new(ERR_USER_IS_NOT_ADMIN));
    }
    Ok(())
}

/// `webguiGroup` 端点的门禁：先 WebGUI 门禁（314），再管理员校验（308/411）。
async fn must_admin_webgui(state: &Arc<AppState>, auth: &AuthUser) -> FnsResult<()> {
    require_webgui(state, auth).await?;
    must_admin(state, auth).await
}

// ---------------------------------------------------------------------------
// GET /api/admin/check
// ---------------------------------------------------------------------------

/// `GET /api/admin/check`（Go `handler_admin_control.go:83-100`，路由 `router_api.go:111`）。
///
/// 语义逐字对齐：**永远 200 + `isAdmin` 布尔**，不是「非管理员返回 403」。
/// `uid == 0` → `false`；`admin_uid == 0` → `true`；否则相等才 `true`
/// （`handler_admin_control.go:88-95`）。
///
/// 本端点只要求令牌认证（Go 的 `auth` 组），**不**要 WebGUI 门禁。
pub async fn check(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    let is_admin =
        auth.uid != 0 && (state.cfg().admin_uid == 0 || auth.uid == state.cfg().admin_uid);
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({ "isAdmin": is_admin })),
        None,
    )))
}

// ---------------------------------------------------------------------------
// GET /api/admin/ws_clients
// ---------------------------------------------------------------------------

/// `GET /api/admin/ws_clients`（Go `handler_admin_control.go:1330-1347`，路由 `router_api.go:112`）。
///
/// 对齐 Go `WSClientInfo`（`pkg/app/websocket.go:934-972`）字段：
/// `uid / nickname / clientName / clientType / clientVersion / platformInfo / remoteAddr /
/// startTime / traceId / tokenId`。`uid` 为十进制字符串（Go 取 `c.User.ID`，即 JWT jti）。
/// 额外保留 `connId`（Rust 侧自增连接号）用于同 uid 多连接区分（向后兼容）。
///
/// `startTime` 格式对齐 Go `timex.Time.MarshalJSON`：`"2006-01-02 15:04:05"`（本地时间）。
pub async fn ws_clients(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin(&state, &auth).await?;
    let list: Vec<Value> = state
        .ws
        .snapshot()
        .await
        .into_iter()
        .map(|m| {
            json!({
                "uid": m.uid.to_string(),
                "nickname": m.nickname,
                "clientName": m.client_name,
                "clientType": m.client_type,
                "clientVersion": m.client_version,
                "platformInfo": m.platform_info,
                "remoteAddr": m.remote_addr,
                "startTime": m.start_time,
                "traceId": m.trace_id,
                "tokenId": m.token_id,
                "connId": m.conn_id,
            })
        })
        .collect();
    // Go `make([]WSClientInfo, 0, len)` → 空表也输出 `[]`。
    Ok(Json(res_body(SUCCESS, Some(Value::Array(list)), None)))
}

// ---------------------------------------------------------------------------
// GET / POST /api/admin/config
// ---------------------------------------------------------------------------

/// 把秒数格式化成 Go 配置里的时长字面量（`"7d"` / `"30m"` / `"45s"`）。
///
/// Go 的 `dto.AdminConfig` 全是字符串（`internal/dto/admin_dto.go:32-41`），内存里则是
/// `time.Duration` 或 `"7d"` 这样的原始串。Rust 的 `Config` 存的是秒数，这里只做**等值展示**，
/// 不改变量纲（`7 * 24 * 3600` → `"7d"`）。
fn fmt_duration_secs(secs: i64) -> String {
    if secs > 0 && secs % 86_400 == 0 {
        format!("{}d", secs / 86_400)
    } else if secs > 0 && secs % 3_600 == 0 {
        format!("{}h", secs / 3_600)
    } else if secs > 0 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// 毫秒 → 时长字面量（`historySaveDelay` 在 Rust 里是毫秒）。
fn fmt_duration_ms(ms: u64) -> String {
    fmt_duration_secs((ms / 1_000) as i64)
}

/// `GET /api/admin/config` 的响应体（`dto.AdminConfig` 形状，`handler_admin_control.go:130-175`）。
///
/// **只放 Rust 配置模型里真实存在的项**。Go 的每个字段都是带 `omitempty` 的指针
/// （`internal/dto/admin_dto.go:21-66`），所以「少字段」是合法形状，比填假值诚实。
///
/// 已填充：
/// - 核心项：`registerIsEnable` / `fileChunkSize` / `uploadSessionTimeout` /
///   `historySaveDelay` / `adminUid` / `authTokenKey`(脱敏) / `tokenExpiry` /
///   `shareTokenKey`(脱敏) / `shareTokenExpiry` / `webguiLoginTokenExpiry` /
///   `webguiLoginTokenBindIp` / `fontSet` / `ftsBleveEnabled` / `pullSource` /
///   `pullReleaseChannel(Some 时)` / `tempPath`。
/// - 纯往返项（`Config` 里以 `Option<T>` 存、未存过不出现）：见函数体尾部。
///   它们在 Rust 里无消费方，但面板会整表回传本函数输出的 JSON——少给字段
///   面板就无法编辑、改完也存不回，所以必须把已存在的键原样吐回去。
///
/// **未填充**（Rust 模型确实没有，整个键不出现，与 Go `omitempty` 一致）：
/// `historyKeepVersions`（histret lane 并行实现中）、`defaultContextTimeout` 等
/// 已在往返集合内；真正缺的只剩 Rust 存储/安全模型没有的项。
pub fn admin_config_value(cfg: &Config) -> Value {
    let mut m = Map::new();
    m.insert("registerIsEnable".into(), json!(cfg.register_is_enable));
    // Go `*string`；Rust 只有字节数，故输出「字节数」字符串而非可回写的 `512kb`。
    m.insert("fileChunkSize".into(), json!(cfg.file_chunk_size.to_string()));
    m.insert(
        "uploadSessionTimeout".into(),
        json!(fmt_duration_secs(cfg.upload_session_timeout_secs as i64)),
    );
    m.insert(
        "historySaveDelay".into(),
        json!(fmt_duration_ms(cfg.history_delay_ms)),
    );
    m.insert("adminUid".into(), json!(cfg.admin_uid));
    m.insert("historyKeepVersions".into(), json!(cfg.history_max_versions));
    // ---- 脱敏：Go 明文返回（`handler_admin_control.go:140-143`），这里收紧 ----
    m.insert("authTokenKey".into(), json!(REDACTED));
    m.insert("tokenExpiry".into(), json!(fmt_duration_secs(cfg.jwt_expiry_secs)));
    m.insert("shareTokenKey".into(), json!(REDACTED));
    m.insert(
        "shareTokenExpiry".into(),
        json!(fmt_duration_secs(cfg.share_token_expiry_secs)),
    );
    m.insert(
        "webguiLoginTokenExpiry".into(),
        json!(fmt_duration_secs(cfg.login_token_expiry_secs)),
    );
    m.insert("webguiLoginTokenBindIp".into(), json!(cfg.login_token_bind_ip));
    m.insert(
        "tempPath".into(),
        json!(cfg.temp_dir().to_string_lossy().to_string()),
    );
    m.insert("fontSet".into(), json!(cfg.webui.font_set));
    m.insert("ftsBleveEnabled".into(), json!(cfg.webui.fts_bleve_enabled));
    m.insert("pullSource".into(), json!(cfg.webui.pull_source));
    // ---- 纯往返项：Config 里是 Option，None 不出现（对齐 Go omitempty 指针）----
    opt_str(&mut m, "pullReleaseChannel", &cfg.pull_release_channel_preset);
    opt_str(&mut m, "softDeleteRetentionTime", &cfg.soft_delete_retention_time);
    opt_str(&mut m, "defaultApiFolder", &cfg.default_api_folder);
    if let Some(h) = &cfg.custom_response_headers {
        let mut hm = Map::new();
        for (k, v) in h {
            hm.insert(k.clone(), json!(v));
        }
        m.insert("customResponseHeaders".into(), Value::Object(hm));
    }
    opt_i64(&mut m, "defaultPageSize", cfg.default_page_size);
    opt_i64(&mut m, "maxPageSize", cfg.max_page_size);
    opt_i64(&mut m, "defaultContextTimeout", cfg.default_context_timeout);
    opt_bool(&mut m, "isReturnSussess", cfg.is_return_sussess);
    opt_str(&mut m, "syncLogRetentionTime", &cfg.sync_log_retention_time);
    opt_str(&mut m, "downloadSessionTimeout", &cfg.download_session_timeout);
    opt_i64(&mut m, "workerPoolMaxWorkers", cfg.worker_pool_max_workers);
    opt_i64(&mut m, "workerPoolQueueSize", cfg.worker_pool_queue_size);
    opt_i64(&mut m, "writeQueueCapacity", cfg.write_queue_capacity);
    opt_str(&mut m, "writeQueueTimeout", &cfg.write_queue_timeout);
    opt_str(&mut m, "writeQueueIdleTime", &cfg.write_queue_idle_time);
    opt_str(&mut m, "wsReadMaxPayloadSize", &cfg.ws_read_max_payload_size);
    opt_str(&mut m, "wsWriteMaxPayloadSize", &cfg.ws_write_max_payload_size);
    opt_bool(&mut m, "wsParallelEnabled", cfg.ws_parallel_enabled);
    opt_i64(&mut m, "wsParallelGolimit", cfg.ws_parallel_golimit);
    opt_bool(&mut m, "wsCheckUtf8Enabled", cfg.ws_check_utf8_enabled);
    opt_bool(&mut m, "wsCompressionEnabled", cfg.ws_compression_enabled);
    opt_i64(&mut m, "wsCompressionLevel", cfg.ws_compression_level);
    opt_i64(&mut m, "wsCompressionThreshold", cfg.ws_compression_threshold);
    opt_bool(&mut m, "ftsBleveStoreRaw", cfg.fts_bleve_store_raw);
    opt_i64(&mut m, "pipelineWindowUp", cfg.pipeline_window_up);
    opt_i64(&mut m, "pipelineWindowDown", cfg.pipeline_window_down);
    opt_str(&mut m, "gitName", &cfg.git_name);
    opt_str(&mut m, "gitEmail", &cfg.git_email);
    Value::Object(m)
}

fn opt_str(m: &mut Map<String, Value>, key: &str, v: &Option<String>) {
    if let Some(s) = v {
        m.insert(key.into(), json!(s));
    }
}

fn opt_i64(m: &mut Map<String, Value>, key: &str, v: Option<i64>) {
    if let Some(n) = v {
        m.insert(key.into(), json!(n));
    }
}

fn opt_bool(m: &mut Map<String, Value>, key: &str, v: Option<bool>) {
    if let Some(b) = v {
        m.insert(key.into(), json!(b));
    }
}

/// `GET /api/admin/config`（Go `handler_admin_control.go:111-178`，路由 `router_api.go:194`）。
pub async fn get_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    Ok(Json(res_body(
        SUCCESS,
        Some(admin_config_value(&*state.cfg())),
        None,
    )))
}

/// `POST /api/admin/config`（Go `handler_admin_control.go:191-446`，路由 `router_api.go:195`）。
///
/// **真实热更新**（取代旧的 479 明确拒绝）：校验失败 → 305 且一个字段都不改；
/// 落盘失败 → 479（`ErrorConfigSaveFailed`）且内存配置不变；成功 → 立即换内存
/// 配置并经 `AppState::apply_admin_config` 原子落盘到
/// `<data_dir>/config/rust-admin.json`，下次启动叠加读取（见 `Config::from_env`）。
/// 深夜注意：`fileChunkSize` 以字节数为存储真值，内存里是 i64 字节数。
pub async fn update_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    // 校验先行：参数非法 → 305 且不改任何配置（对齐 Go 先 Validate 后赋值）。
    validate_admin_params(&m)?;
    let mut next = state.cfg().clone();
    merge_admin_config(&mut next, &m, &state);
    match state.apply_admin_config(next) {
        Ok(_) => Ok(Json(res_body(SUCCESS, None, None))),
        Err(e) => Err(FnsError::with_details(ERR_CONFIG_SAVE_FAILED, e)),
    }
}

/// 时长解析（对齐 Go `util.ParseDuration`：`Nd` 天后缀、纯数字按秒、其余走
/// Go `time.ParseDuration` 单位链 ns/us/ms/s/m/h）。
///
/// 返回秒数（亚秒精度截断，对齐 Rust 现有字段的秒粒度）。解析失败 → None。
pub(crate) fn parse_duration_go(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(days) = s.strip_suffix('d') {
        // Go 取 `strconv.Atoi(daysStr)`，失败即错（负数允许、走 Go 语义）。
        return days.trim().parse::<i64>().ok().map(|d| d * 86_400);
    }
    if s.parse::<i64>().is_ok() {
        // 纯数字默认秒（Go ParseDuration 对纯数字补 "s"）。
        return s.parse::<i64>().ok();
    }
    // Go time.ParseDuration：一串「数值+单位」拼接（1h30m 之类）。
    let b = s.as_bytes();
    let mut i = 0usize;
    let mut total: i64 = 0;
    let mut neg = false;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        neg = b[i] == b'-';
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    while i < b.len() {
        let start = i;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
            i += 1;
        }
        if start == i {
            return None;
        }
        let num: f64 = s[start..i].parse().ok()?;
        let ustart = i;
        while i < b.len() && b[i].is_ascii_alphabetic() {
            i += 1;
        }
        if ustart == i {
            return None;
        }
        let unit = &s[ustart..i];
        let mult: f64 = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return None,
        };
        total += (num * mult) as i64;
    }
    Some(if neg { -total } else { total })
}

/// Go `ParseSize`（converter.go:68-92）：KB/MB/B 后缀（1024 基），
/// 空串回默认，解析失败或 <=0 回默认。
pub(crate) fn parse_size_go(s: &str, default: i64) -> i64 {
    let t = s.trim().to_ascii_uppercase();
    if t.is_empty() {
        return default;
    }
    let (num, mult) = if let Some(stripped) = t.strip_suffix("MB") {
        (stripped, 1024 * 1024)
    } else if let Some(stripped) = t.strip_suffix("KB") {
        (stripped, 1024)
    } else if let Some(stripped) = t.strip_suffix('B') {
        (stripped, 1)
    } else {
        (&t[..], 1)
    };
    match num.trim().parse::<i64>() {
        Ok(n) if n > 0 => n * mult,
        _ => default,
    }
}

/// POST 前五个校验（照抄 Go `handler_admin_control.go:221-290`）：失败 → 305
/// + 同文案 details，配置一个字段都不改。
fn validate_admin_params(m: &HashMap<String, Value>) -> FnsResult<()> {
    // historySaveDelay：非空必须能解析且 >= 1s。
    if let Some(v) = m.get("historysavedelay") {
        let s = get_str(m, "historysavedelay");
        let _ = v;
        if !s.is_empty() {
            match parse_duration_go(&s) {
                None => {
                    return Err(FnsError::with_details(
                        ERR_INVALID_PARAMS,
                        "historySaveDelay format invalid, e.g. 10s, 1m",
                    ));
                }
                Some(d) if d < 1 => {
                    return Err(FnsError::with_details(
                        ERR_INVALID_PARAMS,
                        "historySaveDelay must be at least 1s",
                    ));
                }
                _ => {}
            }
        }
    }
    if let Some(n) = m.get("historykeepversions").and_then(|v| v.as_i64()) {
        if n > 0 && n < 100 {
            return Err(FnsError::with_details(
                ERR_INVALID_PARAMS,
                "historyKeepVersions must be at least 100",
            ));
        }
    }
    // webguiLoginTokenExpiry / syncLogRetentionTime / downloadSessionTimeout /
    // writeQueueTimeout / writeQueueIdleTime：非空必须能解析。
    for (key, field, ex) in [
        ("webguilogintokenexpiry", "webguiLoginTokenExpiry", "7d, 24h, 30m"),
        ("synclogretentiontime", "syncLogRetentionTime", "30d, 7d"),
        ("downloadsessiontimeout", "downloadSessionTimeout", "1h, 30m"),
        ("writequeuetimeout", "writeQueueTimeout", "30s, 1m"),
        ("writequeueidletime", "writeQueueIdleTime", "10m, 1h"),
    ] {
        if m.contains_key(key) {
            let s = get_str(m, key);
            if !s.is_empty() && parse_duration_go(&s).is_none() {
                return Err(FnsError::with_details(
                    ERR_INVALID_PARAMS,
                    format!("{field} format invalid, e.g. {ex}"),
                ));
            }
        }
    }
    Ok(())
}

/// 纯往返字符串字段写入（present 且非空才写；`null` 跳过）。
fn set_opt_str(dst: &mut Option<String>, m: &HashMap<String, Value>, key: &str) {
    if let Some(v) = m.get(key) {
        if !v.is_null() {
            let s = get_str(m, key);
            if !s.is_empty() {
                *dst = Some(s);
            }
        }
    }
}

fn set_opt_i64(dst: &mut Option<i64>, m: &HashMap<String, Value>, key: &str) {
    if let Some(v) = m.get(key) {
        if !v.is_null() {
            *dst = Some(get_i64(m, key));
        }
    }
}

fn set_opt_bool(dst: &mut Option<bool>, m: &HashMap<String, Value>, key: &str) {
    if let Some(v) = m.get(key) {
        if !v.is_null() {
            *dst = Some(get_bool(m, key));
        }
    }
}

fn get_bool(m: &HashMap<String, Value>, key: &str) -> bool {
    match m.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "t" | "yes" | "on"
        ),
        _ => false,
    }
}

/// 把面板 POST 的字段合并进 `next`（照抄 Go 逐字段 `if params.X != nil` 赋值，
/// 但只合并 Rust 模型里**真实存在**的字段；纯往返字段原样存）。
/// 密钥类字段收到脱敏占位 `***` 时**不覆盖**真实密钥（GET 脱敏后整表回传的
/// 固有陷阱，见 [`admin_config_value`]）。
fn merge_admin_config(next: &mut Config, m: &HashMap<String, Value>, state: &AppState) {
    let cur = state.cfg().clone();
    if m.contains_key("fontset") {
        next.webui.font_set = get_str(m, "fontset");
    }
    if m.contains_key("registerisenable") {
        next.register_is_enable = get_bool(m, "registerisenable");
    }
    if m.contains_key("filechunksize") {
        let new = parse_size_go(&get_str(m, "filechunksize"), cur.file_chunk_size);
        next.file_chunk_size = new.max(1);
    }
    if m.contains_key("uploadsessiontimeout") {
        let s = get_str(m, "uploadsessiontimeout");
        if !s.is_empty() {
            if let Some(secs) = parse_duration_go(&s) {
                next.upload_session_timeout_secs = secs.max(1) as u64;
            }
        }
    }
    if m.contains_key("historykeepversions") {
        next.history_max_versions = get_i64(m, "historykeepversions");
    }
    if m.contains_key("historysavedelay") {
        let s = get_str(m, "historysavedelay");
        if !s.is_empty() {
            if let Some(secs) = parse_duration_go(&s) {
                next.history_delay_ms = (secs * 1000).max(0) as u64;
            }
        }
    }
    if m.contains_key("adminuid") {
        next.admin_uid = get_i64(m, "adminuid");
    }
    if m.contains_key("authtokenkey") {
        let s = get_str(m, "authtokenkey");
        if !s.is_empty() && s != REDACTED {
            next.auth_token_key = s;
        }
    }
    if m.contains_key("tokenexpiry") {
        let s = get_str(m, "tokenexpiry");
        if !s.is_empty() {
            if let Some(secs) = parse_duration_go(&s) {
                next.jwt_expiry_secs = secs;
            }
        }
    }
    if m.contains_key("sharetokenkey") {
        let s = get_str(m, "sharetokenkey");
        if !s.is_empty() && s != REDACTED {
            next.share_token_key = s;
        }
    }
    if m.contains_key("sharetokenexpiry") {
        let s = get_str(m, "sharetokenexpiry");
        if !s.is_empty() {
            if let Some(secs) = parse_duration_go(&s) {
                next.share_token_expiry_secs = secs;
            }
        }
    }
    if m.contains_key("pullsource") {
        let s = get_str(m, "pullsource");
        if !s.is_empty() {
            next.webui.pull_source = s;
        }
    }
    if m.contains_key("webguilogintokenexpiry") {
        let s = get_str(m, "webguilogintokenexpiry");
        if !s.is_empty() {
            if let Some(secs) = parse_duration_go(&s) {
                next.login_token_expiry_secs = secs;
            }
        }
    }
    if m.contains_key("webguilogintokenbindip") {
        next.login_token_bind_ip = get_bool(m, "webguilogintokenbindip");
    }
    if m.contains_key("ftsbleveenabled") {
        next.webui.fts_bleve_enabled = get_bool(m, "ftsbleveenabled");
    }
    if m.contains_key("temppath") {
        next.app_temp_path = get_str(m, "temppath");
    }
    // ---- 纯往返（Option 字段）：present 且非空才写 ----
    if let Some(v) = m.get("pullreleasechannel") {
        if !v.is_null() {
            let s = get_str(m, "pullreleasechannel");
            if !s.is_empty() {
                next.pull_release_channel = s.clone();
                next.pull_release_channel_preset = Some(s);
            }
        }
    }
    set_opt_str(&mut next.soft_delete_retention_time, m, "softdeleteretentiontime");
    set_opt_str(&mut next.default_api_folder, m, "defaultapifolder");
    if let Some(v) = m.get("customresponseheaders") {
        if let Value::Object(map) = v {
            let mut hm = std::collections::BTreeMap::new();
            for (k, val) in map {
                if let Value::String(sv) = val {
                    hm.insert(k.clone(), sv.clone());
                }
            }
            next.custom_response_headers = Some(hm);
        }
    }
    set_opt_i64(&mut next.default_page_size, m, "defaultpagesize");
    set_opt_i64(&mut next.max_page_size, m, "maxpagesize");
    set_opt_i64(&mut next.default_context_timeout, m, "defaultcontexttimeout");
    set_opt_bool(&mut next.is_return_sussess, m, "isreturnsussess");
    set_opt_str(&mut next.sync_log_retention_time, m, "synclogretentiontime");
    set_opt_str(&mut next.download_session_timeout, m, "downloadsessiontimeout");
    set_opt_i64(&mut next.worker_pool_max_workers, m, "workerpoolmaxworkers");
    set_opt_i64(&mut next.worker_pool_queue_size, m, "workerpoolqueuesize");
    set_opt_i64(&mut next.write_queue_capacity, m, "writequeuecapacity");
    set_opt_str(&mut next.write_queue_timeout, m, "writequeuetimeout");
    set_opt_str(&mut next.write_queue_idle_time, m, "writequeueidletime");
    set_opt_str(&mut next.ws_read_max_payload_size, m, "wsreadmaxpayloadsize");
    set_opt_str(&mut next.ws_write_max_payload_size, m, "wswritemaxpayloadsize");
    set_opt_bool(&mut next.ws_parallel_enabled, m, "wsparallelenabled");
    set_opt_i64(&mut next.ws_parallel_golimit, m, "wsparallelgolimit");
    set_opt_bool(&mut next.ws_check_utf8_enabled, m, "wscheckutf8enabled");
    set_opt_bool(&mut next.ws_compression_enabled, m, "wscompressionenabled");
    set_opt_i64(&mut next.ws_compression_level, m, "wscompressionlevel");
    set_opt_i64(&mut next.ws_compression_threshold, m, "wscompressionthreshold");
    set_opt_bool(&mut next.fts_bleve_store_raw, m, "ftsblevestoreraw");
    set_opt_i64(&mut next.pipeline_window_up, m, "pipelinewindowup");
    set_opt_i64(&mut next.pipeline_window_down, m, "pipelinewindowdown");
    set_opt_str(&mut next.git_name, m, "gitname");
    set_opt_str(&mut next.git_email, m, "gitemail");
}

// ---------------------------------------------------------------------------
// GET /api/admin/systeminfo
// ---------------------------------------------------------------------------

/// `/proc/stat` 的 CPU 时间快照：`(total, idle)`，按核展开（下标 0 = 汇总）。
///
/// 字段序（`man 5 proc`）：`user nice system idle iowait irq softirq steal guest guest_nice`。
/// `guest`/`guest_nice` 已包含在 `user`/`nice` 里，故不加进 total。
fn read_proc_stat() -> Vec<(u64, u64)> {
    let Ok(text) = std::fs::read_to_string("/proc/stat") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(key) = it.next() else { continue };
        if !key.starts_with("cpu") {
            continue;
        }
        let vals: Vec<u64> = it.filter_map(|v| v.parse().ok()).collect();
        if vals.len() < 4 {
            continue;
        }
        // idle + iowait 算空闲；其余（除 guest/guest_nice）算忙。
        let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
        let total: u64 = vals.iter().take(8).sum();
        out.push((total, idle));
    }
    out
}

/// 两个 `/proc/stat` 快照之间的每核使用率（对应 gopsutil `cpu.Percent(interval, true)`）。
///
/// 两次采样间隔内若有核心热插拔（offline/online），行数会变，按下标对齐就会把
/// 「cpu3 的时间」算到「cpu2」头上；这种情况直接返回空数组（`percent: []`）而不是编数字。
fn cpu_percent_between(a: &[(u64, u64)], b: &[(u64, u64)]) -> Vec<f64> {
    if a.len() != b.len() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // 跳过下标 0（汇总行），从 `cpu0` 开始。
    for i in 1..a.len().min(b.len()) {
        let dt = b[i].0.saturating_sub(a[i].0) as f64;
        let di = b[i].1.saturating_sub(a[i].1) as f64;
        if dt > 0.0 {
            out.push(((dt - di) / dt * 100.0 * 100.0).round() / 100.0);
        } else {
            out.push(0.0);
        }
    }
    out
}

/// `/proc/cpuinfo` → `(型号, 物理核数)`。
///
/// 物理核：存在 `physical id` 与 `core id` 时按其不同组合计数（等同 gopsutil
/// `cpu.Counts(false)`）；字段缺失时退回逻辑核数（也是 gopsutil 的退路）。
fn read_cpuinfo() -> (String, i64) {
    let Ok(text) = std::fs::read_to_string("/proc/cpuinfo") else {
        return (String::new(), 0);
    };
    let mut model = String::new();
    let mut logical = 0i64;
    let mut phys: Option<i64> = None;
    let mut core: Option<i64> = None;
    let mut pairs: Vec<(i64, i64)> = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "processor" => {
                logical += 1;
                // 一个 processor 块结束：收上一块的 (physical id, core id)。
                if let (Some(p), Some(c)) = (phys, core) {
                    if !pairs.contains(&(p, c)) {
                        pairs.push((p, c));
                    }
                }
                phys = None;
                core = None;
            }
            "model name" if model.is_empty() => model = v.to_string(),
            "physical id" => phys = v.parse().ok(),
            "core id" => core = v.parse().ok(),
            _ => {}
        }
    }
    if let (Some(p), Some(c)) = (phys, core) {
        if !pairs.contains(&(p, c)) {
            pairs.push((p, c));
        }
    }
    let physical = if pairs.is_empty() { logical } else { pairs.len() as i64 };
    (model, physical)
}

/// `/proc/meminfo` → `key -> kB 值`。
fn read_meminfo() -> Vec<(String, u64)> {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let kb: u64 = v
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        // /proc/meminfo 的数值单位是 kB（1024 字节）。
        out.push((k.trim().to_string(), kb * 1024));
    }
    out
}

fn mem_get(mem: &[(String, u64)], key: &str) -> u64 {
    mem.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| *v)
        .unwrap_or(0)
}

/// 读一个 `/proc` 文本文件的单行（失败给空串）。
fn read_first_line(path: &str) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.lines().next().unwrap_or("").trim().to_string())
        .unwrap_or_default()
}

/// `/etc/os-release` 的某个字段（`ID` → `debian`，`PRETTY_NAME` → `Debian GNU/Linux 12 (bookworm)`）。
fn os_release(key: &str) -> String {
    let Ok(text) = std::fs::read_to_string("/etc/os-release") else {
        return String::new();
    };
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() == key {
            return v.trim().trim_matches('"').to_string();
        }
    }
    String::new()
}

/// Go `time.Time` 的 RFC3339Nano 文本（本地时区偏移、最多 9 位小数、去尾 0）。
///
/// 与 `crate::code::go_timestamp()` 同一规则，只是允许传入任意时刻。
fn go_rfc3339(dt: chrono::DateTime<chrono::Local>) -> String {
    let nanos = dt.timestamp_subsec_nanos();
    let base = dt.format("%Y-%m-%dT%H:%M:%S").to_string();
    if nanos == 0 {
        return format!("{base}{}", dt.format("%:z"));
    }
    let frac = format!("{nanos:09}");
    let frac = frac.trim_end_matches('0');
    format!("{base}.{frac}{}", dt.format("%:z"))
}

/// `/proc/self/stat` 的关键字段。
struct SelfStat {
    name: String,
    ppid: i64,
    cpu_ticks: u64,
    start_ticks: u64,
    rss_bytes: u64,
}

/// 解析 `/proc/self/stat`。
///
/// 第 2 个字段（进程名）可能含空格与括号，故从**最后一个** `)` 处切开再按空白分词：
/// 切点之后第一个词是第 3 个字段 `state`，即「`rest[i]` 对应 1-based 字段 `i+3`」。
fn read_self_stat() -> Option<SelfStat> {
    let text = std::fs::read_to_string("/proc/self/stat").ok()?;
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let name = text[open + 1..close].to_string();
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    let field = |n: usize| -> u64 {
        // 1-based 字段 n → rest[n - 3]
        rest.get(n - 3).and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    let page_size = 4096u64; // /proc/self/stat 的 rss 以页计；Linux x86_64/aarch64 均 4 KiB。
    Some(SelfStat {
        name,
        ppid: field(4) as i64,
        cpu_ticks: field(14) + field(15),
        start_ticks: field(22),
        rss_bytes: field(24) * page_size,
    })
}

/// `GET /api/admin/systeminfo`（Go `handler_admin_control.go:962-1114`，路由 `router_api.go:201`）。
///
/// DTO 字段逐个对齐 `internal/dto/admin_dto.go:99-186`：
/// `startTime / uptime / runtimeStatus / cpu / memory / host / process`。
///
/// 数据来源全部是 `/proc` 与 `/etc/os-release`（Go 用 gopsutil，此处不引第三方 crate）。
/// CPU 使用率与 Go 一样需要**两个采样点间隔 1 秒**（`cpu.Percent(time.Second, true)`），
/// 因此本端点耗时 ≈1s —— 这是对齐 Go 行为的一部分，不是性能问题。
pub async fn systeminfo(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;

    let started_at = chrono::Local::now()
        - chrono::Duration::milliseconds((state.started.elapsed().as_millis()) as i64);
    let uptime = state.started.elapsed().as_secs_f64();

    // ---- CPU：两次采样（对齐 gopsutil 的 1s 窗口）----
    let s1 = read_proc_stat();
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let s2 = read_proc_stat();
    let percent = cpu_percent_between(&s1, &s2);
    let (model, physical) = read_cpuinfo();
    let logical = std::thread::available_parallelism()
        .map(|n| n.get() as i64)
        .unwrap_or(0);
    // /proc/loadavg: "0.52 0.58 0.59 1/1234 5678"
    let loadavg = read_first_line("/proc/loadavg");
    let loads: Vec<f64> = loadavg
        .split_whitespace()
        .take(3)
        .filter_map(|v| v.parse().ok())
        .collect();
    let load_avg = if loads.len() == 3 {
        json!({ "load1": loads[0], "load5": loads[1], "load15": loads[2] })
    } else {
        // Go 在取不到 load 时输出 `null`（`handler_admin_control.go:1047-1058`）。
        Value::Null
    };

    // ---- 内存：gopsutil 口径 ----
    // gopsutil Linux `VirtualMemory`：Used = Total - Free - Buffers - Cached，
    // Available 取 MemAvailable，UsedPercent = Used/Total*100。
    let mem = read_meminfo();
    let mem_total = mem_get(&mem, "MemTotal");
    let mem_free = mem_get(&mem, "MemFree");
    let buffers = mem_get(&mem, "Buffers");
    let cached = mem_get(&mem, "Cached");
    let mem_used = mem_total.saturating_sub(mem_free + buffers + cached);
    let mem_avail = mem_get(&mem, "MemAvailable");
    let mem_percent = if mem_total > 0 {
        mem_used as f64 / mem_total as f64 * 100.0
    } else {
        0.0
    };
    let swap_total = mem_get(&mem, "SwapTotal");
    let swap_free = mem_get(&mem, "SwapFree");
    let swap_used = swap_total.saturating_sub(swap_free);
    let swap_percent = if swap_total > 0 {
        swap_used as f64 / swap_total as f64 * 100.0
    } else {
        0.0
    };

    // ---- 主机 ----
    // 系统 uptime（秒，整数）：`/proc/uptime` 第一列是 "12345.67"。
    let sys_uptime: u64 = read_first_line("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|v| v.split('.').next().and_then(|s| s.parse().ok()))
        .unwrap_or(0);
    let now = chrono::Local::now();
    // Go `time.Now().Location().String()`：普通部署下是 "Local"。
    // chrono 拿不到 Go 那个名字，故以 TZ 环境变量为准（未设置时给 "Local"）。
    let tz_name = std::env::var("TZ")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Local".to_string());
    let tz_offset = {
        use chrono::Offset;
        now.offset().fix().local_minus_utc()
    };

    // ---- 当前进程 ----
    let stat = read_self_stat();
    let pid = std::process::id() as i64;
    let (ppid, proc_name, cpu_percent, proc_mem_percent, rss_bytes) = match &stat {
        Some(now_stat) => {
            // 生命周期 CPU%：耗时 / 存活时长（gopsutil `Process.CPUPercent()` 口径）。
            // CLK_TCK 取 100（Linux 通用默认值，即 1 tick = 10ms）。
            //
            // 偏差：刚启动的进程「存活时长」可能只有几毫秒，除法会把百分数放到几千
            // （实测新起的测试进程曾输出 2000%）。gopsutil 同样会失真，这里把分母下限
            // 取 1s：短命进程给出偏保守的上界，存活超过 1s 后即与 gopsutil 同值。
            let elapsed = if sys_uptime > 0 {
                let start_secs = now_stat.start_ticks as f64 / 100.0;
                (sys_uptime as f64 - start_secs).max(1.0)
            } else {
                1.0
            };
            let cpu = now_stat.cpu_ticks as f64 / 100.0 / elapsed * 100.0;
            let memp = if mem_total > 0 {
                now_stat.rss_bytes as f64 / mem_total as f64 * 100.0
            } else {
                0.0
            };
            (
                now_stat.ppid,
                now_stat.name.clone(),
                (cpu * 100.0).round() / 100.0,
                memp as f32,
                now_stat.rss_bytes,
            )
        }
        None => (0, String::new(), 0.0, 0.0, 0),
    };

    let data = json!({
        "startTime": go_rfc3339(started_at),
        "uptime": uptime,
        // Go 的 16 个运行时统计量里，Rust 只有「进程内存」这一个真实的对应量；
        // 其余（堆/span/mcache/GC 元数据/下次 GC 目标）一律 0 —— 0 表示「无此量」。
        // `numGc: 0` 是真值：Rust 没有 GC 周期。
        "runtimeStatus": {
            "numGoroutine": 0,
            "memAlloc": rss_bytes,
            "memTotal": 0,
            "memSys": rss_bytes,
            "heapSys": 0,
            "heapIdle": 0,
            "heapInuse": 0,
            "heapReleased": 0,
            "stackSys": 0,
            "mSpanSys": 0,
            "mCacheSys": 0,
            "buckHashSys": 0,
            "gcSys": 0,
            "otherSys": 0,
            "nextGc": 0,
            "numGc": 0
        },
        "cpu": {
            "modelName": model,
            "physicalCores": physical,
            "logicalCores": logical,
            "percent": percent,
            "loadAvg": load_avg
        },
        "memory": {
            "total": mem_total,
            "available": mem_avail,
            "used": mem_used,
            "usedPercent": mem_percent,
            "swapTotal": swap_total,
            "swapUsed": swap_used,
            "swapUsedPercent": swap_percent
        },
        "host": {
            "hostname": read_first_line("/proc/sys/kernel/hostname"),
            // gopsutil `host.Info().OS` 就是 `runtime.GOOS`。
            "os": std::env::consts::OS,
            "osPretty": os_release("PRETTY_NAME"),
            // gopsutil `host.Info().Platform`：发行版 ID（"debian"）。
            "platform": os_release("ID"),
            // gopsutil `host.Info().KernelArch` = uname -m；`consts::ARCH` 在 x86_64/aarch64 上一致。
            "arch": std::env::consts::ARCH,
            "kernelVersion": read_first_line("/proc/sys/kernel/osrelease"),
            "uptime": sys_uptime,
            "currentTime": crate::code::go_timestamp(),
            "timezone": tz_name,
            "timezoneOffset": tz_offset
        },
        "process": {
            "pid": pid,
            "ppid": ppid,
            "name": proc_name,
            "cpuPercent": cpu_percent,
            "memoryPercent": proc_mem_percent
        }
    });

    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// GET /api/admin/gc
// ---------------------------------------------------------------------------

/// `GET /api/admin/gc`（Go `handler_admin_control.go:1275-1319`，路由 `router_api.go:203`）。
///
/// Go 的语义是 `runtime.GC()` + `debug.FreeOSMemory()`，回
/// `{duration, allocBefore, allocAfter, released}`（`handler_admin_control.go:1311-1316`）。
///
/// **Rust 没有追踪式 GC**：内存随 drop 确定性释放，`drop` 之后没有「待回收的垃圾」，
/// 也不存在「把内存还给 OS」的显式操作。因此本端点：
/// - 业务码 `0`（`Failed`，`pkg/code/common.go:4` —— Go 自己的「操作失败」码）；
/// - `details` 说明不适用，`data.applicable = false`；
/// - **不返回** `duration/allocBefore/allocAfter/released` 这几个编造的数字。
///
/// 门禁与其它 webguiGroup 端点一致：非管理员拿 411，非 WebGUI 拿 314。
pub async fn gc(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    Ok(Json(res_body(
        ERR_FAILED,
        Some(json!({ "applicable": false })),
        Some(DETAIL_GC_NOT_APPLICABLE.to_string()),
    )))
}

// ---------------------------------------------------------------------------
// GET /api/admin/restart
// ---------------------------------------------------------------------------

/// `GET /api/admin/restart`（Go `handler_admin_control.go:1244-1263`，路由 `router_api.go:202`）。
///
/// Go 的动作：取自己的可执行文件路径 → `App.TriggerUpgrade(currentBinary)`
/// （`internal/app/app.go:585-592`，往 `UpgradeSignal` 投一个路径），由 `cmd/` 里的主循环
/// 完成「换二进制 + 重启」，最终是进程退出后由**外部监督者**拉起。
///
/// **本实现的监督者核实结果（开发环境实测）**：
/// - 常见容器/systemd 部署之外，手工 `setsid nohup ./fns-rust &` 启动时没有 supervisor；
/// - 容器部署由 `RestartPolicy=always` 维持，但并非进程自启机制。
///
/// 结论：**直接 exit 会让服务彻底停掉，不会自动回来。** 因此默认**拒绝执行**，
/// 返回 `0`（Failed）+ details 说明如何显式开启。
///
/// 显式开启（`FNS_ADMIN_RESTART_MODE=exit`，每次请求实时读环境变量）时：先回成功响应，
/// 300ms 后以 **75**（`EX_TEMPFAIL`）退出 —— 非零码可同时被 systemd `Restart=always`
/// 与 `Restart=on-failure` 拉起（`Restart=always` 不看码，`on-failure` 要非零）。
pub async fn restart(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;

    let mode = std::env::var("FNS_ADMIN_RESTART_MODE").unwrap_or_default();
    if mode.trim().eq_ignore_ascii_case("exit") {
        tracing::warn!(
            "admin restart: exiting process (pid {}) after responding",
            std::process::id()
        );
        // 先把响应发出去，再退出：spawn 出去的任务不阻塞本次响应。
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            std::process::exit(75);
        });
        return Ok(Json(res_body(
            SUCCESS,
            None,
            Some("Restart triggered, server is restarting...".to_string()),
        )));
    }

    Ok(Json(res_body(
        ERR_FAILED,
        Some(json!({ "supported": false })),
        Some(DETAIL_RESTART_REFUSED.to_string()),
    )))
}

// ---------------------------------------------------------------------------
// 用户管理（GET /api/admin/users/list、POST /api/admin/users/create|update）
// ---------------------------------------------------------------------------

/// Go `dto.UserDTO` 的 JSON 形状（`internal/dto/user_dto.go:51-62`）。
///
/// **安全**：DTO 里根本没有 `password`/`salt` 字段（`userService.domainToDTO`，
/// `internal/service/user_service.go:81-96`），所以这里只挑 `uid/email/username/
/// token/avatar/isDeleted/createdAt/updatedAt`，绝不输出哈希或盐。
/// `token` 与 `tokenId` 在管理端 Create/GetList 里 Go 也不填（`domainToDTO` 零值），
/// 照抄为空串 / 0。
fn admin_user_dto(row: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "uid": row.try_get::<i64, _>("uid").unwrap_or(0),
        "email": row.try_get::<String, _>("email").unwrap_or_default(),
        "username": row.try_get::<String, _>("username").unwrap_or_default(),
        "token": "",
        "tokenId": 0,
        "avatar": row.try_get::<String, _>("avatar").unwrap_or_default(),
        "isDeleted": row.try_get::<i64, _>("is_deleted").unwrap_or(0) != 0,
        "updatedAt": fmt_naive(row.try_get::<Option<String>, _>("updated_at").ok().flatten()),
        "createdAt": fmt_naive(row.try_get::<Option<String>, _>("created_at").ok().flatten()),
    })
}

/// 与 `user.rs::db_err` 同构：service 层错误走 `AppError` 形状（带 traceId）。
fn admin_app_err(trace_id: &str, code: i32) -> FnsError {
    FnsError::app(code, trace_id)
}

/// 构造 305 参数校验错误（`pkg/app/form.go:70`）：
/// `data` 是 JSON 字符串 `[{"field":"msg"},...]`，`details` 是逗号拼接。
fn admin_invalid_params(errors: Vec<(&str, String)>) -> FnsError {
    let details = errors
        .iter()
        .map(|(_, m)| m.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let arr: Vec<Value> = errors
        .iter()
        .map(|(k, m)| json!({ (*k).to_string(): m.clone() }))
        .collect();
    let data = serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string());
    FnsError::res(ERR_INVALID_PARAMS, Some(details), Some(Value::String(data)))
}

/// Go 的 validator `required` 文案（与 `crate::i18n::required_message` 一致，
/// 但这里字段列表需与 DTO 声明顺序一致，故本地复用同一函数）。
fn req_msg(field: &str, zh: bool) -> String {
    crate::i18n::required_message(field, zh)
}

/// Go validator `email` 标签文案（`internal/dto/user_dto.go:10`）。
fn email_msg(field: &str, zh: bool) -> String {
    if zh {
        format!("{field}必须是一个有效的邮箱")
    } else {
        format!("{field} must be a valid email address")
    }
}

/// Go `code.SuccessUpdate`（3）的 details；`UpdateUser` 成功无 data
/// （`handler_admin_control.go:949` `response.ToResponse(code.SuccessUpdate)`）。
/// 这里直接返回 `SUCCESS_UPDATE` 码，无 details，等同 Go。

/// Go `code.ErrorUserUpdate`（`pkg/code/common.go:43`，413）。
const ERR_USER_UPDATE: i32 = 413;
/// Go `code.ErrorUserAdminBlock`（`pkg/code/common.go:44`，414）。
const ERR_USER_ADMIN_BLOCK: i32 = 414;

/// `GET /api/admin/users/list`（Go `handler_admin_control.go:803-852`，
/// 路由 `router_api.go:207`，webguiGroup）。
///
/// 门禁：令牌（307）→ WebGUI（314）→ uid==0（308）→ 非 admin（411），
/// 与 Go `handler_admin_control.go:814-824` 一致。Go 的分页来自 `pkgapp.NewPager(c)`
/// （`pkg/app/pagination.go:51-67`、`app.go:168-186`）：`page<=0 → 1`、
/// `pageSize<=0 → 10`、`pageSize>100 → 100`，`data` 形状为
/// `{ list: [], pager: { page, pageSize, totalRows } }`；排序照抄
/// `dao/user_repository.go:220` 的 `Order(u.IsDeleted, u.CreatedAt)`。
pub async fn users_list(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(trace): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;

    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0)
        .max(1);
    let page_size = q
        .get("pageSize")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let page_size = if page_size <= 0 {
        10
    } else if page_size > 100 {
        100
    } else {
        page_size
    };
    let offset = (page - 1) * page_size;

    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user")
        .fetch_one(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;

    let rows = sqlx::query(
        "SELECT uid, email, username, avatar, is_deleted, created_at, updated_at
         FROM user ORDER BY is_deleted ASC, created_at ASC LIMIT ? OFFSET ?",
    )
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.db.main)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;

    let list: Vec<Value> = rows.iter().map(admin_user_dto).collect();
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "list": list,
            "pager": { "page": page, "pageSize": page_size, "totalRows": total },
        })),
        None,
    )))
}

/// `POST /api/admin/users/create`（Go `handler_admin_control.go:858-919`，
/// 路由 `router_api.go:208`，webguiGroup）。
///
/// 校验顺序（照抄 Go handler + `user_service.go:172-229`）：
/// 1. 门禁：令牌 / WebGUI / 308 / 411（`handler_admin_control.go:867-875`）；
/// 2. 参数绑定：`email` required+email、`username`/`password`/`confirmPassword`
///    required（DTO `internal/dto/user_dto.go:9-14`）→ 305；
/// 3. 用户名规则 `^[a-zA-Z0-9_]{3,20}$`（`util/validator.go:27`）→ 406；
/// 4. 两次密码一致（`user_service.go:180`）→ 409；
/// 5. 邮箱归一化 trim+lower、查重（`user_service.go:185-192`）→ 405；
/// 6. 用户名查重（`user_service.go:195-202`）→ 404；
/// 7. bcrypt cost=10 哈希（`user_service.go:205` + `pkg/util/password.go`），>72 字节失败 → 407；
/// 8. 写入主库 `user` 表（`dao/user_repository.go:133 Create`），失败 → 400；
/// 9. 响应 `UserDTO`（无 token/tokenId，Go `Create` 不签令牌）。
///
/// **安全**：响应不含 `password`/`salt`，只经 [`admin_user_dto`] 输出 DTO 白名单字段。
pub async fn users_create(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(trace): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: user creation is disabled",
        ));
    }

    let m = body_to_map(&headers, &body);
    let email = get_str(&m, "email");
    let username = get_str(&m, "username");
    let password = get_str(&m, "password");
    // `body_to_map` 把键统一转成小写（对齐 Go form 绑定），故此处用全小写键。
    let confirm = get_str(&m, "confirmpassword");

    // 字段顺序 = DTO 声明顺序（email → username → password → confirmPassword）。
    let mut errs: Vec<(&str, String)> = Vec::new();
    if email.is_empty() {
        errs.push(("email", req_msg("email", zh_fields)));
    } else if !is_valid_email_field(&email) {
        errs.push(("email", email_msg("email", zh_fields)));
    }
    if username.is_empty() {
        errs.push(("username", req_msg("username", zh_fields)));
    }
    if password.is_empty() {
        errs.push(("password", req_msg("password", zh_fields)));
    }
    if confirm.is_empty() {
        errs.push(("confirmPassword", req_msg("confirmPassword", zh_fields)));
    }
    if !errs.is_empty() {
        return Err(admin_invalid_params(errs));
    }

    // 用户名格式：`util.IsValidUsername`（user_service.go:177）。
    if !is_valid_username(&username) {
        return Err(admin_app_err(&trace.0, ERR_USERNAME_NOT_VALID));
    }
    // 两次密码一致（user_service.go:180）。
    if password != confirm {
        return Err(admin_app_err(&trace.0, ERR_PASSWORD_NOT_MATCH));
    }

    // 邮箱归一化（user_service.go:185）。
    let email = email.trim().to_lowercase();
    let dup = sqlx::query("SELECT uid FROM user WHERE email = ? AND is_deleted = 0 LIMIT 1")
        .bind(&email)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;
    if dup.is_some() {
        return Err(admin_app_err(&trace.0, ERR_EMAIL_EXIST));
    }
    let dup = sqlx::query("SELECT uid FROM user WHERE username = ? AND is_deleted = 0 LIMIT 1")
        .bind(&username)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;
    if dup.is_some() {
        return Err(admin_app_err(&trace.0, ERR_USER_EXIST));
    }

    let hash = bcrypt::hash(&password, 10)
        .map_err(|_| admin_app_err(&trace.0, ERR_PASSWORD_NOT_VALID))?;

    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let inserted = sqlx::query(
        "INSERT INTO user (email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, ?, ?, '', '', '', 0, ?, ?)",
    )
    .bind(&email)
    .bind(&username)
    .bind(&hash)
    .bind(&now)
    .bind(&now)
    .execute(&state.db.main)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_USER_REGISTER, &trace.0, vec![e.to_string()]))?;
    let uid = inserted.last_insert_rowid();

    let row = sqlx::query(
        "SELECT uid, email, username, avatar, is_deleted, created_at, updated_at
         FROM user WHERE uid = ? LIMIT 1",
    )
    .bind(uid)
    .fetch_one(&state.db.main)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;

    Ok(Json(res_body(
        SUCCESS,
        Some(admin_user_dto(&row)),
        None,
    )))
}

/// `POST /api/admin/users/update`（Go `handler_admin_control.go:921-959`，
/// 路由 `router_api.go:209`，webguiGroup）。
///
/// 校验顺序（照抄 Go handler + `user_service.go:231-299`）：
/// 1. 门禁：令牌 / WebGUI / 308 / 411（`handler_admin_control.go:930-938`）；
/// 2. 参数绑定：`uid` required+gt=0、`email` required+email、`username` required
///    （DTO `internal/dto/user_dto.go:17-23`）→ 305；
/// 3. **管理员保护**（`handler_admin_control.go:942-947`）：`isDeleted=true`
///    且 `uid == cfg.admin_uid` → 414（`ErrorUserAdminBlock`，
///    `pkg/code/common.go:44`）；
/// 4. 用户名格式 → 406；目标用户不存在 → 403（`user_service.go:238-241`）；
/// 5. 邮箱/用户名查重但允许自己（`:247-261`）→ 405/404；
/// 6. 新密码非空时 bcrypt cost=10（`:265-272`）→ 407；空则不改密码；
/// 7. 更新 `user` 表（`dao/user_repository.go:150-181`）：
///    email/username/is_deleted/updated_at/deleted_at，password 非空才写；
///    失败 → 413（`ErrorUserUpdate`）。成功码 3（`SuccessUpdate`）。
pub async fn users_update(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(trace): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: user update is disabled",
        ));
    }

    let m = body_to_map(&headers, &body);
    let uid = get_i64(&m, "uid");
    let email = get_str(&m, "email");
    let username = get_str(&m, "username");
    let password = get_str(&m, "password");
    // Go `bool` 字段：JSON bool 或 form 里的 "true"/"1" 都视为真。
    let is_deleted = match m.get("isdeleted") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(s.trim(), "1" | "true" | "TRUE" | "True"),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    };

    // DTO 字段顺序：UID → Email → Username（Password 无 required）。
    let mut errs: Vec<(&str, String)> = Vec::new();
    if uid <= 0 {
        errs.push(("uid", req_msg("uid", zh_fields)));
    }
    if email.is_empty() {
        errs.push(("email", req_msg("email", zh_fields)));
    } else if !is_valid_email_field(&email) {
        errs.push(("email", email_msg("email", zh_fields)));
    }
    if username.is_empty() {
        errs.push(("username", req_msg("username", zh_fields)));
    }
    if !errs.is_empty() {
        return Err(admin_invalid_params(errs));
    }

    // 管理员保护（handler_admin_control.go:942-947）。
    if is_deleted && state.cfg().admin_uid != 0 && uid == state.cfg().admin_uid {
        return Err(admin_app_err(&trace.0, ERR_USER_ADMIN_BLOCK));
    }
    if !is_valid_username(&username) {
        return Err(admin_app_err(&trace.0, ERR_USERNAME_NOT_VALID));
    }

    let current = sqlx::query("SELECT uid FROM user WHERE uid = ? LIMIT 1")
        .bind(uid)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;
    if current.is_none() {
        return Err(admin_app_err(&trace.0, ERR_USER_NOT_FOUND));
    }

    let email = email.trim().to_lowercase();
    let dup = sqlx::query("SELECT uid FROM user WHERE email = ? AND is_deleted = 0 LIMIT 1")
        .bind(&email)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;
    if dup.as_ref().map(|r| r.try_get::<i64, _>("uid").unwrap_or(0)) != Some(uid) {
        // Go：emailUser != nil && emailUser.UID != current.UID → 405。
        // 上面 dup 为 None 时说明查无此人（允许），为 Some 且 uid 不同才拒绝。
        if dup.is_some() {
            return Err(admin_app_err(&trace.0, ERR_EMAIL_EXIST));
        }
    }
    let dup = sqlx::query("SELECT uid FROM user WHERE username = ? AND is_deleted = 0 LIMIT 1")
        .bind(&username)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace.0, vec![e.to_string()]))?;
    if dup.is_some() && dup.as_ref().map(|r| r.try_get::<i64, _>("uid").unwrap_or(0)) != Some(uid) {
        return Err(admin_app_err(&trace.0, ERR_USER_EXIST));
    }

    let hash = if password.trim().is_empty() {
        None
    } else {
        Some(
            bcrypt::hash(&password, 10)
                .map_err(|_| admin_app_err(&trace.0, ERR_PASSWORD_NOT_VALID))?,
        )
    };

    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let deleted_at = if is_deleted { Some(now.clone()) } else { None };
    let result = if let Some(hash) = hash {
        sqlx::query(
            "UPDATE user SET email = ?, username = ?, password = ?, is_deleted = ?,
             updated_at = ?, deleted_at = ? WHERE uid = ?",
        )
        .bind(&email)
        .bind(&username)
        .bind(&hash)
        .bind(i64::from(is_deleted))
        .bind(&now)
        .bind(deleted_at)
        .bind(uid)
        .execute(&state.db.main)
        .await
    } else {
        sqlx::query(
            "UPDATE user SET email = ?, username = ?, is_deleted = ?,
             updated_at = ?, deleted_at = ? WHERE uid = ?",
        )
        .bind(&email)
        .bind(&username)
        .bind(i64::from(is_deleted))
        .bind(&now)
        .bind(deleted_at)
        .bind(uid)
        .execute(&state.db.main)
        .await
    };
    result.map_err(|e| FnsError::app_with_details(ERR_USER_UPDATE, &trace.0, vec![e.to_string()]))?;

    Ok(Json(res_body(SUCCESS_UPDATE, None, None)))
}

// ---------------------------------------------------------------------------
// 明确拒绝的端点：upgrade / cloudflared / ws_client kick / config 子类
// ---------------------------------------------------------------------------

/// 所有「明确拒绝」端点的统一说明前缀。
///
/// 这些端点在 Go 里有真实副作用（下载二进制、替换自身、踢连接、热写配置、切换数据库），
/// 而 Rust 侧要么没有对应能力、要么对应对象不可变且在禁改文件里。返回 `code: 0`
/// （Go `code.Failed`，`pkg/code/common.go:4`）+ `supported: false` + details，
/// **绝不返回 200/Success 让调用方误以为动作已执行**。
fn refuse_detail(what: &str, reason: &str) -> String {
    format!(
        "{what} is not supported by this Rust implementation: {reason} \
No action was taken and nothing was changed."
    )
}

fn refused(what: &str, reason: &str) -> FnsResult<Json<Value>> {
    Ok(Json(res_body(
        ERR_FAILED,
        Some(json!({ "supported": false })),
        Some(refuse_detail(what, reason)),
    )))
}

/// `GET /api/admin/upgrade?version=`（Go `handler_admin_control.go:1125-1236`，
/// 路由 `router_api.go:110`，auth 组）。
///
/// Go 的真实动作（读代码所得）：
/// - `:1137-1150` 校验 `version`（`latest` 或 `v`-前缀 semver）；
/// - `:1152-1161` 调 `App.CheckVersion("")` 查新版本；
/// - `:1169-1181` 依 `cfg.App.PullSource` 选 github/cnb 下载源；
/// - `:1187-1202` 下载 `fast-note-sync-service-<v>-<os>-<arch>.tar.gz` 到临时目录；
/// - `:1204-1218` 解出二进制；`:1221` `App.TriggerUpgrade(path)` 换掉自己。
///
/// Rust 侧没有 `UpgradeSignal` 消费端（Go 消费端在 `cmd/`，本仓库快照缺失），
/// 且 `Cargo.toml` 未引入 tar/gzip/HTTP 下载依赖 —— 无法安全实现「下载并替换正在运行的进程」。
/// 因此门禁（令牌 307 / 管理员 411）照做，动作**明确拒绝**。
pub async fn upgrade(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    // Go `handler_admin_control.go:1129-1134`：只查 admin_uid，不查 uid==0；
    // 这里沿用与其它 admin 端点一致的 must_admin（多一道 308），更严格且不假成功。
    must_admin(&state, &auth).await?;
    refused(
        "Binary upgrade",
        "it would download a release tarball, extract the binary and replace the running \
process via App.TriggerUpgrade; this Rust build has no upgrade-signal consumer and no \
download/archive dependencies, so no replacement can be performed",
    )
}

/// `GET /api/admin/cloudflared_tunnel_download`（Go `handler_admin_control.go:1480-1501`，
/// 路由 `router_api.go:204`，webguiGroup）。
///
/// Go 的真实动作：`:1490` `App.CloudflareService.DownloadBinary()` 下载 cloudflared
/// 可执行文件到磁盘，成功回 `{path: ...}`。Rust 侧没有 Cloudflare 隧道服务
/// （`Config` 无 `Cloudflare` 字段、`src/` 无任何 cloudflared 代码），故明确拒绝。
pub async fn cloudflared_tunnel_download(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    refused(
        "Cloudflared binary download",
        "it delegates to App.CloudflareService.DownloadBinary() to fetch and store a \
cloudflared executable; this Rust build has no Cloudflare tunnel service at all",
    )
}

/// `DELETE /api/admin/ws_client/:traceId`（Go `handler_admin_control.go:1359-1386`，
/// 路由 `router_api.go:113`，auth 组 —— **不是** webguiGroup）。
///
/// Go 的真实动作：`wss.KickClient(traceID)` → `conn.WriteClose(1000, "kicked by admin")`。
/// Rust 侧通过注册表按 traceId 找到 kick 通道并发送关闭信号，`handle_socket` 的
/// select 收到后发 Close 帧并退出（走 unregister）。
pub async fn kick_ws_client(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Path(trace_id): Path<String>,
) -> FnsResult<Json<Value>> {
    must_admin(&state, &auth).await?;
    // Go `:1372-1375`：traceId 为空 → 305。路径参数由路由保证非空，仍显式校验。
    if trace_id.trim().is_empty() {
        return Err(FnsError::with_details(
            ERR_INVALID_PARAMS,
            "traceId is required",
        ));
    }
    if state.ws.kick_by_trace_id(&trace_id).await {
        Ok(Json(res_body(
            SUCCESS,
            None,
            Some("Client kicked successfully".to_string()),
        )))
    } else {
        Ok(Json(res_body(
            ERR_FAILED,
            None,
            Some("Client not found or already disconnected".to_string()),
        )))
    }
}

/// `GET /api/admin/config/cloudflare`（Go `handler_admin_control.go:711-732`，
/// 路由 `router_api.go:199`，webguiGroup）。
///
/// Go 返回 `cfg.Cloudflare.{Enabled, Token, LogEnabled}` 明文（`:725-729`）。
/// Rust 的 `Config`（`config.rs:84-130`）**没有 Cloudflare 字段**，无从读取真实值。
/// 不伪造 `{enabled:false, token:""}` —— 那会谎称「隧道已关闭」。明确拒绝。
pub async fn get_cloudflare_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    refused(
        "Reading Cloudflare tunnel configuration",
        "the Rust Config model has no Cloudflare fields (Enabled/Token/LogEnabled), so there \
is no real value to report; returning fabricated defaults would be misleading",
    )
}

/// `POST /api/admin/config/cloudflare`（Go `handler_admin_control.go:739-789`，
/// 路由 `router_api.go:200`，webguiGroup）。
///
/// Go 的动作：校验 `enabled && !CloudflareService.IsBinaryExist()`（`:771-775`），
/// 写入 `cfg.Cloudflare.*` 并 `cfg.Save()` 落盘（`:777-785`）。
/// Rust 的 `Config` 是 `Arc<Config>` 不可变、无配置文件、无 cloudflared 服务，
/// 与 `POST /api/admin/config` 同理（`DETAIL_NO_HOT_RELOAD`）明确拒绝，返回 479。
pub async fn update_cloudflare_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    Err(FnsError::with_details(
        ERR_CONFIG_SAVE_FAILED,
        refuse_detail(
            "Updating Cloudflare tunnel configuration",
            "the Rust Config is an immutable Arc<Config> read from environment variables with no \
config file to persist to, and there is no CloudflareService/binary check; see also \
POST /api/admin/config",
        ),
    ))
}

/// `GET /api/admin/config/user_database`（Go `handler_admin_control.go:457-505`，
/// 路由 `router_api.go:196`，webguiGroup）。
///
/// Go 返回 `dto.AdminUserDatabaseConfig`：`type/path/userName/password/host/port/name/
/// sslMode/schema/maxIdleConns/maxOpenConns/connMaxLifetime/connMaxIdleTime/
/// maxWriteConcurrency/charset/parseTime`（`:481-500`），其中 **password 明文返回**。
/// Rust 的用户库固定是主库同一 SQLite 文件（`Config::main_db_path`，
/// `config.rs:241`），没有 `cfg.UserDatabase` 这套字段。不伪造配置，明确拒绝。
pub async fn get_user_database_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    refused(
        "Reading user-database configuration",
        "the Rust build stores users in a fixed SQLite database (Config::main_db_path) and has \
no UserDatabase config model (mysql/postgres/sqlite switching, pool sizes, charset, etc.) \
to report",
    )
}

/// `POST /api/admin/config/user_database`（Go `handler_admin_control.go:507-579`，
/// 路由 `router_api.go:197`，webguiGroup）。
///
/// Go 的动作：把 16 个字段写进 `cfg.UserDatabase`（`:522-540`），按 type 设 MySQL/SQLite
/// 默认值与写队列开关（`:543-551`），`cfg.Save()` 落盘（`:554-558`）。
/// Rust 的 `Config` 不可变、无配置文件、用户库类型固定 SQLite —— 明确拒绝（479）。
pub async fn update_user_database_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    Err(FnsError::with_details(
        ERR_CONFIG_SAVE_FAILED,
        refuse_detail(
            "Updating user-database configuration",
            "the Rust Config is an immutable Arc<Config> with no config file, and the user store \
is a fixed SQLite database; switching between sqlite/mysql/postgres or changing pool settings \
cannot be expressed or persisted",
        ),
    ))
}

/// `POST /api/admin/config/user_database/test`（Go `handler_admin_control.go:582-696`，
/// 路由 `router_api.go:198`，webguiGroup）。
///
/// Go 的真实动作：把 DTO 映射成 `config.DatabaseConfig`，`dao.NewEngine` 建连（`:665`）、
/// `sqlDB.Ping()`（`:677`）；MySQL 还要用临时库名做 `CREATE DATABASE` 权限探测（`:686-694`）。
/// 成功回 `Success` + details「Database connection and permission verification successful」，
/// 失败回 `Failed` + 具体错误 details。
///
/// **本实现能做多少**：只支持 `type == "sqlite"` 且用调用方给的 `path` 开一个**临时只读连接**并
/// `SELECT 1`（真正的 ping 等价物）；不创建/修改文件（路径不存在就报连接失败）。
/// 其它类型（mysql/postgres）没有 DB 驱动，明确拒绝。
/// 即便 sqlite 成功，也只是「这个文件能连上」，**不表示配置被保存**——config 本身不可变。
pub async fn test_user_database_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    must_admin_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    // DTO: internal/dto/admin_dto.go（AdminUserDatabaseConfig）的 `type`/`path`。
    let db_type = get_str(&m, "type").trim().to_lowercase();
    let path = get_str(&m, "path");

    if db_type != "sqlite" {
        return refused(
            "Testing a non-sqlite user database",
            "this Rust build only has the sqlite driver (sqlx features = [\"sqlite\"]); \
mysql/postgres connection and CREATE DATABASE privilege probing are not implemented",
        );
    }
    if path.is_empty() {
        return Ok(Json(res_body(
            ERR_FAILED,
            None,
            Some("Connection failed: path is required for sqlite".to_string()),
        )));
    }
    // 用 `mode=ro` 避免测试动作本身创建空数据库文件（Go 的 NewEngine 会建库，但那是在
    // 「保存配置」的语境下；这里只做连通性探测，不产生副作用更诚实）。
    let url = format!("sqlite:{}?mode=ro", path);
    match sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
    {
        Ok(pool) => {
            let ping = sqlx::query("SELECT 1").execute(&pool).await;
            pool.close().await;
            match ping {
                Ok(_) => Ok(Json(res_body(
                    SUCCESS,
                    None,
                    Some("Database connection verification successful (sqlite)".to_string()),
                ))),
                Err(e) => Ok(Json(res_body(
                    ERR_FAILED,
                    None,
                    Some(format!("Ping failed: {e}")),
                ))),
            }
        }
        Err(e) => Ok(Json(res_body(
            ERR_FAILED,
            None,
            Some(format!("Connection failed: {e}")),
        ))),
    }
}
