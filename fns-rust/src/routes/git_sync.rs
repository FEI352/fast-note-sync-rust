//! `/api/git-sync/*`：Git 同步配置、手动执行、历史（WebGUI 专属）。
//!
//! 逐端点对齐 Go：
//! - 路由注册 `internal/routers/router_api.go:228-235`（`webguiGroup`，即 `RequireWebGUI` 组）；
//! - 处理器 `internal/routers/api_router/handler_git_sync.go`：
//!   `GetConfigs`(37)、`UpdateConfig`(67)、`DeleteConfig`(102)、`Validate`(138)、
//!   `Execute`(168)、`CleanWorkspace`(204)、`GetHistories`(238)；
//! - 服务层 `internal/service/git_sync_service.go`：
//!   `GetConfigs`(158)、`UpdateConfig`(181)、`DeleteConfig`(244)、`Validate`(269)、
//!   `validateRepoURL`(324)、`ExecuteSync`(416)、`CleanWorkspace`(464)、`ListHistory`(520)、
//!   `syncTask`(589)、`doSync`(696)、`mirrorNotesToWorkspace`(823)、
//!   `mirrorSettingsToWorkspace`(899)、`processSettingsBatch`(936)、`processNotesBatch`(993)、
//!   `processFilesBatch`(1039)；
//! - 仓储 `internal/dao/git_sync_repository.go`（`Save` 228、`List` 266、`GetByID` 204、
//!   `CreateHistory` 93、`ListHistory` 110、`DeleteHistory` 311、`DeleteOldHistory` 323）；
//! - DTO `internal/dto/git_sync_dto.go:7-88`；模型 `internal/model/git_sync_config.gen.go:16`、
//!   `internal/model/git_sync_history.gen.go:16`；状态枚举 `internal/domain/domain_git_sync.go:8-14`；
//!   错误码 `pkg/code/common.go:129-131`（510/511/512）。
//!
//! 语义要点（照抄 Go，不做「优化」）：
//! - 响应 `password` 恒为空串（`git_sync_service.go:131`）；凭据只从配置读，绝不回显/落日志。
//! - 时间字段按 `timex.Time.MarshalJSON`（`pkg/timex/time.go:25-36`）：零值 → `null`，
//!   否则 `YYYY-MM-DD HH:MM:SS`（`strftime` 输出同格式）。
//! - `UpdateConfig` 先过 vault 白名单（Go 中间件 `RequestParam` 能读 JSON body，见
//!   `pkg/app/form.go:107-137`），再校验仓库 URL（`validateRepoURL`，324）：禁 `file://`、
//!   禁 http/https 访问私网/回环（SSRF 防护）；`branch` 为空回落 `main`。
//! - `Execute` 只做归属校验后**后台**启动同步，立即返回
//!   `Sync started in background`（`git_sync_service.go:416-462`）。
//! - 同步本身：workspace 在 `data_dir/git_workspace/<uid>/<configId>`；首次 clone（空远程则
//!   `git init` + `remote add`）→ fetch/reset 到远程分支 → 把 DB 笔记 / 附件 / 命中的 setting
//!   镜像到 workspace → `git add -A` → 有变更才 commit（`Update from Sync Service`）→ push。
//! - 无变更不写历史、不改 `last_sync_time`，只恢复原状态（`git_sync_service.go:603-612`）。
//! - 历史保留：`retention_days==-1` 仅保留本次；`>0` 清理早于 N 天；`0` 不清理（653-670）。
//!
//! 与 Go 的已知偏差（均为实现层，行为语义对齐）：
//! - Go 用 `go-git` 库；本实现用系统 `git` CLI（`std::process::Command`），避免引入
//!   git2/go-git 移植带来的行为差异。凭据通过 `credential.helper` + 环境变量注入，
//!   URL 与 argv 均不含明文凭据。
//! - push 显式指定 `HEAD:refs/heads/<branch>`，修正 Go 在「空远程 + 默认分支不一致」时
//!   可能推错分支的问题；commit 作者可用 `FNS_GIT_AUTHOR_NAME/EMAIL` 覆盖（默认与 Go 同）。
//! - 镜像路径做 `..` / 绝对路径拒绝（Go 的 `filepath.Join` 不防穿越）；属安全加固。
//! - `last_sync_time` 为本地墙钟（`YYYY-MM-DD HH:MM:SS`），换算为毫秒时按本地时区解释；
//!   Go 经 sqlite 驱动回读时的时区解释依赖驱动实现，二者在跨时区回读上可能有偏差，但
//!   首次全量同步（ts=0）与同机部署下一致。
//! - 未实现 Go 的 `running` map 取消/去重、enabled 缓存与 `NotifyUpdated` 自动延迟同步——
//!   这些属于 WS 写入钩子链路，不在本端点集合内。
//!
//! 注意：Go 的路由表**没有** `GET /api/git-sync/config`（只有 `GET /configs` 与
//! `POST/DELETE /config`），本实现严格按路由表，不注册该端点。

use std::collections::HashMap;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::Json;
use chrono::{Local, NaiveDateTime, TimeZone, Utc};
use serde_json::{json, Map, Value};
use sqlx::{Row, SqlitePool};

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::config::Config;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webgui::require_webgui;

/// 镜像分页批大小（`git_sync_service.go` 常量 100）。
const SYNC_BATCH: i64 = 100;
/// 提交信息（`git_sync_service.go:801`）。
const COMMIT_MSG: &str = "Update from Sync Service";
/// 凭据注入：仅引用环境变量名，凭据本身不出现在 argv。
const CRED_HELPER: &str =
    "!f() { echo username=$FNS_GIT_USERNAME; echo password=$FNS_GIT_PASSWORD; }; f";

const DEFAULT_PAGE_SIZE: i64 = 10;
const MAX_PAGE_SIZE: i64 = 100;

// ---------------------------------------------------------------------------
// 行模型
// ---------------------------------------------------------------------------

/// `git_sync_config` 一行（时间列已格式化为 `YYYY-MM-DD HH:MM:SS`）。
#[derive(Clone)]
struct ConfigRow {
    id: i64,
    uid: i64,
    vault_id: i64,
    repo_url: String,
    username: String,
    password: String,
    branch: String,
    is_enabled: bool,
    delay: i64,
    retention_days: i64,
    last_sync_time: Option<String>,
    last_status: i64,
    last_message: String,
    include_config: bool,
    config_sync_rules: String,
    created_at: Option<String>,
    updated_at: Option<String>,
}

const CONFIG_SELECT: &str = "SELECT id, uid, vault_id, repo_url, username, password, branch, is_enabled, \
     delay, retention_days, strftime('%Y-%m-%d %H:%M:%S', last_sync_time) AS last_sync_fmt, \
     last_status, last_message, include_config, config_sync_rules, \
     strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt, \
     strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt FROM git_sync_config";

const HISTORY_SELECT: &str = "SELECT id, config_id, strftime('%Y-%m-%d %H:%M:%S', start_time) AS start_fmt, \
     strftime('%Y-%m-%d %H:%M:%S', end_time) AS end_fmt, status, message, \
     strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt FROM git_sync_history";

fn row_to_config(r: &sqlx::sqlite::SqliteRow) -> ConfigRow {
    ConfigRow {
        id: r.try_get("id").unwrap_or(0),
        uid: r.try_get("uid").unwrap_or(0),
        vault_id: r.try_get("vault_id").unwrap_or(0),
        repo_url: r.try_get("repo_url").unwrap_or_default(),
        username: r.try_get("username").unwrap_or_default(),
        password: r.try_get("password").unwrap_or_default(),
        branch: r.try_get("branch").unwrap_or_default(),
        is_enabled: r.try_get::<i64, _>("is_enabled").unwrap_or(0) == 1,
        delay: r.try_get("delay").unwrap_or(0),
        retention_days: r.try_get("retention_days").unwrap_or(0),
        last_sync_time: r.try_get("last_sync_fmt").ok().flatten(),
        last_status: r.try_get("last_status").unwrap_or(0),
        last_message: r.try_get("last_message").unwrap_or_default(),
        include_config: r.try_get::<i64, _>("include_config").unwrap_or(0) == 1,
        config_sync_rules: r.try_get("config_sync_rules").unwrap_or_default(),
        created_at: r.try_get("created_fmt").ok().flatten(),
        updated_at: r.try_get("updated_fmt").ok().flatten(),
    }
}

/// `config_sync_rules`（JSON 文本）→ DTO 值。Go `json.Marshal(nil)` = `null`。
fn rules_to_value(raw: &str) -> Value {
    let t = raw.trim();
    if t.is_empty() || t == "null" {
        return Value::Null;
    }
    match serde_json::from_str::<Value>(t) {
        Ok(Value::Array(a)) => Value::Array(
            a.into_iter()
                .filter_map(|v| v.as_str().map(|s| Value::String(s.to_string())))
                .collect(),
        ),
        _ => Value::Null,
    }
}

fn rules_list(raw: &str) -> Vec<String> {
    match rules_to_value(raw) {
        Value::Array(a) => a
            .into_iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

impl ConfigRow {
    /// `dto.GitSyncConfigDTO`（`internal/dto/git_sync_dto.go:50-68`）JSON 形状。
    fn to_value(&self, vault: &str) -> Value {
        json!({
            "id": self.id,
            "uid": self.uid,
            "vault": vault,
            "repoUrl": self.repo_url,
            "username": self.username,
            // 对齐 Go：密码永不回显（`git_sync_service.go:131`）。
            "password": "",
            "branch": self.branch,
            "isEnabled": self.is_enabled,
            "delay": self.delay,
            "retentionDays": self.retention_days,
            "lastSyncTime": self.last_sync_time,
            "lastStatus": self.last_status,
            "lastMessage": self.last_message,
            "includeConfig": self.include_config,
            "configSyncRules": rules_to_value(&self.config_sync_rules),
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        })
    }
}

// ---------------------------------------------------------------------------
// 请求体解析（对齐 gin `ShouldBind`：JSON 主路，form/query 兼容，键大小写不敏感）
// ---------------------------------------------------------------------------

struct Req<'a> {
    body: Map<String, Value>,
    query: &'a HashMap<String, String>,
}

impl<'a> Req<'a> {
    fn parse(query: &'a HashMap<String, String>, body_bytes: &[u8]) -> Self {
        let body = if body_bytes.is_empty() {
            Map::new()
        } else if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body_bytes) {
            m
        } else {
            parse_form(body_bytes)
        };
        Self { body, query }
    }

    fn value(&self, key: &str) -> Option<&Value> {
        if let Some(v) = self.body.get(key) {
            return Some(v);
        }
        self.body
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    fn string(&self, key: &str) -> String {
        match self.value(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Null) | None => self
                .query
                .get(key)
                .cloned()
                .unwrap_or_default(),
            Some(v) => v.to_string(),
        }
    }

    fn i64(&self, key: &str) -> i64 {
        match self.value(key) {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
            Some(Value::Bool(b)) => i64::from(*b),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
            _ => self
                .query
                .get(key)
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0),
        }
    }

    fn bool(&self, key: &str) -> bool {
        match self.value(key) {
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            Some(Value::String(s)) => {
                matches!(s.trim(), "1" | "t" | "T" | "true" | "TRUE" | "True")
            }
            _ => false,
        }
    }

    /// 保持 `configSyncRules` 的 `[]` / 缺省（`null`）差异，对齐 Go nil slice 语义。
    fn rules_json(&self) -> String {
        match self.value("configSyncRules") {
            Some(Value::Array(a)) => serde_json::to_string(
                &a.iter()
                    .filter_map(|v| v.as_str().map(|s| Value::String(s.to_string())))
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "null".to_string()),
            _ => "null".to_string(),
        }
    }
}

fn parse_form(bytes: &[u8]) -> Map<String, Value> {
    let mut map = Map::new();
    for pair in String::from_utf8_lossy(bytes).split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut it = pair.splitn(2, '=');
        let k = it.next().unwrap_or("");
        let v = it.next().unwrap_or("");
        if k.is_empty() {
            continue;
        }
        map.insert(k.to_string(), Value::String(percent_decode(v)));
    }
    map
}

fn percent_decode(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

// ---------------------------------------------------------------------------
// 通用辅助
// ---------------------------------------------------------------------------

fn now_str() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn db_err(trace: &str, e: impl std::fmt::Display) -> FnsError {
    FnsError::app_with_details(ERR_DB_QUERY, trace, vec![e.to_string()])
}

fn app512(trace: &str, reason: &str) -> FnsError {
    FnsError::app_with_details(ERR_GIT_SYNC_VALIDATE_FAILED, trace, vec![reason.to_string()])
}

fn app_err(code: i32, trace: &str) -> FnsError {
    FnsError::app(code, trace)
}

async fn git_pool(state: &AppState, uid: i64, trace: &str) -> Result<SqlitePool, FnsError> {
    state
        .db
        .git_sync(uid)
        .await
        .map_err(|e| db_err(trace, e))
}

fn workspace_path(cfg: &Config, uid: i64, config_id: i64) -> PathBuf {
    cfg.data_dir
        .join("git_workspace")
        .join(uid.to_string())
        .join(config_id.to_string())
}

fn user_workspace_path(cfg: &Config, uid: i64) -> PathBuf {
    cfg.data_dir.join("git_workspace").join(uid.to_string())
}

async fn vault_name(state: &AppState, uid: i64, vault_id: i64) -> String {
    if vault_id <= 0 {
        return String::new();
    }
    let Ok(pool) = state.db.vault(uid).await else {
        return String::new();
    };
    sqlx::query("SELECT vault FROM vault WHERE id = ? AND is_deleted = 0")
        .bind(vault_id)
        .fetch_optional(&pool)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<String, _>("vault").ok())
        .unwrap_or_default()
}

async fn vault_id_by_name(
    state: &AppState,
    uid: i64,
    name: &str,
    trace: &str,
) -> Result<i64, FnsError> {
    let pool = state.db.vault(uid).await.map_err(|e| db_err(trace, e))?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(name)
        .fetch_optional(&pool)
        .await
        .map_err(|e| db_err(trace, e))?;
    match row {
        Some(r) => Ok(r.try_get("id").unwrap_or(0)),
        None => Err(app_err(ERR_VAULT_NOT_FOUND, trace)),
    }
}

async fn fetch_config(
    pool: &SqlitePool,
    uid: i64,
    id: i64,
) -> Result<Option<ConfigRow>, String> {
    let sql = format!("{CONFIG_SELECT} WHERE id = ? AND uid = ?");
    let row = sqlx::query(&sql)
        .bind(id)
        .bind(uid)
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.as_ref().map(row_to_config))
}

// ---------------------------------------------------------------------------
// 仓库 URL 校验（`git_sync_service.go:324-414`）
// ---------------------------------------------------------------------------

fn validate_repo_url(raw: &str, trace: &str) -> Result<(), FnsError> {
    if raw.is_empty() {
        return Err(app512(trace, "repository URL is empty"));
    }
    // scp-like SSH（git@host:org/repo.git）。
    if raw.contains('@') && raw.contains(':') && !raw.contains("://") {
        return Ok(());
    }
    let Some(pos) = raw.find("://") else {
        return Err(app512(
            trace,
            "repository URL must specify protocol (e.g., https/ssh)",
        ));
    };
    let scheme = raw[..pos].to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ssh" | "git") {
        return Err(app512(trace, &format!("unsupported git protocol: {scheme}")));
    }
    if scheme == "http" || scheme == "https" {
        let authority = raw[pos + 3..]
            .split(|c| c == '/' || c == '?' || c == '#')
            .next()
            .unwrap_or("");
        let hostport = authority.rsplit('@').next().unwrap_or(authority);
        let host = if let Some(inner) = hostport.strip_prefix('[') {
            inner.split(']').next().unwrap_or("")
        } else {
            hostport.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err(app512(trace, "invalid hostname in repository URL"));
        }
        if is_private_or_local_host(host) {
            return Err(app512(
                trace,
                "private network access not allowed for repository URL",
            ));
        }
    }
    Ok(())
}

fn is_private_or_local_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_private_ip(ip);
    }
    if let Ok(iter) = (host, 0u16).to_socket_addrs() {
        for addr in iter {
            if is_private_ip(addr.ip()) {
                return true;
            }
        }
    }
    false
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_private() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

// ---------------------------------------------------------------------------
// 处理器
// ---------------------------------------------------------------------------

/// `GET /api/git-sync/configs`（`handler_git_sync.go:37`）。
pub async fn list_configs(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let pool = git_pool(&state, auth.uid, &trace_id).await?;
    let rows = sqlx::query(&format!("{CONFIG_SELECT} WHERE uid = ? ORDER BY id DESC"))
        .bind(auth.uid)
        .fetch_all(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    let mut list: Vec<Value> = Vec::new();
    for r in rows.iter() {
        let cfg = row_to_config(r);
        let vault = vault_name(&state, auth.uid, cfg.vault_id).await;
        list.push(cfg.to_value(&vault));
    }
    // Go `var res []*DTO` 为空时是 nil slice → JSON null。
    let data = if list.is_empty() {
        Value::Null
    } else {
        Value::Array(list)
    };
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `POST /api/git-sync/config`（`handler_git_sync.go:67` → `UpdateConfig` 181）。
pub async fn update_config(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let empty = HashMap::new();
    let req = Req::parse(&empty, &body);

    // Go 中间件先做 vault 白名单（`user_auth_token.go:146-151` + `form.go:107-137`
    // 能读 JSON body），越界 315，**先于**参数校验。
    let vault = req.string("vault");
    if !vault.is_empty() {
        enforce_vault_access(&auth, &vault)?;
    }

    let repo_url = req.string("repoUrl");
    if repo_url.is_empty() {
        return Err(validation_error(&["repoUrl"], zh_fields));
    }
    validate_repo_url(&repo_url, &trace_id)?;

    let pool = git_pool(&state, auth.uid, &trace_id).await?;
    let id = req.i64("id");
    let mut cfg = if id > 0 {
        fetch_config(&pool, auth.uid, id)
            .await
            .map_err(|e| db_err(&trace_id, e))?
            .ok_or_else(|| app_err(ERR_GIT_SYNC_NOT_FOUND, &trace_id))?
    } else {
        ConfigRow {
            id: 0,
            uid: auth.uid,
            vault_id: 0,
            repo_url: String::new(),
            username: String::new(),
            password: String::new(),
            branch: String::new(),
            is_enabled: false,
            delay: 0,
            retention_days: 0,
            last_sync_time: None,
            last_status: 0,
            last_message: String::new(),
            include_config: false,
            config_sync_rules: "null".to_string(),
            created_at: None,
            updated_at: None,
        }
    };

    if !vault.is_empty() {
        cfg.vault_id = vault_id_by_name(&state, auth.uid, &vault, &trace_id).await?;
    }

    cfg.repo_url = repo_url;
    cfg.username = req.string("username");
    cfg.password = req.string("password");
    let branch = req.string("branch");
    cfg.branch = if branch.is_empty() {
        "main".to_string()
    } else {
        branch
    };
    cfg.is_enabled = req.bool("isEnabled");
    cfg.delay = req.i64("delay");
    cfg.retention_days = req.i64("retentionDays");
    cfg.include_config = req.bool("includeConfig");
    cfg.config_sync_rules = req.rules_json();

    let now = now_str();
    let saved_id = if cfg.id > 0 {
        sqlx::query(
            "UPDATE git_sync_config SET vault_id = ?, repo_url = ?, username = ?, password = ?, \
             branch = ?, is_enabled = ?, delay = ?, retention_days = ?, include_config = ?, \
             config_sync_rules = ?, updated_at = ? WHERE id = ? AND uid = ?",
        )
        .bind(cfg.vault_id)
        .bind(&cfg.repo_url)
        .bind(&cfg.username)
        .bind(&cfg.password)
        .bind(&cfg.branch)
        .bind(i64::from(cfg.is_enabled))
        .bind(cfg.delay)
        .bind(cfg.retention_days)
        .bind(i64::from(cfg.include_config))
        .bind(&cfg.config_sync_rules)
        .bind(&now)
        .bind(cfg.id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
        cfg.id
    } else {
        let res = sqlx::query(
            "INSERT INTO git_sync_config (uid, vault_id, repo_url, username, password, branch, \
             is_enabled, delay, retention_days, last_sync_time, last_status, last_message, \
             include_config, config_sync_rules, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, '', ?, ?, ?, ?)",
        )
        .bind(auth.uid)
        .bind(cfg.vault_id)
        .bind(&cfg.repo_url)
        .bind(&cfg.username)
        .bind(&cfg.password)
        .bind(&cfg.branch)
        .bind(i64::from(cfg.is_enabled))
        .bind(cfg.delay)
        .bind(cfg.retention_days)
        .bind(i64::from(cfg.include_config))
        .bind(&cfg.config_sync_rules)
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
        res.last_insert_rowid()
    };

    let saved = fetch_config(&pool, auth.uid, saved_id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| db_err(&trace_id, "config disappeared after save"))?;
    let vault_out = vault_name(&state, auth.uid, saved.vault_id).await;
    Ok(Json(res_body(
        SUCCESS_UPDATE,
        Some(saved.to_value(&vault_out)),
        None,
    )))
}

/// `DELETE /api/git-sync/config`（`handler_git_sync.go:102` → `DeleteConfig` 244）。
pub async fn delete_config(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let empty = HashMap::new();
    let req = Req::parse(&empty, &body);
    let id = req.i64("id");
    if id == 0 {
        return Err(validation_error(&["id"], zh_fields));
    }
    let pool = git_pool(&state, auth.uid, &trace_id).await?;
    fetch_config(&pool, auth.uid, id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_GIT_SYNC_NOT_FOUND, &trace_id))?;
    sqlx::query("DELETE FROM git_sync_config WHERE id = ? AND uid = ?")
        .bind(id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    Ok(Json(res_body(SUCCESS, None, None)))
}

/// `POST /api/git-sync/validate`（`handler_git_sync.go:138` → `Validate` 269）。
pub async fn validate(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    // Go 的 validate 虽不校验 uid，但仍在 webguiGroup 内（`router_api.go:228-235`）。
    require_webgui(&state, &auth).await?;
    let empty = HashMap::new();
    let req = Req::parse(&empty, &body);
    let repo_url = req.string("repoUrl");
    if repo_url.is_empty() {
        return Err(validation_error(&["repoUrl"], zh_fields));
    }
    validate_repo_url(&repo_url, &trace_id)?;
    let branch = {
        let b = req.string("branch");
        if b.is_empty() {
            "main".to_string()
        } else {
            b
        }
    };
    let user = req.string("username");
    let pass = req.string("password");

    let out = run_git(None, &user, &pass, s(&["ls-remote", &repo_url]))
        .await
        .map_err(|e| app512(&trace_id, &e))?;
    if !out.status.success() {
        return Err(app512(&trace_id, &stderr(&out)));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if stdout.trim().is_empty() {
        // 空远程：Go 视为验证成功（`transport.ErrEmptyRemoteRepository`）。
        return Ok(Json(res_body(
            SUCCESS,
            None,
            Some("Validation successful".to_string()),
        )));
    }
    let want = format!("refs/heads/{branch}");
    let found = stdout.lines().any(|line| {
        line.split_whitespace()
            .nth(1)
            .map(|r| r == "HEAD" || r == want)
            .unwrap_or(false)
    });
    if !found {
        return Err(app512(&trace_id, "Branch not found in remote"));
    }
    Ok(Json(res_body(
        SUCCESS,
        None,
        Some("Validation successful".to_string()),
    )))
}

/// `POST /api/git-sync/config/execute`（`handler_git_sync.go:168` → `ExecuteSync` 416）。
pub async fn execute(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let empty = HashMap::new();
    let req = Req::parse(&empty, &body);
    let id = req.i64("id");
    if id == 0 {
        return Err(validation_error(&["id"], zh_fields));
    }
    let pool = git_pool(&state, auth.uid, &trace_id).await?;
    let cfg = fetch_config(&pool, auth.uid, id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_GIT_SYNC_NOT_FOUND, &trace_id))?;

    // 与 Go 一致：交给后台任务，HTTP 立即返回。
    let st = state.clone();
    tokio::spawn(async move {
        run_sync(st, cfg).await;
    });

    Ok(Json(res_body(
        SUCCESS,
        None,
        Some("Sync started in background".to_string()),
    )))
}

/// `DELETE /api/git-sync/config/clean`（`handler_git_sync.go:204` → `CleanWorkspace` 464）。
pub async fn clean_workspace(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let empty = HashMap::new();
    let req = Req::parse(&empty, &body);
    let config_id = req.i64("configId");
    let pool = git_pool(&state, auth.uid, &trace_id).await?;
    let now = now_str();

    if config_id > 0 {
        fetch_config(&pool, auth.uid, config_id)
            .await
            .map_err(|e| db_err(&trace_id, e))?
            .ok_or_else(|| app_err(ERR_GIT_SYNC_NOT_FOUND, &trace_id))?;
        sqlx::query(
            "UPDATE git_sync_config SET last_sync_time = NULL, last_status = 0, last_message = '', \
             updated_at = ? WHERE id = ? AND uid = ?",
        )
        .bind(&now)
        .bind(config_id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
        sqlx::query("DELETE FROM git_sync_history WHERE uid = ? AND config_id = ?")
            .bind(auth.uid)
            .bind(config_id)
            .execute(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let _ = std::fs::remove_dir_all(workspace_path(&*state.cfg(), auth.uid, config_id));
    } else {
        let rows = sqlx::query(&format!("{CONFIG_SELECT} WHERE uid = ?"))
            .bind(auth.uid)
            .fetch_all(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        for r in rows.iter() {
            let cfg = row_to_config(r);
            let _ = sqlx::query(
                "UPDATE git_sync_config SET last_sync_time = NULL, last_status = 0, \
                 last_message = '', updated_at = ? WHERE id = ? AND uid = ?",
            )
            .bind(&now)
            .bind(cfg.id)
            .bind(auth.uid)
            .execute(&pool)
            .await;
        }
        sqlx::query("DELETE FROM git_sync_history WHERE uid = ?")
            .bind(auth.uid)
            .execute(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let _ = std::fs::remove_dir_all(user_workspace_path(&*state.cfg(), auth.uid));
    }

    Ok(Json(res_body(
        SUCCESS,
        None,
        Some("Workspace cleaned".to_string()),
    )))
}

/// `GET /api/git-sync/histories`（`handler_git_sync.go:238` → `ListHistory` 520）。
pub async fn list_histories(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let req = Req::parse(&q, &[]);
    let config_id = req.i64("configId");
    let page = {
        let p = req.i64("page");
        if p <= 0 {
            1
        } else {
            p
        }
    };
    let page_size = match req.i64("pageSize") {
        s if s <= 0 => DEFAULT_PAGE_SIZE,
        s if s > MAX_PAGE_SIZE => MAX_PAGE_SIZE,
        s => s,
    };
    let offset = (page - 1) * page_size;

    let pool = git_pool(&state, auth.uid, &trace_id).await?;
    let mut where_sql = if config_id > 0 {
        "WHERE uid = ? AND config_id = ?".to_string()
    } else {
        "WHERE uid = ?".to_string()
    };
    let count_sql = format!("SELECT COUNT(*) AS n FROM git_sync_history {where_sql}");

    let count_row = if config_id > 0 {
        sqlx::query(&count_sql)
            .bind(auth.uid)
            .bind(config_id)
            .fetch_one(&pool)
            .await
    } else {
        sqlx::query(&count_sql).bind(auth.uid).fetch_one(&pool).await
    }
    .map_err(|e| db_err(&trace_id, e))?;
    let total: i64 = count_row.try_get("n").unwrap_or(0);

    where_sql.push_str(" ORDER BY id DESC LIMIT ? OFFSET ?");
    let sql = format!("{HISTORY_SELECT} {where_sql}");
    let rows = if config_id > 0 {
        sqlx::query(&sql)
            .bind(auth.uid)
            .bind(config_id)
            .bind(page_size)
            .bind(offset)
            .fetch_all(&pool)
            .await
    } else {
        sqlx::query(&sql)
            .bind(auth.uid)
            .bind(page_size)
            .bind(offset)
            .fetch_all(&pool)
            .await
    }
    .map_err(|e| db_err(&trace_id, e))?;

    let mut list: Vec<Value> = Vec::new();
    for r in rows.iter() {
        list.push(json!({
            "id": r.try_get::<i64, _>("id").unwrap_or(0),
            "configId": r.try_get::<i64, _>("config_id").unwrap_or(0),
            "startTime": r.try_get::<Option<String>, _>("start_fmt").ok().flatten(),
            "endTime": r.try_get::<Option<String>, _>("end_fmt").ok().flatten(),
            "status": r.try_get::<i64, _>("status").unwrap_or(0),
            "message": r.try_get::<String, _>("message").unwrap_or_default(),
            "createdAt": r.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
        }));
    }
    let data = json!({
        "list": if list.is_empty() { Value::Null } else { Value::Array(list) },
        "pager": {"page": page, "pageSize": page_size, "totalRows": total},
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// 后台同步（`syncTask` 589 / `doSync` 696）
// ---------------------------------------------------------------------------

async fn run_sync(state: Arc<AppState>, cfg: ConfigRow) {
    let start = now_str();
    let prev_status = cfg.last_status;
    let Ok(pool) = state.db.git_sync(cfg.uid).await else {
        return;
    };

    // 运行中状态（`syncTask` 597-599）。
    let _ = sqlx::query(
        "UPDATE git_sync_config SET last_status = 1, updated_at = ? WHERE id = ? AND uid = ?",
    )
    .bind(&start)
    .bind(cfg.id)
    .bind(cfg.uid)
    .execute(&pool)
    .await;

    match do_sync(&state, &cfg).await {
        Ok(false) => {
            // 无变更：恢复原状态，不写历史、不改 last_sync_time（603-612）。
            let now = now_str();
            let _ = sqlx::query(
                "UPDATE git_sync_config SET last_status = ?, updated_at = ? WHERE id = ? AND uid = ?",
            )
            .bind(prev_status)
            .bind(&now)
            .bind(cfg.id)
            .bind(cfg.uid)
            .execute(&pool)
            .await;
        }
        Ok(true) => {
            let end = now_str();
            let msg = format!("Sync completed at {end}");
            let _ = sqlx::query(
                "UPDATE git_sync_config SET last_status = 2, last_message = ?, last_sync_time = ?, \
                 updated_at = ? WHERE id = ? AND uid = ?",
            )
            .bind(&msg)
            .bind(&end)
            .bind(&end)
            .bind(cfg.id)
            .bind(cfg.uid)
            .execute(&pool)
            .await;
            create_history(&pool, &cfg, &start, &end, 2, &msg).await;
            cleanup_history(&pool, &cfg, &start).await;
        }
        Err(e) => {
            let end = now_str();
            let _ = sqlx::query(
                "UPDATE git_sync_config SET last_status = 3, last_message = ?, updated_at = ? \
                 WHERE id = ? AND uid = ?",
            )
            .bind(&e)
            .bind(&end)
            .bind(cfg.id)
            .bind(cfg.uid)
            .execute(&pool)
            .await;
            create_history(&pool, &cfg, &start, &end, 3, &e).await;
            cleanup_history(&pool, &cfg, &start).await;
        }
    }
}

async fn create_history(
    pool: &SqlitePool,
    cfg: &ConfigRow,
    start: &str,
    end: &str,
    status: i64,
    message: &str,
) {
    let _ = sqlx::query(
        "INSERT INTO git_sync_history (uid, config_id, start_time, end_time, status, message, \
         created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(cfg.uid)
    .bind(cfg.id)
    .bind(start)
    .bind(end)
    .bind(status)
    .bind(message)
    .bind(end)
    .bind(end)
    .execute(pool)
    .await;
}

async fn cleanup_history(pool: &SqlitePool, cfg: &ConfigRow, start: &str) {
    if cfg.retention_days == 0 {
        return;
    }
    let cutoff = if cfg.retention_days == -1 {
        start.to_string()
    } else if cfg.retention_days > 0 {
        (Local::now() - chrono::Duration::days(cfg.retention_days))
            .format("%Y-%m-%d %H:%M:%S")
            .to_string()
    } else {
        return;
    };
    let _ = sqlx::query(
        "DELETE FROM git_sync_history WHERE uid = ? AND config_id = ? AND created_at < ?",
    )
    .bind(cfg.uid)
    .bind(cfg.id)
    .bind(&cutoff)
    .execute(pool)
    .await;
}

/// 返回 `Ok(true)` 表示已提交并推送，`Ok(false)` 表示无变更。
async fn do_sync(state: &AppState, cfg: &ConfigRow) -> Result<bool, String> {
    let ws = workspace_path(&*state.cfg(), cfg.uid, cfg.id);
    let ws_str = ws.to_string_lossy().to_string();

    // 1. 检查/初始化本地仓库（696-742）。
    if !ws.join(".git").is_dir() {
        let _ = std::fs::remove_dir_all(&ws);
        if let Some(parent) = ws.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir workspace: {e}"))?;
        }
        let out = run_git(
            None,
            &cfg.username,
            &cfg.password,
            s(&[
                "clone",
                "--branch",
                cfg.branch.as_str(),
                "--single-branch",
                "--no-tags",
                &cfg.repo_url,
                &ws_str,
            ]),
        )
        .await?;
        if !out.status.success() {
            // clone 失败可能是「空远程（无该分支）」——Go 对此走 init。
            let ls = run_git(
                None,
                &cfg.username,
                &cfg.password,
                s(&["ls-remote", &cfg.repo_url]),
            )
            .await?;
            let empty = ls.status.success() && String::from_utf8_lossy(&ls.stdout).trim().is_empty();
            if !empty {
                return Err(format!("git clone failed: {}", stderr(&out)));
            }
            let _ = std::fs::remove_dir_all(&ws);
            std::fs::create_dir_all(&ws).map_err(|e| format!("mkdir workspace: {e}"))?;
            let init = run_git(
                Some(ws.as_path()),
                &cfg.username,
                &cfg.password,
                s(&["init", "-b", cfg.branch.as_str()]),
            )
            .await?;
            if !init.status.success() {
                return Err(format!("git init failed: {}", stderr(&init)));
            }
            let remote = run_git(
                Some(ws.as_path()),
                &cfg.username,
                &cfg.password,
                s(&["remote", "add", "origin", &cfg.repo_url]),
            )
            .await?;
            if !remote.status.success() {
                return Err(format!("create remote failed: {}", stderr(&remote)));
            }
        }
    }

    // 2. 拉取最新（749-763）。用 fetch + reset --hard 等价 Go 的 Force pull。
    let fetched = run_git(
        Some(ws.as_path()),
        &cfg.username,
        &cfg.password,
        s(&["fetch", "--prune", "origin", cfg.branch.as_str()]),
    )
    .await?;
    if fetched.status.success() {
        let reset = run_git(
            Some(ws.as_path()),
            &cfg.username,
            &cfg.password,
            s(&["reset", "--hard", "FETCH_HEAD"]),
        )
        .await?;
        if !reset.status.success() {
            return Err(format!("git reset failed: {}", stderr(&reset)));
        }
    } else {
        // 远程为空 / 无该分支：Go 跳过 pull（758-760）。
        let ls = run_git(
            Some(ws.as_path()),
            &cfg.username,
            &cfg.password,
            s(&["ls-remote", "origin"]),
        )
        .await?;
        if !ls.status.success() || !String::from_utf8_lossy(&ls.stdout).trim().is_empty() {
            return Err(format!("git pull failed: {}", stderr(&fetched)));
        }
    }

    // 3. 镜像 DB 内容到 workspace（765-894）。
    let mut changed = mirror_notes(state, cfg, &ws)
        .await
        .map_err(|e| format!("mirror to workspace failed: {e}"))?;
    changed |= mirror_files(state, cfg, &ws)
        .await
        .map_err(|e| format!("mirror to workspace failed: {e}"))?;
    if cfg.include_config && !rules_list(&cfg.config_sync_rules).is_empty() {
        changed |= mirror_settings(state, cfg, &ws)
            .await
            .map_err(|e| format!("mirror settings to workspace failed: {e}"))?;
    }

    if !changed {
        return Ok(false);
    }

    // 4. 提交并推送（777-818）。
    let add = run_git(Some(ws.as_path()), &cfg.username, &cfg.password, s(&["add", "-A"])).await?;
    if !add.status.success() {
        return Err(format!("git add failed: {}", stderr(&add)));
    }
    let status = run_git(
        Some(ws.as_path()),
        &cfg.username,
        &cfg.password,
        s(&["status", "--porcelain"]),
    )
    .await?;
    if !status.status.success() {
        return Err(format!("git status failed: {}", stderr(&status)));
    }
    if String::from_utf8_lossy(&status.stdout).trim().is_empty() {
        return Ok(false);
    }

    let (name, email) = author();
    let commit = run_git(
        Some(ws.as_path()),
        &cfg.username,
        &cfg.password,
        s(&[
            "-c",
            &format!("user.name={name}"),
            "-c",
            &format!("user.email={email}"),
            "commit",
            "--no-gpg-sign",
            "-m",
            COMMIT_MSG,
        ]),
    )
    .await?;
    if !commit.status.success() {
        return Err(format!("git commit failed: {}", stderr(&commit)));
    }

    let refspec = format!("HEAD:refs/heads/{}", cfg.branch);
    let push = run_git(
        Some(ws.as_path()),
        &cfg.username,
        &cfg.password,
        s(&["push", "origin", &refspec]),
    )
    .await?;
    if !push.status.success() {
        return Err(format!("git push failed: {}", stderr(&push)));
    }

    Ok(true)
}

fn author() -> (String, String) {
    let name = std::env::var("FNS_GIT_AUTHOR_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "FNS Service".to_string());
    let email = std::env::var("FNS_GIT_AUTHOR_EMAIL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "fns@email.com".to_string());
    (name, email)
}

// ---------------------------------------------------------------------------
// 镜像（823-1117）
// ---------------------------------------------------------------------------

async fn mirror_notes(state: &AppState, cfg: &ConfigRow, ws: &Path) -> Result<bool, String> {
    // 对齐 Go `git_sync_service.go:825-830`：先确认 vault 存在（`is_deleted=0`）。
    let vault_pool = state.db.vault(cfg.uid).await.map_err(|e| e.to_string())?;
    let vault_exists = sqlx::query("SELECT id FROM vault WHERE id = ? AND is_deleted = 0")
        .bind(cfg.vault_id)
        .fetch_optional(&vault_pool)
        .await
        .map_err(|e| e.to_string())?;
    if vault_exists.is_none() {
        return Err("vault not found".to_string());
    }
    let pool = state.db.user(cfg.uid).await.map_err(|e| e.to_string())?;
    let ts = last_sync_millis(cfg);
    let mut changed = false;
    let mut offset = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT id, action, path, content, mtime FROM note \
             WHERE vault_id = ? AND updated_timestamp > ? \
             ORDER BY updated_timestamp DESC LIMIT ? OFFSET ?",
        )
        .bind(cfg.vault_id)
        .bind(ts)
        .bind(SYNC_BATCH)
        .bind(offset)
        .fetch_all(&pool)
        .await
        .map_err(|e| e.to_string())?;
        if rows.is_empty() {
            break;
        }
        let n = rows.len() as i64;
        for r in rows.iter() {
            let id: i64 = r.try_get("id").unwrap_or(0);
            let action: String = r.try_get("action").unwrap_or_default();
            let path: String = r.try_get("path").unwrap_or_default();
            let mut target = path.clone();
            if !has_ext(&target) {
                target.push_str(".md");
            }
            let full =
                safe_join(ws, &target).ok_or_else(|| format!("invalid note path: {path}"))?;
            if action == "delete" {
                if full.is_file() {
                    let _ = std::fs::remove_file(&full);
                    changed = true;
                }
                continue;
            }
            let content = match std::fs::read(state.cfg().note_content_path(cfg.uid, id)) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                Err(_) => {
                    let db_content: String = r.try_get("content").unwrap_or_default();
                    if db_content.is_empty() {
                        return Err(format!("note content file not found: id={id}"));
                    }
                    db_content
                }
            };
            let mtime: i64 = r.try_get("mtime").unwrap_or(0);
            if write_if_changed(&full, &content, mtime)? {
                changed = true;
            }
        }
        if n < SYNC_BATCH {
            break;
        }
        offset += SYNC_BATCH;
    }
    Ok(changed)
}

async fn mirror_files(state: &AppState, cfg: &ConfigRow, ws: &Path) -> Result<bool, String> {
    let pool = state.db.file(cfg.uid).await.map_err(|e| e.to_string())?;
    let ts = last_sync_millis(cfg);
    let mut changed = false;
    let mut offset = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT id, action, path, mtime FROM file \
             WHERE vault_id = ? AND updated_timestamp > ? \
             ORDER BY updated_timestamp DESC LIMIT ? OFFSET ?",
        )
        .bind(cfg.vault_id)
        .bind(ts)
        .bind(SYNC_BATCH)
        .bind(offset)
        .fetch_all(&pool)
        .await
        .map_err(|e| e.to_string())?;
        if rows.is_empty() {
            break;
        }
        let n = rows.len() as i64;
        for r in rows.iter() {
            let id: i64 = r.try_get("id").unwrap_or(0);
            let action: String = r.try_get("action").unwrap_or_default();
            let path: String = r.try_get("path").unwrap_or_default();
            let full = safe_join(ws, &path).ok_or_else(|| format!("invalid file path: {path}"))?;
            if action == "delete" {
                if full.is_file() {
                    let _ = std::fs::remove_file(&full);
                    changed = true;
                }
                continue;
            }
            let src = state.cfg().file_dat_path(cfg.uid, id);
            if !src.is_file() {
                // Go：附件物理文件缺失跳过（1057-1064）。
                continue;
            }
            if copy_if_different(&src, &full)? {
                changed = true;
                let mtime: i64 = r.try_get("mtime").unwrap_or(0);
                set_mtime(&full, mtime);
            }
        }
        if n < SYNC_BATCH {
            break;
        }
        offset += SYNC_BATCH;
    }
    Ok(changed)
}

async fn mirror_settings(state: &AppState, cfg: &ConfigRow, ws: &Path) -> Result<bool, String> {
    let pool = state.db.setting(cfg.uid).await.map_err(|e| e.to_string())?;
    let ts = last_sync_millis(cfg);
    let rules = rules_list(&cfg.config_sync_rules);
    let rows = sqlx::query(
        "SELECT id, action, path, content, mtime FROM setting \
         WHERE vault_id = ? AND updated_timestamp > ? ORDER BY updated_timestamp DESC",
    )
    .bind(cfg.vault_id)
    .bind(ts)
    .fetch_all(&pool)
    .await
    .map_err(|e| e.to_string())?;

    let mut changed = false;
    for r in rows.iter() {
        let path: String = r.try_get("path").unwrap_or_default();
        if !rule_matches(&path, &rules) {
            continue;
        }
        let id: i64 = r.try_get("id").unwrap_or(0);
        let action: String = r.try_get("action").unwrap_or_default();
        let full = safe_join(ws, &path).ok_or_else(|| format!("invalid setting path: {path}"))?;
        if action == "delete" {
            if full.is_file() {
                let _ = std::fs::remove_file(&full);
                changed = true;
            }
            continue;
        }
        let content = match std::fs::read(state.cfg().setting_content_path(cfg.uid, id)) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(_) => {
                let db_content: String = r.try_get("content").unwrap_or_default();
                if db_content.is_empty() {
                    return Err(format!("setting content file not found: id={id}"));
                }
                db_content
            }
        };
        let mtime: i64 = r.try_get("mtime").unwrap_or(0);
        if write_if_changed(&full, &content, mtime)? {
            changed = true;
        }
    }
    Ok(changed)
}

/// 规则匹配：文件精确相等，或目录前缀（`git_sync_service.go:947`）。
fn rule_matches(path: &str, rules: &[String]) -> bool {
    for rule in rules {
        if rule.is_empty() {
            continue;
        }
        if path == rule {
            return true;
        }
        if let Some(rest) = path.strip_prefix(rule.as_str()) {
            if !rest.is_empty() && (rule.ends_with('/') || rest.starts_with('/')) {
                return true;
            }
        }
    }
    false
}

/// Go `filepath.Ext(targetPath) == ""` 的等价判断（隐藏文件 `.gitignore` 视为有扩展）。
fn has_ext(p: &str) -> bool {
    let base = p.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(p);
    base.rfind('.').is_some()
}

/// 把相对路径安全拼到 workspace：拒绝绝对路径与 `..`（防目录穿越）。
fn safe_join(ws: &Path, rel: &str) -> Option<PathBuf> {
    let mut out = ws.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

fn write_if_changed(path: &Path, content: &str, mtime: i64) -> Result<bool, String> {
    if let Ok(old) = std::fs::read(path) {
        if old == content.as_bytes() {
            return Ok(false);
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    std::fs::write(path, content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    set_mtime(path, mtime);
    Ok(true)
}

/// Go `copyFileIfDifferent`：大小相同即视为相同（1081-1117）。
fn copy_if_different(src: &Path, dst: &Path) -> Result<bool, String> {
    let src_len = std::fs::metadata(src).map_err(|e| e.to_string())?.len();
    if let Ok(meta) = std::fs::metadata(dst) {
        if meta.len() == src_len {
            return Ok(false);
        }
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::copy(src, dst).map_err(|e| format!("copy {}: {e}", dst.display()))?;
    Ok(true)
}

fn set_mtime(path: &Path, mtime_ms: i64) {
    if mtime_ms <= 0 {
        return;
    }
    let t = UNIX_EPOCH + Duration::from_millis(mtime_ms as u64);
    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_times(std::fs::FileTimes::new().set_modified(t).set_accessed(t));
    }
}

fn last_sync_millis(cfg: &ConfigRow) -> i64 {
    let Some(s) = cfg.last_sync_time.as_deref() else {
        return 0;
    };
    parse_local_time(s)
        .map(|dt| dt.timestamp_millis())
        .unwrap_or(0)
}

fn parse_local_time(s: &str) -> Option<chrono::DateTime<Utc>> {
    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S%.f"] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            if let Some(dt) = Local.from_local_datetime(&ndt).single() {
                return Some(dt.with_timezone(&Utc));
            }
        }
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%:z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%:z",
    ] {
        if let Ok(dt) = chrono::DateTime::parse_from_str(s, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// git 子进程
// ---------------------------------------------------------------------------

fn s(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

fn stderr(out: &Output) -> String {
    let raw = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let msg = if raw.is_empty() {
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        raw
    };
    // 防止超长错误污染响应；只截前 800 字符。
    msg.chars().take(800).collect()
}

/// 运行 git。`cwd` 为 `None` 时不加 `-C`（用于 clone/init/ls-remote）。
///
/// 凭据通过环境变量 + credential helper 注入，URL 与 argv 均不含明文凭据。
async fn run_git(
    cwd: Option<&Path>,
    user: &str,
    pass: &str,
    args: Vec<String>,
) -> Result<Output, String> {
    let user = user.to_string();
    let pass = pass.to_string();
    let cwd = cwd.map(|p| p.to_path_buf());
    tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new("git");
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        if !user.is_empty() || !pass.is_empty() {
            cmd.env("FNS_GIT_USERNAME", &user)
                .env("FNS_GIT_PASSWORD", &pass)
                .arg("-c")
                .arg(format!("credential.helper={CRED_HELPER}"));
        }
        if let Some(dir) = cwd.as_ref() {
            cmd.arg("-C").arg(dir);
        }
        cmd.args(&args);
        cmd.output().map_err(|e| format!("git exec failed: {e}"))
    })
    .await
    .map_err(|e| format!("git spawn failed: {e}"))?
}
