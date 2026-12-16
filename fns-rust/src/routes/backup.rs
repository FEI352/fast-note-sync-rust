//! `/api/backup/*`：备份配置、历史与**真实执行**。
//!
//! ## Go 权威（每条结论都标了 file:line）
//!
//! - 路由 `internal/routers/router_api.go:219-225`，全部挂在 `webguiGroup`
//!   （`:178-179` `Use(middleware.RequireWebGUI())`）：
//!   `GET /backup/configs`(:221)、`POST /backup/config`(:222)、
//!   `DELETE /backup/config`(:223)、`GET /backup/historys`(:224)、
//!   `POST /backup/execute`(:225)。**共 5 个路由，不是 4 个**；任务书表的
//!   `GET /api/backup/config` 在 Go 里不存在。
//! - 处理器 `internal/routers/api_router/handler_backup.go`：
//!   `GetConfigs`(37-54)、`UpdateConfig`(68-91)、`DeleteConfig`(104-127)、
//!   `ListHistory`(140-172)、`Execute`(185-208)。
//! - 服务 `internal/service/backup_service.go`：
//!   `GetConfigs`(132)、`UpdateConfig`(251)、`DeleteConfig`(327)、
//!   `ListHistory`(342)、`ExecuteUserBackup`(412-443)、
//!   `handleBackupSync`(530-639)、`runArchive`(660-726)、`uploadArchive`(918-960)、
//!   `finishTask`(777-857)、`exportArchiveFiles`(861-911)、
//!   `forEachResource`(1090-1153)、`getStorageClient`(1157-1173)、
//!   `updateHistory`(1175-1185)、`recordNoUpdateHistory`(1187-1209)。
//! - DTO/模型 `internal/dto/backup.go:7-76`、`internal/model/backup_config.gen.go:13-37`、
//!   `internal/model/backup_history.gen.go:13-32`；状态常量
//!   `internal/domain/domain_backup.go:8-15`。
//! - 仓储 `internal/dao/backup_repository.go`：库键 `user_backup_`(25-27)、
//!   同库 AutoMigrate 两表(43-48)、`SaveConfig`(190)、`ListHistory`(282)、
//!   `CreateHistory`(265)。
//! - 存储：`pkg/storage/storage.go:20-34`（`localfs/oss/s3/r2/minio/webdav`）、
//!   `pkg/storage/local_fs/operation.go:64-101`（localfs 落盘路径）、
//!   `internal/service/backup_service.go:1157-1173`（`getStorageClient` 用
//!   `config.StorageConfig.LocalFS.SavePath` 作 `SavePath`）。
//! - 打包 `pkg/util/archive.go:19-80`（`ZipWithPassword`，deflate，相对路径）。
//!
//! ## execute 到底做什么
//!
//! Go `Execute`(:200) → `ExecuteUserBackup`(:412) → `handleBackupSync`(:530)，
//! **同步执行，不返回任务 id**，响应是 `code.Success.WithDetails("Backup task completed,
//! check history for details")`(:207)。只有**定时**任务走 goroutine
//! (`ExecuteTaskBackups`:479)，手动 execute 是同步的。
//!
//! 备份目标：**单个 vault**（`config.VaultID`），`exportArchiveFiles`:862-863
//! 在 `vaultID <= 0` 时直接报 `ErrorBackupVaultRequired`(497)；
//! `forEachResource`:1090-1153 遍历该 vault 下所有 **note（正文写 `<path>.md`）**
//! 与 **file 附件**（按 `save_path` 拷文件），不含 DB 文件本身。
//! 结果打成 **ZIP**（`runArchive`:663 命名
//! `backup_<type>_<uid>_<vaultName>_<yyyyMMdd_HHmmss>.zip`，`ZipWithPassword`:693），
//! 再对每个 `storageIds` 里的存储 `SendFile`(952) 上传；`localfs` 落盘路径 =
//! `SavePath / customPath / zipName`（`pkg/storage/local_fs/operation.go:64-78`）。
//! 每个存储**各写一条 `backup_history`**（`uploadArchive`:919-959，先 Running 后
//! 成功/失败），`configs` 的 `last_status`/`last_run_time` 由 `finishTask`:777-804 更新。
//!
//! ## 本实现范围（诚实说明）
//!
//! - 5 个路由**全部**实现；`storage` 表复用 `src/routes/storage.rs` 所用的
//!   `db_user_storage_<uid>.sqlite3`（通过 `state.db.storage(uid)` 读取），没有另建一套。
//! - `execute` **真做备份**：导出 note/file → 打 ZIP（deflate）→ 落盘 → 写
//!   `backup_history` → 更新 config 状态。`full` / `incremental` 走归档；
//!   `sync` 类型也实现为「按 `SendContent`/`SendFile` 逐文件镜像到 localfs 目录」
//!   （对齐 `runSync`:732-773 与 `syncFiles`:965-1084 的主要语义，详见 `run_sync` 注释）。
//! - **只做 `localfs` 存储后端**：`oss/s3/r2/minio/webdav` 需要各自的 SDK 客户端
//!   （Go 侧 `pkg/storage/{aliyun_oss,aws_s3,cloudflare_r2,minio,webdav}`），
//!   本切片没有网络凭据也无从验证，遇到时给该存储写一条 `status=3 Failed` 的
//!   history 并以 494 返回，**绝不假装成功**（与 `src/routes/storage.rs::validate`
//!   只做 localfs 的策略一致）。
//! - 不实现**定时调度**（`ExecuteTaskBackups`:447 / `task_backup.go` 的 1min 轮询）、
//!   `NotifyUpdated` 防抖(:1217)、并发任务取消(:536-570)、cron 表达式解析(:493)、
//!   按 `retention_days` 清理历史与远端文件(:806-854)、ZIP 密码加密
//!   (`ZipWithPassword`/`yeka/zip` StandardEncryption，`pkg/util/archive.go:70-77`)。
//!   详见文件末尾的「已知偏差」。
//!
//! ## 错误码
//!
//! 成功码 1/3 见 `pkg/code/common.go:13-16`；错误码 493-500 见 `:115-124`
//! （文案已在 `src/i18n.rs:251-258`）。service 层错误走
//! `apperrors.ErrorResponse`(`pkg/errors/errors.go:105-144`) → **App 形状**；
//! 参数校验 305 与鉴权 307/314 走 `Res` 形状。

use std::collections::HashMap;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::AuthUser;
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webgui::require_webgui;

// ---- Go `internal/domain/domain_backup.go:8-15` 的状态常量 ----
const STATUS_IDLE: i64 = 0;
const STATUS_RUNNING: i64 = 1;
const STATUS_SUCCESS: i64 = 2;
const STATUS_FAILED: i64 = 3;
const STATUS_NO_UPDATE: i64 = 5;

// ---- Go `pkg/code/common.go:115-124`（文案在 src/i18n.rs:251-258）----
const ERR_BACKUP_CONFIG_NOT_FOUND: i32 = 493;
const ERR_BACKUP_TASK_FAILED: i32 = 494;
const ERR_BACKUP_TYPE_UNKNOWN: i32 = 495;
const ERR_BACKUP_EXECUTE_ID_REQ: i32 = 496;
const ERR_BACKUP_VAULT_REQUIRED: i32 = 497;
const ERR_BACKUP_STORAGE_ID_INVALID: i32 = 498;
const ERR_BACKUP_CONFIG_DISABLED: i32 = 499;
const ERR_STORAGE_NOT_FOUND_CODE: i32 = 500;
const ERR_VAULT_NOT_FOUND_CODE: i32 = 420;

/// Go `service/backup_service.go:36` `DefaultRetentionDays`。
const DEFAULT_RETENTION_DAYS: i64 = 10;

// ---------------------------------------------------------------------------
// 请求体 / 查询串解析（对齐 gin `ShouldBind`：JSON 与 form 都接受，键名大小写不敏感）
// ---------------------------------------------------------------------------

/// Go `pkg/app/form.go:79` `c.ShouldBind(obj)`：JSON 走 encoding/json（字段名大小写
/// 不敏感），其余走 form 绑定（含 query）。与 `src/routes/storage.rs::body_to_map`
/// 同构，此处独立实现以免改动别人的文件。
fn body_to_map(headers: &HeaderMap, body: &[u8]) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    let ctype = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if ctype.contains("json") && !body.is_empty() {
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
            for (k, v) in map {
                out.insert(k.to_lowercase(), v);
            }
            return out;
        }
    }
    if let Ok(s) = std::str::from_utf8(body) {
        if !s.is_empty() && !ctype.contains("json") {
            for pair in s.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let mut it = pair.splitn(2, '=');
                let k = it.next().unwrap_or("");
                let v = it.next().unwrap_or("");
                if k.is_empty() {
                    continue;
                }
                out.insert(
                    percent_decode_plus(k).to_lowercase(),
                    Value::String(percent_decode_plus(v)),
                );
            }
        }
    }
    out
}

fn percent_decode_plus(s: &str) -> String {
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

fn get_str(m: &HashMap<String, Value>, key: &str) -> String {
    match m.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "1" } else { "0" }.to_string(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn get_i64(m: &HashMap<String, Value>, key: &str) -> i64 {
    match m.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

/// 表单/JSON 的布尔：Go `ShouldBind` 的 `strconv.ParseBool` 语义 + 1/0。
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

fn query_i64(q: &HashMap<String, String>, key: &str) -> i64 {
    q.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .and_then(|(_, v)| v.trim().parse::<i64>().ok())
        .unwrap_or(0)
}

/// 参数校验失败（Go `pkg/app/form.go:74-90` 的 `details` 逗号拼接 +
/// `data` 为 JSON **字符串** `[{"field":"msg"},...]`）。
fn invalid_params(fields: &[&str], zh: bool) -> FnsError {
    let (data, details) = crate::i18n::validation_payload(fields, zh);
    FnsError::res(ERR_INVALID_PARAMS, Some(details), Some(Value::String(data)))
}

/// `pkg/errors.ErrorResponse` 的 App 形状（`pkg/errors/errors.go:105-144`）。
fn app_err(code: i32, trace_id: &str, details: Option<String>) -> FnsError {
    let mut e = FnsError::app(code, trace_id);
    if let Some(d) = details {
        e.app_details.push(d);
    }
    e
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Go `timex.Time.MarshalJSON`（`pkg/timex/time.go:25-36`）：
/// 零值/NULL → null，否则 `YYYY-MM-DD HH:MM:SS`。
fn timex_value(v: Option<String>) -> Value {
    let Some(s) = v else { return Value::Null };
    let s = s.trim();
    if s.is_empty() || s.starts_with("0001-01-01") || s.starts_with("0000-00-00") {
        return Value::Null;
    }
    let cut = s.find(['.', '+', 'T', 'Z']).unwrap_or(s.len());
    Value::String(s[..cut.min(19)].to_string())
}

// ---------------------------------------------------------------------------
// 行 → DTO
// ---------------------------------------------------------------------------

/// `dto.BackupConfigDTO`（`internal/dto/backup.go:37-56`）需要的全部列。
const CONFIG_SELECT: &str = "SELECT id, uid, vault_id, type, storage_ids, is_enabled,
    cron_strategy, cron_expression, include_vault_name, retention_days,
    strftime('%Y-%m-%d %H:%M:%S', last_run_time) AS last_run_fmt,
    strftime('%Y-%m-%d %H:%M:%S', next_run_time) AS next_run_fmt,
    last_status, last_message, password_mode, password_value,
    strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt,
    strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt";

/// 内部用的配置行（含 execute 需要的原始列）。
#[derive(Clone)]
struct ConfigRow {
    id: i64,
    uid: i64,
    vault_id: i64,
    ty: String,
    storage_ids: String,
    is_enabled: bool,
    cron_strategy: String,
    cron_expression: String,
    include_vault_name: bool,
    retention_days: i64,
    password_mode: i64,
    password_value: String,
    last_run_time: Option<String>,
    last_status: i64,
    last_message: String,
    created_at: Option<String>,
    updated_at: Option<String>,
    next_run_fmt: Option<String>,
}

impl ConfigRow {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Self {
        Self {
            id: r.try_get("id").unwrap_or(0),
            uid: r.try_get("uid").unwrap_or(0),
            vault_id: r.try_get("vault_id").unwrap_or(0),
            ty: r.try_get("type").unwrap_or_default(),
            storage_ids: r.try_get("storage_ids").unwrap_or_default(),
            is_enabled: r.try_get::<i64, _>("is_enabled").unwrap_or(0) == 1,
            cron_strategy: r.try_get("cron_strategy").unwrap_or_default(),
            cron_expression: r.try_get("cron_expression").unwrap_or_default(),
            include_vault_name: r.try_get::<i64, _>("include_vault_name").unwrap_or(0) == 1,
            retention_days: r.try_get("retention_days").unwrap_or(DEFAULT_RETENTION_DAYS),
            password_mode: r.try_get("password_mode").unwrap_or(0),
            password_value: r.try_get("password_value").unwrap_or_default(),
            last_run_time: r.try_get("last_run_time").ok().flatten(),
            last_status: r.try_get("last_status").unwrap_or(0),
            last_message: r.try_get("last_message").unwrap_or_default(),
            created_at: r.try_get("created_fmt").ok().flatten(),
            updated_at: r.try_get("updated_fmt").ok().flatten(),
            next_run_fmt: r.try_get("next_run_fmt").ok().flatten(),
        }
    }
}

/// 读整行（额外带原始 `last_run_time` datetime 列，供增量比较）。
async fn fetch_config(
    pool: &sqlx::sqlite::SqlitePool,
    uid: i64,
    id: i64,
    trace_id: &str,
) -> FnsResult<Option<ConfigRow>> {
    let row = sqlx::query(&format!(
        "{CONFIG_SELECT}, last_run_time FROM backup_config WHERE uid = ? AND id = ?"
    ))
    .bind(uid)
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    Ok(row.map(|r| ConfigRow::from_row(&r)))
}

/// `dto.BackupConfigDTO` 的 JSON 形状；`Vault` 由 `vault_id` 反查名字
/// （`backup_service.go:355-385` `configToDTO`：`vaultID<=0` → `"all"`）。
async fn config_to_value(state: &Arc<AppState>, c: &ConfigRow, trace_id: &str) -> FnsResult<Value> {
    let vault_name = if c.vault_id > 0 {
        let pool = state
            .db
            .vault(c.uid)
            .await
            .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
        let name: Option<String> = sqlx::query_scalar("SELECT vault FROM vault WHERE id = ?")
            .bind(c.vault_id)
            .fetch_optional(&pool)
            .await
            .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
        name.unwrap_or_else(|| "all".to_string())
    } else {
        "all".to_string()
    };
    Ok(json!({
        "id": c.id,
        "uid": c.uid,
        "vault": vault_name,
        "type": c.ty,
        "storageIds": c.storage_ids,
        "isEnabled": c.is_enabled,
        "cronStrategy": c.cron_strategy,
        "cronExpression": c.cron_expression,
        "retentionDays": c.retention_days,
        "includeVaultName": c.include_vault_name,
        "passwordMode": c.password_mode,
        "passwordValue": c.password_value,
        "lastRunTime": timex_value(c.last_run_time.clone()),
        "nextRunTime": timex_value(c.next_run_fmt.clone()),
        "lastStatus": c.last_status,
        "lastMessage": c.last_message,
        "createdAt": timex_value(c.created_at.clone()),
        "updatedAt": timex_value(c.updated_at.clone()),
    }))
}

/// `dto.BackupHistoryDTO`（`internal/dto/backup.go:60-76`）。
const HISTORY_SELECT: &str = "SELECT id, uid, config_id, storage_id, type,
    strftime('%Y-%m-%d %H:%M:%S', start_time) AS start_fmt,
    strftime('%Y-%m-%d %H:%M:%S', end_time) AS end_fmt,
    status, file_size, file_count, message, file_path, password,
    strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt,
    strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt
    FROM backup_history";

fn history_to_value(r: &sqlx::sqlite::SqliteRow) -> Value {
    let s = |k: &str| r.try_get::<Option<String>, _>(k).ok().flatten();
    json!({
        "id": r.try_get::<i64, _>("id").unwrap_or(0),
        "uid": r.try_get::<i64, _>("uid").unwrap_or(0),
        "configId": r.try_get::<i64, _>("config_id").unwrap_or(0),
        "storageId": r.try_get::<i64, _>("storage_id").unwrap_or(0),
        "type": r.try_get::<String, _>("type").unwrap_or_default(),
        "startTime": timex_value(s("start_fmt")),
        "endTime": timex_value(s("end_fmt")),
        "status": r.try_get::<i64, _>("status").unwrap_or(0),
        "fileSize": r.try_get::<i64, _>("file_size").unwrap_or(0),
        "fileCount": r.try_get::<i64, _>("file_count").unwrap_or(0),
        "message": r.try_get::<String, _>("message").unwrap_or_default(),
        "filePath": r.try_get::<String, _>("file_path").unwrap_or_default(),
        "password": r.try_get::<String, _>("password").unwrap_or_default(),
        "createdAt": timex_value(s("created_fmt")),
        "updatedAt": timex_value(s("updated_fmt")),
    })
}

// ---------------------------------------------------------------------------
// 1) GET /api/backup/configs
// ---------------------------------------------------------------------------

/// `handler_backup.go:37-54` → `backup_service.go:132-148`。
/// `response.ToResponse(code.Success.WithData(configs))`：Go 的 `configs` 是
/// `var results []*dto.BackupConfigDTO`（nil slice），空表时 `data` 为 `null`；
/// 这里输出 `[]`（已知偏差里已列出）。
pub async fn get_configs(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let pool = state
        .db
        .backup(auth.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let rows = sqlx::query(&format!(
        "{CONFIG_SELECT}, last_run_time FROM backup_config WHERE uid = ? ORDER BY id DESC"
    ))
    .bind(auth.uid)
    .fetch_all(&pool)
    .await
    .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let mut list = Vec::with_capacity(rows.len());
    for r in &rows {
        list.push(config_to_value(&state, &ConfigRow::from_row(r), &trace_id).await?);
    }
    Ok(Json(res_body(SUCCESS, Some(Value::Array(list)), None)))
}

// ---------------------------------------------------------------------------
// 2) POST /api/backup/config（UpdateConfig = 新建或更新）
// ---------------------------------------------------------------------------

/// `dto.BackupConfigRequest`（`internal/dto/backup.go:7-19`）的 binding 校验：
/// `type` `required,oneof=full incremental sync`、`storageIds` `required`、
/// `cronStrategy` `required,oneof=daily weekly monthly custom`、
/// `retentionDays` `min=-1`。按结构体声明顺序报错（validator 行为）。
fn validate_config_params(m: &HashMap<String, Value>, zh: bool) -> Result<(), FnsError> {
    let mut fields: Vec<&str> = Vec::new();
    let ty = get_str(m, "type");
    if ty.is_empty() || !matches!(ty.as_str(), "full" | "incremental" | "sync") {
        fields.push("type");
    }
    if get_str(m, "storageids").is_empty() {
        fields.push("storageIds");
    }
    let cron = get_str(m, "cronstrategy");
    if cron.is_empty() || !matches!(cron.as_str(), "daily" | "weekly" | "monthly" | "custom") {
        fields.push("cronStrategy");
    }
    if get_i64(m, "retentiondays") < -1 {
        fields.push("retentionDays");
    }
    if fields.is_empty() {
        Ok(())
    } else {
        Err(invalid_params(&fields, zh))
    }
}

/// `handler_backup.go:68-91` → `backup_service.go:251-323`，成功码
/// `code.SuccessUpdate`（3，`handler_backup.go:90`），data 是 `BackupConfigDTO`。
pub async fn update_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    validate_config_params(&m, zh_fields)?;

    // `backup_service.go:252-262`：vault 名 → vault_id；`""`/`"0"`/`"all"` → 0。
    let vault_name = get_str(&m, "vault");
    let vault_id = if vault_name.is_empty() || vault_name == "0" || vault_name == "all" {
        0
    } else {
        let vpool = state
            .db
            .vault(auth.uid)
            .await
            .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
        let found: Option<i64> =
            sqlx::query_scalar("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
                .bind(&vault_name)
                .fetch_optional(&vpool)
                .await
                .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
        found.ok_or_else(|| app_err(ERR_VAULT_NOT_FOUND_CODE, &trace_id, None))?
    };

    // `backup_service.go:264-273`：`StorageIds` 必须是 JSON 数组，且每个 id
    // 都能在 storage 表里找到（复用 `db.storage(uid)`，与 routes/storage.rs 同源）。
    let storage_ids_str = get_str(&m, "storageids");
    let ids = parse_storage_ids(&storage_ids_str)
        .ok_or_else(|| app_err(ERR_BACKUP_STORAGE_ID_INVALID, &trace_id, None))?;
    let spool = state
        .db
        .storage(auth.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    for sid in &ids {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT id FROM storage WHERE id = ? AND uid = ? AND is_deleted = 0")
                .bind(sid)
                .bind(auth.uid)
                .fetch_optional(&spool)
                .await
                .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
        if found.is_none() {
            return Err(app_err(ERR_STORAGE_NOT_FOUND_CODE, &trace_id, None));
        }
    }

    // `backup_service.go:275-281`：0 表示未显式设置 → 10。
    let mut retention = get_i64(&m, "retentiondays");
    if retention == 0 {
        retention = DEFAULT_RETENTION_DAYS;
    }
    let id = get_i64(&m, "id");
    let pool = state
        .db
        .backup(auth.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let now = now_str();

    // `backup_service.go:298-305`：更新时保留 last_run_time / last_status / last_message。
    let old = if id > 0 {
        fetch_config(&pool, auth.uid, id, &trace_id).await?
    } else {
        None
    };
    if id > 0 && old.is_none() {
        // `backup_repository.go:199-211`：更新分支先 `First(uid,id)`，取不到 →
        // gorm.ErrRecordNotFound；Go 的 UpdateConfig 不显式做归属检查，由 Save 抛错。
        return Err(app_err(
            ERR_SERVER_INTERNAL,
            &trace_id,
            Some("record not found".to_string()),
        ));
    }
    let (last_run, last_status, last_message, created_at) = match &old {
        Some(o) => (
            o.last_run_time.clone(),
            o.last_status,
            o.last_message.clone(),
            o.created_at.clone(),
        ),
        None => (None, STATUS_IDLE, String::new(), Some(now.clone())),
    };
    // `backup_service.go:307-308` / `calculateNextRunTime`:493-526。
    // 只实现枚举策略的「有值」语义：禁用 → NULL；sync → 9999-12-31；
    // 其余策略（含 custom 的 cron 表达式解析）不计算具体时刻，存 NULL。
    let is_enabled = get_bool(&m, "isenabled");
    let ty = get_str(&m, "type");
    let next_run: Option<String> = if !is_enabled {
        None
    } else if ty == "sync" {
        Some("9999-12-31 23:59:59".to_string())
    } else {
        None
    };

    if id > 0 {
        sqlx::query(
            "UPDATE backup_config SET uid = ?, vault_id = ?, type = ?, storage_ids = ?,
             is_enabled = ?, cron_strategy = ?, cron_expression = ?, include_vault_name = ?,
             retention_days = ?, last_run_time = ?, next_run_time = ?, last_status = ?,
             last_message = ?, password_mode = ?, password_value = ?, created_at = ?,
             updated_at = ? WHERE id = ? AND uid = ?",
        )
        .bind(auth.uid)
        .bind(vault_id)
        .bind(&ty)
        .bind(&storage_ids_str)
        .bind(i64::from(is_enabled))
        .bind(get_str(&m, "cronstrategy"))
        .bind(get_str(&m, "cronexpression"))
        .bind(i64::from(get_bool(&m, "includevaultname")))
        .bind(retention)
        .bind(last_run)
        .bind(next_run)
        .bind(last_status)
        .bind(last_message)
        .bind(get_i64(&m, "passwordmode"))
        .bind(get_str(&m, "passwordvalue"))
        .bind(created_at)
        .bind(&now)
        .bind(id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    } else {
        sqlx::query(
            "INSERT INTO backup_config (uid, vault_id, type, storage_ids, is_enabled,
             cron_strategy, cron_expression, include_vault_name, retention_days,
             last_run_time, next_run_time, last_status, last_message, password_mode,
             password_value, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(auth.uid)
        .bind(vault_id)
        .bind(&ty)
        .bind(&storage_ids_str)
        .bind(i64::from(is_enabled))
        .bind(get_str(&m, "cronstrategy"))
        .bind(get_str(&m, "cronexpression"))
        .bind(i64::from(get_bool(&m, "includevaultname")))
        .bind(retention)
        .bind(last_run)
        .bind(next_run)
        .bind(last_status)
        .bind(last_message)
        .bind(get_i64(&m, "passwordmode"))
        .bind(get_str(&m, "passwordvalue"))
        .bind(created_at)
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    }
    let cfg = fetch_config_by_value(&pool, auth.uid, id, &trace_id).await?;
    Ok(Json(res_body(
        SUCCESS_UPDATE,
        Some(config_to_value(&state, &cfg, &trace_id).await?),
        None,
    )))
}

/// 回读刚写入的行：`id>0` 按 id，否则取该用户最新一行
/// （`backup_repository.go:213-221` 的 `Create` 回填自增 ID）。
async fn fetch_config_by_value(
    pool: &sqlx::sqlite::SqlitePool,
    uid: i64,
    id: i64,
    trace_id: &str,
) -> FnsResult<ConfigRow> {
    let sql = if id > 0 {
        format!("{CONFIG_SELECT}, last_run_time FROM backup_config WHERE uid = ? AND id = ?")
    } else {
        format!("{CONFIG_SELECT}, last_run_time FROM backup_config WHERE uid = ? ORDER BY id DESC LIMIT 1")
    };
    let mut q = sqlx::query(&sql).bind(uid);
    if id > 0 {
        q = q.bind(id);
    }
    let row = q
        .fetch_one(pool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    Ok(ConfigRow::from_row(&row))
}

/// `json.Unmarshal([]byte(StorageIds), &[]int64)`（`backup_service.go:266`）。
fn parse_storage_ids(s: &str) -> Option<Vec<i64>> {
    let v: Value = serde_json::from_str(s).ok()?;
    let arr = v.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_i64()?);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// 3) DELETE /api/backup/config（Go 有第 5 个路由）
// ---------------------------------------------------------------------------

/// `handler_backup.go:104-127` → `backup_service.go:327-337`；成功码
/// `code.Success`（1）。`dto.BackupExecuteRequest` 复用 `ID` 字段（无 required），
/// 所以缺 id 不报 305，而是查不到配置 → 493（`DeleteConfig`:333-335）。
pub async fn delete_config(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    let id = get_i64(&m, "id");
    let pool = state
        .db
        .backup(auth.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let found = fetch_config(&pool, auth.uid, id, &trace_id).await?;
    if found.is_none() {
        return Err(app_err(ERR_BACKUP_CONFIG_NOT_FOUND, &trace_id, None));
    }
    sqlx::query("DELETE FROM backup_config WHERE id = ? AND uid = ?")
        .bind(id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// 4) GET /api/backup/historys
// ---------------------------------------------------------------------------

/// `handler_backup.go:140-172` → `backup_service.go:342-353` →
/// `backup_repository.go:282-295`。`ToResponseList`(`pkg/app/app.go:168-187`)
/// 输出 `data: {list, pager:{page,pageSize,totalRows}}`；
/// 分页参数来自 `NewPager`(`pkg/app/pagination.go:51-67`)，默认
/// page=1 / pageSize=10，最大 100。
pub async fn list_history(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    // `dto.BackupHistoryListRequest.ConfigID` `binding:"required"` → 305。
    let config_id = query_i64(&q, "configId");
    if config_id == 0 {
        return Err(invalid_params(&["configId"], zh_fields));
    }
    let page = query_i64(&q, "page").max(1);
    let raw_size = query_i64(&q, "pageSize");
    // `pagination.go:29-39` GetPageSize：<=0 → 10，>100 → 100。
    let page_size = if raw_size <= 0 { 10 } else { raw_size.min(100) };
    let pool = state
        .db
        .backup(auth.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM backup_history WHERE uid = ? AND config_id = ?")
            .bind(auth.uid)
            .bind(config_id)
            .fetch_one(&pool)
            .await
            .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let rows = sqlx::query(&format!(
        "{HISTORY_SELECT} WHERE uid = ? AND config_id = ? ORDER BY id DESC LIMIT ? OFFSET ?"
    ))
    .bind(auth.uid)
    .bind(config_id)
    .bind(page_size)
    .bind((page - 1) * page_size)
    .fetch_all(&pool)
    .await
    .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let list: Vec<Value> = rows.iter().map(history_to_value).collect();
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "list": list,
            "pager": {"page": page, "pageSize": page_size, "totalRows": total},
        })),
        None,
    )))
}

// ---------------------------------------------------------------------------
// 5) POST /api/backup/execute —— 真备份
// ---------------------------------------------------------------------------

/// 一条 `storage` 表配置（`dto.StorageDTO` 的必要字段，
/// `internal/dto/storage_dto.go:8-27`）。从 `state.db.storage(uid)` 读取，
/// **复用 routes/storage.rs 的库**，没有另建连接。
#[derive(Clone)]
struct StorageCfg {
    id: i64,
    ty: String,
    custom_path: String,
}

/// 一个待备份/同步的资源（对齐 `forEachResource`:1090-1153 的回调参数）。
struct Resource {
    /// zip / 同步目标相对路径（note 已补 `.md`）。
    path: String,
    /// note 正文（Some）或附件本地路径（None）。
    content: Option<String>,
    local_path: Option<PathBuf>,
    size: i64,
    is_deleted: bool,
}

/// `handler_backup.go:185-208` → `backup_service.go:412-443`。
///
/// **同步**执行完整备份，响应 `code.Success.WithDetails("Backup task completed,
/// check history for details")`(`handler_backup.go:207`)，**没有任务 id**。
pub async fn execute(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    let config_id = get_i64(&m, "id");
    // `ExecuteUserBackup`:414-416
    if config_id <= 0 {
        return Err(app_err(ERR_BACKUP_EXECUTE_ID_REQ, &trace_id, None));
    }
    let pool = state
        .db
        .backup(auth.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;
    let config = fetch_config(&pool, auth.uid, config_id, &trace_id)
        .await?
        .ok_or_else(|| app_err(ERR_BACKUP_CONFIG_NOT_FOUND, &trace_id, None))?;
    if !config.is_enabled {
        return Err(app_err(ERR_BACKUP_CONFIG_DISABLED, &trace_id, None));
    }

    let start = now_str();
    // `handleBackupSync`:586-596：未知 type → 495；incremental/sync 在
    // 首次运行（prevRunTime 为零）时也要跑，手动执行等价于 isPending=true。
    match config.ty.as_str() {
        "full" | "incremental" | "sync" => {}
        _ => {
            finish_task(
                &pool,
                &config,
                STATUS_FAILED,
                &start,
                "Backup failed: unknown backup type",
                &trace_id,
            )
            .await?;
            return Err(app_err(ERR_BACKUP_TYPE_UNKNOWN, &trace_id, None));
        }
    }

    // `handleBackupSync`:608-609 先把 config 置 Running。
    sqlx::query("UPDATE backup_config SET last_status = ? WHERE id = ? AND uid = ?")
        .bind(STATUS_RUNNING)
        .bind(config.id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, &trace_id, Some(e.to_string())))?;

    let result = run_backup(&state, &pool, &config, &start, &trace_id).await;
    match result {
        Ok(()) => {
            finish_task(
                &pool,
                &config,
                STATUS_SUCCESS,
                &start,
                "Backup completed successfully",
                &trace_id,
            )
            .await?;
            Ok(Json(res_body(
                SUCCESS,
                None,
                Some("Backup task completed, check history for details".to_string()),
            )))
        }
        Err(e) => {
            let msg = format!("Backup failed: {}", err_text(&e));
            finish_task(&pool, &config, STATUS_FAILED, &start, &msg, &trace_id).await?;
            Err(e)
        }
    }
}

fn err_text(e: &FnsError) -> String {
    if !e.app_details.is_empty() {
        return e.app_details.join(",");
    }
    e.details
        .clone()
        .unwrap_or_else(|| message(e.code).to_string())
}

/// `finishTask`:777-804：写 last_run_time / last_status / last_message，
/// 并重新计算 next_run_time。cron 解析与 retention 清理不实现（见已知偏差）。
async fn finish_task(
    pool: &sqlx::sqlite::SqlitePool,
    config: &ConfigRow,
    status: i64,
    start: &str,
    msg: &str,
    trace_id: &str,
) -> FnsResult<()> {
    let next_run: Option<String> = if !config.is_enabled {
        None
    } else if config.ty == "sync" {
        Some("9999-12-31 23:59:59".to_string())
    } else {
        None
    };
    sqlx::query(
        "UPDATE backup_config SET last_run_time = ?, last_status = ?, last_message = ?,
         next_run_time = ?, updated_at = ? WHERE id = ? AND uid = ?",
    )
    .bind(start)
    .bind(status)
    .bind(msg)
    .bind(next_run)
    .bind(now_str())
    .bind(config.id)
    .bind(config.uid)
    .execute(pool)
    .await
    .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    Ok(())
}

/// 核心：`handleBackupSync`:625-638 的分派。
async fn run_backup(
    state: &Arc<AppState>,
    pool: &sqlx::sqlite::SqlitePool,
    config: &ConfigRow,
    start: &str,
    trace_id: &str,
) -> FnsResult<()> {
    // `exportArchiveFiles`:862-863 / `syncFiles`:993-998：vault_id<=0 → 497。
    if config.vault_id <= 0 {
        return Err(app_err(ERR_BACKUP_VAULT_REQUIRED, trace_id, None));
    }
    // `exportArchiveFiles`:866-872 / `syncFiles`:1000-1012。
    let vpool = state
        .db
        .vault(config.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    let vault_name: Option<String> =
        sqlx::query_scalar("SELECT vault FROM vault WHERE id = ? AND is_deleted = 0")
            .bind(config.vault_id)
            .fetch_optional(&vpool)
            .await
            .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    let vault_name =
        vault_name.ok_or_else(|| app_err(ERR_VAULT_NOT_FOUND_CODE, trace_id, None))?;

    // `runArchive`:699-702 / `runSync`:733-736：storageIds 必须是 JSON 数组。
    let ids = parse_storage_ids(&config.storage_ids)
        .ok_or_else(|| app_err(ERR_BACKUP_STORAGE_ID_INVALID, trace_id, None))?;
    let storages = load_storages(state, config.uid, &ids, trace_id).await?;

    // `forEachResource`:1090-1153：note + file 附件。
    let incremental = config.ty == "incremental" && config.last_run_time.is_some();
    let resources = collect_resources(state, config, incremental, trace_id).await?;

    if config.ty == "sync" {
        return run_sync(
            state, pool, config, &vault_name, &storages, &resources, start, trace_id,
        )
        .await;
    }
    run_archive(
        state, pool, config, &vault_name, &storages, &resources, start, trace_id,
    )
    .await
}

/// 从 `db_user_storage_<uid>.sqlite3` 读配置（复用 `src/routes/storage.rs` 的表）。
/// 对齐 `runArchive`:705-715 与 `runSync`:750-760：找不到的存储记一条错误并跳过，
/// 禁用的存储直接跳过。
async fn load_storages(
    state: &Arc<AppState>,
    uid: i64,
    ids: &[i64],
    trace_id: &str,
) -> FnsResult<Vec<StorageCfg>> {
    let spool = state
        .db
        .storage(uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    let mut out = Vec::new();
    for sid in ids {
        let row = sqlx::query(
            "SELECT id, type, custom_path, is_enabled FROM storage
             WHERE id = ? AND uid = ? AND is_deleted = 0",
        )
        .bind(sid)
        .bind(uid)
        .fetch_optional(&spool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
        let Some(r) = row else { continue };
        if r.try_get::<i64, _>("is_enabled").unwrap_or(0) != 1 {
            continue;
        }
        out.push(StorageCfg {
            id: r.try_get("id").unwrap_or(0),
            ty: r.try_get("type").unwrap_or_default(),
            custom_path: r.try_get("custom_path").unwrap_or_default(),
        });
    }
    Ok(out)
}

/// 对齐 `forEachResource`：note 走 `db.user(uid)` 的 `note` 表
/// （`noteRepo.List`:1105），附件走 `db.file(uid)` 的 `file` 表
/// （`fileRepo.List`:1130）。`incremental` 时用 `updated_timestamp >= last_run`。
fn last_run_millis(config: &ConfigRow) -> i64 {
    config
        .last_run_time
        .as_deref()
        .and_then(|s| {
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S")
                .ok()
                .map(|d| d.and_utc().timestamp_millis())
        })
        .unwrap_or(0)
}

async fn collect_resources(
    state: &Arc<AppState>,
    config: &ConfigRow,
    incremental: bool,
    trace_id: &str,
) -> FnsResult<Vec<Resource>> {
    let mut out = Vec::new();
    let upool = state
        .db
        .user(config.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    let note_sql = if incremental {
        "SELECT id, path, content, action FROM note
         WHERE vault_id = ? AND updated_timestamp >= ? ORDER BY id"
    } else {
        "SELECT id, path, content, action FROM note WHERE vault_id = ? ORDER BY id"
    };
    let mut q = sqlx::query(note_sql).bind(config.vault_id);
    if incremental {
        q = q.bind(last_run_millis(config));
    }
    let notes = q
        .fetch_all(&upool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    for r in notes {
        let mut path: String = r.try_get("path").unwrap_or_default();
        // `forEachResource`:1115-1118：非 .md 结尾补 `.md`。
        if !path.ends_with(".md") {
            path.push_str(".md");
        }
        let mut content: String = r.try_get("content").unwrap_or_default();
        let note_id: i64 = r.try_get("id").unwrap_or(0);
        if content.is_empty() {
            // 本 Rust 实现把正文存在 `note/n_<id>/content.txt`（`config.note_content_path`），
            // `note.content` 列可能只是占位；与 `src/routes/note.rs` 同源读法。
            let p = state.cfg().note_content_path(config.uid, note_id);
            content = std::fs::read_to_string(&p).unwrap_or_default();
        }
        let action: String = r.try_get("action").unwrap_or_default();
        out.push(Resource {
            path,
            size: content.len() as i64,
            content: Some(content),
            local_path: None,
            is_deleted: action == "delete",
        });
    }

    let fpool = state
        .db
        .file(config.uid)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    let file_sql = if incremental {
        "SELECT id, path, save_path, action, size FROM file
         WHERE vault_id = ? AND updated_timestamp >= ? ORDER BY id"
    } else {
        "SELECT id, path, save_path, action, size FROM file WHERE vault_id = ? ORDER BY id"
    };
    let mut q = sqlx::query(file_sql).bind(config.vault_id);
    if incremental {
        q = q.bind(last_run_millis(config));
    }
    let files = q
        .fetch_all(&fpool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    for r in files {
        let save_path: String = r.try_get("save_path").unwrap_or_default();
        let id: i64 = r.try_get("id").unwrap_or(0);
        // `file.save_path` 在生产是绝对路径；为空时用 Rust 自己的布局
        // `vault/u_<uid>/file/f_<id>/file.dat`（`config.file_dat_path`）。
        let local = if save_path.is_empty() {
            state.cfg().file_dat_path(config.uid, id)
        } else {
            PathBuf::from(&save_path)
        };
        let size = std::fs::metadata(&local)
            .map(|m| m.len() as i64)
            .unwrap_or_else(|_| r.try_get::<i64, _>("size").unwrap_or(0));
        let action: String = r.try_get("action").unwrap_or_default();
        out.push(Resource {
            path: r.try_get("path").unwrap_or_default(),
            size,
            content: None,
            local_path: Some(local),
            is_deleted: action == "delete",
        });
    }
    Ok(out)
}

/// `runArchive`:660-726。
///
/// 1. 把资源导出到暂存目录（`exportArchiveFiles`:861-911，跳过 isDeleted，
///    附件缺失文件只告警跳过 `:893-902`）；
/// 2. 打成 deflate ZIP（`util.ZipWithPassword`:19-80，文件名按 `:663`）；
/// 3. 对每个存储 `uploadArchive`:918-960（先写 Running history，落盘成功后
///    改成 Success/失败改成 Failed）。
async fn run_archive(
    state: &Arc<AppState>,
    pool: &sqlx::sqlite::SqlitePool,
    config: &ConfigRow,
    vault_name: &str,
    storages: &[StorageCfg],
    resources: &[Resource],
    start: &str,
    trace_id: &str,
) -> FnsResult<()> {
    // `runArchive`:678-681：无资源 → 每个存储写 NoUpdate history 并成功返回。
    if resources.is_empty() {
        for st in storages {
            record_no_update(pool, config, st.id, start, trace_id).await?;
        }
        return Ok(());
    }

    // `handleBackupSync`:611-620 / `backupStagingDir`:126-128：
    // `<tempPath>/backup`，**不用 /tmp 或 /var/tmp**。
    let staging = state.cfg().temp_dir().join("backup");
    std::fs::create_dir_all(&staging).map_err(|e| {
        app_err(
            ERR_BACKUP_TASK_FAILED,
            trace_id,
            Some(format!("mkdir staging: {e}")),
        )
    })?;
    let work = staging.join(format!(
        "backup_{}_{}_{}",
        config.uid,
        config.id,
        crate::config::random_uuid()
    ));
    std::fs::create_dir_all(&work).map_err(|e| {
        app_err(
            ERR_BACKUP_TASK_FAILED,
            trace_id,
            Some(format!("mkdir work: {e}")),
        )
    })?;

    let export = (|| -> std::io::Result<(i64, i64)> {
        let mut count = 0i64;
        let mut size = 0i64;
        for r in resources {
            if r.is_deleted {
                continue;
            }
            let dest = safe_join(&work, &r.path)?;
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            match (&r.content, &r.local_path) {
                (Some(c), _) => std::fs::write(&dest, c.as_bytes())?,
                (None, Some(p)) => {
                    // `exportArchiveFiles`:892-903：缺失文件跳过，不失败整次备份。
                    match std::fs::copy(p, &dest) {
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e),
                    }
                }
                _ => continue,
            }
            count += 1;
            size += r.size;
        }
        Ok((count, size))
    })();
    let (count, size) = match export {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&work);
            return Err(app_err(
                ERR_BACKUP_TASK_FAILED,
                trace_id,
                Some(format!("export archive files: {e}")),
            ));
        }
    };

    // `runArchive`:663：backup_<type>_<uid>_<vaultName>_<yyyyMMdd_HHmmss>.zip
    let ts = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let zip_name = format!("backup_{}_{}_{}_{}.zip", config.ty, config.uid, vault_name, ts);
    // Go 的文件名只精确到秒（`runArchive`:663），同秒重复执行会互相覆盖。
    // 这里在**目标目录已有同名文件**时加后缀，保证历次备份互不覆盖、history 的
    // filePath 各自对应真实文件；首次执行仍与 Go 的命名逐字一致。
    let collides = storages.iter().any(|st| {
        let base = localfs_base(state);
        let custom = st.custom_path.trim_matches('/');
        let dir = if custom.is_empty() { base } else { base.join(custom) };
        dir.join(&zip_name).exists()
    }) || staging.join(&zip_name).exists();
    let zip_name = if collides {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        format!(
            "backup_{}_{}_{}_{}_{}_{:08x}.zip",
            config.ty, config.uid, vault_name, ts, config.id, nanos
        )
    } else {
        zip_name
    };
    let zip_path = staging.join(&zip_name);
    let zip_result = write_zip(&work, &zip_path);
    let _ = std::fs::remove_dir_all(&work);
    if let Err(e) = zip_result {
        let _ = std::fs::remove_file(&zip_path);
        return Err(app_err(
            ERR_BACKUP_TASK_FAILED,
            trace_id,
            Some(format!("zip archive: {e}")),
        ));
    }

    // `runArchive`:704-724：逐存储上传，聚合错误。
    let mut errors: Vec<String> = Vec::new();
    for st in storages {
        if let Err(e) = upload_archive(
            state, pool, config, st, &zip_path, &zip_name, start, count, size, trace_id,
        )
        .await
        {
            errors.push(format!("storage {} ({}): {}", st.id, st.ty, err_text(&e)));
        }
    }
    // `runArchive`:669 `defer os.Remove(zipPath)`：暂存 zip 用完即删。
    let _ = std::fs::remove_file(&zip_path);
    if !errors.is_empty() {
        return Err(app_err(
            ERR_BACKUP_TASK_FAILED,
            trace_id,
            Some(format!("archive errors: {}", errors.join("; "))),
        ));
    }
    Ok(())
}

/// 把目录打成 ZIP（deflate），条目名用 `/` 分隔的相对路径
/// （`pkg/util/archive.go:33-67`）。密码加密不实现（见已知偏差）。
fn write_zip(work: &Path, target: &Path) -> std::io::Result<()> {
    let file = std::fs::File::create(target)?;
    let mut zip = zip::ZipWriter::new(file);
    let opts: zip::write::FileOptions<'_, ()> =
        zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut entries: Vec<(String, PathBuf, bool)> = Vec::new();
    collect_zip_entries(work, work, &mut entries)?;
    for (name, path, is_dir) in entries {
        if is_dir {
            zip.add_directory(name, opts)?;
        } else {
            zip.start_file(name, opts)?;
            let data = std::fs::read(&path)?;
            zip.write_all(&data)?;
        }
    }
    zip.finish()?;
    Ok(())
}

fn collect_zip_entries(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, bool)>,
) -> std::io::Result<()> {
    let mut items: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    items.sort_by_key(|e| e.file_name());
    for e in items {
        let path = e.path();
        let rel = path.strip_prefix(root).unwrap_or(&path);
        let name = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        if path.is_dir() {
            out.push((format!("{name}/"), path.clone(), true));
            collect_zip_entries(root, &path, out)?;
        } else {
            out.push((name, path, false));
        }
    }
    Ok(())
}

/// 阻止 `../` 或绝对路径逃出暂存/目标目录。
fn safe_join(base: &Path, rel: &str) -> std::io::Result<PathBuf> {
    let mut out = base.to_path_buf();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsafe backup path: {rel}"),
                ))
            }
        }
    }
    Ok(out)
}

/// `uploadArchive`:918-960。先写 Running history，落盘成功 → Success，
/// 失败 → Failed，并把错误上抛供 `runArchive` 聚合。
#[allow(clippy::too_many_arguments)]
async fn upload_archive(
    state: &Arc<AppState>,
    pool: &sqlx::sqlite::SqlitePool,
    config: &ConfigRow,
    st: &StorageCfg,
    zip_path: &Path,
    zip_name: &str,
    start: &str,
    count: i64,
    size: i64,
    trace_id: &str,
) -> FnsResult<()> {
    let hist_id = create_history(
        pool,
        config.uid,
        config.id,
        st.id,
        &config.ty,
        start,
        STATUS_RUNNING,
        count,
        size,
        zip_name,
        "",
        trace_id,
    )
    .await?;

    let res: FnsResult<()> = async {
        if st.ty != "localfs" {
            return Err(app_err(
                ERR_BACKUP_TASK_FAILED,
                trace_id,
                Some(format!(
                    "storage type '{}' backup client is not implemented in this build; only localfs is supported",
                    st.ty
                )),
            ));
        }
        // `getStorageClient`:1157-1173 → `pkg/storage/local_fs/operation.go:64-78`：
        // base = `config.StorageConfig.LocalFS.SavePath`，再接 `trim(CustomPath, "/")`，
        // 最后接 `fileKey`（= zipName）。
        let base = localfs_base(state);
        let custom = st.custom_path.trim_matches('/');
        let dir = if custom.is_empty() { base } else { base.join(custom) };
        std::fs::create_dir_all(&dir).map_err(|e| {
            app_err(
                ERR_BACKUP_TASK_FAILED,
                trace_id,
                Some(format!("mkdir {}: {e}", dir.display())),
            )
        })?;
        let dest = dir.join(zip_name);
        std::fs::copy(zip_path, &dest).map_err(|e| {
            app_err(
                ERR_BACKUP_TASK_FAILED,
                trace_id,
                Some(format!("SendFile {}: {e}", dest.display())),
            )
        })?;
        Ok(())
    }
    .await;

    match res {
        Ok(()) => {
            update_history(pool, hist_id, STATUS_SUCCESS, "Success", None, trace_id).await?;
            Ok(())
        }
        Err(e) => {
            let msg = format!("Upload failed: {}", err_text(&e));
            update_history(pool, hist_id, STATUS_FAILED, &msg, None, trace_id).await?;
            Err(e)
        }
    }
}

/// `Config.storage.local-fs.save-path`（`src/config.rs:20` / Go `config/storage.go`）。
/// 相对路径按 `data_dir` 解析（与其余所有 Rust 路径推导一致），绝对路径原样用。
fn localfs_base(state: &Arc<AppState>) -> PathBuf {
    let p = PathBuf::from(&*state.cfg().storage.local_fs_save_path);
    if p.is_absolute() {
        p
    } else {
        state.cfg().data_dir.join(p)
    }
}

/// `runSync`:732-773 + `syncFiles`:965-1084：不打包，逐文件镜像到各存储目录。
/// `includeVaultName` 时对象名带 `<vaultName>/` 前缀（`:1024-1027`）。
/// 删除动作在 localfs 上删目标文件（`:1028-1035`）。
#[allow(clippy::too_many_arguments)]
async fn run_sync(
    state: &Arc<AppState>,
    pool: &sqlx::sqlite::SqlitePool,
    config: &ConfigRow,
    vault_name: &str,
    storages: &[StorageCfg],
    resources: &[Resource],
    start: &str,
    trace_id: &str,
) -> FnsResult<()> {
    let mut errors: Vec<String> = Vec::new();
    for st in storages {
        let hist_id = create_history(
            pool, config.uid, config.id, st.id, "sync", start, STATUS_RUNNING, 0, 0, "", "",
            trace_id,
        )
        .await?;
        let outcome: FnsResult<(i64, i64)> = async {
            if st.ty != "localfs" {
                return Err(app_err(
                    ERR_BACKUP_TASK_FAILED,
                    trace_id,
                    Some(format!(
                        "storage type '{}' sync client is not implemented in this build; only localfs is supported",
                        st.ty
                    )),
                ));
            }
            // `runSync`:761-763：localfs 的 CustomPath 前面再接 `<uid>/<vaultID>/`。
            let base = localfs_base(state);
            let custom = st.custom_path.trim_matches('/');
            let mut dir = base
                .join(config.uid.to_string())
                .join(config.vault_id.to_string());
            if !custom.is_empty() {
                dir = dir.join(custom);
            }
            let mut count = 0i64;
            let mut size = 0i64;
            for r in resources {
                let obj = if config.include_vault_name {
                    format!("{vault_name}/{}", r.path)
                } else {
                    r.path.clone()
                };
                let dest = safe_join(&dir, &obj)
                    .map_err(|e| app_err(ERR_BACKUP_TASK_FAILED, trace_id, Some(e.to_string())))?;
                if r.is_deleted {
                    let _ = std::fs::remove_file(&dest);
                    continue;
                }
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        app_err(
                            ERR_BACKUP_TASK_FAILED,
                            trace_id,
                            Some(format!("mkdir {}: {e}", parent.display())),
                        )
                    })?;
                }
                match (&r.content, &r.local_path) {
                    (Some(c), _) => std::fs::write(&dest, c.as_bytes()),
                    (None, Some(p)) => std::fs::copy(p, &dest).map(|_| ()),
                    _ => continue,
                }
                .map_err(|e| {
                    app_err(
                        ERR_BACKUP_TASK_FAILED,
                        trace_id,
                        Some(format!("SendContent {}: {e}", dest.display())),
                    )
                })?;
                count += 1;
                size += r.size;
            }
            Ok((count, size))
        }
        .await;
        match outcome {
            Ok((count, size)) => {
                let status = if resources.is_empty() {
                    STATUS_NO_UPDATE
                } else {
                    STATUS_SUCCESS
                };
                let msg = if resources.is_empty() { "No updates" } else { "Success" };
                update_history(pool, hist_id, status, msg, Some((count, size)), trace_id).await?;
            }
            Err(e) => {
                let msg = err_text(&e);
                update_history(pool, hist_id, STATUS_FAILED, &msg, None, trace_id).await?;
                errors.push(format!("storage {} ({}): {}", st.id, st.ty, msg));
            }
        }
    }
    if !errors.is_empty() {
        return Err(app_err(
            ERR_BACKUP_TASK_FAILED,
            trace_id,
            Some(format!("sync errors: {}", errors.join("; "))),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// backup_history 读写（对齐 `backup_repository.go` / `backup_service.go`）
// ---------------------------------------------------------------------------

/// `CreateHistory`(`backup_repository.go:265-280`)：`Save` 语义，
/// `created_at`/`updated_at` = now；`uid` 强制为当前用户。
#[allow(clippy::too_many_arguments)]
async fn create_history(
    pool: &sqlx::sqlite::SqlitePool,
    uid: i64,
    config_id: i64,
    storage_id: i64,
    ty: &str,
    start: &str,
    status: i64,
    file_count: i64,
    file_size: i64,
    file_path: &str,
    password: &str,
    trace_id: &str,
) -> FnsResult<i64> {
    let now = now_str();
    let res = sqlx::query(
        "INSERT INTO backup_history (uid, config_id, storage_id, type, start_time, end_time,
         status, file_size, file_count, message, file_path, password, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, '', ?, ?, ?, ?)",
    )
    .bind(uid)
    .bind(config_id)
    .bind(storage_id)
    .bind(ty)
    .bind(start)
    .bind(status)
    .bind(file_size)
    .bind(file_count)
    .bind(file_path)
    .bind(password)
    .bind(&now)
    .bind(&now)
    .execute(pool)
    .await
    .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    Ok(res.last_insert_rowid())
}

/// `updateHistory`(`backup_service.go:1175-1185`)：改 status/message/end_time
/// 并 `CreateHistory`（同 id 走 Save 更新）。`file_count`/`file_size` 只在
/// `syncFiles`:1067-1069 的 sync 收尾时覆盖。
async fn update_history(
    pool: &sqlx::sqlite::SqlitePool,
    id: i64,
    status: i64,
    msg: &str,
    counts: Option<(i64, i64)>,
    trace_id: &str,
) -> FnsResult<()> {
    let now = now_str();
    let sql = if counts.is_some() {
        "UPDATE backup_history SET status = ?, message = ?, end_time = ?,
         file_count = ?, file_size = ?, updated_at = ? WHERE id = ?"
    } else {
        "UPDATE backup_history SET status = ?, message = ?, end_time = ?, updated_at = ? WHERE id = ?"
    };
    let mut q = sqlx::query(sql).bind(status).bind(msg).bind(&now);
    if let Some((c, s)) = counts {
        q = q.bind(c).bind(s);
    }
    q.bind(&now).bind(id)
        .execute(pool)
        .await
        .map_err(|e| app_err(ERR_DB_QUERY, trace_id, Some(e.to_string())))?;
    Ok(())
}

/// `recordNoUpdateHistory`(`backup_service.go:1187-1209`)：每个 storage 一条
/// `status=5 NoUpdate` / message `No updates` / end_time=now。
async fn record_no_update(
    pool: &sqlx::sqlite::SqlitePool,
    config: &ConfigRow,
    storage_id: i64,
    start: &str,
    trace_id: &str,
) -> FnsResult<()> {
    let id = create_history(
        pool,
        config.uid,
        config.id,
        storage_id,
        &config.ty,
        start,
        STATUS_NO_UPDATE,
        0,
        0,
        "",
        "",
        trace_id,
    )
    .await?;
    update_history(pool, id, STATUS_NO_UPDATE, "No updates", None, trace_id).await
}

// ---------------------------------------------------------------------------
// 已知偏差（如实列出，不粉饰）
// ---------------------------------------------------------------------------
//
// 1. **存储后端**：只实现 `localfs`。`oss/s3/r2/minio/webdav` 走
//    `upload_archive`/`run_sync` 的显式失败分支（history 记 status=3、接口 494），
//    与 `src/routes/storage.rs::validate` 的策略一致。Go 的
//    `pkg/storage/storage.go:72-134` `NewClient` 有 6 个 SDK 实现。
// 2. **定时调度**：没有 `ExecuteTaskBackups`(`:447-489`) / `task_backup.go` 的
//    1min 轮询 / `NotifyUpdated` 30s 防抖(`:1211-1235`) / `runningTasks`
//    并发取消(`:536-570`)。`cron_strategy`/`cron_expression` 只存不解析，
//    `next_run_time` 除 `sync`→9999-12-31 外一律 NULL（Go `calculateNextRunTime`
//    `:493-526` 用 `robfig/cron` 算具体时刻）。
// 3. **retention**：`retention_days` 只存不用；Go `finishTask`:806-854 会按天数
//    删除旧 history 及远端文件（`-1` 表示只保留当前一次）。
// 4. **ZIP 密码**：`passwordMode=1/2` 只把值存进 config，不用于加密。Go 用
//    `yeka/zip` 的 StandardEncryption(`pkg/util/archive.go:70-77`)，本实现用
//    `zip` crate 的 deflate，产出的是**无密码 ZIP**（能打开、能解压、内容真实）。
//    `backup_history.password` 在 archive 路径恒为空串。
// 5. **`GET /api/backup/configs` 空表**：Go 的 `results` 是 nil slice，
//    `WithData(nil)` 输出 `data: null`；本实现输出 `data: []`。
// 6. **失败错误码**：Go `handleBackupSync` 返回的普通 error 经
//    `apperrors.ErrorResponse` 变成 300 + details（`:137-143`）；只有
//    `code.*` 类型才保留专用码。本实现把内部失败统一成 494
//    (`ErrorBackupTaskFailed`)，语义更准确但码值与 Go 的 300 不同；
//    校验类专用码 420/493/495/496/497/498/499/500 与 Go 一致。
// 7. **note 正文来源**：`forEachResource`:1119 用 `n.Content` 列。本 Rust
//    实现的正文实际在 `content.txt`，故 `note.content` 为空时回退读盘
//    （与 `src/routes/note.rs` 同源）；种子测试里 `note.content` 有值时直接用列。
// 8. **`sync` 的删除语义**：`syncFiles`:1018 的 `hasChanges` 与
//    `includeVaultName` 前缀已实现，但没有 Go 的「先全量检查变更再逐存储同步」
//    两阶段（`runSync`:738-747），也没有 `isDeleted` 的 tombstone 查询
//    （`note`/`file` 表的 `action='delete'` 行是否仍被 List 返回取决于 Go 仓储，
//    这里按表里的行处理）。
// 9. **ZIP 命名**：Go `:663` 精确到秒，同秒重复执行会覆盖同名文件；
//    本实现在目标目录已有同名文件时追加 `_<configId>_<nanos>`，
//    history 的 `filePath` 记录实际文件名（首次执行与 Go 命名逐字一致）。
// 10. **配置状态自愈**：Go `GetConfigs` 会 `reconcileLastStatusFromHistory`
//     (`:159-219`) 用 history 校正 `last_status`；本实现不校正，直接读列。
