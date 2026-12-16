//! REST 配置端点（P0-9）：`/api/setting`、`/api/settings`。
//!
//! 逐端点对齐 Go `internal/routers/api_router/handler_setting.go` 与
//! `internal/service/setting_service.go`：
//!
//! | 路由 | Go handler | 行 |
//! |---|---|---|
//! | `GET /api/setting` | `Get` | handler_setting.go:34 |
//! | `GET /api/settings` | `List` | 63 |
//! | `POST /api/setting` | `CreateOrUpdate` | 94 |
//! | `DELETE /api/setting` | `Delete` | 136 |
//! | `POST /api/setting/rename` | `Rename` | 172 |
//!
//! 存储：独立分库 `db_user_setting_<uid>.sqlite3`（Go 库键 `user_setting_`，
//! `dao.go:355`），表 `setting`；正文不入库，落
//! `storage/vault/u_<uid>/setting/s_<id>/content.txt`（`dao_helper.go:19`）。
//! setting 是 key-value：键 `(vault_id, path_hash)`，`content` 为 `.obsidian/*.json`
//! 片段字符串，`action` 区分 create/modify/delete。
//!
//! 通用语义：
//! - HTTP 恒 200，业务码在 body `code`。
//! - vault 白名单在参数校验前（对齐 Go 中间件顺序），受限令牌 315。
//! - 参数校验失败 305（`Res` 外壳）；service 层错误（420/470/471/301）走
//!   `apperrors.ErrorResponse` → `AppError` 外壳（无 `status`）。
//! - 写成功后广播 WS（`SettingSyncModify` / `SettingSyncDelete`），对齐
//!   `handler_setting.go:112/147/206`。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// `setting` 表一行（正文另取磁盘文件）。
pub(crate) struct SettingRow {
    pub(crate) id: i64,
    pub(crate) action: String,
    pub(crate) path: String,
    pub(crate) path_hash: String,
    pub(crate) content_hash: String,
    pub(crate) size: i64,
    pub(crate) ctime: i64,
    pub(crate) mtime: i64,
    pub(crate) updated_timestamp: i64,
    pub(crate) created_at: Option<String>,
    pub(crate) updated_at: Option<String>,
}

pub(crate) const SETTING_COLS: &str = "SELECT id, action, path, path_hash, content_hash, size, ctime, mtime, \
                            updated_timestamp, created_at, updated_at FROM setting";

pub(crate) fn row_to_setting(r: &sqlx::sqlite::SqliteRow) -> SettingRow {
    SettingRow {
        id: r.get("id"),
        action: r.try_get("action").unwrap_or_default(),
        path: r.try_get("path").unwrap_or_default(),
        path_hash: r.try_get("path_hash").unwrap_or_default(),
        content_hash: r.try_get("content_hash").unwrap_or_default(),
        size: r.try_get("size").unwrap_or(0),
        ctime: r.try_get("ctime").unwrap_or(0),
        mtime: r.try_get("mtime").unwrap_or(0),
        updated_timestamp: r.try_get("updated_timestamp").unwrap_or(0),
        created_at: r.try_get("created_at").ok().flatten(),
        updated_at: r.try_get("updated_at").ok().flatten(),
    }
}

pub(crate) async fn read_setting_content(state: &AppState, uid: i64, id: i64) -> String {
    tokio::fs::read_to_string(state.cfg().setting_content_path(uid, id))
        .await
        .unwrap_or_default()
}

pub(crate) async fn write_setting_content(
    state: &AppState,
    uid: i64,
    id: i64,
    content: &str,
    trace_id: &str,
) -> Result<(), FnsError> {
    let path = state.cfg().setting_content_path(uid, id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            FnsError::app_with_details(ERR_SERVER_INTERNAL, trace_id, vec![e.to_string()])
        })?;
    }
    tokio::fs::write(&path, content.as_bytes())
        .await
        .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, trace_id, vec![e.to_string()]))
}

/// 查 vault.id（仅已存在），缺失回 420（Go `MustGetID` → App 形状）。
async fn lookup_vault(
    state: &AppState,
    uid: i64,
    vault: &str,
    trace_id: &str,
) -> Result<i64, FnsError> {
    let pool = state.db.vault(uid).await.map_err(|e| {
        FnsError::app_with_details(ERR_SERVER_INTERNAL, trace_id, vec![e.to_string()])
    })?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(vault)
        .fetch_optional(&pool)
        .await
        .map_err(|e| app_db_err(trace_id, e))?;
    row.map(|r| r.get::<i64, _>("id"))
        .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, trace_id))
}

pub(crate) async fn fetch_by_path_hash(
    pool: &sqlx::sqlite::SqlitePool,
    vault_id: i64,
    path_hash: &str,
) -> Result<Option<SettingRow>, sqlx::Error> {
    let row = sqlx::query(&format!("{SETTING_COLS} WHERE vault_id = ? AND path_hash = ? LIMIT 1"))
        .bind(vault_id)
        .bind(path_hash)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(row_to_setting))
}

fn setting_dto(row: &SettingRow, content: &str) -> Value {
    json!({
        "id": row.id,
        "path": row.path,
        "pathHash": row.path_hash,
        "content": content,
        "contentHash": row.content_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
        "updatedAt": row.updated_at,
        "createdAt": row.created_at,
    })
}

pub(crate) fn app_db_err(trace_id: &str, e: impl std::fmt::Display) -> FnsError {
    FnsError::app_with_details(ERR_DB_QUERY, trace_id, vec![e.to_string()])
}

// ---------------------------------------------------------------------------
// GET /api/setting
// ---------------------------------------------------------------------------

pub async fn get_setting(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    enforce_vault_access(&auth, &vault)?;
    if vault.is_empty() {
        return Err(validation_error(&["vault"], zh_fields));
    }
    // Go 直接使用 params.PathHash（不推导）；缺省即按空串查。
    let path_hash = q.get("pathHash").cloned().unwrap_or_default();

    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .setting(auth.uid)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
    let row = fetch_by_path_hash(&pool, vault_id, &path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, &trace_id))?;
    let content = read_setting_content(&state, auth.uid, row.id).await;
    Ok(Json(res_body(SUCCESS, Some(setting_dto(&row, &content)), None)))
}

// ---------------------------------------------------------------------------
// GET /api/settings
// ---------------------------------------------------------------------------

pub async fn list_settings(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    enforce_vault_access(&auth, &vault)?;
    if vault.is_empty() {
        return Err(validation_error(&["vault"], zh_fields));
    }
    let keyword = q.get("keyword").cloned().unwrap_or_default();
    // 分页对齐 Go `GetPage/GetPageSize`：page<=0→1；pageSize<=0→10；上限 100。
    let page = q
        .get("page")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(1);
    let page_size = q
        .get("pageSize")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(10)
        .min(100);
    let offset = (page - 1) * page_size;

    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .setting(auth.uid)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;

    let like = format!("%{keyword}%");
    let total: i64 = sqlx::query(
        "SELECT COUNT(*) AS c FROM setting WHERE vault_id = ? AND action != 'delete' AND path LIKE ?",
    )
    .bind(vault_id)
    .bind(&like)
    .fetch_one(&pool)
    .await
    .map_err(|e| app_db_err(&trace_id, e))?
    .get("c");

    let rows = sqlx::query(&format!(
        "{SETTING_COLS} WHERE vault_id = ? AND action != 'delete' AND path LIKE ? \
         ORDER BY updated_at DESC LIMIT ? OFFSET ?"
    ))
    .bind(vault_id)
    .bind(&like)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&pool)
    .await
    .map_err(|e| app_db_err(&trace_id, e))?;

    let mut list: Vec<Value> = Vec::with_capacity(rows.len());
    for r in &rows {
        let row = row_to_setting(r);
        let content = read_setting_content(&state, auth.uid, row.id).await;
        list.push(setting_dto(&row, &content));
    }
    // Go：results 为 nil 切片时 `list` 序列化为 null。
    let list_value = if list.is_empty() {
        Value::Null
    } else {
        Value::Array(list)
    };
    let data = json!({
        "list": list_value,
        "pager": { "page": page, "pageSize": page_size, "totalRows": total },
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// POST /api/setting
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingUpsert {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    content_hash: String,
}

pub async fn create_or_update(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let body: SettingUpsert = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(e) => return Err(FnsError::with_details(ERR_INVALID_PARAMS, e.to_string())),
    };
    enforce_vault_access(&auth, &body.vault)?;
    if let Some(qv) = q.get("vault") {
        if qv != &body.vault {
            enforce_vault_access(&auth, qv)?;
        }
    }
    let mut missing: Vec<&str> = Vec::new();
    if body.vault.is_empty() {
        missing.push("vault");
    }
    if body.path.is_empty() {
        missing.push("path");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }

    let vault_id = lookup_vault(&state, auth.uid, &body.vault, &trace_id).await?;
    let pool = state
        .db
        .setting(auth.uid)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
    // Go handler 强制以 now 覆盖 ctime/mtime（handler_setting.go:109-110）。
    let now = now_millis();
    let now_s = now_str();
    let size = body.content.len() as i64;

    let existing = fetch_by_path_hash(&pool, vault_id, &body.path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;

    let id = if let Some(cur) = existing {
        // 已删除的记录复用为 create，否则 modify（setting_service.go ModifyOrCreate）。
        let action = if cur.action == "delete" { "create" } else { "modify" };
        sqlx::query(
            "UPDATE setting SET vault_id = ?, action = ?, path = ?, path_hash = ?, content_hash = ?,
             size = ?, mtime = ?, ctime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
        )
        .bind(vault_id)
        .bind(action)
        .bind(&body.path)
        .bind(&body.path_hash)
        .bind(&body.content_hash)
        .bind(size)
        .bind(now)
        .bind(now)
        .bind(now)
        .bind(&now_s)
        .bind(cur.id)
        .execute(&pool)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
        cur.id
    } else {
        let res = sqlx::query(
            "INSERT INTO setting (vault_id, action, rename, path, path_hash, content, content_hash,
             size, ctime, mtime, updated_timestamp, created_at, updated_at)
             VALUES (?, 'create', 0, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(vault_id)
        .bind(&body.path)
        .bind(&body.path_hash)
        .bind(&body.content_hash)
        .bind(size)
        .bind(now)
        .bind(now)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .execute(&pool)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
        res.last_insert_rowid()
    };
    write_setting_content(&state, auth.uid, id, &body.content, &trace_id).await?;

    let row = fetch_by_path_hash(&pool, vault_id, &body.path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, &trace_id))?;
    let dto = setting_dto(&row, &body.content);

    // 广播 SettingSyncModify（data 内含 vault，另有顶层 vault）：handler_setting.go:112-124。
    let broadcast_data = json!({
        "vault": body.vault,
        "path": row.path,
        "pathHash": row.path_hash,
        "content": body.content,
        "contentHash": row.content_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
    });
    crate::ws::broadcast_to_user(
        &state,
        auth.uid,
        "SettingSyncModify",
        &body.vault,
        broadcast_data,
        None,
    )
    .await;

    Ok(Json(res_body(SUCCESS, Some(dto), None)))
}

// ---------------------------------------------------------------------------
// DELETE /api/setting
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingDeleteBody {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
}

pub async fn delete_setting(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let body: SettingDeleteBody = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(e) => return Err(FnsError::with_details(ERR_INVALID_PARAMS, e.to_string())),
    };
    // DELETE 允许 query 携带 vault/path（对齐 API-EXTENSIONS 的 query 写法）。
    let vault = if body.vault.is_empty() {
        q.get("vault").cloned().unwrap_or_default()
    } else {
        body.vault.clone()
    };
    let path = if body.path.is_empty() {
        q.get("path").cloned().unwrap_or_default()
    } else {
        body.path.clone()
    };
    let path_hash = if body.path_hash.is_empty() {
        q.get("pathHash").cloned().unwrap_or_default()
    } else {
        body.path_hash.clone()
    };
    enforce_vault_access(&auth, &vault)?;
    let mut missing: Vec<&str> = Vec::new();
    if vault.is_empty() {
        missing.push("vault");
    }
    if path.is_empty() {
        missing.push("path");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }

    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .setting(auth.uid)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
    let cur = fetch_by_path_hash(&pool, vault_id, &path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, &trace_id))?;
    let now = now_millis();
    let now_s = now_str();
    sqlx::query(
        "UPDATE setting SET action = 'delete', content = '', content_hash = '', size = 0,
         updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(&now_s)
    .bind(cur.id)
    .execute(&pool)
    .await
    .map_err(|e| app_db_err(&trace_id, e))?;
    // Go `Update` 会把内容（此处为空串）写回文件。
    write_setting_content(&state, auth.uid, cur.id, "", &trace_id).await?;

    let row = fetch_by_path_hash(&pool, vault_id, &path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, &trace_id))?;
    let broadcast_data = json!({
        "path": row.path,
        "pathHash": row.path_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
    });
    // handler_setting.go:147-158（data 无 vault，仅顶层 vault）。
    crate::ws::broadcast_to_user(
        &state,
        auth.uid,
        "SettingSyncDelete",
        &vault,
        broadcast_data,
        None,
    )
    .await;

    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// POST /api/setting/rename
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingRenameBody {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    old_path: String,
    #[serde(default)]
    old_path_hash: String,
    #[serde(default)]
    new_path: String,
    #[serde(default)]
    new_path_hash: String,
}

pub async fn rename_setting(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let body: SettingRenameBody = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(e) => return Err(FnsError::with_details(ERR_INVALID_PARAMS, e.to_string())),
    };
    enforce_vault_access(&auth, &body.vault)?;
    let mut missing: Vec<&str> = Vec::new();
    if body.vault.is_empty() {
        missing.push("vault");
    }
    if body.old_path.is_empty() {
        missing.push("oldPath");
    }
    if body.new_path.is_empty() {
        missing.push("newPath");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }

    let vault_id = lookup_vault(&state, auth.uid, &body.vault, &trace_id).await?;
    let pool = state
        .db
        .setting(auth.uid)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;

    let old = fetch_by_path_hash(&pool, vault_id, &body.old_path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, &trace_id))?;
    let old_content = read_setting_content(&state, auth.uid, old.id).await;

    let existing_new = fetch_by_path_hash(&pool, vault_id, &body.new_path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
    if let Some(ref new) = existing_new {
        if new.action != "delete" {
            return Err(FnsError::app(ERR_SETTING_EXIST, &trace_id));
        }
    }

    let now = now_millis();
    let now_s = now_str();
    // 1. 旧行标记删除 + rename=1。
    sqlx::query(
        "UPDATE setting SET action = 'delete', rename = 1, updated_timestamp = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(now)
    .bind(&now_s)
    .bind(old.id)
    .execute(&pool)
    .await
    .map_err(|e| app_db_err(&trace_id, e))?;

    // 2. 新行：复用（已删除）或新建，保留原 ctime/mtime。
    let new_id = if let Some(new) = existing_new {
        sqlx::query(
            "UPDATE setting SET action = 'modify', path = ?, path_hash = ?, content_hash = ?,
             size = ?, ctime = ?, mtime = ?, rename = 0, updated_timestamp = ?, updated_at = ?
             WHERE id = ?",
        )
        .bind(&body.new_path)
        .bind(&body.new_path_hash)
        .bind(&old.content_hash)
        .bind(old.size)
        .bind(old.ctime)
        .bind(old.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(new.id)
        .execute(&pool)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
        new.id
    } else {
        let res = sqlx::query(
            "INSERT INTO setting (vault_id, action, rename, path, path_hash, content, content_hash,
             size, ctime, mtime, updated_timestamp, created_at, updated_at)
             VALUES (?, 'create', 0, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(vault_id)
        .bind(&body.new_path)
        .bind(&body.new_path_hash)
        .bind(&old.content_hash)
        .bind(old.size)
        .bind(old.ctime)
        .bind(old.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .execute(&pool)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?;
        res.last_insert_rowid()
    };
    write_setting_content(&state, auth.uid, new_id, &old_content, &trace_id).await?;

    let row = fetch_by_path_hash(&pool, vault_id, &body.new_path_hash)
        .await
        .map_err(|e| app_db_err(&trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, &trace_id))?;
    let dto = setting_dto(&row, &old_content);

    // 3. 广播：旧路径删除（handler_setting.go:199-208）+ 新路径 modify（209-222）。
    let del_data = json!({
        "path": body.old_path,
        "pathHash": body.old_path_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
    });
    crate::ws::broadcast_to_user(
        &state,
        auth.uid,
        "SettingSyncDelete",
        &body.vault,
        del_data,
        None,
    )
    .await;
    let mod_data = json!({
        "vault": body.vault,
        "path": row.path,
        "pathHash": row.path_hash,
        "content": old_content,
        "contentHash": row.content_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
    });
    crate::ws::broadcast_to_user(
        &state,
        auth.uid,
        "SettingSyncModify",
        &body.vault,
        mod_data,
        None,
    )
    .await;

    Ok(Json(res_body(SUCCESS, Some(dto), None)))
}
