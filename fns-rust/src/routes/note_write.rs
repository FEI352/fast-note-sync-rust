//! REST 笔记写端点（P0-2）与 REST 写入的 WS 广播（P0-3）。
//!
//! 逐端点对齐 Go `internal/routers/api_router/handler_note.go` 与
//! `internal/service/note_service.go`：
//!
//! | 路由 | Go handler | 行 |
//! |---|---|---|
//! | `DELETE /api/note` | `Delete` | handler_note.go:275 |
//! | `PUT /api/note/restore` | `Restore` | 348 |
//! | `PATCH /api/note/frontmatter` | `PatchFrontmatter` | 423 |
//! | `POST /api/note/append` | `Append` | 482 |
//! | `POST /api/note/prepend` | `Prepend` | 541 |
//! | `POST /api/note/replace` | `Replace` | 600 |
//! | `POST /api/note/rename` | `Rename` | 661 |
//! | `DELETE /api/note/recycle-clear` | `RecycleClear` | 859 |
//!
//! 通用语义：
//! - HTTP 恒 200，业务码在 `code`（`pkg/code/code.go:323-325`）。
//! - 参数绑定：Go `pkgapp.BindAndValid` → `gin.ShouldBind`（`pkg/app/form.go:74`）。
//!   实际调用面（WebGUI `frontend`、`docs/API-EXTENSIONS.md`）证据：
//!   JSON body 为主（`body: JSON.stringify`），DELETE /api/note 的 swagger 标注 query，
//!   而 API-EXTENSIONS 把 vault/path 放 query、其余放 body。为兼容两种写法，
//!   这里把 **JSON body 与 query 合并**（body 优先），并同样支持 form-urlencoded。
//! - vault 白名单：沿用 `create_or_update` 的「body/effective + query 双查」语义
//!   （Go 中间件 `RequestParam` 先于绑定，缺 vault 亦先 315）。
//! - RBAC：路径前缀 `/api/note*` + 非 GET/HEAD/OPTIONS → `note_w`
//!   （`internal/middleware/user_auth_token.go:105-125`），由 `AuthUser` 提取器统一处理，
//!   315 + `Permission denied: {path}`。
//! - 错误出口：service 层错误（420/430/431/442/443/301）走 `apperrors.ErrorResponse`
//!   → `AppError` 形状（无 `status`）；handler 层错误（305/315/444）走 `Res` 形状。
//!   与 `note.rs::create_or_update` 一致。
//! - 广播：REST 写成功后 `h.WSS.BroadcastToUser(uid, code.Success.WithData(note).WithVault(vault), action)`
//!   （`pkg/app/websocket.go:1860`），向该 uid 的全部 WS 连接扇出 `Action|Res`。
//!   REST 调用方不是 WS 连接 → `exclude=None`（无「自身」可排除），等价于把所有
//!   「其他设备」都通知到。消息形状由 `crate::ws::note_sync_modify_data` 统一构造，
//!   与 WS 下行 `NoteSyncModify` 完全一致（复用，不写两套）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::Row;

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::hash::{encode_hash32, validate_path};
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::{history, ws};

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

// ---------------------------------------------------------------------------
// 请求参数解析
// ---------------------------------------------------------------------------

/// 合并后的请求参数。body（JSON 或 form）优先，query 作为缺失字段的回退。
/// 对齐 Go `ShouldBind` 的「按 Content-Type 绑定」+ 现有 `create_or_update` 的
/// 「手动解析 body + query 双查 vault」白名单语义。
struct Req<'a> {
    body: Map<String, Value>,
    query: &'a HashMap<String, String>,
}

impl<'a> Req<'a> {
    fn parse(query: &'a HashMap<String, String>, body_bytes: &[u8]) -> Result<Self, FnsError> {
        let body = if body_bytes.is_empty() {
            Map::new()
        } else if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body_bytes) {
            m
        } else {
            // 兼容 application/x-www-form-urlencoded（Go `ShouldBind` 亦支持）。
            parse_form(body_bytes)
        };
        Ok(Self { body, query })
    }

    /// body 优先；否则取 query（字符串值）。
    fn val(&self, key: &str) -> Option<Value> {
        if let Some(v) = self.body.get(key) {
            return Some(v.clone());
        }
        self.query.get(key).map(|s| Value::String(s.clone()))
    }

    /// 原始 body 值（用于 `updates` / `remove` 这类必须来自 JSON body 的复合字段）。
    fn body_val(&self, key: &str) -> Option<&Value> {
        self.body.get(key)
    }

    fn string(&self, key: &str) -> String {
        match self.val(key) {
            Some(Value::String(s)) => s,
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(v) => v.to_string(),
            None => String::new(),
        }
    }

    fn bool(&self, key: &str) -> bool {
        match self.val(key) {
            Some(Value::Bool(b)) => b,
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            Some(Value::String(s)) => matches!(s.as_str(), "1" | "true" | "TRUE" | "True"),
            _ => false,
        }
    }

    /// 有效 vault：body 优先，回退 query。
    fn vault(&self) -> String {
        let b = self.body.get("vault").and_then(as_str).unwrap_or("");
        if !b.is_empty() {
            b.to_string()
        } else {
            self.query.get("vault").cloned().unwrap_or_default()
        }
    }

    /// vault 白名单双查（对齐 `note.rs::create_or_update`）。
    fn enforce_vault(&self, auth: &AuthUser) -> Result<(), FnsError> {
        let effective = self.vault();
        enforce_vault_access(auth, &effective)?;
        // body.vault 与 query.vault 同时存在且不同 → 对 query 值也做一次校验，
        // 防止用受白名单约束的 query 值绕过。
        let bv = self.body.get("vault").and_then(as_str).unwrap_or("");
        if !bv.is_empty() {
            if let Some(qv) = self.query.get("vault") {
                if qv != bv {
                    enforce_vault_access(auth, qv)?;
                }
            }
        }
        Ok(())
    }
}

fn as_str(v: &Value) -> Option<&str> {
    v.as_str()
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
        let decoded = percent_decode(v);
        map.insert(k.to_string(), Value::String(decoded));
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
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 对齐 Go `pkg/app/form.go` 的 `binding:"required"` 失败 → 305（Res 形状）。
fn require(req: &Req<'_>, fields: &[&str], zh_fields: bool) -> Result<(), FnsError> {
    let missing: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|f| req.string(f).is_empty())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(validation_error(&missing, zh_fields))
    }
}

// ---------------------------------------------------------------------------
// 公共 DB / 磁盘辅助
// ---------------------------------------------------------------------------

/// note 行（REST 写端点统一读取的列集合）。
struct NoteRow {
    id: i64,
    action: String,
    rename: i64,
    fid: i64,
    path: String,
    path_hash: String,
    content_hash: String,
    version: i64,
    size: i64,
    ctime: i64,
    mtime: i64,
    updated_timestamp: i64,
    created_at: Option<String>,
    updated_at: Option<String>,
    client_name: String,
    client_type: String,
    client_version: String,
}

const NOTE_COLS: &str = "id, action, rename, fid, path, path_hash, content_hash, version, size, \
                         ctime, mtime, updated_timestamp, created_at, updated_at, \
                         client_name, client_type, client_version";

impl NoteRow {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Self {
        Self {
            id: r.get("id"),
            action: r.get("action"),
            rename: r.get("rename"),
            fid: r.get("fid"),
            path: r.get("path"),
            path_hash: r.get("path_hash"),
            content_hash: r.get("content_hash"),
            version: r.get("version"),
            size: r.get("size"),
            ctime: r.get("ctime"),
            mtime: r.get("mtime"),
            updated_timestamp: r.get("updated_timestamp"),
            created_at: r.try_get("created_at").ok().flatten(),
            updated_at: r.try_get("updated_at").ok().flatten(),
            client_name: r.try_get("client_name").unwrap_or_default(),
            client_type: r.try_get("client_type").unwrap_or_default(),
            client_version: r.try_get("client_version").unwrap_or_default(),
        }
    }
}

/// 查 vault.id（仅已存在），缺失回 420。
///
/// 与 `note.rs::resolve_vault` 相同，但错误出口按各 service 直接透出：
/// Go service 的 `MustGetID` 返回 `code.Error` → `apperrors.ErrorResponse` → App 形状 420。
async fn lookup_vault(
    state: &AppState,
    uid: i64,
    vault: &str,
    trace_id: &str,
) -> Result<i64, FnsError> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, trace_id, vec![e.to_string()]))?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(vault)
        .fetch_optional(&pool)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, trace_id, vec![e.to_string()]))?;
    row.map(|r| r.get::<i64, _>("id"))
        .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, trace_id))
}

fn app_err(code: i32, trace_id: &str) -> FnsError {
    FnsError::app(code, trace_id)
}

fn db_err(trace_id: &str, e: impl std::fmt::Display) -> FnsError {
    FnsError::app_with_details(ERR_DB_QUERY, trace_id, vec![e.to_string()])
}

/// 按 `path_hash` 取一行。`Recycle` 语义对齐 `note_repository.go:284-302`：
/// - `is_recycle=true` → `action='delete' AND rename=0`（回收站）
/// - `is_recycle=false` → `action != 'delete'`（正常笔记）
/// - `all=true` → 不过滤 action（对齐 `GetAllByPathHash`，rename 用）
async fn find_note(
    pool: &sqlx::sqlite::SqlitePool,
    vault_id: i64,
    path_hash: &str,
    mode: FindMode,
) -> Result<Option<NoteRow>, sqlx::Error> {
    let clause = match mode {
        FindMode::Active => "AND action != 'delete'",
        FindMode::Recycle => "AND action = 'delete' AND rename = 0",
        FindMode::All => "",
    };
    let sql = format!(
        "SELECT {NOTE_COLS} FROM note WHERE vault_id = ? AND path_hash = ? {clause} LIMIT 1"
    );
    sqlx::query(&sql)
        .bind(vault_id)
        .bind(path_hash)
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| NoteRow::from_row(&r)))
}

#[derive(Clone, Copy)]
enum FindMode {
    Active,
    Recycle,
    All,
}

fn read_content(state: &AppState, uid: i64, note_id: i64) -> Result<String, FnsError> {
    std::fs::read_to_string(state.cfg().note_content_path(uid, note_id))
        .map_err(|e| FnsError::with_details(ERR_SERVER_INTERNAL, format!("note content file: {e}")))
}

fn write_content(state: &AppState, uid: i64, note_id: i64, content: &str) -> Result<(), FnsError> {
    let path = state.cfg().note_content_path(uid, note_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| FnsError::with_details(ERR_SERVER_INTERNAL, format!("mkdir: {e}")))?;
    }
    std::fs::write(&path, content.as_bytes())
        .map_err(|e| FnsError::with_details(ERR_SERVER_INTERNAL, format!("write content: {e}")))
}

/// REST 响应 / 广播共用的 `NoteDTO` data（`note.rs::create_or_update` 同形状）。
fn note_dto(n: &NoteRow, content: &str, client_type: &str) -> Value {
    json!({
        "id": n.id,
        "path": n.path,
        "pathHash": n.path_hash,
        "content": content,
        "contentHash": n.content_hash,
        "version": n.version,
        "ctime": n.ctime,
        "mtime": n.mtime,
        "size": n.size,
        "clientName": n.client_name,
        "clientType": client_type,
        "clientVersion": n.client_version,
        "lastTime": n.updated_timestamp,
        "updatedAt": n.updated_at.clone().map(Value::String).unwrap_or(Value::Null),
        "createdAt": n.created_at.clone().map(Value::String).unwrap_or(Value::Null),
    })
}

/// 广播 `NoteSyncModify`。
///
/// data 由 [`ws::note_sync_modify_data`] 构造——与 WS 下行 `NoteSyncModify`
/// （`ws.rs::modify()`、写通道广播、内联 re-push）**同一形状、同一构造函数**，
/// 满足「不写两套」。REST 响应体仍是完整 `NoteDTO`（对齐 Go），但 WS 广播统一用
/// 同步消息形状（Go `dto.NoteSyncModifyMessage`，`note_dto_ws.go:19-27`）。
/// 帧外壳同样走 `ws::broadcast_to_user` → `ws::sync_frame`（`res_body` + vault + 前缀）。
///
/// 已知偏差（见交付报告）：Go REST `BroadcastToUser` 把响应体的完整 `NoteDTO`
/// 直接作为广播 data（`handler_note.go:263`），是此同步消息形状的超集；本实现按
/// 任务书「形状与 WS 下行完全一致」的要求发射同步消息形状，客户端消费的字段
/// （path/pathHash/content/contentHash/ctime/mtime/lastTime + vault）全部具备。
async fn broadcast_modify(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    n: &NoteRow,
    content: &str,
    _client_type: &str,
) {
    ws::broadcast_to_user(
        state,
        uid,
        ws::ACT_NOTE_SYNC_MODIFY,
        vault,
        ws::note_sync_modify_data(
            &n.path,
            &n.path_hash,
            content,
            &n.content_hash,
            n.ctime,
            n.mtime,
            n.updated_timestamp,
        ),
        None,
    )
    .await;
}

/// 内容修改类端点共用的落库函数。
///
/// 对齐 `note_service.go` 的 `PatchFrontmatter/AppendContent/PrependContent/ReplaceContent`
/// → `ModifyOrCreate(..., mtimeCheck=false)`：
/// - 已存在行（`action != 'delete'`）：写 `action='modify'`、`rename=0`、`version++`、
///   刷新 `content_hash/size/path/path_hash/mtime/ctime/updated_timestamp/updated_at`、
///   client 信息；正文写磁盘（DB 不存正文，`note_repository.go:417`）。
/// - mtime 用 `now`，ctime 保留旧值；`content_hash = encode_hash32(new_content)`。
/// - 返回更新后的 `NoteRow`（供响应与广播）。
#[allow(clippy::too_many_arguments)]
async fn persist_content(
    state: &Arc<AppState>,
    pool: &sqlx::sqlite::SqlitePool,
    uid: i64,
    trace_id: &str,
    n: &NoteRow,
    new_content: &str,
    client_type: &str,
) -> Result<(NoteRow, String), FnsError> {
    let new_hash = encode_hash32(new_content);
    let size = new_content.as_bytes().len() as i64;
    let now = now_millis();
    let now_s = now_str();
    let version = n.version + 1;

    sqlx::query(
        "UPDATE note SET path = ?, path_hash = ?, action = 'modify', rename = 0,
         content_hash = ?, size = ?, mtime = ?, ctime = ?, version = ?,
         updated_timestamp = ?, updated_at = ?, client_type = ?, client_version = ''
         WHERE id = ?",
    )
    .bind(&n.path)
    .bind(&n.path_hash)
    .bind(&new_hash)
    .bind(size)
    .bind(now)
    .bind(n.ctime)
    .bind(version)
    .bind(now)
    .bind(&now_s)
    .bind(client_type)
    .bind(n.id)
    .execute(pool)
    .await
    .map_err(|e| db_err(trace_id, e))?;

    write_content(state, uid, n.id, new_content)?;
    history::schedule(Arc::clone(state), uid, n.id);
    // 重新读行以拿到准确时间戳（与 Go `Update` 回写一致）。
    let updated = find_note_by_id(pool, n.id)
        .await
        .map_err(|e| db_err(trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, trace_id))?;
    Ok((updated, new_content.to_string()))
}

async fn find_note_by_id(
    pool: &sqlx::sqlite::SqlitePool,
    id: i64,
) -> Result<Option<NoteRow>, sqlx::Error> {
    let sql = format!("SELECT {NOTE_COLS} FROM note WHERE id = ? LIMIT 1");
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| NoteRow::from_row(&r)))
}

// ---------------------------------------------------------------------------
// 各端点
// ---------------------------------------------------------------------------

/// `DELETE /api/note`（Go handler_note.go:275）
///
/// 软删除：`action='delete'` + `rename=0`，正文保留
/// （`note_service.go:531` + `note_repository.go:474` UpdateDelete）。
/// 预检查 `Get(...isRecycle=false)`，不存在 / 已删除 → 430。
/// 成功后广播 `NoteSyncDelete`（handler_note.go:347）。
pub async fn delete_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = non_empty_or_hash(req.string("pathHash"), &path);
    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;

    let n = find_note(&pool, vault_id, &path_hash, FindMode::Active)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;

    let now = now_millis();
    let now_s = now_str();
    sqlx::query(
        "UPDATE note SET action = 'delete', rename = 0, client_name = '', client_type = ?,
         client_version = '', mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&auth.client_type)
    .bind(n.mtime)
    .bind(now)
    .bind(&now_s)
    .bind(n.id)
    .execute(&pool)
    .await
    .map_err(|e| db_err(&trace_id, e))?;

    let content = read_content(&state, auth.uid, n.id)?;
    let updated = find_note_by_id(&pool, n.id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;
    history::schedule(state.clone(), auth.uid, n.id);

    // Go：BroadcastToUser(..., "NoteSyncDelete")，data 为 NoteDTO。
    // 这里沿用 WS `NoteDelete` 广播的 data 形状（path/pathHash/ctime/mtime/size/lastTime），
    // 帧外壳一致；见文件头「广播」说明。
    ws::broadcast_to_user(
        &state,
        auth.uid,
        ws::ACT_NOTE_SYNC_DELETE,
        &vault,
        json!({
            "path": updated.path,
            "pathHash": updated.path_hash,
            "ctime": updated.ctime,
            "mtime": updated.mtime,
            "size": updated.size,
            "lastTime": updated.updated_timestamp,
        }),
        None,
    )
    .await;

    Ok(Json(res_body(
        SUCCESS,
        Some(note_dto(&updated, &content, &auth.client_type)),
        None,
    )))
}

/// `PUT /api/note/restore`（Go handler_note.go:348）
///
/// 预检查 `Get(...isRecycle=true)`：回收站中不存在或 `action != 'delete'` → 430。
/// 恢复：`action='modify'`、`rename=0`、`mtime=now`、`updated_timestamp=now`
/// （`note_service.go:590` + `UpdateDelete`）。正文保留。
/// 成功后广播 `NoteSyncModify`（handler_note.go:410）。
pub async fn restore_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = non_empty_or_hash(req.string("pathHash"), &path);
    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;

    let n = find_note(&pool, vault_id, &path_hash, FindMode::Recycle)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;
    if n.action != "delete" {
        return Err(app_err(ERR_NOTE_NOT_FOUND, &trace_id));
    }

    let now = now_millis();
    let now_s = now_str();
    sqlx::query(
        "UPDATE note SET action = 'modify', rename = 0, client_name = '', client_type = ?,
         client_version = '', mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&auth.client_type)
    .bind(now)
    .bind(now)
    .bind(&now_s)
    .bind(n.id)
    .execute(&pool)
    .await
    .map_err(|e| db_err(&trace_id, e))?;

    let content = read_content(&state, auth.uid, n.id)?;
    let updated = find_note_by_id(&pool, n.id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;
    history::schedule(state.clone(), auth.uid, n.id);

    broadcast_modify(&state, auth.uid, &vault, &updated, &content, &auth.client_type).await;

    Ok(Json(res_body(
        SUCCESS,
        Some(note_dto(&updated, &content, &auth.client_type)),
        None,
    )))
}

fn non_empty_or_hash(v: String, path: &str) -> String {
    if v.is_empty() {
        encode_hash32(path)
    } else {
        v
    }
}

/// 内容编辑类端点（frontmatter/append/prepend/replace）的公共前置。
///
/// 对齐各 service：`MustGetID` → `GetByPathHash`（`action != 'delete'`）→ 430。
/// 返回解析后的有效 note 行与磁盘正文。
async fn prepare_content_edit(
    state: &Arc<AppState>,
    auth: &AuthUser,
    trace_id: &str,
    req: &Req<'_>,
) -> Result<(String, String, i64, sqlx::sqlite::SqlitePool, NoteRow, String), FnsError> {
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = non_empty_or_hash(req.string("pathHash"), &path);
    let vault_id = lookup_vault(state, auth.uid, &vault, trace_id).await?;
    let pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| db_err(trace_id, e))?;
    let n = find_note(&pool, vault_id, &path_hash, FindMode::Active)
        .await
        .map_err(|e| db_err(trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, trace_id))?;
    let content = read_content(state, auth.uid, n.id)?;
    Ok((vault, path, vault_id, pool, n, content))
}

/// 完成内容编辑：`persist_content` → 广播 → 响应。
async fn finish_content_edit(
    state: &Arc<AppState>,
    pool: &sqlx::sqlite::SqlitePool,
    auth: &AuthUser,
    trace_id: &str,
    vault: &str,
    n: &NoteRow,
    new_content: &str,
) -> FnsResult<Json<Value>> {
    let (updated, content) =
        persist_content(state, pool, auth.uid, trace_id, n, new_content, &auth.client_type).await?;
    broadcast_modify(state, auth.uid, vault, &updated, &content, &auth.client_type).await;
    Ok(Json(res_body(
        SUCCESS,
        Some(note_dto(&updated, &content, &auth.client_type)),
        None,
    )))
}

/// `PATCH /api/note/frontmatter`（Go handler_note.go:423）
///
/// 对齐 `note_service.go:1060`：`ParseFrontmatter` → `MergeFrontmatter(updates, remove)`
/// → `ReconstructContent` → `ModifyOrCreate`。YAML 解析/序列化对齐 Go `gopkg.in/yaml.v3`
/// （`pkg/util/frontmatter.go`）；解析失败按 Go 语义「当作无 frontmatter」。
pub async fn patch_frontmatter(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path"], zh_fields)?;
    let (vault, _path, _vault_id, pool, n, content) =
        prepare_content_edit(&state, &auth, &trace_id, &req).await?;

    let (yaml_data, body) = parse_frontmatter(&content);
    let mut merged = yaml_data;
    if let Some(Value::Object(updates)) = req.body_val("updates") {
        for (k, v) in updates {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(Value::Array(remove)) = req.body_val("remove") {
        for k in remove {
            if let Some(s) = k.as_str() {
                merged.remove(s);
            }
        }
    }
    let new_content = reconstruct_content(&merged, &body);
    finish_content_edit(&state, &pool, &auth, &trace_id, &vault, &n, &new_content).await
}

/// `POST /api/note/append`（Go handler_note.go:482 / service.go:1107）
/// `newContent = old + params.Content`，`content` 必填。
pub async fn append_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path", "content"], zh_fields)?;
    let (vault, _path, _vault_id, pool, n, content) =
        prepare_content_edit(&state, &auth, &trace_id, &req).await?;
    let new_content = format!("{content}{}", req.string("content"));
    finish_content_edit(&state, &pool, &auth, &trace_id, &vault, &n, &new_content).await
}

/// `POST /api/note/prepend`（Go handler_note.go:541 / service.go:1147）
/// 有 frontmatter 时在其后插入正文，否则插到开头。
pub async fn prepend_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path", "content"], zh_fields)?;
    let (vault, _path, _vault_id, pool, n, content) =
        prepare_content_edit(&state, &auth, &trace_id, &req).await?;
    let (yaml_data, body, has_frontmatter) = parse_frontmatter_with_flag(&content);
    let new_body = format!("{}{}", req.string("content"), body);
    let new_content = if has_frontmatter {
        reconstruct_content(&yaml_data, &new_body)
    } else {
        new_body
    };
    finish_content_edit(&state, &pool, &auth, &trace_id, &vault, &n, &new_content).await
}

/// `POST /api/note/replace`（Go handler_note.go:600 / service.go:1200）
///
/// 支持纯文本 / 正则、`all`、`failIfNoMatch`。响应 `data` 为
/// `NoteReplaceResponse{matchCount, note}`（不是裸 NoteDTO）。
/// 无变化时不写库，但仍广播（Go：result.Note 非 nil 即广播）。
pub async fn replace_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path", "find"], zh_fields)?;
    let (vault, _path, _vault_id, pool, n, content) =
        prepare_content_edit(&state, &auth, &trace_id, &req).await?;

    let find = req.string("find");
    let replace = req.string("replace");
    let all = req.bool("all");
    let fail_if_no_match = req.bool("failIfNoMatch");
    let is_regex = req.bool("regex");

    let (match_count, new_content) = if is_regex {
        let re = regex::Regex::new(&find)
            .map_err(|e| FnsError::app_with_details(ERR_INVALID_REGEX, &trace_id, vec![e.to_string()]))?;
        let count = re.find_iter(&content).count();
        let replaced = if all {
            re.replace_all(&content, replace.as_str()).into_owned()
        } else if let Some(m) = re.find(&content) {
            let mut s = String::with_capacity(content.len());
            s.push_str(&content[..m.start()]);
            s.push_str(&replace);
            s.push_str(&content[m.end()..]);
            s
        } else {
            content.clone()
        };
        (count, replaced)
    } else {
        let count = content.matches(&find).count();
        let replaced = if all {
            content.replace(&find, &replace)
        } else if let Some(pos) = content.find(&find) {
            let mut s = String::with_capacity(content.len());
            s.push_str(&content[..pos]);
            s.push_str(&replace);
            s.push_str(&content[pos + find.len()..]);
            s
        } else {
            content.clone()
        };
        (count, replaced)
    };

    if match_count == 0 && fail_if_no_match {
        return Err(app_err(ERR_NO_MATCH_FOUND, &trace_id));
    }

    let (updated, final_content, note_value) = if new_content == content {
        // Go：无变化提前返回，`note` 为原 note DTO。
        (n.clone_row(), content.clone(), note_dto(&n, &content, &auth.client_type))
    } else {
        let (u, c) =
            persist_content(&state, &pool, auth.uid, &trace_id, &n, &new_content, &auth.client_type)
                .await?;
        let dto = note_dto(&u, &c, &auth.client_type);
        (u, c, dto)
    };

    // Go handler：result.Note != nil 才广播。此处恒非 nil。
    broadcast_modify(&state, auth.uid, &vault, &updated, &final_content, &auth.client_type).await;

    Ok(Json(res_body(
        SUCCESS,
        Some(json!({ "matchCount": match_count, "note": note_value })),
        None,
    )))
}

impl NoteRow {
    fn clone_row(&self) -> NoteRow {
        NoteRow {
            id: self.id,
            action: self.action.clone(),
            rename: self.rename,
            fid: self.fid,
            path: self.path.clone(),
            path_hash: self.path_hash.clone(),
            content_hash: self.content_hash.clone(),
            version: self.version,
            size: self.size,
            ctime: self.ctime,
            mtime: self.mtime,
            updated_timestamp: self.updated_timestamp,
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            client_name: self.client_name.clone(),
            client_type: self.client_type.clone(),
            client_version: self.client_version.clone(),
        }
    }
}

/// `POST /api/note/rename`（Go handler_note.go:661 / service.go:653）
///
/// 校验路径（`ValidatePath` 新旧都检）、目标存在有效笔记 → 431、
/// 旧笔记不存在 → 430。旧行软删 `rename=1`；新行 create/复用已删除目标行，
/// 复制正文/哈希/版本，保留旧 mtime/ctime。广播 `NoteSyncRename`。
pub async fn rename_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path", "oldPath"], zh_fields)?;
    let new_path_raw = req.string("path");
    let old_path_raw = req.string("oldPath");
    if !validate_path(&new_path_raw) || !validate_path(&old_path_raw) {
        return Err(FnsError::new(ERR_INVALID_PATH));
    }
    let new_path = new_path_raw.trim_matches('/').to_string();
    let old_path = old_path_raw.trim_matches('/').to_string();
    let new_hash = non_empty_or_hash(req.string("pathHash"), &new_path);
    let old_hash = non_empty_or_hash(req.string("oldPathHash"), &old_path);
    let vault = req.vault();

    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;

    // 1. 目标路径：存在且未删除 → 431（service.go:672 `ErrorNoteExist`）。
    let target = find_note(&pool, vault_id, &new_hash, FindMode::All)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    if let Some(t) = &target {
        if t.action != "delete" {
            return Err(app_err(ERR_NOTE_EXIST, &trace_id));
        }
    }

    // 2. 旧笔记必须存在且未删除 → 430。
    let old = find_note(&pool, vault_id, &old_hash, FindMode::Active)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;
    let old_content = read_content(&state, auth.uid, old.id)?;

    let now = now_millis();
    let now_s = now_str();

    // 3. 旧行：软删 + rename=1。
    sqlx::query(
        "UPDATE note SET action = 'delete', rename = 1, client_name = '', client_type = ?,
         client_version = '', updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&auth.client_type)
    .bind(now)
    .bind(&now_s)
    .bind(old.id)
    .execute(&pool)
    .await
    .map_err(|e| db_err(&trace_id, e))?;

    // 4. 复用已删除目标行 / 新建行；复制正文、哈希、版本；保留 mtime/ctime。
    let new_id = if let Some(t) = &target {
        sqlx::query(
            "UPDATE note SET action = 'create', rename = 0, path = ?, path_hash = ?,
             content_hash = ?, version = ?, mtime = ?, ctime = ?, client_name = '',
             client_type = ?, client_version = '', updated_timestamp = ?, updated_at = ?,
             size = ? WHERE id = ?",
        )
        .bind(&new_path)
        .bind(&new_hash)
        .bind(&old.content_hash)
        .bind(old.version)
        .bind(old.mtime)
        .bind(old.ctime)
        .bind(&auth.client_type)
        .bind(now)
        .bind(&now_s)
        .bind(old.size)
        .bind(t.id)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
        t.id
    } else {
        let res = sqlx::query(
            "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
             content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime,
             mtime, updated_timestamp, created_at, updated_at, client_type, client_version)
             VALUES (?, 'create', 0, ?, ?, ?, '', ?, '', '', ?, ?, ?, ?, ?, ?, ?, ?, ?, '')",
        )
        .bind(vault_id)
        .bind(old.fid)
        .bind(&new_path)
        .bind(&new_hash)
        .bind(&old.content_hash)
        .bind(old.version)
        .bind("")
        .bind(old.size)
        .bind(old.ctime)
        .bind(old.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .bind(&auth.client_type)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
        res.last_insert_rowid()
    };
    write_content(&state, auth.uid, new_id, &old_content)?;
    history::schedule(state.clone(), auth.uid, new_id);

    let new_note = find_note_by_id(&pool, new_id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;
    let data = note_dto(&new_note, &old_content, &auth.client_type);

    // Go handler_note.go:727：BroadcastToUser(..., NoteSyncRenameMessage, "NoteSyncRename")。
    ws::broadcast_to_user(
        &state,
        auth.uid,
        ws::ACT_NOTE_SYNC_RENAME,
        &vault,
        json!({
            "path": new_note.path,
            "pathHash": new_note.path_hash,
            "contentHash": new_note.content_hash,
            "ctime": new_note.ctime,
            "mtime": new_note.mtime,
            "size": new_note.size,
            "lastTime": new_note.updated_timestamp,
            "oldPath": old.path,
            "oldPathHash": old.path_hash,
        }),
        None,
    )
    .await;

    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `DELETE /api/note/recycle-clear`（Go handler_note.go:859 / service.go:1339）
///
/// `path` 为空清全部，否则按 `pathHash` 清一条。实现为把回收站行
/// `action='delete' AND rename=0` 的 `rename` 置 2（永久删除标记），
/// 对齐 `note_repository.go:1108` `RecycleClear`。**无广播**（Go handler 未调用
/// BroadcastToUser）。响应 `code.Success` 无 data。
pub async fn recycle_clear(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes)?;
    req.enforce_vault(&auth)?;
    require(&req, &["vault"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = if path.is_empty() {
        req.string("pathHash")
    } else {
        non_empty_or_hash(req.string("pathHash"), &path)
    };
    let vault_id = lookup_vault(&state, auth.uid, &vault, &trace_id).await?;
    let pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;

    let now = now_millis();
    let now_s = now_str();
    if path_hash.is_empty() {
        sqlx::query(
            "UPDATE note SET rename = 2, updated_timestamp = ?, updated_at = ?
             WHERE vault_id = ? AND action = 'delete' AND rename = 0",
        )
        .bind(now)
        .bind(&now_s)
        .bind(vault_id)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    } else {
        sqlx::query(
            "UPDATE note SET rename = 2, updated_timestamp = ?, updated_at = ?
             WHERE vault_id = ? AND action = 'delete' AND rename = 0 AND path_hash = ?",
        )
        .bind(now)
        .bind(&now_s)
        .bind(vault_id)
        .bind(&path_hash)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    }

    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// YAML frontmatter（对齐 Go pkg/util/frontmatter.go + yaml.v3）
// ---------------------------------------------------------------------------

/// 解析 frontmatter。返回 (yaml map, body)。
/// 与 Go 一致：仅当内容以 `---\n` / `---\r\n` 开头且存在 `\n---` 结束分隔符、
/// 且 YAML 可解析为 `map[string]interface{}` 时才视为有 frontmatter；
/// 否则返回 (空 map, 原文)。
fn parse_frontmatter(content: &str) -> (Map<String, Value>, String) {
    let (m, body, _) = parse_frontmatter_with_flag(content);
    (m, body)
}

fn parse_frontmatter_with_flag(content: &str) -> (Map<String, Value>, String, bool) {
    if content.is_empty() {
        return (Map::new(), content.to_string(), false);
    }
    let start_offset = if content.starts_with("---\n") {
        4usize
    } else if content.starts_with("---\r\n") {
        5usize
    } else {
        return (Map::new(), content.to_string(), false);
    };
    let rest = &content[start_offset..];
    let Some(end_index) = rest.find("\n---") else {
        return (Map::new(), content.to_string(), false);
    };
    let yaml_end = if end_index > 0 && rest.as_bytes()[end_index - 1] == b'\r' {
        end_index - 1
    } else {
        end_index
    };
    let yaml_content = &rest[..yaml_end];
    let delimiter_end = end_index + "\n---".len();
    let post = &rest[delimiter_end..];
    let body_offset = if post.starts_with("\r\n") {
        2
    } else if post.starts_with('\n') {
        1
    } else {
        0
    };
    let body = rest[delimiter_end + body_offset..].to_string();

    // Go `yaml.Unmarshal` 到 `map[string]interface{}`：空 YAML 得到空 map 且无错误，
    // 仍视为「有 frontmatter」（随后 ReconstructContent 遇到空 map 会只返回 body）。
    if yaml_content.trim().is_empty() {
        return (Map::new(), body, true);
    }
    let parsed: serde_yaml::Value = match serde_yaml::from_str(yaml_content) {
        Ok(v) => v,
        Err(_) => return (Map::new(), content.to_string(), false),
    };
    let map = match parsed {
        serde_yaml::Value::Mapping(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                if let serde_yaml::Value::String(key) = k {
                    out.insert(key, yaml_to_json(v));
                }
            }
            out
        }
        _ => return (Map::new(), content.to_string(), false),
    };
    (map, body, true)
}

fn yaml_to_json(v: serde_yaml::Value) -> Value {
    match v {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(b) => Value::Bool(b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!(i)
            } else if let Some(f) = n.as_f64() {
                json!(f)
            } else {
                Value::Null
            }
        }
        serde_yaml::Value::String(s) => Value::String(s),
        serde_yaml::Value::Sequence(seq) => {
            Value::Array(seq.into_iter().map(yaml_to_json).collect())
        }
        serde_yaml::Value::Mapping(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                if let serde_yaml::Value::String(key) = k {
                    out.insert(key, yaml_to_json(v));
                }
            }
            Value::Object(out)
        }
        serde_yaml::Value::Tagged(t) => yaml_to_json(t.value),
    }
}

/// 重建内容。对齐 `ReconstructContent`：map 为空时只返回 body；
/// 否则 `---\n<yaml>---\n<body>`（yaml.v3 Marshal 在末尾自带换行）。
fn reconstruct_content(yaml_data: &Map<String, Value>, body: &str) -> String {
    if yaml_data.is_empty() {
        return body.to_string();
    }
    let mut ymap = serde_yaml::Mapping::new();
    for (k, v) in yaml_data {
        ymap.insert(serde_yaml::Value::String(k.clone()), json_to_yaml(v));
    }
    let yaml_bytes = match serde_yaml::to_string(&serde_yaml::Value::Mapping(ymap)) {
        Ok(s) => s,
        Err(_) => return body.to_string(),
    };
    format!("---\n{yaml_bytes}---\n{body}")
}

fn json_to_yaml(v: &Value) -> serde_yaml::Value {
    match v {
        Value::Null => serde_yaml::Value::Null,
        Value::Bool(b) => serde_yaml::Value::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_yaml::Value::Number(i.into())
            } else if let Some(f) = n.as_f64() {
                serde_yaml::Value::Number(serde_yaml::Number::from(f))
            } else {
                serde_yaml::Value::Null
            }
        }
        Value::String(s) => serde_yaml::Value::String(s.clone()),
        Value::Array(a) => {
            serde_yaml::Value::Sequence(a.iter().map(json_to_yaml).collect())
        }
        Value::Object(m) => {
            let mut out = serde_yaml::Mapping::new();
            for (k, v) in m {
                out.insert(serde_yaml::Value::String(k.clone()), json_to_yaml(v));
            }
            serde_yaml::Value::Mapping(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontmatter_roundtrip() {
        // 注意：serde_json::Map 是 BTreeMap（键按字典序），与 Go yaml.v3 的 map 排序一致；
        // 因此重建后的键顺序/缩进可能与手写原文不同，这里只验证「解析 → 重建 → 再解析」
        // 语义无损，而非逐字节等于原文。
        let content = "---\ntitle: Hello\ntags:\n  - a\n  - b\n---\n# Body\n";
        let (m, body, has) = parse_frontmatter_with_flag(content);
        assert!(has);
        assert_eq!(m["title"], json!("Hello"));
        assert_eq!(m["tags"], json!(["a", "b"]));
        assert_eq!(body, "# Body\n");
        let rebuilt = reconstruct_content(&m, &body);
        let (m2, body2, has2) = parse_frontmatter_with_flag(&rebuilt);
        assert!(has2);
        assert_eq!(m2, m);
        assert_eq!(body2, body);
    }

    #[test]
    fn no_frontmatter() {
        let (m, body, has) = parse_frontmatter_with_flag("# just body\n");
        assert!(!has);
        assert!(m.is_empty());
        assert_eq!(body, "# just body\n");
        assert_eq!(reconstruct_content(&m, &body), "# just body\n");
    }

    #[test]
    fn empty_map_drops_frontmatter() {
        let mut m = Map::new();
        assert_eq!(reconstruct_content(&m, "body"), "body");
        m.insert("k".into(), json!("v"));
        let c = reconstruct_content(&m, "body");
        assert!(c.starts_with("---\n"));
        assert!(c.ends_with("---\nbody"));
    }
}
