//! 笔记历史端点（P0-11）。
//!
//! 对齐 Go：
//! - `GET /api/note/history?id=` → `handler_note_history.go:48` `Get`，
//!   `note_history_service.go:105-133` `domainToDTO`（`diffs` =
//!   `DiffMain(history.Content, PatchApply(history.Content, diff_patch))`）；
//! - `GET /api/note/histories` → `handler_note_history.go:94` `List`，
//!   `note_history_service.go:180-225` `List`（按 `version DESC` 分页）；
//! - `PUT /api/note/history/restore` → `handler_note_history.go:156` `Restore`，
//!   `note_history_service.go:330-430` `RestoreFromHistory`（补丁应用到历史正文
//!   → 更新笔记 → 广播 `NoteSyncModify`）。
//!
//! 历史正文/补丁读取优先 `storage/vault/u_<uid>/history/h_<id>/{content.txt,diff.patch}`
//! （Go 生产布局），文件缺失时回退 DB 列（Rust 写路径与测试夹具兼容）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::Row;

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::hash::encode_hash32;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::{effects, history, ws};

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn parse_bool(v: Option<&String>) -> bool {
    match v {
        None => false,
        Some(s) => matches!(s.as_str(), "1" | "true" | "TRUE" | "True"),
    }
}

/// Go `timex.Time` JSON：`YYYY-MM-DD HH:MM:SS`，零值/空 → null。
fn timex_value(v: Option<String>) -> Value {
    let Some(s) = v else { return Value::Null };
    let s = s.trim();
    if s.is_empty() {
        return Value::Null;
    }
    let normalized = if s.contains('T') {
        let replaced = s.replacen('T', " ", 1);
        let cut = replaced
            .find(['.', '+', 'Z'])
            .unwrap_or(replaced.len());
        replaced[..cut].to_string()
    } else if s.len() > 19 {
        s[..19].to_string()
    } else {
        s.to_string()
    };
    Value::String(normalized)
}

struct HistoryRow {
    id: i64,
    note_id: i64,
    vault_id: i64,
    path: String,
    content: String,
    content_hash: String,
    diff_patch: String,
    client_name: String,
    client_type: String,
    client_version: String,
    version: i64,
    created_at: Option<String>,
}

const HISTORY_COLS: &str = "id, note_id, vault_id, path, content, content_hash, diff_patch, \
                            client_name, client_type, client_version, version, created_at";

impl HistoryRow {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Self {
        Self {
            id: r.get("id"),
            note_id: r.get("note_id"),
            vault_id: r.get("vault_id"),
            path: r.try_get("path").unwrap_or_default(),
            content: r.try_get("content").unwrap_or_default(),
            content_hash: r.try_get("content_hash").unwrap_or_default(),
            diff_patch: r.try_get("diff_patch").unwrap_or_default(),
            client_name: r.try_get("client_name").unwrap_or_default(),
            client_type: r.try_get("client_type").unwrap_or_default(),
            client_version: r.try_get("client_version").unwrap_or_default(),
            version: r.get("version"),
            created_at: r.try_get("created_at").ok().flatten(),
        }
    }
}

/// 用文件覆盖 DB 列（Go 生产布局），文件不存在时保留 DB 值。
fn fill_from_files(state: &AppState, uid: i64, h: &mut HistoryRow) {
    if let Ok(s) = std::fs::read_to_string(state.cfg().history_content_path(uid, h.id)) {
        h.content = s;
    }
    if let Ok(s) = std::fs::read_to_string(state.cfg().history_patch_path(uid, h.id)) {
        h.diff_patch = s;
    }
}

async fn fetch_history(
    pool: &sqlx::sqlite::SqlitePool,
    id: i64,
) -> Result<Option<HistoryRow>, sqlx::Error> {
    let sql = format!("SELECT {HISTORY_COLS} FROM note_history WHERE id = ? LIMIT 1");
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| HistoryRow::from_row(&r)))
}

fn diffs_value(content: &str, patch: &str) -> Value {
    let restored = history::applied_or_original(content, patch);
    let diffs: Vec<Value> = history::diff_pairs(content, &restored)
        .into_iter()
        .map(|(op, text)| json!({"Type": op, "Text": text}))
        .collect();
    Value::Array(diffs)
}

/// `GET /api/note/history?id=`
pub async fn get_history(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let id_raw = q.get("id").cloned().unwrap_or_default();
    let id = id_raw.trim().parse::<i64>().ok();
    if id.unwrap_or(0) <= 0 {
        return Err(validation_error(&["id"], zh_fields));
    }
    let id = id.unwrap();

    let pool = state
        .db
        .history(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    let mut h = fetch_history(&pool, id)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?
        .ok_or_else(|| FnsError::app(ERR_HISTORY_NOT_FOUND, &trace_id))?;
    fill_from_files(&state, auth.uid, &mut h);

    let data = json!({
        "id": h.id,
        "noteId": h.note_id,
        "vaultId": h.vault_id,
        "path": h.path,
        "diffs": diffs_value(&h.content, &h.diff_patch),
        "content": h.content,
        "contentHash": h.content_hash,
        "clientName": h.client_name,
        "clientType": h.client_type,
        "clientVersion": h.client_version,
        "version": h.version,
        "createdAt": timex_value(h.created_at),
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `GET /api/note/histories`
pub async fn list_histories(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    let path = q.get("path").cloned().unwrap_or_default();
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

    let path_hash = q
        .get("pathHash")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| encode_hash32(&path));
    let is_recycle = parse_bool(q.get("isRecycle"));

    let page = q
        .get("page")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(1);
    let page_size = q
        .get("pageSize")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.min(100))
        .unwrap_or(10);

    let vault_id = crate::service::resolve_vault_id(&state, auth.uid, &vault)
        .await
        .map_err(|e| FnsError::app(e.code, &trace_id))?;

    let user_pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    let note_sql = if is_recycle {
        "SELECT id FROM note WHERE vault_id = ? AND path_hash = ? AND action = 'delete' AND rename = 0 LIMIT 1"
    } else {
        "SELECT id FROM note WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1"
    };
    let note_id: i64 = sqlx::query(note_sql)
        .bind(vault_id)
        .bind(&path_hash)
        .fetch_optional(&user_pool)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?
        .map(|r| r.get("id"))
        .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, &trace_id))?;

    let hist_pool = state
        .db
        .history(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    let total: i64 = sqlx::query("SELECT COUNT(*) AS c FROM note_history WHERE note_id = ?")
        .bind(note_id)
        .fetch_one(&hist_pool)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?
        .get("c");

    let sql = format!(
        "SELECT {HISTORY_COLS} FROM note_history WHERE note_id = ? ORDER BY version DESC LIMIT ? OFFSET ?"
    );
    let rows = sqlx::query(&sql)
        .bind(note_id)
        .bind(page_size)
        .bind((page - 1) * page_size)
        .fetch_all(&hist_pool)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;

    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let h = HistoryRow::from_row(r);
            json!({
                "id": h.id,
                "noteId": h.note_id,
                "vaultId": h.vault_id,
                "path": h.path,
                "clientName": h.client_name,
                "clientType": h.client_type,
                "clientVersion": h.client_version,
                "version": h.version,
                "createdAt": timex_value(h.created_at),
            })
        })
        .collect();

    let data = json!({
        "list": list,
        "pager": {"page": page, "pageSize": page_size, "totalRows": total},
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// 合并后的请求参数（JSON body 优先，回退 query / form）。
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

    fn string(&self, key: &str) -> String {
        if let Some(v) = self.body.get(key) {
            return match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                other => other.to_string(),
            };
        }
        self.query.get(key).cloned().unwrap_or_default()
    }
}

fn parse_form(bytes: &[u8]) -> Map<String, Value> {
    let mut m = Map::new();
    let text = String::from_utf8_lossy(bytes);
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut it = pair.splitn(2, '=');
        let k = percent_decode_plus(it.next().unwrap_or(""));
        let v = percent_decode_plus(it.next().unwrap_or(""));
        m.insert(k, Value::String(v));
    }
    m
}

fn percent_decode_plus(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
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

/// `PUT /api/note/history/restore`
pub async fn restore_history(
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
    let req = Req::parse(&q, &body_bytes);
    let vault = req.string("vault");
    enforce_vault_access(&auth, &vault)?;
    let mut missing: Vec<&str> = Vec::new();
    if vault.is_empty() {
        missing.push("vault");
    }
    let history_id = req.string("historyId").trim().parse::<i64>().ok();
    if history_id.unwrap_or(0) <= 0 {
        missing.push("historyId");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }
    let history_id = history_id.unwrap();

    let hist_pool = state
        .db
        .history(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    let mut h = fetch_history(&hist_pool, history_id)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?
        .ok_or_else(|| FnsError::app(ERR_HISTORY_NOT_FOUND, &trace_id))?;
    fill_from_files(&state, auth.uid, &mut h);

    let user_pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    let note = sqlx::query(
        "SELECT id, vault_id, path, path_hash, content_hash, version, ctime, mtime,
                size, client_name, client_type, client_version, updated_timestamp,
                created_at, updated_at
         FROM note WHERE id = ? LIMIT 1",
    )
    .bind(h.note_id)
    .fetch_optional(&user_pool)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?
    .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, &trace_id))?;

    let restored = history::apply_patch_text(&h.content, &h.diff_patch).unwrap_or_default();
    if restored.is_empty() {
        return Err(FnsError::app_with_details(
            ERR_HISTORY_NOT_FOUND,
            &trace_id,
            vec!["failed to restore content from history due to internal error".to_string()],
        ));
    }

    let new_hash = encode_hash32(&restored);
    let size = restored.as_bytes().len() as i64;
    let now = now_millis();
    let now_s = now_str();
    sqlx::query(
        "UPDATE note SET action = 'modify', rename = 0, content_hash = ?, size = ?,
         mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&new_hash)
    .bind(size)
    .bind(now)
    .bind(now)
    .bind(&now_s)
    .bind(h.note_id)
    .execute(&user_pool)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;

    crate::service::write_content(&state, auth.uid, h.note_id, &restored).await?;

    let refreshed = sqlx::query(
        "SELECT id, path, path_hash, content_hash, version, ctime, mtime, size,
                client_name, client_type, client_version, updated_timestamp,
                created_at, updated_at
         FROM note WHERE id = ? LIMIT 1",
    )
    .bind(h.note_id)
    .fetch_one(&user_pool)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;

    // Go `RestoreFromHistory:398-406`：CountSizeSum + 立即 ProcessDelay（后者会
    // 把 note.version 推到 latest+1，但 Go 返回的是 Update 之后的 DTO，故上面先取行）。
    effects::schedule_count_size_sum(state.clone(), auth.uid, note.get("vault_id"));
    let _ = history::process_now(&state, auth.uid, h.note_id).await;

    let path: String = refreshed.get("path");
    let path_hash: String = refreshed.get("path_hash");
    let ctime: i64 = refreshed.get("ctime");
    let mtime: i64 = refreshed.get("mtime");
    let updated_ts: i64 = refreshed.get("updated_timestamp");

    let data = json!({
        "id": refreshed.get::<i64, _>("id"),
        "path": path,
        "pathHash": path_hash,
        "content": restored,
        "contentHash": new_hash,
        "version": refreshed.get::<i64, _>("version"),
        "ctime": ctime,
        "mtime": mtime,
        "size": refreshed.get::<i64, _>("size"),
        "clientName": refreshed.try_get::<String, _>("client_name").unwrap_or_default(),
        "clientType": refreshed.try_get::<String, _>("client_type").unwrap_or_default(),
        "clientVersion": refreshed.try_get::<String, _>("client_version").unwrap_or_default(),
        "lastTime": updated_ts,
        "updatedAt": timex_value(refreshed.try_get("updated_at").ok().flatten()),
        "createdAt": timex_value(refreshed.try_get("created_at").ok().flatten()),
    });

    ws::broadcast_to_user(
        &state,
        auth.uid,
        ws::ACT_NOTE_SYNC_MODIFY,
        &vault,
        ws::note_sync_modify_data(
            &path,
            &path_hash,
            &restored,
            &new_hash,
            ctime,
            mtime,
            updated_ts,
        ),
        None,
    )
    .await;

    let mut body = res_body(SUCCESS, Some(data), None);
    body["vault"] = Value::String(vault);
    Ok(Json(body))
}
