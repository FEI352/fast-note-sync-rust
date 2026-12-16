//! `/api/vault*`：笔记库列表 + WebGUI 专属库管理。
//!
//! 逐条对齐 Go：
//! - 路由 `internal/routers/router_api.go:176`（`auth.GET("/vault")` 列表）
//!   与 `:187-190`（`webguiGroup` 下的管理端点：POST/DELETE `/vault`、
//!   `/vault/rebuild-index`、`/vault/force-delete-item`）。
//! - 处理器 `internal/routers/api_router/handler_vault.go`：
//!   `List`、`CreateOrUpdate`、`Delete`、`RebuildIndex`、`ForceDeleteDataItem`。
//! - 服务层 `internal/service/vault_service.go`：`Create`/`Update`/`Get`/`List`/`Delete`/
//!   `RebuildIndex`/`ForceDeleteDataItem`。
//! - 仓储 `internal/dao/vault_repository.go` 与容器 `db_user_vault_<uid>.sqlite3`。
//!
//! 语义要点（照抄 Go，不做「优化」）：
//! - 列表：令牌 vault 白名单在 handler 里**过滤**（不是报 315），`LIMIT 100`。
//! - `CreateOrUpdate`：`id>0` 走更新（不存在 → 420），否则新建（重名 → 421）；
//!   成功码更新 3、新建 2，返回同 `VaultDTO`。
//! - `Delete`：**软删除**（`vault.is_deleted=1`）+ 逐域清理笔记/附件/文件夹/同步日志/历史/双链/
//!   FTS/分享/配置；不校验 vault 是否存在，删不存在的 id 也返回 4。
//! - `RebuildIndex`：校验 vault 归属后重建 **Rust 自建 FTS 索引**（`crate::fts::rebuild_vault`）。
//! - `ForceDeleteDataItem`：**物理删除**单条笔记或附件（DB 行 + 磁盘目录 + FTS + 同步日志 +
//!   异步统计），仅 WebGUI 登录令牌可用。危险操作，语义逐项对齐 Go `vault_service.go`。

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::{verify_vault_access, AuthUser};
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webgui::require_webgui;

// ---------------------------------------------------------------------------
// 请求体解析（对齐 gin `ShouldBind`：JSON 与 form-urlencoded 都接受，键名大小写不敏感）
// ---------------------------------------------------------------------------

/// 把请求体归一化成「键全小写」的 map。供本模块与 `routes::user` 复用。
pub(crate) fn body_to_map(headers: &HeaderMap, body: &[u8]) -> HashMap<String, Value> {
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

/// `%XX` 与 `+` 解码。
pub(crate) fn percent_decode_plus(s: &str) -> String {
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

/// 取字符串（数字/布尔也转成字符串，对齐 form 绑定的「一切都是字符串」）。
pub(crate) fn get_str(m: &HashMap<String, Value>, key: &str) -> String {
    match m.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "1" } else { "0" }.to_string(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// 取整数（`true` → 1，`false` → 0；字符串按十进制解析，失败为 0）。
pub(crate) fn get_i64(m: &HashMap<String, Value>, key: &str) -> i64 {
    match m.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

fn query_to_map(q: &HashMap<String, String>) -> HashMap<String, Value> {
    q.iter()
        .map(|(k, v)| (k.to_lowercase(), Value::String(v.clone())))
        .collect()
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn readonly_err() -> FnsError {
    FnsError::with_details(ERR_SERVER_INTERNAL, "read-only mode: write is disabled")
}

fn db_err(trace_id: &str, e: impl std::fmt::Display) -> FnsError {
    FnsError::app_with_details(ERR_DB_QUERY, trace_id, vec![e.to_string()])
}

/// 把 `service` 层返回的 App 错误补上当前请求的 traceId（`upsert` 路径用）。
fn with_trace(mut e: FnsError, trace_id: &str) -> FnsError {
    if e.trace_id.is_empty() {
        e.trace_id = trace_id.to_string();
    }
    e
}

// ---------------------------------------------------------------------------
// 列表：GET /api/vault
// ---------------------------------------------------------------------------

pub async fn list_vaults(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
) -> FnsResult<Json<Value>> {
    let pool = state
        .db
        .vault(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, &trace_id, vec![e.to_string()]))?;

    let rows = sqlx::query(
        "SELECT id, vault, note_count, note_size, file_count, file_size,
                strftime('%Y-%m-%d %H:%M', created_at) AS created_fmt,
                strftime('%Y-%m-%d %H:%M', updated_at) AS updated_fmt
         FROM vault
         WHERE is_deleted = 0
         ORDER BY created_at, updated_at
         LIMIT 100",
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, &trace_id, vec![e.to_string()]))?;

    let mut list: Vec<Value> = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row.get("vault");
        // 令牌 vault 白名单：Go 在 handler 里过滤列表，不在中间件拒绝。
        if !verify_vault_access(&auth.vaults, &name) {
            continue;
        }
        let note_count: i64 = row.try_get("note_count").unwrap_or(0);
        let note_size: i64 = row.try_get("note_size").unwrap_or(0);
        let file_count: i64 = row.try_get("file_count").unwrap_or(0);
        let file_size: i64 = row.try_get("file_size").unwrap_or(0);
        list.push(json!({
            "id": row.get::<i64, _>("id"),
            "vault": name,
            "noteCount": note_count,
            "noteSize": note_size,
            "fileCount": file_count,
            "fileSize": file_size,
            "size": note_size + file_size,
            "createdAt": row.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
            "updatedAt": row.try_get::<Option<String>, _>("updated_fmt").ok().flatten(),
        }));
    }

    // Go：`vaults` 为 nil 时 `data` 因 omitempty 整体缺省；空数组同理不出现。
    if list.is_empty() {
        return Ok(Json(res_body(SUCCESS, None, None)));
    }
    Ok(Json(res_body(SUCCESS, Some(Value::Array(list)), None)))
}

// ---------------------------------------------------------------------------
// 单库 DTO
// ---------------------------------------------------------------------------

/// 读取 `vault` 行（`is_deleted=0`）并转成 Go `VaultDTO` 形状。
async fn fetch_vault(
    pool: &sqlx::sqlite::SqlitePool,
    id: i64,
) -> Result<Option<Value>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT id, vault, note_count, note_size, file_count, file_size,
                strftime('%Y-%m-%d %H:%M', created_at) AS created_fmt,
                strftime('%Y-%m-%d %H:%M', updated_at) AS updated_fmt
         FROM vault WHERE id = ? AND is_deleted = 0 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|row| {
        let note_size: i64 = row.try_get("note_size").unwrap_or(0);
        let file_size: i64 = row.try_get("file_size").unwrap_or(0);
        json!({
            "id": row.get::<i64, _>("id"),
            "vault": row.try_get::<String, _>("vault").unwrap_or_default(),
            "noteCount": row.try_get::<i64, _>("note_count").unwrap_or(0),
            "noteSize": note_size,
            "fileCount": row.try_get::<i64, _>("file_count").unwrap_or(0),
            "fileSize": file_size,
            "size": note_size + file_size,
            "createdAt": row.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
            "updatedAt": row.try_get::<Option<String>, _>("updated_fmt").ok().flatten(),
        })
    }))
}

// ---------------------------------------------------------------------------
// 创建 / 更新：POST /api/vault（WebGUI 专属）
// ---------------------------------------------------------------------------

/// `POST /api/vault`（`handler_vault.go` `CreateOrUpdate`，`vault_service.go` `Create/Update`）。
///
/// - 参数：`vault`（required）、`id`（可选）。
/// - `id>0`：取库（不存在 → 420）→ 改名 → 成功码 3；
/// - 否则：重名检查（存在 → 421）→ 建库 → 成功码 2。
pub async fn create_or_update(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    // RequireWebGUI 中间件先于 handler 参数绑定（Go 路由组顺序）。
    require_webgui(&state, &auth).await?;

    let m = body_to_map(&headers, &body);
    let name = get_str(&m, "vault");
    if name.is_empty() {
        return Err(validation_error(&["vault"], zh_fields));
    }
    let id = get_i64(&m, "id");
    let pool = state
        .db
        .vault(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    let now = now_str();

    if id > 0 {
        // Update：先确认存在（Go `GetByID` 叠 `is_deleted=0`，取不到 → 420）。
        if fetch_vault(&pool, id)
            .await
            .map_err(|e| db_err(&trace_id, e))?
            .is_none()
        {
            return Err(FnsError::app(ERR_VAULT_NOT_FOUND, &trace_id));
        }
        sqlx::query("UPDATE vault SET vault = ?, updated_at = ? WHERE id = ?")
            .bind(&name)
            .bind(&now)
            .bind(id)
            .execute(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let dto = fetch_vault(&pool, id)
            .await
            .map_err(|e| db_err(&trace_id, e))?
            .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, &trace_id))?;
        Ok(Json(res_body(SUCCESS_UPDATE, Some(dto), None)))
    } else {
        // Create：重名（未删除）→ 421。
        let exists = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0 LIMIT 1")
            .bind(&name)
            .fetch_optional(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        if exists.is_some() {
            return Err(FnsError::app(ERR_VAULT_EXIST, &trace_id));
        }
        let res = sqlx::query(
            "INSERT INTO vault (vault, note_count, note_size, file_count, file_size, is_deleted,
             created_at, updated_at) VALUES (?, 0, 0, 0, 0, 0, ?, ?)",
        )
        .bind(&name)
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
        let dto = fetch_vault(&pool, res.last_insert_rowid())
            .await
            .map_err(|e| db_err(&trace_id, e))?
            .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, &trace_id))?;
        Ok(Json(res_body(SUCCESS_CREATE, Some(dto), None)))
    }
}

// ---------------------------------------------------------------------------
// 删除：DELETE /api/vault（WebGUI 专属，软删除 + 逐域清理）
// ---------------------------------------------------------------------------

/// `DELETE /api/vault`（`handler_vault.go` `Delete` + `vault_service.go` `Delete`）。
///
/// 参数 `id`（required,gte=1）。**不校验 vault 是否存在**：删不存在的 id 也返回 4。
/// 清理顺序与 Go `vault_service.go` 一致：笔记→附件→文件夹→同步日志→历史→双链→FTS→
/// 分享→（git/backup：Rust 无对应表，跳过）→配置，最后 `is_deleted=1`。
///
/// 已知偏差：Go 在清理笔记/附件**之后**再用子查询删分享，此时源行已删、子查询为空，
/// 实际是 no-op（遗留缺陷）。这里在删除前先收集 note/file id，因而分享会被真正清掉。
pub async fn delete(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    require_webgui(&state, &auth).await?;

    let mut m = query_to_map(&q);
    for (k, v) in body_to_map(&headers, &body) {
        m.entry(k).or_insert(v);
    }
    let id = get_i64(&m, "id");
    if id < 1 {
        return Err(validation_error(&["id"], zh_fields));
    }

    delete_vault_resources(&state, auth.uid, id, &trace_id).await?;
    Ok(Json(res_body(SUCCESS_DELETE, None, None)))
}

/// 逐域清理一个 vault 的所有关联资源，最后软删除 vault 行。
///
/// 除最后的 vault 软删除外，各域失败只忽略（Go 侧同样 `logger.Warn` 后继续）。
async fn delete_vault_resources(
    state: &Arc<AppState>,
    uid: i64,
    id: i64,
    trace_id: &str,
) -> FnsResult<()> {
    // 1. 笔记行 + 正文目录（Go `noteRepo.DeleteByVaultID`，物理删除）。
    if let Ok(pool) = state.db.user(uid).await {
        let ids: Vec<i64> = sqlx::query("SELECT id FROM note WHERE vault_id = ?")
            .bind(id)
            .fetch_all(&pool)
            .await
            .map(|rows| rows.iter().map(|r| r.get::<i64, _>("id")).collect())
            .unwrap_or_default();
        let _ = sqlx::query("DELETE FROM note WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
        for nid in &ids {
            let _ = tokio::fs::remove_dir_all(state.cfg().note_folder(uid, *nid)).await;
        }
        // 分享（note）：见函数文档的偏差说明。
        if let Ok(sp) = state.db.share(uid).await {
            for nid in &ids {
                let _ = sqlx::query("DELETE FROM user_share WHERE res_type = 'note' AND res_id = ?")
                    .bind(nid)
                    .execute(&sp)
                    .await;
            }
        }
    }

    // 2. 附件行 + 物理目录（Go `fileRepo.DeleteByVaultID`）。
    if let Ok(pool) = state.db.file(uid).await {
        let ids: Vec<i64> = sqlx::query("SELECT id FROM file WHERE vault_id = ?")
            .bind(id)
            .fetch_all(&pool)
            .await
            .map(|rows| rows.iter().map(|r| r.get::<i64, _>("id")).collect())
            .unwrap_or_default();
        let _ = sqlx::query("DELETE FROM file WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
        for fid in &ids {
            let _ = tokio::fs::remove_dir_all(state.cfg().file_folder(uid, *fid)).await;
        }
        if let Ok(sp) = state.db.share(uid).await {
            for fid in &ids {
                let _ = sqlx::query("DELETE FROM user_share WHERE res_type = 'file' AND res_id = ?")
                    .bind(fid)
                    .execute(&sp)
                    .await;
            }
        }
    }

    // 3. 文件夹记录。
    if let Ok(pool) = state.db.folder(uid).await {
        let _ = sqlx::query("DELETE FROM folder WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
    }

    // 4. 同步日志。
    if let Ok(pool) = state.db.sync_log(uid).await {
        let _ = sqlx::query("DELETE FROM sync_log WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
    }

    // 5. 历史记录 + 物理目录（Go `historyRepo.DeleteByVaultID`）。
    if let Ok(pool) = state.db.history(uid).await {
        let ids: Vec<i64> = sqlx::query("SELECT id FROM note_history WHERE vault_id = ?")
            .bind(id)
            .fetch_all(&pool)
            .await
            .map(|rows| rows.iter().map(|r| r.get::<i64, _>("id")).collect())
            .unwrap_or_default();
        let _ = sqlx::query("DELETE FROM note_history WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
        for hid in &ids {
            let _ = tokio::fs::remove_dir_all(state.cfg().history_folder(uid, *hid)).await;
        }
    }

    // 6. 双链。
    if let Ok(pool) = state.db.note_link(uid).await {
        let _ = sqlx::query("DELETE FROM note_link WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
    }

    // 7. FTS（Rust 自建索引表，等价 Go `BleveMgr.DeleteIndex(uid, vaultID)`）。
    if let Ok(pool) = state.db.fts(uid).await {
        let _ = sqlx::query("DELETE FROM note_fts_token WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM note_fts WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
    }

    // 8. 配置行 + 物理目录（Go `settingRepo.DeleteByVaultID`）。
    if let Ok(pool) = state.db.setting(uid).await {
        let ids: Vec<i64> = sqlx::query("SELECT id FROM setting WHERE vault_id = ?")
            .bind(id)
            .fetch_all(&pool)
            .await
            .map(|rows| rows.iter().map(|r| r.get::<i64, _>("id")).collect())
            .unwrap_or_default();
        let _ = sqlx::query("DELETE FROM setting WHERE vault_id = ?")
            .bind(id)
            .execute(&pool)
            .await;
        for sid in &ids {
            let _ = tokio::fs::remove_dir_all(state.cfg().setting_folder(uid, *sid)).await;
        }
    }

    // 9. 最后软删除 vault 行（Go `vaultRepository.Delete`：只置 `is_deleted=1`）。
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| db_err(trace_id, e))?;
    sqlx::query("UPDATE vault SET is_deleted = 1 WHERE id = ?")
        .bind(id)
        .execute(&pool)
        .await
        .map_err(|e| db_err(trace_id, e))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 重建索引：POST /api/vault/rebuild-index（WebGUI 专属）
// ---------------------------------------------------------------------------

/// `POST /api/vault/rebuild-index`（`handler_vault.go` `RebuildIndex`）。
///
/// 参数 `id`（required,gte=1）；库不存在/非本人 → 420；成功后重建 Rust 自建 FTS 索引。
pub async fn rebuild_index(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    require_webgui(&state, &auth).await?;

    let mut m = query_to_map(&q);
    for (k, v) in body_to_map(&headers, &body) {
        m.entry(k).or_insert(v);
    }
    let id = get_i64(&m, "id");
    if id < 1 {
        return Err(validation_error(&["id"], zh_fields));
    }

    let pool = state
        .db
        .vault(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    if fetch_vault(&pool, id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .is_none()
    {
        return Err(FnsError::app(ERR_VAULT_NOT_FOUND, &trace_id));
    }
    crate::fts::rebuild_vault(&state, auth.uid, id)
        .await
        .map_err(|e| with_trace(e, &trace_id))?;
    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// 强制物理删除单条：POST /api/vault/force-delete-item（WebGUI 专属）
// ---------------------------------------------------------------------------

/// `POST /api/vault/force-delete-item`（`handler_vault.go` `ForceDeleteDataItem`
/// + `vault_service.go` `ForceDeleteDataItem`）。
///
/// 逐项对齐 Go：
/// - `vaultId` / `type`(note|file) / `id` 均 required；
/// - 库不存在/非本人 → 420；
/// - `note`：按 id 取笔记（不存在 → 300 `record not found`；vault 不符 → 300）→
///   删 FTS → 删 `note` 行 → 删 `n_<id>/` 目录 → 写 `sync_log`(note, delete) → 异步重算库统计；
/// - `file`：按 id 取附件（不存在 → 300；vault 不符 → 300）→ 删 `file` 行 →
///   删 `f_<id>/` 目录 → 写 `sync_log`(file, delete) → 重算库附件统计。
///
/// 风险点：这是**不可恢复的物理删除**（DB 行 + 磁盘目录），且会写一条 delete 同步日志。
pub async fn force_delete_item(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    require_webgui(&state, &auth).await?;

    let m = body_to_map(&headers, &body);
    let vault_id = get_i64(&m, "vaultid");
    let ty = get_str(&m, "type");
    let id = get_i64(&m, "id");
    let mut missing: Vec<&str> = Vec::new();
    if vault_id == 0 {
        missing.push("vaultId");
    }
    if ty.is_empty() {
        missing.push("type");
    }
    if id == 0 {
        missing.push("id");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }
    if ty != "note" && ty != "file" {
        // Go DTO 的 `oneof:"note file"` 是独立 tag（非 binding），binding 仅校验 required；
        // 非法 type 落到 service 返回 `errors.New("invalid item type")` → 300。
        return Err(FnsError::app_with_details(
            ERR_SERVER_INTERNAL,
            &trace_id,
            vec!["invalid item type".to_string()],
        ));
    }

    let vpool = state
        .db
        .vault(auth.uid)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    if fetch_vault(&vpool, vault_id)
        .await
        .map_err(|e| db_err(&trace_id, e))?
        .is_none()
    {
        return Err(FnsError::app(ERR_VAULT_NOT_FOUND, &trace_id));
    }

    if ty == "note" {
        let pool = state
            .db
            .user(auth.uid)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let row = sqlx::query("SELECT id, vault_id, path, path_hash, size FROM note WHERE id = ?")
            .bind(id)
            .fetch_optional(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let Some(row) = row else {
            return Err(FnsError::app_with_details(
                ERR_SERVER_INTERNAL,
                &trace_id,
                vec!["record not found".to_string()],
            ));
        };
        let note_vault: i64 = row.get("vault_id");
        if note_vault != vault_id {
            return Err(FnsError::app_with_details(
                ERR_SERVER_INTERNAL,
                &trace_id,
                vec!["note not found or belongs to another vault".to_string()],
            ));
        }
        let path: String = row.try_get("path").unwrap_or_default();
        let path_hash: String = row.try_get("path_hash").unwrap_or_default();
        let size: i64 = row.try_get("size").unwrap_or(0);

        // 物理删除：FTS → 行 → 磁盘目录。
        crate::fts::delete_note(&state, auth.uid, id).await;
        sqlx::query("DELETE FROM note WHERE id = ?")
            .bind(id)
            .execute(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let _ = tokio::fs::remove_dir_all(state.cfg().note_folder(auth.uid, id)).await;

        crate::sync_log::record(
            &state,
            auth.uid,
            vault_id,
            crate::sync_log::TYPE_NOTE,
            crate::sync_log::ACTION_DELETE,
            "",
            &path,
            &path_hash,
            &auth.client_type,
            size,
        );
        // Go `safego.Go(... CountSizeSum ...)`：异步重算笔记统计。
        crate::effects::schedule_count_size_sum(state.clone(), auth.uid, vault_id);
    } else {
        let pool = state
            .db
            .file(auth.uid)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let row = sqlx::query("SELECT id, vault_id, path, path_hash, size FROM file WHERE id = ?")
            .bind(id)
            .fetch_optional(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let Some(row) = row else {
            return Err(FnsError::app_with_details(
                ERR_SERVER_INTERNAL,
                &trace_id,
                vec!["record not found".to_string()],
            ));
        };
        let file_vault: i64 = row.get("vault_id");
        if file_vault != vault_id {
            return Err(FnsError::app_with_details(
                ERR_SERVER_INTERNAL,
                &trace_id,
                vec!["file not found or belongs to another vault".to_string()],
            ));
        }
        let path: String = row.try_get("path").unwrap_or_default();
        let path_hash: String = row.try_get("path_hash").unwrap_or_default();
        let size: i64 = row.try_get("size").unwrap_or(0);

        sqlx::query("DELETE FROM file WHERE id = ?")
            .bind(id)
            .execute(&pool)
            .await
            .map_err(|e| db_err(&trace_id, e))?;
        let _ = tokio::fs::remove_dir_all(state.cfg().file_folder(auth.uid, id)).await;

        crate::sync_log::record(
            &state,
            auth.uid,
            vault_id,
            crate::sync_log::TYPE_FILE,
            crate::sync_log::ACTION_DELETE,
            "",
            &path,
            &path_hash,
            &auth.client_type,
            size,
        );
        update_file_stats(&state, auth.uid, vault_id).await;
    }

    Ok(Json(res_body(SUCCESS_DELETE, None, None)))
}

/// `CountSizeSum`（附件版，Go `file_repository.go:599`）：重算 `file_count/file_size`
/// 并回写 vault。Go 走 10s 防抖异步；此处同步执行（最终值一致，仅时机不同）。
async fn update_file_stats(state: &Arc<AppState>, uid: i64, vault_id: i64) {
    let Ok(file_pool) = state.db.file(uid).await else {
        return;
    };
    let Ok(row) = sqlx::query(
        "SELECT COALESCE(SUM(size), 0) AS size, COUNT(size) AS count
         FROM file WHERE vault_id = ? AND action != 'delete' AND rename = 0",
    )
    .bind(vault_id)
    .fetch_one(&file_pool)
    .await
    else {
        return;
    };
    let size: i64 = row.get("size");
    let count: i64 = row.get("count");
    let Ok(vault_pool) = state.db.vault(uid).await else {
        return;
    };
    let _ = sqlx::query(
        "UPDATE vault SET file_count = ?, file_size = ?, updated_at = ? WHERE id = ?",
    )
    .bind(count)
    .bind(size)
    .bind(now_str())
    .bind(vault_id)
    .execute(&vault_pool)
    .await;
}
