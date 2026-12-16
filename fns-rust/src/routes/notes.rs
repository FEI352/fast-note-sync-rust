//! `GET /api/notes`：笔记列表（分页）。
//!
//! 对齐 Go `internal/routers/api_router/handler_note.go` 的 `List` +
//! `internal/service/note_service.go` 的 `List/domainToNoContentDTO` +
//! `internal/dao/note_repository.go` 的 `List/ListCount/buildOrderClause`：
//! - 参数：`vault`(必填) / `keyword` / `isRecycle` / `searchMode` / `searchContent` /
//!   `sortBy` / `sortOrder` / `paths` / `page` / `pageSize`；
//! - 响应 `data = {list: [NoteNoContentDTO…], pager: {page, pageSize, totalRows}}`；
//! - 分页默认 `page=1`、`pageSize=10`、上限 100，`offset=(page-1)*pageSize`；
//! - 排序字段白名单 `ctime|path|mtime(默认)`，方向只接受 `asc|desc`（其它回落 desc）；
//! - 可见性：正常态 `action != 'delete'`，回收站 `action = 'delete' AND rename = 0`；
//! - `paths` 为逗号分隔精确路径，命中时忽略 keyword。
//!
//! 缺参回 305（HTTP 恒 200），vault 不存在回 420，均与 Go 一致。
//!
//! `searchMode=content`（P0-12）：对齐 Go `note_repository.go:673-698` /
//! `:802` —— 走 [`crate::fts`] 的全文检索（Go 侧走 Bleve），其余情况仍是
//! `path LIKE`。两者在 Go 侧就是同一条 if/else 分支，`searchMode` 只认字面
//! 值 `"content"`（大小写敏感，Go 用 `==` 比较）。

use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::Json;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;

fn parse_bool_param(v: Option<&String>) -> bool {
    match v.map(|s| s.trim()) {
        None => false,
        Some(s) => matches!(s, "1" | "t" | "T" | "true" | "TRUE" | "True"),
    }
}

fn page_of(v: Option<&String>) -> i64 {
    match v.and_then(|s| s.trim().parse::<i64>().ok()) {
        Some(p) if p > 0 => p,
        _ => 1,
    }
}

/// Go `GetPageSize`：<=0 取默认 10，>100 截到 100。
fn page_size_of(v: Option<&String>) -> i64 {
    match v.and_then(|s| s.trim().parse::<i64>().ok()) {
        Some(p) if p <= 0 => 10,
        Some(p) if p > 100 => 100,
        Some(p) => p,
        None => 10,
    }
}

/// Go `getSortField` + `buildOrderClause`：只允许白名单字段与方向。
fn order_clause(sort_by: Option<&String>, sort_order: Option<&String>) -> &'static str {
    let field = match sort_by.map(|s| s.trim()) {
        Some("ctime") => "ctime",
        Some("path") => "path",
        _ => "mtime",
    };
    let dir = match sort_order.map(|s| s.trim()) {
        Some("asc") => "asc",
        _ => "desc",
    };
    match (field, dir) {
        ("ctime", "asc") => "ctime asc",
        ("ctime", _) => "ctime desc",
        ("path", "asc") => "path asc",
        ("path", _) => "path desc",
        ("mtime", "asc") => "mtime asc",
        _ => "mtime desc",
    }
}

/// `GET /api/notes`
pub async fn list_notes(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    // 中间件顺序对齐：vault 白名单先于参数校验。
    enforce_vault_access(&auth, &vault)?;

    if vault.is_empty() {
        return Err(validation_error(&["vault"], zh_fields));
    }

    let vault_id = match resolve_vault(&state, auth.uid, &vault).await {
        Ok(id) => id,
        Err(code) => return Err(FnsError::app(code, &trace_id)),
    };

    let pool = state
        .db
        .user(auth.uid)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, &trace_id, vec![e.to_string()]))?;

    let keyword = q.get("keyword").cloned().unwrap_or_default();
    let is_recycle = parse_bool_param(q.get("isRecycle"));
    let search_mode = q.get("searchMode").cloned().unwrap_or_default();
    let page = page_of(q.get("page"));
    let page_size = page_size_of(q.get("pageSize"));
    let offset = if page > 1 { (page - 1) * page_size } else { 0 };

    let mut paths: Vec<String> = Vec::new();
    if let Some(raw) = q.get("paths") {
        for p in raw.split(',') {
            let p = p.trim();
            if !p.is_empty() {
                paths.push(p.to_string());
            }
        }
    }

    // 可见性条件（Go List/ListCount 同一套）。
    let visible = if is_recycle {
        "vault_id = ? AND action = 'delete' AND rename = 0"
    } else {
        "vault_id = ? AND action != 'delete'"
    };

    let order = order_clause(q.get("sortBy"), q.get("sortOrder"));

    // 三种检索分支：paths 精确列表 / keyword 全文或路径 LIKE / 无过滤。
    // FTS 分支的命中总数直接取全文检索计数（Go `ListCount` → `searchFTSCount`）。
    let mut fts_total: Option<i64> = None;
    let (where_sql, bind_keyword, bind_paths) = if !paths.is_empty() {
        let marks = vec!["?"; paths.len()].join(",");
        (
            format!("{visible} AND path IN ({marks})"),
            None,
            Some(paths.clone()),
        )
    } else if !keyword.is_empty() && search_mode == "content" {
        let ids = crate::fts::search_ids(
            &state,
            auth.uid,
            vault_id,
            &keyword,
            is_recycle,
            q.get("sortBy").map(|s| s.as_str()).unwrap_or(""),
            q.get("sortOrder").map(|s| s.as_str()).unwrap_or(""),
            page_size,
            offset,
        )
        .await?;
        fts_total = Some(
            crate::fts::search_count(&state, auth.uid, vault_id, &keyword, is_recycle).await?,
        );
        if ids.is_empty() {
            // Go `note_repository.go:689-691` 直接返回空切片，最终序列化为 `null`。
            let data = json!({
                "list": Value::Null,
                "pager": {"page": page, "pageSize": page_size, "totalRows": fts_total},
            });
            return Ok(Json(res_body(SUCCESS, Some(data), None)));
        }
        let marks = vec!["?"; ids.len()].join(",");
        (
            format!("{visible} AND id IN ({marks})"),
            None,
            Some(ids.iter().map(|i| i.to_string()).collect::<Vec<_>>()),
        )
    } else if !keyword.is_empty() {
        (format!("{visible} AND path LIKE ?"), Some(format!("%{keyword}%")), None)
    } else {
        (visible.to_string(), None, None)
    };

    // 计数（Go ListCount：keyword 分支同 LIKE、paths 分支同 IN）。
    let count_sql = format!("SELECT COUNT(*) AS c FROM note WHERE {where_sql}");
    let mut count_q = sqlx::query(&count_sql).bind(vault_id);
    if let Some(k) = &bind_keyword {
        count_q = count_q.bind(k);
    }
    if let Some(ps) = &bind_paths {
        for p in ps {
            count_q = count_q.bind(p);
        }
    }
    let total_rows: i64 = match fts_total {
        Some(t) => t,
        None => count_q
            .fetch_one(&pool)
            .await
            .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, &trace_id, vec![e.to_string()]))?
            .get("c"),
    };

    let list_sql = format!(
        "SELECT id, path, path_hash, version, size, ctime, mtime, client_name, client_type,
                client_version, updated_timestamp,
                strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt,
                strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt
         FROM note WHERE {where_sql} ORDER BY {order} LIMIT ? OFFSET ?"
    );
    let mut list_q = sqlx::query(&list_sql).bind(vault_id);
    if let Some(k) = &bind_keyword {
        list_q = list_q.bind(k);
    }
    if let Some(ps) = &bind_paths {
        for p in ps {
            list_q = list_q.bind(p);
        }
    }
    list_q = list_q.bind(page_size).bind(offset);

    let rows = list_q
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, &trace_id, vec![e.to_string()]))?;

    let list: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.get::<i64, _>("id"),
                "path": row.get::<String, _>("path"),
                "pathHash": row.get::<String, _>("path_hash"),
                "version": row.get::<i64, _>("version"),
                "size": row.get::<i64, _>("size"),
                "ctime": row.get::<i64, _>("ctime"),
                "mtime": row.get::<i64, _>("mtime"),
                "clientName": row.try_get::<String, _>("client_name").unwrap_or_default(),
                "clientType": row.try_get::<String, _>("client_type").unwrap_or_default(),
                "clientVersion": row.try_get::<String, _>("client_version").unwrap_or_default(),
                "lastTime": row.get::<i64, _>("updated_timestamp"),
                "updatedAt": row.try_get::<Option<String>, _>("updated_fmt").ok().flatten(),
                "createdAt": row.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
            })
        })
        .collect();

    // Go 侧 `List` 返回的是切片；为空时 JSON 序列化为 `null`（nil slice），
    // 不是 `[]`——实测生产 `/api/notes?keyword=<无命中>` 返回 `"list": null`。
    let data = json!({
        "list": if list.is_empty() { Value::Null } else { Value::Array(list) },
        "pager": {
            "page": page,
            "pageSize": page_size,
            "totalRows": total_rows,
        }
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// vault 名 → vault.id，对齐 Go `VaultService.MustGetID`（`is_deleted = 0`，查不到回 420）。
async fn resolve_vault(state: &AppState, uid: i64, vault: &str) -> Result<i64, i32> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|_| ERR_SERVER_INTERNAL)?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(vault)
        .fetch_optional(&pool)
        .await
        .map_err(|_| ERR_SERVER_INTERNAL)?;
    row.map(|r| r.get::<i64, _>("id")).ok_or(ERR_VAULT_NOT_FOUND)
}
