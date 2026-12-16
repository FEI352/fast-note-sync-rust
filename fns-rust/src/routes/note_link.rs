//! 双链查询端点：`GET /api/note/backlinks`、`GET /api/note/outlinks`（P0-13）。
//!
//! 对齐 Go `internal/routers/api_router/handler_note.go:727-847`
//! `GetBacklinks` / `GetOutlinks` + `internal/service/note_link_service.go:52-148`：
//!
//! - 查询参数 `dto.NoteLinkQueryRequest`（`internal/dto/note_dto.go:128-132`）：
//!   `vault`（必填）、`path`（必填）、`pathHash`（可选）；
//! - 缺参 → 305（HTTP 恒 200，`data` 是 JSON 字符串、`details` 是逗号拼接字段）；
//! - vault 不存在 → 420（`VaultService.MustGetID`）；
//! - outlinks 的笔记不存在 → 430（`note_link_service.go:126-131`）；
//! - 成功 `data` 是 `[]NoteLinkItem`；**无结果时 Go 的 nil slice 序列化为
//!   `null`**（`var results []*dto.NoteLinkItem`），不是 `[]`。
//!
//! 路由注册在 `routes/mod.rs`：`/api/note/backlinks`、`/api/note/outlinks`。
//! RBAC 无需额外处理：`auth.rs:393-404` 的 `rbac_function` 对
//! `path.starts_with("/api/note")` 的 GET 已映射到 `note_r`。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::Json;
use serde_json::Value;

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;

struct LinkQuery {
    vault: String,
    path: String,
    path_hash: Option<String>,
}

fn parse_query(
    q: &HashMap<String, String>,
    zh_fields: bool,
) -> FnsResult<LinkQuery> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    let path = q.get("path").cloned().unwrap_or_default();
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
    Ok(LinkQuery {
        vault,
        path,
        path_hash: q.get("pathHash").cloned(),
    })
}

/// `GET /api/note/backlinks`
pub async fn backlinks(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    // vault 白名单先于参数校验（对齐 Go 中间件顺序）。
    enforce_vault_access(&auth, q.get("vault").map(|s| s.as_str()).unwrap_or(""))?;
    let p = parse_query(&q, zh_fields)?;

    let vault_id = match crate::service::resolve_vault_id(&state, auth.uid, &p.vault).await {
        Ok(id) => id,
        Err(e) => return Err(FnsError::app(e.code, &trace_id)),
    };
    let data = crate::links::get_backlinks(&state, auth.uid, vault_id, &p.path)
        .await
        .map_err(|e| FnsError::app(e.code, &trace_id))?;
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `GET /api/note/outlinks`
pub async fn outlinks(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    enforce_vault_access(&auth, q.get("vault").map(|s| s.as_str()).unwrap_or(""))?;
    let p = parse_query(&q, zh_fields)?;

    let vault_id = match crate::service::resolve_vault_id(&state, auth.uid, &p.vault).await {
        Ok(id) => id,
        Err(e) => return Err(FnsError::app(e.code, &trace_id)),
    };
    let data = crate::links::get_outlinks(
        &state,
        auth.uid,
        vault_id,
        &p.path,
        p.path_hash.as_deref(),
    )
    .await
    .map_err(|e| FnsError::app(e.code, &trace_id))?;
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}
