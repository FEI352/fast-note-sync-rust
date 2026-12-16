//! REST 文件夹端点（P0-7）。
//!
//! 逐端点对齐 Go `internal/routers/api_router/handler_folder.go`（注册见
//! `internal/routers/router_api.go:132-138`）：
//!
//! | 路由 | Go handler | 行 |
//! |---|---|---|
//! | `GET /api/folder` | `Get` | 30 |
//! | `GET /api/folders` | `List` | 58 |
//! | `POST /api/folder` | `Create` | 87 |
//! | `DELETE /api/folder` | `Delete` | 116 |
//! | `GET /api/folder/notes` | `ListNotes` | 145 |
//! | `GET /api/folder/files` | `ListFiles` | 176 |
//! | `GET /api/folder/tree` | `Tree` | 205 |
//!
//! 通用语义：
//! - HTTP 恒 200，业务码在 body `code`（`pkg/code/code.go:323-325`）。
//! - 参数绑定 `pkgapp.BindAndValid`（`pkg/app/form.go:74`）：`vault` required，
//!   Create/Delete 的 `path` required；缺参回 305（Res 形状，`data` 为 JSON 字符串）。
//! - vault 白名单：`enforce_vault_access`（对齐现有 `routes/notes.rs` 的
//!   「白名单先于参数校验」顺序），越界回 315。
//! - RBAC：由 `AuthUser` 提取器统一推导（`auth.rs::rbac_function`：
//!   `/api/folder*` → GET 为 `note_r`，其余为 `note_w`），与 Go
//!   `internal/middleware/user_auth_token.go:105-125` 一致。
//! - service 层错误走 `apperrors.ErrorResponse` → `AppError` 形状（无 `status`），
//!   见 `pkg/errors/errors.go:105-144`；handler 层 305/315 走 `Res` 形状。
//! - 只读模式（`FNS_READONLY`）下写类端点（Create/Delete）拒绝，与
//!   `routes/note_write.rs` 一致（影子实例不得写生产库）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::body::Bytes;
use axum::Json;
use serde_json::{json, Map, Value};

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::folder;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;

/// 合并后的请求参数（body JSON / form 优先，query 回退），对齐
/// `routes/note_write.rs::Req` 与 Go `ShouldBind` 的兼容写法。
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
        let v = self
            .body
            .get(key)
            .cloned()
            .or_else(|| self.query.get(key).map(|s| Value::String(s.clone())));
        match v {
            Some(Value::String(s)) => s,
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(v) => v.to_string(),
            None => String::new(),
        }
    }

    fn i64(&self, key: &str) -> i64 {
        self.string(key).trim().parse::<i64>().unwrap_or(0)
    }

    fn vault(&self) -> String {
        self.string("vault")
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

/// 缺参 305（Go `pkg/app/form.go` 的 `binding:"required"`）。
fn require(req: &Req<'_>, fields: &[&str], zh: bool) -> FnsResult<()> {
    let missing: Vec<&str> = fields
        .iter()
        .copied()
        .filter(|f| req.string(f).is_empty())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(validation_error(&missing, zh))
    }
}

/// Go 分页默认值（`pkg/app/pagination.go:29-49`）：page<=0→1，
/// pageSize<=0→10、>100→100。
fn pager(req: &Req<'_>) -> (i64, i64) {
    let page = match req.i64("page") {
        p if p > 0 => p,
        _ => 1,
    };
    let page_size = match req.i64("pageSize") {
        p if p <= 0 => 10,
        p if p > 100 => 100,
        p => p,
    };
    (page, page_size)
}

/// service 层错误转 `AppError` 形状（`pkg/errors/errors.go:123-132`）。
fn app_err(code: i32, trace_id: &str) -> FnsError {
    FnsError::app(code, trace_id)
}

/// `GET /api/folder`（Go `handler_folder.go:30` → `folderService.Get` `folder_service.go:415-442`）。
///
/// `vault` required；`path`/`pathHash` 二选一（都没有 → 305）；
/// 找不到 → 445；带首尾 `/` 的 path → 305 `"path cannot be empty"`。
pub async fn get_folder(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault"], zh_fields)?;
    if req.string("path").is_empty() && req.string("pathHash").is_empty() {
        return Err(FnsError::with_details(
            ERR_INVALID_PARAMS,
            "path or pathHash is required",
        ));
    }
    let vault_id = match folder::must_vault_id(&state, auth.uid, &vault).await {
        Ok(id) => id,
        Err(_) => return Err(app_err(ERR_VAULT_NOT_FOUND, &trace_id)),
    };
    // Go `folder_service.go:421-423` 的 trim 校验。
    if let Err(e) = check_trim(&req.string("path")) {
        return Err(e);
    }
    let hash = folder::non_empty_or_hash(&req.string("pathHash"), &req.string("path"));
    let pool = folder::folder_pool(&state, auth.uid).await.map_err(|e| app_err(e.code, &trace_id))?;
    let f = folder::folder_by_path_hash(&pool, vault_id, &hash)
        .await
        .map_err(|e| app_err(e.code, &trace_id))?
        .ok_or_else(|| app_err(ERR_FOLDER_NOT_FOUND, &trace_id))?;
    let (ca, ua) = folder::folder_times(&pool, f.id).await;
    Ok(Json(res_body(SUCCESS, Some(f.dto(ca, ua)), None)))
}

/// Go `folder_service.go:103-105` 等处的 path trim 校验（→ 305）。
fn check_trim(path: &str) -> FnsResult<()> {
    let trimmed = path.trim_matches('/');
    if trimmed != path && !path.is_empty() {
        Err(FnsError::with_details(
            ERR_INVALID_PARAMS,
            "path cannot be empty",
        ))
    } else {
        Ok(())
    }
}

/// `GET /api/folders`（Go `handler_folder.go:58` → `folderService.List` `folder_service.go:97-128`）。
pub async fn list_folders(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault"], zh_fields)?;
    let list = folder::list_folders_service(
        &state,
        auth.uid,
        &vault,
        &req.string("path"),
        &req.string("pathHash"),
    )
    .await
    .map_err(|e| shape(e, &trace_id))?;
    Ok(Json(res_body(SUCCESS, Some(Value::Array(list)), None)))
}

/// `POST /api/folder`（Go `handler_folder.go:87` → `folderService.UpdateOrCreate` `folder_service.go:130-165`）。
pub async fn create_folder(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault", "path"], zh_fields)?;
    let data = folder::update_or_create(
        &state,
        auth.uid,
        &vault,
        &req.string("path"),
        &req.string("pathHash"),
    )
    .await
    .map_err(|e| shape(e, &trace_id))?;
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `DELETE /api/folder`（Go `handler_folder.go:116` → `folderService.Delete` `folder_service.go:167-208`）。
/// 成功时 `code.Success` **无 data**（`handler_folder.go:132`）。
pub async fn delete_folder(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body_bytes);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault", "path"], zh_fields)?;
    folder::delete_folder(
        &state,
        auth.uid,
        &vault,
        &req.string("path"),
        &req.string("pathHash"),
    )
    .await
    .map_err(|e| shape(e, &trace_id))?;
    Ok(Json(res_body(SUCCESS, None, None)))
}

/// `GET /api/folder/notes`（Go `handler_folder.go:145` → `folderService.ListNotes` `folder_service.go:444-491`）。
/// 分页外壳 `{list, pager:{page,pageSize,totalRows}}`（`pkg/app/app.go:168-187`）。
pub async fn list_folder_notes(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault"], zh_fields)?;
    let (page, page_size) = pager(&req);
    let (list, total) = folder::list_notes_service(
        &state,
        auth.uid,
        &vault,
        &req.string("path"),
        &req.string("pathHash"),
        &req.string("sortBy"),
        &req.string("sortOrder"),
        page,
        page_size,
    )
    .await
    .map_err(|e| shape(e, &trace_id))?;
    // Go 的 slice 为空时 JSON 为 `null`（nil slice），与 `routes/notes.rs` 一致。
    let data = json!({
        "list": if list.is_empty() { Value::Null } else { Value::Array(list) },
        "pager": {"page": page, "pageSize": page_size, "totalRows": total},
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `GET /api/folder/files`（Go `handler_folder.go:176` → `folderService.ListFiles` `folder_service.go:493-542`）。
pub async fn list_folder_files(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault"], zh_fields)?;
    let (page, page_size) = pager(&req);
    let (list, total) = folder::list_files_service(
        &state,
        auth.uid,
        &vault,
        &req.string("path"),
        &req.string("pathHash"),
        &req.string("sortBy"),
        &req.string("sortOrder"),
        page,
        page_size,
    )
    .await
    .map_err(|e| shape(e, &trace_id))?;
    let data = json!({
        "list": if list.is_empty() { Value::Null } else { Value::Array(list) },
        "pager": {"page": page, "pageSize": page_size, "totalRows": total},
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `GET /api/folder/tree`（Go `handler_folder.go:205` → `folderService.GetTree` `folder_service.go:831-948`）。
pub async fn folder_tree(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    let vault = req.vault();
    enforce_vault_access(&auth, &vault)?;
    require(&req, &["vault"], zh_fields)?;
    let data = folder::get_tree_service(&state, auth.uid, &vault, req.i64("depth"))
        .await
        .map_err(|e| shape(e, &trace_id))?;
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// 把 service 层 `FnsError` 归一化到 Go 的两类出口：
/// - handler 层的 305/315 等 → `Res` 形状（保留原样）；
/// - service 层的 420/445-451/301 等 → `AppError` 形状（无 `status`），
///   `traceId` 取当前请求上下文。
fn shape(e: FnsError, trace_id: &str) -> FnsError {
    match e.code {
        ERR_INVALID_PARAMS | ERR_AUTH_TOKEN_SCOPE_RESTRICTED | ERR_INVALID_PATH | ERR_NOT_FOUND_API | ERR_NOT_USER_AUTH_TOKEN => e,
        _ => FnsError::app_with_details(e.code, trace_id, e.app_details.clone()),
    }
}
