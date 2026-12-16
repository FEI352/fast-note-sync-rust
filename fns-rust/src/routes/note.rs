//! 笔记端点：GET /api/note、POST /api/note。
//!
//! 语义对齐 Go `internal/routers/api_router/handler_note.go` 的 `Get` 与 `CreateOrUpdate`，
//! 以及 `internal/dao/note_repository.go` 的读写路径（正文落盘、DB 不存正文）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::hash::{encode_hash32, validate_path};
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn parse_bool(v: Option<&String>) -> bool {
    match v {
        None => false,
        Some(s) => matches!(s.as_str(), "1" | "true" | "TRUE" | "True"),
    }
}

/// HTTP 400 JSON rejection for the anti-wipe hard gates.
///
/// Unlike the legacy FNS error shape (HTTP 200 + business `code`), these gates
/// must fail loudly at the HTTP layer so scripts that ignore `code` still stop.
fn bad_request(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "code": 0,
            "status": false,
            "message": message,
        })),
    )
        .into_response()
}

/// Normalize a note path for guard matching: unify separators, drop empty and `.` segments.
fn normalize_guard_path(path: &str) -> String {
    let unified = path.replace('\\', "/");
    let mut segs: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            other => segs.push(other),
        }
    }
    segs.join("/")
}

/// True when the normalized path is a direct `.md` child under any configured
/// protected directory prefix (`FNS_ANTI_WIPE_PREFIXES`).
fn is_protected_note(path: &str, prefixes: &[String]) -> bool {
    let norm = normalize_guard_path(path);
    prefixes.iter().any(|prefix| {
        let prefix = normalize_guard_path(prefix);
        if prefix.is_empty() {
            return false;
        }
        let Some(rest) = norm
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_prefix('/'))
        else {
            return false;
        };
        !rest.is_empty() && !rest.contains('/') && rest.ends_with(".md")
    })
}

/// `GET /api/note`
///
/// 参数：vault(必填) / path(必填) / pathHash(可缺省) / isRecycle(可选)。
/// 响应 data 对齐 `NoteWithFileLinksResponse`（不含笔记主键）。
pub async fn get_note(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    let path = q.get("path").cloned().unwrap_or_default();
    // vault 白名单在参数校验之前（对齐 Go 中间件顺序）：受限令牌缺 vault 亦先 315。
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

    // 核心逻辑（查库 + 读磁盘正文）由 `service::get_note` 提供，REST 与 MCP 共用。
    let record = match crate::service::get_note(
        &state,
        auth.uid,
        &vault,
        &path,
        Some(&path_hash),
        is_recycle,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            // 正文文件缺失：Go 走普通 AppError（HTTP 200、code=300、details 为字符串数组）。
            if e.code == ERR_SERVER_INTERNAL && !e.app_details.is_empty() {
                return Ok(Json(app_error_body(300, e.app_details, &trace_id)));
            }
            // 保持既有 REST 形状：库层错误在 REST 侧统一暴露为 300。
            let code = if e.code == ERR_DB_QUERY { ERR_SERVER_INTERNAL } else { e.code };
            return Err(FnsError::app(code, &trace_id));
        }
    };

    let data = {
        // P0-13：`![[...]]` 嵌入解析（Go `handler_note.go:85` 调
        // `FileService.ResolveEmbedLinks`）。解析失败一律降级为空映射，
        // 与 Go 侧「只记日志、照常返回」一致（`handler_note.go:86-88`）。
        // 无 `![[` 的正文直接返回空表，省掉一次 vault 查询。
        let file_links = if record.content.contains("![[") {
            match crate::service::resolve_vault_id(&state, auth.uid, &vault).await {
                Ok(vault_id) => {
                    crate::links::resolve_embed_links(
                        &state,
                        auth.uid,
                        vault_id,
                        &record.path,
                        &record.content,
                    )
                    .await
                }
                Err(_) => serde_json::json!({}),
            }
        } else {
            serde_json::json!({})
        };
        record.to_rest_get_value_with_links(file_links)
    };
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// `POST /api/note` 请求体，字段对齐 `NoteModifyOrCreateRequest`。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteUpsert {
    pub vault: String,
    pub path: String,
    #[serde(default)]
    pub path_hash: String,
    #[serde(default)]
    pub base_hash: String,
    #[serde(default)]
    pub base_hash_missing: bool,
    /// `content` MUST be present on POST /api/note. Missing/null is rejected with
    /// HTTP 400 instead of silently defaulting to "" (2026-12-16 anti-wipe incident).
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub create_only: bool,
    #[serde(default)]
    pub context: String,
    #[serde(default)]
    pub is_conflict_resolved: bool,
    /// Explicit override for the anti-wipe guard (`forceEmpty` / `force_empty`).
    #[serde(default, alias = "force_empty")]
    pub force_empty: bool,
}

/// `POST /api/note`
///
/// 顺序对齐 Go：参数校验 → 路径校验 → 补哈希/时间戳 → 存在性检查 → 写入 → 响应 NoteDTO。
pub async fn create_or_update(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Result<Response, FnsError> {
    // 只读模式：影子实例拒绝写入（底层库以 mode=ro 打开，写操作本就会失败，
    // 这里提前返回以避免拿到底层 SQLite 错误文案）。
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    // 手动解析 body：失败回 305 + Res 外壳（HTTP 恒 200），不让 axum Json
    // 提取器短路成 HTTP 400/415（审查C P2-1）。
    let mut body: NoteUpsert = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(e) => return Err(FnsError::with_details(ERR_INVALID_PARAMS, e.to_string())),
    };
    // Anti-wipe gate #1 (2026-12-16): missing/null `content` must never default to "".
    // Legitimate clients creating an empty note explicitly pass `"content": ""` (Some("")).
    let content = match body.content.take() {
        Some(c) => c,
        None => {
            return Ok(bad_request(
                "content field is required on POST /api/note; use GET /api/note to read",
            ));
        }
    };
    // vault 白名单：Go 中间件以 RequestParam 取 vault（query 优先、其次 JSON body，
    // 见 pkg/app/form.go）。此处对 body.vault（实际操作目标）与 query.vault
    // （若存在且不同）双查，任一不在白名单即 315（审查C P0-2）。
    enforce_vault_access(&auth, &body.vault)?;
    if let Some(qv) = q.get("vault") {
        if qv != &body.vault {
            enforce_vault_access(&auth, qv)?;
        }
    }
    if body.vault.is_empty() || body.path.is_empty() {
        let mut missing: Vec<&str> = Vec::new();
        if body.vault.is_empty() {
            missing.push("vault");
        }
        if body.path.is_empty() {
            missing.push("path");
        }
        return Err(validation_error(&missing, zh_fields));
    }

    if !validate_path(&body.path) {
        return Err(FnsError::new(ERR_INVALID_PATH));
    }

    if body.path_hash.is_empty() {
        body.path_hash = encode_hash32(&body.path);
    }
    if body.content_hash.is_empty() {
        body.content_hash = encode_hash32(&content);
    }
    if body.mtime == 0 {
        body.mtime = now_millis();
    }
    if body.ctime == 0 {
        body.ctime = body.mtime;
    }

    // Anti-wipe gate #2 (2026-12-16): refuse to replace a substantial existing
    // note under a configured protected prefix (`FNS_ANTI_WIPE_PREFIXES`) with an
    // empty/nearly-empty payload unless the caller explicitly opts in
    // (`forceEmpty: true` / `force_empty: true` / `X-Force-Empty: 1`).
    let force_empty = body.force_empty
        || headers
            .get("x-force-empty")
            .and_then(|v| v.to_str().ok())
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "True"))
            .unwrap_or(false);
    let anti_wipe_prefixes = state.cfg().anti_wipe_prefixes.clone();
    if !force_empty && is_protected_note(&body.path, &anti_wipe_prefixes) {
        let existing = match crate::service::get_note(
            &state,
            auth.uid,
            &body.vault,
            &body.path,
            Some(&body.path_hash),
            false,
        )
        .await
        {
            Ok(rec) => Some(rec.content),
            Err(_) => None,
        };
        if let Some(old_content) = existing {
            if old_content.trim().len() >= 200 && content.trim().len() < 80 {
                return Ok(bad_request(
                    "anti-wipe guard: refusing to wipe existing protected note; pass forceEmpty=true to override",
                ));
            }
        }
    }

    // Go：`UpdateCheckWithNote` 的任何 error 都被包成 `code.Failed.WithDetails(err.Error())`，
    // 即 `Res` 形状、code=0、details 为被包装错误的**当前语言文案**（实测 vault 不存在
    // → `{"code":0,"status":false,"message":"Failed","details":"Note Vault does not exist"}`）。
    let req = crate::service::UpsertReq {
        path: body.path.clone(),
        path_hash: body.path_hash.clone(),
        base_hash: body.base_hash.clone(),
        base_hash_missing: body.base_hash_missing,
        content: content.clone(),
        content_hash: body.content_hash.clone(),
        ctime: body.ctime,
        mtime: body.mtime,
        create_only: body.create_only,
    };

    // 写入路径（存在性检查 / 版本号 / 落盘 / 历史快照）由 `service::upsert_note` 提供，
    // REST 与 MCP `note_create_or_update` 共用同一实现。
    let record = match crate::service::upsert_note(
        &state,
        auth.uid,
        &body.vault,
        &auth.client_type,
        &req,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            // Go：`UpdateCheckWithNote` 的任何 error 都被包成 `Res`、code=0、
            // details 为被包装错误的当前语言文案。
            if e.code == ERR_VAULT_NOT_FOUND {
                return Err(FnsError::res(0, Some(message(e.code).to_string()), None));
            }
            // 库层错误在 REST 侧仍以 300 暴露（与重构前一致）。
            if e.code == ERR_DB_QUERY {
                return Err(FnsError::app_with_details(
                    ERR_SERVER_INTERNAL,
                    &trace_id,
                    vec![],
                ));
            }
            return Err(e);
        }
    };

    Ok(Json(res_body(SUCCESS, Some(record.to_rest_post_value()), None)).into_response())
}
