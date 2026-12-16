//! 分享端点（最小可用集）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{enforce_vault_access, verify_permissions, AuthUser};
use crate::code::*;
use crate::hash::encode_hash32;
use crate::i18n::ReqLang;
use crate::service;
use crate::state::AppState;
use crate::trace::TraceId;
use sqlx::Row;

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 分享创建/取消成功后的 WS 通知（Go `ShareSyncRefresh`）。
///
/// Go 依据：
/// - `internal/routers/websocket_router/action.go:241` 定义 `ShareSyncRefresh`；
/// - `internal/routers/api_router/handler_share.go:75`（`Create` 成功后）与
///   `:287`（`Cancel` 成功后）各发一次：
///   `h.WSS.BroadcastToUser(uid, code.Success.WithVault(params.Vault), websocket_router.ShareSyncRefresh)`；
/// - `pkg/app/websocket.go:1860-1900` `BroadcastToUser` 扇出到该 uid 的**全部**连接
///   （无 self 排除），帧为 `"<action>|<Res>"`。
///
/// `Res` 外壳（`pkg/app/app.go:81-91`）：`code/status/message` 恒在，`data` 为 nil 且带
/// `omitempty` 故**不出现**；`vault` 同样带 `omitempty`，空 vault 时整键不出现。
async fn broadcast_share_sync_refresh(state: &Arc<AppState>, uid: i64, vault: &str) {
    let mut body = res_body(SUCCESS, None, None);
    if !vault.is_empty() {
        body["vault"] = Value::String(vault.to_string());
    }
    state
        .ws
        .broadcast(
            uid,
            None,
            format!("{}|{body}", crate::ws::ACT_SHARE_SYNC_REFRESH),
        )
        .await;
}

fn share_token_generate(cfg: &crate::config::Config, sid: i64, uid: i64) -> String {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let expires = chrono::Utc::now().timestamp() + cfg.share_token_expiry_secs;
    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(&(sid as u64).to_be_bytes());
    payload.extend_from_slice(&(uid as u64).to_be_bytes());
    payload.extend_from_slice(&(expires as u64).to_be_bytes());
    let key_input = format!("{}_{}", cfg.share_token_key, cfg.machine_id);
    let key = Sha256::digest(key_input.as_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(&payload);
    let tag = &mac.finalize().into_bytes()[..16];
    let mut combined = payload;
    combined.extend_from_slice(tag);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(combined)
}

fn share_token_parse(cfg: &crate::config::Config, token: &str) -> Option<(i64, i64, i64)> {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let data = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(token).ok()?;
    if data.len() != 40 {
        return None;
    }
    let payload = &data[..24];
    let tag = &data[24..];
    let key_input = format!("{}_{}", cfg.share_token_key, cfg.machine_id);
    let key = Sha256::digest(key_input.as_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
    mac.update(payload);
    let expected = &mac.finalize().into_bytes()[..16];
    if tag != expected {
        return None;
    }
    let sid = i64::from_be_bytes(payload[0..8].try_into().unwrap());
    let uid = i64::from_be_bytes(payload[8..16].try_into().unwrap());
    let exp = i64::from_be_bytes(payload[16..24].try_into().unwrap());
    if chrono::Utc::now().timestamp() > exp {
        return None;
    }
    Some((sid, uid, exp))
}

#[derive(Deserialize)]
pub struct CreateBody {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    expire_at: i64,
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<CreateBody>,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(ERR_SERVER_INTERNAL, "read-only"));
    }
    let vault = body.vault;
    let path = body.path;
    let hash = if body.path_hash.is_empty() {
        encode_hash32(&path)
    } else {
        body.path_hash
    };
    let _vault_id = service::resolve_vault_id(&state, auth.uid, &vault).await?;
    let is_note = path.to_lowercase().ends_with(".md");
    let (res_type, res_id) = if is_note {
        let rec = service::get_note(&state, auth.uid, &vault, &path, Some(&hash), false).await?;
        ("note", rec.id)
    } else {
        return Err(FnsError::app(ERR_FILE_NOT_FOUND, ""));
    };
    let pool = state.db.share(auth.uid).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let resources = json!({res_type: [res_id.to_string()]});
    let res_json = serde_json::to_string(&resources).unwrap();
    let now = now_str();
    let expires_str = if body.expire_at > 0 {
        chrono::DateTime::from_timestamp(body.expire_at, 0).map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
    } else {
        None
    };
    let has_password = !body.password.is_empty();
    // Go share_service.go:248-257: bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost=10).
    let pwd_hash = if body.password.is_empty() {
        String::new()
    } else {
        bcrypt::hash(&body.password, bcrypt::DEFAULT_COST)
            .map_err(|e| FnsError::with_details(ERR_FAILED, e.to_string()))?
    };
    let r = sqlx::query(
        "INSERT INTO user_share (uid, res_type, res_id, res, status, view_count, password, created_at, updated_at, expires_at)
         VALUES (?, ?, ?, ?, 1, 0, ?, ?, ?, ?)"
    )
    .bind(auth.uid)
    .bind(res_type)
    .bind(res_id)
    .bind(res_json)
    .bind(pwd_hash)
    .bind(&now)
    .bind(&now)
    .bind(expires_str)
    .execute(&pool).await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let sid = r.last_insert_rowid();
    let token = share_token_generate(&*state.cfg(), sid, auth.uid);
    let data = json!({
        "id": res_id,
        "type": res_type,
        "token": token,
        "expiresAt": body.expire_at,
        "shortLink": "",
        "isPassword": has_password,
        "baseUrl": ""
    });
    // Go handler_share.go:75：创建成功后通知该用户的其他客户端刷新分享状态。
    broadcast_share_sync_refresh(&state, auth.uid, &vault).await;
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

#[derive(Deserialize)]
pub struct QueryParams {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path_hash: String,
}

pub async fn query(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<QueryParams>,
) -> FnsResult<Json<Value>> {
    let pool = state.db.share(auth.uid).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let vault_id = service::resolve_vault_id(&state, auth.uid, &q.vault).await?;
    // find note id by path_hash
    let note_row = sqlx::query("SELECT id FROM note WHERE vault_id=? AND path_hash=? AND action!='delete' LIMIT 1")
        .bind(vault_id).bind(&q.path_hash)
        .fetch_optional(&state.db.user(auth.uid).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?)
        .await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let note_id: i64 = note_row.map(|r| r.get("id")).unwrap_or(0);
    // find share
    let row = sqlx::query("SELECT id, res, expires_at, password, short_link FROM user_share WHERE uid=? AND res_type='note' AND res_id=? AND status=1 LIMIT 1")
        .bind(auth.uid).bind(note_id)
        .fetch_optional(&pool).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
        .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;
    let sid: i64 = row.get("id");
    let token = share_token_generate(&*state.cfg(), sid, auth.uid);
    let expires_at: Option<String> = row.get("expires_at");
    let password: String = row.get("password");
    let short_link: String = row.get("short_link");
    let main_type = "note";
    let data = json!({
        "id": note_id,
        "type": main_type,
        "token": token,
        "expiresAt": 0,
        "shortLink": short_link,
        "isPassword": !password.is_empty(),
        "baseUrl": ""
    });
    let _ = expires_at;
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

#[derive(Deserialize)]
pub struct CancelBody {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path_hash: String,
}

pub async fn cancel(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Json(body): Json<CancelBody>,
) -> FnsResult<Json<Value>> {
    let pool = state.db.share(auth.uid).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    if body.id > 0 {
        sqlx::query("UPDATE user_share SET status=2 WHERE uid=? AND res_id=?")
            .bind(auth.uid).bind(body.id).execute(&pool).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    } else if !body.vault.is_empty() && !body.path_hash.is_empty() {
        let vault_id = service::resolve_vault_id(&state, auth.uid, &body.vault).await?;
        let note_row = sqlx::query("SELECT id FROM note WHERE vault_id=? AND path_hash=? LIMIT 1")
            .bind(vault_id).bind(&body.path_hash)
            .fetch_optional(&state.db.user(auth.uid).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?)
            .await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        let nid: i64 = note_row.map(|r| r.get("id")).unwrap_or(0);
        sqlx::query("UPDATE user_share SET status=2 WHERE uid=? AND res_id=?")
            .bind(auth.uid).bind(nid).execute(&pool).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    }
    // Go handler_share.go:287：取消成功后同样广播（`params.Vault`，与 create 同一 action）。
    broadcast_share_sync_refresh(&state, auth.uid, &body.vault).await;
    Ok(Json(res_body(SUCCESS, None, None)))
}

fn extract_share_token(headers: &HeaderMap) -> String {
    if let Some(v) = headers.get("share-token") { if let Ok(s)=v.to_str(){ if !s.is_empty(){return s.to_string();} } }
    if let Some(v) = headers.get("Share-Token") { if let Ok(s)=v.to_str(){ if !s.is_empty(){return s.to_string();} } }
    String::new()
}

pub async fn note_get(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    // Go middleware/share_auth_token.go + service VerifyShare：token/密码/过期/授权统一校验。
    let (note_id, uid) = verify_share_token(&state, &headers, &q, "note").await?;
    let query_id: i64 = q.get("id").and_then(|s| s.parse().ok()).unwrap_or(note_id);
    let _ = query_id;
    // fetch note by id across user db
    let user_pool = state.db.user(uid).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let note_row = sqlx::query("SELECT path, path_hash, content_hash, version, ctime, mtime, size, updated_timestamp, updated_at, created_at FROM note WHERE id=?")
        .bind(note_id).fetch_optional(&user_pool).await.map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
        .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;
    let content = crate::service::read_content(&state, uid, note_id).await.unwrap_or_default();
    let path: String = note_row.get("path");
    let path_hash: String = note_row.get("path_hash");
    let content_hash: String = note_row.get("content_hash");
    let version: i64 = note_row.get("version");
    let ctime: i64 = note_row.get("ctime");
    let mtime: i64 = note_row.get("mtime");
    let updated_timestamp: i64 = note_row.get("updated_timestamp");
    let updated_at: Option<String> = note_row.get("updated_at");
    let created_at: Option<String> = note_row.get("created_at");
    let data = json!({
        "path": path,
        "pathHash": path_hash,
        "content": content,
        "contentHash": content_hash,
        "fileLinks": {},
        "version": version,
        "ctime": ctime,
        "mtime": mtime,
        "lastTime": updated_timestamp,
        "updatedAt": updated_at,
        "createdAt": created_at,
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------- GET /api/share/file ----------------
//
// Go 权威：
// - `internal/routers/api_router/handler_share.go:133-184` `FileGet`
// - `internal/service/share_service.go:1368-1394` `GetSharedFileInfo`
// - `internal/middleware/share_auth_token.go` + `share_service.go:300-384 `VerifyShare`
//   （已由本文件的 `verify_share_token` 覆盖，复用）
// - `internal/dto/share_dto.go:38-41` `ShareResourceRequest`
//
// 与 Go 的差异（均为能力缺失，已在报告列明）：
// 1. `http.ServeContent` 的完整语义只实现了「单区间 Range → 206」「If-None-Match → 304」
//    与 `Last-Modified`；多区间 Range 回落整文件 200（`file.rs` 同款取舍）。
// 2. Go 用 `os.Open` + 零拷贝 `ServeContent`，此处 `std::fs::read` 整块进内存。
// 3. Content-Disposition **不设**（Go 也没设，`handler_share.go:174-183`）；`file.rs`
//    的 `GET /api/file` 额外设了它，两者行为不同属 Go 原样。

/// Go `mime.TypeByExtension` 的常用子集（`share_service.go:1377-1383`），未命中回落
/// `application/octet-stream`。与 `routes/file.rs:301-335` 的表一致（私有 fn 无法复用）。
fn share_file_content_type(path: &str) -> &'static str {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "json" => "application/json",
        "css" => "text/css; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        _ => "application/octet-stream",
    }
}

/// 解析单区间 `Range: bytes=start-end`（RFC 7233 §2.1 常用子集）。
/// 语法不合法 / 越界 / 多区间 → `None`（回落整文件 200，与 `routes/file.rs:469-501` 同款）。
fn share_parse_single_range(value: &str, total: u64) -> Option<(u64, u64)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let a = a.trim();
    let b = b.trim();
    if total == 0 {
        return None;
    }
    if a.is_empty() {
        let n: u64 = b.parse().ok()?;
        if n == 0 {
            return None;
        }
        let n = n.min(total);
        return Some((total - n, total - 1));
    }
    let start: u64 = a.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if b.is_empty() {
        total - 1
    } else {
        b.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

/// Go `time.UnixMilli(mtime)` 的 HTTP-date（`http.ServeContent` 的 `Last-Modified`）。
fn share_http_date(mtime_ms: i64) -> Option<String> {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(mtime_ms)
        .map(|d| d.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

/// `GET /api/share/file`（Go `handler_share.go:133-184` `FileGet`）。
///
/// 流程（逐行对齐 Go）：
/// 1. 绑定 `ShareResourceRequest`：`id` 必填（`binding:"required"`）→ 305；
/// 2. `share_token` 取自 ShareAuthToken 中间件，缺失 → 306（`handler_share.go:144-150`）；
/// 3. `GetSharedFileInfo`：`VerifyShare(token, id, "file", password)` → 480/481/482/483/484；
///    文件行不存在或 `action='delete'` → 455（`share_service.go:1384-1390`）；
/// 4. 打开 `SavePath` 失败 → **HTTP 404 空体**（`handler_share.go:166-171`，
///    与业务失败先回 JSON 再 404 的两段语义不同）；
/// 5. `Content-Type` / `Cache-Control` / `ETag` + `ServeContent`（205 行 183）。
pub async fn file_get(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // 1. Go `binding:"required"` on `ShareResourceRequest.ID` → 305。
    //    键取 **json tag** 而不是结构体名：`cmd/run_server.go:409-415` 给 validator
    //    注册了 `RegisterTagNameFunc`（返回 json tag），`pkg/app/form.go:82-90` 用
    //    `validationErr.Field()` 当键；`ShareResourceRequest.ID` 带 `json:"id"`，
    //    故 Go 输出的是 `id`（详见 `REMAINING-GAPS.md` 技术债 #6）。
    let id_str = q.get("id").cloned().unwrap_or_default();
    let file_id: i64 = match id_str.parse::<i64>() {
        Ok(v) if v != 0 => v,
        _ => return validation_error(&["id"], zh_fields).into_response(),
    };

    // 2+3. ShareAuthToken 校验（token / 状态 / 过期 / 密码 / resources["file"] 授权）。
    let (_share_res_id, uid) = match verify_share_token(&state, &headers, &q, "file").await {
        Ok(v) => v,
        Err(mut e) => {
            if e.trace_id.is_empty() {
                e.trace_id = trace_id.clone();
            }
            return e.into_response();
        }
    };

    // Go `share_service.go:1384-1390`：`fileRepo.GetByID` 失败或已删除 → 455。
    // 注意：`file` 表在 **file 分库**（`db.rs:75-79 FILE_SCHEMA` / `config.rs:336
    // file_db_path`），必须用 `db.file(uid)`，不能用 `db.user(uid)`。
    let file_pool = match state.db.file(uid).await {
        Ok(p) => p,
        Err(e) => return db_err(e).into_response(),
    };
    let row = match crate::file_common::find_by_id(&file_pool, file_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return FnsError::app(ERR_FILE_NOT_FOUND, &trace_id).into_response(),
        Err(e) => return db_err(e).into_response(),
    };
    if row.is_deleted() {
        return FnsError::app(ERR_FILE_NOT_FOUND, &trace_id).into_response();
    }

    // Go `share_service.go:1375-1382`：ETag 优先取 content_hash，空则 path_hash。
    let etag = if row.content_hash.is_empty() {
        row.path_hash.clone()
    } else {
        row.content_hash.clone()
    };
    // Go `share_service.go:1379-1383`：Content-Type 由路径扩展名推导。
    let content_type = share_file_content_type(&row.path);
    // Go `share_service.go:1394`：`filepath.Base(file.Path)` 作为 ServeContent 的 name。
    let file_name = std::path::Path::new(&row.path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();
    let _ = file_name; // ServeContent 的 name 仅用于推导 Content-Type（已单独算好）。

    // Go `handler_share.go:166-171`：`os.Open(savePath)` 失败 → `AbortWithStatus(404)`（空体）。
    let bytes = match std::fs::read(state.cfg().file_dat_path(uid, row.id)) {
        Ok(b) => b,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };

    // `If-None-Match` → 304（Go ServeContent 在同值 ETag 时直接返回）。
    if let Some(inm) = headers.get("if-none-match").and_then(|v| v.to_str().ok()) {
        if inm.split(',').any(|t| t.trim().trim_start_matches("W/") == etag) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(v) = etag.parse() {
                resp.headers_mut().insert("etag", v);
            }
            return resp;
        }
    }

    let total = bytes.len() as u64;
    let range = headers
        .get("range")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| share_parse_single_range(v, total));
    let (status, body, content_range) = match range {
        Some((start, end)) => (
            StatusCode::PARTIAL_CONTENT,
            bytes[start as usize..=end as usize].to_vec(),
            Some(format!("bytes {start}-{end}/{total}")),
        ),
        None => (StatusCode::OK, bytes, None),
    };

    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    // Go `handler_share.go:174-177`：先设 Content-Type，ServeContent 不覆盖已有值。
    if let Ok(v) = content_type.parse() {
        h.insert("content-type", v);
    }
    // Go `handler_share.go:178`。
    h.insert(
        "cache-control",
        "public, s-maxage=31536000, max-age=31536000, must-revalidate"
            .parse()
            .expect("static header"),
    );
    // Go `handler_share.go:179-181`。
    if let Ok(v) = etag.parse() {
        h.insert("etag", v);
    }
    // Go `http.ServeContent(..., time.UnixMilli(mtime), ...)`。
    if let Some(d) = share_http_date(row.mtime) {
        if let Ok(v) = d.parse() {
            h.insert("last-modified", v);
        }
    }
    if let Some(cr) = content_range {
        if let Ok(v) = cr.parse() {
            h.insert("content-range", v);
        }
    }
    h.insert("accept-ranges", "bytes".parse().expect("static"));
    resp
}

// ---- 分享域补齐：Go router_api.go:101-106 / :130 的 4 个 auth 组端点 ----
// Go `pkg/code/common.go:106-110`（分享错误码 480-484）；文案已在 i18n 表中。
const ERR_SHARE_NOT_FOUND: i32 = 480;
const ERR_SHARE_EXPIRED: i32 = 481;
const ERR_SHARE_REVOKED: i32 = 482;
const ERR_SHARE_PASSWORD_REQUIRED: i32 = 483;
const ERR_SHARE_PASSWORD_INVALID: i32 = 484;

/// 端点侧功能点 RBAC（Go auth 组仅要求有效 UserAuthToken，rbac_function 对
/// `/api/share...` 返回 None；此处显式按读写拆分并复用 `verify_permissions`）。
fn require_function(auth: &AuthUser, function: &str) -> Result<(), FnsError> {
    if verify_permissions(&auth.scope, "rest", &auth.client_type, Some(function)) {
        Ok(())
    } else {
        Err(FnsError::with_details(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            format!("Permission denied: {function}"),
        ))
    }
}

fn check_required(vault: &str, path: &str, path_hash: &str, zh: bool) -> Result<(), FnsError> {
    let mut missing: Vec<&str> = Vec::new();
    if vault.is_empty() { missing.push("vault"); }
    if path.is_empty() { missing.push("path"); }
    if path_hash.is_empty() { missing.push("pathHash"); }
    if missing.is_empty() { Ok(()) } else { Err(validation_error(&missing, zh)) }
}

fn db_err(e: impl std::fmt::Display) -> FnsError {
    FnsError::with_details(ERR_DB_QUERY, e.to_string())
}

/// Go `user_share_repository.go:123-137 GetByPath` + `:139-143 GetByRes`（status=1）。
async fn find_active_share(
    state: &Arc<AppState>, uid: i64, vault_id: i64, path_hash: &str,
) -> Result<(sqlx::sqlite::SqliteRow, i64), FnsError> {
    let user_pool = state.db.user(uid).await.map_err(db_err)?;
    let note_row = sqlx::query(
        "SELECT id FROM note WHERE vault_id=? AND path_hash=? AND action!='delete' LIMIT 1")
        .bind(vault_id).bind(path_hash)
        .fetch_optional(&user_pool).await.map_err(db_err)?;
    let note_id: i64 = note_row.map(|r| r.get("id")).unwrap_or(0);
    let pool = state.db.share(uid).await.map_err(db_err)?;
    let row = sqlx::query(
        "SELECT id, uid, res_type, res_id, res, status, view_count, last_viewed_at, expires_at, password, short_link, created_at, updated_at FROM user_share WHERE uid=? AND res_type='note' AND res_id=? AND status=1 LIMIT 1")
        .bind(uid).bind(note_id)
        .fetch_optional(&pool).await.map_err(db_err)?
        .ok_or_else(|| FnsError::res(ERR_SHARE_NOT_FOUND, None, None))?;
    Ok((row, note_id))
}

fn expires_str(expire_at: i64) -> Option<String> {
    if expire_at > 0 {
        chrono::DateTime::from_timestamp(expire_at, 0)
            .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
    } else { None }
}

/// Go `pkg/app/app.go:168-186 ToResponseList`：data = {list, pager}。
fn pager_body(list: Value, page: i64, page_size: i64, total_rows: i64) -> Value {
    json!({"list": list, "pager": {"page": page, "pageSize": page_size, "totalRows": total_rows}})
}

/// Go `handler_share.go:446-466 getShareBaseUrl`：scheme(http 或
/// X-Forwarded-Proto=https) + "://" + Host。已知差异：无 ShareBaseUrl/ExtApiUrl/TLS 配置分支。
fn share_base_url(headers: &HeaderMap) -> String {
    let https = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("https")).unwrap_or(false);
    let host = headers.get("host").and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    format!("{}://{}", if https { "https" } else { "http" }, host)
}

fn basename(path: &str) -> &str { path.rsplit('/').next().unwrap_or(path) }
fn note_title(path: &str) -> String { basename(path).trim_end_matches(".md").to_string() }

// ---------------- POST /api/share/password ----------------

#[derive(Deserialize)]
pub struct PasswordBody {
    #[serde(default)] vault: String,
    #[serde(default)] path: String,
    #[serde(rename = "pathHash", default)] path_hash: String,
    #[serde(default)] password: String,
    #[serde(rename = "expireAt", default)] expire_at: i64,
}

/// Go `handler_share.go:300-323 UpdatePassword` +
/// `service/share_service.go:446-483 UpdateSharePassword` +
/// `user_share_repository.go:233-247 UpdatePassword/UpdateExpiresAt`。
pub async fn update_password(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Json(body): Json<PasswordBody>,
) -> FnsResult<Json<Value>> {
    require_function(&auth, "note_w")?;
    enforce_vault_access(&auth, &body.vault)?;
    check_required(&body.vault, &body.path, &body.path_hash, zh_fields)?;
    let vault_id = service::resolve_vault_id(&state, auth.uid, &body.vault).await?;
    let (row, _nid) = find_active_share(&state, auth.uid, vault_id, &body.path_hash).await?;
    let sid: i64 = row.get("id");
    // Go share_service.go:466-473：password != "" 时 bcrypt(DefaultCost=10)，否则 ""。
    let pwd_hash = if body.password.is_empty() {
        String::new()
    } else {
        bcrypt::hash(&body.password, bcrypt::DEFAULT_COST)
            .map_err(|e| FnsError::with_details(ERR_FAILED, e.to_string()))?
    };
    let exp = expires_str(body.expire_at);
    let now = now_str();
    let pool = state.db.share(auth.uid).await.map_err(db_err)?;
    sqlx::query("UPDATE user_share SET password=?, expires_at=?, updated_at=? WHERE id=? AND uid=?")
        .bind(&pwd_hash).bind(exp).bind(&now).bind(sid).bind(auth.uid)
        .execute(&pool).await.map_err(db_err)?;
    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------- POST /api/share/short_link ----------------

#[derive(Deserialize)]
pub struct ShortLinkBody {
    #[serde(default)] vault: String,
    #[serde(default)] path: String,
    #[serde(rename = "pathHash", default)] path_hash: String,
    #[serde(default)] url: String,
    #[serde(rename = "is_force", default)] is_force: bool,
}

/// `FNS_SHORT_LINK_*` 环境项对齐 Go `internal/config/short_link.go` 的
/// App.ShortLink(BaseURL/APIKey/Password/Cloaking)；Rust Config 无此字段。
fn short_link_config() -> (String, String, String, bool) {
    let base = std::env::var("FNS_SHORT_LINK_BASE_URL")
        .unwrap_or_else(|_| "https://sink.cool".to_string());
    let key = std::env::var("FNS_SHORT_LINK_API_KEY")
        .unwrap_or_else(|_| "SinkCool".to_string());
    let password = std::env::var("FNS_SHORT_LINK_PASSWORD").unwrap_or_default();
    let cloaking = std::env::var("FNS_SHORT_LINK_CLOAKING")
        .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    (base, key, password, cloaking)
}

fn parse_sink_response(status: i32, body: &str) -> Result<String, String> {
    if status != 200 && status != 201 {
        return Err(format!("sink.cool api error: status={status}, body={body}"));
    }
    let v: Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    Ok(v.get("shortLink").and_then(|x| x.as_str()).unwrap_or("").to_string())
}

/// 同步 HTTP POST（std::net::TcpStream，无新依赖）。
/// Go `pkg/shortlink/sink_cool.go:38-83`：POST {BaseURL}/api/link/create，
/// Content-Type: application/json，Authorization: Bearer <APIKey>，只接受 200/201。
fn sink_cool_create_sync(base_url: &str, api_key: &str, req_body: &Value) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::time::Duration;
    let rest = base_url.strip_prefix("http://").ok_or_else(|| {
        "short link upstream https not supported (no TLS client dependency)".to_string()
    })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() { return Err("short link upstream invalid base url".to_string()); }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse::<u16>().unwrap()),
        _ => (authority.to_string(), 80u16),
    };
    let mut stream = std::net::TcpStream::connect((host.as_str(), port)).map_err(|e| e.to_string())?;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout).map_err(|e| e.to_string())?;
    stream.set_write_timeout(timeout).map_err(|e| e.to_string())?;
    let payload = serde_json::to_vec(req_body).map_err(|e| e.to_string())?;
    let prefix = rest.strip_prefix(authority).unwrap_or("").trim_end_matches('/');
    let path = format!("{prefix}/api/link/create");
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n");
    if !api_key.is_empty() { req.push_str(&format!("Authorization: Bearer {api_key}\r\n")); }
    req.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", payload.len()));
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let head_end = text.find("\r\n\r\n")
        .ok_or_else(|| format!("malformed upstream response: {text}"))?;
    let head = &text[..head_end];
    let status: i32 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut body_str = &text[head_end + 4..];
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let mut decoded = String::new();
        loop {
            if let Some(nl) = body_str.find("\r\n") {
                let size = usize::from_str_radix(body_str[..nl].trim(), 16).unwrap_or(0);
                body_str = &body_str[nl + 2..];
                if size == 0 || body_str.len() < size { break; }
                decoded.push_str(&body_str[..size]);
                body_str = &body_str[size..];
                if body_str.starts_with("\r\n") { body_str = &body_str[2..]; }
            } else { break; }
        }
        return parse_sink_response(status, &decoded);
    }
    parse_sink_response(status, body_str)
}

/// Go `handler_share.go:335-364 CreateShortLink` +
/// `service/share_service.go:636-708 CreateShortLink`。
pub async fn create_short_link(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    headers: HeaderMap,
    Json(body): Json<ShortLinkBody>,
) -> FnsResult<Json<Value>> {
    require_function(&auth, "note_w")?;
    enforce_vault_access(&auth, &body.vault)?;
    check_required(&body.vault, &body.path, &body.path_hash, zh_fields)?;
    let vault_id = service::resolve_vault_id(&state, auth.uid, &body.vault).await?;
    let (row, note_id) = find_active_share(&state, auth.uid, vault_id, &body.path_hash).await?;
    let sid: i64 = row.get("id");
    let res_id: i64 = row.get("res_id");
    let short_link: String = row.get("short_link");
    // Go :658-661：非强制且已有短链直接返回缓存。
    if !body.is_force && !short_link.is_empty() {
        return Ok(Json(res_body(SUCCESS, Some(Value::String(short_link)), None)));
    }
    let expires_at: Option<String> = row.get("expires_at");
    // Go handler :347-351 用 c.Request.URL.Scheme（服务端请求通常为空 → "://host"）。
    // 已知差异：这里用 http（或 X-Forwarded-Proto=https）+ Host 头生成可用 URL。
    let base_url = share_base_url(&headers);
    let long_url = if !body.url.is_empty() {
        body.url.clone()
    } else {
        let token = share_token_generate(&*state.cfg(), sid, auth.uid);
        format!("{}/share/{}/{}", base_url.trim_end_matches('/'), res_id, token)
    };
    let user_pool = state.db.user(auth.uid).await.map_err(db_err)?;
    let title = sqlx::query("SELECT path FROM note WHERE id=?")
        .bind(note_id).fetch_optional(&user_pool).await.map_err(db_err)?
        .map(|r| note_title(&r.get::<String, _>("path"))).unwrap_or_default();
    let (sink_base, api_key, sink_password, cloaking) = short_link_config();
    // Go sink_cool.go:38-48：omitempty 语义，expiration 为 Unix 秒。
    let mut req_body = json!({"url": long_url});
    if let Some(ref exp) = expires_at {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(exp, "%Y-%m-%d %H:%M:%S") {
            req_body["expiration"] = json!(dt.and_utc().timestamp());
        }
    }
    if !sink_password.is_empty() { req_body["password"] = json!(sink_password); }
    if cloaking { req_body["cloaking"] = json!(true); }
    if !title.is_empty() { req_body["title"] = json!(title); }
    // 上游失败：Go handler :354-360 走 code.Failed.WithDetails(err.Error())（code 0）。
    let short_url = tokio::task::spawn_blocking(move || sink_cool_create_sync(&sink_base, &api_key, &req_body))
        .await.map_err(|e| FnsError::with_details(ERR_FAILED, e.to_string()))?
        .map_err(|e| FnsError::with_details(ERR_FAILED, e))?;
    // Go :702-705 UpdateShortLink。
    let pool = state.db.share(auth.uid).await.map_err(db_err)?;
    sqlx::query("UPDATE user_share SET short_link=? WHERE id=? AND uid=?")
        .bind(&short_url).bind(sid).bind(auth.uid)
        .execute(&pool).await.map_err(db_err)?;
    Ok(Json(res_body(SUCCESS, Some(Value::String(short_url)), None)))
}

// ---------------- GET /api/shares ----------------

#[derive(Deserialize)]
pub struct ListParams {
    #[serde(default)] page: Option<i64>,
    #[serde(rename = "pageSize", default)] page_size: Option<i64>,
    #[serde(rename = "sort_by", default)] sort_by: Option<String>,
    #[serde(rename = "sort_order", default)] sort_order: Option<String>,
}

/// Go `handler_share.go:378-403 List` + `service/share_service.go:488-596 ListShares`
/// + `pkg/app/pagination.go` + `pkg/app/app.go:168-186 ToResponseList`。
pub async fn list(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    headers: HeaderMap,
    Query(q): Query<ListParams>,
) -> FnsResult<Json<Value>> {
    require_function(&auth, "note_r")?;
    // Go pkg/app/pagination.go:14-17。
    let page = match q.page.unwrap_or(0) { p if p <= 0 => 1, p => p };
    let page_size = match q.page_size.unwrap_or(0) {
        p if p <= 0 => 10, p if p > 100 => 100, p => p,
    };
    let offset = if page > 0 { (page - 1) * page_size } else { 0 };
    // Go user_share_repository.go:190-206 排序白名单。
    let field = match q.sort_by.as_deref() {
        Some("created_at") => "created_at",
        Some("updated_at") => "updated_at",
        Some("expires_at") => "expires_at",
        _ => "created_at",
    };
    let dir = match q.sort_order.as_deref() { Some("asc") => "asc", _ => "desc" };
    let pool = state.db.share(auth.uid).await.map_err(db_err)?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_share WHERE uid=? AND status=1")
        .bind(auth.uid).fetch_one(&pool).await.map_err(db_err)?;
    if count == 0 {
        return Ok(Json(res_body(SUCCESS, Some(pager_body(json!([]), page, page_size, 0)), None)));
    }
    let sql = format!(
        "SELECT id, uid, res_type, res_id, res, status, view_count, last_viewed_at, expires_at, password, short_link, created_at, updated_at FROM user_share WHERE uid=? AND status=1 ORDER BY {field} {dir} LIMIT ? OFFSET ?");
    let rows = sqlx::query(&sql).bind(auth.uid).bind(page_size).bind(offset)
        .fetch_all(&pool).await.map_err(db_err)?;
    let user_pool = state.db.user(auth.uid).await.map_err(db_err)?;
    let vault_pool = state.db.vault(auth.uid).await.map_err(db_err)?;
    let base_url = share_base_url(&headers);
    let mut items: Vec<Value> = Vec::with_capacity(rows.len());
    for row in rows {
        let sid: i64 = row.get("id");
        let uid: i64 = row.get("uid");
        let res_type: String = row.get("res_type");
        let res_id: i64 = row.get("res_id");
        let res_str: String = row.get("res");
        let res: Value = serde_json::from_str(&res_str).unwrap_or_else(|_| json!({}));
        // 已知差异：Go tokenManager.ShareGenerate 的 payload 含 resources，
        // Rust 现有 HMAC 算法只含 (sid, uid, expires)，此处复用现有算法。
        let token = share_token_generate(&*state.cfg(), sid, uid);
        let url = format!("/share/{res_id}/{token}");
        let mut title = String::new();
        let mut note_path = String::new();
        let mut vault_name = String::new();
        match res_type.as_str() {
            "note" => {
                if let Some(n) = sqlx::query("SELECT path, vault_id, action FROM note WHERE id=?")
                    .bind(res_id).fetch_optional(&user_pool).await.map_err(db_err)? {
                    let action: String = n.get("action");
                    if action != "delete" {
                        let path: String = n.get("path");
                        let vid: i64 = n.get("vault_id");
                        title = note_title(&path);
                        note_path = path;
                        vault_name = sqlx::query_scalar::<_, String>("SELECT vault FROM vault WHERE id=?")
                            .bind(vid).fetch_optional(&vault_pool).await.map_err(db_err)?
                            .unwrap_or_default();
                    }
                }
            }
            "file" => {
                // 修正：`file` 表在 file 分库（Go `fileRepo` = `db_file_<uid>`），
                // 原先误用 `user_pool`，导致存在 file 分享时 `GET /api/shares` 整条 301。
                let file_pool = state.db.file(uid).await.map_err(db_err)?;
                if let Some(f) = sqlx::query("SELECT path FROM file WHERE id=?")
                    .bind(res_id).fetch_optional(&file_pool).await.map_err(db_err)? {
                    let path: String = f.get("path");
                    title = basename(&path).to_string();
                }
            }
            _ => {}
        }
        let password: String = row.get("password");
        let short_link: String = row.get("short_link");
        let status: i64 = row.get("status");
        let view_count: i64 = row.get("view_count");
        let last_viewed_at: Option<String> = row.get("last_viewed_at");
        let expires_at: Option<String> = row.get("expires_at");
        let created_at: Option<String> = row.get("created_at");
        let updated_at: Option<String> = row.get("updated_at");
        // 已知差异：Go time.Time 输出 RFC3339Nano（带时区偏移），这里原样输出
        // 数据库中已有的 datetime 字符串（零值为 null）。
        items.push(json!({
            "id": sid, "uid": uid, "title": title, "url": url, "res": res,
            "notePath": note_path, "vaultName": vault_name,
            "isPassword": !password.is_empty(), "status": status,
            "viewCount": view_count, "lastViewedAt": last_viewed_at,
            "expiresAt": expires_at, "shortLink": short_link,
            "createdAt": created_at, "updatedAt": updated_at, "baseUrl": base_url,
        }));
    }
    Ok(Json(res_body(SUCCESS,
        Some(pager_body(Value::Array(items), page, page_size, count)), None)))
}

// ---------------- GET /api/notes/share-paths ----------------

/// Go `handler_share.go:413-435 NoteSharePaths` +
/// `service/share_service.go:720-752 GetActiveNotePathsByVault`。
pub async fn note_share_paths(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let vault = q.get("vault").cloned().unwrap_or_default();
    if vault.is_empty() { return Err(FnsError::res(ERR_INVALID_PARAMS, None, None)); }
    require_function(&auth, "note_r")?;
    enforce_vault_access(&auth, &vault)?;
    let vault_id = service::resolve_vault_id(&state, auth.uid, &vault).await?;
    // Go user_share_repository.go:257-270 ListActiveNoteResIDs：无 expires_at 检查。
    let pool = state.db.share(auth.uid).await.map_err(db_err)?;
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT res_id FROM user_share WHERE uid=? AND res_type='note' AND status=1")
        .bind(auth.uid).fetch_all(&pool).await.map_err(db_err)?;
    if ids.is_empty() {
        return Ok(Json(res_body(SUCCESS, Some(json!([])), None)));
    }
    let user_pool = state.db.user(auth.uid).await.map_err(db_err)?;
    let mut paths: Vec<Value> = Vec::new();
    for id in ids {
        if let Some(n) = sqlx::query("SELECT path, vault_id, action FROM note WHERE id=?")
            .bind(id).fetch_optional(&user_pool).await.map_err(db_err)? {
            let vid: i64 = n.get("vault_id");
            let action: String = n.get("action");
            if vid == vault_id && action != "delete" {
                paths.push(Value::String(n.get::<String, _>("path")));
            }
        }
    }
    Ok(Json(res_body(SUCCESS, Some(Value::Array(paths)), None)))
}

// ---- 公开只读入口的 ShareAuthToken 校验 ----
// Go `middleware/share_auth_token.go:18-98` + `service/share_service.go:300-384 VerifyShare`。
// 返回通过校验的 `res_id`。
async fn verify_share_token(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    q: &HashMap<String, String>,
    rtp: &str,
) -> FnsResult<(i64, i64)> {
    // Go middleware :23-42：Header -> Query(shareToken/share_token) -> PostForm。
    let mut token = extract_share_token(headers);
    if token.is_empty() {
        token = q.get("shareToken").or_else(|| q.get("share_token"))
            .cloned().unwrap_or_default();
    }
    if token.is_empty() {
        return Err(FnsError::res(ERR_INVALID_USER_AUTH_TOKEN, None, None));
    }
    // Go service :301-305 ShareParse。
    let (sid, uid, _exp) = share_token_parse(&*state.cfg(), &token)
        .ok_or_else(|| FnsError::res(ERR_INVALID_USER_AUTH_TOKEN, None, None))?;
    let pool = state.db.share(uid).await.map_err(db_err)?;
    // Go service :307-311 GetByID(entity.UID, entity.SID)。
    let row = sqlx::query(
        "SELECT status, expires_at, password, res, res_id FROM user_share WHERE id=? AND uid=?")
        .bind(sid).bind(uid)
        .fetch_optional(&pool).await.map_err(db_err)?
        .ok_or_else(|| FnsError::res(ERR_SHARE_NOT_FOUND, None, None))?;
    let status: i64 = row.get("status");
    // Go :313-315 Status != 1 -> ErrShareCancelled -> middleware :80-81 ErrorShareRevoked(482)。
    if status != 1 {
        return Err(FnsError::res(ERR_SHARE_REVOKED, None, None));
    }
    // Go :317-321 零值 ExpiresAt 表示永久有效，否则超过截止时间即 ErrShareExpired。
    let expires_at: Option<String> = row.get("expires_at");
    if let Some(ref s) = expires_at {
        if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
            if chrono::Utc::now().naive_utc() > dt {
                return Err(FnsError::res(ERR_SHARE_EXPIRED, None, None));
            }
        }
    }
    // Go :323-324 的 100ms 防枚举延迟此处省略（已知差异）。
    // Go middleware :72-75：password 取自 Query/PostForm。
    let password = q.get("password").cloned().unwrap_or_default();
    let stored: String = row.get("password");
    if !stored.is_empty() {
        if password.is_empty() {
            return Err(FnsError::res(ERR_SHARE_PASSWORD_REQUIRED, None, None));
        }
        // Go :335 bcrypt.CompareHashAndPassword；:339-350 的旧 32 位 MD5 兼容与
        // 后台静默升级未实现（无 MD5 依赖），属已知差异。
        if !bcrypt::verify(&password, &stored).unwrap_or(false) {
            return Err(FnsError::res(ERR_SHARE_PASSWORD_INVALID, None, None));
        }
    }
    // Go middleware :52-68 rid 必填；service :360-377 resources[rtp] 必须含 rid。
    let res_id: i64 = row.get("res_id");
    let rid = q.get("id").cloned().unwrap_or_else(|| res_id.to_string());
    let res_str: String = row.get("res");
    let res: Value = serde_json::from_str(&res_str).unwrap_or_else(|_| json!({}));
    let authorized = res.get(rtp).and_then(|v| v.as_array())
        .map(|a| a.iter().any(|v| v.as_str() == Some(rid.as_str())))
        .unwrap_or(false);
    if !authorized {
        return Err(FnsError::res(ERR_SHARE_REVOKED, None, None));
    }
    Ok((res_id, uid))
}
