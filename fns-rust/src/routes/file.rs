//! REST 附件端点（P0-5）。
//!
//! 逐端点对齐 Go `internal/routers/api_router/handler_file.go` 与
//! `internal/routers/router_api.go:150-159`：
//!
//! | 路由 | Go handler | 行 |
//! |---|---|---|
//! | `GET /api/files` | `List` | 46 |
//! | `GET /api/file` | `GetInfo`（原始内容下载，`http.ServeContent`） | 93 |
//! | `DELETE /api/file` | `Delete` | 167 |
//! | `GET /api/file/info` | `Get`（元数据） | 232 |
//! | `PUT /api/file/restore` | `Restore` | 289 |
//! | `DELETE /api/file/recycle-clear` | `RecycleClear` | 356 |
//! | `POST /api/file/rename` | `Rename` | 394 |
//! | `POST /api/file` | `Upload`（multipart） | 474 |
//! | `OPTIONS /api/file`、`/api/file/info`、`/api/files` | 空 204 | 151/153/159 |
//!
//! 通用语义：
//! - HTTP 恒 200（`OPTIONS` 例外：Go 回 204 No Content），业务码在 body `code`；
//! - 参数绑定：`GET`/`DELETE` 走 query，`PUT`/`POST` 走 JSON body；`pathHash` 缺省时按
//!   `EncodeHash32(path)` 计算（每个 handler 都显式补算，见 `handler_file.go:111/203/265/...`）；
//! - RBAC：`/api/file*` 前缀 + 非 GET/HEAD/OPTIONS → `file_w`，读 → `file_r`
//!   （`internal/middleware/user_auth_token.go:105-125`），由 `AuthUser` 提取器统一处理，
//!   315 + `Permission denied: {path}`；
//! - 错误出口：handler 层（305/315/444/0）走 `Res` 形状；service 层（420/430/455/456/459/465/467）
//!   走 `apperrors.ErrorResponse` → `AppError` 形状（无 `status`）。逐端点按 Go 的实际出口选择。
//!
//! `POST /api/file` 的 body 格式**实测为 multipart/form-data**（Go `c.FormFile("file")`，
//! `handler_file.go:498`；swagger 标注 `@Accept multipart/form-data`），字段
//! `vault` / `path` / `pathHash` / `ctime` / `mtime` / `file`。本模块自带一个极简
//! multipart 解析器，避免为一条路由引入 `axum/multipart` + `multer` 依赖。
//!
//! 已知偏差：
//! - 上传整体读进内存后再落临时文件（Go `c.SaveUploadedFile` 是流式写盘）。受
//!   `DefaultBodyLimit`（1 GiB，见 `routes/mod.rs`）约束；
//! - 未写 `sync_log` / `backup` / `git-sync` 副作用（同 note 域现状，GAP-ANALYSIS P0-14）；
//! - `Rename` 不改 `fid`（文件夹域未实现，见 `ws_file.rs` 同名说明）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

use crate::auth::{enforce_vault_access, AuthUser};
use crate::code::*;
use crate::file_common::{self, file_dto, find_by_path_hash};
use crate::hash::{encode_hash32, encode_hash32_bytes, validate_path};
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::ws::broadcast_to_user;
use crate::ws_file::{self, ACT_FILE_SYNC_DELETE, ACT_FILE_SYNC_RENAME, ACT_FILE_SYNC_UPDATE};

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn db_err(trace_id: &str, e: impl std::fmt::Display) -> FnsError {
    FnsError::app_with_details(ERR_DB_QUERY, trace_id, vec![e.to_string()])
}

fn app_err(code: i32, trace_id: &str) -> FnsError {
    FnsError::app(code, trace_id)
}

// ---------------------------------------------------------------------------
// 请求参数
// ---------------------------------------------------------------------------

/// body（JSON 或 form-urlencoded）与 query 的合并视图；body 优先。
struct Req<'a> {
    body: Map<String, Value>,
    query: &'a HashMap<String, String>,
}

impl<'a> Req<'a> {
    fn parse(query: &'a HashMap<String, String>, body: &[u8]) -> Self {
        let body = if body.is_empty() {
            Map::new()
        } else if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body) {
            m
        } else {
            parse_form(body)
        };
        Self { body, query }
    }

    fn val(&self, key: &str) -> Option<Value> {
        if let Some(v) = self.body.get(key) {
            return Some(v.clone());
        }
        self.query.get(key).map(|s| Value::String(s.clone()))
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

    fn i64(&self, key: &str) -> i64 {
        match self.val(key) {
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
            Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
            _ => 0,
        }
    }

    fn bool(&self, key: &str) -> bool {
        match self.val(key) {
            Some(Value::Bool(b)) => b,
            Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
            Some(Value::String(s)) => matches!(s.trim(), "1" | "t" | "T" | "true" | "TRUE" | "True"),
            _ => false,
        }
    }

    fn vault(&self) -> String {
        let b = self.body.get("vault").and_then(|v| v.as_str()).unwrap_or("");
        if !b.is_empty() {
            b.to_string()
        } else {
            self.query.get("vault").cloned().unwrap_or_default()
        }
    }

    /// vault 白名单双查（body 与 query 都校验）。
    fn enforce_vault(&self, auth: &AuthUser) -> Result<(), FnsError> {
        enforce_vault_access(auth, &self.vault())?;
        let bv = self.body.get("vault").and_then(|v| v.as_str()).unwrap_or("");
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

/// `binding:"required"` 失败 → 305（`Res` 形状，与 Go `BindAndValid` 一致）。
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

/// Go 各 handler 里统一出现的 `if params.PathHash == "" { params.PathHash = EncodeHash32(params.Path) }`。
fn hash_or_compute(path_hash: &str, path: &str) -> String {
    if path_hash.is_empty() {
        encode_hash32(path)
    } else {
        path_hash.to_string()
    }
}

// ---------------------------------------------------------------------------
// multipart/form-data 解析（`POST /api/file`）
// ---------------------------------------------------------------------------

struct MultipartPart {
    name: String,
    filename: Option<String>,
    body: Vec<u8>,
}

/// 极简 multipart 解析器（RFC 7578 的常用子集）：
/// 只处理 `--boundary` 分隔、`Content-Disposition` 的 `name`/`filename`，
/// 忽略其余头（`Content-Type` 由扩展名决定，Go 也不用客户端上报的类型）。
fn parse_multipart(content_type: &str, body: &[u8]) -> Result<Vec<MultipartPart>, String> {
    let boundary = content_type
        .split(';')
        .map(|s| s.trim())
        .find_map(|s| s.strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
        .ok_or_else(|| "missing multipart boundary".to_string())?;
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();

    let mut idx = match find(body, &delim, 0) {
        Some(i) => i + delim.len(),
        None => return Err("multipart delimiter not found".to_string()),
    };
    loop {
        // 结束标记 `--`
        if body.get(idx..idx + 2) == Some(b"--") {
            break;
        }
        // 跳过 CRLF
        if body.get(idx..idx + 2) == Some(b"\r\n") {
            idx += 2;
        }
        let headers_end = match find(body, b"\r\n\r\n", idx) {
            Some(i) => i,
            None => break,
        };
        let headers = String::from_utf8_lossy(&body[idx..headers_end]).to_string();
        let data_start = headers_end + 4;
        let next = match find(body, &delim, data_start) {
            Some(i) => i,
            None => break,
        };
        // 去掉分隔符前的 CRLF
        let mut data_end = next;
        if data_end >= 2 && &body[data_end - 2..data_end] == b"\r\n" {
            data_end -= 2;
        }

        let mut name = String::new();
        let mut filename = None;
        for line in headers.split("\r\n") {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:") {
                for piece in line.split(';').map(|s| s.trim()) {
                    if let Some(v) = piece.strip_prefix("name=") {
                        name = v.trim_matches('"').to_string();
                    } else if let Some(v) = piece.strip_prefix("filename=") {
                        filename = Some(v.trim_matches('"').to_string());
                    }
                }
            }
        }
        parts.push(MultipartPart {
            name,
            filename,
            body: body[data_start..data_end].to_vec(),
        });
        idx = next + delim.len();
    }
    Ok(parts)
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

// ---------------------------------------------------------------------------
// 内容下载辅助（`GET /api/file`）
// ---------------------------------------------------------------------------

/// Go `mime.TypeByExtension` 的常用子集；未命中回落 `application/octet-stream`
/// （`file_service.go:648-651`）。
///
/// 对 crate 内其它「按 DB 行路径推 Content-Type」的入口开放
/// （`GET /attachments/*` 用同一张表，见 `src/attachment_static.rs`）。
pub(crate) fn content_type_for(path: &str) -> &'static str {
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

/// `GET /api/file`（Go `GetInfo`，`handler_file.go:93`）。
///
/// 返回**原始字节**（不是 JSON 外壳），带 `Content-Type` / `Cache-Control` / `ETag`，
/// 与 Go 的 `http.ServeContent` 行为对齐（本实现不含 Range 支持，见报告「已知偏差」）。
/// 业务失败时仍回 JSON（Go 在打开文件失败时 `AbortWithStatus(404)`，其余走 `Res`）。
pub async fn get_content(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let req = Req::parse(&q, &[]);
    if let Err(e) = req.enforce_vault(&auth) {
        return e.into_response();
    }
    if let Err(e) = require(&req, &["vault", "path"], zh_fields) {
        return e.into_response();
    }
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = hash_or_compute(&req.string("pathHash"), &path);
    let is_recycle = req.bool("isRecycle");

    let vault_id = match file_common::lookup_vault(&state, auth.uid, &vault).await {
        Ok(v) => v,
        Err(mut e) => {
            e.trace_id = trace_id.clone();
            return e.into_response();
        }
    };
    // 定位行 + 回收站可见性 + 读盘与 MCP `file_read` 同源（`file_common::content_row`）。
    let (row, bytes) = match file_common::content_row(
        &state,
        auth.uid,
        vault_id,
        &path,
        &path_hash,
        is_recycle,
    )
    .await
    {
        Ok(file_common::ContentLookup::Hit(row, bytes)) => (row, bytes),
        // Go `handler_file.go:139-142`：`code.Failed.WithDetails(err.Error())`，
        // 而 `*code.Code.Error()` 返回该码的**文案**，所以 details 是 "Note does not exist"。
        Ok(file_common::ContentLookup::Missing) => {
            return FnsError::res(ERR_FAILED, Some(message(ERR_NOTE_NOT_FOUND).to_string()), None)
                .into_response()
        }
        Ok(file_common::ContentLookup::Hidden) => {
            return app_err(ERR_FILE_NOT_FOUND, &trace_id).into_response()
        }
        Err(mut e) => {
            if e.trace_id.is_empty() {
                e.trace_id = trace_id.clone();
            }
            return e.into_response();
        }
    };
    let etag = if row.content_hash.is_empty() {
        row.path_hash.clone()
    } else {
        row.content_hash.clone()
    };
    let file_name = std::path::Path::new(&row.path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    let req_headers = headers.clone();

    // Go 用 `http.ServeContent`，因此天然支持 `If-None-Match` → 304 与 `Range` → 206。
    // 附件里图片/PDF/大媒体都会走 Range，这里按单区间实现（多区间回落到整文件 200）。
    if let Some(inm) = req_headers.get("if-none-match").and_then(|v| v.to_str().ok()) {
        if inm.split(',').any(|t| t.trim().trim_start_matches("W/") == etag) {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(v) = etag.parse() {
                resp.headers_mut().insert("etag", v);
            }
            return resp;
        }
    }

    let total = bytes.len() as u64;
    let range = req_headers
        .get("range")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_single_range(v, total));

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
    if let Ok(v) = content_type_for(&row.path).parse() {
        h.insert("content-type", v);
    }
    h.insert(
        "cache-control",
        "public, s-maxage=31536000, max-age=31536000, must-revalidate"
            .parse()
            .expect("static header"),
    );
    if let Ok(v) = etag.parse() {
        h.insert("etag", v);
    }
    if let Ok(v) = file_name.parse() {
        h.insert("content-disposition", v);
    }
    if let Some(cr) = content_range {
        if let Ok(v) = cr.parse() {
            h.insert("content-range", v);
        }
    }
    // `content-length` 交给 hyper 按实际 body 计算（206 时是分片长度，不能写整文件长度）。
    h.insert("accept-ranges", "bytes".parse().expect("static"));
    resp
}

/// 解析单区间 `Range: bytes=start-end`（RFC 7233 §2.1 的常用子集）。
///
/// `end` 省略表示到文件末尾；`start` 省略（`bytes=-N`）表示末尾 N 字节。
/// 语法不合法或越界时返回 `None`（Go `ServeContent` 对不可满足的区间回 416，
/// 这里保守回落成整文件 200，不影响客户端正确性）。
fn parse_single_range(value: &str, total: u64) -> Option<(u64, u64)> {
    let spec = value.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None; // 多区间：不支持，回落整文件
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

// ---------------------------------------------------------------------------
// GET /api/file/info（Go `Get`，handler_file.go:232）
// ---------------------------------------------------------------------------

pub async fn get_info(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = hash_or_compute(&req.string("pathHash"), &path);
    let is_recycle = req.bool("isRecycle");

    let vault_id = file_common::lookup_vault(&state, auth.uid, &vault)
        .await
        .map_err(|mut e| {
            e.trace_id = trace_id.clone();
            e
        })?;
    let pool = state.db.file(auth.uid).await.map_err(|e| db_err(&trace_id, e))?;
    let row = find_by_path_hash(&pool, vault_id, &path_hash)
        .await
        .map_err(|e| db_err(&trace_id, e))?;
    let Some(row) = row else {
        // Go：`file == nil` → 430（`handler_file.go:280-283`）。
        return Err(app_err(ERR_NOTE_NOT_FOUND, &trace_id));
    };
    // Go `Get` 本身不看 isRecycle（`fileService.Get` 无过滤），仅 `GetContent` 才看；
    // 但 `FileGetRequest.IsRecycle` 语义在 REST 元数据端点未被使用，保持 Go 原样。
    let _ = is_recycle;
    Ok(Json(res_body(SUCCESS, Some(file_dto(&row)), None)))
}

// ---------------------------------------------------------------------------
// GET /api/files（Go `List`，handler_file.go:46）
// ---------------------------------------------------------------------------

pub async fn list_files(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let req = Req::parse(&q, &[]);
    req.enforce_vault(&auth)?;
    require(&req, &["vault"], zh_fields)?;
    let vault = req.vault();
    let vault_id = file_common::lookup_vault(&state, auth.uid, &vault)
        .await
        .map_err(|mut e| {
            e.trace_id = trace_id.clone();
            e
        })?;
    let keyword = req.string("keyword");
    let is_recycle = req.bool("isRecycle");
    let page = match req.i64("page") {
        p if p > 0 => p,
        _ => 1,
    };
    // Go `GetPageSize`：<=0 → 10，>100 → 100（`pkg/app/pagination.go:28-40`）。
    let page_size = match req.i64("pageSize") {
        p if p <= 0 => 10,
        p if p > 100 => 100,
        p => p,
    };

    // 查询主体与 MCP `file_list` 同源（`file_common::list_page`）。
    let (rows, total_rows) = file_common::list_page(
        &state,
        auth.uid,
        vault_id,
        &file_common::ListParams {
            keyword,
            is_recycle,
            page,
            page_size,
            sort_by: req.string("sortBy"),
            sort_order: req.string("sortOrder"),
        },
    )
    .await
    .map_err(|mut e| {
        if e.trace_id.is_empty() {
            e.trace_id = trace_id.clone();
        }
        e
    })?;

    let list: Vec<Value> = rows
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "path": f.path,
                "pathHash": f.path_hash,
                "contentHash": f.content_hash,
                "rename": f.rename,
                "size": f.size,
                "ctime": f.ctime,
                "mtime": f.mtime,
                "lastTime": f.updated_timestamp,
                "updatedAt": f.updated_at,
                "createdAt": f.created_at,
            })
        })
        .collect();

    // Go 侧 nil slice → JSON `null`（与 `/api/notes` 同）。
    let data = json!({
        "list": if list.is_empty() { Value::Null } else { Value::Array(list) },
        "pager": {"page": page, "pageSize": page_size, "totalRows": total_rows},
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// DELETE /api/file（Go `Delete`，handler_file.go:167）
// ---------------------------------------------------------------------------

pub async fn delete_file(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body);
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path", "pathHash"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = hash_or_compute(&req.string("pathHash"), &path);

    let vault_id = file_common::lookup_vault(&state, auth.uid, &vault)
        .await
        .map_err(|mut e| {
            e.trace_id = trace_id.clone();
            e
        })?;
    // 软删与 MCP `file_delete` 同源（`file_common::soft_delete_row`）。
    let updated = file_common::soft_delete_row(&state, auth.uid, vault_id, &path_hash)
        .await
        .map_err(|mut e| {
            if e.trace_id.is_empty() {
                e.trace_id = trace_id.clone();
            }
            e
        })?
        .ok_or_else(|| app_err(ERR_FILE_NOT_FOUND, &trace_id))?;

    // Go 广播 `FileSyncDelete`（`handler_file.go:216-228`）。
    broadcast_to_user(
        &state,
        auth.uid,
        ACT_FILE_SYNC_DELETE,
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

    Ok(Json(res_body(SUCCESS, Some(file_dto(&updated)), None)))
}

// ---------------------------------------------------------------------------
// PUT /api/file/restore（Go `Restore`，handler_file.go:289）
// ---------------------------------------------------------------------------

pub async fn restore_file(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body);
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = hash_or_compute(&req.string("pathHash"), &path);

    let vault_id = file_common::lookup_vault(&state, auth.uid, &vault)
        .await
        .map_err(|mut e| {
            e.trace_id = trace_id.clone();
            e
        })?;
    // 恢复与 MCP `file_restore` 同源（`file_common::restore_row`）。
    // Go `file_service.go:474-486`：取不到或不在回收站 → 430。
    let updated = file_common::restore_row(&state, auth.uid, vault_id, &path_hash)
        .await
        .map_err(|mut e| {
            if e.trace_id.is_empty() {
                e.trace_id = trace_id.clone();
            }
            e
        })?
        .ok_or_else(|| app_err(ERR_NOTE_NOT_FOUND, &trace_id))?;

    broadcast_to_user(
        &state,
        auth.uid,
        ACT_FILE_SYNC_UPDATE,
        &vault,
        json!({
            "path": updated.path,
            "pathHash": updated.path_hash,
            "contentHash": updated.content_hash,
            "size": updated.size,
            "ctime": updated.ctime,
            "mtime": updated.mtime,
            "lastTime": updated.updated_timestamp,
        }),
        None,
    )
    .await;

    Ok(Json(res_body(SUCCESS, Some(file_dto(&updated)), None)))
}

// ---------------------------------------------------------------------------
// DELETE /api/file/recycle-clear（Go `RecycleClear`，handler_file.go:356）
// ---------------------------------------------------------------------------

pub async fn recycle_clear(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body);
    req.enforce_vault(&auth)?;
    require(&req, &["vault"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let path_hash = req.string("pathHash");

    let vault_id = file_common::lookup_vault(&state, auth.uid, &vault)
        .await
        .map_err(|mut e| {
            e.trace_id = trace_id.clone();
            e
        })?;
    // `RecycleClear`（`file_repository.go:759-777`）与 MCP `file_recycle_clear` 同源
    // （`file_common::recycle_clear_rows`）：只处理 `action='delete' AND rename=0`，
    // 命中后置 `rename=2`（永久删除标记，行与磁盘文件都保留到 Cleanup 任务）。
    let filter = if !path_hash.is_empty() || !path.is_empty() {
        Some(hash_or_compute(&path_hash, &path))
    } else {
        None
    };
    file_common::recycle_clear_rows(&state, auth.uid, vault_id, filter.as_deref())
        .await
        .map_err(|mut e| {
            if e.trace_id.is_empty() {
                e.trace_id = trace_id.clone();
            }
            e
        })?;

    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// POST /api/file/rename（Go `Rename`，handler_file.go:394）
// ---------------------------------------------------------------------------

pub async fn rename_file(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    Query(q): Query<HashMap<String, String>>,
    body: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let req = Req::parse(&q, &body);
    req.enforce_vault(&auth)?;
    require(&req, &["vault", "path", "oldPath"], zh_fields)?;
    let vault = req.vault();
    let path = req.string("path");
    let old_path = req.string("oldPath");

    // Go 路径校验（`handler_file.go:427-430`）：两个路径都必须合法，否则 444。
    if !validate_path(&path) || !validate_path(&old_path) {
        return Err(FnsError::new(ERR_INVALID_PATH));
    }
    let path_hash = req.string("pathHash");
    let old_path_hash = req.string("oldPathHash");

    let outcome = ws_file::rename_file(
        &state,
        auth.uid,
        &vault,
        &path,
        &path_hash,
        &old_path,
        &old_path_hash,
    )
    .await
    .map_err(|mut e| {
        if e.trace_id.is_empty() {
            e.trace_id = trace_id.clone();
        }
        e
    })?;

    broadcast_to_user(
        &state,
        auth.uid,
        ACT_FILE_SYNC_RENAME,
        &vault,
        json!({
            "path": outcome.new_row.path,
            "pathHash": outcome.new_row.path_hash,
            "contentHash": outcome.new_row.content_hash,
            "ctime": outcome.new_row.ctime,
            "mtime": outcome.new_row.mtime,
            "size": outcome.new_row.size,
            "lastTime": outcome.new_row.updated_timestamp,
            "oldPath": outcome.old_row.path,
            "oldPathHash": outcome.old_row.path_hash,
        }),
        None,
    )
    .await;

    Ok(Json(res_body(
        SUCCESS,
        Some(file_dto(&outcome.new_row)),
        None,
    )))
}

// ---------------------------------------------------------------------------
// POST /api/file（Go `Upload`，handler_file.go:474）
// ---------------------------------------------------------------------------

pub async fn upload_file(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !content_type.to_ascii_lowercase().starts_with("multipart/form-data") {
        // Go `BindAndValid` 在非 multipart 时也会失败 → 305。
        return Err(validation_error(&["vault"], zh_fields));
    }
    let parts = parse_multipart(&content_type, &body)
        .map_err(|e| FnsError::with_details(ERR_INVALID_PARAMS, e))?;

    let mut vault = String::new();
    let mut path = String::new();
    let mut path_hash = String::new();
    let mut ctime = 0i64;
    let mut mtime = 0i64;
    let mut file_bytes: Option<Vec<u8>> = None;

    for p in parts {
        match p.name.as_str() {
            "vault" => vault = String::from_utf8_lossy(&p.body).to_string(),
            "path" => path = String::from_utf8_lossy(&p.body).to_string(),
            "pathHash" => path_hash = String::from_utf8_lossy(&p.body).to_string(),
            "ctime" => ctime = String::from_utf8_lossy(&p.body).trim().parse().unwrap_or(0),
            "mtime" => mtime = String::from_utf8_lossy(&p.body).trim().parse().unwrap_or(0),
            "file" => {
                if p.filename.is_some() || !p.body.is_empty() {
                    file_bytes = Some(p.body)
                }
            }
            _ => {}
        }
    }

    enforce_vault_access(&auth, &vault)?;
    if vault.is_empty() {
        return Err(validation_error(&["vault"], zh_fields));
    }
    if path.is_empty() {
        return Err(validation_error(&["path"], zh_fields));
    }
    let Some(bytes) = file_bytes else {
        // Go `handler_file.go:498-501`：缺 `file` 字段 → 305 + "file is required"。
        return Err(FnsError::with_details(ERR_INVALID_PARAMS, "file is required"));
    };
    let path_hash = hash_or_compute(&path_hash, &path);

    // Go `handler_file.go:504-511`：ctime/mtime 缺省取 now。
    let now = now_millis();
    let ctime = if ctime == 0 { now } else { ctime };
    let mtime = if mtime == 0 { now } else { mtime };

    // 落临时文件（Go `c.SaveUploadedFile` + `util.EncodeHash32Bytes`）。
    let temp_dir = state.cfg().temp_dir();
    std::fs::create_dir_all(&temp_dir)
        .map_err(|e| FnsError::with_details(ERR_FILE_SAVE_FAILED, e.to_string()))?;
    let temp_path = temp_dir.join(crate::config::random_uuid());
    std::fs::write(&temp_path, &bytes)
        .map_err(|e| FnsError::with_details(ERR_FILE_SAVE_FAILED, e.to_string()))?;

    let content_hash = encode_hash32_bytes(&bytes);
    let size = bytes.len() as i64;

    file_common::ensure_vault(&state, auth.uid, &vault)
        .await
        .map_err(|mut e| {
            e.trace_id = trace_id.clone();
            e
        })?;

    let row = file_common::update_or_create(
        &state,
        auth.uid,
        file_common::UpdateParams {
            vault: vault.clone(),
            path: path.clone(),
            path_hash,
            content_hash,
            save_path: Some(temp_path.clone()),
            size,
            ctime,
            mtime,
        },
        false,
    )
    .await;
    let row = match row {
        Ok(r) => r,
        Err(mut e) => {
            let _ = std::fs::remove_file(&temp_path);
            if e.trace_id.is_empty() {
                e.trace_id = trace_id.clone();
            }
            return Err(e);
        }
    };

    // Go 广播 `FileSyncUpdate`（`handler_file.go:552-570`）。
    broadcast_to_user(
        &state,
        auth.uid,
        ACT_FILE_SYNC_UPDATE,
        &vault,
        json!({
            "path": row.path,
            "pathHash": row.path_hash,
            "contentHash": row.content_hash,
            "size": row.size,
            "ctime": row.ctime,
            "mtime": row.mtime,
            "lastTime": row.updated_timestamp,
        }),
        None,
    )
    .await;

    Ok(Json(res_body(SUCCESS, Some(file_dto(&row)), None)))
}

// ---------------------------------------------------------------------------
// OPTIONS 预检（Go `router_api.go:151/153/159`：`c.Status(204)`）
// ---------------------------------------------------------------------------

pub async fn preflight() -> StatusCode {
    StatusCode::NO_CONTENT
}
