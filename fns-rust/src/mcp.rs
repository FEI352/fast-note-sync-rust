//! MCP 端点：`POST /api/mcp`（StreamableHTTP，裸 JSON 应答）、
//! `GET /api/mcp`（SSE 监听流）、`DELETE /api/mcp`（终止会话）、
//! `OPTIONS /api/mcp`（CORS 预检 204），以及 `HEAD/PUT/PATCH /api/mcp`
//! （对齐 Go 的 mcp-go 默认分支：404）。
//!
//! 对齐 Go `internal/routers/router_mcp.go:27`（`Any /api/mcp`）+ `internal/middleware/cors.go`
//! + `internal/routers/mcp_router/*` 的 **StreamableHTTP** 传输语义：
//! - 鉴权复用 [`crate::auth::authenticate`]（`AuthUser` 提取器）：
//!   协议维固定为 `mcp`，功能维为空（对齐 Go 中间件对 `/api/mcp` 的处理）；
//!   工具级再用 `f:note_r / note_w / file_r / file_w` 做二次校验；
//! - 应答恒为裸 JSON（`Content-Type: application/json`），不是 SSE；
//!   `initialize` 通过响应头 `Mcp-Session-Id` 下发会话；
//! - 会话未知/失效时回 JSON-RPC `-32001`（对齐 Go `HandleStreamableHTTP` 的恢复逻辑）。
//!
//! 手写 JSON-RPC 而非引入 `rmcp`：本端点只需 `initialize / tools/list / tools/call / ping`
//! 与通知，且必须逐字段贴合 Go 的 `structuredContent` 形状；引一个完整 MCP SDK 反而要
//! 适配其 axum 集成与鉴权注入。业务逻辑全部复用 [`crate::service`]。

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Map, Value};

use crate::auth::{verify_permissions, verify_vault_access, AuthUser};
use crate::mcp_transport::SessionHub;
use crate::code::message;
use crate::service::{self, ListQuery, NoteRecord, UpsertReq};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// 会话（状态在 `mcp_transport::SessionHub`；这里薄封装保持调用点不变）
// ---------------------------------------------------------------------------

async fn new_session() -> String {
    let sid = format!("mcp-session-{}", crate::auth::random_nonce(24));
    // 对齐 Go `handlePost` 初始化时注册会话（streamable_http.go:739-754 的会话登记）。
    SessionHub::create(&sid).await;
    sid
}

async fn session_valid(sid: &str) -> bool {
    SessionHub::is_active(sid).await
}

// ---------------------------------------------------------------------------
// 传输层
// ---------------------------------------------------------------------------

fn json_resp(body: Value, session: Option<&str>) -> Response {
    let mut resp = (StatusCode::OK, axum::Json(body)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(sid) = session {
        if let Ok(v) = HeaderValue::from_str(sid) {
            resp.headers_mut().insert("mcp-session-id", v);
        }
    }
    resp
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub(crate) fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// `POST /api/mcp` 入口。
pub async fn handle(
    State(state): State<std::sync::Arc<AppState>>,
    auth: AuthUser,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let raw: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return json_resp(rpc_err(Value::Null, -32700, "Parse error"), None),
    };

    let id = raw.get("id").cloned().unwrap_or(Value::Null);
    let has_id = raw.get("id").is_some();
    let method = raw.get("method").and_then(|m| m.as_str()).unwrap_or("").to_string();
    let params = raw.get("params");

    // initialize：新建会话并下发。
    if method == "initialize" {
        let sid = new_session().await;
        let result = json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {"listChanged": true}},
            "serverInfo": {
                "name": "fast-note-sync-service",
                "version": state.cfg().version,
            }
        });
        return json_resp(rpc_ok(id, result), Some(&sid));
    }

    // 通知（无 id 或 notifications/*）：202，无 body。
    if !has_id || method.starts_with("notifications/") {
        return (StatusCode::ACCEPTED, "").into_response();
    }

    // 已有会话头但会话不存在/已失效 → JSON-RPC -32001（可重试）。
    let sid_hdr = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if let Some(sid) = &sid_hdr {
        if !session_valid(sid).await {
            let body = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32001,
                    "message": "MCP session not found or invalid. Re-initialize the session and retry.",
                    "data": {"retryable": true}
                }
            });
            return json_resp(body, None);
        }
    }

    let default_vault = headers
        .get("x-default-vault-name")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    match process(&state, &auth, default_vault.as_deref(), &method, params).await {
        Ok(result) => {
            // 通知广播：POST 产生的服务端消息经 SSE 流推送给同一会话的所有监听者。
            // 对齐 Go `session.notificationChannel` → `writeChan`（streamable_http.go:805）。
            if let Some(sid) = &sid_hdr {
                SessionHub::publish(sid, rpc_ok(id.clone(), result.clone())).await;
            }
            json_resp(rpc_ok(id, result), sid_hdr.as_deref())
        }
        Err((code, msg)) => json_resp(rpc_err(id, code, &msg), sid_hdr.as_deref()),
    }
}

/// `GET /api/mcp`：开启 SSE 监听流（服务端向客户端推送消息）。
///
/// 对齐 Go `HandleStreamableHTTP` 的 GET 分支
/// （`mcp_router/mcp.go:273` → mcp-go `streamable_http.go:739-896`）：
/// - 响应头 `Content-Type: text/event-stream` / `Cache-Control: no-cache` /
///   `Connection: keep-alive`（`streamable_http.go:786-790`）；
/// - 每条消息为 `event: message\ndata: <json>\n\n`（`writeSSEEvent`，`streamable_http.go:935`）；
/// - 连接断开即回收监听者（`streamable_http.go:770-772` 的 defer UnregisterSession）。
///
/// 会话语义：Go 的 `handleGet` **不校验**会话有效性，缺省 id 时还会自动生成一个
/// （`streamable_http.go:755-765`）。这里对齐该宽松行为：任何 id 都能开流；
/// 已终止的会话按 Go `InsecureStatefulSessionIdManager.Validate` 的
/// `isTerminated` 分支返回 404（`streamable_http.go:550`）。
pub async fn handle_stream(
    _state: State<Arc<AppState>>,
    _auth: AuthUser,
    headers: HeaderMap,
) -> Response {
    let sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("mcp-session-{}", crate::auth::random_nonce(24)));

    if SessionHub::is_terminated(&sid).await {
        let mut resp = (StatusCode::NOT_FOUND, "Session terminated\n").into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return resp;
    }

    // 对齐 Go `handleGet` 的 `LoadOrStore`：幂等登记会话并加入监听者。
    let rx = SessionHub::subscribe(&sid).await;
    let sid_close = sid.clone();
    let stream = futures_util::stream::unfold((rx, sid_close), |(mut rx, sid)| async move {
        loop {
            match rx.recv().await {
                Ok(text) if crate::mcp_transport::SessionHub::is_close_sentinel(&text) => {
                    SessionHub::unsubscribe(&sid).await;
                    return None;
                }
                Ok(text) => {
                    let event = format!("event: message\ndata: {text}\n\n");
                    return Some((Ok::<_, std::convert::Infallible>(event), (rx, sid)));
                }
                // Lagged：丢弃过期的未读消息，继续等下一条（对齐 Go 的丢弃策略）。
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                // Closed：发送端被回收（会话结束）；清理监听者并关闭流。
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    SessionHub::unsubscribe(&sid).await;
                    return None;
                }
            }
        }
    });

    let mut resp = Response::new(Body::from_stream(stream));
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    hdrs.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    // 对齐 Go `X-Accel-Buffering: no`（mcp.go:110，禁用 nginx 缓冲）。
    hdrs.insert(
        "x-accel-buffering",
        HeaderValue::from_static("no"),
    );
    if let Ok(v) = HeaderValue::from_str(&sid) {
        hdrs.insert("mcp-session-id", v);
    }
    resp
}

/// `DELETE /api/mcp`：终止会话（`Mcp-Session-Id` 头）。
///
/// 对齐 Go `handleDelete`（`streamable_http.go:919-933`）：
/// 终止成功 + 清理会话状态 → HTTP 200；未知/已终止会话按 Go
/// `StatelessGeneratingSessionIdManager.Terminate` 的无操作语义也返回 200
/// （`streamable_http.go:1658`）。
pub async fn handle_delete(
    _state: State<Arc<AppState>>,
    _auth: AuthUser,
    headers: HeaderMap,
) -> Response {
    let sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !sid.is_empty() {
        SessionHub::terminate(sid).await;
    }
    StatusCode::OK.into_response()
}

// ---------------------------------------------------------------------------
// 其余方法：OPTIONS 预检 + mcp-go 的「未实现方法」响应
// ---------------------------------------------------------------------------

/// Go `internal/middleware/cors.go:45-46` 硬编码的两张 CORS 头（与 gorilla 无关，全局中间件写的）。
pub(crate) const CORS_ALLOW_METHODS: &str = "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS";
pub(crate) const CORS_ALLOW_HEADERS: &str = "Origin, X-Requested-With, X-CSRF-Token, X-Client, X-Client-Name, \
X-Client-Version, X-Default-Vault-Name, AccessToken, Authorization, Debug, Domain, Token, \
Share-Token, Lang, Content-Type, Content-Length, Accept";

/// `OPTIONS /api/mcp`：CORS 预检。
///
/// Go 的路由是 `mcpGroup.Any("")`（`router_mcp.go:27`），但 **OPTIONS 到不了**
/// MCP handler：全局 `middleware.Cors`（`cors.go:57-60`）在 MCP 鉴权中间件之前
/// 就 `AbortWithStatus(204)` 了。因此 Go 的真实行为是：
///
/// - `204 No Content`，**无 body**；
/// - 恒带 `Access-Control-Allow-Methods` / `Access-Control-Allow-Headers`；
/// - 仅当 Origin 命中白名单（`cors-allowed-origins`；白名单为空时回退到
///   `ext-api-url` 的 `scheme://host`，`cors.go:24-31`）或是内置 App scheme
///   （`app://` / `capacitor://`，`cors.go:88-91`）时才带 `Access-Control-Allow-Origin`，
///   且此时（非 `*`）额外带 `Access-Control-Allow-Credentials: true`；
/// - 不需要鉴权（Cors 在 `Use` 链最前，早于 MCP 鉴权中间件）。
pub async fn preflight(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static(CORS_ALLOW_METHODS),
    );
    hdrs.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(CORS_ALLOW_HEADERS),
    );

    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if cors_origin_allowed(
        origin,
        &state.cfg().webui.cors_allowed_origins,
        &state.cfg().webui.ext_api_url,
    ) {
        if let Ok(v) = HeaderValue::from_str(origin) {
            hdrs.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
            hdrs.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
    }
    resp
}

/// Go `cors.go:24-31 + 40-56 + 88-91` 的 Origin 判定：
/// 命中 `cors-allowed-origins` 白名单（大小写/尾斜杠不敏感）、或是内置 App scheme
/// （`app://` / `capacitor://`）时放行；白名单为空时回退到从 ext-api-url 推断的同源。
/// 供全局 CORS 中间件（`routes::cors_middleware`）与 MCP 共用同一判定。
pub(crate) fn cors_origin_allowed(
    origin: &str,
    allowed_origins: &[String],
    ext_api_url: &str,
) -> bool {
    if origin.is_empty() {
        return false;
    }
    // `isBuiltinOrigin`：内置移动端 scheme（Obsidian 桌面端 origin 即 `app://obsidian.md`）。
    if origin.starts_with("app://") || origin.starts_with("capacitor://") {
        return true;
    }
    let norm = origin.to_lowercase().trim_end_matches('/').to_string();
    if !allowed_origins.is_empty() {
        return allowed_origins
            .iter()
            .any(|o| o.to_lowercase().trim_end_matches('/').to_string() == norm);
    }
    // 白名单为空 → 从 ext-api-url 推断同源（Go `cors.go:24-31`）。
    match scheme_host(ext_api_url) {
        Some(inferred) => inferred == norm,
        None => false,
    }
}

/// 取 `scheme://host[:port]`（Go `url.Parse` 后拼 `u.Scheme + "://" + u.Host` 的等价物）。
fn scheme_host(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty() {
        return None;
    }
    let host = rest
        .split(|c: char| c == '/' || c == '?' || c == '#')
        .next()?;
    if host.is_empty() {
        return None;
    }
    Some(
        format!("{}://{}", scheme.to_lowercase(), host.to_lowercase())
            .trim_end_matches('/')
            .to_string(),
    )
}

/// `HEAD` / `PUT` / `PATCH /api/mcp`：mcp-go 的默认分支响应。
///
/// Go 依据：`mcpGroup.Any("")` 让这 7 个方法全部进 `HandleStreamableHTTP`
/// （`router_mcp.go:27`），而 mcp-go `StreamableHTTPServer.ServeHTTP` 只分支
/// POST/GET/DELETE，其余落到 `default: http.NotFound(w, r)`
/// （mcp-go v0.56.0 `server/streamable_http.go:400-406`）。
/// 即 **404 + `text/plain; charset=utf-8` + `X-Content-Type-Options: nosniff`**，
/// body 为 Go 标准库的 `"404 page not found\n"`（HEAD 由 net/http 自动去 body）。
///
/// 鉴权顺序也对齐 Go：MCP 鉴权中间件（`middleware.MCPOAuthWithConfig`，
/// `router_mcp.go:19`）先于 handler 执行，所以这里仍取 [`AuthUser`]，
/// 未认证请求不会拿到 404。
pub async fn method_not_found(_auth: AuthUser) -> Response {
    let mut resp = (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn process(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    method: &str,
    params: Option<&Value>,
) -> Result<Value, (i64, String)> {
    match method {
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_defs() })),
        "resources/list" => Ok(json!({ "resources": [] })),
        "prompts/list" => Ok(json!({ "prompts": [] })),
        "tools/call" => {
            let p = params.ok_or((-32602, "missing params".to_string()))?;
            let name = p
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "missing tool name".to_string()))?
                .to_string();
            let args = p
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            Ok(call_tool(state, auth, default_vault, &name, &args).await)
        }
        _ => Err((-32601, format!("Method not found: {method}"))),
    }
}

/// 供旧版 SSE 传输（`mcp_sse.rs`）复用的 JSON-RPC 分发：
/// 返回完整的响应对象（`rpc_ok` / `rpc_err`），通知返回 `None`。
/// 与 `handle` 共用 `process()`，保证两种传输的工具语义完全一致。
pub(crate) async fn dispatch_for_sse(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    raw: &Value,
) -> Option<Value> {
    let id = raw.get("id").cloned().unwrap_or(Value::Null);
    let has_id = raw.get("id").is_some();
    let method = raw
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    // 通知无 id 或 notifications/*：不产生响应（对齐 Go `HandleMessage` 的 nil response）。
    if !has_id || method.starts_with("notifications/") {
        return None;
    }
    // 旧 SSE 传输的 initialize 经 message 端点发来（会话已由 GET /sse 建立），
    // 这里返回与 StreamableHTTP 相同的 result（Go `handlePost` 初始化分支，
    // streamable_http.go:536-540；mcp.go:70 的 serverInfo）。
    if method == "initialize" {
        return Some(rpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": true}},
                "serverInfo": {
                    "name": "fast-note-sync-service",
                    "version": state.cfg().version,
                }
            }),
        ));
    }

    let params = raw.get("params");
    Some(match process(state, auth, default_vault, &method, params).await {
        Ok(result) => rpc_ok(id, result),
        Err((code, msg)) => rpc_err(id, code, &msg),
    })
}

// ---------------------------------------------------------------------------
// 工具调用
// ---------------------------------------------------------------------------

async fn call_tool(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    name: &str,
    args: &Value,
) -> Value {
    match dispatch_tool(state, auth, default_vault, name, args).await {
        Ok((structured, text)) => json!({
            "content": [{"type": "text", "text": text}],
            "structuredContent": structured,
            "isError": false,
        }),
        Err(msg) => json!({
            "content": [{"type": "text", "text": msg}],
            "isError": true,
        }),
    }
}

pub(crate) fn client_type(auth: &AuthUser) -> String {
    if auth.client_type.is_empty() {
        "MCP".to_string()
    } else {
        auth.client_type.clone()
    }
}

pub(crate) fn ensure_perm(auth: &AuthUser, function: &str) -> Result<(), String> {
    if verify_permissions(&auth.scope, "mcp", &client_type(auth), Some(function)) {
        Ok(())
    } else {
        Err(format!("permission denied: {function}"))
    }
}

fn check_vault(auth: &AuthUser, vault: &str) -> Result<(), String> {
    if verify_vault_access(&auth.vaults, vault) {
        Ok(())
    } else {
        Err(format!("vault access restricted: {vault}"))
    }
}

async fn first_vault(state: &Arc<AppState>, uid: i64) -> String {
    match service::list_vaults(state, uid, "").await {
        Ok(v) if !v.is_empty() => v[0].name.clone(),
        _ => "Default".to_string(),
    }
}

/// 解析实际库名：缺省 / `default` 时取 `X-Default-Vault-Name` → 首个库 → `"Default"`。
pub(crate) async fn resolve_vault(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    arg: &str,
) -> Result<String, String> {
    let name = if arg.is_empty() || arg.eq_ignore_ascii_case("default") {
        match default_vault {
            Some(h) if !h.is_empty() => h.to_string(),
            _ => first_vault(state, auth.uid).await,
        }
    } else {
        arg.to_string()
    };
    check_vault(auth, &name)?;
    Ok(name)
}

pub(crate) fn err_text(e: &crate::code::FnsError) -> String {
    if let Some(d) = &e.details {
        if !d.is_empty() {
            return d.clone();
        }
    }
    message(e.code).to_string()
}

// ---- 参数读取 ----

pub(crate) fn sarg(args: &Value, key: &str) -> String {
    args.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

fn barg(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn iarg(args: &Value, key: &str) -> i64 {
    match args.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

// ---- 广播（对齐 WS `NoteSync*` 帧） ----

async fn broadcast_modify(state: &Arc<AppState>, uid: i64, vault: &str, n: &NoteRecord) {
    let mut body = crate::code::res_body(
        crate::code::SUCCESS,
        Some(json!({
            "path": n.path,
            "pathHash": n.path_hash,
            "content": n.content,
            "contentHash": n.content_hash,
            "ctime": n.ctime,
            "mtime": n.mtime,
            "lastTime": n.updated_timestamp,
        })),
        None,
    );
    body["vault"] = Value::String(vault.to_string());
    state
        .ws
        .broadcast(uid, None, format!("NoteSyncModify|{body}"))
        .await;
}

async fn broadcast_delete(state: &Arc<AppState>, uid: i64, vault: &str, n: &NoteRecord) {
    let mut body = crate::code::res_body(
        crate::code::SUCCESS,
        Some(json!({
            "path": n.path,
            "pathHash": n.path_hash,
            "ctime": n.ctime,
            "mtime": n.mtime,
            "size": n.size,
            "lastTime": n.updated_timestamp,
        })),
        None,
    );
    body["vault"] = Value::String(vault.to_string());
    state
        .ws
        .broadcast(uid, None, format!("NoteSyncDelete|{body}"))
        .await;
}

async fn broadcast_rename(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    old: &NoteRecord,
    new: &NoteRecord,
) {
    let mut body = crate::code::res_body(
        crate::code::SUCCESS,
        Some(json!({
            "path": new.path,
            "pathHash": new.path_hash,
            "contentHash": new.content_hash,
            "ctime": new.ctime,
            "mtime": new.mtime,
            "size": new.size,
            "lastTime": new.updated_timestamp,
            "oldPath": old.path,
            "oldPathHash": old.path_hash,
        })),
        None,
    );
    body["vault"] = Value::String(vault.to_string());
    state
        .ws
        .broadcast(uid, None, format!("NoteSyncRename|{body}"))
        .await;
}

/// 取一条笔记正文用于 append/prepend/replace（读到结构化记录）。
async fn load_note(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    path: &str,
) -> Result<NoteRecord, String> {
    service::get_note(state, uid, vault, path, None, false)
        .await
        .map_err(|e| err_text(&e))
}

/// 就地保存新正文（复用 upsert，但沿用原 ctime）。
async fn save_content(
    state: &Arc<AppState>,
    auth: &AuthUser,
    vault: &str,
    old: &NoteRecord,
    path: &str,
    new_content: &str,
) -> Result<NoteRecord, String> {
    let req = UpsertReq {
        path: path.to_string(),
        path_hash: String::new(),
        base_hash: String::new(),
        base_hash_missing: true,
        content: new_content.to_string(),
        content_hash: String::new(),
        ctime: old.ctime,
        mtime: 0,
        create_only: false,
    };
    service::upsert_note(state, auth.uid, vault, &client_type(auth), &req)
        .await
        .map_err(|e| err_text(&e))
}

// ---- 前端 matter（prepend 用；无 YAML 依赖，按原始字节保留） ----

fn split_frontmatter(content: &str) -> Option<(&str, &str)> {
    let prefix_len = if content.starts_with("---\n") {
        4
    } else if content.starts_with("---\r\n") {
        5
    } else {
        return None;
    };
    let rest = &content[prefix_len..];
    let idx = rest.find("\n---")?;
    let after = &rest[idx + 1..];
    let closing_len = if after.starts_with("---\r\n") {
        5
    } else if after.starts_with("---\n") {
        4
    } else if after == "---" {
        3
    } else {
        return None;
    };
    let end = prefix_len + idx + 1 + closing_len;
    Some((&content[..end], &content[end..]))
}

// ---------------------------------------------------------------------------
// 工具实现
// ---------------------------------------------------------------------------

async fn dispatch_tool(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    name: &str,
    args: &Value,
) -> Result<(Value, String), String> {
    // P0-11 补齐的 11 个工具（附件 8 + 文件夹 1 + 双链 2）在独立模块里实现，
    // 这里先委派，未命中再落到既有 15 个工具。
    if let Some(r) = crate::mcp_file_tools::dispatch(state, auth, default_vault, name, args).await {
        return r;
    }
    match name {
        "note_list" => {
            ensure_perm(auth, "note_r")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let keyword = sarg(args, "keyword");
            let q = ListQuery {
                keyword,
                is_recycle: false,
                page: 1,
                page_size: 100,
                paths: Vec::new(),
                sort_by: String::new(),
                sort_order: String::new(),
            };
            let (records, _total) = service::list_notes(state, auth.uid, &vault, &q)
                .await
                .map_err(|e| err_text(&e))?;
            let notes: Vec<Value> = records.iter().map(|r| r.to_mcp_no_content()).collect();
            let mut text = format!("Found {} notes:\n", records.len());
            for r in &records {
                text.push_str(&format!(
                    "- {} (ID: {}, Size: {}, Mtime: {})\n",
                    r.path, r.id, r.size, r.mtime
                ));
            }
            Ok((
                json!({"vault": vault, "count": records.len(), "notes": notes}),
                text,
            ))
        }
        "note_get" => {
            ensure_perm(auth, "note_r")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let rec = load_note(state, auth.uid, &vault, &path).await?;
            let text = rec.content.clone();
            Ok((json!({"vault": vault, "note": rec.to_mcp_value()}), text))
        }
        "note_create_or_update" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let content = sarg(args, "content");
            let req = UpsertReq {
                path,
                path_hash: String::new(),
                base_hash: String::new(),
                base_hash_missing: true,
                content,
                content_hash: String::new(),
                ctime: 0,
                mtime: 0,
                create_only: false,
            };
            let rec = service::upsert_note(state, auth.uid, &vault, &client_type(auth), &req)
                .await
                .map_err(|e| err_text(&e))?;
            broadcast_modify(state, auth.uid, &vault, &rec).await;
            let text = format!(
                "Successfully saved note: {} (Version: {})",
                rec.path, rec.version
            );
            Ok((
                json!({"vault": vault, "operation": "create_or_update", "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "note_patch_frontmatter" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            // Go 的 `updates` / `remove` 是 **JSON 字符串**参数（不是对象），逐字对齐。
            let updates_str = sarg(args, "updates");
            let remove_str = sarg(args, "remove");

            let updates = if updates_str.is_empty() {
                serde_json::Map::new()
            } else {
                match serde_json::from_str::<Value>(&updates_str) {
                    Ok(Value::Object(m)) => m,
                    Ok(_) => {
                        return Err("Invalid JSON for updates: expected object".to_string())
                    }
                    Err(e) => return Err(format!("Invalid JSON for updates: {e}")),
                }
            };
            let remove: Vec<String> = if remove_str.is_empty() {
                Vec::new()
            } else {
                match serde_json::from_str::<Value>(&remove_str) {
                    Ok(Value::Array(items)) => items
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect(),
                    Ok(_) => {
                        return Err("Invalid JSON for remove: expected array".to_string())
                    }
                    Err(e) => return Err(format!("Invalid JSON for remove: {e}")),
                }
            };

            let rec = service::patch_frontmatter(
                state,
                auth.uid,
                &vault,
                &path,
                &updates,
                &remove,
                &client_type(auth),
            )
            .await
            .map_err(|e| err_text(&e))?;
            broadcast_modify(state, auth.uid, &vault, &rec).await;
            let text = format!("Frontmatter patched for {}", rec.path);
            Ok((
                json!({"vault": vault, "operation": "patch_frontmatter", "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "note_delete" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let rec = service::soft_delete_note(state, auth.uid, &vault, &path, None, &client_type(auth))
                .await
                .map_err(|e| err_text(&e))?;
            broadcast_delete(state, auth.uid, &vault, &rec).await;
            let text = format!("Deleted note: {}", rec.path);
            Ok((
                json!({"vault": vault, "operation": "delete", "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "note_rename" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let old_path = sarg(args, "oldPath");
            let new_path = sarg(args, "newPath");
            if old_path.is_empty() || new_path.is_empty() {
                return Err("oldPath and newPath are required".to_string());
            }
            let (old, new) =
                service::rename_note(state, auth.uid, &vault, &old_path, &new_path, &client_type(auth))
                    .await
                    .map_err(|e| err_text(&e))?;
            broadcast_rename(state, auth.uid, &vault, &old, &new).await;
            let text = format!("Renamed note from {} to {}", old.path, new.path);
            Ok((
                json!({
                    "vault": vault,
                    "operation": "rename",
                    "oldNote": old.to_mcp_value(),
                    "newNote": new.to_mcp_value(),
                }),
                text,
            ))
        }
        "note_restore" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let rec = service::restore_note(state, auth.uid, &vault, &path, None, &client_type(auth))
                .await
                .map_err(|e| err_text(&e))?;
            broadcast_modify(state, auth.uid, &vault, &rec).await;
            let text = format!("Restored note: {}", rec.path);
            Ok((
                json!({"vault": vault, "operation": "restore", "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "note_recycle_clear" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            service::recycle_clear(state, auth.uid, &vault, &path)
                .await
                .map_err(|e| err_text(&e))?;
            let mut structured = json!({"vault": vault});
            if !path.is_empty() {
                structured["path"] = Value::String(path);
            }
            Ok((structured, "Recycle clear successful".to_string()))
        }
        "note_append" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let content = sarg(args, "content");
            let old = load_note(state, auth.uid, &vault, &path).await?;
            let new_content = format!("{}{}", old.content, content);
            let rec = save_content(state, auth, &vault, &old, &path, &new_content).await?;
            broadcast_modify(state, auth.uid, &vault, &rec).await;
            let text = format!("Appended content to {}", rec.path);
            Ok((
                json!({"vault": vault, "operation": "append", "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "note_prepend" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let content = sarg(args, "content");
            let old = load_note(state, auth.uid, &vault, &path).await?;
            let new_content = match split_frontmatter(&old.content) {
                Some((fm, body)) => format!("{fm}{content}{body}"),
                None => format!("{content}{}", old.content),
            };
            let rec = save_content(state, auth, &vault, &old, &path, &new_content).await?;
            broadcast_modify(state, auth.uid, &vault, &rec).await;
            let text = format!("Prepended content to {}", rec.path);
            Ok((
                json!({"vault": vault, "operation": "prepend", "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "note_replace" => {
            ensure_perm(auth, "note_w")?;
            let vault = resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await?;
            let path = sarg(args, "path");
            if path.is_empty() {
                return Err("path is required".to_string());
            }
            let find = sarg(args, "find");
            let replace = sarg(args, "replace");
            let use_regex = barg(args, "regex", false);
            let all = barg(args, "all", true);
            let fail_if_no_match = barg(args, "failIfNoMatch", true);
            let old = load_note(state, auth.uid, &vault, &path).await?;

            let (match_count, new_content) = if use_regex {
                let re = regex::Regex::new(&find)
                    .map_err(|e| format!("invalid regex: {e}"))?;
                let count = re.find_iter(&old.content).count();
                let replaced = if all {
                    re.replace_all(&old.content, replace.as_str()).to_string()
                } else if count > 0 {
                    re.replacen(&old.content, 1, replace.as_str()).to_string()
                } else {
                    old.content.clone()
                };
                (count, replaced)
            } else {
                let count = if find.is_empty() {
                    0
                } else {
                    old.content.matches(find.as_str()).count()
                };
                let replaced = if find.is_empty() {
                    old.content.clone()
                } else if all {
                    old.content.replace(find.as_str(), replace.as_str())
                } else if count > 0 {
                    old.content.replacen(find.as_str(), replace.as_str(), 1)
                } else {
                    old.content.clone()
                };
                (count, replaced)
            };

            if match_count == 0 && fail_if_no_match {
                return Err("no match found".to_string());
            }

            let rec = if new_content == old.content {
                old
            } else {
                let rec = save_content(state, auth, &vault, &old, &path, &new_content).await?;
                broadcast_modify(state, auth.uid, &vault, &rec).await;
                rec
            };
            let text = format!("Replaced {match_count} occurrences");
            Ok((
                json!({"vault": vault, "matchCount": match_count, "note": rec.to_mcp_value()}),
                text,
            ))
        }
        "vault_list" => {
            ensure_perm(auth, "note_r")?;
            let vaults = service::list_vaults(state, auth.uid, &auth.vaults)
                .await
                .map_err(|e| err_text(&e))?;
            if vaults.is_empty() {
                return Ok((json!({"count": 0, "vaults": []}), "No vaults found.".to_string()));
            }
            let list: Vec<Value> = vaults.iter().map(|v| v.to_value()).collect();
            let mut text = format!("Found {} vaults:\n", vaults.len());
            for v in &vaults {
                text.push_str(&format!(
                    "- {} (ID: {}) [Notes: {}, Files: {}]\n",
                    v.name, v.id, v.note_count, v.file_count
                ));
            }
            Ok((json!({"count": vaults.len(), "vaults": list}), text))
        }
        "vault_get" => {
            ensure_perm(auth, "note_r")?;
            let id = iarg(args, "id");
            let v = service::get_vault(state, auth.uid, id)
                .await
                .map_err(|e| err_text(&e))?;
            check_vault(auth, &v.name)?;
            let text = format!(
                "Vault: {}\nID: {}\nNotes: {}\nFiles: {}\nTotal Size: {}",
                v.name,
                v.id,
                v.note_count,
                v.file_count,
                v.note_size + v.file_size
            );
            Ok((json!({"vault": v.to_value()}), text))
        }
        "vault_create_or_update" => {
            ensure_perm(auth, "note_w")?;
            let name = sarg(args, "vault");
            if name.is_empty() {
                return Err("vault is required".to_string());
            }
            let id = iarg(args, "id");
            if id > 0 {
                let existing = service::get_vault(state, auth.uid, id)
                    .await
                    .map_err(|e| err_text(&e))?;
                check_vault(auth, &existing.name)?;
                let (v, op) = service::upsert_vault(state, auth.uid, id, &name)
                    .await
                    .map_err(|e| err_text(&e))?;
                let text = format!("Vault updated: {} (ID: {})", v.name, v.id);
                Ok((
                    json!({"operation": op, "vault": v.to_value(), "id": v.id}),
                    text,
                ))
            } else {
                if !auth.vaults.is_empty() {
                    return Err(
                        "vault access restricted: cannot create new vault with a restricted token"
                            .to_string(),
                    );
                }
                let (v, op) = service::upsert_vault(state, auth.uid, 0, &name)
                    .await
                    .map_err(|e| err_text(&e))?;
                let text = format!("Vault created: {} (ID: {})", v.name, v.id);
                Ok((
                    json!({"operation": op, "vault": v.to_value(), "id": v.id}),
                    text,
                ))
            }
        }
        "vault_delete" => {
            ensure_perm(auth, "note_w")?;
            let id = iarg(args, "id");
            let existing = service::get_vault(state, auth.uid, id)
                .await
                .map_err(|e| err_text(&e))?;
            check_vault(auth, &existing.name)?;
            service::delete_vault(state, auth.uid, id)
                .await
                .map_err(|e| err_text(&e))?;
            Ok((
                json!({"operation": "delete", "id": id}),
                format!("Deleted vault with ID: {id}"),
            ))
        }
        _ => Err(format!("tool not found: {name}")),
    }
}

// ---------------------------------------------------------------------------
// 工具清单（字段对齐 Go `tool_metadata.go` / `tool_outputs.go`）
// ---------------------------------------------------------------------------

pub(crate) fn p_str(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}
pub(crate) fn p_bool(desc: &str) -> Value {
    json!({"type": "boolean", "description": desc})
}
pub(crate) fn p_num(desc: &str) -> Value {
    json!({"type": "number", "description": desc})
}

fn note_full_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "pathHash": {"type": "string"},
            "content": {"type": "string"},
            "contentHash": {"type": "string"},
            "version": {"type": "integer"},
            "ctime": {"type": "integer"},
            "mtime": {"type": "integer"},
            "size": {"type": "integer"},
            "clientName": {"type": "string"},
            "clientType": {"type": "string"},
            "clientVersion": {"type": "string"},
            "lastTime": {"type": "integer"},
            "updatedAt": {"type": "string"},
            "createdAt": {"type": "string"},
        },
        "required": [
            "path", "pathHash", "content", "contentHash", "version", "ctime",
            "mtime", "size", "clientName", "clientType", "clientVersion",
            "lastTime", "updatedAt", "createdAt"
        ],
    })
}

fn note_nocontent_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "pathHash": {"type": "string"},
            "version": {"type": "integer"},
            "ctime": {"type": "integer"},
            "mtime": {"type": "integer"},
            "size": {"type": "integer"},
            "clientName": {"type": "string"},
            "clientType": {"type": "string"},
            "clientVersion": {"type": "string"},
            "lastTime": {"type": "integer"},
            "updatedAt": {"type": "string"},
            "createdAt": {"type": "string"},
        },
        "required": [
            "path", "pathHash", "version", "ctime", "mtime", "size",
            "clientName", "clientType", "clientVersion", "lastTime",
            "updatedAt", "createdAt"
        ],
    })
}

fn vault_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": {"type": "integer"},
            "vault": {"type": "string"},
            "noteCount": {"type": "integer"},
            "noteSize": {"type": "integer"},
            "fileCount": {"type": "integer"},
            "fileSize": {"type": "integer"},
            "size": {"type": "integer"},
            "createdAt": {"type": "string"},
            "updatedAt": {"type": "string"},
        },
        "required": [
            "id", "vault", "noteCount", "noteSize", "fileCount", "fileSize",
            "size", "createdAt", "updatedAt"
        ],
    })
}

pub(crate) fn schema_object(props: Value, required: Vec<&str>) -> Value {
    json!({"type": "object", "properties": props, "required": required})
}

pub(crate) fn tool_def(
    name: &str,
    description: &str,
    input: Value,
    output: Value,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    scopes: Vec<&str>,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input,
        "outputSchema": output,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "openWorldHint": false,
            "idempotentHint": idempotent,
        },
        "_meta": {
            "securitySchemes": [{"type": "oauth2", "scopes": scopes}]
        },
    })
}

/// 既有 15 个工具（note 11 + vault 4）的定义。
fn base_tool_defs() -> Vec<Value> {
    let note_mutation_out = || {
        schema_object(
            json!({
                "vault": {"type": "string"},
                "operation": {"type": "string"},
                "note": note_full_schema(),
                "oldNote": note_full_schema(),
                "newNote": note_full_schema(),
            }),
            vec!["vault", "operation"],
        )
    };
    let vault_ref = p_str("Vault name. Omitting this or providing 'default' will use the client-configured default vault.");
    let path_req = json!({"type": "string", "description": "Exact vault-relative path to the note."});

    vec![
        tool_def(
            "note_list",
            "List or search notes in a vault. Use this to find a note by title or keyword before calling note_get.",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "keyword": p_str("Search keyword"),
                    "searchMode": p_str("Where to match the keyword: 'path' (default) searches note paths and filenames; 'content' searches inside note bodies using full-text search."),
                }),
                vec![],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "count": {"type": "integer"},
                    "notes": {"type": "array", "items": note_nocontent_schema()},
                }),
                vec!["vault", "count", "notes"],
            ),
            true,
            false,
            true,
            vec!["notes:read"],
        ),
        tool_def(
            "note_get",
            "Get the full content of a single note. Requires the EXACT vault-relative file path.",
            schema_object(json!({"vault": vault_ref, "path": path_req.clone()}), vec!["path"]),
            schema_object(
                json!({"vault": {"type": "string"}, "note": note_full_schema()}),
                vec!["vault", "note"],
            ),
            true,
            false,
            true,
            vec!["notes:read"],
        ),
        tool_def(
            "note_create_or_update",
            "Create or update a note",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "path": {"type": "string", "description": "Note path"},
                    "content": {"type": "string", "description": "Note content"},
                }),
                vec!["path", "content"],
            ),
            note_mutation_out(),
            false,
            false,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_patch_frontmatter",
            "Patch (update or remove) frontmatter of a note",
            schema_object(
                json!({
                    "vault": vault_ref,
                    // Go `note_tools.go:363`：`mcp.WithString("path", mcp.Required(),
                    // mcp.Description("Note path"))` —— 与 `note_get` 的
                    // "Exact vault-relative path to the note." **不同**。
                    "path": {"type": "string", "description": "Note path"},
                    // Go `note_tools.go:365-366` 的 `WithString` **没有** `Description`，
                    // mcp-go 不会写 `description` 键，这里同样不写。
                    "updates": {"type": "string"},
                    "remove": {"type": "string"},
                }),
                vec!["path"],
            ),
            note_mutation_out(),
            false,
            false,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_delete",
            "Delete a note",
            schema_object(
                json!({"vault": vault_ref, "path": {"type": "string", "description": "Note path"}}),
                vec!["path"],
            ),
            note_mutation_out(),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_rename",
            "Rename a note",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "oldPath": {"type": "string", "description": "Old note path"},
                    "newPath": {"type": "string", "description": "New note path"},
                }),
                vec!["oldPath", "newPath"],
            ),
            note_mutation_out(),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_restore",
            "Restore a deleted note from recycle bin",
            schema_object(
                json!({"vault": vault_ref, "path": {"type": "string", "description": "Note path"}}),
                vec!["path"],
            ),
            note_mutation_out(),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_recycle_clear",
            "Permanently delete a note from recycle bin (or all if path is empty)",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "path": {"type": "string", "description": "Note path. If empty, potentially clear all (based on service logic)"},
                }),
                vec![],
            ),
            schema_object(
                json!({"vault": {"type": "string"}, "path": {"type": "string"}}),
                vec!["vault"],
            ),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_append",
            "Append content to the end of a note",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "path": {"type": "string", "description": "Note path"},
                    "content": {"type": "string", "description": "Content to append"},
                }),
                vec!["path", "content"],
            ),
            note_mutation_out(),
            false,
            false,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_prepend",
            "Prepend content to the beginning of a note (after frontmatter)",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "path": {"type": "string", "description": "Note path"},
                    "content": {"type": "string", "description": "Content to prepend"},
                }),
                vec!["path", "content"],
            ),
            note_mutation_out(),
            false,
            false,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "note_replace",
            "Find and replace text in a note",
            schema_object(
                json!({
                    "vault": vault_ref,
                    "path": {"type": "string", "description": "Note path"},
                    "find": {"type": "string", "description": "Content to find"},
                    "replace": {"type": "string", "description": "Content to replace with"},
                    "regex": p_bool("Use regex matching (default false)"),
                    "all": p_bool("Replace all matches (default true)"),
                    "failIfNoMatch": p_bool("Fail if no match (default true)"),
                }),
                vec!["path", "find", "replace"],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "matchCount": {"type": "integer"},
                    "note": note_full_schema(),
                }),
                vec!["vault", "matchCount", "note"],
            ),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "vault_list",
            "List all available note vaults",
            schema_object(json!({}), vec![]),
            schema_object(
                json!({
                    "count": {"type": "integer"},
                    "vaults": {"type": "array", "items": vault_schema()},
                }),
                vec!["count", "vaults"],
            ),
            true,
            false,
            true,
            vec!["vaults:read"],
        ),
        tool_def(
            "vault_get",
            "Get details of a specific vault by ID",
            schema_object(json!({"id": p_num("Vault ID")}), vec!["id"]),
            schema_object(json!({"vault": vault_schema()}), vec!["vault"]),
            true,
            false,
            true,
            vec!["vaults:read"],
        ),
        tool_def(
            "vault_create_or_update",
            "Create a new vault or update an existing vault (by passing 'id')",
            schema_object(
                json!({
                    "vault": {"type": "string", "description": "Vault name"},
                    "id": p_num("Vault ID for update. Omit or 0 to create new vault."),
                }),
                vec!["vault"],
            ),
            schema_object(
                json!({
                    "operation": {"type": "string"},
                    "vault": vault_schema(),
                    "id": {"type": "integer"},
                }),
                vec!["operation"],
            ),
            false,
            false,
            false,
            vec!["notes:write"],
        ),
        tool_def(
            "vault_delete",
            "Delete a vault by ID",
            schema_object(json!({"id": p_num("Vault ID")}), vec!["id"]),
            schema_object(
                json!({
                    "operation": {"type": "string"},
                    "vault": vault_schema(),
                    "id": {"type": "integer"},
                }),
                vec!["operation"],
            ),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
    ]
}

/// 完整工具清单（26 个）。
///
/// 排布沿用 Go 的注册分组（`server.go:97-107`：note → file → folder → vault），
/// 只是把 `note_get_backlinks` / `note_get_outlinks` 一并放在 note 组之后
/// （Go 里它们在 `note_tools.go` 尾部，`:557/602`）。
///
/// 注意 Go 的 `tools/list` 顺序由 mcp-go 的 map 迭代决定，本身不稳定，
/// 因此这里的顺序只是可读性安排，不构成对拍项。
fn tool_defs() -> Vec<Value> {
    let base = base_tool_defs();
    let mut out: Vec<Value> = base.iter().take(11).cloned().collect();
    out.extend(crate::mcp_file_tools::tool_defs());
    out.extend(base.into_iter().skip(11));
    out
}
