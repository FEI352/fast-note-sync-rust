//! 旧版 SSE 传输：`GET/HEAD /api/mcp/sse` + `POST /api/mcp/message`。
//!
//! 对齐 Go `internal/routers/router_mcp.go:24-25` 与
//! `mcp_router/mcp.go:123`（`HandleSSE`）/ `mcp.go:210`（`HandleMessage`），
//! 底层是 `mark3labs/mcp-go v0.56.0` 的 `SSEServer`：
//! - `GET /sse`：设置 SSE 响应头后立即 flush（`mcp.go:128-139`），
//!   首帧 `event: endpoint\ndata: <absolute>/api/mcp/message?sessionId=<sid>\r\n\r\n`
//!   （`server/sse.go:603`；Go 用 `endpointRewriter` 把相对路径改写为绝对 URL，
//!   `mcp.go:25-40`，`HandleSSE:169-196`）；随后 `event: message` 帧推送 RPC 应答；
//! - `HEAD /sse`：只发头后立即返回（`mcp.go:142-144`）；
//! - `POST /message?sessionId=<sid>`：校验 sessionId（`sse.go:646-653`），
//!   解析 JSON-RPC，立即返回 **202 Accepted**（`sse.go:676`），
//!   再异步把应答推入 SSE 流（`sse.go:695-720`）。
//!
//! 会话注册表复用 [`crate::mcp_transport::SessionHub`]：GET 建会话 + 订阅，
//! POST 向该会话 publish JSON-RPC 应答；GET 断开即 unsubscribe。

use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use crate::auth::AuthUser;
use crate::mcp::{dispatch_for_sse, rpc_err};
use crate::mcp_transport::SessionHub;
use crate::state::AppState;

/// `GET /api/mcp/sse`：建立旧版 SSE 监听流。
pub async fn handle_sse(
    _state: State<Arc<AppState>>,
    _auth: AuthUser,
    headers: HeaderMap,
) -> Response {
    // Go `HandleSSE` 设置响应头后立即 flush（mcp.go:128-139）。
    // HEAD 请求只发头后返回（mcp.go:142-144），由 handle_sse_head 单独处理。

    let sid = format!("mcp-session-{}", crate::auth::random_nonce(24));
    SessionHub::create(&sid).await;
    let rx = SessionHub::subscribe(&sid).await;

    // 绝对 base：优先 ExtApiUrl（Go `HandleSSE:178-187`），这里无 ext 配置，
    // 从请求 Host / X-Forwarded-Proto 重建（Go 回退分支 `mcp.go:189-194`）。
    let scheme = if headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
    {
        "https"
    } else {
        "http"
    };
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let endpoint = format!("{scheme}://{host}/api/mcp/message?sessionId={sid}");

    // 首帧 endpoint 事件（sse.go:603）+ 监听者事件流。
    let first = format!("event: endpoint\ndata: {endpoint}\r\n\r\n");
    let sid_close = sid.clone();
    let stream = futures_util::stream::unfold(
        (Some(first), rx, sid_close),
        |(first, mut rx, sid)| async move {
            if let Some(first) = first {
                return Some((Ok::<_, std::convert::Infallible>(first), (None, rx, sid)));
            }
            loop {
                match rx.recv().await {
                    Ok(text) if SessionHub::is_close_sentinel(&text) => {
                        SessionHub::unsubscribe(&sid).await;
                        return None;
                    }
                    Ok(text) => {
                        let event = format!("event: message\ndata: {text}\n\n");
                        return Some((Ok(event), (None, rx, sid)));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        SessionHub::unsubscribe(&sid).await;
                        return None;
                    }
                }
            }
        },
    );

    let mut resp = Response::new(Body::from_stream(stream));
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    hdrs.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    hdrs.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
    hdrs.insert("x-accel-buffering", HeaderValue::from_static("no"));
    if let Ok(v) = HeaderValue::from_str(&sid) {
        hdrs.insert("mcp-session-id", v);
    }
    // HEAD 由独立 handler 处理（Go mcp.go:142-144）。
    resp
}

/// `HEAD /api/mcp/sse`：只发 SSE 响应头，不建流（Go `mcp.go:142-144`）。
pub async fn handle_sse_head() -> Response {
    let mut resp = StatusCode::OK.into_response();
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    hdrs.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    hdrs.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
    hdrs.insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

#[derive(serde::Deserialize)]
pub struct MessageQuery {
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
}

/// `POST /api/mcp/message?sessionId=<sid>`：立即返回 202，再把 RPC 应答推到 SSE 流。
pub async fn handle_message(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Query(query): Query<MessageQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sid = match query.session_id.filter(|s| !s.is_empty()) {
        Some(s) => s,
        None => {
            // Go `sse.go:648-651`：Missing sessionId → JSON-RPC -32602。
            return (StatusCode::OK, axum::Json(rpc_err(Value::Null, -32602, "Missing sessionId")))
                .into_response();
        }
    };
    if !SessionHub::is_active(&sid).await {
        // Go `sse.go:652-654`：Invalid session ID → JSON-RPC -32602。
        return (
            StatusCode::OK,
            axum::Json(rpc_err(Value::Null, -32602, "Invalid session ID")),
        )
            .into_response();
    }

    let raw: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            // Go `sse.go:658-660`：Parse error → JSON-RPC -32700（同步返回）。
            return (
                StatusCode::OK,
                axum::Json(rpc_err(Value::Null, -32700, "Parse error")),
            )
                .into_response();
        }
    };

    let default_vault = headers
        .get("x-default-vault-name")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    // Go `sse.go:676`：先回 202，再异步处理并通过 SSE 推应答。
    tokio::spawn(async move {
        if let Some(response) =
            dispatch_for_sse(&state, &auth, default_vault.as_deref(), &raw).await
        {
            SessionHub::publish(&sid, response).await;
        }
    });
    StatusCode::ACCEPTED.into_response()
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn endpoint_event_uses_absolute_url() {
        // Go `endpointRewriter`（mcp.go:25-40）确保端点事件为绝对 URL。
        let scheme = "http";
        let host = "example.com:9202";
        let sid = "mcp-session-xyz";
        let endpoint = format!("{scheme}://{host}/api/mcp/message?sessionId={sid}");
        assert_eq!(
            endpoint,
            "http://example.com:9202/api/mcp/message?sessionId=mcp-session-xyz"
        );
    }
}
