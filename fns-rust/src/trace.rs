//! 请求追踪（traceId）。
//!
//! Go 侧有两条 trace 来源，**读取顺序不同**，必须分开实现：
//! 1. HTTP 中间件 `internal/middleware/tracer.go`：**只读 `X-Trace-ID`**（头名可配置），
//!    缺失则生成 `{UnixNano}-{8位十六进制}`，并写回同名响应头；
//! 2. WS 侧 `pkg/app/websocket.go` 的 `extractOrGenerateTraceID`：先 `X-Trace-ID`，
//!    再 `X-Request-ID`，都缺才生成。
//!
//! 因此本模块提供两个入口：
//! - [`resolve_http`]：REST 路径，只认 `X-Trace-ID`（对齐 Go HTTP 中间件）；
//! - [`resolve_ws`]：WS 路径，先 `X-Trace-ID` 再 `X-Request-ID`（对齐 Go WS）。
//!
//! 早期版本两条路径共用一个「优先 `X-Request-Id`」的解析器，导致携带 `X-Request-Id`
//! 的 REST 请求在 Go 侧回显其自生成值、而 Rust 侧回显请求头值，影子对拍可见差异；
//! 现已按 Go 的两条路径拆开。

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;

/// 请求扩展中的 traceId。
#[derive(Clone, Debug)]
pub struct TraceId(pub String);

const HEADER_X_REQUEST_ID: &str = "x-request-id";
const HEADER_X_TRACE_ID: &str = "x-trace-id";

/// REST 路径：只读 `X-Trace-ID`，缺失则生成。
///
/// 对齐 Go `internal/middleware/tracer.go`——该中间件**不读** `X-Request-Id`。
pub fn resolve_http(headers: &axum::http::HeaderMap) -> String {
    header_value(headers, HEADER_X_TRACE_ID).unwrap_or_else(generate)
}

/// WS 路径：先 `X-Trace-ID`，再 `X-Request-ID`，都缺才生成。
///
/// 对齐 Go `pkg/app/websocket.go` 的 `extractOrGenerateTraceID`。
pub fn resolve_ws(headers: &axum::http::HeaderMap) -> String {
    header_value(headers, HEADER_X_TRACE_ID)
        .or_else(|| header_value(headers, HEADER_X_REQUEST_ID))
        .unwrap_or_else(generate)
}

/// 取单个请求头的非空值（trim 后）。
fn header_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let v = headers.get(name).and_then(|v| v.to_str().ok())?.trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

/// Go `generateTraceID` 同构：`{UnixNano}-{8 hex}`。
fn generate() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut b = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut b);
    } else {
        let seed = nanos as u64 ^ ((std::process::id() as u64) << 32);
        for (i, x) in b.iter_mut().enumerate() {
            *x = ((seed >> ((i % 8) * 8)) & 0xff) as u8;
        }
    }
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{nanos}-{}", &hex[..8])
}

/// 中间件：解析 traceId、注入请求扩展、回写 `X-Trace-ID` 响应头（对齐 Go tracer），
/// 并记录**服务端处理耗时**（`elapsed_us`，debug 级别，仅供压测/排障，不改变响应）。
pub async fn trace_middleware(mut req: Request, next: Next) -> Response {
    let trace_id = resolve_http(req.headers());
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    req.extensions_mut().insert(TraceId(trace_id.clone()));
    let started = std::time::Instant::now();
    let mut resp = next.run(req).await;
    let elapsed_us = started.elapsed().as_micros();
    tracing::debug!(
        target: "fns_rust::http",
        trace_id = %trace_id,
        method = %method,
        path = %path,
        elapsed_us,
        "request"
    );
    if let Ok(v) = HeaderValue::from_str(&trace_id) {
        resp.headers_mut().insert(HEADER_X_TRACE_ID, v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    #[test]
    fn http_ignores_request_id_like_go_middleware() {
        let mut h = HeaderMap::new();
        h.insert("x-trace-id", HeaderValue::from_static("trace-a"));
        assert_eq!(resolve_http(&h), "trace-a");
        // Go 的 HTTP 中间件不读 X-Request-Id，故 REST 路径必须忽略它。
        h.insert("x-request-id", HeaderValue::from_static("req-b"));
        assert_eq!(resolve_http(&h), "trace-a");

        let empty = HeaderMap::new();
        let generated = resolve_http(&empty);
        // `{nanos}-{8 hex}`
        let (nanos, hex) = generated.split_once('-').expect("shape");
        assert!(nanos.parse::<u128>().is_ok());
        assert_eq!(hex.len(), 8);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn ws_prefers_trace_id_then_request_id() {
        let mut h = HeaderMap::new();
        h.insert("x-trace-id", HeaderValue::from_static("trace-a"));
        h.insert("x-request-id", HeaderValue::from_static("req-b"));
        // Go WS：X-Trace-ID 优先于 X-Request-ID。
        assert_eq!(resolve_ws(&h), "trace-a");

        let mut only_req = HeaderMap::new();
        only_req.insert("x-request-id", HeaderValue::from_static("req-b"));
        assert_eq!(resolve_ws(&only_req), "req-b");
    }
}
