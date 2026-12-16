//! OIDC 三个端点的**禁用形态**实现（`/config`、`/start[/:providerID]`、`/callback[/:providerID]`）。
//!
//! 结论依据（不做完整 provider discovery / PKCE / state 存储）：
//! - Go 配置零值即禁用：`internal/config/oidc.go:17` `Enabled bool \`yaml:"enabled" default:"false"\``；
//! - 生产实例实测 `GET /api/user/auth/oidc/config?client=webgui` →
//!   `{"code":1,"status":true,"message":"Success","data":{"enabled":false}}`；
//!   `GET /api/user/auth/oidc/start` → HTTP 200 + `{"code":305,...,"details":"oidc is disabled"}`；
//!   `GET /api/user/auth/oidc/callback` → HTTP 400 + `text/html` 的
//!   `OIDC login failed: OIDC state is invalid or expired`；
//! - `GAP-ANALYSIS.md` E-6 与第 291 行明确 OIDC 不在本期范围。
//!
//! 逐条对齐 Go：
//! - 路由：`internal/routers/router_api.go:62-68`——`/config` 挂在 `noAuthWebgui`
//!   （`RequireWebGUI`）组内，`/start`、`/callback` 挂在普通 `api` 组（**无** WebGUI 限制，
//!   生产实测不带 `x-client` 也返回 305 而非 314）；
//! - handler：`internal/routers/api_router/handler_oidc.go:60 Config`（`omitempty` 导致
//!   `displayName`/`startUrl`/`providers` 在空值时整体省略）、`:82 Start`（禁用 →
//!   305 `oidc is disabled`，`Res` 形状）、`:103 Callback`（state 不合法 → HTTP 400 +
//!   `renderOIDCCallbackErrorHTML`，`:244`）；
//! - 默认回调路由：`internal/routers/router_api.go:269 oidcCallbackRoutes`
//!   （`/user/auth/oidc/callback` 与 `/user/auth/oidc/callback/:providerID` 恒注册）。
//!
//! 与 Go 的差异：本实现**硬禁用**（不读配置、不实现 discovery）。若未来生产打开
//! `oidc.enabled`，此处会与 Go 分叉——已在交付报告中列为已知偏差。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::code::*;
use crate::state::AppState;

/// Go `handler_oidc.go:244 renderOIDCCallbackErrorHTML` 的逐字节产物
/// （生产实测 `Content-Length: 163`）。
const CALLBACK_ERROR_HTML: &str = "<!doctype html>
<html>
<head><meta charset=\"utf-8\"><title>OIDC Login Failed</title></head>
<body>OIDC login failed: OIDC state is invalid or expired</body>
</html>";

fn header_val(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Go `pkg/app/app.go:211 IsWebGUI`（`x-client` 头优先，回退 `?client=`）。
fn is_webgui(headers: &HeaderMap, q: &HashMap<String, String>) -> bool {
    let h = header_val(headers, "x-client");
    let client = if h.is_empty() {
        q.get("client").cloned().unwrap_or_default()
    } else {
        h
    };
    client.eq_ignore_ascii_case("webgui")
}

/// `GET /api/user/auth/oidc/config`（`router_api.go:63`，`RequireWebGUI` 组内）。
///
/// 生产实测：`{"code":1,"status":true,"message":"Success","data":{"enabled":false}}`——
/// Go `OIDCConfigResponse` 的 `displayName`/`startUrl`/`providers` 带 `omitempty`，
/// 禁用且无 provider 时整体省略（`handler_oidc.go:36-42`）。
pub async fn config(
    State(_state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    if !is_webgui(&headers, &q) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            "This action is restricted to webgui client only",
        ));
    }
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({ "enabled": false })),
        None,
    )))
}

/// `GET /api/user/auth/oidc/start`（`router_api.go:65`，**不**限制 client）。
pub async fn start() -> FnsResult<Json<Value>> {
    disabled()
}

/// `GET /api/user/auth/oidc/start/:providerID`（`router_api.go:66`）。
pub async fn start_provider(Path(_provider_id): Path<String>) -> FnsResult<Json<Value>> {
    disabled()
}

/// Go `handler_oidc.go:82 Start`：`!cfg.Enabled` → 305 + `details:"oidc is disabled"`
/// （`Res` 形状，生产实测 HTTP 200）。
fn disabled() -> FnsResult<Json<Value>> {
    Err(FnsError::with_details(
        ERR_INVALID_PARAMS,
        "oidc is disabled",
    ))
}

/// `GET /api/user/auth/oidc/callback`（`router_api.go:67` 经 `oidcCallbackRoutes`）。
pub async fn callback() -> Response {
    callback_error()
}

/// `GET /api/user/auth/oidc/callback/:providerID`（`router_api.go:288` 恒注册）。
pub async fn callback_provider(Path(_provider_id): Path<String>) -> Response {
    callback_error()
}

/// Go `handler_oidc.go:103 Callback`：state 永不合法（本实现不保存 state，
/// 与「OIDC 禁用、start 从不落 state」的生产行为一致）→ HTTP 400 + HTML。
fn callback_error() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (StatusCode::BAD_REQUEST, headers, CALLBACK_ERROR_HTML).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_error_html_is_byte_exact() {
        // 与生产实例实测 `Content-Length: 163` 逐字节一致
        assert_eq!(CALLBACK_ERROR_HTML.len(), 163);
        assert!(CALLBACK_ERROR_HTML
            .ends_with("<body>OIDC login failed: OIDC state is invalid or expired</body>\n</html>"));
    }
}
