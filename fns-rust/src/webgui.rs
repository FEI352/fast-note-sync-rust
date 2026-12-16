//! `RequireWebGUI` 门禁：WebGUI 专属端点的访问控制。
//!
//! 对齐 Go `internal/middleware/webgui_auth.go:22-73`，两层判定顺序不可颠倒：
//!
//! 1. **请求声明的 client 必须是 `webgui`**（大小写不敏感）。取源头与 Go
//!    `pkg/app/app.go:211-213` 的 `IsWebGUI` 一致：`x-client` 头，回退 `?client=`
//!    ——即 [`crate::auth::AuthUser::client_type`] 已保存的那个值。
//!    失败 → 314，details `This action is restricted to webgui client only`。
//! 2. **令牌属性联合校验**（数据来自服务端 DB，客户端不可伪造）：
//!    - `issue_type` 必须为 1（登录令牌）；手工 API 令牌（2）不放行
//!      → 314，details `Manual API tokens are not allowed to access WebGUI-only endpoints`；
//!    - 令牌绑定的 `client_type` 必须通配匹配 `webgui`
//!      → 314，details `Token client type does not match webgui`。
//!
//! ## 与 Go 的已知差异
//!
//! - Go 在 `gin.Mode() == DebugMode` 时整体跳过本中间件（`webgui_auth.go:25-29`），
//!   便于 Swagger/本地调试。本实现**没有**调试旁路：生产 `config/config.yaml:2`
//!   是 `run-mode: release`，影子对拍与切流都跑 release 语义，保留旁路只会引入
//!   一个「看起来能调」的假口子。
//! - 第 2 层用一次 `SELECT issue_type, client_type FROM auth_token WHERE id = ?`
//!   取属性（每请求一次额外查询）。Go 是从中间件写入的 gin context 里读
//!   （`webgui_auth.go:46-51`）。Rust 的 `AuthUser` 没有暴露 `issue_type`，
//!   为了不修改 `src/auth.rs` 的共享结构体，这里回查一次。

use std::sync::Arc;

use sqlx::Row;

use crate::auth::{match_wildcard, AuthUser};
use crate::code::*;
use crate::state::AppState;

/// 非 WebGUI 客户端调用 WebGUI 专属端点时的统一细节文案（Go `webgui_auth.go:36-37`）。
const DETAIL_CLIENT_ONLY: &str = "This action is restricted to webgui client only";
/// 手工 API 令牌（`issue_type=2`）的细节文案（Go `webgui_auth.go:56-57`）。
const DETAIL_MANUAL_TOKEN: &str =
    "Manual API tokens are not allowed to access WebGUI-only endpoints";
/// 令牌绑定 client 不匹配的细节文案（Go `webgui_auth.go:64-65`）。
const DETAIL_TOKEN_CLIENT: &str = "Token client type does not match webgui";

/// WebGUI 门禁。通过返回 `Ok(())`，否则返回 `Res` 形状的 314。
pub async fn require_webgui(state: &Arc<AppState>, auth: &AuthUser) -> Result<(), FnsError> {
    // 第 1 层：请求声明的 client。
    if !auth.client_type.eq_ignore_ascii_case("webgui") {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            DETAIL_CLIENT_ONLY,
        ));
    }

    // 第 2 层：令牌属性（服务端绑定值）。
    let row = sqlx::query("SELECT issue_type, client_type FROM auth_token WHERE id = ?")
        .bind(auth.token_id)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let Some(row) = row else {
        // 令牌行不存在：鉴权已过但行被并发删除，按「非登录令牌」处理（保守拒绝）。
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            DETAIL_MANUAL_TOKEN,
        ));
    };
    let issue_type: i64 = row.try_get("issue_type").unwrap_or(0);
    if issue_type != 1 {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            DETAIL_MANUAL_TOKEN,
        ));
    }
    let bound_client: String = row.try_get("client_type").unwrap_or_default();
    if !match_wildcard("webgui", &bound_client) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            DETAIL_TOKEN_CLIENT,
        ));
    }
    Ok(())
}
