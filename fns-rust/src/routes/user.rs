//! 用户域补充端点：`/api/user/change_password`、`/api/user/info`、`/api/auth/logout`。
//!
//! 逐条对齐 Go：
//! - 路由 `internal/routers/router_api.go`：
//!   - `:100` `auth.POST("/auth/logout")`（普通鉴权组）；
//!   - `:119` `auth.GET("/user/info")`（普通鉴权组）；
//!   - `:181` `webguiGroup.POST("/user/change_password")`（`RequireWebGUI` 组）。
//! - 处理器 `internal/routers/api_router/handler_user.go`：`Logout`、`UserChangePassword`、`UserInfo`。
//! - 服务层 `internal/service/user_service.go`：`ChangePassword`、`GetInfo`；
//!   token 撤销 `internal/service/token_service.go:290 Revoke` + `auth_token_repository.go:154`。
//! - 密码：`pkg/util/password.go`，bcrypt cost=10、`CheckPasswordHash`。
//!
//! 语义要点（照抄 Go）：
//! - `logout`：把当前 `auth_token.status` 置 0（**不是**删行），无论成败 handler 都返回 1。
//! - `info`：按 `uid` + `is_deleted=0` 取用户，`token`/`tokenId` 为空（DTO 不填）；用户不存在时
//!   `GetInfo` 返回 nil，响应体**不带 data**（不是 403）。
//! - `change_password`：三字段 required；两次新密码不一致 → 409；用户不存在 → 403；
//!   旧密码错误 → 408；新密码 bcrypt 失败（含 >72 字节）→ 407；成功码 5。
//!   **不吊销任何已有令牌**（Go `ChangePassword` 只更新 password 列）。

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::AuthUser;
use crate::code::*;
use crate::i18n::ReqLang;
use crate::routes::login::fmt_naive;
use crate::routes::vault::{body_to_map, get_str};
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webgui::require_webgui;

/// Go `code.SuccessPasswordUpdate`（`pkg/code/common.go:9`，5）。
const SUCCESS_PASSWORD_UPDATE: i32 = 5;
/// Go `code.ErrorUserOldPasswordFailed`（`pkg/code/common.go:39`，408）。
const ERR_USER_OLD_PASSWORD: i32 = 408;

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn db_err(trace_id: &str, e: impl std::fmt::Display) -> FnsError {
    FnsError::app_with_details(ERR_DB_QUERY, trace_id, vec![e.to_string()])
}

// ---------------------------------------------------------------------------
// POST /api/auth/logout
// ---------------------------------------------------------------------------

/// `POST /api/auth/logout`（`handler_user.go` `Logout` → `token_service.go:290 Revoke`）。
///
/// 把当前登录令牌 `status=0`（软撤销，行保留）。Go 在 `uid==0 || tokenID==0` 时直接返回成功，
/// 且忽略 Revoke 失败；两条路径都返回 `Success`。
pub async fn logout(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    let now = now_str();
    // Go `Revoke`：归属不符返回错误、handler 忽略；这里用 `id AND uid` 收口，失败也不阻断退出。
    let _ = sqlx::query("UPDATE auth_token SET status = 0, updated_at = ? WHERE id = ? AND uid = ?")
        .bind(&now)
        .bind(auth.token_id)
        .bind(auth.uid)
        .execute(&state.db.main)
        .await;
    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// GET /api/user/info
// ---------------------------------------------------------------------------

/// `GET /api/user/info`（`handler_user.go` `UserInfo` → `user_service.go` `GetInfo`）。
///
/// 取 `uid` + `is_deleted=0` 的用户，返回 `UserDTO`（`token` 空、`tokenId` 0，不脱敏其它字段——
/// Go 的 DTO 本就不含 password/salt）。用户不存在时 `GetInfo` 返回 nil，响应不带 `data`。
pub async fn info(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(TraceId(trace_id)): Extension<TraceId>,
) -> FnsResult<Json<Value>> {
    let row = sqlx::query(
        "SELECT uid, email, username, avatar, is_deleted, created_at, updated_at
         FROM user WHERE uid = ? AND is_deleted = 0 LIMIT 1",
    )
    .bind(auth.uid)
    .fetch_optional(&state.db.main)
    .await
    .map_err(|e| db_err(&trace_id, e))?;

    // Go `GetInfo`：ErrRecordNotFound 时返回 `nil, nil`，handler `WithData(nil)` 省略 data。
    let Some(row) = row else {
        return Ok(Json(res_body(SUCCESS, None, None)));
    };

    let data = json!({
        "uid": row.try_get::<i64, _>("uid").unwrap_or(0),
        "email": row.try_get::<String, _>("email").unwrap_or_default(),
        "username": row.try_get::<String, _>("username").unwrap_or_default(),
        // Go `UserDTO.Token` 无 omitempty，`GetInfo` 未填 → 空串；`TokenID` → 0。
        "token": "",
        "tokenId": 0,
        "avatar": row.try_get::<String, _>("avatar").unwrap_or_default(),
        "isDeleted": row.try_get::<i64, _>("is_deleted").unwrap_or(0) != 0,
        "updatedAt": fmt_naive(row.try_get::<Option<String>, _>("updated_at").ok().flatten()),
        "createdAt": fmt_naive(row.try_get::<Option<String>, _>("created_at").ok().flatten()),
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// POST /api/user/change_password（WebGUI 专属）
// ---------------------------------------------------------------------------

/// `POST /api/user/change_password`（`handler_user.go` `UserChangePassword`
/// → `user_service.go` `ChangePassword`）。
///
/// 校验顺序对齐 Go：required（305）→ 两次新密码一致（409）→ 取用户（404→403）
/// → 旧密码校验（408）→ 新密码 bcrypt（407）→ 更新。
/// **不吊销令牌**（Go 仅 `userRepo.UpdatePassword`）。
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: write is disabled",
        ));
    }
    // `RequireWebGUI` 中间件先于 handler 参数绑定（Go webguiGroup）。
    require_webgui(&state, &auth).await?;

    let m = body_to_map(&headers, &body);
    let old_password = get_str(&m, "oldpassword");
    let password = get_str(&m, "password");
    let confirm_password = get_str(&m, "confirmpassword");

    // 结构体字段顺序：OldPassword、Password、ConfirmPassword。
    let mut missing: Vec<&str> = Vec::new();
    if old_password.is_empty() {
        missing.push("oldPassword");
    }
    if password.is_empty() {
        missing.push("password");
    }
    if confirm_password.is_empty() {
        missing.push("confirmPassword");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }

    // Go `ChangePassword`：先比对新密码一致性（409），再取用户。
    if password != confirm_password {
        return Err(FnsError::app(ERR_PASSWORD_NOT_MATCH, &trace_id));
    }

    let row = sqlx::query(
        "SELECT password FROM user WHERE uid = ? AND is_deleted = 0 LIMIT 1",
    )
    .bind(auth.uid)
    .fetch_optional(&state.db.main)
    .await
    .map_err(|e| db_err(&trace_id, e))?;
    let Some(row) = row else {
        return Err(FnsError::app(ERR_USER_NOT_FOUND, &trace_id));
    };
    let hash: String = row.try_get("password").unwrap_or_default();

    // Go `util.CheckPasswordHash`（bcrypt，失败即 false）。
    if !bcrypt::verify(&old_password, &hash).unwrap_or(false) {
        return Err(FnsError::app(ERR_USER_OLD_PASSWORD, &trace_id));
    }

    // Go `util.GeneratePasswordHash`：bcrypt cost=10；>72 字节等错误 → 407。
    let new_hash =
        bcrypt::hash(&password, 10).map_err(|_| FnsError::app(ERR_PASSWORD_NOT_VALID, &trace_id))?;

    let now = now_str();
    sqlx::query("UPDATE user SET password = ?, updated_at = ? WHERE uid = ?")
        .bind(&new_hash)
        .bind(&now)
        .bind(auth.uid)
        .execute(&state.db.main)
        .await
        .map_err(|e| db_err(&trace_id, e))?;

    Ok(Json(res_body(SUCCESS_PASSWORD_UPDATE, None, None)))
}
