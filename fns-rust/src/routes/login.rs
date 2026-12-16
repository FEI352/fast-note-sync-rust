//! `POST /api/user/login`：凭据校验 + 登录令牌签发。
//!
//! 逐条对齐 Go `internal/routers/api_router/handler_user.go` 的 `Login` +
//! `internal/service/user_service.go` 的 `Login` + `internal/service/token_service.go`
//! 的 `CreateForLogin/RotateForLogin` + `pkg/util/password.go`：
//!
//! - 鉴权前置：Go 路由把 login 挂在 `RequireWebGUI` 组内，`x-client`/`?client=` 必须等于
//!   `webgui`（大小写不敏感），否则 314 `This action is restricted to webgui client only`。
//! - 凭据：`credentials` 命中邮箱正则则按小写+trim 查邮箱，否则按原样查用户名；两者都
//!   叠 `is_deleted = 0`。查不到与密码错**同一个** 402，不泄露账号是否存在。
//! - 密码哈希：bcrypt（`golang.org/x/crypto/bcrypt`，cost=10）。本实现用 `bcrypt` crate 的
//!   `verify`，兼容 `$2a$/$2b$/$2y$`，不自创方案。
//! - 令牌：`scope = "p:rest c:<client_type> f:*"`、`issue_type = 1`、`status = 1`、
//!   `user_agent = 请求 UA`（非空即绑定）、`bound_ip` 仅在配置开启时写入、
//!   `token_string = 16 位 nonce`、`expired_at = now + webgui 登录有效期`。
//! - JWT：HS256，密钥 `auth_token_key + "_" + machine_id`，`exp` 为 `token-expiry`（默认 365d），
//!   claims 与 Go `UserEntity` 同构（nickname 传空串，与 `CreateForLogin` 一致）。
//! - `tokenId > 0` 且 client 为 webgui 时走轮转（复用同一行，刷新 UA/IP/过期/nonce），
//!   任何失败回落新建（Go 同样回落）。

use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::auth::{random_nonce, sign_token_full};
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginRequest {
    #[serde(default)]
    pub credentials: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub token_id: i64,
}

/// Go `util.IsValidEmail` 的正则 `^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`，
/// 手写等价判定（不引入 regex 依赖）。
pub fn is_valid_email(s: &str) -> bool {
    let Some(at) = s.rfind('@') else { return false };
    let (local, domain) = (&s[..at], &s[at + 1..]);
    if local.is_empty() || domain.is_empty() {
        return false;
    }
    let local_ok = local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c));
    if !local_ok {
        return false;
    }
    // 域名末段必须是 >=2 位纯字母
    let Some(dot) = domain.rfind('.') else { return false };
    let (host, tld) = (&domain[..dot], &domain[dot + 1..]);
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn header(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

pub fn now_naive() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn now_offset_rfc() -> String {
    chrono::Local::now()
        .format("%Y-%m-%d %H:%M:%S%.9f%:z")
        .to_string()
}

pub fn fmt_naive(v: Option<String>) -> Value {
    match v {
        Some(s) if !s.is_empty() => Value::String(s),
        _ => Value::Null,
    }
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    // 只读模式：登录会写入 auth_token 行（nonce / 登录令牌），影子实例必须拒绝。
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: login is disabled",
        ));
    }
    // RequireWebGUI 第一层：client 必须是 webgui（大小写不敏感）。
    // Go `IsWebGUI` 判定顺序：`x-client` 头，缺失回退 `?client=`。
    let req_client = {
        let h = header(&headers, "x-client");
        if h.is_empty() {
            q.get("client").cloned().unwrap_or_default()
        } else {
            h
        }
    };
    if !req_client.eq_ignore_ascii_case("webgui") {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            "This action is restricted to webgui client only",
        ));
    }

    let body: LoginRequest = serde_json::from_slice(&body_bytes)
        .map_err(|e| FnsError::with_details(ERR_INVALID_PARAMS, e.to_string()))?;
    if body.credentials.is_empty() || body.password.is_empty() {
        let mut missing: Vec<&str> = Vec::new();
        if body.credentials.is_empty() {
            missing.push("credentials");
        }
        if body.password.is_empty() {
            missing.push("password");
        }
        return Err(validation_error(&missing, zh_fields));
    }

    let client_type = req_client.clone();
    let user_agent = header(&headers, "User-Agent");
    let client_ip = header(&headers, "x-forwarded-for")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();

    // 1. 查用户（邮箱/用户名两条路径，均叠 is_deleted = 0）
    let row = if is_valid_email(&body.credentials) {
        let email = body.credentials.trim().to_lowercase();
        sqlx::query(
            "SELECT uid, email, username, password, avatar, is_deleted, created_at, updated_at
             FROM user WHERE email = ? AND is_deleted = 0 LIMIT 1",
        )
        .bind(email)
        .fetch_optional(&state.db.main)
        .await
    } else {
        sqlx::query(
            "SELECT uid, email, username, password, avatar, is_deleted, created_at, updated_at
             FROM user WHERE username = ? AND is_deleted = 0 LIMIT 1",
        )
        .bind(&body.credentials)
        .fetch_optional(&state.db.main)
        .await
    }
    .map_err(|e| FnsError::app_with_details(ERR_SERVER_INTERNAL, &trace_id, vec![e.to_string()]))?
    // 用户不存在与密码错误同一个 402（不泄露账号存在性，Go 源码如此）
    .ok_or_else(|| FnsError::app(ERR_LOGIN_FAILED, &trace_id))?;

    let uid: i64 = row.get("uid");
    let password_hash: String = row.try_get("password").unwrap_or_default();
    if !bcrypt::verify(&body.password, &password_hash).unwrap_or(false) {
        return Err(FnsError::app(ERR_LOGIN_FAILED, &trace_id));
    }

    let expiry_secs = state.cfg().login_token_expiry_secs as i64;
    let nonce = random_nonce(16);
    let now = now_naive();

    // 2. 轮转或新建登录令牌
    let rotated = if body.token_id > 0 && client_type.eq_ignore_ascii_case("webgui") {
        rotate_login_token(
            &state,
            uid,
            body.token_id,
            &nonce,
            &client_ip,
            &user_agent,
            expiry_secs,
            &now,
        )
        .await?
    } else {
        None
    };

    let token_id = match rotated {
        Some(id) => id,
        None => create_login_token(
            &state,
            uid,
            &nonce,
            &client_type,
            &client_ip,
            &user_agent,
            expiry_secs,
            &now,
        )
        .await?,
    };

    let jwt = sign_token_full(
        &*state.cfg(),
        uid,
        "",
        token_id,
        &nonce,
        state.cfg().jwt_expiry_secs as i64,
    );

    let data = json!({
        "uid": uid,
        "email": row.try_get::<String, _>("email").unwrap_or_default(),
        "username": row.try_get::<String, _>("username").unwrap_or_default(),
        "token": jwt,
        "tokenId": token_id,
        "avatar": row.try_get::<String, _>("avatar").unwrap_or_default(),
        "isDeleted": row.try_get::<i64, _>("is_deleted").unwrap_or(0) != 0,
        "updatedAt": fmt_naive(row.try_get::<Option<String>, _>("updated_at").ok().flatten()),
        "createdAt": fmt_naive(row.try_get::<Option<String>, _>("created_at").ok().flatten()),
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

/// 轮转：返回 `Some(token_id)` 表示已复用；`None` 表示需新建（对齐 Go 的失败回落）。
#[allow(clippy::too_many_arguments)]
async fn rotate_login_token(
    state: &AppState,
    uid: i64,
    token_id: i64,
    nonce: &str,
    client_ip: &str,
    user_agent: &str,
    expiry_secs: i64,
    now: &str,
) -> FnsResult<Option<i64>> {
    let existing = sqlx::query("SELECT uid, client_type, status FROM auth_token WHERE id = ?")
        .bind(token_id)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let Some(row) = existing else { return Ok(None) };
    let row_uid: i64 = row.get("uid");
    let row_client: String = row.try_get("client_type").unwrap_or_default();
    let row_status: i64 = row.try_get("status").unwrap_or(0);
    // 归属、client 类型、状态任一不符：Go 返回错误后回落到新建，此处同样回落。
    if row_uid != uid || !row_client.eq_ignore_ascii_case("webgui") || row_status != 1 {
        return Ok(None);
    }

    let bound_ip = if state.cfg().login_token_bind_ip { client_ip } else { "" };
    let expired_at = (chrono::Local::now() + chrono::Duration::seconds(expiry_secs))
        .format("%Y-%m-%d %H:%M:%S%.9f%:z")
        .to_string();
    sqlx::query(
        "UPDATE auth_token SET token_string = ?, bound_ip = ?, user_agent = ?, expired_at = ?,
         updated_at = ? WHERE id = ?",
    )
    .bind(nonce)
    .bind(bound_ip)
    .bind(user_agent)
    .bind(expired_at)
    .bind(now)
    .bind(token_id)
    .execute(&state.db.main)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(Some(token_id))
}

#[allow(clippy::too_many_arguments)]
pub async fn create_login_token(
    state: &AppState,
    uid: i64,
    nonce: &str,
    client_type: &str,
    client_ip: &str,
    user_agent: &str,
    expiry_secs: i64,
    now: &str,
) -> FnsResult<i64> {
    let scope = format!("p:rest c:{client_type} f:*");
    let bound_ip = if state.cfg().login_token_bind_ip { client_ip } else { "" };
    let expired_at = (chrono::Local::now() + chrono::Duration::seconds(expiry_secs))
        .format("%Y-%m-%d %H:%M:%S%.9f%:z")
        .to_string();

    let res = sqlx::query(
        "INSERT INTO auth_token (uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, '')",
    )
    .bind(uid)
    .bind(nonce)
    .bind(scope)
    .bind(client_type)
    .bind(bound_ip)
    .bind(user_agent)
    .bind(expired_at)
    .bind(now)
    .bind(now)
    .execute(&state.db.main)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(res.last_insert_rowid())
}

/// 供测试与其他模块复用的时间戳（Go `timex.Now().UnixMilli()`）。
pub fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// 供 `now_offset_rfc` 之外的外部调用（当前仅日志/诊断）。
pub fn offset_now_string() -> String {
    now_offset_rfc()
}
