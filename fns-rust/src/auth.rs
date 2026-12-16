//! 鉴权：令牌提取、JWT 校验、三维 RBAC、客户端/UA/IP 绑定、vault 白名单。
//!
//! 逐条对齐 Go `internal/middleware/user_auth_token.go`、`internal/service/token_service.go`
//! 的 `GetActiveToken` 与 `pkg/app/permission.go`。REST 提取器与 WS 首帧鉴权共用
//! [`authenticate`]，保证两条通道的校验顺序与错误码完全一致。

use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::Method;
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::code::*;
use crate::config::Config;
use crate::state::AppState;

/// JWT claims，对齐 Go `pkg/app/token.go` 的 `UserEntity`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub uid: i64,
    #[serde(default)]
    pub nickname: String,
    #[serde(rename = "tokenId")]
    pub token_id: i64,
    #[serde(default)]
    pub nonce: String,
    // 注册声明在 Go `RegisteredClaims` 中均可选，缺失不拒绝验签（审查C P2-5）。
    #[serde(default)]
    pub exp: Option<usize>,
    #[serde(default)]
    pub iat: Option<usize>,
    #[serde(default)]
    pub nbf: Option<usize>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub jti: Option<String>,
}

/// 签发令牌（登录端点与测试共用）。
pub fn sign_token(cfg: &Config, uid: i64, token_id: i64, nonce: &str, ttl_secs: i64) -> String {
    sign_token_full(cfg, uid, "", token_id, nonce, ttl_secs)
}

/// 带 nickname 的签发（登录端点传入用户昵称/用户名，与 Go `tokenManager.Generate` 一致）。
pub fn sign_token_full(
    cfg: &Config,
    uid: i64,
    nickname: &str,
    token_id: i64,
    nonce: &str,
    ttl_secs: i64,
) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        uid,
        nickname: nickname.to_string(),
        token_id,
        nonce: nonce.to_string(),
        exp: Some((now + ttl_secs) as usize),
        iat: Some(now as usize),
        nbf: Some(now as usize),
        iss: Some("fast-note-sync-service".to_string()),
        sub: Some("user-token".to_string()),
        jti: Some(uid.to_string()),
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(cfg.jwt_key().as_bytes()),
    )
    .expect("JWT 签名失败")
}

/// 16 位字母数字随机串，对齐 Go `util.GetRandomString(16)`（nonce 轮换世代标记）。
pub fn random_nonce(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut raw = vec![0u8; len];
    let mut filled = false;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        filled = f.read_exact(&mut raw).is_ok();
    }
    if !filled {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut seed = nanos ^ ((std::process::id() as u64) << 32);
        for x in raw.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *x = (seed >> 33) as u8;
        }
    }
    raw.iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// 一次鉴权所需的请求侧信息（REST 与 WS 各自组装）。
#[derive(Debug, Clone, Default)]
pub struct TokenParams {
    /// 请求声明的 client：`x-client` 头，回退 `?client=`。
    pub client: String,
    pub user_agent: String,
    pub ip: String,
    /// `rest` / `ws` / `mcp`。
    pub protocol: String,
    /// 由路径与方法推导的功能点（`note_r` 等）。
    pub function: Option<String>,
    /// 315 文案里回显的资源路径（Go 取 `path` → `name` → `file` → 请求路径）。
    pub res_path: String,
}

/// 通过鉴权后的服务端令牌属性。
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub uid: i64,
    pub token_id: i64,
    pub scope: String,
    pub vaults: String,
    /// 令牌绑定的 client_type（DB 列）。
    pub bound_client: String,
}

/// 已通过鉴权的 REST 请求上下文。
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub uid: i64,
    pub token_id: i64,
    pub scope: String,
    pub vaults: String,
    /// 请求声明的 client（写入 note.client_type 用，对齐 Go `getClientInfo`）。
    pub client_type: String,
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = FnsError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_token(parts).ok_or_else(|| FnsError::new(ERR_NOT_USER_AUTH_TOKEN))?;

        let path = parts.uri.path().to_string();
        let method = parts.method.clone();
        let req_client = header_str(parts, "x-client")
            .or_else(|| query_param(parts.uri.query(), "client"))
            .unwrap_or_default();
        let res_path = query_param(parts.uri.query(), "path")
            .or_else(|| query_param(parts.uri.query(), "name"))
            .or_else(|| query_param(parts.uri.query(), "file"))
            .unwrap_or_else(|| path.clone());
        let protocol = if path.starts_with("/api/mcp") { "mcp" } else { "rest" };

        let params = TokenParams {
            client: req_client.clone(),
            user_agent: header_str(parts, "User-Agent").unwrap_or_default(),
            ip: client_ip(parts),
            protocol: protocol.to_string(),
            function: rbac_function(&path, &method).map(|s| s.to_string()),
            res_path,
        };

        // `/api/health` 豁免 scope 校验（对齐 Go）。
        let ctx = if path == "/api/health" {
            authenticate(state, &token, &TokenParams { function: None, ..params }).await?
        } else {
            authenticate(state, &token, &params).await?
        };

        Ok(AuthUser {
            uid: ctx.uid,
            token_id: ctx.token_id,
            scope: ctx.scope,
            vaults: ctx.vaults,
            client_type: req_client,
        })
    }
}

/// 统一鉴权：REST 提取器与 WS 首帧共用。校验顺序逐条对齐 Go。
pub async fn authenticate(
    state: &AppState,
    token: &str,
    p: &TokenParams,
) -> Result<AuthContext, FnsError> {
    if token.is_empty() {
        return Err(FnsError::new(ERR_NOT_USER_AUTH_TOKEN));
    }

    // 1. JWT 解析
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;
    // Go `golang-jwt/jwt/v5` 默认不要求任一注册声明存在，且会校验 nbf（leeway=0）。
    validation.required_spec_claims.clear();
    validation.leeway = 0;
    let decoded = decode::<Claims>(
        token,
        &DecodingKey::from_secret(state.cfg().jwt_key().as_bytes()),
        &validation,
    )
    .map_err(|e| match e.kind() {
        jsonwebtoken::errors::ErrorKind::ExpiredSignature => FnsError::new(ERR_TOKEN_EXPIRED),
        _ => FnsError::new(ERR_INVALID_USER_AUTH_TOKEN),
    })?;
    let claims = decoded.claims;

    // nbf 手动校验（对齐 Go v5 默认行为；jsonwebtoken 默认不校验 nbf）。
    if let Some(nbf) = claims.nbf {
        let now = chrono::Utc::now().timestamp();
        if now >= 0 && (now as usize) < nbf {
            return Err(FnsError::new(ERR_INVALID_USER_AUTH_TOKEN));
        }
    }

    // 2. 回查 DB 令牌（只按 id 取，uid/status/过期在下面逐项判定，顺序对齐
    //    Go `GetActiveToken`：不存在 → 308、归属不符 → 308、status != 1 → 308、
    //    过期 → 310）。
    //
    //    `expired_at IS NULL` 的处理（审查C P3-7 遗留，本批修复）：
    //    Go 模型把 `expired_at` 扫描进非指针 `time.Time`，NULL 得到零值时间，
    //    `time.Now().After(零值)` 恒为 true → 310。因此 NULL 必须视为「已过期」，
    //    不能视为「永不过期」。比较用 `datetime(expired_at) <= datetime('now')`，
    //    与 `After` 的严格大于语义对齐（相等不算过期）。
    let row = sqlx::query(
        "SELECT id, uid, token_string, scope, client_type, bound_ip, user_agent, status,
                issue_type, vaults,
                (expired_at IS NULL OR datetime(expired_at) <= datetime('now')) AS expired
         FROM auth_token
         WHERE id = ?",
    )
    .bind(claims.token_id)
    .fetch_optional(&state.db.main)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
    .ok_or_else(|| {
        FnsError::with_details(
            ERR_INVALID_USER_AUTH_TOKEN,
            "Token has been revoked or no longer exists",
        )
    })?;

    let row_uid: i64 = row.get("uid");
    if row_uid != claims.uid {
        return Err(FnsError::with_details(
            ERR_INVALID_USER_AUTH_TOKEN,
            "Token does not belong to the authenticated user",
        ));
    }
    let status: i64 = row.get("status");
    if status != 1 {
        return Err(FnsError::with_details(
            ERR_INVALID_USER_AUTH_TOKEN,
            "Token has been revoked or no longer exists",
        ));
    }
    let expired: i64 = row.get("expired");
    if expired != 0 {
        return Err(FnsError::new(ERR_TOKEN_EXPIRED));
    }

    let token_string: String = row.get("token_string");
    let scope: String = row.get("scope");
    let bound_client: String = row.get("client_type");
    let bound_ip: String = row.get("bound_ip");
    let bound_ua: String = row.get("user_agent");
    let issue_type: i64 = row.get("issue_type");
    let vaults: String = row.get("vaults");

    // 3. nonce 轮换校验
    if !token_string.is_empty() && claims.nonce != token_string {
        return Err(FnsError::with_details(
            ERR_INVALID_USER_AUTH_TOKEN,
            "Token has been rotated",
        ));
    }

    // 4. 登录令牌的 client 绑定
    if issue_type == 1 && !match_wildcard(&bound_client, &p.client) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            "Client mismatch",
        ));
    }

    // 5. UA 绑定
    if !bound_ua.is_empty() && !match_wildcard(&bound_ua, &p.user_agent) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_UA_RESTRICTED,
            "User-Agent mismatch",
        ));
    }

    // 6. IP 绑定（无信任代理配置时以 X-Forwarded-For 首段近似 ClientIP）
    if !bound_ip.is_empty() && !match_wildcard(&bound_ip, &p.ip) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_IP_RESTRICTED,
            "IP mismatch",
        ));
    }

    // 7. scope 校验
    if !verify_permissions(&scope, &p.protocol, &p.client, p.function.as_deref()) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            format!("Permission denied: {}", p.res_path),
        ));
    }

    Ok(AuthContext {
        uid: claims.uid,
        token_id: claims.token_id,
        scope,
        vaults,
        bound_client,
    })
}

fn client_ip(parts: &Parts) -> String {
    parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next().map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

fn extract_token(parts: &Parts) -> Option<String> {
    if let Some(v) = header_str(parts, "Authorization") {
        if let Some(rest) = v.strip_prefix("Bearer ") {
            return Some(rest.to_string());
        }
    }
    if let Some(v) = header_str(parts, "Token") {
        return Some(v);
    }
    if let Some(v) = header_str(parts, "token") {
        return Some(v);
    }
    query_param(parts.uri.query(), "token")
}

fn header_str(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

pub fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = it.next().unwrap_or("");
        let v = it.next().unwrap_or("");
        if k == key {
            return Some(percent_decode_plus(v));
        }
    }
    None
}

fn percent_decode_plus(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 由路径与方法推导 RBAC 功能点，对齐 Go 中间件第 105-125 行。
pub fn rbac_function(path: &str, method: &Method) -> Option<&'static str> {
    let is_read = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    let resource = if (path == "/api/vault" && is_read)
        || path.starts_with("/api/note")
        || path.starts_with("/api/folder")
    {
        Some("note")
    } else if path.starts_with("/api/file") || path.starts_with("/api/storage") {
        Some("file")
    } else if path.starts_with("/api/setting") || path.starts_with("/api/admin/config") {
        Some("config")
    } else {
        None
    };
    match (resource, is_read) {
        (Some("note"), true) => Some("note_r"),
        (Some("note"), false) => Some("note_w"),
        (Some("file"), true) => Some("file_r"),
        (Some("file"), false) => Some("file_w"),
        (Some("config"), true) => Some("config_r"),
        (Some("config"), false) => Some("config_w"),
        _ => None,
    }
}

/// 三维 RBAC 校验。空 scope 全放行。
pub fn verify_permissions(scope: &str, protocol: &str, client: &str, function: Option<&str>) -> bool {
    let scope = scope.trim();
    if scope.is_empty() {
        return true;
    }

    let mut sp = "";
    let mut sc = "";
    let mut sf = "";
    for part in scope.split(' ') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(v) = part.strip_prefix("p:") {
            sp = v;
        } else if let Some(v) = part.strip_prefix("c:") {
            sc = v;
        } else if let Some(v) = part.strip_prefix("f:") {
            sf = v;
        }
    }

    // p: 支持逗号列举
    let match_p = if sp.is_empty() || sp == "*" {
        true
    } else {
        sp.split(',')
            .any(|item| item.trim().eq_ignore_ascii_case(protocol))
    };

    let match_c = if sc.is_empty() || sc == "*" {
        true
    } else {
        match_wildcard(sc, client)
    };

    let match_f = match (function, sf.is_empty() || sf == "*") {
        (_, true) => true,
        (None, false) => true,
        (Some(f), false) => sf.split(',').map(|s| s.trim()).any(|item| {
            if item.eq_ignore_ascii_case(f) {
                return true;
            }
            // xxx_rw 覆盖 xxx_r / xxx_w
            if let Some(prefix) = item.strip_suffix("_rw") {
                if f.starts_with(prefix) && (f.ends_with("_r") || f.ends_with("_w")) {
                    return true;
                }
            }
            // xxx_w 隐含 xxx_r（向后兼容）
            if item.ends_with("_w") && f.ends_with("_r") {
                let a = &item[..item.len() - 2];
                let b = &f[..f.len() - 2];
                if a == b {
                    return true;
                }
            }
            false
        }),
    };

    match_p && match_c && match_f
}

/// 通配匹配：空或 `*` 全匹配；后缀 `*` 作前缀匹配。
pub fn match_wildcard(pattern: &str, value: &str) -> bool {
    let pattern = pattern.trim().to_lowercase();
    let value = value.trim().to_lowercase();
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

/// vault 白名单，对齐 Go `util.VerifyVaultAccess`：逗号分隔后逐项
/// `TrimSpace` 与目标做精确比较，不支持通配；allowed 为空全放行，
/// target 为空则拒绝。
pub fn verify_vault_access(allowed: &str, target: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    if target.is_empty() {
        return false;
    }
    allowed.split(',').map(|s| s.trim()).any(|item| item == target)
}

/// 端点侧 vault 白名单门禁：不在白名单返回 315。
pub fn enforce_vault_access(auth: &AuthUser, target: &str) -> Result<(), FnsError> {
    if verify_vault_access(&auth.vaults, target) {
        Ok(())
    } else {
        Err(FnsError::with_details(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            format!("Vault access restricted: {target}"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_function_mapping() {
        assert_eq!(rbac_function("/api/note", &Method::GET), Some("note_r"));
        assert_eq!(rbac_function("/api/note", &Method::POST), Some("note_w"));
        assert_eq!(rbac_function("/api/notes", &Method::GET), Some("note_r"));
        assert_eq!(rbac_function("/api/vault", &Method::GET), Some("note_r"));
        assert_eq!(rbac_function("/api/vault", &Method::POST), None);
        assert_eq!(rbac_function("/api/file/info", &Method::GET), Some("file_r"));
        assert_eq!(rbac_function("/api/setting", &Method::POST), Some("config_w"));
        assert_eq!(rbac_function("/api/health", &Method::GET), None);
    }

    #[test]
    fn scope_semantics() {
        // 空 scope 放行
        assert!(verify_permissions("", "rest", "obsidian", Some("note_w")));
        // 协议不匹配
        assert!(!verify_permissions("p:ws c:* f:*", "rest", "obsidian", Some("note_r")));
        // 逗号列举
        assert!(verify_permissions("p:rest,ws c:* f:*", "rest", "obsidian", Some("note_r")));
        // client 通配
        assert!(verify_permissions("p:rest c:obsidian* f:*", "rest", "ObsidianPlugin", Some("note_r")));
        assert!(!verify_permissions("p:rest c:webgui f:*", "rest", "ObsidianPlugin", Some("note_r")));
        // 只读令牌写被拒
        assert!(!verify_permissions("p:rest c:* f:note_r", "rest", "obsidian", Some("note_w")));
        // _w 隐含 _r
        assert!(verify_permissions("p:rest c:* f:note_w", "rest", "obsidian", Some("note_r")));
        // _rw 覆盖两向
        assert!(verify_permissions("p:rest c:* f:note_rw", "rest", "obsidian", Some("note_w")));
    }

    #[test]
    fn wildcard_and_vault() {
        assert!(match_wildcard("*", "anything"));
        assert!(match_wildcard("obsidian*", "ObsidianPlugin"));
        assert!(!match_wildcard("webgui", "ObsidianPlugin"));
        assert!(verify_vault_access("obsidian,work", "work"));
        assert!(!verify_vault_access("obsidian", "work"));
        // vault 维度精确比较（审查C P1-3）：通配不放行、空 allowed 全放行、空 target 拒绝。
        assert!(!verify_vault_access("obs*", "obsidian"));
        assert!(verify_vault_access("", "anything"));
        assert!(!verify_vault_access("obsidian", ""));
    }

    #[test]
    fn nonce_is_16_alnum_chars_and_not_repeating() {
        let a = random_nonce(16);
        let b = random_nonce(16);
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, b);
    }
}
