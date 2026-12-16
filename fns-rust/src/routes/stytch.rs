//! Stytch 第三方 OAuth 授权端点。
//!
//! 挂载点：Go `internal/routers/router_api.go:120-121`（**auth 组**，需有效 UserAuthToken）；
//! 无 RBAC function 限制（REST 侧 Go 不做 `checkPermission`，只有 MCP tools 做）。
//!
//! Go 权威实现（逐条对齐）：
//! - `internal/routers/api_router/handler_stytch_oauth.go:68-103` `AuthorizeStart`
//! - `internal/routers/api_router/handler_stytch_oauth.go:105-140` `AuthorizeSubmit`
//! - `internal/routers/api_router/handler_stytch_oauth.go:162-189` `buildStytchAuthorizeParams`
//! - `internal/oauth/stytch_client.go:119-205` 上游 client（路径 / Basic Auth / 错误语义）
//! - `internal/config/oauth.go:31-41` 配置字段，`:95-100` Normalize 默认值，`:140-161` Validate
//!
//! # 外网 / 凭据依赖（如实声明）
//!
//! 真实调用打到 `https://api.stytch.com`（Stytch 托管的身份认证服务），需要
//! **Stytch project-id + secret** 与**外网出口**。本实现：
//! - 完整实现「配置读取 + 权威 Go 的请求体构造 + 响应字段整形 + 上游错误映射」；
//! - 上游 base URL 即 Go 的 `oauth.stytch.domain`，因此测试可把它指向本地 mock
//!   HTTP 服务（`FNS_OAUTH_STYTCH_DOMAIN=http://127.0.0.1:<port>`）；
//! - **未对真实 Stytch 端点做过实测**（无凭据、无外网白名单），报告里明确标注。
//!
//! # 配置注入
//!
//! 本 crate 的 `Config` 结构没有 `oauth` 段（`src/config.rs:84-130`），且本 worker
//! 无权改 `config.rs`。按仓库既有惯例（`src/routes/share.rs:414-424` 的
//! `FNS_SHORT_LINK_*`），改为**纯环境变量注入**，与 Go 配置项一一对应：
//!
//! | 环境变量 | Go 配置项 | 默认值 |
//! |---|---|---|
//! | `FNS_OAUTH_STYTCH_ENABLED` | `oauth.stytch.enabled` | false（Go 零值） |
//! | `FNS_OAUTH_STYTCH_KIND` | `oauth.stytch.kind` | `consumer`（`config/oauth.go:95-97`） |
//! | `FNS_OAUTH_STYTCH_DOMAIN` | `oauth.stytch.domain` | 空（必填，`config/oauth.go:141-143`） |
//! | `FNS_OAUTH_STYTCH_PROJECT_ID` | `oauth.stytch.project-id` | 空（必填，`:144-146`） |
//! | `FNS_OAUTH_STYTCH_SECRET` | `oauth.stytch.secret` | 空（必填，`:147-149`） |
//! | `FNS_OAUTH_STYTCH_USER_ID` | `oauth.stytch.user-id` | 空 |
//! | `FNS_OAUTH_STYTCH_USER_ID_PREFIX` | `oauth.stytch.user-id-prefix` | `fns:`（`:98-100`） |
//! | `FNS_OAUTH_STYTCH_ORGANIZATION_ID` | `oauth.stytch.organization-id` | 空（b2b 必填） |
//! | `FNS_OAUTH_STYTCH_MEMBER_ID` | `oauth.stytch.member-id` | 空（b2b 必填） |
//! | `FNS_OAUTH_RESOURCE` | `oauth.resource` | 空（仅 submit 用作 `resources[0]`） |

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, State};
use axum::Json;
use serde_json::{json, Map, Value};

use crate::auth::AuthUser;
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;

/// Go `oauth.StytchKindConsumer` / `StytchKindB2B`（`stytch_client.go:14-17`）。
const KIND_CONSUMER: &str = "consumer";
const KIND_B2B: &str = "b2b";

/// Go `&http.Client{Timeout: 10 * time.Second}`（`stytch_client.go:102`）。
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Go `io.LimitReader(resp.Body, 1<<20)`（`stytch_client.go:194`）。
const UPSTREAM_BODY_LIMIT: usize = 1 << 20;

// ---------------------------------------------------------------------------
// 配置（对齐 internal/config/oauth.go:31-41 的 StytchOAuthConfig + OAuthConfig.Resource）
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct StytchConfig {
    pub enabled: bool,
    pub kind: String,
    pub domain: String,
    pub project_id: String,
    pub secret: String,
    pub user_id: String,
    pub user_id_prefix: String,
    pub organization_id: String,
    pub member_id: String,
    /// Go `OAuthConfig.Resource`（`config/oauth.go:45`）。
    pub resource: String,
}

fn env_str(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

fn env_bool(key: &str) -> bool {
    std::env::var(key)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn env_str_or(key: &str, default: &str) -> String {
    let v = env_str(key);
    if v.is_empty() {
        default.to_string()
    } else {
        v
    }
}

impl StytchConfig {
    /// Go `OAuthConfig.Normalize`（`config/oauth.go:78-101`）的 stytch 段默认值。
    pub fn from_env() -> Self {
        Self {
            enabled: env_bool("FNS_OAUTH_STYTCH_ENABLED"),
            kind: env_str_or("FNS_OAUTH_STYTCH_KIND", KIND_CONSUMER),
            domain: env_str("FNS_OAUTH_STYTCH_DOMAIN"),
            project_id: env_str("FNS_OAUTH_STYTCH_PROJECT_ID"),
            secret: env_str("FNS_OAUTH_STYTCH_SECRET"),
            user_id: env_str("FNS_OAUTH_STYTCH_USER_ID"),
            user_id_prefix: env_str_or("FNS_OAUTH_STYTCH_USER_ID_PREFIX", "fns:"),
            organization_id: env_str("FNS_OAUTH_STYTCH_ORGANIZATION_ID"),
            member_id: env_str("FNS_OAUTH_STYTCH_MEMBER_ID"),
            resource: env_str("FNS_OAUTH_RESOURCE"),
        }
    }

    fn is_b2b(&self) -> bool {
        self.kind == KIND_B2B
    }

    /// Go `stytch_client.go:157-162` `authorizeStartPath`。
    fn authorize_start_path(&self) -> &'static str {
        if self.is_b2b() {
            "/v1/b2b/idp/oauth/authorize/start"
        } else {
            "/v1/idp/oauth/authorize/start"
        }
    }

    /// Go `stytch_client.go:164-169` `authorizeSubmitPath`。
    fn authorize_submit_path(&self) -> &'static str {
        if self.is_b2b() {
            "/v1/b2b/idp/oauth/authorize"
        } else {
            "/v1/idp/oauth/authorize"
        }
    }
}

// ---------------------------------------------------------------------------
// 请求体（对齐 handler_stytch_oauth.go:27-41 的 DTO）
// ---------------------------------------------------------------------------

/// Go `StytchOAuthAuthorizeRequest`（`handler_stytch_oauth.go:27-36`）。
///
/// 只取 `binding:"required"` 的两个字段做校验（`client_id`、`redirect_uri`）；
/// 其余为空即 Go 零值。
#[derive(Clone, Debug, Default)]
pub struct AuthorizeRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: String,
    pub nonce: String,
    pub code_challenge: String,
    /// Go 侧接收但**从不透传**给上游（`stytchAuthorizeRequest` 无此字段）。保留仅为声明差异。
    pub code_challenge_method: String,
}

fn field_str(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

impl AuthorizeRequest {
    fn from_value(body: &Value) -> Self {
        Self {
            client_id: field_str(body, "client_id"),
            redirect_uri: field_str(body, "redirect_uri"),
            response_type: field_str(body, "response_type"),
            scope: field_str(body, "scope"),
            state: field_str(body, "state"),
            nonce: field_str(body, "nonce"),
            code_challenge: field_str(body, "code_challenge"),
            code_challenge_method: field_str(body, "code_challenge_method"),
        }
    }
}

/// Go `buildStytchAuthorizeParams`（`handler_stytch_oauth.go:162-189`）+
/// `StytchAuthorizeParams.toRequest`（`stytch_client.go:135-155`）的合并结果。
///
/// `include_consent` 对应 Go 的 `toRequest(includeConsent)`：
/// - start 传 `false` → body 里**不含** `state`/`nonce`/`code_challenge`/`resources`
///   /`consent_granted`（`stytch_client.go:145-153`，且这些 tag 都是 `omitempty`）；
/// - submit 传 `true` → 全部按 `omitempty` 语义合并。
pub fn build_upstream_body(
    cfg: &StytchConfig,
    req: &AuthorizeRequest,
    uid: i64,
    consent_granted: bool,
    include_consent: bool,
) -> Value {
    // `handler_stytch_oauth.go:163-166`：空 responseType 归一为 "code"。
    let response_type = if req.response_type.is_empty() {
        "code".to_string()
    } else {
        req.response_type.clone()
    };
    // `handler_stytch_oauth.go:172`：`strings.Fields(req.Scope)`。
    let scopes: Vec<String> = req.scope.split_whitespace().map(str::to_string).collect();

    // Go 用结构体字面量赋值（`stytch_client.go:135-144`）+ `json` tag 的 `omitempty`，
    // 所以只有非零值才出现在 JSON 里。`Scopes` **没有** omitempty：Go 的
    // `append([]string(nil), 空...)` 返回 nil slice，序列化成 `null`（不是 `[]`）。
    let mut body = Map::new();
    body.insert("client_id".into(), json!(req.client_id));
    body.insert("redirect_uri".into(), json!(req.redirect_uri));
    body.insert("response_type".into(), json!(response_type));
    body.insert(
        "scopes".into(),
        if scopes.is_empty() {
            Value::Null
        } else {
            json!(scopes)
        },
    );

    // `handler_stytch_oauth.go:180-187`：b2b 走 organization/member，否则 user_id。
    if cfg.is_b2b() {
        if !cfg.organization_id.is_empty() {
            body.insert("organization_id".into(), json!(cfg.organization_id));
        }
        if !cfg.member_id.is_empty() {
            body.insert("member_id".into(), json!(cfg.member_id));
        }
    } else if !cfg.user_id.is_empty() {
        body.insert("user_id".into(), json!(cfg.user_id));
    } else {
        body.insert(
            "user_id".into(),
            json!(format!("{}{}", cfg.user_id_prefix, uid)),
        );
    }

    if include_consent {
        // `consent_granted` 带 omitempty：false 时 Go 不发这个键。
        if consent_granted {
            body.insert("consent_granted".into(), json!(true));
        }
        if !req.state.is_empty() {
            body.insert("state".into(), json!(req.state));
        }
        if !req.nonce.is_empty() {
            body.insert("nonce".into(), json!(req.nonce));
        }
        if !req.code_challenge.is_empty() {
            body.insert("code_challenge".into(), json!(req.code_challenge));
        }
        // `stytch_client.go:150-152`：resources 由单值 Resource 撑成数组。
        if !cfg.resource.is_empty() {
            body.insert("resources".into(), json!([cfg.resource]));
        }
    }

    Value::Object(body)
}

// ---------------------------------------------------------------------------
// 上游调用（对齐 stytch_client.go:171-205 的 post）
// ---------------------------------------------------------------------------

/// Go `StytchClient.post`（`stytch_client.go:171-205`）：
/// 配置不全 → 直接报错；`POST {domain}{path}`，`Content-Type: application/json`，
/// `SetBasicAuth(projectID, secret)`；非 2xx → 报错（携带 status/body）；
/// 成功体 `json.Unmarshal` 进结构体。
async fn post_upstream(cfg: &StytchConfig, path: &str, body: &Value) -> Result<Value, String> {
    if cfg.domain.is_empty() || cfg.project_id.is_empty() || cfg.secret.is_empty() {
        return Err("stytch client config is incomplete".to_string());
    }
    let url = format!("{}{}", cfg.domain.trim_end_matches('/'), path);
    let client = reqwest::Client::builder()
        .timeout(UPSTREAM_TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .basic_auth(&cfg.project_id, Some(&cfg.secret))
        .body(serde_json::to_vec(body).map_err(|e| e.to_string())?)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let status = resp.status();
    let raw = resp.bytes().await.map_err(|e| e.to_string())?;
    // Go `io.LimitReader(body, 1<<20)`：超长截断（`stytch_client.go:194`）。
    let raw = &raw[..raw.len().min(UPSTREAM_BODY_LIMIT)];
    if !status.is_success() {
        return Err(format!(
            "stytch request failed: status={} body={}",
            status.as_u16(),
            String::from_utf8_lossy(raw).trim()
        ));
    }
    let value: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    // Go `json.Unmarshal` 进 struct：顶层非 object/null 会报错。
    if !(value.is_object() || value.is_null()) {
        return Err(format!("stytch response is not an object: {value}"));
    }
    Ok(value)
}

fn as_str(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn as_bool(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn as_i64(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or(0)
}

/// Go `StytchOAuthClient`（`stytch_client.go:67-73`）：5 个字段**都没有** omitempty，
/// 上游缺失时序列化成零值（空串），`client` 恒为对象。
fn shape_client(v: &Value) -> Value {
    let c = v.get("client").unwrap_or(&Value::Null);
    json!({
        "client_id": as_str(c, "client_id"),
        "client_name": as_str(c, "client_name"),
        "client_description": as_str(c, "client_description"),
        "client_type": as_str(c, "client_type"),
        "logo_url": as_str(c, "logo_url"),
    })
}

/// Go `[]StytchScopeResult`（`stytch_client.go:75-79`）：nil slice 序列化成 `null`，
/// 空数组序列化成 `[]`，元素 3 个字段都无 omitempty。
fn shape_scope_results(v: &Value) -> Value {
    match v.get("scope_results") {
        Some(Value::Array(items)) => Value::Array(
            items
                .iter()
                .map(|e| {
                    json!({
                        "scope": as_str(e, "scope"),
                        "description": as_str(e, "description"),
                        "is_grantable": as_bool(e, "is_grantable"),
                    })
                })
                .collect(),
        ),
        _ => Value::Null,
    }
}

/// Go `StytchAuthorizeStartResponse`（`stytch_client.go:51-58`）。
pub fn shape_start_response(v: &Value) -> Value {
    json!({
        "request_id": as_str(v, "request_id"),
        "user_id": as_str(v, "user_id"),
        "client": shape_client(v),
        "consent_required": as_bool(v, "consent_required"),
        "scope_results": shape_scope_results(v),
        "status_code": as_i64(v, "status_code"),
    })
}

/// Go `StytchAuthorizeSubmitResponse`（`stytch_client.go:60-65`）。
pub fn shape_submit_response(v: &Value) -> Value {
    json!({
        "request_id": as_str(v, "request_id"),
        "redirect_uri": as_str(v, "redirect_uri"),
        "authorization_code": as_str(v, "authorization_code"),
        "status_code": as_i64(v, "status_code"),
    })
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

/// 两个 handler 共用的前置校验，顺序严格对齐 Go：
/// 1. `BindAndValid`（`handler_stytch_oauth.go:70-75` / `:107-112`）→ 305；
/// 2. `currentUser`（`handler_stytch_oauth.go:142-152`）：uid 0 或用户不存在 → 307；
/// 3. `!cfg.Stytch.Enabled`（`:83-87` / `:120-124`）→ 305 `stytch oauth is disabled`。
///
/// 注：Go 的 `uid == 0` 分支在 Rust 由 `AuthUser` 提取器提前消化（无 token →
/// 307 `ERR_NOT_USER_AUTH_TOKEN`），所以这里只剩「用户行不存在」。
async fn precheck(
    state: &Arc<AppState>,
    uid: i64,
    req: &AuthorizeRequest,
    zh_fields: bool,
) -> Result<StytchConfig, FnsError> {
    // 1. Go `binding:"required"`；`validator.Field()` 返回的是 **Go 结构体字段名**，
    //    即 `ClientID` / `RedirectURI`（`pkg/app/form.go:93`），不是 json 名。
    let mut missing: Vec<&str> = Vec::new();
    if req.client_id.is_empty() {
        missing.push("ClientID");
    }
    if req.redirect_uri.is_empty() {
        missing.push("RedirectURI");
    }
    if !missing.is_empty() {
        return Err(validation_error(&missing, zh_fields));
    }

    // 2. Go `currentUser`：`UserService.GetInfo` 出错或为 nil → 307。
    let user_exists = sqlx::query_scalar::<_, i64>(
        "SELECT uid FROM user WHERE uid = ? AND is_deleted = 0 LIMIT 1",
    )
    .bind(uid)
    .fetch_optional(&state.db.main)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
    .is_some();
    if !user_exists {
        return Err(FnsError::res(ERR_NOT_USER_AUTH_TOKEN, None, None));
    }

    // 3. Go `handler_stytch_oauth.go:83-87`。
    let cfg = StytchConfig::from_env();
    if !cfg.enabled {
        // Go `code.ErrorInvalidParams.WithDetails("stytch oauth is disabled")`。
        return Err(FnsError::with_details(
            ERR_INVALID_PARAMS,
            "stytch oauth is disabled",
        ));
    }
    Ok(cfg)
}

/// `POST /api/oauth/stytch/authorize/start`（`router_api.go:120`）。
///
/// Go `handler_stytch_oauth.go:68-103`。
pub async fn authorize_start(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Json(body): Json<Value>,
) -> FnsResult<Json<Value>> {
    let req = AuthorizeRequest::from_value(&body);
    let cfg = precheck(&state, auth.uid, &req, zh_fields).await?;

    // Go `buildStytchAuthorizeParams(..., consentGranted=false)`（`:89`）。
    let upstream = build_upstream_body(&cfg, &req, auth.uid, false, false);
    let resp = post_upstream(&cfg, cfg.authorize_start_path(), &upstream)
        .await
        .map_err(|e| {
            // Go `:92-98`：详细错误只进日志，客户端只看到通用 details。
            tracing::error!(
                method = "stytch.authorize_start",
                client_id = %req.client_id,
                redirect_uri = %req.redirect_uri,
                error = %e,
                "StytchOAuthHandler.AuthorizeStart"
            );
            FnsError::with_details(ERR_INVALID_PARAMS, "stytch authorize start failed")
        })?;

    Ok(Json(res_body(
        SUCCESS,
        Some(shape_start_response(&resp)),
        None,
    )))
}

/// `POST /api/oauth/stytch/authorize/submit`（`router_api.go:121`）。
///
/// Go `handler_stytch_oauth.go:105-140`。
pub async fn authorize_submit(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Json(body): Json<Value>,
) -> FnsResult<Json<Value>> {
    let req = AuthorizeRequest::from_value(&body);
    let cfg = precheck(&state, auth.uid, &req, zh_fields).await?;

    // Go `:126`：`buildStytchAuthorizeParams(..., consentGranted=params.ConsentGranted)`。
    let consent_granted = body
        .get("consent_granted")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let upstream = build_upstream_body(&cfg, &req, auth.uid, consent_granted, true);
    let resp = post_upstream(&cfg, cfg.authorize_submit_path(), &upstream)
        .await
        .map_err(|e| {
            // Go `:129-136`。
            tracing::error!(
                method = "stytch.authorize_submit",
                client_id = %req.client_id,
                redirect_uri = %req.redirect_uri,
                error = %e,
                "StytchOAuthHandler.AuthorizeSubmit"
            );
            FnsError::with_details(ERR_INVALID_PARAMS, "stytch authorize submit failed")
        })?;

    Ok(Json(res_body(
        SUCCESS,
        Some(shape_submit_response(&resp)),
        None,
    )))
}
