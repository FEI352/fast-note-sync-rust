//! 令牌管理域（7 端点）：对齐 Go `internal/routers/api_router/handler_token.go` +
//! `internal/service/token_service.go` + `internal/dao/auth_token_repository.go`。
//!
//! ## Go 依据（逐条）
//!
//! | 端点 | Go 路由 | Go handler |
//! |---|---|---|
//! | `GET /api/tokens` | `router_api.go:243` | `handler_token.go:33-78` |
//! | `POST /api/token` | `router_api.go:245` | `handler_token.go:82-103` |
//! | `PUT /api/token/:id` | `router_api.go:246` | `handler_token.go:107-135` |
//! | `DELETE /api/token/:id` | `router_api.go:247` | `handler_token.go:139-160` |
//! | `GET /api/token/:id/logs` | `router_api.go:249` | `handler_token.go:189-224` |
//! | `POST /api/token/:id/rotate` | `router_api.go:248` | `handler_token.go:164-185` |
//! | `DELETE /api/tokens/clean-expired` | `router_api.go:244` | `handler_token.go:228-248` |
//!
//! 全部挂在 `webguiGroup`（`router_api.go:178-179` `Use(middleware.RequireWebGUI())`），
//! 因此调用方必须是 `issue_type=1` 且绑定 `webgui` 的登录令牌。
//!
//! ### nonce / token_string 机制（最容易错的地方）
//!
//! - Go `token_service.go:136-149`：`Create` **先写库**（此时 token_string 为空），
//!   再生成 `nonce = util.GetRandomString(16)`（`pkg/util/random.go:71-89`，
//!   62 位字母数字），用 **同一个 nonce** 签发 JWT（`token_service.go:138`
//!   `Generate(uid, "", "", token.ID, nonce)`），最后
//!   `UpdateTokenString(id, nonce)`（`token_service.go:144`）。
//! - Go `pkg/app/token.go:92-110`：JWT claims 含 `tokenId` 与 `nonce`；
//!   签名密钥 `secretKey + "_" + machineId`，HS256。Rust 复用
//!   [`crate::auth::sign_token_full`] 与 [`crate::auth::random_nonce`]，
//!   `cfg.jwt_key()` 已等价于 Go 的拼接键。
//! - Go `internal/middleware/user_auth_token.go:77-78`：
//!   `dbToken.TokenString != "" && user.Nonce != dbToken.TokenString` → 308
//!   `"Token has been rotated"`。Rust `auth.rs::authenticate` 已实现同样判定，
//!   本模块**不改**校验逻辑，只负责「写库与签发用同一个 nonce」。
//! - Go `token_service.go:311-360` **`Rotate` 语义**：生成**新 nonce** → 新 JWT
//!   → `UpdateTokenString`。**不是延长过期时间**。旧 JWT 的 nonce 与新库值不符
//!   → 308，客户端必须改用响应里的新 `token`。轮换**不改 scope/vaults/expired_at**，
//!   且**禁止 issue_type=1 的登录令牌**（`token_service.go:325-328`）。
//! - Go `token_service.go:513-519` + `dao/auth_token_repository.go:172-183`：
//!   `CleanExpired` 是**软注销**（`status=0`），不删行、不删 `auth_token_log`。
//!
//! ### 脱敏
//!
//! Go `TokenResponse`（`dto/token_dto.go:45-58`）根本没有 token/nonce 字段；
//! `domainToDTO`（`token_service.go:76-89`）也没有拷贝 `TokenString`。
//! 只有 `TokenCreateResponse`（`token_dto.go:62-65`）额外带 `token`（完整 JWT），
//! 且它只用于 Create/Rotate。故列表/日志响应完全不出现凭据字段。
//!
//! ### `auth_token_log`
//!
//! 与 `auth_token` 同在主库：Go `dao/auth_token_repository.go:15-24`
//! 两个模型都 `IsMainDB: true`；Rust `db.rs:34` MAIN_SCHEMA 亦建该表，
//! `effects.rs::record_access_log` 写 `state.db.main`。因此本模块读 `state.db.main`。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::body::Bytes;
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::Row;

use crate::auth::{random_nonce, sign_token_full, AuthUser};
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webgui::require_webgui;

/// Go `pkg/code/common.go:18` `ErrorInvalidAuthToken = 306`（service 层出口 → App 形状）。
const ERR_INVALID_AUTH_TOKEN: i32 = 306;

// Go `pkg/app/pagination.go:14-17`：默认 10、上限 100。
const DEFAULT_PAGE_SIZE: i64 = 10;
const MAX_PAGE_SIZE: i64 = 100;

// ---------------------------------------------------------------------------
// 通用工具
// ---------------------------------------------------------------------------

/// Go `timex.Time` 的 JSON 格式（`pkg/timex/time.go:10` `TimeFormat`）：
/// `"2006-01-02 15:04:05"`，零值 → `null`（`time.go:25-35`）。
fn fmt_time(v: Option<String>) -> Value {
    let Some(s) = v else { return Value::Null };
    if s.is_empty() || s.starts_with("0000-00-00") || s.starts_with("0001-01-01") {
        return Value::Null;
    }
    let parsed = chrono::DateTime::parse_from_rfc3339(&s)
        .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        .ok()
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S%.f")
                .ok()
                .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        })
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(&s, "%Y-%m-%d %H:%M:%S")
                .ok()
                .map(|d| d.format("%Y-%m-%d %H:%M:%S").to_string())
        });
    match parsed {
        Some(p) => Value::String(p),
        None => Value::Null,
    }
}

/// 解析 DB 中的时间字符串用于 `expired_at < now` 比较（兼容 naive 与带 offset 两种写法）。
fn parse_db_time(s: &str) -> Option<chrono::NaiveDateTime> {
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.naive_local())
        .or_else(|| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f").ok())
        .or_else(|| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").ok())
}

/// Go GORM 写 `time.Time` 列（`timex.Time.Value()`，`pkg/timex/time.go:42-50`）：
/// `time.Now().Format("2006-01-02 15:04:05")` → naive 字符串。
fn now_naive() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

fn naive_after_days(days: i64) -> String {
    (chrono::Local::now() + chrono::Duration::days(days))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

/// 请求体：兼容 JSON 与 form-urlencoded，query 作为缺失字段的回退。
/// 对齐 `note_write.rs` 的通用做法；Go `ShouldBind` 依 Content-Type 绑定，
/// 本端点的主要调用面（WebGUI）使用 JSON。
struct Req<'a> {
    body: Map<String, Value>,
    _query: &'a HashMap<String, String>,
}

impl<'a> Req<'a> {
    fn parse(query: &'a HashMap<String, String>, bytes: &[u8]) -> Self {
        let body = if bytes.is_empty() {
            Map::new()
        } else if let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(bytes) {
            m
        } else {
            // application/x-www-form-urlencoded（Go `ShouldBind` 亦支持）
            let mut m = Map::new();
            for pair in String::from_utf8_lossy(bytes).split('&') {
                let mut it = pair.splitn(2, '=');
                let k = it.next().unwrap_or("");
                let v = it.next().unwrap_or("");
                if !k.is_empty() {
                    m.insert(k.to_string(), Value::String(percent_decode(v)));
                }
            }
            m
        };
        Self { body, _query: query }
    }

    /// Go `BindAndValid` 对 POST/PUT 的 `ShouldBind` 只从请求体绑定 DTO 字段；
    /// `?client=webgui` 是 WebGUI 门禁的查询参数，**不能**混进三维 scope 的
    /// `client` 维度（Go 的 DTO `client` 来自 body）。
    fn val(&self, key: &str) -> Option<Value> {
        self.body.get(key).cloned()
    }

    fn string(&self, key: &str) -> String {
        match self.val(key) {
            Some(Value::String(s)) => s,
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        }
    }

    fn int(&self, key: &str) -> Option<i64> {
        match self.val(key) {
            Some(Value::Number(n)) => n.as_i64(),
            Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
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

/// Go `token_service.go:92-115`（Create）/ `254-276`（Update）的 scope 格式化。
fn format_scope_3d(protocol: &str, client: &str, function: &str) -> String {
    let p = if protocol.is_empty() { "*" } else { protocol };
    let c = if client.is_empty() { "*" } else { client };
    let f = if function.is_empty() { "*" } else { function };
    format!("p:{p} c:{c} f:{f}")
}

/// Go `pkg/app/permission.go:131-133` `Is3DRBACScope`。
fn is_3d_scope(scope: &str) -> bool {
    scope.contains("p:") || scope.contains("c:") || scope.contains("f:")
}

/// service 层错误 → `AppError` 形状（`apperrors.ErrorResponse`，`pkg/errors/errors.go:105-133`）。
fn app_err(code: i32, trace_id: &str, details: Vec<String>) -> FnsError {
    FnsError::app_with_details(code, trace_id, details)
}

fn db_err(e: impl std::fmt::Display, trace_id: &str) -> FnsError {
    app_err(ERR_DB_QUERY, trace_id, vec![e.to_string()])
}

fn readonly_err() -> FnsError {
    FnsError::with_details(
        ERR_SERVER_INTERNAL,
        "read-only mode: write is disabled",
    )
}

/// `strconv.ParseInt(idStr, 10, 64)` 失败 → 305 `"invalid id"`
/// （`handler_token.go:111-115/143-147/168-172/193-197`）。
fn parse_id(id: &str) -> FnsResult<i64> {
    id.parse::<i64>()
        .map_err(|_| FnsError::with_details(ERR_INVALID_PARAMS, "invalid id"))
}

/// 从 `TokenResponse` 的公共列构造响应（**不含任何凭据字段**，见模块头「脱敏」）。
/// Go `dto/token_dto.go:45-58` 的 12 个键一个不少、一个不多。
fn token_response(row: &sqlx::sqlite::SqliteRow) -> Value {
    let get = |k: &str| -> String { row.try_get::<String, _>(k).unwrap_or_default() };
    json!({
        "id": row.try_get::<i64, _>("id").unwrap_or(0),
        "scope": get("scope"),
        "clientType": get("client_type"),
        "boundIp": get("bound_ip"),
        "userAgent": get("user_agent"),
        "vaults": get("vaults"),
        "issueType": row.try_get::<i64, _>("issue_type").unwrap_or(1),
        "lastUsedAt": fmt_time(row.try_get::<Option<String>, _>("last_used_at").ok().flatten()),
        "expiredAt": fmt_time(row.try_get::<Option<String>, _>("expired_at").ok().flatten()),
        "createdAt": fmt_time(row.try_get::<Option<String>, _>("created_at").ok().flatten()),
        // Go 由 WSS.GetActiveTokenClients + GetRecentClients 交叉引用填充；
        // Rust 的 WsBroadcast 不保存 token_id/client_name 元数据（禁止改 ws*.rs），
        // 故 isWsOnline 恒 false；activeClients 由下方 recent_clients 补入。
        "isWsOnline": false,
        "activeClients": [],
    })
}

/// Go `handler_token.go:47` `GetRecentClients(ctx, uid, time.Hour)` +
/// `dao/auth_token_repository.go:261-280`：`uid=? AND created_at>=now-1h AND client_name!=''`
/// 按 token_id 聚合去重客户端名。
async fn recent_clients(state: &AppState, uid: i64) -> HashMap<i64, Vec<String>> {
    let since = (chrono::Local::now() - chrono::Duration::hours(1))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    let rows = sqlx::query(
        "SELECT token_id, client_name FROM auth_token_log
         WHERE uid = ? AND client_name != '' AND datetime(created_at) >= datetime(?)
         GROUP BY token_id, client_name ORDER BY token_id, client_name",
    )
    .bind(uid)
    .bind(since)
    .fetch_all(&state.db.main)
    .await;
    let mut out: HashMap<i64, Vec<String>> = HashMap::new();
    if let Ok(rows) = rows {
        for r in rows {
            let tid: i64 = r.try_get("token_id").unwrap_or(0);
            let name: String = r.try_get("client_name").unwrap_or_default();
            if !name.is_empty() {
                out.entry(tid).or_default().push(name);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 1. GET /api/tokens —— handler_token.go:33-78
// ---------------------------------------------------------------------------

pub async fn list(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;

    // Go `dao/auth_token_repository.go:117-129` `ListByUID`：只列 status=1。
    let rows = sqlx::query(
        "SELECT id, scope, client_type, bound_ip, user_agent, vaults, issue_type,
                last_used_at, expired_at, created_at
         FROM auth_token WHERE uid = ? AND status = 1 ORDER BY id ASC",
    )
    .bind(auth.uid)
    .fetch_all(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?;

    let clients = recent_clients(&state, auth.uid).await;
    let tokens: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut v = token_response(r);
            let id = v["id"].as_i64().unwrap_or(0);
            if let Some(names) = clients.get(&id) {
                v["activeClients"] = json!(names);
            }
            v
        })
        .collect();
    // Go `handler_token.go:77` `WithData(tokens)`；nil slice 序列化为 null。
    if tokens.is_empty() {
        Ok(Json(res_body(SUCCESS, Some(Value::Null), None)))
    } else {
        Ok(Json(res_body(SUCCESS, Some(json!(tokens)), None)))
    }
}

// ---------------------------------------------------------------------------
// 2. POST /api/token —— handler_token.go:82-103 / token_service.go:91-155
// ---------------------------------------------------------------------------

pub async fn create(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(readonly_err());
    }

    let req = Req::parse(&q, &body);
    // Go `dto/token_dto.go:11` `clientType binding:"required"`。
    let client_type = req.string("clientType");
    if client_type.is_empty() {
        return Err(validation_error(&["clientType"], zh_fields));
    }
    // Go `dto/token_dto.go:16` `expiredDays binding:"min=1"`。
    let expired_days = req.int("expiredDays").unwrap_or(0);
    if expired_days < 1 {
        return Err(validation_error(&["expiredDays"], zh_fields));
    }

    let scope = req.string("scope");
    let protocol = req.string("protocol");
    let client = req.string("client");
    let function = req.string("function");
    // Go `token_service.go:92-115` 三维修正优先，否则 legacy `p:<scope> c:<clientType> f:*`。
    let formatted_scope = if !protocol.is_empty() || !client.is_empty() || !function.is_empty() {
        format_scope_3d(&protocol, &client, &function)
    } else {
        let mut s = format!("p:{scope}");
        s.push_str(&format!(" c:{client_type}"));
        s.push_str(" f:*");
        s
    };

    let bound_ip = req.string("boundIp");
    let user_agent = req.string("userAgent");
    let vaults = req.string("vaults");
    let now = now_naive();
    let expired_at = naive_after_days(expired_days);

    // Go `token_service.go:131`：先写库（token_string 暂为空）。
    let res = sqlx::query(
        "INSERT INTO auth_token (uid, token_string, scope, client_type, bound_ip, user_agent,
         vaults, status, issue_type, expired_at, created_at, updated_at)
         VALUES (?, '', ?, ?, ?, ?, ?, 1, 2, ?, ?, ?)",
    )
    .bind(auth.uid)
    .bind(&formatted_scope)
    .bind(&client_type)
    .bind(&bound_ip)
    .bind(&user_agent)
    .bind(&vaults)
    .bind(&expired_at)
    .bind(&now)
    .bind(&now)
    .execute(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?;
    let id = res.last_insert_rowid();

    // Go `token_service.go:136-149`：创建时生成 16 位 nonce，JWT 与 DB 用同一个值。
    let nonce = random_nonce(16);
    let jwt = sign_token_full(
        &*state.cfg(),
        auth.uid,
        "",
        id,
        &nonce,
        state.cfg().jwt_expiry_secs as i64,
    );
    sqlx::query("UPDATE auth_token SET token_string = ?, updated_at = ? WHERE id = ?")
        .bind(&nonce)
        .bind(&now)
        .bind(id)
        .execute(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?;

    let row = sqlx::query(
        "SELECT id, scope, client_type, bound_ip, user_agent, vaults, issue_type,
                last_used_at, expired_at, created_at
         FROM auth_token WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?;

    let mut data = token_response(&row);
    // Go `dto/token_dto.go:62-65`：`token` 是完整 JWT，仅 Create/Rotate 返回。
    data["token"] = Value::String(jwt);
    // Go `handler_token.go:102` 用 `code.Success`（1），不是 `SuccessCreate`。
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// 3. PUT /api/token/:id —— handler_token.go:107-135 / token_service.go:222-288
// ---------------------------------------------------------------------------

pub async fn update(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    axum::extract::Path(id_str): axum::extract::Path<String>,
    Query(q): Query<HashMap<String, String>>,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    let id = parse_id(&id_str)?;
    let req = Req::parse(&q, &body);

    // Go `token_service.go:224-230`：GetByID 失败 → ErrorDBQuery(301)。
    let row = sqlx::query(
        "SELECT id, uid, token_string, scope, client_type, bound_ip, user_agent, vaults,
                status, issue_type, expired_at, created_at
         FROM auth_token WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?
    .ok_or_else(|| app_err(ERR_DB_QUERY, &trace_id, vec!["record not found".into()]))?;

    let owner: i64 = row.try_get("uid").unwrap_or(0);
    if owner != auth.uid {
        return Err(app_err(
            ERR_INVALID_AUTH_TOKEN,
            &trace_id,
            vec!["Token does not belong to the authenticated user".into()],
        ));
    }
    let issue_type: i64 = row.try_get("issue_type").unwrap_or(0);
    let old_client: String = row.try_get("client_type").unwrap_or_default();
    let old_ip: String = row.try_get("bound_ip").unwrap_or_default();
    let old_ua: String = row.try_get("user_agent").unwrap_or_default();
    let scope_param = req.string("scope");
    let protocol = req.string("protocol");
    let client = req.string("client");
    let function = req.string("function");

    if issue_type != 2 {
        // Go `token_service.go:232-239`：登录令牌只能改 scope。
        if scope_param.is_empty() {
            return Err(app_err(
                ERR_INVALID_AUTH_TOKEN,
                &trace_id,
                vec!["Only manual tokens can be fully edited".into()],
            ));
        }
        // Go 这里直接 `UpdateScope(ctx, id, params.Scope)`，不做格式化。
        sqlx::query("UPDATE auth_token SET scope = ?, updated_at = ? WHERE id = ?")
            .bind(&scope_param)
            .bind(now_naive())
            .bind(id)
            .execute(&state.db.main)
            .await
            .map_err(|e| db_err(e, &trace_id))?;
        return Ok(Json(res_body(SUCCESS, None, None)));
    }

    let client_type = {
        let v = req.string("clientType");
        if v.is_empty() { old_client } else { v }
    };
    let bound_ip = {
        let v = req.string("boundIp");
        if v.is_empty() { old_ip } else { v }
    };
    let user_agent = {
        let v = req.string("userAgent");
        if v.is_empty() { old_ua } else { v }
    };
    // Go `token_service.go:251-252`：vaults 与 expired_at 总是覆盖。
    let vaults = req.string("vaults");
    let expired_days = req.int("expiredDays").unwrap_or(0);
    let expired_at = naive_after_days(expired_days);

    let scope = if !protocol.is_empty() || !client.is_empty() || !function.is_empty() {
        format_scope_3d(&protocol, &client, &function)
    } else if !scope_param.is_empty() {
        if is_3d_scope(&scope_param) {
            scope_param
        } else {
            format!("p:{scope_param} c:{client_type} f:*")
        }
    } else {
        row.try_get::<String, _>("scope").unwrap_or_default()
    };

    sqlx::query(
        "UPDATE auth_token SET scope = ?, client_type = ?, bound_ip = ?, user_agent = ?,
         vaults = ?, expired_at = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&scope)
    .bind(&client_type)
    .bind(&bound_ip)
    .bind(&user_agent)
    .bind(&vaults)
    .bind(&expired_at)
    .bind(now_naive())
    .bind(id)
    .execute(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?;

    // Go `token_service.go:283-286` 触发 SyncHandler(..., kick=false)；
    // Rust 的 AppState 没有该 hook（跨模块同步属他人领域），此处不触发。
    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// 3b. DELETE /api/token/:id —— handler_token.go:139-160 / token_service.go:290-308
// ---------------------------------------------------------------------------

/// 注销（吊销）令牌。
///
/// Go 依据：
/// - `router_api.go:247` `webguiGroup.DELETE("/token/:id", tokenHandler.Revoke)`；
/// - `handler_token.go:139-160`：`id` 解析失败 → `ErrorInvalidParams(305)` + `"invalid id"`；
///   成功 → `code.Success`（无 data）；service 层错误走 `apperrors.ErrorResponse`（App 形状）；
/// - `token_service.go:290-308`：`GetByID` 失败 → `ErrorDBQuery(301)`；
///   `token.UID != uid` → `ErrorInvalidAuthToken(306)`；否则 `tokenRepo.Revoke`；
/// - `dao/auth_token_repository.go:154-161`：`Revoke` 是**软注销** ——
///   `status=0` + `updated_at=now`，**不删行**、不删 `auth_token_log`；
/// - `token_service.go:304-307`：成功后 `SyncHandler(uid, tokenID, "", kick=true)` →
///   `app.go:257-265` → `wss.KickToken`（`websocket.go:1452-1466`）关闭该令牌的所有连接。
///
/// 与 `Update` 一致：Rust `AppState` 没有 `SyncHandler` 钩子（`WsBroadcast` 只按 uid
/// 登记连接、不记录 `token_id`），故「踢连接」这一步在这里**不实现**，属已知能力缺口
/// （与 `PUT /api/token/:id` 的情况相同，见 `update` 末尾注释）。
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    axum::extract::Path(id_str): axum::extract::Path<String>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    let id = parse_id(&id_str)?;

    // Go `token_service.go:291-294`：GetByID 失败 → ErrorDBQuery(301)。
    let row = sqlx::query("SELECT uid FROM auth_token WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?
        .ok_or_else(|| app_err(ERR_DB_QUERY, &trace_id, vec!["record not found".into()]))?;

    // Go `token_service.go:295-297`：非本人令牌 → ErrorInvalidAuthToken(306)。
    let owner: i64 = row.try_get("uid").unwrap_or(0);
    if owner != auth.uid {
        return Err(app_err(
            ERR_INVALID_AUTH_TOKEN,
            &trace_id,
            vec!["Token does not belong to the authenticated user".into()],
        ));
    }

    // Go `dao/auth_token_repository.go:154-161`：软注销（status=0），不删行。
    sqlx::query("UPDATE auth_token SET status = 0, updated_at = ? WHERE id = ?")
        .bind(now_naive())
        .bind(id)
        .execute(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?;

    Ok(Json(res_body(SUCCESS, None, None)))
}

// ---------------------------------------------------------------------------
// 4. GET /api/token/:id/logs —— handler_token.go:189-224 / token_service.go:450-480
// ---------------------------------------------------------------------------

pub async fn list_logs(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    axum::extract::Path(id_str): axum::extract::Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let id = parse_id(&id_str)?;

    // Go `handler_token.go:206-211` + `pkg/app/pagination.go:19-38`。
    let page = q.get("page").and_then(|v| v.trim().parse::<i64>().ok()).filter(|p| *p > 0).unwrap_or(1);
    let page_size = match q.get("pageSize").and_then(|v| v.trim().parse::<i64>().ok()) {
        Some(s) if s <= 0 => DEFAULT_PAGE_SIZE,
        Some(s) if s > MAX_PAGE_SIZE => MAX_PAGE_SIZE,
        Some(s) => s,
        None => DEFAULT_PAGE_SIZE,
    };

    // Go `token_service.go:451-458`：先校验归属。
    let owner_row = sqlx::query("SELECT uid FROM auth_token WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?
        .ok_or_else(|| app_err(ERR_DB_QUERY, &trace_id, vec!["record not found".into()]))?;
    let owner: i64 = owner_row.get("uid");
    if owner != auth.uid {
        return Err(app_err(
            ERR_INVALID_AUTH_TOKEN,
            &trace_id,
            vec!["Token does not belong to the authenticated user".into()],
        ));
    }

    // Go `dao/auth_token_repository.go:239-259`：Count + ORDER BY created_at DESC + LIMIT/OFFSET。
    let count_row = sqlx::query("SELECT COUNT(*) AS n FROM auth_token_log WHERE token_id = ?")
        .bind(id)
        .fetch_one(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?;
    let total: i64 = count_row.get("n");

    let offset = (page - 1) * page_size;
    let rows = sqlx::query(
        "SELECT id, protocol, client, client_name, client_version, ip, ua, status_code, created_at
         FROM auth_token_log WHERE token_id = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
    )
    .bind(id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?;

    // Go `dto/token_dto.go:69-79` TokenLogResponse 的 9 个键。
    let logs: Vec<Value> = rows
        .iter()
        .map(|r| {
            let s = |k: &str| -> String { r.try_get::<String, _>(k).unwrap_or_default() };
            json!({
                "id": r.try_get::<i64, _>("id").unwrap_or(0),
                "protocol": s("protocol"),
                "client": s("client"),
                "clientName": s("client_name"),
                "clientVersion": s("client_version"),
                "ip": s("ip"),
                "ua": s("ua"),
                "statusCode": r.try_get::<i64, _>("status_code").unwrap_or(0),
                "createdAt": fmt_time(r.try_get::<Option<String>, _>("created_at").ok().flatten()),
            })
        })
        .collect();

    // Go `handler_token.go:223` `ToResponseList` → `{list, pager}`。
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "list": if logs.is_empty() { Value::Null } else { json!(logs) },
            "pager": { "page": page, "pageSize": page_size, "totalRows": total },
        })),
        None,
    )))
}

// ---------------------------------------------------------------------------
// 5. POST /api/token/:id/rotate —— handler_token.go:164-185 / token_service.go:311-360
// ---------------------------------------------------------------------------

pub async fn rotate(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    axum::extract::Path(id_str): axum::extract::Path<String>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(readonly_err());
    }
    let id = parse_id(&id_str)?;

    let row = sqlx::query(
        "SELECT id, uid, scope, client_type, bound_ip, user_agent, vaults, issue_type,
                status, last_used_at, expired_at, created_at
         FROM auth_token WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db.main)
    .await
    .map_err(|e| db_err(e, &trace_id))?
    .ok_or_else(|| app_err(ERR_DB_QUERY, &trace_id, vec!["record not found".into()]))?;

    let owner: i64 = row.try_get("uid").unwrap_or(0);
    if owner != auth.uid {
        return Err(app_err(
            ERR_INVALID_AUTH_TOKEN,
            &trace_id,
            vec!["Token does not belong to the authenticated user".into()],
        ));
    }
    let status: i64 = row.try_get("status").unwrap_or(0);
    if status != 1 {
        return Err(app_err(
            ERR_INVALID_AUTH_TOKEN,
            &trace_id,
            vec!["Token is not active".into()],
        ));
    }
    let issue_type: i64 = row.try_get("issue_type").unwrap_or(0);
    if issue_type == 1 {
        return Err(app_err(
            ERR_INVALID_AUTH_TOKEN,
            &trace_id,
            vec!["Rotation is not allowed for login tokens".into()],
        ));
    }
    // Go `token_service.go:330-333`：now > expired_at → 310。
    let expired = row
        .try_get::<Option<String>, _>("expired_at")
        .ok()
        .flatten()
        .and_then(|s| parse_db_time(&s));
    if let Some(t) = expired {
        if chrono::Local::now().naive_local() > t {
            return Err(app_err(ERR_TOKEN_EXPIRED, &trace_id, vec![]));
        }
    }

    // Go `token_service.go:335-346`：**生成新 nonce → 新 JWT → 写库**。
    // 旧 JWT 因 nonce 与新库值不符而回 308（见 auth.rs::authenticate 第 3 步）。
    // 注意：不改 scope / vaults / expired_at —— 轮换不是「延长过期时间」。
    let nonce = random_nonce(16);
    let jwt = sign_token_full(
        &*state.cfg(),
        auth.uid,
        "",
        id,
        &nonce,
        state.cfg().jwt_expiry_secs as i64,
    );
    let now = now_naive();
    sqlx::query("UPDATE auth_token SET token_string = ?, updated_at = ? WHERE id = ?")
        .bind(&nonce)
        .bind(&now)
        .bind(id)
        .execute(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?;

    let mut data = token_response(&row);
    data["token"] = Value::String(jwt);
    // Go `token_service.go:354-357` SyncHandler(..., kick=true) 不触发（同 update 说明）。
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

// ---------------------------------------------------------------------------
// 6. DELETE /api/tokens/clean-expired —— handler_token.go:228-248 /
//    token_service.go:513-519 / dao/auth_token_repository.go:172-183
// ---------------------------------------------------------------------------

pub async fn clean_expired(
    State(state): State<Arc<AppState>>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    if state.cfg().readonly {
        return Err(readonly_err());
    }

    // Go `handler_token.go:233-238`：query issueType 默认 "1"，Atoi 失败 → 305。
    let issue_type = match q.get("issueType") {
        None => 1,
        Some(s) => s.parse::<i64>().map_err(|_| {
            FnsError::with_details(ERR_INVALID_PARAMS, "invalid issueType")
        })?,
    };

    // Go `dao/auth_token_repository.go:174`：uid=? AND status=1 AND expired_at < now，
    // issueType>0 时再叠 issue_type=?；更新为 status=0（**软注销**，不删行、不删日志）。
    let sql = if issue_type > 0 {
        "SELECT id, expired_at FROM auth_token WHERE uid = ? AND status = 1 AND issue_type = ?"
    } else {
        "SELECT id, expired_at FROM auth_token WHERE uid = ? AND status = 1"
    };
    let query = if issue_type > 0 {
        sqlx::query(sql).bind(auth.uid).bind(issue_type)
    } else {
        sqlx::query(sql).bind(auth.uid)
    };
    let rows = query
        .fetch_all(&state.db.main)
        .await
        .map_err(|e| db_err(e, &trace_id))?;

    let now = chrono::Local::now().naive_local();
    let updated_at = now_naive();
    let mut ids = Vec::new();
    for r in rows {
        let id: i64 = r.get("id");
        // Go 把 NULL 扫进非指针 time.Time → 零值 → `time.Now().After(zero)` 恒 true，
        // 因此 NULL 视为「已过期」（与 auth.rs 对 NULL 的处理一致）。
        let expired = match r.try_get::<Option<String>, _>("expired_at").ok().flatten() {
            None => true,
            Some(s) => parse_db_time(&s).map(|t| now > t).unwrap_or(true),
        };
        if expired {
            ids.push(id);
        }
    }
    for id in ids {
        sqlx::query("UPDATE auth_token SET status = 0, updated_at = ? WHERE id = ?")
            .bind(&updated_at)
            .bind(id)
            .execute(&state.db.main)
            .await
            .map_err(|e| db_err(e, &trace_id))?;
    }

    // Go `handler_token.go:247` `code.Success`（1），无 data。
    Ok(Json(res_body(SUCCESS, None, None)))
}
