//! Stytch OAuth 两端点集成测试：`POST /api/oauth/stytch/authorize/{start,submit}`。
//!
//! **不访问外网、不需要真实 Stytch 凭据**：上游 Stytch 由本文件内的
//! **本地 mock HTTP 服务**替代，通过 `FNS_OAUTH_STYTCH_DOMAIN=http://127.0.0.1:<port>`
//! 注入（该变量即 Go 的 `oauth.stytch.domain`，`internal/config/oauth.go:34`）。
//!
//! Go 权威：`internal/routers/api_router/handler_stytch_oauth.go:68-140`、
//! `internal/oauth/stytch_client.go:119-205`。
//!
//! 覆盖：
//! - start/submit 成功：上游路径、Basic Auth、请求体字段全量断言（含 `omitempty` 语义）；
//! - consumer `user_id` = `user-id-prefix + uid`（`handler_stytch_oauth.go:186`）；
//! - b2b：走 `/v1/b2b/...` 路径且只带 `organization_id`/`member_id`；
//! - 上游响应整形：缺字段回落零值、`scope_results` 缺失 → `null`（Go nil slice）；
//! - 错误码：305（参数 / 未启用 / 上游失败）、307（无 token / 用户不存在）。

use std::sync::{Arc, Mutex};

use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::Router;
use axum::Json;
use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::{json, Value};
use tokio::net::TcpListener;

const UID: i64 = 1;
/// 该 uid **没有** `user` 行，用来验证 Go `currentUser` 的 307 分支。
const UID_NO_USER: i64 = 999;
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
const FUTURE: &str = "2099-01-01 00:00:00";

const START_PATH: &str = "/api/oauth/stytch/authorize/start";
const SUBMIT_PATH: &str = "/api/oauth/stytch/authorize/submit";

/// `std::env` 是进程级全局状态，而本文件所有用例共享同一进程 → 用全局锁串行化。
/// （`cargo test` 每个 `tests/*.rs` 是独立进程，故不会与其它测试文件互相干扰。）
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock_env() -> std::sync::MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const ENV_KEYS: [&str; 10] = [
    "FNS_OAUTH_STYTCH_ENABLED",
    "FNS_OAUTH_STYTCH_KIND",
    "FNS_OAUTH_STYTCH_DOMAIN",
    "FNS_OAUTH_STYTCH_PROJECT_ID",
    "FNS_OAUTH_STYTCH_SECRET",
    "FNS_OAUTH_STYTCH_USER_ID",
    "FNS_OAUTH_STYTCH_USER_ID_PREFIX",
    "FNS_OAUTH_STYTCH_ORGANIZATION_ID",
    "FNS_OAUTH_STYTCH_MEMBER_ID",
    "FNS_OAUTH_RESOURCE",
];

/// 全量重置 stytch 环境项后再按需注入，避免用例之间串味。
fn set_env(domain: &str, extra: &[(&str, &str)], enabled: bool) {
    for k in ENV_KEYS {
        std::env::remove_var(k);
    }
    if enabled {
        std::env::set_var("FNS_OAUTH_STYTCH_ENABLED", "1");
    }
    std::env::set_var("FNS_OAUTH_STYTCH_DOMAIN", domain);
    std::env::set_var("FNS_OAUTH_STYTCH_PROJECT_ID", "project-test");
    std::env::set_var("FNS_OAUTH_STYTCH_SECRET", "secret-test");
    std::env::set_var("FNS_OAUTH_RESOURCE", "https://fns.example/api");
    for (k, v) in extra {
        std::env::set_var(k, v);
    }
}

// ---------------------------------------------------------------------------
// mock Stytch 上游
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Hit {
    method: String,
    path: String,
    authorization: String,
    content_type: String,
    body: Value,
}

#[derive(Clone)]
struct MockState {
    hits: Arc<Mutex<Vec<Hit>>>,
    reply: Arc<Mutex<(u16, Value)>>,
}

async fn mock_stytch(State(st): State<MockState>, req: Request) -> Response {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let authorization = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = to_bytes(req.into_body(), 1 << 20).await.unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    st.hits
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Hit {
            method,
            path,
            authorization,
            content_type,
            body,
        });
    let (code, payload) = st
        .reply
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    (
        StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(payload),
    )
        .into_response()
}

impl MockState {
    fn take_hits(&self) -> Vec<Hit> {
        std::mem::take(&mut *self.hits.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn set_reply(&self, code: u16, payload: Value) {
        *self.reply.lock().unwrap_or_else(|e| e.into_inner()) = (code, payload);
    }
}

/// 起一个只接受「任意路径任意方法」的 mock，返回 (base_url, 句柄)。
async fn spawn_mock() -> (String, MockState) {
    let st = MockState {
        hits: Arc::new(Mutex::new(Vec::new())),
        reply: Arc::new(Mutex::new((200u16, Value::Null))),
    };
    let app = Router::new().fallback(mock_stytch).with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("mock addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), st)
}

// ---------------------------------------------------------------------------
// 被测应用
// ---------------------------------------------------------------------------

struct Harness {
    base: String,
    cfg: Arc<Config>,
    _state: Arc<AppState>,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed(&db).await;
        let state = Arc::new(AppState::new(cfg.clone(), db));
        let app = routes::router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
        let addr = listener.local_addr().expect("app addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base: format!("http://{addr}"),
            cfg,
            _state: state,
            _tmp: tmp,
        }
    }

    fn token(&self, uid: i64, token_id: i64) -> String {
        sign_token(&self.cfg, uid, token_id, NONCE, 3600)
    }

    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Value {
        let mut req = reqwest::Client::new().post(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        req.json(&body)
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json")
    }
}

/// 令牌 1 → uid 1（有 `user` 行）；令牌 9 → uid 999（无 `user` 行）。
async fn seed(db: &Db) {
    for (id, uid) in [(1i64, UID), (9i64, UID_NO_USER)] {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, 'p:rest c:* f:*', '', '', '', 1, 2, ?, '2026-01-01 00:00:00',
             '2026-01-01 00:00:00', '')",
        )
        .bind(id)
        .bind(uid)
        .bind(NONCE)
        .bind(FUTURE)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }
    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'jau@example.com', 'jau', '', '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .execute(&db.main)
    .await
    .expect("insert user");
}

/// Go `stytch_client.go:51-58` 形状的完整上游响应。
fn full_start_reply() -> Value {
    json!({
        "request_id": "req-1",
        "user_id": "st-user-1",
        "client": {
            "client_id": "chatgpt-client",
            "client_name": "ChatGPT",
            "client_description": "ChatGPT connector",
            "client_type": "public",
            "logo_url": "https://client.example/logo.png"
        },
        "consent_required": true,
        "scope_results": [
            {"scope": "openid", "description": "openid scope", "is_grantable": true},
            {"scope": "notes:read", "description": "", "is_grantable": false}
        ],
        "status_code": 200
    })
}

fn basic_auth_header() -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("project-test:secret-test")
    )
}

fn start_body() -> Value {
    json!({
        "client_id": "chatgpt-client",
        "redirect_uri": "https://client.example/cb",
        "response_type": "code",
        "scope": "openid notes:read",
        "state": "st-1",
        "nonce": "no-1",
        "code_challenge": "cc-1",
        "code_challenge_method": "S256"
    })
}

// ---------------- 成功路径 ----------------

#[tokio::test]
async fn authorize_start_success_forwarding_and_shape() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, full_start_reply());
    set_env(&domain, &[], true);
    let h = Harness::new().await;

    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let d = &resp["data"];
    // Go 结构体 6 个字段全无 omitempty → 全部出现。
    assert_eq!(d["request_id"], "req-1");
    assert_eq!(d["user_id"], "st-user-1");
    assert_eq!(d["client"]["client_id"], "chatgpt-client");
    assert_eq!(d["client"]["client_name"], "ChatGPT");
    assert_eq!(d["client"]["client_description"], "ChatGPT connector");
    assert_eq!(d["client"]["client_type"], "public");
    assert_eq!(d["client"]["logo_url"], "https://client.example/logo.png");
    assert_eq!(d["consent_required"], true);
    assert_eq!(d["scope_results"][0]["scope"], "openid");
    assert_eq!(d["scope_results"][0]["is_grantable"], true);
    assert_eq!(d["scope_results"][1]["scope"], "notes:read");
    assert_eq!(d["scope_results"][1]["is_grantable"], false);
    assert_eq!(d["status_code"], 200);

    let hits = mock.take_hits();
    assert_eq!(hits.len(), 1, "hits={hits:?}");
    let hit = &hits[0];
    assert_eq!(hit.method, "POST");
    // Go `stytch_client.go:157-162`：consumer 的 start 路径。
    assert_eq!(hit.path, "/v1/idp/oauth/authorize/start");
    // Go `stytch_client.go:185-186`：Content-Type + SetBasicAuth。
    assert_eq!(hit.content_type, "application/json");
    assert_eq!(hit.authorization, basic_auth_header());
    // Go `stytch_client.go:135-144` + `handler_stytch_oauth.go:168-179`。
    assert_eq!(hit.body["client_id"], "chatgpt-client");
    assert_eq!(hit.body["redirect_uri"], "https://client.example/cb");
    assert_eq!(hit.body["response_type"], "code");
    assert_eq!(hit.body["scopes"], json!(["openid", "notes:read"]));
    // Go `handler_stytch_oauth.go:186`：`UserIDPrefix + uid`。
    assert_eq!(hit.body["user_id"], "fns:1");
    // start 走 `toRequest(false)`：这些键一个都不发（`stytch_client.go:145-153`）。
    for key in [
        "state",
        "nonce",
        "code_challenge",
        "consent_granted",
        "resources",
        "organization_id",
        "member_id",
        "code_challenge_method",
    ] {
        assert!(
            hit.body.get(key).is_none(),
            "start 上游请求不应包含 `{key}`，实际 body={}",
            hit.body
        );
    }
}

#[tokio::test]
async fn authorize_start_defaults_response_type_to_code() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, full_start_reply());
    set_env(&domain, &[], true);
    let h = Harness::new().await;

    // 不传 response_type / scope。
    let resp = h
        .post(
            START_PATH,
            Some(&h.token(UID, 1)),
            json!({"client_id": "c", "redirect_uri": "r"}),
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let hits = mock.take_hits();
    let hit = &hits[0];
    // Go `handler_stytch_oauth.go:163-166`：空 responseType → "code"。
    assert_eq!(hit.body["response_type"], "code");
    // Go `stytch_client.go:140`：`append([]string(nil))` → nil slice → JSON null。
    assert!(
        hit.body.get("scopes").map(|v| v.is_null()).unwrap_or(false),
        "空 scope 时 scopes 应为 null，实际 body={}",
        hit.body
    );
}

#[tokio::test]
async fn authorize_start_uses_configured_user_id_when_set() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, full_start_reply());
    // Go `handler_stytch_oauth.go:183-185`：UserID 非空时优先于 prefix+uid。
    set_env(&domain, &[("FNS_OAUTH_STYTCH_USER_ID", "fixed-user")], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let hits = mock.take_hits();
    assert_eq!(hits[0].body["user_id"], "fixed-user");
}

#[tokio::test]
async fn authorize_start_b2b_kind() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, full_start_reply());
    set_env(
        &domain,
        &[
            ("FNS_OAUTH_STYTCH_KIND", "b2b"),
            ("FNS_OAUTH_STYTCH_ORGANIZATION_ID", "org-1"),
            ("FNS_OAUTH_STYTCH_MEMBER_ID", "member-1"),
        ],
        true,
    );
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let hits = mock.take_hits();
    let hit = &hits[0];
    // Go `stytch_client.go:157-162`：b2b 走另一条路径。
    assert_eq!(hit.path, "/v1/b2b/idp/oauth/authorize/start");
    // Go `handler_stytch_oauth.go:180-182`：b2b 只填 organization/member。
    assert_eq!(hit.body["organization_id"], "org-1");
    assert_eq!(hit.body["member_id"], "member-1");
    assert!(hit.body.get("user_id").is_none(), "body={}", hit.body);
}

#[tokio::test]
async fn authorize_submit_success_forwards_consent_and_resources() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(
        200,
        json!({
            "request_id": "req-2",
            "redirect_uri": "https://client.example/cb?code=abc&state=st-1",
            "authorization_code": "abc",
            "status_code": 200
        }),
    );
    set_env(&domain, &[], true);
    let h = Harness::new().await;

    let resp = h
        .post(
            SUBMIT_PATH,
            Some(&h.token(UID, 1)),
            json!({
                "client_id": "chatgpt-client",
                "redirect_uri": "https://client.example/cb",
                "consent_granted": true,
                "state": "st-1",
                "nonce": "no-1",
                "code_challenge": "cc-1"
            }),
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let d = &resp["data"];
    assert_eq!(d["request_id"], "req-2");
    assert_eq!(
        d["redirect_uri"],
        "https://client.example/cb?code=abc&state=st-1"
    );
    assert_eq!(d["authorization_code"], "abc");
    assert_eq!(d["status_code"], 200);

    let hits = mock.take_hits();
    let hit = &hits[0];
    // Go `stytch_client.go:164-169`：consumer 的 submit 路径。
    assert_eq!(hit.path, "/v1/idp/oauth/authorize");
    assert_eq!(hit.authorization, basic_auth_header());
    // submit 走 `toRequest(true)`（`stytch_client.go:145-153`）。
    assert_eq!(hit.body["consent_granted"], true);
    assert_eq!(hit.body["state"], "st-1");
    assert_eq!(hit.body["nonce"], "no-1");
    assert_eq!(hit.body["code_challenge"], "cc-1");
    // Go `:150-152`：`Resources = []string{p.Resource}`。
    assert_eq!(hit.body["resources"], json!(["https://fns.example/api"]));
}

#[tokio::test]
async fn authorize_submit_omits_false_consent_granted() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, json!({}));
    set_env(&domain, &[], true);
    // 本次故意让 `oauth.resource` 为空，验证 `resources` 的 omitempty 语义。
    std::env::remove_var("FNS_OAUTH_RESOURCE");
    let h = Harness::new().await;
    let resp = h
        .post(
            SUBMIT_PATH,
            Some(&h.token(UID, 1)),
            json!({"client_id": "c", "redirect_uri": "r", "consent_granted": false}),
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let hits = mock.take_hits();
    // `consent_granted` 带 omitempty：false 时不发（`stytch_client.go:96`）。
    assert!(
        hits[0].body.get("consent_granted").is_none(),
        "body={}",
        hits[0].body
    );
    // Resource 为空时 resources 也不发。
    assert!(hits[0].body.get("resources").is_none());
}

#[tokio::test]
async fn response_zero_values_when_upstream_omits_fields() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, json!({}));
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let d = &resp["data"];
    assert_eq!(d["request_id"], "");
    assert_eq!(d["user_id"], "");
    assert_eq!(d["client"]["client_id"], "");
    assert_eq!(d["client"]["logo_url"], "");
    assert_eq!(d["consent_required"], false);
    // Go `nil` slice → JSON null（不是 []）。
    assert!(d["scope_results"].is_null(), "data={d}");
    assert_eq!(d["status_code"], 0);
}

#[tokio::test]
async fn response_scope_results_empty_array_stays_array() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(200, json!({"scope_results": []}));
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    // 上游给 `[]` → Go 解出非 nil 空 slice → 序列化成 `[]`。
    assert_eq!(resp["data"]["scope_results"], json!([]));
}

// ---------------- 错误码 ----------------

#[tokio::test]
async fn disabled_returns_305_and_never_calls_upstream() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    set_env(&domain, &[], false);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    // Go `handler_stytch_oauth.go:83-87`。
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["details"], "stytch oauth is disabled");
    assert!(mock.take_hits().is_empty(), "未启用时不应调用上游");
}

#[tokio::test]
async fn missing_required_params_305() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), json!({})).await;
    // Go `binding:"required"`（`handler_stytch_oauth.go:28-29`）；`validator.Field()`
    // 返回 Go 结构体字段名（`pkg/app/form.go:93`）。
    assert_eq!(resp["code"], 305, "resp={resp}");
    let data = resp["data"].as_str().unwrap_or_default().to_string();
    assert!(data.contains("ClientID"), "data={data}");
    assert!(data.contains("RedirectURI"), "data={data}");
    assert!(mock.take_hits().is_empty());
}

#[tokio::test]
async fn missing_token_307() {
    let _g = lock_env();
    let (domain, _mock) = spawn_mock().await;
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, None, start_body()).await;
    // Go `ErrorNotUserAuthToken` = 307（auth 组中间件）。
    assert_eq!(resp["code"], 307, "resp={resp}");
}

#[tokio::test]
async fn user_row_missing_307() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    // 令牌 9 属于 uid 999，但没有 `user` 行 → Go `currentUser` 返回 false。
    let resp = h.post(START_PATH, Some(&h.token(UID_NO_USER, 9)), start_body()).await;
    assert_eq!(resp["code"], 307, "resp={resp}");
    assert!(mock.take_hits().is_empty());
}

#[tokio::test]
async fn upstream_error_maps_to_305_start() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(
        401,
        json!({"status_code": 401, "error_type": "unauthorized_credentials"}),
    );
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    // Go `handler_stytch_oauth.go:92-99`：非 2xx → 通用 details。
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["details"], "stytch authorize start failed");
}

#[tokio::test]
async fn upstream_error_maps_to_305_submit() {
    let _g = lock_env();
    let (domain, mock) = spawn_mock().await;
    mock.set_reply(500, json!({"status_code": 500}));
    set_env(&domain, &[], true);
    let h = Harness::new().await;
    let resp = h
        .post(
            SUBMIT_PATH,
            Some(&h.token(UID, 1)),
            json!({"client_id": "c", "redirect_uri": "r"}),
        )
        .await;
    // Go `handler_stytch_oauth.go:129-136`。
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["details"], "stytch authorize submit failed");
}

#[tokio::test]
async fn upstream_unreachable_maps_to_305() {
    let _g = lock_env();
    // 端口 1 上没有监听者 → 连接被拒。
    set_env("http://127.0.0.1:1", &[], true);
    let h = Harness::new().await;
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["details"], "stytch authorize start failed");
}

#[tokio::test]
async fn incomplete_config_maps_to_305() {
    let _g = lock_env();
    let h = Harness::new().await;
    // 只置 enabled，不置 domain/project-id/secret → Go `stytch_client.go:172-174`
    // "stytch client config is incomplete"。
    for k in ENV_KEYS {
        std::env::remove_var(k);
    }
    std::env::set_var("FNS_OAUTH_STYTCH_ENABLED", "1");
    let resp = h.post(START_PATH, Some(&h.token(UID, 1)), start_body()).await;
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["details"], "stytch authorize start failed");
}
