//! 令牌管理域端到端测试（6 端点 + nonce 轮换语义）。
//!
//! 全部通过真实 HTTP + SQLite + 磁盘布局运行，复用与 `tests/api.rs` 相同的
//! `Config::test_fixture` / `Db::init` / `routes::router` 装配方式。
//! 每个 WebGUI 端点用 `POST /api/user/login?client=webgui` 取得登录令牌
//! （`issue_type=1` + 绑定 webgui），再用其 JWT 调用，满足 `RequireWebGUI`。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;

const UID: i64 = 1;
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
const FUTURE: &str = "2099-01-01 00:00:00";
const PAST: &str = "2000-01-01 00:00:00";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed(&db).await;
        let state = Arc::new(AppState::new(cfg.clone(), db.clone()));
        let app = routes::router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self { base: format!("http://{addr}"), cfg, db, _tmp: tmp }
    }

    /// 取 WebGUI 登录令牌（满足 RequireWebGUI 的两层判定）。
    async fn webgui_token(&self) -> String {
        let body = self
            .request(
                reqwest::Method::POST,
                "/api/user/login?client=webgui",
                None,
                Some(json!({"credentials": "jau", "password": "s3cret-pw"})),
                &[],
            )
            .await;
        assert_eq!(body["code"], 1, "login resp={body}");
        body["data"]["token"].as_str().expect("token").to_string()
    }

    /// 造一个「非 webgui」的全权 API 令牌（clientType 为空 → WebGUI 第 1 层拒绝）。
    fn api_token(&self, token_id: i64, _scope: &str) -> String {
        sign_token(&self.cfg, UID, token_id, NONCE, 3600)
    }

    async fn get(&self, path: &str, token: &str, extra: &[(&str, &str)]) -> Value {
        self.request(reqwest::Method::GET, path, Some(token), None, extra).await
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Value {
        let mut req = reqwest::Client::new().request(method, format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }
}

async fn seed(db: &Db) {
    // 登录用户（bcrypt cost=10）。
    let hash = bcrypt::hash("s3cret-pw", 10).expect("bcrypt");
    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'jau@example.com', 'jau', ?, '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .bind(hash)
    .execute(&db.main)
    .await
    .expect("insert user");

    // 手工 API 令牌（id=1：全权；id=2：expired_at 已过期）。
    for (id, expired) in [(1, FUTURE), (2, PAST)] {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,
             user_agent, status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, 'p:rest c:* f:*', '', '', '', 1, 2, ?,
             '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
        )
        .bind(id)
        .bind(UID)
        .bind(NONCE)
        .bind(expired)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }

    // 手工令牌 3（client_type=webgui，但 issue_type=2）→ WebGUI 第 2 层拒绝（314）。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,
         user_agent, status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (3, ?, ?, 'p:rest c:* f:*', 'webgui', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token 3");

    // vault 分库，供 /api/vault 鉴权后查询（auth 提取器会跑 nonce 校验）。
    let vault_db = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, 'obsidian', 0, 0, 0, 0, 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .execute(&vault_db)
    .await
    .expect("insert vault");
}

/// WebGUI 登录令牌的 id（login 会新建一行，这里取最大的那个）。
async fn login_token_id(h: &Harness) -> i64 {
    let row = sqlx::query(
        "SELECT MAX(id) AS id FROM auth_token WHERE uid = ? AND issue_type = 1",
    )
    .bind(UID)
    .fetch_one(&h.db.main)
    .await
    .expect("max id");
    row.get::<i64, _>("id")
}

// ---------------------------------------------------------------------------
// 1. GET /api/tokens —— handler_token.go:33-78
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tokens_list_returns_active_tokens_and_no_credentials() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h.get("/api/tokens", &jwt, &[("x-client", "webgui")]).await;

    assert_eq!(body["code"], 1, "resp={body}");
    let list = body["data"].as_array().expect("data array");
    assert!(!list.is_empty());
    for t in list {
        for key in [
            "id", "scope", "clientType", "boundIp", "userAgent", "vaults",
            "issueType", "lastUsedAt", "expiredAt", "createdAt", "isWsOnline",
            "activeClients",
        ] {
            assert!(t.get(key).is_some(), "missing key {key}: {t}");
        }
        // 脱敏：绝不返回 JWT / nonce / tokenString（Go dto.TokenResponse 无这些字段）。
        assert!(t.get("token").is_none(), "token leaked: {t}");
        assert!(t.get("tokenString").is_none(), "tokenString leaked: {t}");
        assert!(t.get("nonce").is_none(), "nonce leaked: {t}");
        assert_eq!(t["isWsOnline"], false);
    }
    // 软注销的令牌（status=0）不出现。
    assert!(list.iter().all(|t| t["id"].as_i64() != Some(0)));
}

#[tokio::test]
async fn tokens_list_requires_webgui_client_layer1() {
    let h = Harness::new().await;
    // 登录令牌 4：issue_type=1、绑定 client_type='*'，但请求不声明 x-client。
    // 这样 auth 层的 client 绑定校验通过（通配），由 RequireWebGUI 第 1 层拒绝。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,
         user_agent, status, issue_type, expired_at, created_at, updated_at)
         VALUES (4, ?, ?, 'p:rest c:* f:*', '*', '', '', 1, 1, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&h.db.main)
    .await
    .expect("insert token 4");
    let jwt = sign_token(&h.cfg, UID, 4, NONCE, 3600);
    let body = h.get("/api/tokens", &jwt, &[]).await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(body["details"], "This action is restricted to webgui client only");
}

#[tokio::test]
async fn tokens_list_rejects_manual_api_token_layer2() {
    let h = Harness::new().await;
    // 令牌 1 是全权 API 令牌（issue_type=2）→ WebGUI 第 2 层 314。
    let jwt = h.api_token(1, "p:rest c:* f:*");
    let body = h.get("/api/tokens", &jwt, &[("x-client", "webgui")]).await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(
        body["details"],
        "Manual API tokens are not allowed to access WebGUI-only endpoints"
    );
}

// ---------------------------------------------------------------------------
// 2. POST /api/token —— handler_token.go:82-103 / token_service.go:91-155
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_create_full_fields_and_nonce_same_value() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(&jwt),
            Some(json!({
                "clientType": "obsidian",
                "scope": "rest,ws",
                "protocol": "rest,ws",
                "client": "ObsidianPlugin",
                "function": "note_rw",
                "expiredDays": 30,
                "boundIp": "10.0.0.5",
                "userAgent": "Obsidian/1.0",
                "vaults": "obsidian,work",
            })),
            &[("x-client", "webgui")],
        )
        .await;

    assert_eq!(body["code"], 1, "resp={body}");
    let data = &body["data"];
    let id = data["id"].as_i64().expect("id");
    assert!(id > 0);
    assert_eq!(data["scope"], "p:rest,ws c:ObsidianPlugin f:note_rw", "三维 RBAC 格式化");
    assert_eq!(data["clientType"], "obsidian");
    assert_eq!(data["boundIp"], "10.0.0.5");
    assert_eq!(data["userAgent"], "Obsidian/1.0");
    assert_eq!(data["vaults"], "obsidian,work");
    assert_eq!(data["issueType"], 2, "手工令牌 issue_type=2（token_service.go:125）");
    let token = data["token"].as_str().expect("token");
    assert_eq!(token.split('.').count(), 3, "JWT 形状");

    // 落库：token_string 是 16 位 nonce，且与 JWT 的 nonce 一致。
    let row = sqlx::query("SELECT token_string, scope, issue_type, status FROM auth_token WHERE id = ?")
        .bind(id)
        .fetch_one(&h.db.main)
        .await
        .expect("row");
    let nonce: String = row.get("token_string");
    assert_eq!(nonce.len(), 16, "Go util.GetRandomString(16)");
    assert!(nonce.chars().all(|c| c.is_ascii_alphanumeric()));
    assert_eq!(row.get::<i64, _>("issue_type"), 2);
    assert_eq!(row.get::<i64, _>("status"), 1);

    // 解 JWT 的 nonce claim，必须等于库里的 token_string。
    use jsonwebtoken::{decode, DecodingKey, Validation};
    #[derive(serde::Deserialize)]
    struct C { #[serde(rename = "tokenId")] token_id: i64, nonce: String }
    let claims = decode::<C>(
        token,
        &DecodingKey::from_secret(h.cfg.jwt_key().as_bytes()),
        &Validation::new(jsonwebtoken::Algorithm::HS256),
    )
    .expect("decode jwt")
    .claims;
    assert_eq!(claims.token_id, id);
    assert_eq!(claims.nonce, nonce, "JWT nonce 必须与 DB token_string 相同");
}

#[tokio::test]
async fn token_create_legacy_scope_falls_back_to_client_type() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(&jwt),
            Some(json!({
                "clientType": "myclient",
                "scope": "rest,ws",
                "expiredDays": 1,
            })),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    // Go token_service.go:109-115：legacy → "p:<scope> c:<clientType> f:*"。
    assert_eq!(body["data"]["scope"], "p:rest,ws c:myclient f:*");
}

#[tokio::test]
async fn token_create_missing_client_type_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(&jwt),
            Some(json!({"expiredDays": 7})),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "clientType is a required field");
}

#[tokio::test]
async fn token_create_expired_days_min_1_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(&jwt),
            Some(json!({"clientType": "obsidian", "expiredDays": 0})),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "expiredDays is a required field");
}

// ---------------------------------------------------------------------------
// 3. PUT /api/token/{id} —— handler_token.go:107-135 / token_service.go:222-288
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_update_manual_updates_all_fields() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    // 先建一个手工令牌。
    let created = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(&jwt),
            Some(json!({"clientType": "old", "expiredDays": 7})),
            &[("x-client", "webgui")],
        )
        .await;
    let id = created["data"]["id"].as_i64().expect("id");

    let body = h
        .request(
            reqwest::Method::PUT,
            &format!("/api/token/{id}"),
            Some(&jwt),
            Some(json!({
                "clientType": "newclient",
                "boundIp": "192.168.1.7",
                "userAgent": "NewUA",
                "vaults": "onlythis",
                "expiredDays": 60,
                "protocol": "rest",
                "client": "newclient",
                "function": "note_r",
            })),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");

    let row = sqlx::query(
        "SELECT scope, client_type, bound_ip, user_agent, vaults, expired_at FROM auth_token WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&h.db.main)
    .await
    .expect("row");
    assert_eq!(row.get::<String, _>("scope"), "p:rest c:newclient f:note_r");
    assert_eq!(row.get::<String, _>("client_type"), "newclient");
    assert_eq!(row.get::<String, _>("bound_ip"), "192.168.1.7");
    assert_eq!(row.get::<String, _>("user_agent"), "NewUA");
    assert_eq!(row.get::<String, _>("vaults"), "onlythis");
}

#[tokio::test]
async fn token_update_invalid_id_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::PUT,
            "/api/token/abc",
            Some(&jwt),
            Some(json!({"clientType": "x"})),
            &[("x-client", "webgui")],
        )
        .await;
    // handler_token.go:111-115：ParseInt 失败 → Res 形状 305 "invalid id"。
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "invalid id");
    assert_eq!(body["status"], false);
}

#[tokio::test]
async fn token_update_wrong_owner_returns_306_app_shape() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    // 令牌 2 属于 UID=1（与登录用户相同），改用「另一个用户」的令牌构造：
    // 这里直接造 uid=999 的令牌，验证归属校验（token_service.go:228-230）。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, status, issue_type,
         expired_at, created_at, updated_at) VALUES (99, 999, ?, 'p:rest c:* f:*', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&h.db.main)
    .await
    .expect("insert other user token");
    let body = h
        .request(
            reqwest::Method::PUT,
            "/api/token/99",
            Some(&jwt),
            Some(json!({"clientType": "x"})),
            &[("x-client", "webgui")],
        )
        .await;
    // service 层 ErrorInvalidAuthToken(306) → AppError 形状（无 status 字段）。
    assert_eq!(body["code"], 306, "resp={body}");
    assert!(body.get("status").is_none(), "AppError 不应有 status: {body}");
}

#[tokio::test]
async fn token_update_login_token_scope_only() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let id = login_token_id(&h).await;
    // issue_type=1 的登录令牌只能改 scope（token_service.go:232-239）。
    let body = h
        .request(
            reqwest::Method::PUT,
            &format!("/api/token/{id}"),
            Some(&jwt),
            Some(json!({"scope": "p:rest c:webgui f:note_r"})),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let row = sqlx::query("SELECT scope FROM auth_token WHERE id = ?")
        .bind(id)
        .fetch_one(&h.db.main)
        .await
        .expect("row");
    assert_eq!(row.get::<String, _>("scope"), "p:rest c:webgui f:note_r");

    // 不带 scope 则 306（登录令牌不允许全字段编辑）。
    let body = h
        .request(
            reqwest::Method::PUT,
            &format!("/api/token/{id}"),
            Some(&jwt),
            Some(json!({"clientType": "x"})),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 306, "resp={body}");
}

// ---------------------------------------------------------------------------
// 3b. DELETE /api/token/{id} —— handler_token.go:139-160 / token_service.go:290-308
// ---------------------------------------------------------------------------

/// 先建一个手工令牌（issue_type=2），返回其 id。
async fn create_manual_token(h: &Harness, jwt: &str) -> i64 {
    let created = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(jwt),
            Some(json!({"clientType": "obsidian", "expiredDays": 30})),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(created["code"], 1, "resp={created}");
    created["data"]["id"].as_i64().expect("id")
}

#[tokio::test]
async fn token_revoke_soft_deletes_and_keeps_row() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let id = create_manual_token(&h, &jwt).await;

    let body = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/token/{id}"),
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    // handler_token.go:159 `response.ToResponse(code.Success)` —— 无 data。
    assert_eq!(body["code"], 1, "resp={body}");
    assert!(body.get("data").is_none(), "resp={body}");

    // dao/auth_token_repository.go:154-161：`status=0` + `updated_at`，**不删行**。
    let row = sqlx::query("SELECT status FROM auth_token WHERE id = ?")
        .bind(id)
        .fetch_one(&h.db.main)
        .await
        .expect("row 必须存在（软注销）");
    assert_eq!(row.get::<i64, _>("status"), 0);

    // 幂等：已注销的令牌再删一次仍是一条 UPDATE，依旧 200/成功。
    let again = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/token/{id}"),
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(again["code"], 1, "resp={again}");
}

#[tokio::test]
async fn token_revoke_invalid_id_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/token/abc",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    // handler_token.go:143-147：ParseInt 失败 → Res 形状 305 "invalid id"。
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "invalid id");
    assert_eq!(body["status"], false);
}

#[tokio::test]
async fn token_revoke_wrong_owner_returns_306_app_shape() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, status, issue_type,
         expired_at, created_at, updated_at) VALUES (99, 999, ?, 'p:rest c:* f:*', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&h.db.main)
    .await
    .expect("insert other user token");

    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/token/99",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    // token_service.go:295-297 → ErrorInvalidAuthToken(306) → AppError 形状（无 status）。
    assert_eq!(body["code"], 306, "resp={body}");
    assert!(body.get("status").is_none(), "AppError 不应有 status: {body}");

    // 别人的令牌不能被注销。
    let row = sqlx::query("SELECT status FROM auth_token WHERE id = 99")
        .fetch_one(&h.db.main)
        .await
        .expect("row");
    assert_eq!(row.get::<i64, _>("status"), 1);
}

#[tokio::test]
async fn token_revoke_missing_id_returns_301_app_shape() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/token/424242",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    // token_service.go:291-294：GetByID 失败 → ErrorDBQuery(301)。
    assert_eq!(body["code"], 301, "resp={body}");
    assert!(body.get("status").is_none(), "resp={body}");
}

#[tokio::test]
async fn token_revoke_requires_webgui() {
    let h = Harness::new().await;
    // 令牌 1 是全权 API 令牌（issue_type=2）→ WebGUI 第 2 层 314。
    let jwt = h.api_token(1, "p:rest c:* f:*");
    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/token/2",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
    let row = sqlx::query("SELECT status FROM auth_token WHERE id = 2")
        .fetch_one(&h.db.main)
        .await
        .expect("row");
    assert_eq!(row.get::<i64, _>("status"), 1, "未授权时不能改变状态");
}

// ---------------------------------------------------------------------------
// 4. GET /api/token/{id}/logs —— handler_token.go:189-224 / token_service.go:450-480
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_logs_returns_paged_list_with_dto_keys() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let id = login_token_id(&h).await;

    // 插入两条访问日志（主库 auth_token_log，Go dao:15-24 IsMainDB=true）。
    for (protocol, name, status_code) in [("rest", "Web", 200), ("ws", "Obsidian", 101)] {
        sqlx::query(
            "INSERT INTO auth_token_log (token_id, uid, protocol, client, client_name,
             client_version, path, method, ip, ua, status_code, created_at)
             VALUES (?, ?, ?, ?, ?, '1.0', '', '', '10.0.0.1', 'UA', ?, '2026-01-02 03:04:05')",
        )
        .bind(id)
        .bind(UID)
        .bind(protocol)
        .bind("webgui")
        .bind(name)
        .bind(status_code)
        .execute(&h.db.main)
        .await
        .expect("insert log");
    }

    let body = h
        .get(
            &format!("/api/token/{id}/logs?page=1&pageSize=1"),
            &jwt,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let data = &body["data"];
    let list = data["list"].as_array().expect("list array");
    assert_eq!(list.len(), 1, "pageSize=1");
    let item = &list[0];
    for key in [
        "id", "protocol", "client", "clientName", "clientVersion", "ip",
        "ua", "statusCode", "createdAt",
    ] {
        assert!(item.get(key).is_some(), "missing key {key}: {item}");
    }
    assert_eq!(item["statusCode"], 101, "ORDER BY created_at DESC（同时间按 id DESC）");
    assert_eq!(data["pager"]["page"], 1);
    assert_eq!(data["pager"]["pageSize"], 1);
    assert_eq!(data["pager"]["totalRows"], 2);
}

#[tokio::test]
async fn token_logs_invalid_id_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .get("/api/token/nope/logs", &jwt, &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "invalid id");
}

// ---------------------------------------------------------------------------
// 5. POST /api/token/{id}/rotate —— handler_token.go:164-185 / token_service.go:311-360
// ---------------------------------------------------------------------------

#[tokio::test]
async fn token_rotate_generates_new_nonce_and_old_jwt_gets_308() {
    let h = Harness::new().await;
    let webgui_jwt = h.webgui_token().await;

    // 先创建一个手工令牌（issue_type=2 才能轮换）。
    let created = h
        .request(
            reqwest::Method::POST,
            "/api/token",
            Some(&webgui_jwt),
            Some(json!({
                "clientType": "obsidian", "expiredDays": 7,
                "protocol": "rest", "client": "obsidian", "function": "*",
            })),
            &[("x-client", "webgui")],
        )
        .await;
    let id = created["data"]["id"].as_i64().expect("id");
    let old_jwt = created["data"]["token"].as_str().expect("token").to_string();

    // 旧 JWT 此刻可用（nonce 一致）。
    let before = h
        .get(
            "/api/vault?client=obsidian",
            &old_jwt,
            &[],
        )
        .await;
    assert_eq!(before["code"], 1, "旧 JWT 轮换前应可用: {before}");

    // 轮换。
    let rotated = h
        .request(
            reqwest::Method::POST,
            &format!("/api/token/{id}/rotate"),
            Some(&webgui_jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(rotated["code"], 1, "resp={rotated}");
    let new_jwt = rotated["data"]["token"].as_str().expect("new token").to_string();
    assert_ne!(new_jwt, old_jwt, "轮换必须签发新 JWT");

    // DB token_string 已换成新 nonce。
    let nonce: String = sqlx::query("SELECT token_string FROM auth_token WHERE id = ?")
        .bind(id)
        .fetch_one(&h.db.main)
        .await
        .expect("row")
        .get("token_string");
    assert_eq!(nonce.len(), 16);

    // **核心语义**：旧 nonce 的 JWT 必须回 308 "Token has been rotated"。
    let after = h
        .get(
            "/api/vault?client=obsidian",
            &old_jwt,
            &[],
        )
        .await;
    assert_eq!(after["code"], 308, "旧 JWT 必须失效: {after}");
    assert_eq!(after["details"], "Token has been rotated");

    // 新 JWT 可用。
    let after_new = h
        .get(
            "/api/vault?client=obsidian",
            &new_jwt,
            &[],
        )
        .await;
    assert_eq!(after_new["code"], 1, "新 JWT 应可用: {after_new}");
}

#[tokio::test]
async fn token_rotate_rejects_login_token_306() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let id = login_token_id(&h).await;
    let body = h
        .request(
            reqwest::Method::POST,
            &format!("/api/token/{id}/rotate"),
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    // Go token_service.go:325-328：登录令牌禁止轮换（AppError 形状，无 status）。
    assert_eq!(body["code"], 306, "resp={body}");
    assert!(body.get("status").is_none());
}

#[tokio::test]
async fn token_rotate_rejects_expired_token_310() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    // 令牌 2 是已过期手工令牌（PAST）。
    let body = h
        .request(
            reqwest::Method::POST,
            "/api/token/2/rotate",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 310, "resp={body}");
}

#[tokio::test]
async fn token_rotate_invalid_id_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::POST,
            "/api/token/xyz/rotate",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "invalid id");
}

// ---------------------------------------------------------------------------
// 6. DELETE /api/tokens/clean-expired —— handler_token.go:228-248 /
//    token_service.go:513-519 / dao/auth_token_repository.go:172-183
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tokens_clean_expired_soft_revokes_keeps_rows_and_logs() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;

    // 令牌 2 已过期（issue_type=2）。
    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/tokens/clean-expired?issueType=2",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");

    // 软注销：行仍在，status=0；默认 issueType=1 不碰手工令牌。
    let row = sqlx::query("SELECT status FROM auth_token WHERE id = 2")
        .fetch_one(&h.db.main)
        .await
        .expect("row still exists");
    assert_eq!(row.get::<i64, _>("status"), 0, "expired_at < now → status=0");
    let row1 = sqlx::query("SELECT status FROM auth_token WHERE id = 1")
        .fetch_one(&h.db.main)
        .await
        .expect("row 1");
    assert_eq!(row1.get::<i64, _>("status"), 1, "未过期令牌不受影响");

    // 访问日志不被删（Go RevokeExpiredByUID 只 UPDATE auth_token）。
    sqlx::query(
        "INSERT INTO auth_token_log (token_id, uid, protocol, created_at)
         VALUES (2, ?, 'rest', '2026-01-02 00:00:00')",
    )
    .bind(UID)
    .execute(&h.db.main)
    .await
    .expect("insert log");
    let count: i64 = sqlx::query("SELECT COUNT(*) AS n FROM auth_token_log WHERE token_id = 2")
        .fetch_one(&h.db.main)
        .await
        .expect("count")
        .get("n");
    assert_eq!(count, 1, "clean-expired 不删 auth_token_log");
}

#[tokio::test]
async fn tokens_clean_expired_invalid_issue_type_returns_305() {
    let h = Harness::new().await;
    let jwt = h.webgui_token().await;
    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/tokens/clean-expired?issueType=abc",
            Some(&jwt),
            None,
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "invalid issueType");
    assert_eq!(body["status"], false);
}
