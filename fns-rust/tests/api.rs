//! 端到端集成测试：真实 HTTP/WS 服务 + 真实 SQLite + 真实磁盘布局。
//!
//! 覆盖范围（按待办编号）：
//! - 待办16/17：`expired_at IS NULL` → 310（对齐 Go 的零值时间语义）、显式过期 → 310、
//!   traceId 取 `X-Request-Id` 优先并回写 `X-Trace-ID` 响应头；
//! - 待办13：`GET /api/vault`、`GET /api/notes`（分页/关键字/paths/排序/缺参 305/420）；
//! - 待办14：WS 升级、首帧 `Authorization|JWT`、`ClientInfo` 零值全键、
//!   `NoteSync` → `NoteSyncEnd` → `NoteSyncPageAck` 拉页、写类 action 明确拒绝；
//! - 待办15：`POST /api/user/login` 走 DB bcrypt、`baseHash` 441 开关、
//!   `note_history` + `snapshot.txt` 延迟快照与 version 对齐（新建 0 / 快照后 1）；
//! - 原有：307/308/313/314/315/305/430/431/444/420/304 错误码与磁盘一致性。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::hash::encode_hash32;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;

const UID: i64 = 1;
const VAULT: &str = "obsidian";
const NOTE_PATH: &str = "Folder/Seed.md";
const NOTE_CONTENT: &str = "# seed\n\n正文样本。\n";
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
/// 未过期的 `expired_at`（Go 侧 `time.Now().After` 为 false）。
const FUTURE: &str = "2099-01-01 00:00:00";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    state: Arc<AppState>,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        Self::with_config(|c| c).await
    }

    async fn with_config(patch: impl FnOnce(Config) -> Config) -> Self {
        Self::with_config_and_limiter(patch, fns_rust::ratelimit::MethodLimiter::default()).await
    }

    async fn with_config_and_limiter(
        patch: impl FnOnce(Config) -> Config,
        limiter: fns_rust::ratelimit::MethodLimiter,
    ) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(patch(Config::test_fixture(tmp.path().to_path_buf())));
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed(&db, &cfg).await;

        let state = Arc::new(AppState::with_limiter(cfg.clone(), db.clone(), limiter));
        let app = routes::router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base: format!("http://{addr}"),
            cfg,
            db,
            state,
            _tmp: tmp,
        }
    }

    fn ws_url(&self) -> String {
        format!("{}/api/user/sync?client=ObsidianPlugin&pv=1", self.base.replace("http://", "ws://"))
    }

    fn token(&self, token_id: i64) -> String {
        sign_token(&self.cfg, UID, token_id, NONCE, 3600)
    }

    async fn get(&self, path: &str, token: Option<&str>, extra: &[(&str, &str)]) -> Value {
        self.get_raw(path, token, extra).await.0
    }

    /// 返回 (body, `X-Trace-ID` 响应头)。
    async fn get_raw(
        &self,
        path: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (Value, String) {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.expect("send");
        let trace = resp
            .headers()
            .get("x-trace-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        (resp.json().await.expect("json"), trace)
    }

    async fn post(
        &self,
        path: &str,
        token: Option<&str>,
        body: Value,
        extra: &[(&str, &str)],
    ) -> Value {
        self.request(reqwest::Method::POST, path, token, Some(body), extra)
            .await
    }

    /// POST returning `(HTTP status, JSON body)`. Used by the anti-wipe 400 gates.
    async fn post_with_status(
        &self,
        path: &str,
        token: Option<&str>,
        body: Value,
        extra: &[(&str, &str)],
    ) -> (u16, Value) {
        let mut req = reqwest::Client::new()
            .post(format!("{}{}", self.base, path))
            .json(&body);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.expect("send");
        let status = resp.status().as_u16();
        (status, resp.json().await.expect("json"))
    }

    /// 通用请求（DELETE/PUT/PATCH 等写端点共用）；`body=None` 时不带请求体。
    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Value {
        let mut req = reqwest::Client::new()
            .request(method, format!("{}{}", self.base, path));
        if let Some(b) = body {
            req = req.json(&b);
        }
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    async fn delete(&self, path: &str, token: Option<&str>, body: Option<Value>) -> Value {
        self.request(reqwest::Method::DELETE, path, token, body, &[]).await
    }

    async fn put(&self, path: &str, token: Option<&str>, body: Option<Value>) -> Value {
        self.request(reqwest::Method::PUT, path, token, body, &[]).await
    }

    async fn patch(&self, path: &str, token: Option<&str>, body: Option<Value>) -> Value {
        self.request(reqwest::Method::PATCH, path, token, body, &[]).await
    }
}

async fn seed(db: &Db, cfg: &Config) {
    // 令牌 1：全权 API 令牌（issue_type=2，跳过 client 绑定）
    // 令牌 2：只读 note（验证 315 写拒绝）
    // 令牌 3：仅 ws 协议（验证 315 协议不符）
    // 令牌 4：登录令牌绑定 webgui（验证 314）
    // 令牌 5：API 令牌绑定 UA（验证 313）
    // 令牌 6：nonce 与 JWT 不符（验证 308 轮换）
    // 令牌 7：vault 白名单 othervault（验证 POST body vault 315）
    // 令牌 8：vault 白名单 obs*（验证通配不放行）
    // 令牌 9：expired_at 为 NULL（必须 310，对齐 Go 零值时间语义）
    // 令牌 10：expired_at 已过期（310）
    // 令牌 11：IP 绑定 10.0.0.1（验证 312；请求侧 IP 取 X-Forwarded-For 首段）
    let rows: [(i64, &str, &str, &str, i64, &str, &str, Option<&str>); 10] = [
        (1, "p:rest c:* f:*", "", "", 2, "", NONCE, Some(FUTURE)),
        (2, "p:rest c:* f:note_r", "", "", 2, "", NONCE, Some(FUTURE)),
        (3, "p:ws c:* f:*", "", "", 2, "", NONCE, Some(FUTURE)),
        (4, "p:rest c:webgui f:*", "webgui", "", 1, "", NONCE, Some(FUTURE)),
        (5, "p:rest c:* f:*", "", "obsidian*", 2, "", NONCE, Some(FUTURE)),
        (6, "p:rest c:* f:*", "", "", 2, "", "rotated-nonce-0000", Some(FUTURE)),
        (7, "p:rest c:* f:*", "", "", 2, "othervault", NONCE, Some(FUTURE)),
        (8, "p:rest c:* f:*", "", "", 2, "obs*", NONCE, Some(FUTURE)),
        (9, "p:rest c:* f:*", "", "", 2, "", NONCE, None),
        (10, "p:rest c:* f:*", "", "", 2, "", NONCE, Some("2000-01-01 00:00:00")),
    ];
    for (id, scope, client, ua, issue, vaults, nonce, expired) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, ?, '', ?, 1, ?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', ?)",
        )
        .bind(id)
        .bind(UID)
        .bind(nonce)
        .bind(scope)
        .bind(client)
        .bind(ua)
        .bind(issue)
        .bind(expired)
        .bind(vaults)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }

    // 令牌 11：单独插入，因为要单独写 bound_ip（上面的批量模板固定写空串）。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (11, ?, ?, 'p:rest c:* f:*', '', '10.0.0.1', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token 11");

    // 令牌 12：WS 协议 + 仅 note_r（验证 WS 写通道逐消息 RBAC 315 + 回滚 re-push）。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (12, ?, ?, 'p:ws c:* f:note_r', '', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token 12");

    // 令牌 13：WS 协议 + 仅 config_r（验证 setting 写动作 RBAC 315；config_r 通过）。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (13, ?, ?, 'p:ws c:* f:config_r', '', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token 13");
    // 令牌 15/16：WS 协议，分别用于「缺 note_r 的逐消息 RBAC 315」与「vault 白名单 315」
    // （`NoteCheck`/`NoteRePush` 走 `note_r`，白名单只放行 othervault）。
    // 编号从 13/14 改为 15/16：13 已被 settings-folder 组的 `f:config_r` 占用，
    // 两者叠加会在 Harness::new() 触发 auth_token 主键 UNIQUE panic。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (15, ?, ?, 'p:ws c:* f:file_r', '', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token 15");

    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (16, ?, ?, 'p:ws c:* f:*', '', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'othervault')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token 16");

    // WebGUI 登录用账号：bcrypt cost=10，与 Go `util.HashPassword` 同算法。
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

    let user_db = db.user(UID).await.expect("user db");
    // vault 表在 vault 分库 db_user_vault_<uid>.sqlite3（生产实测）。
    let vault_db = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, ?, 1, 17, 0, 0, 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(VAULT)
    .execute(&vault_db)
    .await
    .expect("insert vault");

    sqlx::query(
        "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content, content_hash,
         content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime, mtime,
         updated_timestamp, created_at, updated_at, client_type, client_version)
         VALUES (1, 1, 'create', 0, 0, ?, ?, '', ?, '', '', 1, '', 17, 1700000000000, 1700000000000,
         1700000000000, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'ObsidianPlugin', '')",
    )
    .bind(NOTE_PATH)
    .bind(encode_hash32(NOTE_PATH))
    .bind(encode_hash32(NOTE_CONTENT))
    .execute(&user_db)
    .await
    .expect("insert note");

    let content_path = cfg.note_content_path(UID, 1);
    std::fs::create_dir_all(content_path.parent().unwrap()).expect("mkdir note folder");
    std::fs::write(&content_path, NOTE_CONTENT.as_bytes()).expect("write content.txt");
}

#[tokio::test]
async fn health_shape_matches_go() {
    let h = Harness::new().await;
    let body = h.get("/api/health", None, &[]).await;
    assert_eq!(body["code"], 1);
    assert_eq!(body["status"], true);
    assert_eq!(body["message"], "Success", "默认语言为英文（对齐 Go）");
    assert_eq!(body["data"]["status"], "healthy");
    assert_eq!(body["data"]["database"], "connected");
    assert!(body["data"]["uptime"].is_number());
    assert_eq!(body["data"]["version"], "0.1.0-test");
}

/// 全局 CORS（Go `middleware.Cors` 在 `router.go` 全局注册）。
///
/// 此前 Rust 只在 `/api/mcp` 上做了 CORS，全局响应无 CORS 头：插件连 WS 前用原生
/// `fetch()` 探 `/api/health`（origin `app://obsidian.md`）被浏览器拦下，探针失败、
/// 插件永远走不到 WS。以下四条把 Go 语义钉住。
#[tokio::test]
async fn cors_health_carries_wildcard_origin() {
    let h = Harness::new().await;
    let resp = reqwest::Client::new()
        .get(format!("{}/api/health", h.base))
        .header("Origin", "app://obsidian.md")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 200);
    let hdrs = resp.headers();
    // Go `cors.go`：`/api/health` 恒 `*`（且不带 credentials）。
    assert_eq!(
        hdrs.get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*"),
        "health 必须带 ACAO *，否则插件探针被浏览器拦"
    );
    assert!(hdrs.get("access-control-allow-credentials").is_none());
    assert_eq!(
        hdrs.get("access-control-allow-methods")
            .and_then(|v| v.to_str().ok()),
        Some("GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
    );
}

#[tokio::test]
async fn cors_options_short_circuits_204_without_auth() {
    let h = Harness::new().await;
    let resp = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, format!("{}/api/health", h.base))
        .header("Origin", "app://obsidian.md")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 204, "Go AbortWithStatus(204)");
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    assert!(resp.bytes().await.expect("body").is_empty(), "204 无 body");
}

#[tokio::test]
async fn cors_builtin_app_origin_echoed_with_credentials() {
    let h = Harness::new().await;
    let resp = reqwest::Client::new()
        .get(format!("{}/api/vault", h.base))
        .header("Origin", "app://obsidian.md")
        .send()
        .await
        .expect("send");
    let hdrs = resp.headers();
    assert_eq!(
        hdrs.get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("app://obsidian.md"),
        "内置 app:// scheme 回显原始 Origin"
    );
    assert_eq!(
        hdrs.get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert!(hdrs.get("access-control-allow-methods").is_some());
    assert!(hdrs.get("access-control-allow-headers").is_some());
}

#[tokio::test]
async fn cors_unknown_origin_gets_no_acao_but_still_allow_headers() {
    let h = Harness::new().await;
    let resp = reqwest::Client::new()
        .get(format!("{}/api/vault", h.base))
        .header("Origin", "https://evil.example.com")
        .send()
        .await
        .expect("send");
    let hdrs = resp.headers();
    assert!(
        hdrs.get("access-control-allow-origin").is_none(),
        "白名单未命中的 Origin 不应回显: {:?}",
        hdrs.get("access-control-allow-origin")
    );
    // Allow-Methods/Headers 仍恒带（Go 无条件写）。
    assert!(hdrs.get("access-control-allow-methods").is_some());
    assert!(hdrs.get("access-control-allow-headers").is_some());
}

#[tokio::test]
async fn no_token_returns_307() {
    let h = Harness::new().await;
    let body = h.get("/api/note?vault=obsidian&path=Folder/Seed.md", None, &[]).await;
    assert_eq!(body["code"], 307);
    assert_eq!(body["status"], false);
    assert_eq!(body["message"], "Not logged in. Please log in first.");
}

#[tokio::test]
async fn get_note_ok_and_content_from_disk() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["content"], NOTE_CONTENT);
    assert_eq!(body["data"]["path"], NOTE_PATH);
    assert_eq!(body["data"]["pathHash"], encode_hash32(NOTE_PATH));
    assert_eq!(body["data"]["createdAt"], "2026-01-01 00:00:00");
    assert!(body["data"].get("id").is_none());
    assert_eq!(body["data"]["fileLinks"], json!({}));
}

#[tokio::test]
async fn path_hash_can_be_supplied() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let ph = encode_hash32(NOTE_PATH);
    let body = h
        .get(
            &format!("/api/note?vault=obsidian&path=Folder/Seed.md&pathHash={ph}"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
}

#[tokio::test]
async fn read_only_scope_rejects_write_315() {
    let h = Harness::new().await;
    let tok = h.token(2);
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "New.md", "content": "x"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 315, "resp={body}");
    assert_eq!(body["message"], "Auth token Scope restricted");
    assert!(body["details"].as_str().unwrap().starts_with("Permission denied:"));
}

#[tokio::test]
async fn ws_only_scope_rejects_rest_315() {
    let h = Harness::new().await;
    let tok = h.token(3);
    let body = h
        .get("/api/note?vault=obsidian&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 315, "resp={body}");
}

#[tokio::test]
async fn client_mismatch_returns_314() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(body["details"], "Client mismatch");
}

#[tokio::test]
async fn ua_mismatch_returns_313() {
    let h = Harness::new().await;
    let tok = h.token(5);
    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("User-Agent", "curl/8.0")],
        )
        .await;
    assert_eq!(body["code"], 313, "resp={body}");
    assert_eq!(body["details"], "User-Agent mismatch");
}

/// IP 绑定不符 → 312。
///
/// 令牌 11 的 `bound_ip` 为 `10.0.0.1`；请求侧 IP 取 `X-Forwarded-For` 首段。
#[tokio::test]
async fn ip_mismatch_returns_312() {
    let h = Harness::new().await;
    let tok = h.token(11);

    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("X-Forwarded-For", "10.0.0.1")],
        )
        .await;
    assert_eq!(body["code"], 1, "IP 匹配时应放行：{body}");

    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("X-Forwarded-For", "192.168.1.7")],
        )
        .await;
    assert_eq!(body["code"], 312, "resp={body}");
    assert_eq!(body["details"], "IP mismatch");
}

#[tokio::test]
async fn rotated_nonce_returns_308() {
    let h = Harness::new().await;
    let tok = h.token(6);
    let body = h
        .get("/api/note?vault=obsidian&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 308, "resp={body}");
    assert_eq!(body["details"], "Token has been rotated");
}

/// 待办16：`expired_at IS NULL` 必须 310。
///
/// 依据 Go `token_service.go:482-499`：模型列是非指针 `time.Time`，NULL 扫为零值时间，
/// `time.Now().After(零值)` 恒 true，因此 NULL 等价于「已过期」，不是「永不过期」。
#[tokio::test]
async fn null_expired_at_returns_310() {
    let h = Harness::new().await;
    let tok = h.token(9);
    let body = h
        .get("/api/note?vault=obsidian&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 310, "resp={body}");
    assert_eq!(body["message"], "Auth token has expired");
}

#[tokio::test]
async fn past_expired_at_returns_310() {
    let h = Harness::new().await;
    let tok = h.token(10);
    let body = h
        .get("/api/note?vault=obsidian&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 310, "resp={body}");
}

/// traceId 语义对齐 Go：REST 中间件只读 `X-Trace-ID`（**不读** `X-Request-Id`）。
#[tokio::test]
async fn trace_id_http_reads_only_trace_id_header() {
    let h = Harness::new().await;
    let tok = h.token(1);

    // 同时带两个头时，REST 只认 X-Trace-ID（Go `internal/middleware/tracer.go`）。
    let (body, trace) = h
        .get_raw(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("x-request-id", "req-abc"), ("x-trace-id", "trace-zzz")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(trace, "trace-zzz", "REST 路径应取 X-Trace-ID");

    // 只带 X-Request-Id 时，Go 会忽略它并自行生成 traceId。
    let (_, trace) = h
        .get_raw(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("x-request-id", "req-only")],
        )
        .await;
    let (nanos, hex) = trace.split_once('-').expect("generated traceId shape");
    assert!(
        nanos.parse::<u128>().is_ok(),
        "缺 X-Trace-ID 时应自行生成而非回显 X-Request-Id"
    );
    assert_eq!(hex.len(), 8);

    let (_, trace) = h
        .get_raw(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("x-trace-id", "trace-zzz")],
        )
        .await;
    assert_eq!(trace, "trace-zzz", "带 X-Trace-ID 时原样回显");

    let (_, trace) = h
        .get_raw("/api/note?vault=obsidian&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    let (nanos, hex) = trace.split_once('-').expect("generated traceId shape");
    assert!(nanos.parse::<u128>().is_ok());
    assert_eq!(hex.len(), 8);
}

/// 缺正文文件时走 Go `AppError` 形状：HTTP 200、details 为数组、traceId 来自请求。
#[tokio::test]
async fn missing_content_file_returns_app_error_with_trace_id() {
    let h = Harness::new().await;
    let tok = h.token(1);
    std::fs::remove_file(h.cfg.note_content_path(UID, 1)).expect("rm content");
    let (body, trace) = h
        .get_raw(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&tok),
            &[("x-trace-id", "trace-missing")],
        )
        .await;
    assert_eq!(body["code"], 300, "resp={body}");
    assert!(body["details"].is_array(), "details 必须是数组");
    assert_eq!(body["traceId"], "trace-missing");
    assert_eq!(body["traceId"], trace);
}

#[tokio::test]
async fn missing_params_returns_305() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h.get("/api/note?vault=obsidian", Some(&tok), &[]).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "path is a required field");
    assert_eq!(body["data"], "[{\"path\":\"path is a required field\"}]");
}

#[tokio::test]
async fn unknown_note_returns_430() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .get("/api/note?vault=obsidian&path=Nope.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 430, "resp={body}");
    assert_eq!(body["message"], "Note does not exist");
}

#[tokio::test]
async fn unknown_vault_returns_420() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .get("/api/note?vault=missing&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 420, "resp={body}");
}

#[tokio::test]
async fn unknown_route_returns_304() {
    let h = Harness::new().await;
    let body = h.get("/api/does-not-exist", None, &[]).await;
    assert_eq!(body["code"], 304);
    assert_eq!(body["message"], "Not Found API");
}

/// 待办15：新建笔记 `version = 0`（Go `Create` 不递增），快照任务之后才置 1。
#[tokio::test]
async fn post_creates_note_on_disk_and_db() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let content = "新建正文\n";
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "Folder/New.md", "content": content}),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let id = body["data"]["id"].as_i64().expect("id");
    assert_eq!(body["data"]["version"], 0, "新建响应 version 必须为 0");
    assert_eq!(body["data"]["contentHash"], encode_hash32(content));
    assert_eq!(body["data"]["pathHash"], encode_hash32("Folder/New.md"));

    let p = h.cfg.note_content_path(UID, id);
    assert_eq!(std::fs::read_to_string(&p).expect("content.txt"), content);

    let pool = h.db.user(UID).await.expect("user db");
    let row = sqlx::query("SELECT path, content, content_hash, action, version FROM note WHERE id = ?")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("row");
    assert_eq!(row.get::<String, _>("path"), "Folder/New.md");
    assert_eq!(row.get::<String, _>("content"), "");
    assert_eq!(row.get::<String, _>("content_hash"), encode_hash32(content));
    assert_eq!(row.get::<String, _>("action"), "create");
    assert_eq!(row.get::<i64, _>("version"), 0);

    let got = h
        .get("/api/note?vault=obsidian&path=Folder/New.md", Some(&tok), &[])
        .await;
    assert_eq!(got["code"], 1, "resp={got}");
    assert_eq!(got["data"]["content"], content);
}

#[tokio::test]
async fn post_update_bumps_version_and_rewrites_file() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": NOTE_PATH, "content": "改后正文"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["id"], 1);
    assert_eq!(body["data"]["version"], 2);
    assert_eq!(body["data"]["createdAt"], "2026-01-01 00:00:00");
    assert_eq!(
        std::fs::read_to_string(h.cfg.note_content_path(UID, 1)).unwrap(),
        "改后正文"
    );
    let pool = h.db.user(UID).await.expect("user db");
    let row = sqlx::query("SELECT version FROM note WHERE id = 1")
        .fetch_one(&pool)
        .await
        .expect("row");
    assert_eq!(row.get::<i64, _>("version"), 2);
}

#[tokio::test]
async fn post_create_only_existing_returns_431() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": NOTE_PATH, "content": "x", "createOnly": true}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 431, "resp={body}");
}

#[tokio::test]
async fn post_traversal_path_returns_444() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "../escape.md", "content": "x"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 444, "resp={body}");
}

#[tokio::test]
async fn token_from_query_param_is_accepted() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = h
        .get(
            &format!("/api/note?vault=obsidian&path=Folder/Seed.md&token={tok}"),
            None,
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
}

#[tokio::test]
async fn post_body_vault_outside_whitelist_returns_315() {
    let h = Harness::new().await;
    let tok = h.token(7);
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "Escalate.md", "content": "x"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 315, "resp={body}");
    assert!(body["details"].as_str().unwrap().starts_with("Vault access restricted:"));
    let got = h
        .get("/api/note?vault=obsidian&path=Escalate.md", Some(&h.token(1)), &[])
        .await;
    assert_eq!(got["code"], 430, "resp={got}");
}

#[tokio::test]
async fn get_vault_wildcard_pattern_denied_315() {
    let h = Harness::new().await;
    let tok = h.token(8);
    let body = h
        .get("/api/note?vault=obsidian&path=Folder/Seed.md", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 315, "resp={body}");
}

#[tokio::test]
async fn version_endpoint_has_all_dto_keys() {
    let h = Harness::new().await;
    let body = h.get("/api/version", None, &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["versionIsNew"], false);
    assert!(body["data"]["versionHistory"].is_array());
    assert!(body["data"]["pluginVersionHistory"].is_array());
    assert_eq!(body["data"]["pluginVersionNewName"], "");
}

#[tokio::test]
async fn post_invalid_json_returns_305_shell_not_400() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = reqwest::Client::new()
        .post(format!("{}/api/note", h.base))
        .bearer_auth(&tok)
        .header("content-type", "application/json")
        .body("{bad")
        .send()
        .await
        .expect("send bad json");
    assert!(resp.status().is_success(), "status={}", resp.status());
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["code"], 305, "resp={body}");

    let valid = json!({"vault": "obsidian", "path": "NoCT.md", "content": "y"}).to_string();
    let resp = reqwest::Client::new()
        .post(format!("{}/api/note", h.base))
        .bearer_auth(&tok)
        .body(valid)
        .send()
        .await
        .expect("send no content-type");
    assert!(resp.status().is_success(), "status={}", resp.status());
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["code"], 1, "resp={body}");
}

#[tokio::test]
async fn supplied_wrong_path_hash_returns_430() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let wrong = encode_hash32("Some/Other.md");
    let body = h
        .get(
            &format!("/api/note?vault=obsidian&path=Folder/Seed.md&pathHash={wrong}"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(body["code"], 430, "resp={body}");
}

// ---------------------------------------------------------------------------
// 待办13：GET /api/vault、GET /api/notes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vault_list_matches_go_dto() {
    let h = Harness::new().await;
    let body = h.get("/api/vault", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    let list = body["data"].as_array().expect("data 应为数组");
    assert_eq!(list.len(), 1);
    let v = &list[0];
    assert_eq!(v["id"], 1);
    assert_eq!(v["vault"], VAULT);
    assert_eq!(v["noteCount"], 1);
    assert_eq!(v["noteSize"], 17);
    assert_eq!(v["fileCount"], 0);
    assert_eq!(v["fileSize"], 0);
    assert_eq!(v["size"], 17);
    // Go 侧时间格式为 `YYYY-MM-DD HH:MM`（无秒）
    assert_eq!(v["createdAt"], "2026-01-01 00:00");
    assert_eq!(v["updatedAt"], "2026-01-01 00:00");
}

#[tokio::test]
async fn vault_list_filtered_by_token_whitelist_not_315() {
    // 令牌 7 白名单为 othervault：列表是**过滤**，不是报错。
    let h = Harness::new().await;
    let body = h.get("/api/vault", Some(&h.token(7)), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert!(body.get("data").is_none(), "空列表时 data 缺省（Go omitempty）");
}

#[tokio::test]
async fn notes_list_paging_and_fields() {
    let h = Harness::new().await;
    let tok = h.token(1);
    for i in 0..4 {
        let path = format!("List/N{i}.md");
        let body = h
            .post(
                "/api/note",
                Some(&tok),
                json!({"vault": "obsidian", "path": path, "content": format!("body {i}")}),
                &[],
            )
            .await;
        assert_eq!(body["code"], 1, "resp={body}");
    }

    let body = h
        .get("/api/notes?vault=obsidian&page=1&pageSize=2", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["pager"]["page"], 1);
    assert_eq!(body["data"]["pager"]["pageSize"], 2);
    assert_eq!(body["data"]["pager"]["totalRows"], 5);
    assert_eq!(body["data"]["list"].as_array().unwrap().len(), 2);

    // 默认 pageSize=10
    let body = h.get("/api/notes?vault=obsidian", Some(&tok), &[]).await;
    assert_eq!(body["data"]["pager"]["pageSize"], 10);

    // 越界 pageSize 截到 100
    let body = h.get("/api/notes?vault=obsidian&pageSize=9999", Some(&tok), &[]).await;
    assert_eq!(body["data"]["pager"]["pageSize"], 100);

    // 关键字只走 path LIKE（searchMode=content 未实现，见模块 TODO）
    let body = h.get("/api/notes?vault=obsidian&keyword=List/N2", Some(&tok), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 1);

    // paths 精确列表
    let body = h
        .get("/api/notes?vault=obsidian&paths=List/N0.md,List/N1.md", Some(&tok), &[])
        .await;
    assert_eq!(body["data"]["pager"]["totalRows"], 2);

    // 排序白名单：sortBy=siz 非法回落 mtime
    let body = h
        .get("/api/notes?vault=obsidian&sortBy=siz&sortOrder=asc", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let first = &body["data"]["list"][0];
    assert!(first["path"].is_string());
}

#[tokio::test]
async fn notes_list_missing_vault_returns_305() {
    let h = Harness::new().await;
    let body = h.get("/api/notes", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "vault is a required field");
}

#[tokio::test]
async fn notes_list_unknown_vault_returns_420() {
    let h = Harness::new().await;
    let body = h.get("/api/notes?vault=nope", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 420, "resp={body}");
}

// ---------------------------------------------------------------------------
// 待办15：登录（DB bcrypt）与 441 开关
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_ok_issues_token_and_persists_row() {
    let h = Harness::new().await;
    let body = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({"credentials": "jau@example.com", "password": "s3cret-pw"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let token_id = body["data"]["tokenId"].as_i64().expect("tokenId");
    assert!(token_id > 0);
    assert_eq!(body["data"]["uid"], UID);
    assert_eq!(body["data"]["email"], "jau@example.com");
    assert_eq!(body["data"]["username"], "jau");
    let jwt = body["data"]["token"].as_str().expect("token").to_string();
    assert!(jwt.split('.').count() == 3, "JWT 形状");

    // 落库：scope/issue_type/expired_at 与 Go 一致
    let row = sqlx::query(
        "SELECT uid, scope, client_type, issue_type, status, expired_at, token_string
         FROM auth_token WHERE id = ?",
    )
    .bind(token_id)
    .fetch_one(&h.db.main)
    .await
    .expect("row");
    assert_eq!(row.get::<i64, _>("uid"), UID);
    assert_eq!(row.get::<String, _>("scope"), "p:rest c:webgui f:*");
    assert_eq!(row.get::<String, _>("client_type"), "webgui");
    assert_eq!(row.get::<i64, _>("issue_type"), 1);
    assert_eq!(row.get::<i64, _>("status"), 1);
    assert_eq!(row.get::<String, _>("token_string").len(), 16);

    // 用签发的 JWT 真调一次受保护端点
    let got = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            Some(&jwt),
            &[("x-client", "webgui")],
        )
        .await;
    assert_eq!(got["code"], 1, "resp={got}");
}

#[tokio::test]
async fn login_wrong_password_returns_402() {
    let h = Harness::new().await;
    let body = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({"credentials": "jau@example.com", "password": "wrong"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 402, "resp={body}");
    assert_eq!(body["message"], "Invalid username or password");
}

#[tokio::test]
async fn login_unknown_user_returns_402_not_403() {
    let h = Harness::new().await;
    let body = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({"credentials": "ghost@example.com", "password": "x"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 402, "resp={body}");
}

#[tokio::test]
async fn login_without_webgui_client_returns_314() {
    let h = Harness::new().await;
    let body = h
        .post(
            "/api/user/login",
            None,
            json!({"credentials": "jau@example.com", "password": "s3cret-pw"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(body["details"], "This action is restricted to webgui client only");
}

#[tokio::test]
async fn login_rotates_existing_token_when_token_id_given() {
    let h = Harness::new().await;
    let first = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({"credentials": "jau", "password": "s3cret-pw"}),
            &[],
        )
        .await;
    assert_eq!(first["code"], 1, "resp={first}");
    let token_id = first["data"]["tokenId"].as_i64().expect("tokenId");

    let second = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({"credentials": "jau", "password": "s3cret-pw", "tokenId": token_id}),
            &[],
        )
        .await;
    assert_eq!(second["code"], 1, "resp={second}");
    assert_eq!(second["data"]["tokenId"], token_id, "webgui 应轮转同一行");
}

#[tokio::test]
async fn basehash_conflict_off_by_default_on() {
    // 默认关闭：Go REST 不校验 baseHash，影子对拍需要逐字节一致。
    let h = Harness::new().await;
    let body = h
        .post(
            "/api/note",
            Some(&h.token(1)),
            json!({"vault": "obsidian", "path": NOTE_PATH, "content": "改", "baseHash": "deadbeef"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");

    // 打开开关后：基准哈希不符 → 441。
    let h = Harness::with_config(|mut c| {
        c.rest_basehash_conflict = true;
        c
    })
    .await;
    let body = h
        .post(
            "/api/note",
            Some(&h.token(1)),
            json!({"vault": "obsidian", "path": NOTE_PATH, "content": "改", "baseHash": "deadbeef"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 441, "resp={body}");
    assert_eq!(body["message"], "Destination note already exists");

    // 基准哈希相符 → 正常写入
    let right = encode_hash32(NOTE_CONTENT);
    let body = h
        .post(
            "/api/note",
            Some(&h.token(1)),
            json!({"vault": "obsidian", "path": NOTE_PATH, "content": "改2", "baseHash": right}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
}

// ---------------------------------------------------------------------------
// 待办15：note_history + snapshot.txt
// ---------------------------------------------------------------------------

async fn history_rows(h: &Harness, note_id: i64) -> Vec<(i64, String, String)> {
    let pool = h.db.history(UID).await.expect("history db");
    let rows = sqlx::query(
        "SELECT version, content_hash, content FROM note_history WHERE note_id = ? ORDER BY version",
    )
    .bind(note_id)
    .fetch_all(&pool)
    .await
    .expect("history rows");
    rows.into_iter()
        .map(|r| {
            (
                r.get::<i64, _>("version"),
                r.get::<String, _>("content_hash"),
                r.get::<String, _>("content"),
            )
        })
        .collect()
}

#[tokio::test]
async fn history_snapshot_written_once_per_content_change() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let content = "第一版\n";
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "Hist.md", "content": content}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let id = body["data"]["id"].as_i64().expect("id");

    // 首次快照：旧快照为空串 → 历史行 content 为空、version = 1。
    let wrote = fns_rust::history::process_now(&h.state, UID, id).await.expect("process");
    assert!(wrote);
    let rows = history_rows(&h, id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, 1);
    assert_eq!(rows[0].1, "", "首次快照的 content_hash 是空串（无上一版）");
    assert_eq!(rows[0].2, "");

    // 快照文件与笔记版本
    let snapshot = std::fs::read_to_string(h.cfg.note_snapshot_path(UID, id)).expect("snapshot");
    assert_eq!(snapshot, content);
    let pool = h.db.user(UID).await.expect("user db");
    let row = sqlx::query(
        "SELECT version, content_last_snapshot, content_last_snapshot_hash, content_hash
         FROM note WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("note row");
    assert_eq!(row.get::<i64, _>("version"), 1, "快照后 version = latest + 1");
    assert_eq!(row.get::<String, _>("content_last_snapshot"), "");

    // 内容未变：第二次不写历史
    let wrote = fns_rust::history::process_now(&h.state, UID, id).await.expect("process");
    assert!(!wrote);
    assert_eq!(history_rows(&h, id).await.len(), 1);

    // 内容变了：第二次历史行携带上一版快照正文
    let body = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "Hist.md", "content": "第二版\n"}),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let wrote = fns_rust::history::process_now(&h.state, UID, id).await.expect("process");
    assert!(wrote);
    let rows = history_rows(&h, id).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, 2);
    assert_eq!(rows[1].2, "第一版\n", "历史行 content 是上一版快照");
    let snapshot = std::fs::read_to_string(h.cfg.note_snapshot_path(UID, id)).expect("snapshot");
    assert_eq!(snapshot, "第二版\n");
}

#[tokio::test]
async fn history_timer_fires_and_coalesces() {
    // 延迟 150ms、抖动 0：连续两次写入应只落一条历史（后写覆盖前写）。
    let h = Harness::with_config(|mut c| {
        c.history_delay_ms = 150;
        c.history_jitter_max_ms = 0;
        c
    })
    .await;
    let tok = h.token(1);
    let first = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "Timer.md", "content": "v1"}),
            &[],
        )
        .await;
    assert_eq!(first["code"], 1);
    let id = first["data"]["id"].as_i64().expect("id");
    let second = h
        .post(
            "/api/note",
            Some(&tok),
            json!({"vault": "obsidian", "path": "Timer.md", "content": "v2"}),
            &[],
        )
        .await;
    assert_eq!(second["code"], 1);

    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    let rows = history_rows(&h, id).await;
    assert_eq!(rows.len(), 1, "两次写入只应有一条历史（合并）");
    assert_eq!(rows[0].0, 1);
}

// ---------------------------------------------------------------------------
// 待办14：WebSocket
// ---------------------------------------------------------------------------

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as WsMessage;

async fn ws_connect(
    h: &Harness,
) -> tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
> {
    let (stream, _) = tokio_tungstenite::connect_async(h.ws_url())
        .await
        .expect("ws connect");
    stream
}

async fn next_text(
    stream: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> String {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("ws timeout")
            .expect("ws closed")
            .expect("ws error");
        match msg {
            WsMessage::Text(t) => return t.to_string(),
            WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
            other => panic!("unexpected ws message: {other:?}"),
        }
    }
}

fn split_frame(resp: &str) -> (&str, Value) {
    let (action, payload) =
        resp.split_once('|').unwrap_or_else(|| panic!("not a frame: {resp}"));
    (
        action,
        serde_json::from_str(payload)
            .unwrap_or_else(|e| panic!("bad json ({e}): {payload}")),
    )
}

/// 读取下一帧并返回 (action 归属字符串, 解析后的 body)，避免调用方持有临时 String 的借用。
async fn next_frame(
    stream: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> (String, Value) {
    let text = next_text(stream).await;
    let (action, body) = split_frame(&text);
    (action.to_string(), body)
}

#[tokio::test]
async fn ws_authorization_frame_and_client_info() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;

    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"), "resp={resp}");
    let body: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(body["code"], 1, "resp={body}");
    assert!(body["data"].get("version").is_some());

    stream
        .send(WsMessage::Text(
            r#"ClientInfo|{"name":"Obsidian","version":"1.0.0","type":"ObsidianPlugin","offlineSyncStrategy":"newTimeMerge","protobuf":false}"#
                .into(),
        ))
        .await
        .expect("send client info");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("ClientInfo|"), "resp={resp}");
    let body: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(body["code"], 1, "resp={body}");
    for key in [
        "githubAvailable",
        "versionIsNew",
        "versionNewName",
        "versionNewLink",
        "versionNewChangelog",
        "versionNewChangelogContent",
        "versionHistory",
        "pluginVersionIsNew",
        "pluginVersionNewName",
        "pluginVersionNewLink",
        "pluginVersionNewChangelog",
        "pluginVersionNewChangelogContent",
        "pluginVersionHistory",
    ] {
        assert!(body["data"].get(key).is_some(), "缺键 {key}: {body}");
    }
}

#[tokio::test]
async fn ws_unauthorized_first_frame_gets_error_then_close() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    stream
        .send(WsMessage::Text("Authorization|not-a-jwt".into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"), "resp={resp}");
    let body: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_ne!(body["code"], 1, "resp={body}");
}

/// 分批同步的**中间批次必须回 `NoteSyncBatchAck`**（Go `ws_note.go:756-759`）。
///
/// 此前 Rust 在 `batchIndex < totalBatches - 1` 时直接 `return Ok(())` 不回帧，
/// 「等 ack 再发下一批」的客户端会永久卡住（大库首同步的典型现象：毫无反应）。
#[tokio::test]
async fn ws_note_sync_multi_batch_replies_batch_ack() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"), "resp={resp}");

    // 第 1 批（0/2）：期望 NoteSyncBatchAck，而不是静默
    let batch0 = json!({
        "context": "ctxb",
        "vault": VAULT,
        "lastTime": 0,
        "batchIndex": 0,
        "totalBatches": 2,
        "notes": [],
        "delNotes": [],
        "missingNotes": [],
    });
    stream
        .send(WsMessage::Text(format!("NoteSync|{batch0}").into()))
        .await
        .expect("send batch 0");
    let resp = next_text(&mut stream).await;
    assert!(
        resp.starts_with("NoteSyncBatchAck|"),
        "中间批次必须回 ack，实际 resp={resp}"
    );
    let (_, ack) = split_frame(&resp);
    assert_eq!(ack["code"], 1, "ack={ack}");
    assert_eq!(ack["status"], true, "ack={ack}");
    assert_eq!(ack["data"]["batchIndex"], 0, "ack={ack}");
    assert_eq!(ack["data"]["context"], "ctxb", "ack={ack}");
    // vault / context 在顶层，与 Go 的 WithVault/WithContext 一致
    assert_eq!(ack["vault"], VAULT, "ack={ack}");
    assert_eq!(ack["context"], "ctxb", "ack={ack}");

    // 最后一批（1/2）：合并后进入正常流程，回 NoteSyncEnd
    let batch1 = json!({
        "context": "ctxb",
        "vault": VAULT,
        "lastTime": 0,
        "batchIndex": 1,
        "totalBatches": 2,
        "notes": [],
        "delNotes": [],
        "missingNotes": [],
    });
    stream
        .send(WsMessage::Text(format!("NoteSync|{batch1}").into()))
        .await
        .expect("send batch 1");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("NoteSyncEnd|"), "resp={resp}");
}

#[tokio::test]
async fn ws_note_sync_then_page_ack_downloads_content() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"));

    // 全量：客户端没有任何笔记，服务端 1 篇 → 队列里一条 NoteSyncModify
    stream
        .send(WsMessage::Text(
            r#"NoteSync|{"context":"ctx1","vault":"obsidian","lastTime":0,"batchIndex":0,"totalBatches":1,"notes":[],"delNotes":[],"missingNotes":[]}"#
                .into(),
        ))
        .await
        .expect("send note sync");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("NoteSyncEnd|"), "resp={resp}");
    let end: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(end["code"], 1, "resp={end}");
    assert_eq!(end["data"]["needModifyCount"], 1);
    assert_eq!(end["vault"], "obsidian");
    assert_eq!(end["context"], "ctx1");

    // 拉第一页（stop-and-wait：pageIndex=-1 表示首拉）
    stream
        .send(WsMessage::Text(
            r#"NoteSyncPageAck|{"context":"ctx1","pageIndex":-1}"#.into(),
        ))
        .await
        .expect("send page ack");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("NoteSyncPage|"), "resp={resp}");
    let meta: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(meta["data"]["pageIndex"], 0);
    assert_eq!(meta["data"]["totalCount"], 1);

    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("NoteSyncModify|"), "resp={resp}");
    let item: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(item["code"], 1, "resp={item}");
    assert_eq!(item["data"]["path"], NOTE_PATH);
    assert_eq!(item["data"]["content"], NOTE_CONTENT, "正文应懒加载回填");
}

#[tokio::test]
async fn ws_write_actions_rejected_explicitly() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    // NoteModify 已实现：合法载荷必须成功（回 NoteModifyAck）。
    let new_content = "# seed\n\n写通道测试。\n";
    let payload = json!({
        "vault": VAULT,
        "path": NOTE_PATH,
        "pathHash": encode_hash32(NOTE_PATH),
        "content": new_content,
        "contentHash": encode_hash32(new_content),
        "baseHash": encode_hash32(NOTE_CONTENT),
        "mtime": 1700000005000i64,
        "ctime": 1700000000000i64,
        "context": "ctxw",
    });
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "NoteModifyAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    // 仍未实现的写类 action 仍明确拒绝。
    // 注：Setting* 由 ws_setting 实现、Folder* 由 ws_folder 实现、File* 由 ws_file 实现，
    // 均已不在拒列表。`FileModify` 是 Go 侧**不存在**的 action（附件写走 FileUploadCheck
    // + `00` 二进制分片），Rust 保留它作为「未知写 action」的兜底路径。
    for action in ["FileModify"] {
        stream
            .send(WsMessage::Text(format!("{action}|{{\"vault\":\"obsidian\"}}").into()))
            .await
            .expect("send write action");
        let resp = next_text(&mut stream).await;
        let (frame_action, body) = split_frame(&resp);
        assert_eq!(frame_action, action, "resp={resp}");
        assert_eq!(body["code"], 300, "resp={body}");
        assert!(
            body["details"]
                .as_str()
                .unwrap_or("")
                .contains("read-only shadow"),
            "resp={body}"
        );
    }
}

#[tokio::test]
async fn ws_note_modify_increments_version() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    let new_content = format!("{NOTE_CONTENT}增量。\n");
    let payload = json!({
        "vault": VAULT,
        "path": NOTE_PATH,
        "pathHash": encode_hash32(NOTE_PATH),
        "content": new_content,
        "contentHash": encode_hash32(&new_content),
        "baseHash": encode_hash32(NOTE_CONTENT),
        "mtime": 1700000006000i64,
        "ctime": 1700000000000i64,
        "context": "ctxver",
    });
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "NoteModifyAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    let tok = h.token(1);
    let body = h
        .get(
            &format!("/api/note?vault={VAULT}&path={NOTE_PATH}"),
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["content"], new_content);
    assert_eq!(
        body["data"]["version"], 2,
        "种子 version=1，内容写入后应递增到 2；resp={body}"
    );
}

#[tokio::test]
async fn ws_note_delete_soft_deletes_then_get_430() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    let payload = json!({
        "vault": VAULT,
        "path": NOTE_PATH,
        "pathHash": encode_hash32(NOTE_PATH),
        "context": "ctxdel",
    });
    stream
        .send(WsMessage::Text(format!("NoteDelete|{payload}").into()))
        .await
        .expect("send note delete");
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "NoteDeleteAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    // 软删除：REST 非回收站查询 → 430。
    let tok = h.token(1);
    let body = h
        .get(
            &format!("/api/note?vault={VAULT}&path={NOTE_PATH}"),
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(body["code"], 430, "resp={body}");

    // DB 行保留但 action='delete'、rename=0（正文文件保留）。
    let pool = h.db.user(UID).await.expect("user db");
    let (action, rename): (String, i64) =
        sqlx::query_as("SELECT action, rename FROM note WHERE id = 1")
            .fetch_one(&pool)
            .await
            .expect("query note");
    assert_eq!(action, "delete");
    assert_eq!(rename, 0);
    assert!(h.cfg.note_content_path(UID, 1).exists(), "正文文件应保留");
}

#[tokio::test]
async fn ws_note_rename_moves_old_to_new() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    let new_path = "Folder/Renamed.md";
    let payload = json!({
        "vault": VAULT,
        "path": new_path,
        "pathHash": encode_hash32(new_path),
        "oldPath": NOTE_PATH,
        "oldPathHash": encode_hash32(NOTE_PATH),
        "context": "ctxren",
    });
    stream
        .send(WsMessage::Text(format!("NoteRename|{payload}").into()))
        .await
        .expect("send note rename");
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "NoteRenameAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    let tok = h.token(1);
    let old = h
        .get(
            &format!("/api/note?vault={VAULT}&path={NOTE_PATH}"),
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(old["code"], 430, "旧路径应不可读；resp={old}");

    let new = h
        .get(
            &format!("/api/note?vault={VAULT}&path={new_path}"),
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(new["code"], 1, "新路径应可读；resp={new}");
    assert_eq!(new["data"]["path"], new_path);
    assert_eq!(new["data"]["content"], NOTE_CONTENT);
    assert_eq!(new["data"]["version"], 1, "重命名保留原 version；resp={new}");
}

#[tokio::test]
async fn ws_note_write_permission_denied_315_then_repush() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    // 令牌 12：p:ws + f:note_r，缺少 note_w → 逐消息 RBAC 应拒绝。
    let jwt = h.token(12);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "Authorization", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    let payload = json!({
        "vault": VAULT,
        "path": NOTE_PATH,
        "pathHash": encode_hash32(NOTE_PATH),
        "content": "# seed\n\n无权限写入。\n",
        "contentHash": encode_hash32("# seed\n\n无权限写入。\n"),
        "baseHash": encode_hash32(NOTE_CONTENT),
        "mtime": 1700000007000i64,
        "ctime": 1700000000000i64,
        "context": "ctxdeny",
    });
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");

    // 1) 315 到 NoteModifyAck。
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "NoteModifyAck", "resp={resp}");
    assert_eq!(body["code"], 315, "resp={body}");
    assert!(
        body["details"]
            .as_str()
            .unwrap_or("")
            .contains("Permission denied: Folder/Seed.md"),
        "resp={body}"
    );

    // 2) 内联 re-push：发服务端当前 NoteSyncModify。
    let resp = next_text(&mut stream).await;
    let (frame_action, body) = split_frame(&resp);
    assert_eq!(frame_action, "NoteSyncModify", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["path"], NOTE_PATH);
    assert_eq!(body["data"]["content"], NOTE_CONTENT);
}

#[tokio::test]
async fn ws_note_sync_requires_vault() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    stream
        .send(WsMessage::Text(
            r#"NoteSync|{"context":"ctx2","vault":"","lastTime":0}"#.into(),
        ))
        .await
        .expect("send note sync");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("NoteSync|"), "resp={resp}");
    let body: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(body["code"], 305, "resp={body}");
    // 载荷形状钉住（REMAINING-GAPS.md 技术债 #6「同批审计发现」）：
    // Go 侧 `NoteSync` 走 `pkg/app/websocket.go:476` 的 `BindAndValidWithAction`，
    // `NoteSyncRequest.Vault` 带 `json:"vault"`（`internal/dto/note_dto.go:155`）→
    // `data` = `[{"vault":"vault为必填字段"}]`、`details` = `vault为必填字段`。
    // 本仓库这里是**手写**的大写 `Key`/`Message` 载荷，与 Go 确有差异，但**保留不修**：
    // 插件只把 `details` 归一化成字符串提示、不解析 `data` 的键，WebGUI 不消费 WS 错误载荷。
    // 若哪天决定对齐 Go，改这里的两条断言 + 改 `src/ws.rs` 的手写载荷。
    assert_eq!(body["details"], "Vault为必填字段", "resp={body}");
    assert_eq!(
        body["data"],
        r#"[{"Key":"Vault","Message":"Vault为必填字段"}]"#,
        "resp={body}"
    );
}

/// `FolderSync` 缺 `vault` 的载荷形状钉住（同上，与 Go 的 `[{"vault":…}]` 有差异、保留）。
/// 注意本仓库这处的 `data` 是「数组里套了一个 JSON 文本字符串」，
/// 与 `NoteSync` 那处的「数组里套对象」也不一致——两者都不改（无客户端依赖）。
#[tokio::test]
async fn ws_folder_sync_requires_vault() {
    let h = Harness::new().await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    stream
        .send(WsMessage::Text(
            r#"FolderSync|{"context":"cf","vault":""}"#.into(),
        ))
        .await
        .expect("send folder sync");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("FolderSync|"), "resp={resp}");
    let body: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "Vault为必填字段", "resp={body}");
    assert_eq!(
        body["data"],
        r#"["{\"Key\":\"Vault\",\"Message\":\"Vault为必填字段\"}"]"#,
        "resp={body}"
    );
}

/// 待办14 心跳：`ws_ping_interval_secs` 到期必须发 Ping 控制帧。
#[tokio::test]
async fn ws_sends_periodic_ping() {
    let h = Harness::with_config(|mut c| {
        c.ws_ping_interval_secs = 1;
        c
    })
    .await;
    let mut stream = ws_connect(&h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let _ = next_text(&mut stream).await;

    let mut saw_ping = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(std::time::Duration::from_secs(3), stream.next()).await {
            Ok(Some(Ok(WsMessage::Ping(_)))) => {
                saw_ping = true;
                break;
            }
            Ok(Some(Ok(_))) => continue,
            _ => break,
        }
    }
    assert!(saw_ping, "1s 间隔内应收到 Ping 控制帧");
}

// ---------------------------------------------------------------------------
// 语言协商（对齐 Go `pkg/code/lang.go` + `internal/middleware/lang.go`）
//
// 生产实例实测（2026-12-11）：
// - 无 lang：业务码文案英文、字段文案英文；
// - `lang: zh-cn`（→`zh_cn`）：业务码文案中文、字段文案**仍英文**；
// - `lang: zh`：业务码文案英文（`zh` 不在支持列表，全局回落 en）、字段文案中文。
// ---------------------------------------------------------------------------

#[tokio::test]
async fn lang_default_is_english() {
    let h = Harness::new().await;
    let body = h.get("/api/note?vault=obsidian&path=Folder/Seed.md", None, &[]).await;
    assert_eq!(body["code"], 307);
    assert_eq!(body["message"], "Not logged in. Please log in first.");
}

#[tokio::test]
async fn lang_zh_cn_switches_code_message_only() {
    let h = Harness::new().await;
    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            None,
            &[("lang", "zh-cn")],
        )
        .await;
    assert_eq!(body["code"], 307);
    assert_eq!(body["message"], "尚未登录,请先登录");

    // 同一请求下字段文案仍是英文（translator 只注册了 en/zh，zh_cn 不命中）。
    let body = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({}),
            &[("lang", "zh-cn")],
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["message"], "参数验证失败");
    assert_eq!(
        body["details"],
        "credentials is a required field,password is a required field"
    );
    assert_eq!(
        body["data"],
        r#"[{"credentials":"credentials is a required field"},{"password":"password is a required field"}]"#
    );
}

#[tokio::test]
async fn lang_zh_switches_field_message_only() {
    let h = Harness::new().await;
    let body = h
        .post(
            "/api/user/login?client=webgui",
            None,
            json!({}),
            &[("lang", "zh")],
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    // `zh` 不在业务码支持列表 → 业务码文案回落英文。
    assert_eq!(body["message"], "Invalid Params");
    assert_eq!(body["details"], "credentials为必填字段,password为必填字段");
}

#[tokio::test]
async fn lang_query_param_beats_header() {
    let h = Harness::new().await;
    let body = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md&lang=zh-cn",
            None,
            &[("lang", "en")],
        )
        .await;
    assert_eq!(body["code"], 307);
    assert_eq!(body["message"], "尚未登录,请先登录", "query lang 优先生效");
}

#[tokio::test]
async fn lang_zh_cn_scope_is_per_request_not_global() {
    // 并发/顺序混合语言：每次请求独立，不残留（Go 的全局变量在并发下会互相污染，
    // 此处为刻意修正的行为，见 src/i18n.rs 模块文档）。
    let h = Harness::new().await;
    let zh = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            None,
            &[("lang", "zh-cn")],
        )
        .await;
    assert_eq!(zh["message"], "尚未登录,请先登录");
    let en = h
        .get("/api/note?vault=obsidian&path=Folder/Seed.md", None, &[])
        .await;
    assert_eq!(en["message"], "Not logged in. Please log in first.");
    let unknown = h
        .get(
            "/api/note?vault=obsidian&path=Folder/Seed.md",
            None,
            &[("lang", "zh_tw")],
        )
        .await;
    assert_eq!(unknown["message"], "Not logged in. Please log in first.");
}

/// 空结果时 `list` 必须是 JSON `null`（Go 的 nil slice），不是 `[]`。
#[tokio::test]
async fn notes_list_empty_is_null_not_empty_array() {
    let h = Harness::new().await;
    let body = h
        .get(
            "/api/notes?vault=obsidian&keyword=no-such-path-anywhere",
            Some(&h.token(1)),
            &[],
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert!(body["data"]["list"].is_null(), "resp={body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 0);
}

// ---------------------------------------------------------------------------
// P0-2：REST 笔记写端点 + P0-3：REST 写入广播 WS
// ---------------------------------------------------------------------------

/// 完成 WS 鉴权并消费 `Authorization|` 回执，返回可继续读帧的连接。
async fn ws_ready(
    h: &Harness,
    token_id: i64,
) -> tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
> {
    let mut stream = ws_connect(h).await;
    let jwt = h.token(token_id);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let ack = next_text(&mut stream).await;
    let (action, body) = split_frame(&ack);
    assert_eq!(action, "Authorization", "ack={ack}");
    assert_eq!(body["code"], 1, "ack={body}");
    stream
}

/// 便捷构造写端点的公共请求体。
fn wp(path: &str) -> Value {
    json!({ "vault": VAULT, "path": path, "pathHash": encode_hash32(path) })
}

/// GET 一条笔记（带 client 头），返回响应体。
async fn get_note_body(h: &Harness, path: &str) -> Value {
    h.get(
        &format!("/api/note?vault={VAULT}&path={path}"),
        Some(&h.token(1)),
        &[("x-client", "ObsidianPlugin")],
    )
    .await
}

/// 断言广播帧是规范 `NoteSyncModify`（与 WS 下行同形状）。
fn assert_sync_modify_shape(frame: &str, expect_path: &str, expect_content: &str) {
    let (action, body) = split_frame(frame);
    assert_eq!(action, "NoteSyncModify", "frame={frame}");
    assert_eq!(body["code"], 1, "frame={frame}");
    assert_eq!(body["status"], true, "frame={frame}");
    assert_eq!(body["message"], "Success", "frame={frame}");
    assert_eq!(body["vault"], VAULT, "frame={frame}");
    let d = &body["data"];
    // 与 ws.rs::note_sync_modify_data / WS 下行完全一致的键集合。
    for key in ["path", "pathHash", "content", "contentHash", "ctime", "mtime", "lastTime"] {
        assert!(d.get(key).is_some(), "missing {key} in {frame}");
    }
    assert_eq!(d["path"], expect_path, "frame={frame}");
    assert_eq!(d["content"], expect_content, "frame={frame}");
    assert_eq!(d["contentHash"], encode_hash32(expect_content), "frame={frame}");
}

#[tokio::test]
async fn rest_post_note_broadcasts_sync_modify_to_other_ws_clients() {
    let h = Harness::new().await;
    // 两个独立 WS 连接（模拟两台设备），同 uid、均鉴权成功。
    let mut ws1 = ws_ready(&h, 3).await;
    let mut ws2 = ws_ready(&h, 3).await;

    let path = "Folder/Broadcast.md";
    let content = "# from REST\n";
    let body = json!({
        "vault": VAULT,
        "path": path,
        "content": content,
        "contentHash": encode_hash32(content),
    });
    let resp = h.post("/api/note", Some(&h.token(1)), body, &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["content"], content);

    // 两条 WS 连接都应收到 NoteSyncModify（REST 无「自身连接」可排除 → 扇出全部）。
    let f1 = next_text(&mut ws1).await;
    let f2 = next_text(&mut ws2).await;
    assert_sync_modify_shape(&f1, path, content);
    assert_sync_modify_shape(&f2, path, content);
}

#[tokio::test]
async fn rest_write_endpoints_broadcast_sync_actions() {
    let h = Harness::new().await;
    let mut ws = ws_ready(&h, 3).await;

    // append → NoteSyncModify
    let append = json!({
        "vault": VAULT, "path": NOTE_PATH,
        "pathHash": encode_hash32(NOTE_PATH), "content": "\nAPPENDED\n",
    });
    let resp = h.post("/api/note/append", Some(&h.token(1)), append, &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let frame = next_text(&mut ws).await;
    let (action, body) = split_frame(&frame);
    assert_eq!(action, "NoteSyncModify", "frame={frame}");
    assert_eq!(body["vault"], VAULT);
    assert!(body["data"]["content"].as_str().unwrap().ends_with("APPENDED\n"));

    // delete → NoteSyncDelete
    let resp = h
        .delete("/api/note", Some(&h.token(1)), Some(wp(NOTE_PATH)))
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let frame = next_text(&mut ws).await;
    let (action, body) = split_frame(&frame);
    assert_eq!(action, "NoteSyncDelete", "frame={frame}");
    assert_eq!(body["vault"], VAULT);
    assert_eq!(body["data"]["path"], NOTE_PATH);

    // restore → NoteSyncModify
    let resp = h
        .put(
            "/api/note/restore",
            Some(&h.token(1)),
            Some(wp(NOTE_PATH)),
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let frame = next_text(&mut ws).await;
    let (action, body) = split_frame(&frame);
    assert_eq!(action, "NoteSyncModify", "frame={frame}");
    assert_eq!(body["vault"], VAULT);

    // rename → NoteSyncRename
    let new_path = "Folder/Renamed.md";
    let ren = json!({
        "vault": VAULT, "path": new_path, "pathHash": encode_hash32(new_path),
        "oldPath": NOTE_PATH, "oldPathHash": encode_hash32(NOTE_PATH),
    });
    let resp = h
        .post("/api/note/rename", Some(&h.token(1)), ren, &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let frame = next_text(&mut ws).await;
    let (action, body) = split_frame(&frame);
    assert_eq!(action, "NoteSyncRename", "frame={frame}");
    assert_eq!(body["vault"], VAULT);
    assert_eq!(body["data"]["path"], new_path);
    assert_eq!(body["data"]["oldPath"], NOTE_PATH);
}

// ---- DELETE /api/note ----------------------------------------------------

#[tokio::test]
async fn delete_note_soft_deletes_and_preserves_content() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h
        .delete("/api/note", Some(&tok), Some(wp(NOTE_PATH)))
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["status"], true);
    assert_eq!(resp["data"]["path"], NOTE_PATH);

    // 回收站外查不到（430）。
    let get = get_note_body(&h, NOTE_PATH).await;
    assert_eq!(get["code"], 430, "resp={get}");
    // 回收站内可查到（isRecycle=1）。
    let recycle = h
        .get(
            &format!("/api/note?vault={VAULT}&path={NOTE_PATH}&isRecycle=1"),
            Some(&tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(recycle["code"], 1, "resp={recycle}");
    assert_eq!(recycle["data"]["content"], NOTE_CONTENT);

    let pool = h.db.user(UID).await.expect("user db");
    let (action, rename): (String, i64) =
        sqlx::query_as("SELECT action, rename FROM note WHERE id = 1")
            .fetch_one(&pool)
            .await
            .expect("query note");
    assert_eq!(action, "delete");
    assert_eq!(rename, 0);
    assert!(h.cfg.note_content_path(UID, 1).exists(), "正文应保留");
}

#[tokio::test]
async fn delete_note_unknown_returns_430_app_shape() {
    let h = Harness::new().await;
    let missing = wp("No/Such.md");
    let resp = h
        .delete("/api/note", Some(&h.token(1)), Some(missing))
        .await;
    assert_eq!(resp["code"], 430, "resp={resp}");
    assert!(resp.get("status").is_none(), "430 走 AppError 形状，无 status；resp={resp}");
    assert!(resp.get("traceId").is_some(), "AppError 应带 traceId；resp={resp}");
}

#[tokio::test]
async fn delete_note_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let resp = h
        .delete("/api/note", Some(&h.token(2)), Some(wp(NOTE_PATH)))
        .await;
    assert_eq!(resp["code"], 315, "resp={resp}");
    assert_eq!(resp["status"], false, "315 走 Res 形状；resp={resp}");
}

#[tokio::test]
async fn delete_note_query_params_accepted() {
    let h = Harness::new().await;
    // DELETE 的 swagger 标注 query 参数；验证 query-only 也能工作。
    let resp = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/note?vault={VAULT}&path={NOTE_PATH}"),
            Some(&h.token(1)),
            None,
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
}

// ---- PUT /api/note/restore ----------------------------------------------

#[tokio::test]
async fn restore_note_roundtrip() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let d = h.delete("/api/note", Some(&tok), Some(wp(NOTE_PATH))).await;
    assert_eq!(d["code"], 1, "resp={d}");
    let r = h
        .put("/api/note/restore", Some(&tok), Some(wp(NOTE_PATH)))
        .await;
    assert_eq!(r["code"], 1, "resp={r}");
    assert_eq!(r["data"]["path"], NOTE_PATH);
    let get = get_note_body(&h, NOTE_PATH).await;
    assert_eq!(get["code"], 1, "resp={get}");
    assert_eq!(get["data"]["content"], NOTE_CONTENT);
}

#[tokio::test]
async fn restore_note_not_in_recycle_returns_430() {
    let h = Harness::new().await;
    let r = h
        .put("/api/note/restore", Some(&h.token(1)), Some(wp(NOTE_PATH)))
        .await;
    assert_eq!(r["code"], 430, "resp={r}");
}

#[tokio::test]
async fn restore_note_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let r = h
        .put("/api/note/restore", Some(&h.token(2)), Some(wp(NOTE_PATH)))
        .await;
    assert_eq!(r["code"], 315, "resp={r}");
}

// ---- PATCH /api/note/frontmatter ----------------------------------------

#[tokio::test]
async fn patch_frontmatter_updates_and_removes_fields() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let fm_note = "Folder/FM.md";
    let original = "---\ntitle: Old\ntags:\n  - a\n---\n# Body\n";
    let create = json!({
        "vault": VAULT, "path": fm_note, "content": original,
        "contentHash": encode_hash32(original),
    });
    let c = h.post("/api/note", Some(&tok), create, &[]).await;
    assert_eq!(c["code"], 1, "resp={c}");

    let patch = json!({
        "vault": VAULT, "path": fm_note, "pathHash": encode_hash32(fm_note),
        "updates": { "title": "New", "draft": true },
        "remove": ["tags"],
    });
    let p = h
        .patch("/api/note/frontmatter", Some(&tok), Some(patch))
        .await;
    assert_eq!(p["code"], 1, "resp={p}");

    let get = get_note_body(&h, fm_note).await;
    let content = get["data"]["content"].as_str().unwrap();
    assert!(content.contains("title: New"), "content={content}");
    assert!(content.contains("draft: true"), "content={content}");
    assert!(!content.contains("tags:"), "tags 应被移除；content={content}");
    assert!(content.contains("# Body"), "正文应保留；content={content}");
    assert_eq!(get["data"]["contentHash"], encode_hash32(content));
}

#[tokio::test]
async fn patch_frontmatter_unknown_returns_430() {
    let h = Harness::new().await;
    let p = json!({
        "vault": VAULT, "path": "No/Such.md", "updates": {"a": 1},
    });
    let resp = h
        .patch("/api/note/frontmatter", Some(&h.token(1)), Some(p))
        .await;
    assert_eq!(resp["code"], 430, "resp={resp}");
}

#[tokio::test]
async fn patch_frontmatter_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let p = json!({ "vault": VAULT, "path": NOTE_PATH, "updates": {"a": 1} });
    let resp = h
        .patch("/api/note/frontmatter", Some(&h.token(2)), Some(p))
        .await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

// ---- POST /api/note/append & prepend ------------------------------------

#[tokio::test]
async fn append_note_appends_content() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let a = json!({
        "vault": VAULT, "path": NOTE_PATH, "pathHash": encode_hash32(NOTE_PATH),
        "content": "\nTAIL\n",
    });
    let resp = h.post("/api/note/append", Some(&tok), a, &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let get = get_note_body(&h, NOTE_PATH).await;
    assert_eq!(
        get["data"]["content"],
        format!("{NOTE_CONTENT}\nTAIL\n")
    );
    assert_eq!(get["data"]["version"], 2, "内容变更应递增 version；resp={get}");
}

#[tokio::test]
async fn append_note_missing_content_returns_305() {
    let h = Harness::new().await;
    let a = json!({ "vault": VAULT, "path": NOTE_PATH, "pathHash": encode_hash32(NOTE_PATH) });
    let resp = h.post("/api/note/append", Some(&h.token(1)), a, &[]).await;
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["status"], false);
}

#[tokio::test]
async fn append_note_unknown_returns_430() {
    let h = Harness::new().await;
    let a = json!({ "vault": VAULT, "path": "No/Such.md", "content": "x" });
    let resp = h.post("/api/note/append", Some(&h.token(1)), a, &[]).await;
    assert_eq!(resp["code"], 430, "resp={resp}");
}

#[tokio::test]
async fn append_note_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let a = json!({ "vault": VAULT, "path": NOTE_PATH, "content": "x" });
    let resp = h.post("/api/note/append", Some(&h.token(2)), a, &[]).await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

#[tokio::test]
async fn prepend_note_preserves_frontmatter() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let fm = "Folder/Prepend.md";
    let original = "---\ntitle: T\n---\nBODY\n";
    let create = json!({ "vault": VAULT, "path": fm, "content": original, "contentHash": encode_hash32(original) });
    let c = h.post("/api/note", Some(&tok), create, &[]).await;
    assert_eq!(c["code"], 1, "resp={c}");
    let pre = json!({
        "vault": VAULT, "path": fm, "pathHash": encode_hash32(fm), "content": "HEAD\n",
    });
    let p = h.post("/api/note/prepend", Some(&tok), pre, &[]).await;
    assert_eq!(p["code"], 1, "resp={p}");
    let get = get_note_body(&h, fm).await;
    let content = get["data"]["content"].as_str().unwrap();
    assert!(content.starts_with("---\ntitle: T\n---\nHEAD\nBODY\n"), "content={content}");
}

#[tokio::test]
async fn prepend_note_unknown_returns_430() {
    let h = Harness::new().await;
    let pre = json!({ "vault": VAULT, "path": "No/Such.md", "content": "x" });
    let resp = h.post("/api/note/prepend", Some(&h.token(1)), pre, &[]).await;
    assert_eq!(resp["code"], 430, "resp={resp}");
}

// ---- POST /api/note/replace ---------------------------------------------

#[tokio::test]
async fn replace_note_plain_all_returns_match_count() {
    let h = Harness::new().await;
    let tok = h.token(1);
    // 造含两处 "seed" 的笔记。
    let path = "Folder/Repl.md";
    let original = "seed one\nseed two\n";
    let create = json!({ "vault": VAULT, "path": path, "content": original, "contentHash": encode_hash32(original) });
    let c = h.post("/api/note", Some(&tok), create, &[]).await;
    assert_eq!(c["code"], 1, "resp={c}");
    let rep = json!({
        "vault": VAULT, "path": path, "pathHash": encode_hash32(path),
        "find": "seed", "replace": "PLANT", "all": true,
    });
    let r = h.post("/api/note/replace", Some(&tok), rep, &[]).await;
    assert_eq!(r["code"], 1, "resp={r}");
    assert_eq!(r["data"]["matchCount"], 2, "resp={r}");
    let get = get_note_body(&h, path).await;
    assert_eq!(get["data"]["content"], "PLANT one\nPLANT two\n");
}

#[tokio::test]
async fn replace_note_regex_first_only() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let rep = json!({
        "vault": VAULT, "path": NOTE_PATH, "pathHash": encode_hash32(NOTE_PATH),
        "find": "正.样本", "replace": "X", "regex": true, "all": false,
    });
    let r = h.post("/api/note/replace", Some(&tok), rep, &[]).await;
    assert_eq!(r["code"], 1, "resp={r}");
    assert_eq!(r["data"]["matchCount"], 1, "resp={r}");
    let get = get_note_body(&h, NOTE_PATH).await;
    assert_eq!(get["data"]["content"], "# seed\n\nX。\n");
}

#[tokio::test]
async fn replace_note_no_match_fail_returns_442() {
    let h = Harness::new().await;
    let rep = json!({
        "vault": VAULT, "path": NOTE_PATH, "pathHash": encode_hash32(NOTE_PATH),
        "find": "NO-SUCH-TEXT", "replace": "X", "failIfNoMatch": true,
    });
    let r = h.post("/api/note/replace", Some(&h.token(1)), rep, &[]).await;
    assert_eq!(r["code"], 442, "resp={r}");
}

#[tokio::test]
async fn replace_note_invalid_regex_returns_443() {
    let h = Harness::new().await;
    let rep = json!({
        "vault": VAULT, "path": NOTE_PATH, "pathHash": encode_hash32(NOTE_PATH),
        "find": "[", "replace": "X", "regex": true,
    });
    let r = h.post("/api/note/replace", Some(&h.token(1)), rep, &[]).await;
    assert_eq!(r["code"], 443, "resp={r}");
}

#[tokio::test]
async fn replace_note_unknown_returns_430() {
    let h = Harness::new().await;
    let rep = json!({ "vault": VAULT, "path": "No/Such.md", "find": "a", "replace": "b" });
    let r = h.post("/api/note/replace", Some(&h.token(1)), rep, &[]).await;
    assert_eq!(r["code"], 430, "resp={r}");
}

#[tokio::test]
async fn replace_note_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let rep = json!({ "vault": VAULT, "path": NOTE_PATH, "find": "a", "replace": "b" });
    let r = h.post("/api/note/replace", Some(&h.token(2)), rep, &[]).await;
    assert_eq!(r["code"], 315, "resp={r}");
}

// ---- POST /api/note/rename ----------------------------------------------

#[tokio::test]
async fn rename_note_moves_old_to_new() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let new_path = "Folder/New.md";
    let ren = json!({
        "vault": VAULT, "path": new_path, "pathHash": encode_hash32(new_path),
        "oldPath": NOTE_PATH, "oldPathHash": encode_hash32(NOTE_PATH),
    });
    let r = h.post("/api/note/rename", Some(&tok), ren, &[]).await;
    assert_eq!(r["code"], 1, "resp={r}");
    assert_eq!(r["data"]["path"], new_path);
    let old = get_note_body(&h, NOTE_PATH).await;
    assert_eq!(old["code"], 430, "旧路径应 430；resp={old}");
    let new = get_note_body(&h, new_path).await;
    assert_eq!(new["code"], 1, "resp={new}");
    assert_eq!(new["data"]["content"], NOTE_CONTENT, "正文应复制；resp={new}");
}

#[tokio::test]
async fn rename_note_unknown_old_returns_430() {
    let h = Harness::new().await;
    let ren = json!({
        "vault": VAULT, "path": "Folder/New.md", "pathHash": encode_hash32("Folder/New.md"),
        "oldPath": "No/Such.md", "oldPathHash": encode_hash32("No/Such.md"),
    });
    let r = h.post("/api/note/rename", Some(&h.token(1)), ren, &[]).await;
    assert_eq!(r["code"], 430, "resp={r}");
}

#[tokio::test]
async fn rename_note_target_exists_returns_431() {
    let h = Harness::new().await;
    let tok = h.token(1);
    // 目标路径已有一篇有效笔记。
    let target = "Folder/Target.md";
    let create = json!({ "vault": VAULT, "path": target, "content": "x", "contentHash": encode_hash32("x") });
    let c = h.post("/api/note", Some(&tok), create, &[]).await;
    assert_eq!(c["code"], 1, "resp={c}");
    let ren = json!({
        "vault": VAULT, "path": target, "pathHash": encode_hash32(target),
        "oldPath": NOTE_PATH, "oldPathHash": encode_hash32(NOTE_PATH),
    });
    let r = h.post("/api/note/rename", Some(&tok), ren, &[]).await;
    assert_eq!(r["code"], 431, "resp={r}");
}

#[tokio::test]
async fn rename_note_invalid_path_returns_444() {
    let h = Harness::new().await;
    let ren = json!({
        "vault": VAULT, "path": "../escape.md", "pathHash": "x",
        "oldPath": NOTE_PATH, "oldPathHash": encode_hash32(NOTE_PATH),
    });
    let r = h.post("/api/note/rename", Some(&h.token(1)), ren, &[]).await;
    assert_eq!(r["code"], 444, "resp={r}");
}

#[tokio::test]
async fn rename_note_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let ren = json!({
        "vault": VAULT, "path": "Folder/New.md", "oldPath": NOTE_PATH,
    });
    let r = h.post("/api/note/rename", Some(&h.token(2)), ren, &[]).await;
    assert_eq!(r["code"], 315, "resp={r}");
}

// ---- DELETE /api/note/recycle-clear -------------------------------------

#[tokio::test]
async fn recycle_clear_marks_recycle_rows_permanently_deleted() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let d = h.delete("/api/note", Some(&tok), Some(wp(NOTE_PATH))).await;
    assert_eq!(d["code"], 1, "resp={d}");
    // 回收站里能查到。
    let r0 = h
        .get(&format!("/api/note?vault={VAULT}&path={NOTE_PATH}&isRecycle=1"), Some(&tok), &[])
        .await;
    assert_eq!(r0["code"], 1, "resp={r0}");

    let clear = h
        .delete(
            "/api/note/recycle-clear",
            Some(&tok),
            Some(json!({ "vault": VAULT })),
        )
        .await;
    assert_eq!(clear["code"], 1, "resp={clear}");
    assert!(clear.get("data").is_none(), "RecycleClear 无 data；resp={clear}");

    // rename=2 后回收站查询（action='delete' AND rename=0）应 430。
    let r1 = h
        .get(&format!("/api/note?vault={VAULT}&path={NOTE_PATH}&isRecycle=1"), Some(&tok), &[])
        .await;
    assert_eq!(r1["code"], 430, "resp={r1}");
    let pool = h.db.user(UID).await.expect("user db");
    let rename: i64 = sqlx::query_scalar("SELECT rename FROM note WHERE id = 1")
        .fetch_one(&pool)
        .await
        .expect("query rename");
    assert_eq!(rename, 2);
}

#[tokio::test]
async fn recycle_clear_by_path_only_clears_one() {
    let h = Harness::new().await;
    let tok = h.token(1);
    // 造两篇并都软删。
    for p in ["Folder/A.md", "Folder/B.md"] {
        let create = json!({ "vault": VAULT, "path": p, "content": p, "contentHash": encode_hash32(p) });
        assert_eq!(h.post("/api/note", Some(&tok), create, &[]).await["code"], 1);
        assert_eq!(h.delete("/api/note", Some(&tok), Some(wp(p))).await["code"], 1);
    }
    let clear = h
        .delete(
            "/api/note/recycle-clear",
            Some(&tok),
            Some(wp("Folder/A.md")),
        )
        .await;
    assert_eq!(clear["code"], 1, "resp={clear}");
    let a = h
        .get(&format!("/api/note?vault={VAULT}&path=Folder/A.md&isRecycle=1"), Some(&tok), &[])
        .await;
    let b = h
        .get(&format!("/api/note?vault={VAULT}&path=Folder/B.md&isRecycle=1"), Some(&tok), &[])
        .await;
    assert_eq!(a["code"], 430, "A 应被清掉；resp={a}");
    assert_eq!(b["code"], 1, "B 应仍在回收站；resp={b}");
}

#[tokio::test]
async fn recycle_clear_missing_vault_returns_305() {
    let h = Harness::new().await;
    let resp = h
        .delete("/api/note/recycle-clear", Some(&h.token(1)), Some(json!({})))
        .await;
    assert_eq!(resp["code"], 305, "resp={resp}");
}

#[tokio::test]
async fn recycle_clear_readonly_scope_returns_315() {
    let h = Harness::new().await;
    let resp = h
        .delete(
            "/api/note/recycle-clear",
            Some(&h.token(2)),
            Some(json!({ "vault": VAULT })),
        )
        .await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

// ---- vault 白名单 / 420 ------------------------------------------------

#[tokio::test]
async fn append_note_unknown_vault_returns_420() {
    let h = Harness::new().await;
    let a = json!({ "vault": "nope", "path": NOTE_PATH, "content": "x" });
    let resp = h.post("/api/note/append", Some(&h.token(1)), a, &[]).await;
    assert_eq!(resp["code"], 420, "resp={resp}");
}

#[tokio::test]
async fn append_note_vault_outside_whitelist_returns_315() {
    let h = Harness::new().await;
    let a = json!({ "vault": "obsidian", "path": NOTE_PATH, "content": "x" });
    // token 7 的 vaults=othervault，对 obsidian 应 315。
    let resp = h.post("/api/note/append", Some(&h.token(7)), a, &[]).await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

// ---------------------------------------------------------------------------
// 数据安全三件套（P0-15 / P0-17 / P0-18）
//
// Go 权威依据：
// - P0-17 `baseContent` 取历史快照：`ws_note.go:141-149`（硬冲突）、`235-287`（合并分支）
// - P0-18 三方合并 + 冲突副本：`ws_note.go:166-420`、`pkg/diff/diff.go`、`conflict_service.go:52`
// - P0-15 Rename 的历史归属/快照迁移：`note_service.go:772` → `Migrate`（984-1050）、
//   `note_repository.go:548` `UpdateSnapshot`、`dao/note_history_repository.go:265` `Migrate`
// ---------------------------------------------------------------------------

type WsStream = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

/// 建连 + 首帧鉴权 + `ClientInfo`（离线同步策略由用例指定，空串 = 未上报）。
async fn ws_auth(h: &Harness, token_id: i64, strategy: &str) -> WsStream {
    let mut stream = ws_connect(h).await;
    stream
        .send(WsMessage::Text(
            format!("Authorization|{}", h.token(token_id)).into(),
        ))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"), "resp={resp}");
    let info = format!(
        r#"ClientInfo|{{"name":"Obsidian","version":"1.0.0","type":"ObsidianPlugin","offlineSyncStrategy":"{strategy}","protobuf":false}}"#
    );
    stream
        .send(WsMessage::Text(info.into()))
        .await
        .expect("send client info");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("ClientInfo|"), "resp={resp}");
    stream
}

/// 改写笔记正文与 mtime（DB 行 + 磁盘 `content.txt`），用于构造冲突场景。
async fn set_note(h: &Harness, note_id: i64, content: &str, mtime: i64) {
    let pool = h.db.user(UID).await.expect("user db");
    sqlx::query("UPDATE note SET content_hash = ?, mtime = ?, updated_timestamp = ? WHERE id = ?")
        .bind(encode_hash32(content))
        .bind(mtime)
        .bind(mtime)
        .bind(note_id)
        .execute(&pool)
        .await
        .expect("update note");
    std::fs::write(h.cfg.note_content_path(UID, note_id), content.as_bytes())
        .expect("write content.txt");
}

/// 插一条历史快照（`note_history` 分库，`db_user_note_history_<uid>.sqlite3`）。
async fn insert_history(h: &Harness, note_id: i64, content: &str, version: i64) {
    let pool = h.db.history(UID).await.expect("history db");
    sqlx::query(
        "INSERT INTO note_history (note_id, vault_id, path, content, content_hash, diff_patch,
         client_name, version, created_at, updated_at, client_type, client_version)
         VALUES (?, 1, ?, ?, ?, '', '', ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '', '')",
    )
    .bind(note_id)
    .bind(NOTE_PATH)
    .bind(content)
    .bind(encode_hash32(content))
    .bind(version)
    .execute(&pool)
    .await
    .expect("insert history");
}

fn note_modify_payload(
    base_hash: &str,
    content: &str,
    mtime: i64,
    context: &str,
) -> Value {
    json!({
        "vault": VAULT,
        "path": NOTE_PATH,
        "pathHash": encode_hash32(NOTE_PATH),
        "baseHash": base_hash,
        "content": content,
        "contentHash": encode_hash32(content),
        "ctime": 1_700_000_000_000i64,
        "mtime": mtime,
        "context": context,
    })
}

/// P0-17：`manualMerge` 硬冲突的 530 里，`baseContent` 必须取**历史快照**
/// （Go `ws_note.go:141-149`），不是服务端当前正文。
#[tokio::test]
async fn ws_note_modify_530_base_content_comes_from_history() {
    let h = Harness::new().await;
    let server_content = "L1 server\nL2\nL3\n";
    let base_content = "L1\nL2\nL3\n";
    let client_content = "L1 client\nL2\nL3\n";
    set_note(&h, 1, server_content, 1_700_000_001_000).await;
    insert_history(&h, 1, base_content, 1).await;

    let mut stream = ws_auth(&h, 3, "manualMerge").await;
    let payload = note_modify_payload(
        &encode_hash32(base_content),
        client_content,
        1_700_000_002_000,
        "ctx530",
    );
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");
    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteSyncNeedPush", "resp={resp}");
    assert_eq!(body["code"], 530, "resp={body}");
    assert_eq!(
        body["data"]["baseContent"], base_content,
        "baseContent 必须来自历史快照；resp={body}"
    );
    assert_eq!(body["data"]["serverContent"], server_content, "resp={body}");
    assert_eq!(
        body["data"]["serverHash"],
        encode_hash32(server_content),
        "resp={body}"
    );

    // 硬拦截：一个字都不许写。
    let on_disk = std::fs::read_to_string(h.cfg.note_content_path(UID, 1)).expect("read");
    assert_eq!(on_disk, server_content, "530 之后服务端正文不得被覆盖");
}

/// P0-17 回落：历史里查不到 `baseHash` 时，`baseContent` 退回服务端当前正文
/// （Go `ws_note.go:148-150`：`if baseContent == "" { baseContent = nodeCheck.Content }`）。
#[tokio::test]
async fn ws_note_modify_530_base_content_falls_back_to_server() {
    let h = Harness::new().await;
    let server_content = "L1 server\nL2\nL3\n";
    let client_content = "L1 client\nL2\nL3\n";
    set_note(&h, 1, server_content, 1_700_000_001_000).await;
    // 故意不插历史：baseHash 查不到。

    let mut stream = ws_auth(&h, 3, "manualMerge").await;
    let payload = note_modify_payload(
        &encode_hash32("历史里不存在的内容\n"),
        client_content,
        1_700_000_002_000,
        "ctx530f",
    );
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");
    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteSyncNeedPush", "resp={resp}");
    assert_eq!(body["code"], 530, "resp={body}");
    assert_eq!(
        body["data"]["baseContent"], server_content,
        "查不到历史时必须退回服务端正文；resp={body}"
    );
}

/// 构造「NoteSync 已登记 DiffMergePaths」的前置状态：
/// 客户端持有同一路径但内容不同、且 mtime 不比服务端旧，策略 `ignoreTimeMerge`。
async fn ws_prime_merge_mark(stream: &mut WsStream, client_content: &str) {
    let sync = json!({
        "vault": VAULT,
        "context": "ctxsync",
        "lastTime": 0,
        "batchIndex": 0,
        "totalBatches": 1,
        "notes": [{
            "path": NOTE_PATH,
            "pathHash": encode_hash32(NOTE_PATH),
            "contentHash": encode_hash32(client_content),
            "mtime": 1_700_000_002_000i64,
        }],
        "delNotes": [],
        "missingNotes": [],
    });
    stream
        .send(WsMessage::Text(format!("NoteSync|{sync}").into()))
        .await
        .expect("send note sync");
    let resp = next_text(stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteSyncEnd", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={resp}");
    assert_eq!(
        body["data"]["needUploadCount"], 1,
        "应通知客户端上传（同时登记合并标记）；resp={body}"
    );
}

/// P0-18：命中 DiffMergePaths 且两端改的是**不同区域**时，服务端做三方合并，
/// 双方改动都保留（Go `ws_note.go:331` `MergeTexts`），且不产生冲突副本。
#[tokio::test]
async fn ws_note_modify_three_way_merge_keeps_both_sides() {
    let h = Harness::new().await;
    let base_content = "L1\nL2\nL3\n";
    let server_content = "L1 server\nL2\nL3\n";
    let client_content = "L1\nL2\nL3 client\n";
    let expect_merged = "L1 server\nL2\nL3 client\n";

    set_note(&h, 1, server_content, 1_700_000_001_000).await;
    insert_history(&h, 1, base_content, 1).await;

    let mut stream = ws_auth(&h, 3, "ignoreTimeMerge").await;
    ws_prime_merge_mark(&mut stream, client_content).await;

    let payload = note_modify_payload(
        &encode_hash32(base_content),
        client_content,
        1_700_000_002_000,
        "ctxmerge",
    );
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");

    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteModifyAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    // 合并后向所有端（含触发端）广播 NoteSyncModify。
    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteSyncModify", "resp={resp}");
    assert_eq!(body["data"]["content"], expect_merged, "resp={body}");

    // 落库/落盘都是合并结果，且没有冲突副本。
    let on_disk = std::fs::read_to_string(h.cfg.note_content_path(UID, 1)).expect("read");
    assert_eq!(on_disk, expect_merged);
    let pool = h.db.user(UID).await.expect("user db");
    let (hash, count): (String, i64) =
        sqlx::query_as("SELECT content_hash, (SELECT COUNT(*) FROM note) FROM note WHERE id = 1")
            .fetch_one(&pool)
            .await
            .expect("query note");
    assert_eq!(hash, encode_hash32(expect_merged));
    assert_eq!(count, 1, "无冲突时不应产生冲突副本");
}

/// P0-18：命中 DiffMergePaths 且两端改的是**同一区域**时：
/// 1) 强制合并（保留双方全部文本）写回原路径；
/// 2) 落一个冲突副本保存客户端原文（Go `conflict_service.go:52`）；
/// 3) 先给触发端发 530 `NoteSyncNeedPush`。
#[tokio::test]
async fn ws_note_modify_conflict_creates_conflict_file_and_530() {
    let h = Harness::new().await;
    let base_content = "L1\nL2\nL3\n";
    let server_content = "L1 server-A\nL2\nL3\n";
    let client_content = "L1 client-B\nL2\nL3\n";

    set_note(&h, 1, server_content, 1_700_000_001_000).await;
    insert_history(&h, 1, base_content, 1).await;

    let mut stream = ws_auth(&h, 3, "ignoreTimeMerge").await;
    ws_prime_merge_mark(&mut stream, client_content).await;

    let payload = note_modify_payload(
        &encode_hash32(base_content),
        client_content,
        1_700_000_002_000,
        "ctxconflict",
    );
    stream
        .send(WsMessage::Text(format!("NoteModify|{payload}").into()))
        .await
        .expect("send note modify");

    // 1) 530 先到（冲突副本已落库）。
    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteSyncNeedPush", "resp={resp}");
    assert_eq!(body["code"], 530, "resp={body}");
    assert_eq!(body["data"]["pathHash"], encode_hash32(NOTE_PATH), "resp={body}");

    // 2) 随后是 Ack 与广播（强制合并结果写回原路径）。
    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteModifyAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteSyncModify", "resp={resp}");
    let merged = body["data"]["content"].as_str().expect("content").to_string();
    assert!(merged.contains("server-A"), "强制合并必须保留服务端改动：{merged}");
    assert!(merged.contains("client-B"), "强制合并必须保留客户端改动：{merged}");

    // 3) 冲突副本：路径 `Folder/Seed.conflict.<ts>.md`，正文 = 客户端原文。
    let pool = h.db.user(UID).await.expect("user db");
    let rows = sqlx::query(
        "SELECT id, path, content_hash, client_name FROM note WHERE path LIKE 'Folder/Seed.conflict.%.md'",
    )
    .fetch_all(&pool)
    .await
    .expect("query conflict note");
    assert_eq!(rows.len(), 1, "应恰好有一个冲突副本");
    let conflict_id: i64 = rows[0].get("id");
    let conflict_path: String = rows[0].get("path");
    let conflict_hash: String = rows[0].get("content_hash");
    let client_name: String = rows[0].get("client_name");
    assert_eq!(conflict_hash, encode_hash32(client_content));
    assert_eq!(client_name, "conflict-service", "Go 侧固定 clientName");
    assert!(
        conflict_path.starts_with("Folder/Seed.conflict.") && conflict_path.ends_with(".md"),
        "冲突副本路径格式应同 Go generateConflictPath：{conflict_path}"
    );
    let conflict_body =
        std::fs::read_to_string(h.cfg.note_content_path(UID, conflict_id)).expect("read conflict");
    assert_eq!(conflict_body, client_content, "冲突副本必须原样保存客户端正文");

    // 4) 原路径 = 强制合并结果（双方文本都在）。
    let on_disk = std::fs::read_to_string(h.cfg.note_content_path(UID, 1)).expect("read");
    assert_eq!(on_disk, merged);
}

/// P0-15：Rename 后历史版本必须归到新 `note_id`（否则历史/合并基准全部查不到），
/// 快照字段与 `snapshot.txt` 也要跟着迁移（Go `note_service.go:984` `Migrate`）。
#[tokio::test]
async fn ws_note_rename_migrates_history_and_snapshot() {
    let h = Harness::new().await;
    insert_history(&h, 1, "v1 内容\n", 1).await;
    insert_history(&h, 1, "v2 内容\n", 2).await;
    let snap_hash = encode_hash32("旧快照内容\n");
    {
        let pool = h.db.user(UID).await.expect("user db");
        sqlx::query("UPDATE note SET content_last_snapshot_hash = ?, version = 7 WHERE id = 1")
            .bind(&snap_hash)
            .execute(&pool)
            .await
            .expect("update note");
    }

    let mut stream = ws_auth(&h, 3, "").await;
    let new_path = "Folder/Renamed.md";
    let payload = json!({
        "vault": VAULT,
        "path": new_path,
        "pathHash": encode_hash32(new_path),
        "oldPath": NOTE_PATH,
        "oldPathHash": encode_hash32(NOTE_PATH),
        "context": "ctxren",
    });
    stream
        .send(WsMessage::Text(format!("NoteRename|{payload}").into()))
        .await
        .expect("send note rename");
    let resp = next_text(&mut stream).await;
    let (action, body) = split_frame(&resp);
    assert_eq!(action, "NoteRenameAck", "resp={resp}");
    assert_eq!(body["code"], 1, "resp={body}");

    let pool = h.db.user(UID).await.expect("user db");
    let new_id: i64 = sqlx::query_scalar(
        "SELECT id FROM note WHERE vault_id = 1 AND path = ? AND action != 'delete'",
    )
    .bind(new_path)
    .fetch_one(&pool)
    .await
    .expect("new note row");
    assert_ne!(new_id, 1, "重命名应产生新 note_id");

    // 历史归属迁移：全部历史行指向新 note_id，旧 note_id 下不再有历史。
    let hp = h.db.history(UID).await.expect("history db");
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM note_history")
        .fetch_one(&hp)
        .await
        .expect("count history");
    let under_new: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM note_history WHERE note_id = ?")
        .bind(new_id)
        .fetch_one(&hp)
        .await
        .expect("count history new");
    let under_old: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM note_history WHERE note_id = 1")
        .fetch_one(&hp)
        .await
        .expect("count history old");
    assert_eq!(total, 2, "历史行不应丢失");
    assert_eq!(under_new, 2, "重命名后历史必须归到新 note_id");
    assert_eq!(under_old, 0, "旧 note_id 下不应残留历史");

    // 快照字段迁移（Go `note_repository.go:548` UpdateSnapshot）。
    let (hash, version, snap): (String, i64, String) = sqlx::query_as(
        "SELECT content_last_snapshot_hash, version, content_last_snapshot FROM note WHERE id = ?",
    )
    .bind(new_id)
    .fetch_one(&pool)
    .await
    .expect("query new note");
    assert_eq!(hash, snap_hash, "content_last_snapshot_hash 应迁移到新行");
    assert_eq!(version, 7, "version 应迁移到新行");
    assert_eq!(snap, "", "content_last_snapshot 列应被清空（快照已落文件）");
    assert!(
        h.cfg.note_snapshot_path(UID, new_id).exists(),
        "新笔记目录应有 snapshot.txt"
    );

    // 旧笔记仍是软删除 + rename=1。
    let (old_action, old_rename): (String, i64) =
        sqlx::query_as("SELECT action, rename FROM note WHERE id = 1")
            .fetch_one(&pool)
            .await
            .expect("query old note");
    assert_eq!(old_action, "delete");
    assert_eq!(old_rename, 1);
}

// ---------------------------------------------------------------------------
// 设置域（setting）：REST P0-9 + WS P0-8
// ---------------------------------------------------------------------------

fn setting_body(path: &str, content: &str) -> Value {
    json!({
        "vault": VAULT,
        "path": path,
        "pathHash": encode_hash32(path),
        "content": content,
        "contentHash": encode_hash32(content),
    })
}

#[tokio::test]
async fn rest_setting_crud_list_rename_delete() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let path = ".obsidian/app.json";
    let ph = encode_hash32(path);
    let c1 = r#"{"a":1}"#;
    let h1 = encode_hash32(c1);

    let resp = h
        .post("/api/setting", Some(&tok), setting_body(path, c1), &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let id = resp["data"]["id"].as_i64().expect("setting id");
    assert_eq!(resp["data"]["path"], path);
    assert_eq!(resp["data"]["pathHash"], ph);
    assert_eq!(resp["data"]["content"], c1);
    assert_eq!(resp["data"]["contentHash"], h1);
    assert!(resp["data"]["lastTime"].as_i64().unwrap() > 0);
    // 正文落磁盘文件，不入库。
    assert_eq!(
        std::fs::read_to_string(h.cfg.setting_content_path(UID, id)).unwrap(),
        c1
    );

    let got = h
        .get(
            &format!("/api/setting?vault={VAULT}&pathHash={ph}"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(got["code"], 1, "resp={got}");
    assert_eq!(got["data"]["content"], c1);

    let listed = h
        .get(&format!("/api/settings?vault={VAULT}"), Some(&tok), &[])
        .await;
    assert_eq!(listed["code"], 1, "resp={listed}");
    assert_eq!(listed["data"]["pager"]["totalRows"], 1);
    let arr = listed["data"]["list"].as_array().expect("list array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["pathHash"], ph);

    // 关键字未命中：Go nil 切片 → list: null。
    let miss = h
        .get(
            &format!("/api/settings?vault={VAULT}&keyword=zzz-not-found"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(miss["code"], 1, "resp={miss}");
    assert!(miss["data"]["list"].is_null(), "resp={miss}");

    // 更新：覆盖 mtime/ctime 为 now，正文替换。
    let c2 = r#"{"a":2}"#;
    let h2 = encode_hash32(c2);
    let resp = h
        .post("/api/setting", Some(&tok), setting_body(path, c2), &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["content"], c2);
    assert_eq!(resp["data"]["contentHash"], h2);

    // 重命名：旧行软删（rename=1），新行承接正文与 ctime/mtime。
    let new_path = ".obsidian/appearance.json";
    let nph = encode_hash32(new_path);
    let rn = json!({
        "vault": VAULT, "oldPath": path, "oldPathHash": ph,
        "newPath": new_path, "newPathHash": nph,
    });
    let resp = h.post("/api/setting/rename", Some(&tok), rn, &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["path"], new_path);
    assert_eq!(resp["data"]["pathHash"], nph);
    assert_eq!(resp["data"]["content"], c2);

    // 旧路径记录仍在（软删），GET 可读；新路径可读。
    let old = h
        .get(
            &format!("/api/setting?vault={VAULT}&pathHash={ph}"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(old["code"], 1, "resp={old}");
    assert_eq!(old["data"]["path"], path);
    let new = h
        .get(
            &format!("/api/setting?vault={VAULT}&pathHash={nph}"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(new["code"], 1, "resp={new}");
    assert_eq!(new["data"]["content"], c2);

    // 删除：成功响应不带 data（Go `ToResponse(code.Success)`）。
    let del = h
        .delete(
            "/api/setting",
            Some(&tok),
            Some(json!({"vault": VAULT, "path": new_path, "pathHash": nph})),
        )
        .await;
    assert_eq!(del["code"], 1, "resp={del}");
    assert_eq!(del["status"], true);
    assert!(del.get("data").is_none(), "delete 不应带 data: {del}");

    // 软删后行仍在（action=delete、正文清空），从未存在的 pathHash 才是 470。
    let deleted = h
        .get(
            &format!("/api/setting?vault={VAULT}&pathHash={nph}"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(deleted["code"], 1, "resp={deleted}");
    assert_eq!(deleted["data"]["content"], "");
    let absent = h
        .get(
            &format!("/api/setting?vault={VAULT}&pathHash={}","nope"),
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(absent["code"], 470, "resp={absent}");

    // 看不到已删除行的列表过滤：删除后 list 应为空（list:null）。
    let listed = h
        .get(&format!("/api/settings?vault={VAULT}"), Some(&tok), &[])
        .await;
    assert!(listed["data"]["list"].is_null(), "resp={listed}");
}

#[tokio::test]
async fn rest_setting_validation_and_rbac_errors() {
    let h = Harness::new().await;
    let tok = h.token(1);

    // 缺 vault（305，Res 外壳）。
    let resp = h.get("/api/settings", Some(&tok), &[]).await;
    assert_eq!(resp["code"], 305, "resp={resp}");

    // vault 不存在（420）。
    let resp = h
        .get("/api/settings?vault=no-such-vault", Some(&tok), &[])
        .await;
    assert_eq!(resp["code"], 420, "resp={resp}");

    // POST 缺 path（305）。
    let resp = h
        .post(
            "/api/setting",
            Some(&tok),
            json!({"vault": VAULT, "content": "x"}),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 305, "resp={resp}");

    // 只读令牌（note_r）写 setting → 315（config_w 缺失）。
    let ro = h.token(2);
    let resp = h
        .post("/api/setting", Some(&ro), setting_body(".obsidian/x.json", "x"), &[])
        .await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

#[tokio::test]
async fn rest_setting_writes_broadcast_sync_frames() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let mut ws = ws_ready(&h, 3).await;

    let path = ".obsidian/broadcast.json";
    let ph = encode_hash32(path);
    let c1 = r#"{"b":1}"#;
    let resp = h
        .post("/api/setting", Some(&tok), setting_body(path, c1), &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let frame = next_text(&mut ws).await;
    let (action, body) = split_frame(&frame);
    assert_eq!(action, "SettingSyncModify", "frame={frame}");
    assert_eq!(body["vault"], VAULT);
    assert_eq!(body["data"]["path"], path);
    assert_eq!(body["data"]["content"], c1);

    // rename → 先 SettingSyncDelete（旧），再 SettingSyncModify（新）。
    let new_path = ".obsidian/broadcast2.json";
    let nph = encode_hash32(new_path);
    let rn = json!({
        "vault": VAULT, "oldPath": path, "oldPathHash": ph,
        "newPath": new_path, "newPathHash": nph,
    });
    let resp = h.post("/api/setting/rename", Some(&tok), rn, &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let (a1, b1) = next_frame(&mut ws).await;
    assert_eq!(a1, "SettingSyncDelete", "frame={b1}");
    assert_eq!(b1["data"]["path"], path);
    let (a2, b2) = next_frame(&mut ws).await;
    assert_eq!(a2, "SettingSyncModify", "frame={b2}");
    assert_eq!(b2["data"]["path"], new_path);

    // delete → SettingSyncDelete（新）。
    let resp = h
        .delete(
            "/api/setting",
            Some(&tok),
            Some(json!({"vault": VAULT, "path": new_path, "pathHash": nph})),
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let (a3, b3) = next_frame(&mut ws).await;
    assert_eq!(a3, "SettingSyncDelete", "frame={b3}");
    assert_eq!(b3["data"]["pathHash"], nph);
}

#[tokio::test]
async fn ws_setting_modify_and_check_flow() {
    let h = Harness::new().await;
    let mut ws = ws_ready(&h, 3).await;

    let path = ".obsidian/community-plugins.json";
    let ph = encode_hash32(path);
    let c = r#"["a"]"#;
    let ch = encode_hash32(c);
    let payload = json!({
        "vault": VAULT, "path": path, "pathHash": ph,
        "content": c, "contentHash": ch, "ctime": 1000, "mtime": 2000,
        "context": "scm",
    });
    ws.send(WsMessage::Text(format!("SettingModify|{payload}").into()))
        .await
        .expect("send modify");
    let frame = next_text(&mut ws).await;
    let (action, body) = split_frame(&frame);
    assert_eq!(action, "SettingModifyAck", "frame={frame}");
    assert_eq!(body["code"], 1, "frame={frame}");
    assert_eq!(body["data"]["path"], path);
    assert_eq!(body["data"]["pathHash"], ph);
    assert!(body["data"]["lastTime"].as_i64().unwrap() > 0);
    assert_eq!(body["vault"], VAULT);
    assert_eq!(body["context"], "scm");

    // 完全相同的二次写入 → SuccessNoUpdate(6)，lastTime 回显客户端 mtime。
    ws.send(WsMessage::Text(format!("SettingModify|{payload}").into()))
        .await
        .expect("send modify again");
    let (action, body) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingModifyAck", "frame={body}");
    assert_eq!(body["code"], 6, "frame={body}");
    assert_eq!(body["data"]["lastTime"], 2000);

    let pool = h.db.setting(UID).await.expect("setting db");
    let (action, mtime): (String, i64) =
        sqlx::query_as("SELECT action, mtime FROM setting WHERE path_hash = ?")
            .bind(&ph)
            .fetch_one(&pool)
            .await
            .expect("query setting");
    assert_eq!(action, "create");
    assert_eq!(mtime, 2000);

    // SettingCheck：新路径 → SettingSyncNeedUpload（Envelope 不带 vault，对齐 Go）。
    let p2 = ".obsidian/new.json";
    let ph2 = encode_hash32(p2);
    let check = json!({
        "vault": VAULT, "path": p2, "pathHash": ph2,
        "contentHash": encode_hash32("x"), "ctime": 1, "mtime": 2,
    });
    ws.send(WsMessage::Text(format!("SettingCheck|{check}").into()))
        .await
        .expect("send check new");
    let (action, body) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncNeedUpload", "frame={body}");
    assert_eq!(body["code"], 1);
    assert_eq!(body["data"]["path"], p2);
    assert!(body.get("vault").is_none(), "check 响应不应带 vault: {body}");

    // SettingCheck：同内容、客户端 mtime 更旧 → SettingSyncMtime（回显服务端 mtime）。
    let check_old = json!({
        "vault": VAULT, "path": path, "pathHash": ph,
        "contentHash": ch, "ctime": 1000, "mtime": 1500,
    });
    ws.send(WsMessage::Text(format!("SettingCheck|{check_old}").into()))
        .await
        .expect("send check old");
    let (action, body) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncMtime", "frame={body}");
    assert_eq!(body["code"], 1);
    assert_eq!(body["data"]["path"], path);
    assert_eq!(body["data"]["mtime"], 2000);
    assert!(body["data"]["lastTime"].as_i64().unwrap() > 0);

    // SettingCheck：内容不同 → SettingSyncNeedUpload。
    let check_diff = json!({
        "vault": VAULT, "path": path, "pathHash": ph,
        "contentHash": encode_hash32("different"), "ctime": 1000, "mtime": 2000,
    });
    ws.send(WsMessage::Text(format!("SettingCheck|{check_diff}").into()))
        .await
        .expect("send check diff");
    let (action, body) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncNeedUpload", "frame={body}");
    assert_eq!(body["data"]["path"], path);
}

#[tokio::test]
async fn ws_setting_delete_and_not_found() {
    let h = Harness::new().await;
    let mut ws = ws_ready(&h, 3).await;
    let path = ".obsidian/delete-me.json";
    let ph = encode_hash32(path);
    let c = r#"{"d":1}"#;
    let payload = json!({
        "vault": VAULT, "path": path, "pathHash": ph,
        "content": c, "contentHash": encode_hash32(c),
        "ctime": 1000, "mtime": 2000, "context": "sdel",
    });
    ws.send(WsMessage::Text(format!("SettingModify|{payload}").into()))
        .await
        .expect("send modify");
    assert_eq!(next_frame(&mut ws).await.1["code"], 1);

    let del = json!({"vault": VAULT, "path": path, "pathHash": ph, "context": "sdel"});
    ws.send(WsMessage::Text(format!("SettingDelete|{del}").into()))
        .await
        .expect("send delete");
    let (action, body) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingDeleteAck", "frame={body}");
    assert_eq!(body["code"], 1);
    assert_eq!(body["data"]["pathHash"], ph);
    assert_eq!(body["vault"], VAULT);
    assert_eq!(body["context"], "sdel");

    let pool = h.db.setting(UID).await.expect("setting db");
    let (action, chash, size): (String, String, i64) =
        sqlx::query_as("SELECT action, content_hash, size FROM setting WHERE path_hash = ?")
            .bind(&ph)
            .fetch_one(&pool)
            .await
            .expect("query setting");
    assert_eq!(action, "delete");
    assert_eq!(chash, "");
    assert_eq!(size, 0);

    // 从未存在的路径 → 470。
    let missing = json!({
        "vault": VAULT, "path": ".obsidian/ghost.json",
        "pathHash": encode_hash32(".obsidian/ghost.json"), "context": "sdel",
    });
    ws.send(WsMessage::Text(format!("SettingDelete|{missing}").into()))
        .await
        .expect("send delete missing");
    let (_, body) = next_frame(&mut ws).await;
    assert_eq!(body["code"], 470, "frame={body}");
}

#[tokio::test]
async fn ws_setting_sync_end_and_page_download() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let path = ".obsidian/sync.json";
    let c = r#"{"s":1}"#;
    // 先经 REST 建好（此时无 WS 连接，避免广播干扰）。
    let resp = h
        .post("/api/setting", Some(&tok), setting_body(path, c), &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    let mut ws = ws_ready(&h, 3).await;
    let sync = json!({
        "context": "sty", "vault": VAULT, "lastTime": 0, "cover": false,
        "batchIndex": 0, "totalBatches": 1,
        "settings": [], "delSettings": [], "missingSettings": [],
    });
    ws.send(WsMessage::Text(format!("SettingSync|{sync}").into()))
        .await
        .expect("send setting sync");
    let (action, end) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncEnd", "frame={end}");
    assert_eq!(end["code"], 1);
    assert_eq!(end["data"]["needModifyCount"], 1);
    assert_eq!(end["data"]["needUploadCount"], 0);
    assert_eq!(end["data"]["needDeleteCount"], 0);
    assert_eq!(end["vault"], VAULT);
    assert_eq!(end["context"], "sty");
    assert!(end["data"]["lastTime"].as_i64().unwrap() > 0);

    // 拉第一页（pageIndex=-1 首拉）。
    ws.send(WsMessage::Text(
        r#"SettingSyncPageAck|{"context":"sty","pageIndex":-1}"#.into(),
    ))
    .await
    .expect("send page ack");
    let (action, meta) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncPage", "frame={meta}");
    assert_eq!(meta["code"], 1);
    assert_eq!(meta["data"]["pageIndex"], 0);
    assert_eq!(meta["data"]["totalCount"], 1);
    assert_eq!(meta["data"]["isLast"], true);
    assert_eq!(meta["vault"], VAULT);
    assert_eq!(meta["context"], "sty");

    let (action, item) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncModify", "frame={item}");
    assert_eq!(item["data"]["path"], path);
    assert_eq!(item["data"]["content"], c);
}

#[tokio::test]
async fn ws_setting_sync_client_delete_broadcasts_to_others() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let path = ".obsidian/to-delete.json";
    let ph = encode_hash32(path);
    let resp = h
        .post("/api/setting", Some(&tok), setting_body(path, "{\"z\":1}"), &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    let mut ws1 = ws_ready(&h, 3).await;
    let mut ws2 = ws_ready(&h, 3).await;

    let sync = json!({
        "context": "std", "vault": VAULT, "lastTime": 0, "cover": false,
        "batchIndex": 0, "totalBatches": 1,
        "settings": [],
        "delSettings": [{"path": path, "pathHash": ph}],
        "missingSettings": [],
    });
    ws1.send(WsMessage::Text(format!("SettingSync|{sync}").into()))
        .await
        .expect("send sync del");

    // 自身：End（删除广播被排除）；对端：SettingSyncDelete。
    let (action, end) = next_frame(&mut ws1).await;
    assert_eq!(action, "SettingSyncEnd", "frame={end}");
    assert_eq!(end["code"], 1);

    let (action, del) = next_frame(&mut ws2).await;
    assert_eq!(action, "SettingSyncDelete", "frame={del}");
    assert_eq!(del["vault"], VAULT);
    assert_eq!(del["data"]["path"], path);

    let pool = h.db.setting(UID).await.expect("setting db");
    let action: String = sqlx::query_scalar("SELECT action FROM setting WHERE path_hash = ?")
        .bind(&ph)
        .fetch_one(&pool)
        .await
        .expect("query action");
    assert_eq!(action, "delete");
}

#[tokio::test]
async fn ws_setting_clear_broadcasts_including_self() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h
        .post(
            "/api/setting",
            Some(&tok),
            setting_body(".obsidian/clear.json", "{\"c\":1}"),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    let mut ws1 = ws_ready(&h, 3).await;
    let mut ws2 = ws_ready(&h, 3).await;
    ws1.send(WsMessage::Text(
        format!(r#"SettingClear|{{"vault":"{VAULT}"}}"#).into(),
    ))
    .await
    .expect("send clear");

    // 包含自身 + 对端。
    let (a1, b1) = next_frame(&mut ws1).await;
    assert_eq!(a1, "SettingSyncClear", "frame={b1}");
    assert_eq!(b1["code"], 1);
    assert_eq!(b1["vault"], VAULT);
    let (a2, b2) = next_frame(&mut ws2).await;
    assert_eq!(a2, "SettingSyncClear", "frame={b2}");
    assert_eq!(b2["vault"], VAULT);

    let pool = h.db.setting(UID).await.expect("setting db");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM setting")
        .fetch_one(&pool)
        .await
        .expect("count setting");
    assert_eq!(count, 0);

    // vault 不存在 → 420。
    ws1.send(WsMessage::Text(
        r#"SettingClear|{"vault":"no-such-vault"}"#.into(),
    ))
    .await
    .expect("send clear missing");
    let (_, body) = next_frame(&mut ws1).await;
    assert_eq!(body["code"], 420, "frame={body}");
}

#[tokio::test]
async fn ws_setting_write_permission_denied_315_then_repush() {
    let h = Harness::new().await;
    // 令牌 13：config_r（可读不可写）。
    let mut ws = ws_ready(&h, 13).await;
    let path = ".obsidian/denied.json";
    let ph = encode_hash32(path);
    let payload = json!({
        "vault": VAULT, "path": path, "pathHash": ph,
        "content": "{\"n\":1}", "contentHash": encode_hash32("{\"n\":1}"),
        "ctime": 1000, "mtime": 2000, "context": "sdeny",
    });
    ws.send(WsMessage::Text(format!("SettingModify|{payload}").into()))
        .await
        .expect("send denied modify");

    // 1) 315 到 SettingModifyAck。
    let (action, body) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingModifyAck", "frame={body}");
    assert_eq!(body["code"], 315);
    assert!(body["details"].as_str().unwrap().starts_with("Permission denied:"));

    // 2) config_w 被拒后触发等价 SettingRePush：记录不存在 → SettingSyncDelete。
    let (action, repush) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncDelete", "frame={repush}");
    assert_eq!(repush["data"]["path"], path);

    // 写入未落库。
    let pool = h.db.setting(UID).await.expect("setting db");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM setting WHERE path_hash = ?")
        .bind(&ph)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn ws_setting_sync_readonly_does_not_need_upload() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let server_path = ".obsidian/server.json";
    let resp = h
        .post(
            "/api/setting",
            Some(&tok),
            setting_body(server_path, "{\"s\":1}"),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    // config_r 只读连接：客户端独有条目不应被要求上传。
    let mut ws = ws_ready(&h, 13).await;
    let local_path = ".obsidian/local.json";
    let sync = json!({
        "context": "sro", "vault": VAULT, "lastTime": 0, "cover": false,
        "batchIndex": 0, "totalBatches": 1,
        "settings": [{
            "path": local_path, "pathHash": encode_hash32(local_path),
            "contentHash": encode_hash32("local"), "mtime": 1,
        }],
        "delSettings": [], "missingSettings": [],
    });
    ws.send(WsMessage::Text(format!("SettingSync|{sync}").into()))
        .await
        .expect("send sync readonly");
    let (action, end) = next_frame(&mut ws).await;
    assert_eq!(action, "SettingSyncEnd", "frame={end}");
    assert_eq!(end["code"], 1);
    assert_eq!(end["data"]["needUploadCount"], 0);
    assert_eq!(end["data"]["needModifyCount"], 1);
}

// ---------------------------------------------------------------------------
// 存储配置 `/api/storage*`（WebGUI 专属）
//
// Go 权威：`internal/routers/router_api.go:213-217`、
// `internal/routers/api_router/handler_storage.go`、
// `internal/service/storage_service.go`、`internal/dao/storage_repository.go`、
// `internal/middleware/webgui_auth.go:22-73`。
// ---------------------------------------------------------------------------

/// WebGUI 请求头（`x-client: webgui`，`RequireWebGUI` 第一层）。
const WEBGUI_HDR: &[(&str, &str)] = &[("x-client", "webgui")];

/// 令牌 4 是 `issue_type=1`、绑定 `client_type=webgui` 的登录令牌
/// （`seed()` 里插入），配 `x-client: webgui` 才过得了两层门禁。
fn webgui_token(h: &Harness) -> String {
    h.token(4)
}

#[tokio::test]
async fn storage_list_requires_webgui_314() {
    let h = Harness::new().await;

    // 第一层：请求声明的 client 不是 webgui。
    let body = h.get("/api/storage", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(
        body["details"],
        "This action is restricted to webgui client only"
    );

    // 第二层：client 声明是 webgui，但令牌是手工 API 令牌（issue_type=2）。
    let body = h
        .get("/api/storage", Some(&h.token(1)), WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(
        body["details"],
        "Manual API tokens are not allowed to access WebGUI-only endpoints"
    );

    // 同步日志端点同一套门禁。
    let body = h.get("/api/sync-logs", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(
        body["details"],
        "This action is restricted to webgui client only"
    );
}

#[tokio::test]
async fn storage_enabled_types_matches_go_config_defaults() {
    let h = Harness::new().await;
    // 默认：localfs 关、五个云后端开（`internal/config/storage.go:20-27` 的 default 标签）。
    let body = h
        .get("/api/storage/enabled_types", Some(&webgui_token(&h)), WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(
        body["data"],
        json!(["oss", "s3", "r2", "minio", "webdav"])
    );

    // 打开 localfs 后应排在首位（Go `GetEnabledTypes` 的追加顺序）。
    let h2 = Harness::with_config(|mut c| {
        c.storage.local_fs_enabled = true;
        c
    })
    .await;
    let body = h2
        .get("/api/storage/enabled_types", Some(&webgui_token(&h2)), WEBGUI_HDR)
        .await;
    assert_eq!(
        body["data"],
        json!(["localfs", "oss", "s3", "r2", "minio", "webdav"])
    );
}

#[tokio::test]
async fn storage_crud_roundtrip() {
    let h = Harness::new().await;
    let tok = webgui_token(&h);

    // 新建 → 码 2（SuccessCreate）。
    let created = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({
                "type": "s3",
                "endpoint": "s3.example.com",
                "region": "us-east-1",
                "bucketName": "fns-bucket",
                "accessKeyId": "AKIA",
                "accessKeySecret": "SECRET",
                "customPath": "/backups",
                "accessUrlPrefix": "https://cdn.example.com",
                "isEnabled": 1
            }),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(created["code"], 2, "resp={created}");
    assert_eq!(created["message"], "Create Success");
    let id = created["data"]["id"].as_i64().expect("id");
    assert_eq!(created["data"]["type"], "s3");
    assert_eq!(created["data"]["accountId"], "");
    assert_eq!(created["data"]["accessKeySecret"], "SECRET");
    assert_eq!(created["data"]["isEnabled"], true);
    assert!(created["data"].get("uid").is_none(), "uid 是 json:\"-\"");
    assert!(
        created["data"].get("isDeleted").is_none(),
        "isDeleted 是 json:\"-\""
    );
    let created_at = created["data"]["createdAt"].clone();
    assert!(created_at.is_string(), "createdAt={created_at}");
    assert!(h.cfg.storage_db_path(UID).exists(), "应落在 storage 分库");

    // 列表 → `data` 是数组（空表也是 `[]`，不是缺省）。
    let list = h.get("/api/storage", Some(&tok), WEBGUI_HDR).await;
    assert_eq!(list["code"], 1, "resp={list}");
    assert_eq!(list["data"].as_array().expect("array").len(), 1);
    assert_eq!(list["data"][0]["bucketName"], "fns-bucket");

    // 更新 → 码 3（SuccessUpdate），createdAt 保留原值。
    let updated = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({
                "id": id,
                "type": "s3",
                "bucketName": "fns-bucket-2",
                "accessUrlPrefix": "https://cdn.example.com",
                "isEnabled": 0
            }),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(updated["code"], 3, "resp={updated}");
    assert_eq!(updated["message"], "Update Success");
    assert_eq!(updated["data"]["bucketName"], "fns-bucket-2");
    assert_eq!(updated["data"]["isEnabled"], false);
    assert_eq!(updated["data"]["createdAt"], created_at);

    // 删除 → 码 4（SuccessDelete），且是软删除。
    let deleted = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/storage?id={id}"),
            Some(&tok),
            None,
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(deleted["code"], 4, "resp={deleted}");
    assert_eq!(deleted["message"], "Delete Success");

    let list = h.get("/api/storage", Some(&tok), WEBGUI_HDR).await;
    assert_eq!(list["data"], json!([]), "软删除后列表为空数组");

    let pool = h.db.storage(UID).await.expect("storage db");
    let (is_deleted, deleted_at): (i64, Option<String>) =
        sqlx::query_as("SELECT is_deleted, deleted_at FROM storage WHERE id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("query storage");
    assert_eq!(is_deleted, 1);
    assert!(deleted_at.is_some(), "deleted_at 应写入");
}

#[tokio::test]
async fn storage_create_error_codes() {
    let h = Harness::new().await;
    let tok = webgui_token(&h);

    // 缺 type → 305，载荷形状对齐 `pkg/app/form.go:74-90`。
    let body = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({"accessUrlPrefix": "https://cdn.example.com"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "type is a required field");
    assert_eq!(body["data"], "[{\"type\":\"type is a required field\"}]");

    // 缺 accessUrlPrefix → 305。
    let body = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({"type": "s3"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "accessUrlPrefix is a required field");

    // 未启用的类型（localfs 默认关）→ 501。
    let body = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({"type": "localfs", "accessUrlPrefix": "http://x"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 501, "resp={body}");
    assert_eq!(body["message"], "This storage type has been disabled");

    // 更新不存在的 id → 500（Go `gorm.ErrRecordNotFound` → ErrorStorageNotFound）。
    let body = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({"id": 999, "type": "s3", "accessUrlPrefix": "http://x"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 500, "resp={body}");
    assert_eq!(body["message"], "Storage configuration does not exist");

    // 删除缺 id → 305（`StorageGetRequest.ID binding:"required"`）。
    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/storage",
            Some(&tok),
            None,
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "id is a required field");
}

#[tokio::test]
async fn storage_validate_localfs_writes_and_removes_test_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let save = tmp.path().join("uploads");
    let h = Harness::with_config(|mut c| {
        c.storage.local_fs_enabled = true;
        c.storage.local_fs_save_path = save.to_string_lossy().to_string();
        c
    })
    .await;

    let body = h
        .post(
            "/api/storage/validate",
            Some(&webgui_token(&h)),
            json!({"type": "localfs", "accessUrlPrefix": "http://cdn", "customPath": "/probe"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["details"], "Validation successful");
    assert!(body.get("data").is_none(), "Go 只回 details，不带 data");

    // 测试文件必须被删掉，目录里什么都不剩。
    let dir = save.join("probe");
    let left: Vec<_> = std::fs::read_dir(&dir)
        .expect("probe dir 应存在")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .collect();
    assert!(left.is_empty(), "残留文件: {left:?}");

    // 云存储客户端未实现 → 502，绝不假装成功。
    let body = h
        .post(
            "/api/storage/validate",
            Some(&webgui_token(&h)),
            json!({"type": "s3", "accessUrlPrefix": "http://cdn"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 502, "resp={body}");
    assert!(
        body["details"]
            .as_str()
            .unwrap_or_default()
            .contains("not implemented"),
        "resp={body}"
    );

    // 已启用但本实现没有客户端的类型（oss/s3/r2/minio/webdav）→ 502，绝不假装成功。
    // （顺序：先 501 类型未启用，再 502 连接测试失败，对齐 Go `storage_service.go:278-311`。）
    let body = h
        .post(
            "/api/storage/validate",
            Some(&webgui_token(&h)),
            json!({"type": "oss", "accessUrlPrefix": "http://cdn"}),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["code"], 502, "oss 已启用 → 落到未实现分支");
}

// ---------------------------------------------------------------------------
// 同步日志 `/api/sync-logs` + 写路径联动
//
// Go 权威：`internal/routers/router_api.go:239`、
// `internal/routers/api_router/handler_sync_log.go`、
// `internal/service/sync_log_service.go`、`internal/dao/sync_log_repository.go`、
// `internal/service/note_service.go:460/502/570/626/764/1374`。
// ---------------------------------------------------------------------------

/// 同步日志由后台 worker 异步落库（Go 同样是异步 channel，
/// `sync_log_service.go:157-215`），断言前轮询等待，避免与写路径争时序。
async fn wait_sync_log_rows(h: &Harness, want: i64) -> sqlx::SqlitePool {
    let pool = h.db.sync_log(UID).await.expect("sync log db");
    for _ in 0..200 {
        let n: i64 = sqlx::query("SELECT COUNT(*) AS c FROM sync_log")
            .fetch_one(&pool)
            .await
            .expect("count sync_log")
            .get("c");
        if n >= want {
            return pool;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    pool
}

#[tokio::test]
async fn sync_logs_empty_shape_matches_go_listres() {
    let h = Harness::new().await;
    let body = h
        .get("/api/sync-logs", Some(&webgui_token(&h)), WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["list"], json!([]));
    // Go `pkg/app/pagination.go`：page 默认 1、pageSize 默认 10。
    assert_eq!(body["data"]["pager"]["page"], 1);
    assert_eq!(body["data"]["pager"]["pageSize"], 10);
    assert_eq!(body["data"]["pager"]["totalRows"], 0);
}

#[tokio::test]
async fn sync_logs_written_by_rest_note_write() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let path = "Log/Created.md";

    // 新建笔记 → 同步日志 `note/create`。
    let resp = h
        .post(
            "/api/note",
            Some(&tok),
            json!({
                "vault": VAULT,
                "path": path,
                "pathHash": encode_hash32(path),
                "content": "hello",
                "contentHash": encode_hash32("hello"),
                "ctime": 1700000001000_i64,
                "mtime": 1700000001000_i64,
            }),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    // 再写一次（内容变）→ 同步日志 `note/modify` + `content,mtime`。
    let resp = h
        .post(
            "/api/note",
            Some(&tok),
            json!({
                "vault": VAULT,
                "path": path,
                "pathHash": encode_hash32(path),
                "content": "hello2",
                "contentHash": encode_hash32("hello2"),
                "ctime": 1700000001000_i64,
                "mtime": 1700000002000_i64,
            }),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    // 分库落点：`db_user_sync_log_<uid>.sqlite3`（后台 worker 异步落库，轮询等待）。
    wait_sync_log_rows(&h, 2).await;
    assert!(
        h.cfg.sync_log_db_path(UID).exists(),
        "应落在 sync_log 分库"
    );

    let body = h
        .get("/api/sync-logs", Some(&webgui_token(&h)), WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    let list = body["data"]["list"].as_array().expect("list");
    assert_eq!(list.len(), 2, "resp={body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 2);

    // `ORDER BY id DESC`：最新的一条是 modify。
    assert_eq!(list[0]["type"], "note");
    assert_eq!(list[0]["action"], "modify");
    assert_eq!(list[0]["changedFields"], "content,mtime");
    assert_eq!(list[0]["path"], path);
    assert_eq!(list[0]["pathHash"], encode_hash32(path));
    assert_eq!(list[0]["size"], 6, "size 取写入内容字节数");
    assert_eq!(list[0]["clientType"], "");
    assert_eq!(list[0]["status"], 1);
    assert!(list[0].get("id").is_none(), "Go SyncLogDTO.ID 是 json:\"-\"");
    assert!(list[0]["createdAt"].is_string());

    assert_eq!(list[1]["action"], "create");
    assert_eq!(list[1]["changedFields"], "");
    assert_eq!(list[1]["size"], 5);
}

#[tokio::test]
async fn sync_logs_filters_and_paging() {
    let h = Harness::new().await;
    let pool = h.db.sync_log(UID).await.expect("sync log db");
    let rows = [
        ("note", "modify", "content,mtime", "a.md", 1_i64),
        ("note", "modify", "mtime", "b.md", 2_i64),
        ("note", "create", "", "c.md", 3_i64),
        ("file", "create", "", "d.png", 4_i64),
    ];
    for (i, (ty, action, changed, path, size)) in rows.iter().enumerate() {
        sqlx::query(
            "INSERT INTO sync_log (uid, vault_id, type, action, changed_fields, path, path_hash,
             size, client_name, client_type, client_version, status, message, created_at)
             VALUES (?, 1, ?, ?, ?, ?, ?, ?, '', 'webgui', '', 1, '', '2026-01-01 00:00:0' || ?)",
        )
        .bind(UID)
        .bind(ty)
        .bind(action)
        .bind(changed)
        .bind(path)
        .bind(encode_hash32(path))
        .bind(size)
        .bind(i as i64)
        .execute(&pool)
        .await
        .expect("insert sync log");
    }

    let tok = webgui_token(&h);
    // 按 type 过滤。
    let body = h
        .get("/api/sync-logs?type=note", Some(&tok), WEBGUI_HDR)
        .await;
    assert_eq!(body["data"]["pager"]["totalRows"], 3, "resp={body}");
    assert_eq!(body["data"]["list"].as_array().unwrap().len(), 3);

    // type + action 过滤 + 分页（pageSize=1）。
    let body = h
        .get(
            "/api/sync-logs?type=note&action=modify&pageSize=1",
            Some(&tok),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["data"]["pager"]["totalRows"], 2, "resp={body}");
    assert_eq!(body["data"]["pager"]["pageSize"], 1);
    let list = body["data"]["list"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["path"], "b.md", "ORDER BY id DESC 的第二行");

    // 第 2 页。
    let body = h
        .get(
            "/api/sync-logs?type=note&action=modify&pageSize=1&page=2",
            Some(&tok),
            WEBGUI_HDR,
        )
        .await;
    assert_eq!(body["data"]["list"][0]["path"], "a.md", "resp={body}");

    // pageSize 上限 100。
    let body = h
        .get("/api/sync-logs?pageSize=500", Some(&tok), WEBGUI_HDR)
        .await;
    assert_eq!(body["data"]["pager"]["pageSize"], 100, "resp={body}");

    // vault 名不存在 → 420。
    let body = h
        .get("/api/sync-logs?vault=nope", Some(&tok), WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 420, "resp={body}");

    // vault 过滤命中：所有行都是 vault_id=1，totalRows 不因过滤而变（Go 既有行为）。
    let body = h
        .get(&format!("/api/sync-logs?vault={VAULT}"), Some(&tok), WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 4);
    assert_eq!(body["data"]["list"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn sync_log_write_hooks_soft_delete_restore_rename_clear() {
    let h = Harness::new().await;
    let svc = &h.state;

    // 软删除 → soft_delete
    fns_rust::service::soft_delete_note(svc, UID, VAULT, NOTE_PATH, None, "ObsidianPlugin")
        .await
        .expect("soft delete");
    // 恢复 → restore
    fns_rust::service::restore_note(svc, UID, VAULT, NOTE_PATH, None, "ObsidianPlugin")
        .await
        .expect("restore");
    // 重命名 → rename（记新路径 / changed_fields=path）
    fns_rust::service::rename_note(
        svc,
        UID,
        VAULT,
        NOTE_PATH,
        "Folder/Renamed.md",
        "ObsidianPlugin",
    )
    .await
    .expect("rename");
    // 再软删 + 清空回收站 → soft_delete + delete
    fns_rust::service::soft_delete_note(
        svc,
        UID,
        VAULT,
        "Folder/Renamed.md",
        None,
        "ObsidianPlugin",
    )
    .await
    .expect("soft delete 2");
    fns_rust::service::recycle_clear(svc, UID, VAULT, "Folder/Renamed.md")
        .await
        .expect("recycle clear");

    let pool = wait_sync_log_rows(&h, 5).await;
    let rows = sqlx::query(
        "SELECT type, action, changed_fields, path, client_type, status FROM sync_log ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("query sync log");

    let got: Vec<(String, String, String, String)> = rows
        .iter()
        .map(|r| {
            (
                r.get("type"),
                r.get("action"),
                r.get("changed_fields"),
                r.get("path"),
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                "note".to_string(),
                "soft_delete".to_string(),
                "".to_string(),
                NOTE_PATH.to_string()
            ),
            (
                "note".to_string(),
                "restore".to_string(),
                "".to_string(),
                NOTE_PATH.to_string()
            ),
            (
                "note".to_string(),
                "rename".to_string(),
                "path".to_string(),
                "Folder/Renamed.md".to_string()
            ),
            (
                "note".to_string(),
                "soft_delete".to_string(),
                "".to_string(),
                "Folder/Renamed.md".to_string()
            ),
            (
                "note".to_string(),
                "delete".to_string(),
                "".to_string(),
                "Folder/Renamed.md".to_string()
            ),
        ],
        "同步日志动作序列"
    );

    // 除 recycle_clear（签名里没有 client_type，见 service.rs 注释）外都应带 client_type。
    let client_types: Vec<String> = rows.iter().map(|r| r.get("client_type")).collect();
    assert_eq!(
        client_types,
        vec!["ObsidianPlugin", "ObsidianPlugin", "ObsidianPlugin", "ObsidianPlugin", ""]
    );
    let statuses: Vec<i64> = rows.iter().map(|r| r.get("status")).collect();
    assert!(statuses.iter().all(|s| *s == 1), "status 恒 1");
}

// ===========================================================================
// vault 管理（4 端点）+ user 补充（3 端点）测试
// ===========================================================================

/// 创建 / 更新 / 重名 / 参数缺失 / 非 WebGUI 拒绝。
#[tokio::test]
async fn vault_create_update_errors() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let web = [("x-client", "webgui")];

    // 创建：成功码 2
    let created = h
        .post("/api/vault", Some(&tok), json!({"vault": "newvault"}), &web)
        .await;
    assert_eq!(created["code"], 2, "resp={created}");
    let id = created["data"]["id"].as_i64().expect("id");
    assert_eq!(created["data"]["vault"], "newvault");
    assert_eq!(created["data"]["noteCount"], 0);

    // 重名：421
    let dup = h
        .post("/api/vault", Some(&tok), json!({"vault": "newvault"}), &web)
        .await;
    assert_eq!(dup["code"], 421, "resp={dup}");

    // 更新：成功码 3
    let updated = h
        .post(
            "/api/vault",
            Some(&tok),
            json!({"vault": "renamed", "id": id}),
            &web,
        )
        .await;
    assert_eq!(updated["code"], 3, "resp={updated}");
    assert_eq!(updated["data"]["vault"], "renamed");

    // 更新不存在的 id：420
    let missing = h
        .post(
            "/api/vault",
            Some(&tok),
            json!({"vault": "x", "id": 999}),
            &web,
        )
        .await;
    assert_eq!(missing["code"], 420, "resp={missing}");

    // 缺 vault：305
    let invalid = h.post("/api/vault", Some(&tok), json!({}), &web).await;
    assert_eq!(invalid["code"], 305, "resp={invalid}");

    // 非 WebGUI 令牌：314
    let denied = h
        .post("/api/vault", Some(&h.token(1)), json!({"vault": "nope"}), &[])
        .await;
    assert_eq!(denied["code"], 314, "resp={denied}");
}

/// 删除：软删除 + 逐域清理；删不存在的 id 也返回 4。
#[tokio::test]
async fn vault_delete_soft_and_cleans_notes() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let web = [("x-client", "webgui")];

    let note_folder = h.cfg.note_folder(UID, 1);
    assert!(note_folder.exists(), "seed 正文目录应存在");

    let body = h
        .request(
            reqwest::Method::DELETE,
            "/api/vault?id=1",
            Some(&tok),
            None,
            &web,
        )
        .await;
    assert_eq!(body["code"], 4, "resp={body}");

    // vault 软删除（行保留，is_deleted=1）
    let vdb = h.db.vault(UID).await.expect("vault db");
    let row = sqlx::query("SELECT is_deleted FROM vault WHERE id = 1")
        .fetch_one(&vdb)
        .await
        .expect("vault row");
    assert_eq!(row.get::<i64, _>("is_deleted"), 1, "vault 应为软删除");

    // 笔记行物理删除、正文目录删除
    let udb = h.db.user(UID).await.expect("user db");
    let cnt: i64 = sqlx::query("SELECT COUNT(*) AS c FROM note WHERE vault_id = 1")
        .fetch_one(&udb)
        .await
        .expect("note count")
        .get("c");
    assert_eq!(cnt, 0);
    assert!(!note_folder.exists(), "笔记正文目录应被删除");

    // 不存在 id 也返回 4（Go 不校验存在性）
    let again = h
        .request(
            reqwest::Method::DELETE,
            "/api/vault?id=999",
            Some(&tok),
            None,
            &web,
        )
        .await;
    assert_eq!(again["code"], 4, "resp={again}");
}

/// 重建索引：成功 + 305/314/420。
#[tokio::test]
async fn vault_rebuild_index() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let web = [("x-client", "webgui")];

    let body = h
        .post("/api/vault/rebuild-index", Some(&tok), json!({"id": 1}), &web)
        .await;
    assert_eq!(body["code"], 1, "resp={body}");

    let fdb = h.db.fts(UID).await.expect("fts db");
    let indexed: i64 = sqlx::query("SELECT COUNT(*) AS c FROM note_fts WHERE vault_id = 1")
        .fetch_one(&fdb)
        .await
        .expect("fts count")
        .get("c");
    assert!(indexed >= 1, "重建后应有笔记索引，实际 {indexed}");

    let missing = h
        .post("/api/vault/rebuild-index", Some(&tok), json!({}), &web)
        .await;
    assert_eq!(missing["code"], 305, "resp={missing}");

    let notfound = h
        .post("/api/vault/rebuild-index", Some(&tok), json!({"id": 999}), &web)
        .await;
    assert_eq!(notfound["code"], 420, "resp={notfound}");

    let denied = h
        .post("/api/vault/rebuild-index", Some(&h.token(1)), json!({"id": 1}), &[])
        .await;
    assert_eq!(denied["code"], 314, "resp={denied}");
}

/// 强制物理删除笔记：命中语义 + 关键错误码。
#[tokio::test]
async fn vault_force_delete_item_note() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let web = [("x-client", "webgui")];

    // 参数缺失 → 305
    let missing = h
        .post("/api/vault/force-delete-item", Some(&tok), json!({}), &web)
        .await;
    assert_eq!(missing["code"], 305, "resp={missing}");

    // 非法 type → 305
    let bad_type = h
        .post(
            "/api/vault/force-delete-item",
            Some(&tok),
            json!({"vaultId": 1, "type": "folder", "id": 1}),
            &web,
        )
        .await;
    assert_eq!(bad_type["code"], 300, "resp={bad_type}");

    // 非 WebGUI → 314
    let denied = h
        .post(
            "/api/vault/force-delete-item",
            Some(&h.token(1)),
            json!({"vaultId": 1, "type": "note", "id": 1}),
            &[],
        )
        .await;
    assert_eq!(denied["code"], 314, "resp={denied}");

    // 笔记不存在 → 300（Go 对 gorm ErrRecordNotFound 统一走 300）
    let no_note = h
        .post(
            "/api/vault/force-delete-item",
            Some(&tok),
            json!({"vaultId": 1, "type": "note", "id": 999}),
            &web,
        )
        .await;
    assert_eq!(no_note["code"], 300, "resp={no_note}");

    // vault 不符 → 300（先建一个存在的 vault 2）
    let c = h
        .post("/api/vault", Some(&tok), json!({"vault": "second"}), &web)
        .await;
    assert_eq!(c["code"], 2, "resp={c}");
    let other_vault = c["data"]["id"].as_i64().expect("id");
    let mismatch = h
        .post(
            "/api/vault/force-delete-item",
            Some(&tok),
            json!({"vaultId": other_vault, "type": "note", "id": 1}),
            &web,
        )
        .await;
    assert_eq!(mismatch["code"], 300, "resp={mismatch}");

    // 正常物理删除笔记 1
    let note_folder = h.cfg.note_folder(UID, 1);
    let ok = h
        .post(
            "/api/vault/force-delete-item",
            Some(&tok),
            json!({"vaultId": 1, "type": "note", "id": 1}),
            &web,
        )
        .await;
    assert_eq!(ok["code"], 4, "resp={ok}");

    let udb = h.db.user(UID).await.expect("user db");
    let cnt: i64 = sqlx::query("SELECT COUNT(*) AS c FROM note WHERE id = 1")
        .fetch_one(&udb)
        .await
        .expect("note count")
        .get("c");
    assert_eq!(cnt, 0, "笔记行应被物理删除");
    assert!(!note_folder.exists(), "笔记正文目录应被物理删除");
}

/// 强制物理删除附件：命中语义。
#[tokio::test]
async fn vault_force_delete_item_file() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let web = [("x-client", "webgui")];

    // 直接造一条附件行 + 物理目录。
    let fdb = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (7, 1, 'create', 0, 'a.png', 'h', '', '', 0, 42,
         1700000000000, 1700000000000, 1700000000000, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .execute(&fdb)
    .await
    .expect("insert file");
    let folder = h.cfg.file_folder(UID, 7);
    std::fs::create_dir_all(&folder).expect("mkdir file folder");
    std::fs::write(folder.join("file.dat"), b"data").expect("write file");

    let ok = h
        .post(
            "/api/vault/force-delete-item",
            Some(&tok),
            json!({"vaultId": 1, "type": "file", "id": 7}),
            &web,
        )
        .await;
    assert_eq!(ok["code"], 4, "resp={ok}");
    let cnt: i64 = sqlx::query("SELECT COUNT(*) AS c FROM file WHERE id = 7")
        .fetch_one(&fdb)
        .await
        .expect("file count")
        .get("c");
    assert_eq!(cnt, 0, "附件行应被物理删除");
    assert!(!folder.exists(), "附件目录应被物理删除");
}

/// 用户信息：成功 + 未登录 307。
#[tokio::test]
async fn user_info_ok_and_unauthorized() {
    let h = Harness::new().await;
    let body = h.get("/api/user/info", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["uid"], UID);
    assert_eq!(body["data"]["username"], "jau");
    assert_eq!(body["data"]["email"], "jau@example.com");
    assert_eq!(body["data"]["token"], "", "GetInfo 不签发 token");
    assert_eq!(body["data"]["tokenId"], 0);
    assert_eq!(body["data"]["isDeleted"], false);
    assert_eq!(body["data"]["createdAt"], "2026-01-01 00:00:00");

    let no_auth = h.get("/api/user/info", None, &[]).await;
    assert_eq!(no_auth["code"], 307, "resp={no_auth}");
}

/// 修改密码：成功（不吊销令牌）+ 408/409/305/314。
#[tokio::test]
async fn user_change_password() {
    let h = Harness::new().await;
    let tok = h.token(4);
    let web = [("x-client", "webgui")];

    // 缺字段 → 305
    let missing = h
        .post("/api/user/change_password", Some(&tok), json!({}), &web)
        .await;
    assert_eq!(missing["code"], 305, "resp={missing}");

    // 两次不一致 → 409
    let mismatch = h
        .post(
            "/api/user/change_password",
            Some(&tok),
            json!({"oldPassword": "s3cret-pw", "password": "a1", "confirmPassword": "a2"}),
            &web,
        )
        .await;
    assert_eq!(mismatch["code"], 409, "resp={mismatch}");

    // 旧密码错误 → 408
    let wrong = h
        .post(
            "/api/user/change_password",
            Some(&tok),
            json!({"oldPassword": "nope", "password": "newpw123", "confirmPassword": "newpw123"}),
            &web,
        )
        .await;
    assert_eq!(wrong["code"], 408, "resp={wrong}");

    // 非 WebGUI → 314
    let denied = h
        .post(
            "/api/user/change_password",
            Some(&h.token(1)),
            json!({"oldPassword": "s3cret-pw", "password": "newpw123", "confirmPassword": "newpw123"}),
            &[],
        )
        .await;
    assert_eq!(denied["code"], 314, "resp={denied}");

    // 成功 → 5，且落库为新 bcrypt，令牌未吊销
    let ok = h
        .post(
            "/api/user/change_password",
            Some(&tok),
            json!({"oldPassword": "s3cret-pw", "password": "newpw123", "confirmPassword": "newpw123"}),
            &web,
        )
        .await;
    assert_eq!(ok["code"], 5, "resp={ok}");

    let row = sqlx::query("SELECT password FROM user WHERE uid = ?")
        .bind(UID)
        .fetch_one(&h.db.main)
        .await
        .expect("user row");
    let hash: String = row.get("password");
    assert!(bcrypt::verify("newpw123", &hash).unwrap_or(false), "新密码应生效");
    assert!(!bcrypt::verify("s3cret-pw", &hash).unwrap_or(true), "旧密码应失效");

    let trow = sqlx::query("SELECT status FROM auth_token WHERE id = 4")
        .fetch_one(&h.db.main)
        .await
        .expect("token row");
    assert_eq!(trow.get::<i64, _>("status"), 1, "Go 修改密码不吊销令牌");
}

/// 退出登录：status=0，旧令牌随即 308。
#[tokio::test]
async fn auth_logout_revokes_token() {
    let h = Harness::new().await;
    let tok = h.token(1);

    let body = h.post("/api/auth/logout", Some(&tok), json!({}), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");

    let row = sqlx::query("SELECT status FROM auth_token WHERE id = 1")
        .fetch_one(&h.db.main)
        .await
        .expect("token row");
    assert_eq!(row.get::<i64, _>("status"), 0, "logout 应把 status 置 0");

    let again = h.get("/api/user/info", Some(&tok), &[]).await;
    assert_eq!(again["code"], 308, "resp={again}");
}

/// OIDC 配置端点：带 WebGUI 客户端返回禁用形态；缺 x-client → 314。
#[tokio::test]
async fn oidc_config_disabled_and_webgui_only() {
    let h = Harness::new().await;
    let ok = h
        .get("/api/user/auth/oidc/config", None, &[("x-client", "webgui")])
        .await;
    assert_eq!(ok["code"], 1, "resp={ok}");
    assert_eq!(ok["data"]["enabled"], false);
    // noAuthWebgui：无 token 也可访问，但缺 x-client（且无 ?client=）→ 314
    let denied = h.get("/api/user/auth/oidc/config", None, &[]).await;
    assert_eq!(denied["code"], 314, "resp={denied}");
}

// ---------------------------------------------------------------------------
// 参数校验字段名：Go `validator.Field()` 的取值规则（技术债 #6）
// ---------------------------------------------------------------------------
//
// Go 侧链路（`sources/server`）：
// - `cmd/run_server.go:409-415`：`validate.RegisterTagNameFunc` 返回 **json tag**；
// - `pkg/app/form.go:82-90`：`BindAndValid` 把 `validationErr.Field()` 当键，`Translate`
//   译文里的 `{0}` 也是同一个 `Field()`；
// - `pkg/app/form.go:58-64`：`MapsToString()` 把 `[{字段名: 文案}]` 序列化成 `data` 字符串。
//
// 结论：**有 json tag 的字段 Go 输出小写 json tag**（Rust 现状一致）；只有
// `binding` 字段没有 json tag 时，`cache.go:143-148` 会回退到 Go 结构体字段名。
// 全仓 188 个 `binding` 字段里 181 个有 json tag，剩下 7 个的清单与取舍见
// `REMAINING-GAPS.md` 技术债 #6 —— 本文件把**当前**（保留差异）的行为钉住，
// 改动这些差异时必须同步改本测试与那条技术债，不允许无声漂移。

/// `POST /api/file` 手工构造 multipart（避开 reqwest 的 multipart feature）。
async fn upload_multipart(h: &Harness, fields: &[(&str, &str)]) -> Value {
    let boundary = "----fnsParmnameBoundary";
    let mut body: Vec<u8> = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(value.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

    reqwest::Client::new()
        .post(format!("{}/api/file", h.base))
        .bearer_auth(h.token(1))
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await
        .expect("send upload")
        .json()
        .await
        .expect("json")
}

/// 有 json tag 的字段：键就是 json tag（小写），与 Go 的 `RegisterTagNameFunc` 一致。
/// 对照组，确认「小写」不是碰巧：`FileUpdateCheckRequest` 的 `Path` 带 `json:"path"`。
#[tokio::test]
async fn validation_field_names_use_json_tag() {
    let h = Harness::new().await;
    let tok = h.token(1);

    let body = h.get("/api/file/info?vault=obsidian", Some(&tok), &[]).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "path is a required field");
    assert_eq!(body["data"], r#"[{"path":"path is a required field"}]"#);
}

/// 没有 json tag 的 `binding` 字段：Go 回退到结构体字段名（`ID` / `Vault` / `Path` /
/// `Type` / `AccessURLPrefix`），Rust 这里仍输出小写 form 名。
///
/// **这是被保留的已知差异**（REMAINING-GAPS.md 技术债 #6：影响 5 个端点的错误载荷文本、
/// 客户端只用 `message`/`details` 拼接展示、不按字段名取值）。测试钉住现状：
/// 若哪天决定对齐 Go，本断言的期望值需要改成 `ID`/`Vault`/`Path`/`Type`/`AccessURLPrefix`。
#[tokio::test]
async fn validation_field_names_without_json_tag_stay_lowercase() {
    let h = Harness::new().await;
    let webgui = webgui_token(&h);

    // 1) `GET /api/note/history`：Go `NoteHistoryGetRequestParams.ID` 无 json tag。
    let body = h.get("/api/note/history", Some(&h.token(1)), &[]).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "id is a required field");
    assert_eq!(body["data"], r#"[{"id":"id is a required field"}]"#);

    // 2) `DELETE /api/vault`：Go `dto.VaultGetRequest.ID` 无 json tag。
    let body = h
        .request(reqwest::Method::DELETE, "/api/vault", Some(&webgui), None, WEBGUI_HDR)
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "id is a required field");
    assert_eq!(body["data"], r#"[{"id":"id is a required field"}]"#);

    // 3) `POST /api/storage`：Go `dto.StoragePostRequest.Type` / `.AccessURLPrefix` 无 json tag。
    //    两者都缺时按结构体声明顺序输出（Type 在 AccessURLPrefix 之前）。
    let body = h.post("/api/storage", Some(&webgui), json!({}), WEBGUI_HDR).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(
        body["details"],
        "type is a required field,accessUrlPrefix is a required field"
    );
    assert_eq!(
        body["data"],
        r#"[{"type":"type is a required field"},{"accessUrlPrefix":"accessUrlPrefix is a required field"}]"#
    );

    // 4) `POST /api/file`（multipart）：Go `dto.FileUploadRequest.Vault` / `.Path` 无 json tag。
    //    令牌 1 的 vault 白名单为空（= 不限），所以空 vault 走得到 305 而不是 315。
    let body = upload_multipart(&h, &[("path", "a.png"), ("pathHash", "-1")]).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "vault is a required field");
    assert_eq!(body["data"], r#"[{"vault":"vault is a required field"}]"#);

    let body = upload_multipart(&h, &[("vault", "obsidian")]).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "path is a required field");
    assert_eq!(body["data"], r#"[{"path":"path is a required field"}]"#);
}

/// 反向对照：Go 有 json tag 的地方就不能按结构体名猜大小写。
/// `dto.ShareResourceRequest.ID` 带 `json:"id"`，Go 的 `Field()` 就是 `id`。
/// （本仓库曾误按技术债 #6 的旧描述输出 `ID`，2026-12 审计时按 Go 源码改回小写。）
#[tokio::test]
async fn share_resource_missing_id_uses_json_tag() {
    let h = Harness::new().await;
    let body = h
        .get("/api/share/file", None, &[("Share-Token", "nope")])
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "id is a required field");
    assert_eq!(body["data"], r#"[{"id":"id is a required field"}]"#);
}

// ---------------------------------------------------------------------------
// 限流（303 ErrorTooManyRequests）
//
// 对齐 Go `internal/middleware/limiter.go:18-22` + `internal/routers/router.go:19-42`：
// `/api/user/login` 的桶是 capacity 5、每 1s 补 1 个令牌，且桶是**进程级全局**、按
// **精确路径**分。超限后 HTTP 仍 200，响应体 `code=303`、`status=false`。
// ---------------------------------------------------------------------------

/// 与 Go 规则表同 key/capacity/quantum，但 fill_interval 拉长到 1h，避免 bcrypt
/// 把 5 次登录拖过 1s 窗口导致令牌回填（生产默认 1s 不变，见 `ratelimit::GO_METHOD_LIMITER_RULES`）。
fn no_refill_login_limiter() -> fns_rust::ratelimit::MethodLimiter {
    use std::time::Duration;
    fns_rust::ratelimit::MethodLimiter::with_rules(&[
        fns_rust::ratelimit::BucketRule { key: "/auth", fill_interval: Duration::from_secs(3600), capacity: 10.0, quantum: 10.0 },
        fns_rust::ratelimit::BucketRule { key: "/api/user/login", fill_interval: Duration::from_secs(3600), capacity: 5.0, quantum: 1.0 },
        fns_rust::ratelimit::BucketRule { key: "/api/share/verify", fill_interval: Duration::from_secs(3600), capacity: 10.0, quantum: 1.0 },
        fns_rust::ratelimit::BucketRule { key: "/api/share/note", fill_interval: Duration::from_secs(3600), capacity: 10.0, quantum: 1.0 },
    ])
}

/// 第 6 次登录请求在同一个桶窗口里被限流 → 303。
///
/// 前 5 次用错误密码，保证不落库、不签发令牌（每次都稳定回 402），
/// 这样这条测试只考察「计数」这一件事。
#[tokio::test]
async fn login_sixth_request_within_window_returns_303() {
    let h = Harness::with_config_and_limiter(|c| c, no_refill_login_limiter()).await;
    let bad = json!({"credentials": "jau@example.com", "password": "wrong"});
    for i in 1..=5 {
        let body = h
            .post("/api/user/login?client=webgui", None, bad.clone(), &[])
            .await;
        assert_eq!(body["code"], 402, "第 {i} 次不应被限流，resp={body}");
    }

    let limited = h
        .post("/api/user/login?client=webgui", None, bad.clone(), &[])
        .await;
    assert_eq!(limited["code"], 303, "第 6 次应被限流，resp={limited}");
    assert_eq!(limited["status"], false);
    assert_eq!(limited["message"], "Too Many Requests");
    assert!(limited.get("data").is_none(), "303 无 data");
    assert!(limited.get("details").is_none(), "303 无 details");
}

/// 303 响应：HTTP 仍是 200、带 `X-Trace-ID` 响应头、message 不跟 `lang` 走（恒英文）。
///
/// 这条同时钉住了三层中间件的相对顺序（Trace → RateLimiter → Lang）：
/// - Trace 在限流层之外 → 303 也回写 trace 头（Go 同顺序）；
/// - Lang 在限流层之内 → 限流层还没有语言上下文，码表默认英文
///   （带 `lang=zh_cn` 也必须是英文，否则说明层序反了）。
#[tokio::test]
async fn limited_response_is_http_200_with_trace_header_and_english_message() {
    let h = Harness::with_config_and_limiter(|c| c, no_refill_login_limiter()).await;
    let bad = json!({"credentials": "jau@example.com", "password": "wrong"});
    for _ in 0..5 {
        let _ = h
            .post("/api/user/login?client=webgui", None, bad.clone(), &[])
            .await;
    }
    let resp = reqwest::Client::new()
        .post(format!("{}/api/user/login?client=webgui&lang=zh_cn", h.base))
        .json(&bad)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status().as_u16(), 200, "FNS 的 HTTP 状态码恒为 200");
    let trace = resp
        .headers()
        .get("x-trace-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(!trace.is_empty(), "303 也必须带 X-Trace-ID（Go 的 Trace 先于限流）");
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["code"], 303, "resp={body}");
    assert_eq!(
        body["message"], "Too Many Requests",
        "限流层在 Lang 之外，message 不跟 lang 走（Go 同）：resp={body}"
    );
}

/// 桶按**精确路径**分：登录桶打满不影响别的路径。
#[tokio::test]
async fn rate_limit_buckets_are_per_exact_path() {
    let h = Harness::with_config_and_limiter(|c| c, no_refill_login_limiter()).await;
    let bad = json!({"credentials": "jau@example.com", "password": "wrong"});
    for _ in 0..6 {
        let _ = h
            .post("/api/user/login?client=webgui", None, bad.clone(), &[])
            .await;
    }
    // 同一秒内连打 20 次未配置桶的路径：永远不该出现 303。
    for i in 0..20 {
        let body = h.get("/api/version", None, &[]).await;
        assert_ne!(body["code"], 303, "第 {i} 次 /api/version 不该被限流");
    }
    // 带 query 的登录路径仍命中（Key 只截掉 query，不看参数）：此时桶已空，应继续 303。
    let again = h
        .post("/api/user/login?client=webgui&x=1", None, bad.clone(), &[])
        .await;
    assert_eq!(again["code"], 303, "resp={again}");
}

/// 结构：`/api/user/login/`（尾斜杠）与 `/api/user/login/x` 都不命中 Login 桶
/// （Go `MethodLimiter.Key` 是精确等值比较）。
#[tokio::test]
async fn rate_limit_key_matches_go_exact_path_semantics() {
    let h = Harness::with_config_and_limiter(|c| c, no_refill_login_limiter()).await;
    let bad = json!({"credentials": "jau@example.com", "password": "wrong"});
    for _ in 0..6 {
        let _ = h
            .post("/api/user/login?client=webgui", None, bad.clone(), &[])
            .await;
    }
    // 尾斜杠：未注册路由 → 304（不是 303），证明没有命中登录桶。
    let trailing = h
        .post("/api/user/login/?client=webgui", None, bad.clone(), &[])
        .await;
    assert_eq!(trailing["code"], 304, "resp={trailing}");
}

// ---------------------------------------------------------------------------
// pv2 protobuf（pb 二进制帧）集成测试
//
// 上行帧为与 Rust 实现独立生成的 golden bytes（protoc 29.3 + python
// protobuf 5.29.3 按 Go sync.proto 编码，python SerializeToString 逐字节输出），
// 不是 Rust 编码器自己产生的帧——解码侧的独立性由此钉住。下行帧用
// `fns_rust::ws_pb::decode_response_frame` 断言 action/信封字段（编码侧的
// 逐字节独立性由 ws_pb.rs 单元测试里的 golden 编码向量覆盖）。
// ---------------------------------------------------------------------------

/// 独立生成的 pb 帧（hex）：ClientInfo（protobuf=true 等）。
const PB_GOLDEN_CLIENT_INFO: &str = "70620a0a436c69656e74496e666f12300a084f6273696469616e1205392e392e391a0f6f6273696469616e2d706c7567696e200140015a0669676e6f72656001";
/// 独立生成的 pb 帧（hex）：NoteSync{context:"ctx-1", vault:"obsidian", lastTime:0}。
const PB_GOLDEN_NOTE_SYNC_EMPTY: &str = "70620a084e6f746553796e6312110a056374782d3112086f6273696469616e";
/// 独立生成的 pb 帧（hex）：NoteSyncPageAck{context:"ctx-1", pageIndex:-1}。
const PB_GOLDEN_NOTE_SYNC_PAGE_ACK: &str = "70620a0f4e6f746553796e635061676541636b121c0a056374782d3112086f6273696469616e18ffffffffffffffffff01";

fn pb_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

async fn pb_connect(h: &Harness, query: &str) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let url = format!(
        "{}/api/user/sync?client=ObsidianPlugin&protocol=protobuf&{query}",
        h.base.replace("http://", "ws://")
    );
    let (stream, _) = tokio_tungstenite::connect_async(url).await.expect("ws connect");
    stream
}

async fn next_binary(
    stream: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
) -> Vec<u8> {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("ws timeout")
            .expect("ws closed")
            .expect("ws error");
        match msg {
            WsMessage::Binary(b) => return b.to_vec(),
            WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
            other => panic!("unexpected ws message (want Binary): {other:?}"),
        }
    }
}

/// pv2+pb=1 全链路：Authorization（恒文本）→ ClientInfo(pb) → NoteSync(pb) →
/// NoteSyncEnd(pb) → NoteSyncPageAck(pb) → NoteSyncPage(pb) + NoteSyncModify(pb)。
#[tokio::test]
async fn ws_pb_flow_authorization_client_info_note_sync() {
    let h = Harness::new().await;
    let mut stream = pb_connect(&h, "pv=2&pb=1").await;
    let jwt = h.token(3);

    // Authorization 恒文本帧（Go 语义：auth 响应发出后才提前升级 pb）。
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"), "auth 响应须为文本帧，实际 resp={resp}");
    let (_, body) = split_frame(&resp);
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["protobufAck"], true, "pv2+pb=1 须恢复协商 ack，resp={body}");
    assert!(body["data"]["syncUpChunkNum"].is_number(), "resp={body}");

    // ClientInfo（独立 golden pb 帧）→ pb 响应。
    stream
        .send(WsMessage::Binary(pb_hex(PB_GOLDEN_CLIENT_INFO).into()))
        .await
        .expect("send client info pb");
    let frame = next_binary(&mut stream).await;
    let (action, body) = fns_rust::ws_pb::decode_response_frame(&frame).expect("decode ClientInfo pb");
    assert_eq!(action, "ClientInfo");
    assert_eq!(body["code"], 1, "body={body}");

    // NoteSync（独立 golden pb 帧，空库增量）→ NoteSyncEnd（pb）。
    stream
        .send(WsMessage::Binary(pb_hex(PB_GOLDEN_NOTE_SYNC_EMPTY).into()))
        .await
        .expect("send note sync pb");
    let frame = next_binary(&mut stream).await;
    let (action, body) = fns_rust::ws_pb::decode_response_frame(&frame).expect("decode NoteSyncEnd pb");
    assert_eq!(action, "NoteSyncEnd");
    assert_eq!(body["code"], 1, "body={body}");
    assert_eq!(body["vault"], VAULT, "body={body}");
    assert_eq!(body["context"], "ctx-1", "body={body}");
    assert_eq!(body["data"]["needModifyCount"], 1, "body={body}");

    // NoteSyncPageAck{pageIndex:-1}（独立 golden pb 帧）→ NoteSyncPage + NoteSyncModify（pb）。
    stream
        .send(WsMessage::Binary(pb_hex(PB_GOLDEN_NOTE_SYNC_PAGE_ACK).into()))
        .await
        .expect("send page ack pb");
    let frame = next_binary(&mut stream).await;
    let (action, body) = fns_rust::ws_pb::decode_response_frame(&frame).expect("decode NoteSyncPage pb");
    assert_eq!(action, "NoteSyncPage");
    assert_eq!(body["code"], 1, "body={body}");
    assert_eq!(body["data"]["pageIndex"], 0, "body={body}");
    assert_eq!(body["data"]["totalCount"], 1, "body={body}");
    // 信封 pageIndex 为 1-based 线上值（内部第 0 页 → 1）。
    assert_eq!(body["pageIndex"], 1, "body={body}");

    let frame = next_binary(&mut stream).await;
    let (action, body) = fns_rust::ws_pb::decode_response_frame(&frame).expect("decode NoteSyncModify pb");
    assert_eq!(action, "NoteSyncModify");
    assert_eq!(body["data"]["path"], NOTE_PATH, "body={body}");
    assert_eq!(body["data"]["content"], NOTE_CONTENT, "body={body}");
}

/// JSON 回归钉：未协商 pb（pb=0）时全部走文本帧且 protobufAck=false，
/// 与本次改动前的线上行为逐项一致（ack=false 时、无 pb 参数时路径不变）。
#[tokio::test]
async fn ws_json_mode_unchanged_when_pb_not_negotiated() {
    let h = Harness::new().await;
    let mut stream = pb_connect(&h, "pv=2&pb=0").await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    let (_, body) = split_frame(&resp);
    assert_eq!(body["data"]["protobufAck"], false, "pb=0 不得 ack，resp={body}");

    stream
        .send(WsMessage::Text(
            r#"ClientInfo|{"name":"Obsidian","version":"1.0.0","type":"ObsidianPlugin","offlineSyncStrategy":"newTimeMerge","protobuf":false}"#
                .into(),
        ))
        .await
        .expect("send client info text");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("ClientInfo|"), "resp={resp}");

    stream
        .send(WsMessage::Text(
            r#"NoteSync|{"context":"ctx1","vault":"obsidian","lastTime":0,"batchIndex":0,"totalBatches":1,"notes":[],"delNotes":[],"missingNotes":[]}"#
                .into(),
        ))
        .await
        .expect("send note sync text");
    // next_text 对任何 Binary 帧 panic —— 本测试即 JSON 路径不被 pb 化的回归钉。
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("NoteSyncEnd|"), "resp={resp}");
    let end: Value = serde_json::from_str(resp.split_once('|').unwrap().1).expect("json");
    assert_eq!(end["data"]["needModifyCount"], 1, "resp={end}");
}

// ---- 2026-12-16 anti-wipe hard gates on POST /api/note ----

#[tokio::test]
async fn post_note_missing_content_field_returns_400() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let before = get_note_body(&h, NOTE_PATH).await;
    let before_version = before["data"]["version"].clone();

    // Missing `content` must be rejected with HTTP 400 (not treated as "").
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": NOTE_PATH }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 400, "body={body}");
    assert_eq!(body["code"], 0, "body={body}");
    assert_eq!(
        body["message"],
        "content field is required on POST /api/note; use GET /api/note to read",
        "body={body}"
    );

    // The existing note must be untouched (same content + version).
    let after = get_note_body(&h, NOTE_PATH).await;
    assert_eq!(after["data"]["content"], NOTE_CONTENT, "after={after}");
    assert_eq!(after["data"]["version"], before_version, "after={after}");

    // Explicit `content: ""` is still a legitimate empty-note creation.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": "Folder/ExplicitEmpty.md", "content": "" }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");
    assert_eq!(body["data"]["content"], "", "body={body}");
}

#[tokio::test]
async fn post_note_anti_wipe_guard_for_configured_prefixes() {
    let h = Harness::with_config(|mut c| {
        c.anti_wipe_prefixes = fns_rust::config::parse_anti_wipe_prefixes("journal/");
        c
    })
    .await;
    let tok = h.token(1);
    let daily = "journal/2026-01-01.md";
    let original = "# 2026-12-16\n\n".to_string()
        + &"- [ ] 长任务示例条目，用于确保现有日记内容超过 200 字节阈值。\n".repeat(6);
    assert!(original.trim().len() >= 200, "fixture too short");

    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": daily, "content": original }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");
    let created_version = body["data"]["version"].clone();

    // Empty content on an existing substantial dailynote → HTTP 400 anti-wipe.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": daily, "content": "" }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 400, "body={body}");
    assert_eq!(body["code"], 0, "body={body}");
    assert!(
        body["message"].as_str().unwrap_or("").contains("anti-wipe guard"),
        "body={body}"
    );

    // Near-empty (< 80 bytes) is also rejected.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": daily, "content": "x" }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 400, "body={body}");

    // Content and version unchanged.
    let get = get_note_body(&h, daily).await;
    assert_eq!(get["data"]["content"], original.as_str(), "get={get}");
    assert_eq!(get["data"]["version"], created_version, "get={get}");

    // `forceEmpty: true` overrides the guard.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": daily, "content": "", "forceEmpty": true }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");

    // Header `X-Force-Empty: 1` also overrides the guard.
    let daily2 = "journal/2026-01-02.md";
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": daily2, "content": original }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": daily2, "content": "" }),
            &[("x-client", "ObsidianPlugin"), ("X-Force-Empty", "1")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");

    // Non-protected path with explicit empty content is not blocked.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": "Folder/ClearMe.md", "content": "some existing text" }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": "Folder/ClearMe.md", "content": "" }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");
}

#[tokio::test]
async fn post_note_anti_wipe_prefixes_unset_skips_guard() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let path = "journal/2026-01-01.md";
    let original = "# journal\n\n".to_string()
        + &"- [ ] 一条足够长的示例内容，用于确保现有笔记超过 200 字节阈值。\n".repeat(6);
    assert!(original.trim().len() >= 200, "fixture too short");

    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": path, "content": original }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");

    // With no configured prefixes, the short-content override is not blocked.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": path, "content": "" }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 200, "body={body}");
    assert_eq!(body["code"], 1, "body={body}");

    // Gate #1 (missing content field) remains enforced even when prefixes are unset.
    let (status, body) = h
        .post_with_status(
            "/api/note",
            Some(&tok),
            json!({ "vault": VAULT, "path": path }),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(status, 400, "body={body}");
    assert_eq!(
        body["message"],
        "content field is required on POST /api/note; use GET /api/note to read",
        "body={body}"
    );
}
