//! 分享域 4 个新端点的集成测试：真实 HTTP 服务 + 真实 SQLite + 真实磁盘布局。
//!
//! 覆盖：`POST /api/share/password`、`POST /api/share/short_link`、
//! `GET /api/shares`、`GET /api/notes/share-paths`，以及分享只读入口的
//! 密码/过期分支。Harness 复制自 `tests/api.rs`。

use std::sync::{Arc, Mutex};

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
const FUTURE: &str = "2099-01-01 00:00:00";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    _state: Arc<AppState>,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed(&db, &cfg).await;
        let state = Arc::new(AppState::new(cfg.clone(), db.clone()));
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
            _state: state,
            _tmp: tmp,
        }
    }

    fn token(&self, id: i64) -> String {
        sign_token(&self.cfg, UID, id, NONCE, 3600)
    }

    async fn get(&self, path: &str, token: Option<&str>, extra: &[(&str, &str)]) -> Value {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    async fn post(
        &self,
        path: &str,
        token: Option<&str>,
        body: Value,
        extra: &[(&str, &str)],
    ) -> Value {
        let mut req = reqwest::Client::new().post(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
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

/// `tests/api.rs` seed 的精简版：令牌 1(全权)/2(note_r)/3(ws)/7(othervault 白名单)，
/// 加 user/vault/note 行与磁盘正文。
async fn seed(db: &Db, cfg: &Config) {
    let rows: [(i64, &str, &str, &str, i64, &str); 4] = [
        (1, "p:rest c:* f:*", "", "", 2, ""),
        (2, "p:rest c:* f:note_r", "", "", 2, ""),
        (3, "p:ws c:* f:*", "", "", 2, ""),
        (7, "p:rest c:* f:*", "", "", 2, "othervault"),
    ];
    for (id, scope, client, ua, issue, vaults) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, ?, '', ?, 1, ?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', ?)",
        )
        .bind(id)
        .bind(UID)
        .bind(NONCE)
        .bind(scope)
        .bind(client)
        .bind(ua)
        .bind(issue)
        .bind(FUTURE)
        .bind(vaults)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }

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

fn sl_body(vault: &str, path: &str, hash: &str) -> Value {
    json!({"vault": vault, "path": path, "pathHash": hash})
}

/// 创建分享并返回只读入口的 Share-Token。
async fn create_share(h: &Harness, password: &str) -> String {
    let tok = h.token(1);
    // 现有 CreateBody 用 snake_case `path_hash`，新端点用 `pathHash`：两个键都给。
    let resp = h
        .post(
            "/api/share",
            Some(&tok),
            json!({
                "vault": VAULT,
                "path": NOTE_PATH,
                "pathHash": encode_hash32(NOTE_PATH),
                "path_hash": encode_hash32(NOTE_PATH),
                "password": password,
            }),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    resp["data"]["token"]
        .as_str()
        .expect("share token")
        .to_string()
}

async fn share_pool(h: &Harness) -> sqlx::SqlitePool {
    h.db.share(UID).await.expect("share pool")
}

// ---------------- POST /api/share/password ----------------

#[tokio::test]
async fn share_password_success_and_bcrypt_stored() {
    let h = Harness::new().await;
    let _ = create_share(&h, "").await;
    let tok = h.token(1);
    let mut body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    body["password"] = json!("pw123");
    body["expireAt"] = json!(1893456000);
    let resp = h.post("/api/share/password", Some(&tok), body, &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    let pool = share_pool(&h).await;
    let row = sqlx::query("SELECT password, expires_at FROM user_share WHERE id=1")
        .fetch_one(&pool)
        .await
        .expect("query user_share");
    let pwd: String = row.get("password");
    let exp: Option<String> = row.get("expires_at");
    assert!(pwd.starts_with("$2"), "pwd={pwd}");
    assert!(bcrypt::verify("pw123", &pwd).expect("verify"));
    assert!(exp.is_some(), "expires_at={exp:?}");
}

#[tokio::test]
async fn share_password_missing_fields_305() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h
        .post(
            "/api/share/password",
            Some(&tok),
            json!({"vault": VAULT}),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 305, "resp={resp}");
}

#[tokio::test]
async fn share_password_unknown_vault_420() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let mut body = sl_body("nope", NOTE_PATH, &encode_hash32(NOTE_PATH));
    body["password"] = json!("pw123");
    let resp = h.post("/api/share/password", Some(&tok), body, &[]).await;
    assert_ne!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["code"], 420, "resp={resp}");
}

#[tokio::test]
async fn share_password_no_active_share_480() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let mut body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    body["password"] = json!("pw123");
    let resp = h.post("/api/share/password", Some(&tok), body, &[]).await;
    assert_eq!(resp["code"], 480, "resp={resp}");
}

#[tokio::test]
async fn share_password_read_scope_315() {
    let h = Harness::new().await;
    let tok = h.token(2);
    let mut body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    body["password"] = json!("pw123");
    let resp = h.post("/api/share/password", Some(&tok), body, &[]).await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

// ---------------- GET /api/shares ----------------

#[tokio::test]
async fn share_list_success_shape() {
    let h = Harness::new().await;
    let _ = create_share(&h, "").await;
    let tok = h.token(1);
    let resp = h.get("/api/shares?page=1&pageSize=10", Some(&tok), &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["pager"]["page"], 1, "resp={resp}");
    assert_eq!(resp["data"]["pager"]["pageSize"], 10, "resp={resp}");
    assert_eq!(resp["data"]["pager"]["totalRows"], 1, "resp={resp}");
    let item = &resp["data"]["list"][0];
    for key in [
        "id", "uid", "title", "url", "res", "notePath", "vaultName", "isPassword", "status",
        "viewCount", "lastViewedAt", "expiresAt", "shortLink", "createdAt", "updatedAt", "baseUrl",
    ] {
        assert!(item.get(key).is_some(), "missing key {key}, item={item}");
    }
    assert_eq!(item["title"], "Seed", "resp={resp}");
    assert_eq!(item["notePath"], NOTE_PATH, "resp={resp}");
    assert_eq!(item["vaultName"], VAULT, "resp={resp}");
    assert!(
        item["url"].as_str().unwrap_or("").starts_with("/share/1/"),
        "resp={resp}"
    );
}

#[tokio::test]
async fn share_list_empty_shape() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h.get("/api/shares", Some(&tok), &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["list"], json!([]), "resp={resp}");
    assert_eq!(resp["data"]["pager"]["totalRows"], 0, "resp={resp}");
}

#[tokio::test]
async fn share_list_pager_clamped_and_sort_whitelist() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h
        .get(
            "/api/shares?page=-3&pageSize=999&sort_by=bogus&sort_order=bogus",
            Some(&tok),
            &[],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["pager"]["page"], 1, "resp={resp}");
    assert_eq!(resp["data"]["pager"]["pageSize"], 100, "resp={resp}");
}

#[tokio::test]
async fn share_list_ws_scope_315() {
    let h = Harness::new().await;
    let tok = h.token(3);
    let resp = h.get("/api/shares", Some(&tok), &[]).await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

// ---------------- GET /api/notes/share-paths ----------------

#[tokio::test]
async fn note_share_paths_success() {
    let h = Harness::new().await;
    let _ = create_share(&h, "").await;
    let tok = h.token(1);
    let resp = h
        .get("/api/notes/share-paths?vault=obsidian", Some(&tok), &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"], json!([NOTE_PATH]), "resp={resp}");
}

#[tokio::test]
async fn note_share_paths_missing_vault_305() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h.get("/api/notes/share-paths", Some(&tok), &[]).await;
    assert_eq!(resp["code"], 305, "resp={resp}");
}

#[tokio::test]
async fn note_share_paths_unknown_vault_420() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h
        .get("/api/notes/share-paths?vault=nope", Some(&tok), &[])
        .await;
    assert_ne!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["code"], 420, "resp={resp}");
}

#[tokio::test]
async fn note_share_paths_vault_whitelist_315() {
    let h = Harness::new().await;
    let tok = h.token(7);
    let resp = h
        .get("/api/notes/share-paths?vault=obsidian", Some(&tok), &[])
        .await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

// ---------------- POST /api/share/short_link ----------------

#[tokio::test]
async fn short_link_missing_fields_305() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let resp = h
        .post("/api/share/short_link", Some(&tok), json!({}), &[])
        .await;
    assert_eq!(resp["code"], 305, "resp={resp}");
}

#[tokio::test]
async fn short_link_no_share_480() {
    let h = Harness::new().await;
    let tok = h.token(1);
    let body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    let resp = h
        .post("/api/share/short_link", Some(&tok), body, &[])
        .await;
    assert_eq!(resp["code"], 480, "resp={resp}");
}

#[tokio::test]
async fn short_link_read_scope_315() {
    let h = Harness::new().await;
    let tok = h.token(2);
    let body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    let resp = h
        .post("/api/share/short_link", Some(&tok), body, &[])
        .await;
    assert_eq!(resp["code"], 315, "resp={resp}");
}

/// 单连接 mock sink：接受一次 POST /api/link/create，记录完整请求文本与 body，
/// 回 `{"slug":"abc","url":"x","shortLink":"https://sink.cool/abc"}`。
#[tokio::test]
async fn short_link_success_with_mock_sink() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind sink");
    let addr = listener.local_addr().expect("sink addr");
    let capture = Arc::new(Mutex::new(String::new()));
    let cap = capture.clone();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut head_end = None;
        let mut need = 0usize;
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => break,
            }
            if head_end.is_none() {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    head_end = Some(i + 4);
                    let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                    for line in head.lines() {
                        if let Some(v) = line.strip_prefix("content-length:") {
                            need = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(he) = head_end {
                if buf.len() >= he + need {
                    break;
                }
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        *cap.lock().expect("capture lock") = text;
        let payload = r#"{"slug":"abc","url":"x","shortLink":"https://sink.cool/abc"}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = stream.write_all(reply.as_bytes());
        let _ = stream.flush();
    });

    std::env::set_var("FNS_SHORT_LINK_BASE_URL", format!("http://{addr}"));
    let h = Harness::new().await;
    let _ = create_share(&h, "").await;
    let tok = h.token(1);
    let body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    let resp = h
        .post("/api/share/short_link", Some(&tok), body, &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"], "https://sink.cool/abc", "resp={resp}");
    handle.join().expect("sink thread");

    let req_text = capture.lock().expect("capture lock").clone();
    assert!(req_text.contains("/share/1/"), "req={req_text}");
    assert!(req_text.contains("Seed"), "req={req_text}");
    assert!(
        req_text.contains("Authorization: Bearer SinkCool"),
        "req={req_text}"
    );

    let pool = share_pool(&h).await;
    let link: String = sqlx::query_scalar("SELECT short_link FROM user_share WHERE id=1")
        .fetch_one(&pool)
        .await
        .expect("query short_link");
    assert_eq!(link, "https://sink.cool/abc", "link={link}");
}

#[tokio::test]
async fn short_link_cached_reuse() {
    let h = Harness::new().await;
    let _ = create_share(&h, "").await;
    let pool = share_pool(&h).await;
    sqlx::query("UPDATE user_share SET short_link='https://cached/x' WHERE id=1")
        .execute(&pool)
        .await
        .expect("seed short_link");
    let tok = h.token(1);
    let body = sl_body(VAULT, NOTE_PATH, &encode_hash32(NOTE_PATH));
    let resp = h
        .post("/api/share/short_link", Some(&tok), body, &[])
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"], "https://cached/x", "resp={resp}");
}

// ---------------- GET /api/share/note 密码/过期分支 ----------------

#[tokio::test]
async fn share_note_password_required_483() {
    let h = Harness::new().await;
    let token = create_share(&h, "pw123").await;
    let resp = h
        .get("/api/share/note?id=1", None, &[("Share-Token", &token)])
        .await;
    assert_eq!(resp["code"], 483, "resp={resp}");
}

#[tokio::test]
async fn share_note_password_invalid_484() {
    let h = Harness::new().await;
    let token = create_share(&h, "pw123").await;
    let resp = h
        .get(
            "/api/share/note?id=1&password=wrong",
            None,
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(resp["code"], 484, "resp={resp}");
}

#[tokio::test]
async fn share_note_password_ok() {
    let h = Harness::new().await;
    let token = create_share(&h, "pw123").await;
    let resp = h
        .get(
            "/api/share/note?id=1&password=pw123",
            None,
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(resp["data"]["path"], NOTE_PATH, "resp={resp}");
}

#[tokio::test]
async fn share_note_expired_481() {
    let h = Harness::new().await;
    let token = create_share(&h, "").await;
    let pool = share_pool(&h).await;
    sqlx::query("UPDATE user_share SET expires_at='2000-01-01 00:00:00' WHERE id=1")
        .execute(&pool)
        .await
        .expect("expire share");
    let resp = h
        .get("/api/share/note?id=1", None, &[("Share-Token", &token)])
        .await;
    assert_eq!(resp["code"], 481, "resp={resp}");
}

// ===========================================================================
// GET /api/share/file（本批补齐的 stub）
// ===========================================================================
//
// Go 权威：
// - `internal/routers/api_router/handler_share.go:133-184` `FileGet`
// - `internal/service/share_service.go:1368-1394` `GetSharedFileInfo`
// - `internal/middleware/share_auth_token.go:23-93`（token/rid/rtp 解析与错误映射）
//
// 说明：**`POST /api/share` 目前只支持笔记**（本 crate 的 `share::create` 对非 `.md`
// 路径回 455，属既有已知缺口），所以这里直接落 `user_share` 行，再用
// `GET /api/shares` 拿真实签名 token（复用生产同一套 `share_token_generate`）。

const FILE_ID: i64 = 1;
const FILE_PATH: &str = "Attach/pic.png";
const FILE_BYTES: &[u8] = b"\x89PNG\r\n\x1a\n0123456789abcdef";

impl Harness {
    /// 原始响应（不断言 JSON 外壳，用于二进制/Range/304 断言）。
    async fn raw_get(
        &self,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.expect("send");
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.bytes().await.expect("bytes").to_vec();
        (status, headers, body)
    }
}

fn header_of(headers: &reqwest::header::HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// 落一条 `file` 行（`db.rs:76` 的 schema）+ 磁盘 `file_dat_path`。
async fn seed_file(h: &Harness, id: i64, path: &str, action: &str, content_hash: &str) {
    // `file` 表在 **file 分库**（`db.rs:56-70 FILE_SCHEMA`），不在 user 分库。
    let file_db = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (?, 1, ?, 0, ?, ?, ?, '', 0, ?, 1700000000000, 1700000005000, 1700000005000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(id)
    .bind(action)
    .bind(path)
    .bind(encode_hash32(path))
    .bind(content_hash)
    .bind(FILE_BYTES.len() as i64)
    .execute(&file_db)
    .await
    .expect("insert file");
    let dat = h.cfg.file_dat_path(UID, id);
    std::fs::create_dir_all(dat.parent().unwrap()).expect("mkdir file dir");
    std::fs::write(&dat, FILE_BYTES).expect("write file dat");
}

/// 落一条 `user_share` 行，返回 share id。
async fn seed_share_row(
    h: &Harness,
    res_type: &str,
    res_id: i64,
    res: Value,
    status: i64,
    password_hash: &str,
) -> i64 {
    let pool = share_pool(h).await;
    let r = sqlx::query(
        "INSERT INTO user_share (uid, res_type, res_id, res, status, view_count, expires_at,
         password, short_link, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 0, NULL, ?, '', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .bind(res_type)
    .bind(res_id)
    .bind(res.to_string())
    .bind(status)
    .bind(password_hash)
    .execute(&pool)
    .await
    .expect("insert share row");
    r.last_insert_rowid()
}

/// 从 `GET /api/shares` 的 `url` 里取真实签名 token（`/share/<res_id>/<token>`）。
async fn share_token_for(h: &Harness, res_id: i64) -> String {
    let resp = h.get("/api/shares", Some(&h.token(1)), &[]).await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let prefix = format!("/share/{res_id}/");
    let list = resp["data"]["list"].as_array().expect("list");
    let url = list
        .iter()
        .filter_map(|it| it["url"].as_str())
        .find(|u| u.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no share url with prefix {prefix}: {resp}"));
    url.rsplit('/').next().expect("token").to_string()
}

/// 准备一个可用的文件分享，返回 (share token, share id)。
async fn file_share(h: &Harness) -> (String, i64) {
    seed_file(h, FILE_ID, FILE_PATH, "create", "content-hash-1").await;
    let sid = seed_share_row(
        h,
        "file",
        FILE_ID,
        json!({"file": [FILE_ID.to_string()]}),
        1,
        "",
    )
    .await;
    let token = share_token_for(h, FILE_ID).await;
    (token, sid)
}

#[tokio::test]
async fn share_file_success_serves_bytes_with_headers() {
    let h = Harness::new().await;
    let (token, _sid) = file_share(&h).await;

    let (status, headers, body) = h
        .raw_get(
            &format!("/api/share/file?id={FILE_ID}"),
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));
    assert_eq!(body, FILE_BYTES, "字节必须与磁盘逐字节一致");
    // Go `share_service.go:1379-1383`：扩展名 → MIME。
    assert_eq!(header_of(&headers, "content-type"), "image/png");
    // Go `handler_share.go:178`。
    assert_eq!(
        header_of(&headers, "cache-control"),
        "public, s-maxage=31536000, max-age=31536000, must-revalidate"
    );
    // Go `share_service.go:1391-1394`：ETag 优先 content_hash。
    assert_eq!(header_of(&headers, "etag"), "content-hash-1");
    // `http.ServeContent` 的 Last-Modified（`time.UnixMilli(mtime)`）。
    assert!(
        header_of(&headers, "last-modified").ends_with("GMT"),
        "last-modified={}",
        header_of(&headers, "last-modified")
    );
    assert_eq!(header_of(&headers, "accept-ranges"), "bytes");
}

#[tokio::test]
async fn share_file_share_token_via_query_param() {
    let h = Harness::new().await;
    let (token, _sid) = file_share(&h).await;
    // Go middleware :28-33：也接受 `shareToken` / `share_token` 查询参数。
    let (status, _, body) = h
        .raw_get(&format!("/api/share/file?id={FILE_ID}&shareToken={token}"), &[])
        .await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));
    assert_eq!(body, FILE_BYTES);
}

#[tokio::test]
async fn share_file_etag_if_none_match_304() {
    let h = Harness::new().await;
    let (token, _sid) = file_share(&h).await;
    let (status, headers, body) = h
        .raw_get(
            &format!("/api/share/file?id={FILE_ID}"),
            &[("Share-Token", &token), ("If-None-Match", "content-hash-1")],
        )
        .await;
    assert_eq!(status, 304, "headers={headers:?}");
    assert!(body.is_empty());
    assert_eq!(header_of(&headers, "etag"), "content-hash-1");
}

#[tokio::test]
async fn share_file_range_206() {
    let h = Harness::new().await;
    let (token, _sid) = file_share(&h).await;
    let (status, headers, body) = h
        .raw_get(
            &format!("/api/share/file?id={FILE_ID}"),
            &[("Share-Token", &token), ("Range", "bytes=0-3")],
        )
        .await;
    assert_eq!(status, 206, "body={}", String::from_utf8_lossy(&body));
    assert_eq!(body, &FILE_BYTES[0..4]);
    assert_eq!(
        header_of(&headers, "content-range"),
        format!("bytes 0-3/{}", FILE_BYTES.len())
    );
}

#[tokio::test]
async fn share_file_content_type_fallback_octet_stream() {
    let h = Harness::new().await;
    // 未知扩展名 → Go `share_service.go:1382-1383` 回落 octet-stream。
    seed_file(&h, 2, "Attach/blob.weird", "create", "h2").await;
    let _sid = seed_share_row(&h, "file", 2, json!({"file": ["2"]}), 1, "").await;
    let token = share_token_for(&h, 2).await;
    let (status, headers, _body) = h
        .raw_get("/api/share/file?id=2", &[("Share-Token", &token)])
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        header_of(&headers, "content-type"),
        "application/octet-stream"
    );
}

#[tokio::test]
async fn share_file_etag_falls_back_to_path_hash() {
    let h = Harness::new().await;
    // content_hash 为空 → Go `share_service.go:1392-1395` 回落 path_hash。
    seed_file(&h, 2, "Attach/blob.bin", "create", "").await;
    let _sid = seed_share_row(&h, "file", 2, json!({"file": ["2"]}), 1, "").await;
    let token = share_token_for(&h, 2).await;
    let (status, headers, _body) = h
        .raw_get("/api/share/file?id=2", &[("Share-Token", &token)])
        .await;
    assert_eq!(status, 200);
    assert_eq!(
        header_of(&headers, "etag"),
        encode_hash32("Attach/blob.bin")
    );
}

#[tokio::test]
async fn share_file_missing_id_305() {
    let h = Harness::new().await;
    let (token, _sid) = file_share(&h).await;
    let resp = h
        .get("/api/share/file", None, &[("Share-Token", &token)])
        .await;
    // Go middleware :64-68：`rid == ""` → `ErrorInvalidParams`(305)。
    assert_eq!(resp["code"], 305, "resp={resp}");
}

#[tokio::test]
async fn share_file_no_token_308() {
    let h = Harness::new().await;
    let (_, _sid) = file_share(&h).await;
    let resp = h.get(&format!("/api/share/file?id={FILE_ID}"), None, &[]).await;
    // 已知偏差：Go 中间件 :44-48 对空 token 回 `ErrorInvalidAuthToken`(306)，
    // 本 crate 的 `verify_share_token` 统一回 308（与 `GET /api/share/note` 一致）。
    assert_eq!(resp["code"], 308, "resp={resp}");
}

#[tokio::test]
async fn share_file_bad_signature_308() {
    let h = Harness::new().await;
    let (_, _sid) = file_share(&h).await;
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", "not-a-valid-token")],
        )
        .await;
    // 已知偏差：Go 侧 VerifyShare 解析失败走中间件 default → `ErrorShareNotFound`(480)。
    assert_eq!(resp["code"], 308, "resp={resp}");
}

#[tokio::test]
async fn share_file_share_not_found_480() {
    let h = Harness::new().await;
    let (token, sid) = file_share(&h).await;
    // 删掉分享行：签名仍有效但 DB 里没有 → Go `VerifyShare` 480。
    let pool = share_pool(&h).await;
    sqlx::query("DELETE FROM user_share WHERE id=?")
        .bind(sid)
        .execute(&pool)
        .await
        .expect("delete share");
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(resp["code"], 480, "resp={resp}");
}

#[tokio::test]
async fn share_file_revoked_482() {
    let h = Harness::new().await;
    let (token, sid) = file_share(&h).await;
    let pool = share_pool(&h).await;
    sqlx::query("UPDATE user_share SET status=0 WHERE id=?")
        .bind(sid)
        .execute(&pool)
        .await
        .expect("revoke");
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    // Go service :313-315 → ErrShareCancelled → 中间件 :80-81 → 482。
    assert_eq!(resp["code"], 482, "resp={resp}");
}

#[tokio::test]
async fn share_file_expired_481() {
    let h = Harness::new().await;
    let (token, sid) = file_share(&h).await;
    let pool = share_pool(&h).await;
    sqlx::query("UPDATE user_share SET expires_at='2020-01-01 00:00:00' WHERE id=?")
        .bind(sid)
        .execute(&pool)
        .await
        .expect("expire");
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(resp["code"], 481, "resp={resp}");
}

#[tokio::test]
async fn share_file_password_required_483_and_invalid_484() {
    let h = Harness::new().await;
    seed_file(&h, FILE_ID, FILE_PATH, "create", "h1").await;
    let hash = bcrypt::hash("pw123", 10).expect("bcrypt");
    let _sid = seed_share_row(
        &h,
        "file",
        FILE_ID,
        json!({"file": [FILE_ID.to_string()]}),
        1,
        &hash,
    )
    .await;
    let token = share_token_for(&h, FILE_ID).await;

    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    // Go service :335-337：已设密码但请求没带 → 483。
    assert_eq!(resp["code"], 483, "resp={resp}");

    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}&password=wrong"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    // Go :335 `bcrypt.CompareHashAndPassword` 失败 → 484。
    assert_eq!(resp["code"], 484, "resp={resp}");

    let (status, _, body) = h
        .raw_get(
            &format!("/api/share/file?id={FILE_ID}&password=pw123"),
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));
    assert_eq!(body, FILE_BYTES);
}

#[tokio::test]
async fn share_file_resource_mismatch_482() {
    let h = Harness::new().await;
    seed_file(&h, FILE_ID, FILE_PATH, "create", "h1").await;
    // 分享只授权 file id=2，但请求 id=1 → Go service :360-377 未命中 → 482。
    let _sid = seed_share_row(&h, "file", 2, json!({"file": ["2"]}), 1, "").await;
    let token = share_token_for(&h, 2).await;
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(resp["code"], 482, "resp={resp}");
}

#[tokio::test]
async fn share_file_deleted_row_455() {
    let h = Harness::new().await;
    seed_file(&h, FILE_ID, FILE_PATH, "delete", "h1").await;
    let _sid = seed_share_row(
        &h,
        "file",
        FILE_ID,
        json!({"file": [FILE_ID.to_string()]}),
        1,
        "",
    )
    .await;
    let token = share_token_for(&h, FILE_ID).await;
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    // Go `share_service.go:1388-1390`：`action == delete` → `code.ErrorFileNotFound`(455)。
    assert_eq!(resp["code"], 455, "resp={resp}");
}

#[tokio::test]
async fn share_file_missing_row_455() {
    let h = Harness::new().await;
    // 不落 file 行，只落分享行 → `fileRepo.GetByID` 失败 → 455。
    let _sid = seed_share_row(
        &h,
        "file",
        FILE_ID,
        json!({"file": [FILE_ID.to_string()]}),
        1,
        "",
    )
    .await;
    let token = share_token_for(&h, FILE_ID).await;
    let resp = h
        .get(
            &format!("/api/share/file?id={FILE_ID}"),
            None,
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(resp["code"], 455, "resp={resp}");
}

#[tokio::test]
async fn share_file_missing_on_disk_returns_http_404() {
    let h = Harness::new().await;
    seed_file(&h, FILE_ID, FILE_PATH, "create", "h1").await;
    let _sid = seed_share_row(
        &h,
        "file",
        FILE_ID,
        json!({"file": [FILE_ID.to_string()]}),
        1,
        "",
    )
    .await;
    let token = share_token_for(&h, FILE_ID).await;
    // 删掉磁盘内容 → Go `handler_share.go:166-171` `os.Open` 失败 → `AbortWithStatus(404)`。
    std::fs::remove_file(h.cfg.file_dat_path(UID, FILE_ID)).expect("remove dat");
    let (status, _headers, body) = h
        .raw_get(
            &format!("/api/share/file?id={FILE_ID}"),
            &[("Share-Token", &token)],
        )
        .await;
    assert_eq!(status, 404);
    assert!(body.is_empty(), "Go 在 AbortWithStatus 时不写 body");
}

// ---------------------------------------------------------------------------
// WS 通知：`ShareSyncRefresh`
//
// Go 依据：
// - `internal/routers/websocket_router/action.go:241` 定义 `ShareSyncRefresh`；
// - `handler_share.go:75`（Create 成功后）与 `handler_share.go:287`（Cancel 成功后）
//   `h.WSS.BroadcastToUser(uid, code.Success.WithVault(params.Vault), ShareSyncRefresh)`；
// - `pkg/app/websocket.go:1860-1900`：帧为 `"<action>|<Res>"`，扇出到该 uid 的**全部**连接，
//   `Res` 的 `data`（nil）与 `vault`（omitempty）为空时不出现。
// ---------------------------------------------------------------------------

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as WsMessage;

impl Harness {
    fn ws_url(&self) -> String {
        format!(
            "{}/api/user/sync?client=ObsidianPlugin&pv=1",
            self.base.replace("http://", "ws://")
        )
    }
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_connect(h: &Harness) -> WsStream {
    let (stream, _) = tokio_tungstenite::connect_async(h.ws_url())
        .await
        .expect("ws connect");
    stream
}

/// 读下一帧，返回 `(action, body)`。
async fn next_frame(stream: &mut WsStream) -> (String, Value) {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("ws timeout")
            .expect("ws closed")
            .expect("ws error");
        let text = match msg {
            WsMessage::Text(t) => t.to_string(),
            WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
            other => panic!("unexpected ws message: {other:?}"),
        };
        let (action, payload) = text
            .split_once('|')
            .unwrap_or_else(|| panic!("not a frame: {text}"));
        let body = serde_json::from_str(payload)
            .unwrap_or_else(|e| panic!("bad json ({e}): {payload}"));
        return (action.to_string(), body);
    }
}

/// 等到指定 action 的下行帧（跳过服务端插入的其他帧，如 ClientInfo）。
async fn wait_for_action(stream: &mut WsStream, want: &str) -> Value {
    let mut skipped: Vec<String> = Vec::new();
    for _ in 0..20 {
        let (action, body) = next_frame(stream).await;
        if action == want {
            return body;
        }
        skipped.push(action);
    }
    panic!("未收到 {want} 帧，跳过的是 {skipped:?}");
}

/// 连上 WS 并完成 `Authorization` 握手（令牌 3：`p:ws c:* f:*`）。
async fn ws_authorized(h: &Harness) -> WsStream {
    let mut stream = ws_connect(h).await;
    let jwt = h.token(3);
    stream
        .send(WsMessage::Text(format!("Authorization|{jwt}").into()))
        .await
        .expect("send auth");
    let (action, body) = next_frame(&mut stream).await;
    assert_eq!(action, "Authorization", "resp={body}");
    assert_eq!(body["code"], 1);
    stream
}

#[tokio::test]
async fn share_create_and_cancel_broadcast_share_sync_refresh() {
    let h = Harness::new().await;
    let mut ws = ws_authorized(&h).await;
    let tok = h.token(1);
    let hash = encode_hash32(NOTE_PATH);

    // 1) 创建分享 → 一条 ShareSyncRefresh，带 vault、无 data。
    let created = h
        .post(
            "/api/share",
            Some(&tok),
            json!({
                "vault": VAULT,
                "path": NOTE_PATH,
                "pathHash": hash,
                "path_hash": hash,
            }),
            &[],
        )
        .await;
    assert_eq!(created["code"], 1, "resp={created}");
    let body = wait_for_action(&mut ws, "ShareSyncRefresh").await;
    assert_eq!(body["code"], 1, "Go code.Success = 1：{body}");
    assert_eq!(body["status"], true, "{body}");
    assert_eq!(body["message"], "Success", "{body}");
    assert_eq!(body["vault"], VAULT, "{body}");
    assert!(body.get("data").is_none(), "Go Res.Data 为 nil + omitempty：{body}");

    // 2) 取消分享（DELETE /api/share）→ 再一条 ShareSyncRefresh。
    let resp = reqwest::Client::new()
        .delete(format!("{}/api/share", h.base))
        .bearer_auth(&tok)
        .json(&json!({"vault": VAULT, "pathHash": hash, "id": 0}))
        .send()
        .await
        .expect("send delete");
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["code"], 1, "resp={body}");

    let frame = wait_for_action(&mut ws, "ShareSyncRefresh").await;
    assert_eq!(frame["vault"], VAULT, "{frame}");
    assert!(frame.get("data").is_none(), "{frame}");
}
