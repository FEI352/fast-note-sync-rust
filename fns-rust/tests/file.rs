//! 附件域集成测试（P0-4 WS `File*` 通道 / P0-5 REST 附件端点）。
//!
//! 独立测试文件（不复用 `tests/api.rs` 的 Harness），避免与其他并行 worker 的
//! 测试文件冲突。真实 HTTP + 真实 WS + 真实 SQLite 分库 + 真实磁盘布局。
//!
//! 覆盖：
//! - REST：上传（multipart）/ 元数据 / 原始内容下载（含 ETag/Cache-Control）/ 列表分页 /
//!   软删除 / 恢复 / 重命名（磁盘搬家）/ 回收站清空 / 305 / 315 / 430 / 0 / 467 / 204；
//! - WS：`FileUploadCheck` → `00` 分片 → `FileUploadAck`、`FileSync`（needUpload /
//!   needModify / needDelete / mtime）→ `FileSyncEnd` → `FileSyncPageAck` 翻页、
//!   `FileDelete`、`FileRename`、`FileRePush`、`FileChunkDownload`（分片 → 重组 → 一致）、
//!   以及 `file_r` 令牌的 315 与二进制通道 315。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::hash::{encode_hash32, encode_hash32_bytes};
use fns_rust::routes;
use fns_rust::state::AppState;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMessage;

const UID: i64 = 1;
const VAULT: &str = "obsidian";
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
const FUTURE: &str = "2099-01-01 00:00:00";

// 令牌：
// 1 = REST 全权；2 = REST 仅 file_r；3 = WS 全权；4 = WS 仅 file_r
const T_REST_FULL: i64 = 1;
const T_REST_READ: i64 = 2;
const T_WS_FULL: i64 = 3;
const T_WS_READ: i64 = 4;

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    _state: Arc<AppState>,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        Self::build(false).await
    }

    /// 只读门禁用例：`AppState.cfg.readonly = true`（`Db` 仍以读写方式打开，
    /// 这样只测「门禁是否拦住写」，不依赖 SQLite `mode=ro` 的 WAL 行为）。
    async fn readonly_gate() -> Self {
        Self::build(true).await
    }

    async fn build(readonly: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rw_cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(rw_cfg).await.expect("db init");
        seed(&db).await;
        let mut c = Config::test_fixture(tmp.path().to_path_buf());
        c.readonly = readonly;
        let cfg = Arc::new(c);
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

    fn token(&self, token_id: i64) -> String {
        sign_token(&self.cfg, UID, token_id, NONCE, 3600)
    }

    fn ws_url(&self) -> String {
        format!(
            "{}/api/user/sync?client=ObsidianPlugin&pv=1",
            self.base.replace("http://", "ws://")
        )
    }

    async fn get_raw(
        &self,
        path: &str,
        token: Option<&str>,
    ) -> (reqwest::StatusCode, reqwest::header::HeaderMap, Vec<u8>) {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.expect("send");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await.expect("bytes").to_vec();
        (status, headers, bytes)
    }

    async fn get_json(&self, path: &str, token: Option<&str>) -> Value {
        let (_, _, bytes) = self.get_raw(path, token).await;
        serde_json::from_slice(&bytes).expect("json")
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Value {
        let mut req = reqwest::Client::new().request(method, format!("{}{}", self.base, path));
        if let Some(b) = body {
            req = req.json(&b);
        }
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    /// `POST /api/file`（multipart/form-data，手工构造以避免 reqwest 的 multipart feature）。
    async fn upload(&self, token: &str, vault: &str, path: &str, data: &[u8]) -> Value {
        self.upload_with(token, vault, path, data, None, None).await
    }

    async fn upload_with(
        &self,
        token: &str,
        vault: &str,
        path: &str,
        data: &[u8],
        ctime: Option<i64>,
        mtime: Option<i64>,
    ) -> Value {
        let boundary = "----fnsRustBoundary7MA4YWxkTrZu0gW";
        let mut body: Vec<u8> = Vec::new();
        let mut field = |name: &str, value: &str| {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        };
        field("vault", vault);
        field("path", path);
        field("pathHash", &encode_hash32(path));
        if let Some(c) = ctime {
            field("ctime", &c.to_string());
        }
        if let Some(m) = mtime {
            field("mtime", &m.to_string());
        }
        let file_name = std::path::Path::new(path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin");
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\n\
                 Content-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        reqwest::Client::new()
            .post(format!("{}/api/file", self.base))
            .bearer_auth(token)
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

    async fn file_row(&self, id: i64) -> Option<FileRow> {
        let pool = self.db.file(UID).await.expect("file db");
        let row = sqlx::query(
            "SELECT id, action, rename, path, path_hash, content_hash, save_path, size, ctime,
                    mtime, updated_timestamp FROM file WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await
        .expect("query");
        row.map(|r| FileRow {
            id: r.get("id"),
            action: r.get("action"),
            rename: r.get("rename"),
            path: r.get("path"),
            path_hash: r.get("path_hash"),
            content_hash: r.get("content_hash"),
            save_path: r.get("save_path"),
            size: r.get("size"),
            ctime: r.get("ctime"),
            mtime: r.get("mtime"),
            updated_timestamp: r.get("updated_timestamp"),
        })
    }

    async fn file_count(&self) -> i64 {
        let pool = self.db.file(UID).await.expect("file db");
        sqlx::query("SELECT COUNT(*) AS c FROM file")
            .fetch_one(&pool)
            .await
            .expect("count")
            .get("c")
    }
}

#[allow(dead_code)]
struct FileRow {
    id: i64,
    action: String,
    rename: i64,
    path: String,
    path_hash: String,
    content_hash: String,
    save_path: String,
    size: i64,
    ctime: i64,
    mtime: i64,
    updated_timestamp: i64,
}

async fn seed(db: &Db) {
    let rows: [(i64, &str); 4] = [
        (T_REST_FULL, "p:rest c:* f:*"),
        (T_REST_READ, "p:rest c:* f:file_r"),
        (T_WS_FULL, "p:ws c:* f:*"),
        (T_WS_READ, "p:ws c:* f:file_r"),
    ];
    for (id, scope) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,
             user_agent, status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, '', '', '', 1, 2, ?, '2026-01-01 00:00:00',
             '2026-01-01 00:00:00', '')",
        )
        .bind(id)
        .bind(UID)
        .bind(NONCE)
        .bind(scope)
        .bind(FUTURE)
        .execute(&db.main)
        .await
        .expect("insert token");
    }
    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'a@example.com', 'a', '', '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .execute(&db.main)
    .await
    .expect("insert user");

    let vault_db = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, ?, 0, 0, 0, 0, 0, '2026-01-01 00:00:00',
         '2026-01-01 00:00:00')",
    )
    .bind(VAULT)
    .execute(&vault_db)
    .await
    .expect("insert vault");
}

// ---------------------------------------------------------------------------
// WS 辅助
// ---------------------------------------------------------------------------

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ws_auth(h: &Harness, token_id: i64) -> WsStream {
    let (mut stream, _) = tokio_tungstenite::connect_async(h.ws_url())
        .await
        .expect("ws connect");
    stream
        .send(WsMessage::Text(
            format!("Authorization|{}", h.token(token_id)).into(),
        ))
        .await
        .expect("send auth");
    let resp = next_text(&mut stream).await;
    assert!(resp.starts_with("Authorization|"), "resp={resp}");
    stream
}

/// 读下一条**文本**帧（跳过 Ping/Pong/二进制）。
async fn next_text(stream: &mut WsStream) -> String {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("ws timeout")
            .expect("ws closed")
            .expect("ws error");
        match msg {
            WsMessage::Text(t) => return t.to_string(),
            WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
            WsMessage::Binary(_) => continue,
            other => panic!("unexpected ws message: {other:?}"),
        }
    }
}

/// 读下一条**二进制**帧。
async fn next_binary(stream: &mut WsStream) -> Vec<u8> {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
            .await
            .expect("ws timeout")
            .expect("ws closed")
            .expect("ws error");
        match msg {
            WsMessage::Binary(b) => return b.to_vec(),
            WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Text(_) => continue,
            other => panic!("unexpected ws message: {other:?}"),
        }
    }
}

/// 拆帧并返回**所有权**（`String`），避免 `&next_text(..).await` 的临时值借用问题。
fn split_frame(resp: &str) -> (String, Value) {
    let (action, payload) = resp
        .split_once('|')
        .unwrap_or_else(|| panic!("not a frame: {resp}"));
    (
        action.to_string(),
        serde_json::from_str(payload).unwrap_or_else(|e| panic!("bad json ({e}): {payload}")),
    )
}

async fn send_json(stream: &mut WsStream, action: &str, payload: &Value) {
    stream
        .send(WsMessage::Text(format!("{action}|{payload}").into()))
        .await
        .expect("send");
}

/// 构造 `00` 二进制分片帧：`00` ‖ sessionId(36) ‖ index(4, BE) ‖ data。
fn chunk_frame(session_id: &str, index: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + 40 + data.len());
    v.extend_from_slice(b"00");
    v.extend_from_slice(session_id.as_bytes());
    v.extend_from_slice(&index.to_be_bytes());
    v.extend_from_slice(data);
    v
}

// ---------------------------------------------------------------------------
// REST：上传 / 元数据 / 下载
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_upload_then_info_and_raw_download() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let data = b"\x89PNG\r\n\x1a\nfake-png-body";

    let body = h.upload(&tok, VAULT, "attachments/pic.png", data).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["path"], "attachments/pic.png");
    assert_eq!(body["data"]["pathHash"], encode_hash32("attachments/pic.png"));
    // Go 的 `EncodeHash32Bytes`（按字节哈希）。
    assert_eq!(body["data"]["contentHash"], encode_hash32_bytes(data));
    assert_eq!(body["data"]["size"], data.len() as i64);
    assert_eq!(body["data"]["rename"], 0);
    assert!(body["data"].get("savePath").is_none(), "savePath 为 json:\"-\"");
    let id = body["data"]["id"].as_i64().expect("id");

    // 磁盘布局：storage/vault/u_<uid>/file/f_<id>/file.dat
    let dat = h.cfg.file_dat_path(UID, id);
    assert_eq!(std::fs::read(&dat).expect("file.dat"), data);
    assert_eq!(
        dat,
        h.cfg
            .data_dir
            .join("vault")
            .join("u_1")
            .join("file")
            .join(format!("f_{id}"))
            .join("file.dat")
    );
    // DB 的 save_path 恒为空（Go `file_repository.go:262`）。
    let row = h.file_row(id).await.expect("row");
    assert_eq!(row.save_path, "");
    assert_eq!(row.action, "create");
    assert_eq!(row.path, "attachments/pic.png");
    assert_eq!(row.path_hash, encode_hash32("attachments/pic.png"));
    assert_eq!(row.size, data.len() as i64);
    assert!(row.updated_timestamp > 0);
    assert!(row.ctime > 0 && row.mtime > 0);

    // GET /api/file/info → FileDTO
    let info = h
        .get_json(
            &format!("/api/file/info?vault={VAULT}&path=attachments/pic.png"),
            Some(&tok),
        )
        .await;
    assert_eq!(info["code"], 1, "resp={info}");
    assert_eq!(info["data"]["id"], id);
    assert_eq!(info["data"]["contentHash"], encode_hash32_bytes(data));

    // GET /api/file → 原始字节 + 头
    let (status, headers, bytes) = h
        .get_raw(
            &format!("/api/file?vault={VAULT}&path=attachments/pic.png"),
            Some(&tok),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(bytes, data);
    assert_eq!(headers["content-type"].to_str().unwrap(), "image/png");
    assert_eq!(headers["etag"].to_str().unwrap(), encode_hash32_bytes(data));
    assert!(headers["cache-control"]
        .to_str()
        .unwrap()
        .contains("max-age=31536000"));
}

#[tokio::test]
async fn rest_upload_is_idempotent_by_path_and_replaces_content() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let a = h.upload(&tok, VAULT, "a/b.bin", b"first").await;
    let id = a["data"]["id"].as_i64().expect("id");
    let b = h.upload(&tok, VAULT, "a/b.bin", b"second-content").await;
    assert_eq!(b["code"], 1, "resp={b}");
    assert_eq!(b["data"]["id"], id, "同路径复用同一行");
    assert_eq!(b["data"]["contentHash"], encode_hash32_bytes(b"second-content"));
    assert_eq!(h.file_count().await, 1);
    assert_eq!(
        std::fs::read(h.cfg.file_dat_path(UID, id)).expect("dat"),
        b"second-content"
    );
    assert_eq!(h.file_row(id).await.unwrap().action, "modify");
}

#[tokio::test]
async fn rest_upload_without_file_field_returns_305() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let boundary = "----b";
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"vault\"\r\n\r\n{VAULT}\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\nx.png\r\n\
         --{boundary}--\r\n"
    );
    let resp: Value = reqwest::Client::new()
        .post(format!("{}/api/file", h.base))
        .bearer_auth(&tok)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(body)
        .send()
        .await
        .expect("send")
        .json()
        .await
        .expect("json");
    assert_eq!(resp["code"], 305, "resp={resp}");
    assert_eq!(resp["details"], "file is required");
}

#[tokio::test]
async fn rest_file_read_scope_rejects_upload_315() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_READ);
    let resp = h.upload(&tok, VAULT, "denied.png", b"x").await;
    assert_eq!(resp["code"], 315, "resp={resp}");
    assert!(
        resp["details"]
            .as_str()
            .unwrap_or("")
            .starts_with("Permission denied: "),
        "resp={resp}"
    );
    assert_eq!(h.file_count().await, 0, "315 不得落库");
}

#[tokio::test]
async fn rest_missing_file_returns_failed_0_and_info_430() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    // GET /api/file：Go 走 `code.Failed`（0）+ details = 430 的文案。
    let (_, _, bytes) = h
        .get_raw(&format!("/api/file?vault={VAULT}&path=nope.png"), Some(&tok))
        .await;
    let body: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(body["code"], 0, "resp={body}");
    assert_eq!(body["status"], false);
    assert_eq!(body["message"], "Failed");

    // GET /api/file/info：Go 走 `code.ErrorNoteNotFound`（430，App 形状无 status）。
    let info = h
        .get_json(&format!("/api/file/info?vault={VAULT}&path=nope.png"), Some(&tok))
        .await;
    assert_eq!(info["code"], 430, "resp={info}");
    assert!(info.get("status").is_none(), "App 形状无 status: {info}");
}

#[tokio::test]
async fn rest_unknown_vault_returns_420() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let body = h
        .get_json("/api/file/info?vault=nosuch&path=a.png", Some(&tok))
        .await;
    assert_eq!(body["code"], 420, "resp={body}");
}

#[tokio::test]
async fn rest_options_preflight_is_204() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    for path in ["/api/file", "/api/file/info", "/api/files"] {
        let resp = reqwest::Client::new()
            .request(reqwest::Method::OPTIONS, format!("{}{}", h.base, path))
            .bearer_auth(&tok)
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), 204, "path={path}");
    }
}

#[tokio::test]
async fn rest_list_files_pagination_and_recycle_filter() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    for (i, name) in ["a.png", "b.png", "c.png"].iter().enumerate() {
        let body = h.upload(&tok, VAULT, name, format!("data-{i}").as_bytes()).await;
        assert_eq!(body["code"], 1, "resp={body}");
    }
    let list = h
        .get_json(&format!("/api/files?vault={VAULT}&page=1&pageSize=2"), Some(&tok))
        .await;
    assert_eq!(list["code"], 1, "resp={list}");
    assert_eq!(list["data"]["list"].as_array().unwrap().len(), 2);
    assert_eq!(list["data"]["pager"]["page"], 1);
    assert_eq!(list["data"]["pager"]["pageSize"], 2);
    assert_eq!(list["data"]["pager"]["totalRows"], 3);

    // keyword 过滤（path LIKE）
    let kw = h
        .get_json(&format!("/api/files?vault={VAULT}&keyword=b.png"), Some(&tok))
        .await;
    assert_eq!(kw["data"]["pager"]["totalRows"], 1);
    assert_eq!(kw["data"]["list"][0]["path"], "b.png");

    // 软删一个 → 正常列表 2 条、回收站 1 条
    let del = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/file?vault={VAULT}&path=a.png&pathHash={}", encode_hash32("a.png")),
            Some(&tok),
            None,
        )
        .await;
    assert_eq!(del["code"], 1, "resp={del}");

    let normal = h
        .get_json(&format!("/api/files?vault={VAULT}"), Some(&tok))
        .await;
    assert_eq!(normal["data"]["pager"]["totalRows"], 2);
    let recycle = h
        .get_json(&format!("/api/files?vault={VAULT}&isRecycle=true"), Some(&tok))
        .await;
    assert_eq!(recycle["data"]["pager"]["totalRows"], 1);
    assert_eq!(recycle["data"]["list"][0]["path"], "a.png");
}

// ---------------------------------------------------------------------------
// REST：删除 / 恢复 / 回收站清空
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_delete_then_restore() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let up = h.upload(&tok, VAULT, "del.png", b"payload").await;
    let id = up["data"]["id"].as_i64().expect("id");
    let ph = encode_hash32("del.png");

    let del = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/file?vault={VAULT}&path=del.png&pathHash={ph}"),
            Some(&tok),
            None,
        )
        .await;
    assert_eq!(del["code"], 1, "resp={del}");
    assert_eq!(del["data"]["path"], "del.png");
    let row = h.file_row(id).await.unwrap();
    assert_eq!(row.action, "delete");
    assert_eq!(row.rename, 0);
    // 软删不动磁盘（Go 只改 action）。
    assert!(h.cfg.file_dat_path(UID, id).exists());

    // 恢复
    let restored = h
        .request(
            reqwest::Method::PUT,
            "/api/file/restore",
            Some(&tok),
            Some(json!({"vault": VAULT, "path": "del.png", "pathHash": ph})),
        )
        .await;
    assert_eq!(restored["code"], 1, "resp={restored}");
    assert_eq!(restored["data"]["path"], "del.png");
    let row = h.file_row(id).await.unwrap();
    assert_eq!(row.action, "modify");
    assert!(row.mtime >= row.ctime);

    // 再恢复一次 → 430（不在回收站）
    let again = h
        .request(
            reqwest::Method::PUT,
            "/api/file/restore",
            Some(&tok),
            Some(json!({"vault": VAULT, "path": "del.png", "pathHash": ph})),
        )
        .await;
    assert_eq!(again["code"], 430, "resp={again}");
}

#[tokio::test]
async fn rest_recycle_clear_marks_rename_2() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let up = h.upload(&tok, VAULT, "rc.png", b"x").await;
    let id = up["data"]["id"].as_i64().expect("id");
    let ph = encode_hash32("rc.png");
    let _ = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/file?vault={VAULT}&path=rc.png&pathHash={ph}"),
            Some(&tok),
            None,
        )
        .await;

    let cleared = h
        .request(
            reqwest::Method::DELETE,
            "/api/file/recycle-clear",
            Some(&tok),
            Some(json!({"vault": VAULT, "path": "rc.png", "pathHash": ph})),
        )
        .await;
    assert_eq!(cleared["code"], 1, "resp={cleared}");
    let row = h.file_row(id).await.unwrap();
    assert_eq!(row.rename, 2, "永久删除标记");
    assert_eq!(row.action, "delete");
    // 行与磁盘文件都保留（Go 只置 rename=2，物理清理在 Cleanup 任务里）。
    assert!(h.cfg.file_dat_path(UID, id).exists());
    // 清空后回收站列表为空（rename=2 被排除）
    let recycle = h
        .get_json(&format!("/api/files?vault={VAULT}&isRecycle=true"), Some(&tok))
        .await;
    assert_eq!(recycle["data"]["pager"]["totalRows"], 0);
}

// ---------------------------------------------------------------------------
// REST：重命名
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_rename_moves_physical_file() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let up = h.upload(&tok, VAULT, "old.png", b"rename-body").await;
    let old_id = up["data"]["id"].as_i64().expect("id");

    let renamed = h
        .request(
            reqwest::Method::POST,
            "/api/file/rename",
            Some(&tok),
            Some(json!({
                "vault": VAULT,
                "path": "new/place.png",
                "pathHash": encode_hash32("new/place.png"),
                "oldPath": "old.png",
                "oldPathHash": encode_hash32("old.png"),
            })),
        )
        .await;
    assert_eq!(renamed["code"], 1, "resp={renamed}");
    let new_id = renamed["data"]["id"].as_i64().expect("new id");
    assert_ne!(new_id, old_id);
    assert_eq!(renamed["data"]["path"], "new/place.png");
    assert_eq!(renamed["data"]["contentHash"], encode_hash32_bytes(b"rename-body"));

    // 旧行：action=delete + rename=1；物理文件已搬到新 id 目录。
    let old = h.file_row(old_id).await.unwrap();
    assert_eq!(old.action, "delete");
    assert_eq!(old.rename, 1);
    assert!(!h.cfg.file_dat_path(UID, old_id).exists());
    assert_eq!(
        std::fs::read(h.cfg.file_dat_path(UID, new_id)).expect("new dat"),
        b"rename-body"
    );

    // 新路径可下载
    let (_, _, bytes) = h
        .get_raw(&format!("/api/file?vault={VAULT}&path=new/place.png"), Some(&tok))
        .await;
    assert_eq!(bytes, b"rename-body");
}

#[tokio::test]
async fn rest_rename_to_existing_returns_467_and_invalid_path_444() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    h.upload(&tok, VAULT, "a.png", b"a").await;
    h.upload(&tok, VAULT, "b.png", b"b").await;

    let conflict = h
        .request(
            reqwest::Method::POST,
            "/api/file/rename",
            Some(&tok),
            Some(json!({
                "vault": VAULT,
                "path": "b.png",
                "oldPath": "a.png",
            })),
        )
        .await;
    assert_eq!(conflict["code"], 467, "resp={conflict}");

    let bad = h
        .request(
            reqwest::Method::POST,
            "/api/file/rename",
            Some(&tok),
            Some(json!({
                "vault": VAULT,
                "path": "/abs/evil.png",
                "oldPath": "a.png",
            })),
        )
        .await;
    assert_eq!(bad["code"], 444, "resp={bad}");
}

// ---------------------------------------------------------------------------
// WS：FileUploadCheck → 00 分片 → FileUploadAck
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_file_upload_check_chunk_upload_and_ack() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let data = b"chunked-attachment-payload";
    let path = "up/photo.png";
    let ph = encode_hash32(path);
    let ch = encode_hash32_bytes(data);

    send_json(
        &mut ws,
        "FileUploadCheck",
        &json!({
            "vault": VAULT, "path": path, "pathHash": ph, "contentHash": ch,
            "size": data.len(), "ctime": 1_700_000_000_000i64,
            "mtime": 1_700_000_000_500i64, "context": "ctx-up",
        }),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileUpload", "resp={body}");
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["pathHash"], ph);
    assert_eq!(body["vault"], VAULT);
    assert_eq!(body["context"], "ctx-up");
    let session = body["data"]["sessionId"].as_str().expect("session").to_string();
    assert_eq!(session.len(), 36, "sessionId 必须是 36 字符 uuid");

    // 一个分片（fixture chunkSize = 512KB > payload）
    ws.send(WsMessage::Binary(
        chunk_frame(&session, 0, data).into(),
    ))
    .await
    .expect("send chunk");

    // 先到的是裸 Success（幂等回执），再到 FileUploadAck。
    let mut ack: Option<Value> = None;
    for _ in 0..3 {
        let text = next_text(&mut ws).await;
        if let Some((a, b)) = text.split_once('|') {
            if a == "FileUploadAck" {
                ack = Some(serde_json::from_str(b).expect("json"));
                break;
            }
        }
    }
    let ack = ack.expect("FileUploadAck");
    assert_eq!(ack["code"], 1, "resp={ack}");
    assert_eq!(ack["data"]["path"], path);
    assert!(ack["data"]["lastTime"].as_i64().unwrap() > 0);

    // 落库 + 落盘
    let pool = h.db.file(UID).await.expect("file db");
    let row = sqlx::query("SELECT id, content_hash, size FROM file WHERE path_hash = ?")
        .bind(&ph)
        .fetch_one(&pool)
        .await
        .expect("row");
    let id: i64 = row.get("id");
    assert_eq!(row.get::<String, _>("content_hash"), ch);
    assert_eq!(row.get::<i64, _>("size"), data.len() as i64);
    assert_eq!(std::fs::read(h.cfg.file_dat_path(UID, id)).expect("dat"), data);

    // 重复分片 → 幂等 Success（会话已移除后回 463 也可接受，这里只断言不 panic）
    ws.send(WsMessage::Binary(chunk_frame(&session, 0, data).into()))
        .await
        .expect("send dup");
    let text = next_text(&mut ws).await;
    assert!(
        text.contains("\"code\":1") || text.contains("\"code\":463"),
        "resp={text}"
    );
}

#[tokio::test]
async fn ws_file_upload_check_same_content_returns_no_update() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let data = b"same";
    let path = "same.png";
    let ph = encode_hash32(path);
    let ch = encode_hash32_bytes(data);

    // 先建一行
    let pool = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (vault_id, action, fid, path, path_hash, content_hash, save_path, rename,
         size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (1, 'create', 0, ?, ?, ?, '', 0, 4, 100, 200, 300,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(path)
    .bind(&ph)
    .bind(&ch)
    .execute(&pool)
    .await
    .expect("insert");

    // 内容与 mtime 全一致 → SuccessNoUpdate(6)
    send_json(
        &mut ws,
        "FileUploadCheck",
        &json!({
            "vault": VAULT, "path": path, "pathHash": ph, "contentHash": ch,
            "size": 4, "ctime": 100, "mtime": 200, "context": "c",
        }),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileUploadCheck", "resp={body}");
    assert_eq!(body["code"], 6, "resp={body}");

    // 客户端 mtime 更旧 → FileSyncMtime（且不带 vault，与 Go 一致）
    send_json(
        &mut ws,
        "FileUploadCheck",
        &json!({
            "vault": VAULT, "path": path, "pathHash": ph, "contentHash": ch,
            "size": 4, "ctime": 100, "mtime": 50, "context": "c2",
        }),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncMtime", "resp={body}");
    assert_eq!(body["data"]["mtime"], 200);
    assert_eq!(body["context"], "c2");
    assert!(body.get("vault").is_none(), "Go 此处不带 vault: {body}");

    // 客户端 mtime 更新 → 只刷 mtime，仍回 6
    send_json(
        &mut ws,
        "FileUploadCheck",
        &json!({
            "vault": VAULT, "path": path, "pathHash": ph, "contentHash": ch,
            "size": 4, "ctime": 100, "mtime": 900, "context": "c3",
        }),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileUploadCheck", "resp={body}");
    assert_eq!(body["code"], 6, "resp={body}");
    let mtime: i64 = sqlx::query("SELECT mtime FROM file WHERE path_hash = ?")
        .bind(&ph)
        .fetch_one(&pool)
        .await
        .expect("row")
        .get("mtime");
    assert_eq!(mtime, 900);
}

#[tokio::test]
async fn ws_file_upload_check_missing_fields_305() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    send_json(
        &mut ws,
        "FileUploadCheck",
        &json!({"vault": VAULT, "path": "x.png", "pathHash": "", "contentHash": "c",
                "ctime": 1, "mtime": 1}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileUploadCheck");
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["details"], "pathHash is required");
}

// ---------------------------------------------------------------------------
// WS：FileSync 三种判定 + 分页
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_file_sync_requests_upload_for_unknown_client_file() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let path = "sync/new.png";
    let ph = encode_hash32(path);
    let ch = encode_hash32_bytes(b"payload");

    send_json(
        &mut ws,
        "FileSync",
        &json!({
            "context": "ctx-sync", "vault": VAULT, "lastTime": 0, "batchIndex": 0,
            "totalBatches": 1,
            "files": [{"path": path, "pathHash": ph, "contentHash": ch,
                       "mtime": 1_700_000_000_000i64, "ctime": 1_700_000_000_000i64,
                       "size": 7}],
            "delFiles": [], "missingFiles": [],
        }),
    )
    .await;
    let (action, end) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncEnd", "resp={end}");
    assert_eq!(end["code"], 1);
    assert_eq!(end["data"]["needUploadCount"], 1);
    assert_eq!(end["data"]["needModifyCount"], 0);
    assert_eq!(end["data"]["needDeleteCount"], 0);
    assert!(end["data"]["lastTime"].as_i64().unwrap() > 0);
    assert_eq!(end["vault"], VAULT);
    assert_eq!(end["context"], "ctx-sync");

    // 首拉分页
    send_json(&mut ws, "FileSyncPageAck", &json!({"context": "ctx-sync", "pageIndex": -1})).await;
    let (action, page) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncPage", "resp={page}");
    assert_eq!(page["data"]["pageIndex"], 0);
    assert_eq!(page["data"]["totalCount"], 1);
    assert_eq!(page["data"]["isLast"], true);

    let (action, item) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileUpload", "resp={item}");
    assert_eq!(item["data"]["pathHash"], ph);
    assert!(item["data"]["sessionId"].as_str().unwrap().len() == 36);
}

#[tokio::test]
async fn ws_file_sync_pushes_modify_and_delete() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let pool = h.db.file(UID).await.expect("file db");
    // 一行正常、一行已删除，updated_timestamp 都 > 0
    for (id, path, action, ts) in [
        (1i64, "keep.png", "create", 1_000i64),
        (2i64, "gone.png", "delete", 2_000i64),
    ] {
        sqlx::query(
            "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
             rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
             VALUES (?, 1, ?, 0, ?, ?, 'ch', '', 0, 10, 100, 200, ?,
             '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
        )
        .bind(id)
        .bind(action)
        .bind(path)
        .bind(encode_hash32(path))
        .bind(ts)
        .execute(&pool)
        .await
        .expect("insert");
    }

    send_json(
        &mut ws,
        "FileSync",
        &json!({"context": "c-dl", "vault": VAULT, "lastTime": 0, "batchIndex": 0,
                "totalBatches": 1, "files": [], "delFiles": [], "missingFiles": []}),
    )
    .await;
    let (action, end) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncEnd", "resp={end}");
    assert_eq!(end["data"]["needModifyCount"], 1);
    assert_eq!(end["data"]["needDeleteCount"], 1);
    assert_eq!(end["data"]["needUploadCount"], 0);

    send_json(&mut ws, "FileSyncPageAck", &json!({"context": "c-dl", "pageIndex": -1})).await;
    let (action, page) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncPage", "resp={page}");
    assert_eq!(page["data"]["totalCount"], 2);

    let mut seen = Vec::new();
    for _ in 0..2 {
        let (action, body) = split_frame(&next_text(&mut ws).await);
        seen.push((action.to_string(), body));
    }
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(seen[0].0, "FileSyncDelete");
    assert_eq!(seen[0].1["data"]["path"], "gone.png");
    assert_eq!(seen[1].0, "FileSyncUpdate");
    assert_eq!(seen[1].1["data"]["path"], "keep.png");
    assert_eq!(seen[1].1["data"]["contentHash"], "ch");
    assert_eq!(seen[1].1["vault"], VAULT);
    assert_eq!(seen[1].1["context"], "c-dl");
}

#[tokio::test]
async fn ws_file_sync_mtime_mismatch_reports_sync_mtime() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let path = "mt.png";
    let ph = encode_hash32(path);
    let ch = encode_hash32_bytes(b"same-bytes");
    let pool = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (5, 1, 'create', 0, ?, ?, ?, '', 0, 10, 100, 500, 1000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(path)
    .bind(&ph)
    .bind(&ch)
    .execute(&pool)
    .await
    .expect("insert");

    send_json(
        &mut ws,
        "FileSync",
        &json!({"context": "c-mt", "vault": VAULT, "lastTime": 0, "batchIndex": 0,
                "totalBatches": 1,
                "files": [{"path": path, "pathHash": ph, "contentHash": ch,
                           "mtime": 400, "ctime": 100, "size": 10}],
                "delFiles": [], "missingFiles": []}),
    )
    .await;
    let (_, end) = split_frame(&next_text(&mut ws).await);
    assert_eq!(end["data"]["needSyncMtimeCount"], 1, "resp={end}");
    assert_eq!(end["data"]["needModifyCount"], 0);

    send_json(&mut ws, "FileSyncPageAck", &json!({"context": "c-mt", "pageIndex": -1})).await;
    let (action, _page) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncPage");
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncMtime", "resp={body}");
    assert_eq!(body["data"]["mtime"], 500);
}

#[tokio::test]
async fn ws_file_sync_client_delete_soft_deletes() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let path = "todel.png";
    let ph = encode_hash32(path);
    let pool = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (9, 1, 'create', 0, ?, ?, 'ch', '', 0, 1, 1, 1, 1000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(path)
    .bind(&ph)
    .execute(&pool)
    .await
    .expect("insert");

    send_json(
        &mut ws,
        "FileSync",
        &json!({"context": "c-del", "vault": VAULT, "lastTime": 0, "batchIndex": 0,
                "totalBatches": 1, "files": [],
                "delFiles": [{"path": path, "pathHash": ph}], "missingFiles": []}),
    )
    .await;
    let (_, end) = split_frame(&next_text(&mut ws).await);
    assert_eq!(end["code"], 1, "resp={end}");
    let action: String = sqlx::query("SELECT action FROM file WHERE id = 9")
        .fetch_one(&pool)
        .await
        .expect("row")
        .get("action");
    assert_eq!(action, "delete");
}

// ---------------------------------------------------------------------------
// WS：FileDelete / FileRename / FileRePush
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_file_delete_ack_and_broadcast() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let path = "d.png";
    let ph = encode_hash32(path);
    let pool = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (11, 1, 'create', 0, ?, ?, 'ch', '', 0, 1, 1, 1, 1000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(path)
    .bind(&ph)
    .execute(&pool)
    .await
    .expect("insert");

    send_json(
        &mut ws,
        "FileDelete",
        &json!({"vault": VAULT, "path": path, "pathHash": ph, "context": "cd"}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileDeleteAck", "resp={body}");
    assert_eq!(body["code"], 1);
    assert_eq!(body["data"]["path"], path);
    assert_eq!(body["data"]["pathHash"], ph);
    assert_eq!(body["context"], "cd");
    assert!(body["data"]["lastTime"].as_i64().unwrap() >= 1000);
    assert_eq!(h.file_row(11).await.unwrap().action, "delete");

    // 不存在 → 455
    send_json(
        &mut ws,
        "FileDelete",
        &json!({"vault": VAULT, "path": "nope.png", "pathHash": encode_hash32("nope.png")}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileDelete", "resp={body}");
    assert_eq!(body["code"], 455);
}

#[tokio::test]
async fn ws_file_rename_ack_and_row_moves() {
    let h = Harness::new().await;
    // 先做 REST 上传（会广播 FileSyncUpdate，此时尚无 WS 连接），再建 WS 连接，
    // 避免广播帧插进本用例期望的帧序列里。
    let up = h
        .upload(&h.token(T_REST_FULL), VAULT, "r/old.png", b"body")
        .await;
    let old_id = up["data"]["id"].as_i64().expect("id");
    let mut ws = ws_auth(&h, T_WS_FULL).await;

    send_json(
        &mut ws,
        "FileRename",
        &json!({"vault": VAULT, "path": "r/new.png",
                "pathHash": encode_hash32("r/new.png"),
                "oldPath": "r/old.png",
                "oldPathHash": encode_hash32("r/old.png"), "context": "cr"}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileRenameAck", "resp={body}");
    assert_eq!(body["code"], 1);
    assert_eq!(body["data"]["path"], "r/new.png");
    assert_eq!(body["context"], "cr");

    let old = h.file_row(old_id).await.unwrap();
    assert_eq!((old.action.as_str(), old.rename), ("delete", 1));
    // 磁盘搬家成功
    let pool = h.db.file(UID).await.expect("file db");
    let new_id: i64 = sqlx::query("SELECT id FROM file WHERE path_hash = ? AND action != 'delete'")
        .bind(encode_hash32("r/new.png"))
        .fetch_one(&pool)
        .await
        .expect("new row")
        .get("id");
    assert_eq!(
        std::fs::read(h.cfg.file_dat_path(UID, new_id)).expect("dat"),
        b"body"
    );
}

#[tokio::test]
async fn ws_file_re_push_update_or_delete() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    let path = "rp.png";
    let ph = encode_hash32(path);
    let pool = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (21, 1, 'create', 0, ?, ?, 'chx', '', 0, 3, 1, 2, 1000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(path)
    .bind(&ph)
    .execute(&pool)
    .await
    .expect("insert");

    send_json(&mut ws, "FileRePush", &json!({"vault": VAULT, "path": path, "pathHash": ph})).await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncUpdate", "resp={body}");
    assert_eq!(body["data"]["pathHash"], ph);
    assert_eq!(body["data"]["contentHash"], "chx");

    // 未知路径 → FileSyncDelete
    send_json(
        &mut ws,
        "FileRePush",
        &json!({"vault": VAULT, "path": "ghost.png", "pathHash": encode_hash32("ghost.png")}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncDelete", "resp={body}");
    assert_eq!(body["data"]["path"], "ghost.png");
}

// ---------------------------------------------------------------------------
// WS：FileChunkDownload 分片 → 重组 → 内容一致
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_file_chunk_download_reassembles_to_original() {
    let h = Harness::new().await;
    // 3.5 个分片（fixture chunkSize = 512KB）
    let chunk = 512 * 1024usize;
    let data: Vec<u8> = (0..(chunk * 3 + 1234)).map(|i| (i % 251) as u8).collect();
    // 先上传（广播发生时尚无 WS 连接），再建 WS。
    let up = h.upload(&h.token(T_REST_FULL), VAULT, "big.bin", &data).await;
    assert_eq!(up["code"], 1, "resp={up}");
    let ph = encode_hash32("big.bin");
    let mut ws = ws_auth(&h, T_WS_FULL).await;

    send_json(
        &mut ws,
        "FileChunkDownload",
        &json!({"vault": VAULT, "path": "big.bin", "pathHash": ph, "context": "cdl"}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncChunkDownload", "resp={body}");
    assert_eq!(body["code"], 1);
    assert_eq!(body["data"]["size"], data.len() as i64);
    assert_eq!(body["data"]["chunkSize"], chunk as i64);
    assert_eq!(body["data"]["totalChunks"], 4);
    let session = body["data"]["sessionId"].as_str().expect("session").to_string();

    // 逐帧收二进制并校验帧头
    let mut out = Vec::with_capacity(data.len());
    for expect_idx in 0..4u32 {
        let frame = next_binary(&mut ws).await;
        assert_eq!(&frame[..2], b"00", "前缀必须是 00");
        assert_eq!(&frame[2..38], session.as_bytes(), "帧内 sessionID 必须一致");
        let idx = u32::from_be_bytes([frame[38], frame[39], frame[40], frame[41]]);
        assert_eq!(idx, expect_idx, "分片索引必须按序");
        out.extend_from_slice(&frame[42..]);
    }
    assert_eq!(out.len(), data.len(), "重组后长度一致");
    assert_eq!(out, data, "分片 → 重组 → 内容一致");
}

#[tokio::test]
async fn ws_file_chunk_download_unknown_path_456() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    send_json(
        &mut ws,
        "FileChunkDownload",
        &json!({"vault": VAULT, "path": "nope.bin", "pathHash": encode_hash32("nope.bin")}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileChunkDownload", "resp={body}");
    assert_eq!(body["code"], 456, "resp={body}");
}

// ---------------------------------------------------------------------------
// WS：RBAC
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ws_file_write_scope_denied_315_then_repush() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_READ).await;
    let path = "ro.png";
    let ph = encode_hash32(path);
    let pool = h.db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (31, 1, 'create', 0, ?, ?, 'ch', '', 0, 1, 1, 1, 1000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(path)
    .bind(&ph)
    .execute(&pool)
    .await
    .expect("insert");

    // FileDelete 需要 file_w → 315 + details，然后内联 FileRePush 回 FileSyncUpdate
    send_json(
        &mut ws,
        "FileDelete",
        &json!({"vault": VAULT, "path": path, "pathHash": ph}),
    )
    .await;
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileDeleteAck", "resp={body}");
    assert_eq!(body["code"], 315, "resp={body}");
    assert_eq!(body["details"], format!("Permission denied: {path}"));
    // 不得落库
    assert_eq!(h.file_row(31).await.unwrap().action, "create");

    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "FileSyncUpdate", "re-push 应回当前服务端内容: {body}");
    assert_eq!(body["data"]["path"], path);
}

#[tokio::test]
async fn ws_binary_chunk_requires_file_w() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_READ).await;
    ws.send(WsMessage::Binary(
        chunk_frame("00000000-0000-4000-8000-000000000000", 0, b"x").into(),
    ))
    .await
    .expect("send");
    // 裸 JSON 帧（无 action 前缀），对齐 Go `ToResponse` 无 action 的分支。
    let text = next_text(&mut ws).await;
    assert!(!text.contains('|'), "应为裸 JSON 帧: {text}");
    let body: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["code"], 315, "resp={body}");
    assert_eq!(body["details"], "Permission denied: binary 00");
}

#[tokio::test]
async fn ws_unknown_binary_prefix_reports_not_implemented() {
    let h = Harness::new().await;
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    // 真未知前缀（非 `00`/`pb`）仍回 Error 明示未实现。
    let mut frame = b"zz".to_vec();
    frame.extend_from_slice(&[1, 2, 3]);
    ws.send(WsMessage::Binary(frame.into()))
        .await
        .expect("send");
    let (action, body) = split_frame(&next_text(&mut ws).await);
    assert_eq!(action, "Error");
    assert_eq!(body["code"], 300);
    assert!(body["details"].as_str().unwrap().contains("not implemented"));

    // `pb` 前缀在未协商 protobuf 的连接上按 Go 语义直接丢弃（不回 Error）：
    // 随后文本 ClientInfo 的响应应是下一帧（若丢弃未生效会先收到 Error 帧）。
    let mut pb_frame = b"pb".to_vec();
    pb_frame.extend_from_slice(&[1, 2, 3]);
    ws.send(WsMessage::Binary(pb_frame.into()))
        .await
        .expect("send pb");
    ws.send(WsMessage::Text(
        r#"ClientInfo|{"name":"Obsidian","version":"1.0.0","type":"ObsidianPlugin","protobuf":false}"#
            .into(),
    ))
    .await
    .expect("send client info");
    let resp = next_text(&mut ws).await;
    assert!(resp.starts_with("ClientInfo|"), "未协商 pb 应静默丢弃，实际 resp={resp}");
}

// ---------------------------------------------------------------------------
// 只读影子模式门禁（`FNS_READONLY=true`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn readonly_mode_blocks_every_file_write_path() {
    let h = Harness::readonly_gate().await;
    let tok = h.token(T_REST_FULL);

    // REST 上传
    let up = h.upload(&tok, VAULT, "ro.png", b"x").await;
    assert_eq!(up["code"], 300, "resp={up}");
    assert_eq!(up["details"], "read-only mode: write is disabled");

    // REST 删除
    let del = h
        .request(
            reqwest::Method::DELETE,
            &format!("/api/file?vault={VAULT}&path=ro.png&pathHash={}", encode_hash32("ro.png")),
            Some(&tok),
            None,
        )
        .await;
    assert_eq!(del["code"], 300, "resp={del}");

    // WS 写类 action
    let mut ws = ws_auth(&h, T_WS_FULL).await;
    for action in ["FileDelete", "FileRename", "FileUploadCheck"] {
        send_json(
            &mut ws,
            action,
            &json!({"vault": VAULT, "path": "ro.png", "pathHash": encode_hash32("ro.png"),
                    "oldPath": "ro.png", "oldPathHash": encode_hash32("ro.png"),
                    "contentHash": "c", "ctime": 1, "mtime": 1}),
        )
        .await;
        let (got, body) = split_frame(&next_text(&mut ws).await);
        assert_eq!(got, action, "resp={body}");
        assert_eq!(body["code"], 300, "action={action} resp={body}");
    }

    // 二进制分片
    ws.send(WsMessage::Binary(
        chunk_frame("00000000-0000-4000-8000-000000000000", 0, b"x").into(),
    ))
    .await
    .expect("send");
    let text = next_text(&mut ws).await;
    let body: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(body["code"], 300, "resp={body}");

    assert_eq!(h.file_count().await, 0, "只读模式不得产生任何 file 行");
}

// ---------------------------------------------------------------------------
// REST：Range / ETag 缓存语义（Go `http.ServeContent` 行为）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_content_supports_range_and_if_none_match() {
    let h = Harness::new().await;
    let tok = h.token(T_REST_FULL);
    let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let up = h.upload(&tok, VAULT, "r.bin", &data).await;
    assert_eq!(up["code"], 1, "resp={up}");
    let etag = encode_hash32_bytes(&data);

    // Range: bytes=10-19 → 206 + Content-Range
    let resp = reqwest::Client::new()
        .get(format!("{}/api/file?vault={VAULT}&path=r.bin", h.base))
        .bearer_auth(&tok)
        .header("range", "bytes=10-19")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 206);
    assert_eq!(
        resp.headers()["content-range"].to_str().unwrap(),
        "bytes 10-19/1000"
    );
    assert_eq!(resp.bytes().await.unwrap().to_vec(), data[10..=19]);

    // Range: bytes=990- → 尾部
    let resp = reqwest::Client::new()
        .get(format!("{}/api/file?vault={VAULT}&path=r.bin", h.base))
        .bearer_auth(&tok)
        .header("range", "bytes=990-")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.bytes().await.unwrap().to_vec(), data[990..]);

    // Range: bytes=-5 → 末尾 5 字节
    let resp = reqwest::Client::new()
        .get(format!("{}/api/file?vault={VAULT}&path=r.bin", h.base))
        .bearer_auth(&tok)
        .header("range", "bytes=-5")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 206);
    assert_eq!(resp.bytes().await.unwrap().to_vec(), data[995..]);

    // If-None-Match 命中 → 304 无正文
    let resp = reqwest::Client::new()
        .get(format!("{}/api/file?vault={VAULT}&path=r.bin", h.base))
        .bearer_auth(&tok)
        .header("if-none-match", &etag)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 304);
    assert!(resp.bytes().await.unwrap().is_empty());
}
