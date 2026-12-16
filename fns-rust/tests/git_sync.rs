//! `/api/git-sync/*` 集成测试（7 个端点，WebGUI 专属）。
//!
//! 真实 HTTP + 真实 SQLite（主库 + vault/user/file/setting/git_sync 分库）+ 真实系统 `git`。
//!
//! 覆盖范围：
//! - 配置 CRUD：空列表 `null`、创建/更新/删除、密码不回显、vault 白名单 315、
//!   缺 id 305、不存在 510、未知 vault 420；
//! - 仓库 URL 校验（`git_sync_service.go:324`）：缺协议 / 非法协议 / 私网 / 回环 → 512；
//! - `validate`：缺 repoUrl 305、非法 URL 512（成功路径需真实网络，故不在此验证）；
//! - `histories`：分页 + 空列表 `null` + `ORDER BY id DESC`；
//! - `clean`：重置状态并删除历史；
//! - `execute`：后台真实 clone/commit/push 到本机 `git init --bare` 远程（**不访问外网**），
//!   轮询 DB 直到同步完成，再用系统 `git` 校验裸库分支内容。
//!
//! 临时目录与 git 裸库一律落在 `/root` 下（`tempfile::Builder::tempdir_in("/root")`），
//! 满足「不使用 /tmp 或 /var/tmp 存放临时 git 仓库」的约束。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;

const UID: i64 = 1;
const OTHER_UID: i64 = 2;
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
/// 未过期的 `expired_at`（Go 侧 `time.Now().After` 为 false）。
const FUTURE: &str = "2099-01-01 00:00:00";

// 令牌表：
// 1 = uid1，登录令牌 + webgui（全 vault）→ 正常
// 2 = uid1，API 令牌（issue_type=2）→ 314
// 3 = uid1，登录令牌 + webgui，仅 "othervault" → 越界 315
// 4 = uid2，登录令牌 + webgui（全 vault）→ 跨用户 510
const T_WEBGUI: i64 = 1;
const T_API: i64 = 2;
const T_LIMITED: i64 = 3;
const T_OTHER_WEBGUI: i64 = 4;

/// 合法但不可达的公网 URL：用 IP 字面量，避免任何 DNS / 网络依赖。
const PUBLIC_URL: &str = "https://93.184.216.34/org/repo.git";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        // 关键：临时目录放 /root 下（不放 /tmp），内部还要建 git 裸库。
        let tmp = tempfile::Builder::new()
            .prefix("fns-git-sync-test-")
            .tempdir_in("/root")
            .expect("tempdir in /root");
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

        Self {
            base: format!("http://{addr}"),
            cfg,
            db,
            _tmp: tmp,
        }
    }

    fn token(&self, uid: i64, token_id: i64) -> String {
        sign_token(&self.cfg, uid, token_id, NONCE, 3600)
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<Value>,
    ) -> Value {
        let client = reqwest::Client::new();
        let url = format!("{}{}", self.base, path);
        let mut req = match method {
            "GET" => client.get(url),
            "POST" => client.post(url),
            "DELETE" => client.delete(url),
            other => panic!("unsupported method {other}"),
        };
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    fn webgui_tok(&self) -> String {
        self.token(UID, T_WEBGUI)
    }

    async fn webgui_get(&self, path: &str) -> Value {
        let tok = self.webgui_tok();
        self.send("GET", path, Some(&tok), &[("x-client", "webgui")], None)
            .await
    }

    async fn webgui_post(&self, path: &str, body: Value) -> Value {
        let tok = self.webgui_tok();
        self.send(
            "POST",
            path,
            Some(&tok),
            &[("x-client", "webgui")],
            Some(body),
        )
        .await
    }

    async fn webgui_delete(&self, path: &str, body: Value) -> Value {
        let tok = self.webgui_tok();
        self.send(
            "DELETE",
            path,
            Some(&tok),
            &[("x-client", "webgui")],
            Some(body),
        )
        .await
    }

    async fn git_pool(&self, uid: i64) -> sqlx::SqlitePool {
        self.db.git_sync(uid).await.expect("git_sync pool")
    }
}

async fn seed(db: &Db) {
    let rows: [(i64, i64, i64, &str, &str); 4] = [
        (T_WEBGUI, UID, 1, "webgui", ""),
        (T_API, UID, 2, "", ""),
        (T_LIMITED, UID, 1, "webgui", "othervault"),
        (T_OTHER_WEBGUI, OTHER_UID, 1, "webgui", ""),
    ];
    for (id, uid, issue, client, vaults) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,
             user_agent, status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, 'p:rest c:* f:*', ?, '', '', 1, ?, ?,
             '2026-01-01 00:00:00', '2026-01-01 00:00:00', ?)",
        )
        .bind(id)
        .bind(uid)
        .bind(NONCE)
        .bind(client)
        .bind(issue)
        .bind(FUTURE)
        .bind(vaults)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }

    let vp = db.vault(UID).await.expect("vault pool");
    for (id, name) in [(1i64, "obsidian"), (2, "othervault")] {
        sqlx::query("INSERT INTO vault (id, vault, is_deleted) VALUES (?, ?, 0)")
            .bind(id)
            .bind(name)
            .execute(&vp)
            .await
            .expect("insert vault");
    }
}

// ---------------------------------------------------------------------------
// 配置读取 / 创建 / 更新 / 删除
// ---------------------------------------------------------------------------

#[tokio::test]
async fn configs_empty_list_is_null() {
    let h = Harness::new().await;
    let body = h.webgui_get("/api/git-sync/configs").await;
    assert_eq!(body["code"], 1, "resp={body}");
    // Go `var res []*DTO` 为 nil slice → JSON null（不是 []）。
    assert!(body["data"].is_null(), "resp={body}");
}

#[tokio::test]
async fn create_config_defaults_and_password_masking() {
    let h = Harness::new().await;
    let body = h
        .webgui_post(
            "/api/git-sync/config",
            json!({
                "vault": "obsidian",
                "repoUrl": PUBLIC_URL,
                "username": "someone",
                "password": "secret123",
                "isEnabled": true,
                "delay": 5,
                "retentionDays": 7,
                "includeConfig": true,
                "configSyncRules": ["a/", "b.md"],
            }),
        )
        .await;
    assert_eq!(body["code"], 3, "resp={body}");
    let d = &body["data"];
    assert_eq!(d["uid"], UID);
    assert_eq!(d["vault"], "obsidian");
    assert_eq!(d["branch"], "main", "branch 为空回落 main");
    assert_eq!(d["isEnabled"], true);
    assert_eq!(d["delay"], 5);
    assert_eq!(d["retentionDays"], 7);
    assert_eq!(d["includeConfig"], true);
    assert_eq!(d["configSyncRules"], json!(["a/", "b.md"]));
    // 密码永不回显；明文不得出现在响应任何位置。
    assert_eq!(d["password"], "", "resp={body}");
    assert!(!body.to_string().contains("secret123"), "密码泄漏: {body}");

    // 列表同样脱敏，且按 id DESC 单条。
    let list = h.webgui_get("/api/git-sync/configs").await;
    assert_eq!(list["code"], 1, "resp={list}");
    let arr = list["data"].as_array().expect("array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["password"], "");
    assert_eq!(arr[0]["vault"], "obsidian");
    assert!(!list.to_string().contains("secret123"));
}

#[tokio::test]
async fn update_config_keeps_id_and_vault_when_vault_omitted() {
    let h = Harness::new().await;
    let created = h
        .webgui_post(
            "/api/git-sync/config",
            json!({"vault": "obsidian", "repoUrl": PUBLIC_URL}),
        )
        .await;
    let id = created["data"]["id"].as_i64().expect("id");

    let updated = h
        .webgui_post(
            "/api/git-sync/config",
            json!({"id": id, "repoUrl": PUBLIC_URL, "branch": "dev", "retentionDays": -1}),
        )
        .await;
    assert_eq!(updated["code"], 3, "resp={updated}");
    assert_eq!(updated["data"]["id"], id);
    assert_eq!(updated["data"]["branch"], "dev");
    // Go：vault 为空时保持原 VaultID（`git_sync_service.go:200-209`）。
    assert_eq!(updated["data"]["vault"], "obsidian");
    assert_eq!(updated["data"]["retentionDays"], -1);
}

#[tokio::test]
async fn create_config_305_when_repo_url_missing() {
    let h = Harness::new().await;
    let body = h
        .webgui_post("/api/git-sync/config", json!({"vault": "obsidian"}))
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
}

#[tokio::test]
async fn create_config_420_when_vault_unknown() {
    let h = Harness::new().await;
    let body = h
        .webgui_post(
            "/api/git-sync/config",
            json!({"vault": "ghost", "repoUrl": PUBLIC_URL}),
        )
        .await;
    assert_eq!(body["code"], 420, "resp={body}");
}

#[tokio::test]
async fn create_config_315_when_vault_out_of_token_scope() {
    let h = Harness::new().await;
    let tok = h.token(UID, T_LIMITED);
    let body = h
        .send(
            "POST",
            "/api/git-sync/config",
            Some(&tok),
            &[("x-client", "webgui")],
            Some(json!({"vault": "obsidian", "repoUrl": PUBLIC_URL})),
        )
        .await;
    assert_eq!(body["code"], 315, "resp={body}");
}

#[tokio::test]
async fn all_git_sync_endpoints_314_for_non_webgui_client() {
    let h = Harness::new().await;
    let tok = h.token(UID, T_API);
    for (method, path, body) in [
        ("GET", "/api/git-sync/configs", None),
        ("GET", "/api/git-sync/histories", None),
        ("POST", "/api/git-sync/config", Some(json!({"repoUrl": PUBLIC_URL}))),
        ("POST", "/api/git-sync/validate", Some(json!({"repoUrl": PUBLIC_URL}))),
        ("POST", "/api/git-sync/config/execute", Some(json!({"id": 1}))),
        ("DELETE", "/api/git-sync/config", Some(json!({"id": 1}))),
        ("DELETE", "/api/git-sync/config/clean", Some(json!({"configId": 1}))),
    ] {
        let resp = h
            .send(method, path, Some(&tok), &[("x-client", "ObsidianPlugin")], body)
            .await;
        assert_eq!(resp["code"], 314, "{method} {path} resp={resp}");
    }
}

#[tokio::test]
async fn delete_config_missing_id_305_and_not_found_510() {
    let h = Harness::new().await;
    let zero = h
        .webgui_delete("/api/git-sync/config", json!({"id": 0}))
        .await;
    assert_eq!(zero["code"], 305, "resp={zero}");

    let miss = h
        .webgui_delete("/api/git-sync/config", json!({"id": 9999}))
        .await;
    assert_eq!(miss["code"], 510, "resp={miss}");

    // 跨用户：uid2 删除 uid1 的配置 → 510（归属校验）。
    let created = h
        .webgui_post(
            "/api/git-sync/config",
            json!({"vault": "obsidian", "repoUrl": PUBLIC_URL}),
        )
        .await;
    let id = created["data"]["id"].as_i64().expect("id");
    let other_tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let cross = h
        .send(
            "DELETE",
            "/api/git-sync/config",
            Some(&other_tok),
            &[("x-client", "webgui")],
            Some(json!({"id": id})),
        )
        .await;
    assert_eq!(cross["code"], 510, "resp={cross}");

    // 正确用户删除 → 1。
    let ok = h.webgui_delete("/api/git-sync/config", json!({"id": id})).await;
    assert_eq!(ok["code"], 1, "resp={ok}");
    let list = h.webgui_get("/api/git-sync/configs").await;
    assert!(list["data"].is_null(), "resp={list}");
}

// ---------------------------------------------------------------------------
// 仓库 URL 校验
// ---------------------------------------------------------------------------

#[tokio::test]
async fn create_config_512_for_unsafe_or_invalid_urls() {
    let h = Harness::new().await;
    let cases = [
        ("ftp://example.com/x.git", "unsupported protocol"),
        ("example.com/org/repo.git", "missing protocol"),
        ("http://127.0.0.1/repo.git", "loopback"),
        ("http://10.0.0.1/repo.git", "private"),
        ("file:///tmp/repo.git", "file scheme"),
    ];
    for (url, why) in cases {
        let body = h
            .webgui_post(
                "/api/git-sync/config",
                json!({"vault": "obsidian", "repoUrl": url}),
            )
            .await;
        assert_eq!(body["code"], 512, "{why} url={url} resp={body}");
    }

    // scp-like SSH 允许（不触网，仅格式校验）。
    let ok = h
        .webgui_post(
            "/api/git-sync/config",
            json!({"vault": "obsidian", "repoUrl": "git@github.com:org/repo.git"}),
        )
        .await;
    assert_eq!(ok["code"], 3, "resp={ok}");
}

#[tokio::test]
async fn validate_305_and_512_without_touching_network() {
    let h = Harness::new().await;
    let missing = h.webgui_post("/api/git-sync/validate", json!({})).await;
    assert_eq!(missing["code"], 305, "resp={missing}");

    let bad = h
        .webgui_post("/api/git-sync/validate", json!({"repoUrl": "ftp://x/y.git"}))
        .await;
    assert_eq!(bad["code"], 512, "resp={bad}");

    let private = h
        .webgui_post(
            "/api/git-sync/validate",
            json!({"repoUrl": "https://192.168.1.1/x.git"}),
        )
        .await;
    assert_eq!(private["code"], 512, "resp={private}");
}

// ---------------------------------------------------------------------------
// 同步历史
// ---------------------------------------------------------------------------

async fn insert_config(pool: &sqlx::SqlitePool, uid: i64, vault_id: i64) -> i64 {
    let res = sqlx::query(
        "INSERT INTO git_sync_config (uid, vault_id, repo_url, username, password, branch,
         is_enabled, delay, retention_days, last_sync_time, last_status, last_message,
         include_config, config_sync_rules, created_at, updated_at)
         VALUES (?, ?, 'https://93.184.216.34/x.git', '', '', 'main', 0, 0, 0, NULL, 0, '',
         0, 'null', '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(uid)
    .bind(vault_id)
    .execute(pool)
    .await
    .expect("insert config");
    res.last_insert_rowid()
}

#[tokio::test]
async fn histories_empty_list_is_null() {
    let h = Harness::new().await;
    let body = h.webgui_get("/api/git-sync/histories").await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert!(body["data"]["list"].is_null(), "resp={body}");
    assert_eq!(body["data"]["pager"]["page"], 1);
    assert_eq!(body["data"]["pager"]["pageSize"], 10);
    assert_eq!(body["data"]["pager"]["totalRows"], 0);
}

#[tokio::test]
async fn histories_pagination_and_desc_order() {
    let h = Harness::new().await;
    let pool = h.git_pool(UID).await;
    let cid = insert_config(&pool, UID, 1).await;
    for (status, msg) in [(2i64, "ok-1"), (3, "fail-2")] {
        sqlx::query(
            "INSERT INTO git_sync_history (uid, config_id, start_time, end_time, status, message,
             created_at, updated_at) VALUES (?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:01', ?, ?,
             '2026-01-01 00:00:01', '2026-01-01 00:00:01')",
        )
        .bind(UID)
        .bind(cid)
        .bind(status)
        .bind(msg)
        .execute(&pool)
        .await
        .expect("insert history");
    }

    let body = h
        .webgui_get(&format!(
            "/api/git-sync/histories?configId={cid}&page=1&pageSize=1"
        ))
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 2);
    let list = body["data"]["list"].as_array().expect("array");
    assert_eq!(list.len(), 1);
    // ORDER BY id DESC：最新一条（status=3）在前。
    assert_eq!(list[0]["status"], 3);
    assert_eq!(list[0]["message"], "fail-2");
    assert_eq!(list[0]["configId"], cid);

    // pageSize 超过 100 被夹到 100；page<=0 归 1。
    let clamped = h
        .webgui_get("/api/git-sync/histories?page=0&pageSize=9999")
        .await;
    assert_eq!(clamped["data"]["pager"]["page"], 1);
    assert_eq!(clamped["data"]["pager"]["pageSize"], 100);
}

// ---------------------------------------------------------------------------
// 清理工作区
// ---------------------------------------------------------------------------

#[tokio::test]
async fn clean_config_resets_state_and_deletes_history() {
    let h = Harness::new().await;
    let pool = h.git_pool(UID).await;
    let cid = insert_config(&pool, UID, 1).await;
    // 造出「已同步过」的样子。
    sqlx::query(
        "UPDATE git_sync_config SET last_sync_time = '2026-01-01 00:00:00', last_status = 2,
         last_message = 'done' WHERE id = ?",
    )
    .bind(cid)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO git_sync_history (uid, config_id, start_time, end_time, status, message,
         created_at, updated_at) VALUES (?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:01', 2, 'done',
         '2026-01-01 00:00:01', '2026-01-01 00:00:01')",
    )
    .bind(UID)
    .bind(cid)
    .execute(&pool)
    .await
    .unwrap();

    let body = h
        .webgui_delete(
            "/api/git-sync/config/clean",
            json!({"configId": cid}),
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["details"], "Workspace cleaned");

    let row = sqlx::query(
        "SELECT last_status, last_message, last_sync_time FROM git_sync_config WHERE id = ?",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(row.get::<i64, _>("last_status"), 0);
    assert_eq!(row.get::<String, _>("last_message"), "");
    assert!(row.get::<Option<String>, _>("last_sync_time").is_none());

    let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM git_sync_history WHERE config_id = ?")
        .bind(cid)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn clean_all_resets_every_config() {
    let h = Harness::new().await;
    let pool = h.git_pool(UID).await;
    let a = insert_config(&pool, UID, 1).await;
    let b = insert_config(&pool, UID, 2).await;
    sqlx::query("UPDATE git_sync_config SET last_status = 2, last_message = 'x'")
        .execute(&pool)
        .await
        .unwrap();

    let body = h
        .webgui_delete("/api/git-sync/config/clean", json!({}))
        .await;
    assert_eq!(body["code"], 1, "resp={body}");

    let rows = sqlx::query("SELECT id, last_status FROM git_sync_config WHERE id IN (?, ?) ORDER BY id")
        .bind(a)
        .bind(b)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for r in rows {
        assert_eq!(r.get::<i64, _>("last_status"), 0);
    }
}

// ---------------------------------------------------------------------------
// 手动执行：真实 clone / commit / push（本机裸库，不触外网）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn execute_syncs_note_and_pushes_to_bare_remote() {
    let h = Harness::new().await;

    // 本机裸库（不访问任何外部 Git）。
    let bare: PathBuf = h._tmp.path().join("remote.git");
    let st = std::process::Command::new("git")
        .args(["init", "--bare", bare.to_str().unwrap()])
        .status()
        .expect("git init --bare");
    assert!(st.success());

    // 笔记正文在磁盘（DB `content` 为空，模拟生产布局）。
    let upool = h.db.user(UID).await.expect("user pool");
    sqlx::query(
        "INSERT INTO note (id, vault_id, action, path, content, mtime, updated_timestamp)
         VALUES (1, 1, 'create', 'Folder/Hello', '', 1000, 1000)",
    )
    .execute(&upool)
    .await
    .expect("insert note");
    let np = h.cfg.note_content_path(UID, 1);
    std::fs::create_dir_all(np.parent().unwrap()).unwrap();
    std::fs::write(&np, b"hello world\n").unwrap();

    // 直接插配置：execute 不做 URL 校验（Go 也不做，校验只在 UpdateConfig/Validate），
    // 因此可以指向本机路径型裸库，从而做真正的端到端 push 验证。
    let pool = h.git_pool(UID).await;
    let res = sqlx::query(
        "INSERT INTO git_sync_config (uid, vault_id, repo_url, username, password, branch,
         is_enabled, delay, retention_days, last_sync_time, last_status, last_message,
         include_config, config_sync_rules, created_at, updated_at)
         VALUES (?, 1, ?, '', '', 'main', 1, 0, 0, NULL, 0, '', 0, 'null',
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .bind(bare.to_string_lossy().to_string())
    .execute(&pool)
    .await
    .expect("insert config");
    let cid = res.last_insert_rowid();

    let kick = h
        .webgui_post("/api/git-sync/config/execute", json!({"id": cid}))
        .await;
    assert_eq!(kick["code"], 1, "resp={kick}");
    assert_eq!(kick["details"], "Sync started in background");

    // 后台任务：轮询 DB 直到终态（2 成功 / 3 失败）。
    let mut terminal: Option<(i64, String)> = None;
    for _ in 0..400 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let row = sqlx::query("SELECT last_status, last_message FROM git_sync_config WHERE id = ?")
            .bind(cid)
            .fetch_one(&pool)
            .await
            .expect("read status");
        let status: i64 = row.get("last_status");
        if status == 2 || status == 3 {
            terminal = Some((status, row.get::<String, _>("last_message")));
            break;
        }
    }
    let (status, msg) = terminal.expect("sync did not reach terminal state in 20s");
    assert_eq!(status, 2, "同步失败，last_message={msg}");

    // 状态字段落地。
    let row = sqlx::query(
        "SELECT last_sync_time FROM git_sync_config WHERE id = ?",
    )
    .bind(cid)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        row.get::<Option<String>, _>("last_sync_time").is_some(),
        "成功后应写入 last_sync_time"
    );

    // 成功历史恰一条。
    let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM git_sync_history WHERE config_id = ?")
        .bind(cid)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(n, 1, "成功同步应写一条历史");

    // 裸库真的收到了提交，且笔记被镜像为 `Folder/Hello.md`。
    let show = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&bare)
        .args(["show", "refs/heads/main:Folder/Hello.md"])
        .output()
        .expect("git show");
    assert!(
        show.status.success(),
        "git show 失败: {}",
        String::from_utf8_lossy(&show.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&show.stdout), "hello world\n");

    let log = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&bare)
        .args(["log", "-1", "--format=%s", "refs/heads/main"])
        .output()
        .expect("git log");
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).trim(),
        "Update from Sync Service"
    );
}

#[tokio::test]
async fn execute_missing_id_305_and_unknown_510() {
    let h = Harness::new().await;
    let zero = h
        .webgui_post("/api/git-sync/config/execute", json!({"id": 0}))
        .await;
    assert_eq!(zero["code"], 305, "resp={zero}");

    let miss = h
        .webgui_post("/api/git-sync/config/execute", json!({"id": 424242}))
        .await;
    assert_eq!(miss["code"], 510, "resp={miss}");
}
