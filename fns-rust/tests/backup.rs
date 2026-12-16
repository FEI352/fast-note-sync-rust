//! backup 域集成测试：真实 HTTP + 真实 SQLite + 真实落盘的 ZIP / 同步文件。
//!
//! 覆盖 Go `router_api.go:221-225` 的 5 个路由：
//! - config CRUD（POST 新建/更新、DELETE 删除、GET configs 列表）；
//! - **localfs 真备份端到端**：execute → ZIP 文件真的生成且内容可核对 →
//!   `backup_history` 有 Success 记录 → `GET historys` 能列出 → config 状态被更新；
//! - `sync` 类型逐文件镜像；非 localfs 存储明确失败（不假装成功）；
//! - 305 / 314 / 307 / 493 / 496 / 497 / 498 / 499 / 500 / 420 等错误码。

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
const FUTURE: &str = "2099-01-01 00:00:00";
/// `x-client: webgui`，`RequireWebGUI` 第一层（`middleware/webgui_auth.go:22-73`）。
const WEBGUI: &[(&str, &str)] = &[("x-client", "webgui")];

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
        // Go `internal/config/storage.go:20` 的 `local-fs.is-enable` 默认 false，
        // 而 `/api/storage` 会拒建 localfs（501）。本域要验证 localfs 真备份，
        // 故在测试夹具里打开该开关（等价于生产 config.yaml 打开 localfs）。
        let mut cfg = Config::test_fixture(tmp.path().to_path_buf());
        cfg.storage.local_fs_enabled = true;
        let cfg = Arc::new(cfg);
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

    /// 令牌 4：`issue_type=1` 且绑定 `client_type=webgui` 的登录令牌。
    fn webgui(&self) -> String {
        sign_token(&self.cfg, UID, 4, NONCE, 3600)
    }

    fn token(&self, id: i64) -> String {
        sign_token(&self.cfg, UID, id, NONCE, 3600)
    }

    async fn req(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> Value {
        let mut r = reqwest::Client::new().request(method, format!("{}{}", self.base, path));
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        for (k, v) in extra {
            r = r.header(*k, *v);
        }
        if let Some(b) = body {
            r = r.json(&b);
        }
        r.send().await.expect("send").json().await.expect("json")
    }

    async fn get(&self, path: &str, token: Option<&str>, extra: &[(&str, &str)]) -> Value {
        self.req(reqwest::Method::GET, path, token, None, extra).await
    }

    async fn post(
        &self,
        path: &str,
        token: Option<&str>,
        body: Value,
        extra: &[(&str, &str)],
    ) -> Value {
        self.req(reqwest::Method::POST, path, token, Some(body), extra)
            .await
    }

    async fn delete(&self, path: &str, token: Option<&str>, body: Option<Value>) -> Value {
        self.req(reqwest::Method::DELETE, path, token, body, WEBGUI)
            .await
    }

    /// 用 `/api/storage` 新建一个 storage（走真实 CRUD，复用 storage 域代码）。
    async fn add_storage(&self, ty: &str, custom: &str) -> i64 {
        let created = self
            .post(
                "/api/storage",
                Some(&self.webgui()),
                json!({
                    "type": ty,
                    "customPath": custom,
                    "accessUrlPrefix": "https://cdn.example.com",
                    "isEnabled": 1
                }),
                WEBGUI,
            )
            .await;
        assert_eq!(created["code"], 2, "add_storage resp={created}");
        created["data"]["id"].as_i64().expect("storage id")
    }

    async fn add_config(&self, ty: &str, ids: &str, vault: &str, enabled: bool) -> Value {
        self.post(
            "/api/backup/config",
            Some(&self.webgui()),
            json!({
                "vault": vault,
                "type": ty,
                "storageIds": ids,
                "isEnabled": enabled,
                "cronStrategy": "daily",
                "retentionDays": 7,
                "includeVaultName": false,
                "passwordMode": 0
            }),
            WEBGUI,
        )
        .await
    }
}

/// 精简 seed：令牌 1(全权 API)、4(登录令牌/绑定 webgui)、2(note_r) +
/// user / vault / note 行 + 磁盘正文 + 一条 file 附件（真实 .dat 文件）。
async fn seed(db: &Db, cfg: &Config) {
    let rows: [(i64, &str, &str, i64); 3] = [
        (1, "p:rest c:* f:*", "", 2),
        (4, "p:rest c:webgui f:*", "webgui", 1),
        (2, "p:rest c:* f:note_r", "", 2),
    ];
    for (id, scope, client, issue) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, ?, '', '', 1, ?, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
        )
        .bind(id)
        .bind(UID)
        .bind(NONCE)
        .bind(scope)
        .bind(client)
        .bind(issue)
        .bind(FUTURE)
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
         VALUES (1, 1, 'create', 0, 0, ?, ?, ?, ?, '', '', 1, '', 17, 1700000000000, 1700000000000,
         1700000000000, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'ObsidianPlugin', '')",
    )
    .bind(NOTE_PATH)
    .bind(encode_hash32(NOTE_PATH))
    .bind(NOTE_CONTENT)
    .bind(encode_hash32(NOTE_CONTENT))
    .execute(&user_db)
    .await
    .expect("insert note");

    let content_path = cfg.note_content_path(UID, 1);
    std::fs::create_dir_all(content_path.parent().unwrap()).expect("mkdir note folder");
    std::fs::write(&content_path, NOTE_CONTENT.as_bytes()).expect("write content.txt");

    // 一条真实附件（file 表 + file.dat），验证 ZIP 里同时有笔记和附件。
    let fpool = db.file(UID).await.expect("file db");
    sqlx::query(
        "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
         rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (1, 1, 'create', 0, 'assets/pic.png', '', '', '', 0, 5,
         1700000000000, 1700000000000, 1700000000000,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .execute(&fpool)
    .await
    .expect("insert file");
    let dat = cfg.file_dat_path(UID, 1);
    std::fs::create_dir_all(dat.parent().unwrap()).expect("mkdir file folder");
    std::fs::write(&dat, b"PNGDATA").expect("write file.dat");
}

/// 列出某目录下的 zip 文件（递归一层即可）。
fn zip_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("zip") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// 用 `zip` crate 正式解包（测试也依赖同一个 crate，无需新增 dev-dependency）。
fn zip_entries(path: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    use std::io::Read;
    let f = std::fs::File::open(path).expect("open zip");
    let mut ar = zip::ZipArchive::new(f).expect("ZipArchive");
    let mut out = Vec::new();
    for i in 0..ar.len() {
        let mut file = ar.by_index(i).expect("by_index");
        let name = file.name().to_string();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).expect("read entry");
        out.push((name, buf));
    }
    out
}

// ---------------------------------------------------------------------------
// 1. 鉴权 / 参数校验
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_requires_webgui_and_auth() {
    let h = Harness::new().await;
    let tok = h.webgui();

    // 无令牌 → 307（`handler_backup.go:41-44`）。
    let body = h.get("/api/backup/configs", None, WEBGUI).await;
    assert_eq!(body["code"], 307, "resp={body}");

    // 第一层：请求声明的 client 不是 webgui → 314。
    let body = h.get("/api/backup/configs", Some(&tok), &[]).await;
    assert_eq!(body["code"], 314, "resp={body}");
    // 登录令牌本身在 `authenticate` 的第 4 步就因 client 绑定不符被拒
    // （`src/auth.rs:285-290`），比 `require_webgui` 更早。
    assert_eq!(body["details"], "Client mismatch");

    // 第二层：手工 API 令牌（issue_type=2）→ 314。
    let body = h.get("/api/backup/configs", Some(&h.token(1)), WEBGUI).await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(
        body["details"],
        "Manual API tokens are not allowed to access WebGUI-only endpoints"
    );

    // 通过门禁：空列表（本实现为 []；Go 为 null，见已知偏差 5）。
    let body = h.get("/api/backup/configs", Some(&tok), WEBGUI).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"], json!([]));
}

#[tokio::test]
async fn backup_config_validation_305_and_error_shape() {
    let h = Harness::new().await;
    let tok = h.webgui();

    // `BackupConfigRequest` 的 required / oneof → 305（`handler_backup.go:72-75`）。
    let body = h
        .post("/api/backup/config", Some(&tok), json!({}), WEBGUI)
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(body["status"], false);
    assert!(body["details"].as_str().unwrap().contains("type is a required field"));
    // `data` 是 JSON 字符串（`pkg/app/form.go:66-70`）。
    assert!(body["data"].is_string(), "data={}", body["data"]);
    let arr: Value = serde_json::from_str(body["data"].as_str().unwrap()).unwrap();
    assert_eq!(arr.as_array().unwrap().len(), 3, "3 个必填/枚举字段");

    // 非法 type → 305。
    let body = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({"type":"nope","storageIds":"[]","cronStrategy":"daily"}),
            WEBGUI,
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");

    // `GET historys` 缺 configId → 305（`dto.BackupHistoryListRequest`:30）。
    let body = h.get("/api/backup/historys", Some(&tok), WEBGUI).await;
    assert_eq!(body["code"], 305, "resp={body}");
    assert_eq!(
        body["details"],
        "configId is a required field",
        "resp={body}"
    );

    // `POST /api/backup/config` 里 storageIds 不是 JSON 数组 → 498（App 形状）。
    let body = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({"type":"full","storageIds":"oops","cronStrategy":"daily"}),
            WEBGUI,
        )
        .await;
    assert_eq!(body["code"], 498, "resp={body}");
    assert!(body.get("status").is_none(), "service 错误走 App 形状");

    // storageIds 里的 id 不存在 → 500（`backup_service.go:269-272`）。
    let body = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({"type":"full","storageIds":"[999]","cronStrategy":"daily"}),
            WEBGUI,
        )
        .await;
    assert_eq!(body["code"], 500, "resp={body}");

    // vault 不存在 → 420（`backup_service.go:254-260`）。
    let body = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({"type":"full","storageIds":"[]","cronStrategy":"daily","vault":"nope"}),
            WEBGUI,
        )
        .await;
    assert_eq!(body["code"], 420, "resp={body}");
}

#[tokio::test]
async fn backup_execute_error_codes() {
    let h = Harness::new().await;
    let tok = h.webgui();
    let sid = h.add_storage("localfs", "/backups").await;
    let ids = format!("[{sid}]");

    // id 缺失 → 496（`ExecuteUserBackup`:414-416）。
    let body = h
        .post("/api/backup/execute", Some(&tok), json!({}), WEBGUI)
        .await;
    assert_eq!(body["code"], 496, "resp={body}");
    assert!(body.get("status").is_none());

    // 配置不存在 → 493。
    let body = h
        .post("/api/backup/execute", Some(&tok), json!({"id": 999}), WEBGUI)
        .await;
    assert_eq!(body["code"], 493, "resp={body}");

    // 禁用的配置 → 499。
    let disabled = h.add_config("full", &ids, VAULT, false).await;
    assert_eq!(disabled["code"], 3, "resp={disabled}");
    let cid = disabled["data"]["id"].as_i64().unwrap();
    let body = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(body["code"], 499, "resp={body}");

    // vault = "all"（vault_id = 0）→ 497（`exportArchiveFiles`:862-863）。
    let all = h.add_config("full", &ids, "all", true).await;
    let cid = all["data"]["id"].as_i64().unwrap();
    let body = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(body["code"], 497, "resp={body}");
    // 失败也要落 config 状态（`finishTask`:795-796）。
    let cfg = h.get("/api/backup/configs", Some(&tok), WEBGUI).await;
    let row = cfg["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"].as_i64() == Some(cid))
        .unwrap();
    assert_eq!(row["lastStatus"], 3, "row={row}");
    assert!(row["lastMessage"].as_str().unwrap().contains("Backup failed"));
}

// ---------------------------------------------------------------------------
// 2. config CRUD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_config_crud_roundtrip() {
    let h = Harness::new().await;
    let tok = h.webgui();
    let sid = h.add_storage("localfs", "/backups").await;
    let ids = format!("[{sid}]");

    // 新建 → 码 3（`handler_backup.go:90` `SuccessUpdate`）。
    let created = h.add_config("full", &ids, VAULT, true).await;
    assert_eq!(created["code"], 3, "resp={created}");
    assert_eq!(created["message"], "Update Success");
    let d = &created["data"];
    let cid = d["id"].as_i64().expect("id");
    assert_eq!(d["uid"], UID);
    assert_eq!(d["vault"], VAULT, "vault 名反查");
    assert_eq!(d["type"], "full");
    assert_eq!(d["storageIds"], ids);
    assert_eq!(d["isEnabled"], true);
    assert_eq!(d["retentionDays"], 7);
    assert_eq!(d["lastStatus"], 0);
    assert_eq!(d["lastRunTime"], Value::Null);
    assert_eq!(d["nextRunTime"], Value::Null, "full/daily 未实现 cron 解析");
    assert!(d["createdAt"].is_string());
    assert!(h.cfg.backup_db_path(UID).exists(), "应落在 backup 分库");

    // 列表 → 按 id DESC（`backup_repository.go:179`）。
    let list = h.get("/api/backup/configs", Some(&tok), WEBGUI).await;
    assert_eq!(list["code"], 1, "resp={list}");
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert_eq!(list["data"][0]["id"], cid);

    // 更新 → 保留 createdAt / lastStatus，改字段生效。
    let updated = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({
                "id": cid, "vault": VAULT, "type": "incremental", "storageIds": ids,
                "isEnabled": true, "cronStrategy": "weekly", "retentionDays": -1,
                "includeVaultName": true, "passwordMode": 1, "passwordValue": "pw"
            }),
            WEBGUI,
        )
        .await;
    assert_eq!(updated["code"], 3, "resp={updated}");
    assert_eq!(updated["data"]["type"], "incremental");
    assert_eq!(updated["data"]["cronStrategy"], "weekly");
    assert_eq!(updated["data"]["retentionDays"], -1);
    assert_eq!(updated["data"]["includeVaultName"], true);
    assert_eq!(updated["data"]["passwordValue"], "pw");
    assert_eq!(updated["data"]["createdAt"], d["createdAt"]);
    assert_eq!(updated["data"]["lastStatus"], 0);

    // `retentionDays=0` → 默认 10（`backup_service.go:275-281`）。
    let zero = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({"id": cid, "type":"full", "storageIds": ids, "cronStrategy":"daily", "vault": VAULT}),
            WEBGUI,
        )
        .await;
    assert_eq!(zero["code"], 3, "resp={zero}");
    assert_eq!(zero["data"]["retentionDays"], 10);

    // 删除 → 码 1（`handler_backup.go:126` `code.Success`）。
    let deleted = h
        .delete("/api/backup/config", Some(&tok), Some(json!({"id": cid})))
        .await;
    assert_eq!(deleted["code"], 1, "resp={deleted}");
    let list = h.get("/api/backup/configs", Some(&tok), WEBGUI).await;
    assert_eq!(list["data"], json!([]));

    // 删不存在 → 493（`DeleteConfig`:333-335）。
    let gone = h
        .delete("/api/backup/config", Some(&tok), Some(json!({"id": cid})))
        .await;
    assert_eq!(gone["code"], 493, "resp={gone}");
}

#[tokio::test]
async fn backup_history_pagination_shape() {
    let h = Harness::new().await;
    let tok = h.webgui();
    // 空表：ToResponseList 的 data = {list: [], pager: {page,pageSize,totalRows}}。
    let body = h
        .get("/api/backup/historys?configId=1&page=2&pageSize=500", Some(&tok), WEBGUI)
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["list"], json!([]));
    assert_eq!(body["data"]["pager"], json!({"page": 2, "pageSize": 100, "totalRows": 0}));
}

// ---------------------------------------------------------------------------
// 3. localfs 真备份端到端（核心）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_execute_localfs_end_to_end() {
    let h = Harness::new().await;
    let tok = h.webgui();
    let sid = h.add_storage("localfs", "/backups").await;
    let ids = format!("[{sid}]");
    let created = h.add_config("full", &ids, VAULT, true).await;
    assert_eq!(created["code"], 3, "resp={created}");
    let cid = created["data"]["id"].as_i64().unwrap();

    // execute：同步执行，成功后 details 固定文案（`handler_backup.go:207`）。
    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(
        resp["details"],
        "Backup task completed, check history for details"
    );
    assert!(resp.get("data").is_none(), "execute 不返回任务 id");

    // 1) 文件真的生成，且落在 `save-path / customPath / zipName`。
    let dir = h.cfg.data_dir.join("storage/uploads").join("backups");
    let files = zip_files(&dir);
    assert_eq!(files.len(), 1, "应在 {} 生成一个 zip，实际 {:?}", dir.display(), files);
    let zip_path = &files[0];
    let name = zip_path.file_name().unwrap().to_string_lossy().to_string();
    assert!(name.starts_with(&format!("backup_full_{UID}_{VAULT}_")), "name={name}");
    assert!(name.ends_with(".zip"));
    assert!(std::fs::metadata(zip_path).unwrap().len() > 0);

    // 2) ZIP 内容真的是 note + 附件（相对路径、/ 分隔）。
    let entries = zip_entries(zip_path);
    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"Folder/Seed.md"), "entries={names:?}");
    assert!(names.contains(&"assets/pic.png"), "entries={names:?}");
    let seed = entries.iter().find(|(n, _)| n == "Folder/Seed.md").unwrap();
    assert_eq!(String::from_utf8_lossy(&seed.1), NOTE_CONTENT);
    let pic = entries.iter().find(|(n, _)| n == "assets/pic.png").unwrap();
    assert_eq!(pic.1, b"PNGDATA");

    // 3) `backup_history` 表有记录，且 status=2 / fileCount=2 / filePath=zipName。
    let pool = h.db.backup(UID).await.expect("backup db");
    let hist = sqlx::query(
        "SELECT id, uid, config_id, storage_id, type, status, file_count, file_size,
                message, file_path, start_time, end_time, created_at
         FROM backup_history WHERE uid = ? AND config_id = ? ORDER BY id DESC",
    )
    .bind(UID)
    .bind(cid)
    .fetch_all(&pool)
    .await
    .expect("query backup_history");
    assert_eq!(hist.len(), 1, "每个存储一条 history");
    let r = &hist[0];
    assert_eq!(r.get::<i64, _>("uid"), UID);
    assert_eq!(r.get::<i64, _>("storage_id"), sid);
    assert_eq!(r.get::<String, _>("type"), "full");
    assert_eq!(r.get::<i64, _>("status"), 2, "Success");
    assert_eq!(r.get::<i64, _>("file_count"), 2, "1 note + 1 file");
    assert_eq!(r.get::<String, _>("message"), "Success");
    assert_eq!(r.get::<String, _>("file_path"), name);
    assert!(r.get::<Option<String>, _>("start_time").is_some());
    assert!(r.get::<Option<String>, _>("end_time").is_some());
    assert!(r.get::<Option<String>, _>("created_at").is_some());

    // 4) `GET historys` 能列出，DTO 键齐全、分页形状对齐 Go `ListRes`。
    let hist_resp = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist_resp["code"], 1, "resp={hist_resp}");
    assert_eq!(hist_resp["data"]["pager"]["page"], 1);
    assert_eq!(hist_resp["data"]["pager"]["pageSize"], 10);
    assert_eq!(hist_resp["data"]["pager"]["totalRows"], 1);
    let item = &hist_resp["data"]["list"][0];
    for key in [
        "id", "uid", "configId", "storageId", "type", "startTime", "endTime",
        "status", "fileSize", "fileCount", "message", "filePath", "password",
        "createdAt", "updatedAt",
    ] {
        assert!(item.get(key).is_some(), "缺少 DTO 键 {key}: {item}");
    }
    assert_eq!(item["status"], 2);
    assert_eq!(item["fileCount"], 2);
    assert_eq!(item["filePath"], name);
    assert_eq!(item["configId"], cid);
    assert_eq!(item["storageId"], sid);

    // 5) config 的 lastStatus/lastRunTime/lastMessage 被 finishTask 更新。
    let cfg = h.get("/api/backup/configs", Some(&tok), WEBGUI).await;
    let row = &cfg["data"][0];
    assert_eq!(row["id"], cid);
    assert_eq!(row["lastStatus"], 2, "row={row}");
    assert_eq!(row["lastMessage"], "Backup completed successfully");
    assert!(row["lastRunTime"].is_string(), "row={row}");

    // 6) 第二次 execute 会再生成一条 history（multi-run 可列）。
    let resp2 = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp2["code"], 1, "resp={resp2}");
    let hist_resp = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist_resp["data"]["pager"]["totalRows"], 2);
    assert_eq!(hist_resp["data"]["list"].as_array().unwrap().len(), 2);
    assert_eq!(zip_files(&dir).len(), 2, "两次备份两个 zip");
}

// ---------------------------------------------------------------------------
// 4. 其它分支：sync / 增量 / 未实现存储 / 用户隔离
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_execute_sync_mirrors_files() {
    let h = Harness::new().await;
    let tok = h.webgui();
    let sid = h.add_storage("localfs", "sync-target").await;
    let ids = format!("[{sid}]");
    let created = h
        .post(
            "/api/backup/config",
            Some(&tok),
            json!({
                "vault": VAULT, "type": "sync", "storageIds": ids, "isEnabled": true,
                "cronStrategy": "daily", "includeVaultName": true
            }),
            WEBGUI,
        )
        .await;
    assert_eq!(created["code"], 3, "resp={created}");
    // sync 的 nextRunTime = 9999-12-31（`calculateNextRunTime`:498-501）。
    assert_eq!(created["data"]["nextRunTime"], "9999-12-31 23:59:59");
    let cid = created["data"]["id"].as_i64().unwrap();

    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    // `runSync`:761-763 的路径 = base/<uid>/<vaultID>/<customPath>，
    // `includeVaultName` 再加一层 vault 名前缀（`syncFiles`:1024-1027）。
    let dir = h
        .cfg
        .data_dir
        .join("storage/uploads")
        .join("1")
        .join("1")
        .join("sync-target")
        .join(VAULT);
    let seed = dir.join("Folder/Seed.md");
    assert!(seed.exists(), "应镜像出 {}", seed.display());
    assert_eq!(std::fs::read_to_string(&seed).unwrap(), NOTE_CONTENT);
    let pic = dir.join("assets/pic.png");
    assert!(pic.exists(), "应镜像出 {}", pic.display());
    assert_eq!(std::fs::read(&pic).unwrap(), b"PNGDATA");

    // sync 不打包（不产生 zip）。
    assert!(zip_files(&h.cfg.data_dir.join("storage/uploads")).is_empty());

    let hist = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist["data"]["pager"]["totalRows"], 1);
    let item = &hist["data"]["list"][0];
    assert_eq!(item["type"], "sync");
    assert_eq!(item["status"], 2);
    assert_eq!(item["fileCount"], 2);
    assert_eq!(item["filePath"], "", "sync 没有 zip 文件名");
}

#[tokio::test]
async fn backup_execute_incremental_and_no_update() {
    let h = Harness::new().await;
    let tok = h.webgui();
    let sid = h.add_storage("localfs", "/inc").await;
    let ids = format!("[{sid}]");
    let created = h.add_config("incremental", &ids, VAULT, true).await;
    let cid = created["data"]["id"].as_i64().unwrap();

    // 首次运行（lastRunTime 为零）即使 incremental 也必须做完整基线
    // （`handleBackupSync`:590-593）。
    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    assert_eq!(zip_files(&h.cfg.data_dir.join("storage/uploads").join("inc")).len(), 1);
    let hist = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist["data"]["list"][0]["status"], 2);
    assert_eq!(hist["data"]["list"][0]["fileCount"], 2);

    // 第二次：所有资源的 updated_timestamp(2023) 都早于 last_run_time(现在)
    // → 无资源 → `recordNoUpdateHistory`:1187-1209 写 status=5。
    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let hist = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist["data"]["pager"]["totalRows"], 2);
    assert_eq!(hist["data"]["list"][0]["status"], 5, "NoUpdate");
    assert_eq!(hist["data"]["list"][0]["message"], "No updates");
    assert_eq!(hist["data"]["list"][0]["fileCount"], 0);
    assert_eq!(zip_files(&h.cfg.data_dir.join("storage/uploads").join("inc")).len(), 1);
}

#[tokio::test]
async fn backup_execute_cloud_storage_is_not_faked() {
    let h = Harness::new().await;
    let tok = h.webgui();
    // s3 在默认配置里是 enabled（`Config::StorageConfig::default`），能建 storage。
    let sid = h.add_storage("s3", "/cloud").await;
    let ids = format!("[{sid}]");
    let created = h.add_config("full", &ids, VAULT, true).await;
    let cid = created["data"]["id"].as_i64().unwrap();

    // 明确失败（494），而不是假装成功写一条 Success。
    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 494, "resp={resp}");
    assert!(resp["details"]
        .as_array()
        .map(|a| a.iter().any(|v| v.as_str().unwrap_or("").contains("only localfs is supported")))
        .unwrap_or(false), "resp={resp}");

    // 没有生成任何 zip 文件。
    assert!(zip_files(&h.cfg.data_dir.join("storage/uploads")).is_empty());

    // 但该存储留下一条 status=3 Failed 的 history（对齐 `uploadArchive`:940-941）。
    let hist = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist["data"]["pager"]["totalRows"], 1);
    assert_eq!(hist["data"]["list"][0]["status"], 3);
    assert!(hist["data"]["list"][0]["message"]
        .as_str()
        .unwrap()
        .contains("Upload failed"));

    // config 状态为 Failed(3)。
    let cfg = h.get("/api/backup/configs", Some(&tok), WEBGUI).await;
    assert_eq!(cfg["data"][0]["lastStatus"], 3);
    assert!(cfg["data"][0]["lastMessage"].as_str().unwrap().contains("Backup failed"));
}

#[tokio::test]
async fn backup_history_is_scoped_by_uid_and_config() {
    let h = Harness::new().await;
    let tok = h.webgui();
    let sid = h.add_storage("localfs", "/scoped").await;
    let ids = format!("[{sid}]");
    let c1 = h.add_config("full", &ids, VAULT, true).await;
    let c2 = h.add_config("full", &ids, VAULT, true).await;
    let id1 = c1["data"]["id"].as_i64().unwrap();
    let id2 = c2["data"]["id"].as_i64().unwrap();

    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": id1}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");

    let h1 = h
        .get(&format!("/api/backup/historys?configId={id1}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(h1["data"]["pager"]["totalRows"], 1);
    let h2 = h
        .get(&format!("/api/backup/historys?configId={id2}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(h2["data"]["pager"]["totalRows"], 0, "不同 config 不串");
    assert_eq!(h2["data"]["list"], json!([]));

    // 直接往别的用户分库插一条，确认查询带 uid 条件。
    let pool = h.db.backup(UID).await.expect("backup db");
    sqlx::query(
        "INSERT INTO backup_history (uid, config_id, storage_id, type, status, created_at)
         VALUES (999, ?, 0, 'full', 2, '2026-01-01 00:00:00')",
    )
    .bind(id1)
    .execute(&pool)
    .await
    .expect("insert other uid history");
    let h1 = h
        .get(&format!("/api/backup/historys?configId={id1}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(h1["data"]["pager"]["totalRows"], 1, "uid 过滤生效");
}

#[tokio::test]
async fn backup_config_disabled_storage_is_skipped() {
    let h = Harness::new().await;
    let tok = h.webgui();
    // 建一个 localfs 但 isEnabled=0 的 storage（走真实 CRUD）。
    let created = h
        .post(
            "/api/storage",
            Some(&tok),
            json!({
                "type": "localfs", "customPath": "/off",
                "accessUrlPrefix": "https://cdn.example.com", "isEnabled": 0
            }),
            WEBGUI,
        )
        .await;
    assert_eq!(created["code"], 2, "resp={created}");
    let sid = created["data"]["id"].as_i64().unwrap();
    let cfg = h.add_config("full", &format!("[{sid}]"), VAULT, true).await;
    let cid = cfg["data"]["id"].as_i64().unwrap();

    // `runArchive`:712-715 跳过禁用存储，仍返回成功，但没有 history / zip。
    let resp = h
        .post("/api/backup/execute", Some(&tok), json!({"id": cid}), WEBGUI)
        .await;
    assert_eq!(resp["code"], 1, "resp={resp}");
    let hist = h
        .get(&format!("/api/backup/historys?configId={cid}"), Some(&tok), WEBGUI)
        .await;
    assert_eq!(hist["data"]["pager"]["totalRows"], 0);
    assert!(zip_files(&h.cfg.data_dir.join("storage/uploads")).is_empty());
}
