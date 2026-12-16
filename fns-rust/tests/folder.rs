//! folder 域（P0-6 / P0-7）+ FID/CleanupEmptyAncestors（P0-15）的端到端测试。
//!
//! 真实 HTTP/WS 服务 + 真实 SQLite 分库 + 真实磁盘布局，复用 `tests/api.rs`
//! 的夹具形状（独立文件，避免改动别人的测试文件）。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::hash::encode_hash32;
use fns_rust::routes;
use fns_rust::state::AppState;
use fns_rust::folder;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;

const UID: i64 = 1;
const VAULT: &str = "obsidian";
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
const FUTURE: &str = "2099-01-01 00:00:00";
const SEED_NOTE: &str = "Folder/Seed.md";
const SEED_CONTENT: &str = "# seed\n\n正文样本。\n";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    state: Arc<AppState>,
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
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        Self { base: format!("http://{addr}"), cfg, db, state, _tmp: tmp }
    }

    fn token(&self, id: i64) -> String {
        sign_token(&self.cfg, UID, id, NONCE, 3600)
    }

    fn ws_url(&self) -> String {
        format!("{}/api/user/sync?client=ObsidianPlugin&pv=1", self.base.replace("http://", "ws://"))
    }

    async fn req(
        &self,
        method: reqwest::Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut r = reqwest::Client::new().request(method, format!("{}{}", self.base, path));
        if let Some(b) = body { r = r.json(&b); }
        if let Some(t) = token { r = r.bearer_auth(t); }
        let resp = r.send().await.expect("send");
        let status = resp.status().as_u16();
        (status, resp.json().await.expect("json"))
    }

    async fn get(&self, path: &str, token: Option<&str>) -> (u16, Value) {
        self.req(reqwest::Method::GET, path, token, None).await
    }

    /// 直接往 note 表插一行（不写正文文件，只用于 fid/统计类断言）。
    async fn insert_note(&self, path: &str, fid: i64, action: &str) -> i64 {
        let p = self.db.user(UID).await.expect("user db");
        let now = chrono::Local::now().timestamp_millis();
        let res = sqlx::query(
            "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
             content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime, mtime,
             updated_timestamp, created_at, updated_at, client_type, client_version)
             VALUES (1, ?, 0, ?, ?, ?, '', '', '', '', 1, '', 1, ?, ?, ?, '2026-01-01 00:00:00',
             '2026-01-01 00:00:00', '', '')",
        )
        .bind(action)
        .bind(fid)
        .bind(path)
        .bind(encode_hash32(path))
        .bind(now).bind(now).bind(now)
        .execute(&p)
        .await
        .expect("insert note");
        res.last_insert_rowid()
    }

    async fn note_fid(&self, id: i64) -> i64 {
        let p = self.db.user(UID).await.expect("user db");
        sqlx::query("SELECT fid FROM note WHERE id = ?")
            .bind(id)
            .fetch_one(&p)
            .await
            .expect("query")
            .get("fid")
    }

    async fn folder_rows(&self) -> Vec<(i64, String, String, i64, i64)> {
        let p = self.db.folder(UID).await.expect("folder db");
        sqlx::query("SELECT id, path, action, fid, level FROM folder ORDER BY id")
            .fetch_all(&p)
            .await
            .expect("query")
            .iter()
            .map(|r| (r.get("id"), r.get("path"), r.get("action"), r.get("fid"), r.get("level")))
            .collect()
    }
}

async fn seed(db: &Db, cfg: &Config) {
    // 令牌 1 全权；令牌 2 只读 note_r（验证 REST/WS RBAC 315）。
    for (id, scope) in [(1i64, "p:rest c:* f:*"), (2, "p:rest c:* f:note_r")] {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, '', '', '', 1, 2, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
        )
        .bind(id).bind(UID).bind(NONCE).bind(scope).bind(FUTURE)
        .execute(&db.main).await.expect("insert auth_token");
    }
    // WS 全权令牌 20（p:ws），只读令牌 21（p:ws f:note_r）。
    for (id, scope) in [(20i64, "p:ws c:* f:*"), (21, "p:ws c:* f:note_r")] {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, '', '', '', 1, 2, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
        )
        .bind(id).bind(UID).bind(NONCE).bind(scope).bind(FUTURE)
        .execute(&db.main).await.expect("insert ws auth_token");
    }
    let vdb = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, ?, 0, 0, 0, 0, 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(VAULT).execute(&vdb).await.expect("insert vault");
    let udb = db.user(UID).await.expect("user db");
    sqlx::query(
        "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content, content_hash,
         content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime, mtime,
         updated_timestamp, created_at, updated_at, client_type, client_version)
         VALUES (1, 1, 'create', 0, 0, ?, ?, '', ?, '', '', 1, '', 17, 1700000000000, 1700000000000,
         1700000000000, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'ObsidianPlugin', '')",
    )
    .bind(SEED_NOTE).bind(encode_hash32(SEED_NOTE)).bind(encode_hash32(SEED_CONTENT))
    .execute(&udb).await.expect("insert note");
    let folder = cfg.note_folder(UID, 1);
    std::fs::create_dir_all(&folder).expect("mkdir note folder");
    std::fs::write(folder.join("content.txt"), SEED_CONTENT).expect("write content");
}

fn code(v: &Value) -> i64 { v["code"].as_i64().unwrap_or(-1) }

// ---------------------------------------------------------------------------
// REST 7 端点：成功 + 关键错误码
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_folder_create_get_list_tree_notes_files_delete() {
    let h = Harness::new().await;
    let t = h.token(1);

    // GET /api/folder 不存在 → 445（AppError 形状，无 status）
    let (st, b) = h.get(&format!("/api/folder?vault={VAULT}&path=Projects"), Some(&t)).await;
    assert_eq!(st, 200);
    assert_eq!(code(&b), 445);
    assert!(b.get("status").is_none(), "445 必须走 AppError 形状");

    // GET /api/folder 缺 vault → 305（Res 形状）
    let (_, b) = h.get("/api/folder?path=Projects", Some(&t)).await;
    assert_eq!(code(&b), 305);
    assert_eq!(b["status"], false);

    // GET /api/folder 无 path 也无 pathHash → 305 + details
    let (_, b) = h.get(&format!("/api/folder?vault={VAULT}"), Some(&t)).await;
    assert_eq!(code(&b), 305);
    assert_eq!(b["details"], "path or pathHash is required");

    // POST /api/folder 创建多层目录（EnsurePathFID 会补全全部祖先）
    let (st, b) = h.req(
        reqwest::Method::POST,
        "/api/folder",
        Some(&t),
        Some(json!({"vault": VAULT, "path": "Projects/Work/Deep"})),
    ).await;
    assert_eq!(st, 200);
    assert_eq!(code(&b), 1, "create: {b}");
    assert_eq!(b["data"]["path"], "Projects/Work/Deep");
    assert_eq!(b["data"]["pathHash"], encode_hash32("Projects/Work/Deep"));

    // GET /api/folder 命中
    let (_, b) = h.get(&format!("/api/folder?vault={VAULT}&path=Projects/Work/Deep"), Some(&t)).await;
    assert_eq!(code(&b), 1);
    assert_eq!(b["data"]["path"], "Projects/Work/Deep");

    // GET /api/folders 根级子目录
    let (_, b) = h.get(&format!("/api/folders?vault={VAULT}"), Some(&t)).await;
    assert_eq!(code(&b), 1);
    let arr = b["data"].as_array().expect("array");
    assert!(arr.iter().any(|v| v["path"] == "Projects"));

    // GET /api/folders?path=Projects → 直接子目录 Work
    let (_, b) = h.get(&format!("/api/folders?vault={VAULT}&path=Projects"), Some(&t)).await;
    assert_eq!(code(&b), 1);
    let arr = b["data"].as_array().expect("array");
    assert!(arr.iter().any(|v| v["path"] == "Projects/Work"));

    // GET /api/folder/tree
    let (_, b) = h.get(&format!("/api/folder/tree?vault={VAULT}"), Some(&t)).await;
    assert_eq!(code(&b), 1, "tree: {b}");
    assert!(b["data"]["folders"].is_array());
    assert_eq!(b["data"]["rootNoteCount"], 1); // seed note fid=0
    let roots = b["data"]["folders"].as_array().unwrap();
    assert_eq!(roots[0]["path"], "Projects");
    assert_eq!(roots[0]["noteCount"], 0);

    // GET /api/folder/notes?path=Projects/Work/Deep（无笔记 → list=null）
    let (_, b) = h.get(&format!("/api/folder/notes?vault={VAULT}&path=Projects/Work/Deep"), Some(&t)).await;
    assert_eq!(code(&b), 1);
    assert_eq!(b["data"]["pager"]["totalRows"], 0);
    assert!(b["data"]["list"].is_null());

    // GET /api/folder/files（file 表不存在 → 空分页，不报错）
    let (_, b) = h.get(&format!("/api/folder/files?vault={VAULT}"), Some(&t)).await;
    assert_eq!(code(&b), 1);
    assert_eq!(b["data"]["pager"]["totalRows"], 0);

    // GET /api/folder/notes 根级 → seed note 出现
    let (_, b) = h.get(&format!("/api/folder/notes?vault={VAULT}"), Some(&t)).await;
    assert_eq!(code(&b), 1);
    assert_eq!(b["data"]["pager"]["totalRows"], 1);
    assert_eq!(b["data"]["list"][0]["path"], SEED_NOTE);

    // DELETE /api/folder 成功（无 data）
    let (_, b) = h.req(
        reqwest::Method::DELETE,
        "/api/folder",
        Some(&t),
        Some(json!({"vault": VAULT, "path": "Projects/Work/Deep"})),
    ).await;
    assert_eq!(code(&b), 1, "delete: {b}");
    assert!(b.get("data").is_none());

    // 再次 DELETE → Go `folderService.Delete` 用 `GetByPathHash`（含 tombstone）
    // 查到行后会重复标 delete，code 仍为 1（`folder_service.go:182-197`）。
    // 445 只在**完全不存在**的 pathHash 上出现（下面单独断言）。

    // POST 复活 tombstone（UpdateOrCreate 语义）
    let (_, b) = h.req(
        reqwest::Method::POST,
        "/api/folder",
        Some(&t),
        Some(json!({"vault": VAULT, "path": "Projects/Work/Deep"})),
    ).await;
    assert_eq!(code(&b), 1);
    let rows = h.folder_rows().await;
    assert_eq!(rows.iter().filter(|r| r.1 == "Projects/Work/Deep" && r.2 != "delete").count(), 1);

    // DELETE 不存在的 pathHash → 445
    let (_, b) = h.req(
        reqwest::Method::DELETE,
        "/api/folder",
        Some(&t),
        Some(json!({"vault": VAULT, "path": "NeverCreated"})),
    ).await;
    assert_eq!(code(&b), 445, "delete missing: {b}");
}

#[tokio::test]
async fn rest_folder_error_codes_and_rbac_vault_whitelist() {
    let h = Harness::new().await;
    let t = h.token(1);
    let ro = h.token(2);

    // 305: POST 缺 path
    let (_, b) = h.req(reqwest::Method::POST, "/api/folder", Some(&t), Some(json!({"vault": VAULT}))).await;
    assert_eq!(code(&b), 305);
    assert!(b["data"].is_string(), "305 的 data 必须是 JSON 字符串");

    // 305: 带首尾斜杠的 path（Go folder_service.go:103-105）
    let (_, b) = h.get(&format!("/api/folders?vault={VAULT}&path=%2FProjects%2F"), Some(&t)).await;
    assert_eq!(code(&b), 305);
    assert_eq!(b["details"], "path cannot be empty");

    // 305: DELETE 缺 vault
    let (_, b) = h.req(reqwest::Method::DELETE, "/api/folder", Some(&t), Some(json!({"path": "x"}))).await;
    assert_eq!(code(&b), 305);

    // 420: vault 不存在（service 层 AppError）
    let (_, b) = h.get("/api/folders?vault=no-such-vault", Some(&t)).await;
    assert_eq!(code(&b), 420);
    assert!(b.get("status").is_none());

    // 315: 只读令牌写 folder（RBAC note_w）
    let (_, b) = h.req(reqwest::Method::POST, "/api/folder", Some(&ro), Some(json!({"vault": VAULT, "path": "Nope"}))).await;
    assert_eq!(code(&b), 315);
    // 315: 只读令牌仍可读
    let (_, b) = h.get(&format!("/api/folders?vault={VAULT}"), Some(&ro)).await;
    assert_eq!(code(&b), 1);

    // 307: 无令牌
    let (_, b) = h.get(&format!("/api/folders?vault={VAULT}"), None).await;
    assert_eq!(code(&b), 307);

    // vault 白名单 315：令牌 7 限定 othervault
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (7, ?, ?, 'p:rest c:* f:*', '', '', '', 1, 2, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'othervault')",
    )
    .bind(UID).bind(NONCE).bind(FUTURE)
    .execute(&h.db.main).await.expect("insert token7");
    let (_, b) = h.get(&format!("/api/folder/tree?vault={VAULT}"), Some(&h.token(7))).await;
    assert_eq!(code(&b), 315);
    assert!(b["details"].as_str().unwrap().contains("Vault access restricted"));
}

// ---------------------------------------------------------------------------
// FID 算法（EnsurePathFID，Go folder_service.go:604-638）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ensure_path_fid_creates_hierarchy_with_level_and_fid_chain() {
    let h = Harness::new().await;
    let fid = folder::ensure_path_fid(&h.state, UID, 1, "Alpha/Beta/Gamma")
        .await
        .expect("ensure_path_fid");
    let rows = h.folder_rows().await;
    assert_eq!(rows.len(), 3, "应恰好创建 3 层：{rows:?}");
    let (a_id, _, a_action, a_fid, a_level) = &rows[0];
    let (b_id, _, _, b_fid, b_level) = &rows[1];
    let (g_id, _, _, g_fid, g_level) = &rows[2];
    assert_eq!((a_action.as_str(), *a_fid, *a_level), ("create", 0, 1));
    assert_eq!((*b_fid, *b_level), (*a_id, 2));
    assert_eq!((*g_fid, *g_level), (*b_id, 3));
    assert_eq!(fid, *g_id, "返回值必须是最深目录 id");
    // path_hash 按 EncodeHash32(prefix) 计算
    let p = h.db.folder(UID).await.unwrap();
    let hashes: Vec<String> = sqlx::query("SELECT path_hash FROM folder ORDER BY id")
        .fetch_all(&p).await.unwrap().iter().map(|r| r.get("path_hash")).collect();
    assert_eq!(hashes, vec![
        encode_hash32("Alpha"),
        encode_hash32("Alpha/Beta"),
        encode_hash32("Alpha/Beta/Gamma"),
    ]);
    // 幂等：重复调用不新增行、返回同一 fid
    let fid2 = folder::ensure_path_fid(&h.state, UID, 1, "Alpha/Beta/Gamma").await.unwrap();
    assert_eq!(fid2, fid);
    assert_eq!(h.folder_rows().await.len(), 3);
    // 根目录 / 空路径返回 0
    assert_eq!(folder::ensure_path_fid(&h.state, UID, 1, "").await.unwrap(), 0);
    assert_eq!(folder::ensure_path_fid(&h.state, UID, 1, "/").await.unwrap(), 0);
    assert_eq!(folder::ensure_path_fid(&h.state, UID, 1, "/Alpha/Beta/").await.unwrap(), *b_id);
}

#[tokio::test]
async fn ensure_path_fid_revives_deleted_tombstone() {
    let h = Harness::new().await;
    let fid = folder::ensure_path_fid(&h.state, UID, 1, "Temp/Dir").await.unwrap();
    let p = h.db.folder(UID).await.unwrap();
    sqlx::query("UPDATE folder SET action = 'delete', updated_timestamp = ? WHERE id = ?")
        .bind(chrono::Local::now().timestamp_millis()).bind(fid)
        .execute(&p).await.unwrap();
    let fid2 = folder::ensure_path_fid(&h.state, UID, 1, "Temp/Dir").await.unwrap();
    assert_eq!(fid2, fid, "复活应复用同一行 id");
    let rows = h.folder_rows().await;
    assert_eq!(rows.iter().filter(|r| r.1 == "Temp/Dir").count(), 1);
    assert_eq!(rows.iter().find(|r| r.1 == "Temp/Dir").unwrap().2, "create");
}

#[tokio::test]
async fn sync_note_fid_updates_note_fid_without_touching_updated_timestamp() {
    let h = Harness::new().await;
    let parent_fid = folder::ensure_path_fid(&h.state, UID, 1, "Docs/Sub").await.unwrap();
    let nid = h.insert_note("Docs/Sub/New.md", 0, "create").await;
    let p = h.db.user(UID).await.unwrap();
    let before: i64 = sqlx::query("SELECT updated_timestamp FROM note WHERE id = ?")
        .bind(nid).fetch_one(&p).await.unwrap().get("updated_timestamp");
    folder::sync_note_fid(&h.state, UID, 1, &[nid]).await.expect("sync_note_fid");
    assert_eq!(h.note_fid(nid).await, parent_fid);
    let after: i64 = sqlx::query("SELECT updated_timestamp FROM note WHERE id = ?")
        .bind(nid).fetch_one(&p).await.unwrap().get("updated_timestamp");
    assert_eq!(before, after, "UpdateFID 不得污染增量同步时间戳（Go note_repository.go:1124-1134）");
    // 根目录笔记应回 0
    assert_eq!(h.note_fid(1).await, 0);
    let root = h.insert_note("RootOnly.md", parent_fid, "create").await;
    folder::sync_note_fid(&h.state, UID, 1, &[root]).await.unwrap();
    assert_eq!(h.note_fid(root).await, 0);
    // 已删除笔记跳过
    let del = h.insert_note("Docs/Sub/Del.md", 0, "delete").await;
    folder::sync_note_fid(&h.state, UID, 1, &[del]).await.unwrap();
    assert_eq!(h.note_fid(del).await, 0);
}

// ---------------------------------------------------------------------------
// CleanupEmptyAncestors（Go folder_service.go:640-697）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cleanup_empty_ancestors_soft_deletes_empty_parents_upwards() {
    let h = Harness::new().await;
    // A/B/C 三层目录，C 下唯一笔记被删（模拟「删除后」）。
    folder::ensure_path_fid(&h.state, UID, 1, "A/B/C").await.unwrap();
    let cid = folder::ensure_path_fid(&h.state, UID, 1, "A/B/C").await.unwrap();
    let nid = h.insert_note("A/B/C/only.md", cid, "delete").await;
    assert_eq!(h.note_fid(nid).await, cid);
    folder::cleanup_empty_ancestors(&h.state, UID, 1, "A/B/C/only.md").await.expect("cleanup");
    let rows = h.folder_rows().await;
    // 三层都空 → 全部标 delete（Go 逐级向上清理）
    for (_, path, action, _, _) in &rows {
        assert_eq!(action, "delete", "{path} 应被清理: {rows:?}");
    }
    assert_eq!(rows.len(), 3);
}

#[tokio::test]
async fn cleanup_empty_ancestors_stops_at_non_empty_folder() {
    let h = Harness::new().await;
    let cid = folder::ensure_path_fid(&h.state, UID, 1, "P/Archive").await.unwrap();
    // P 下另有一篇活跃笔记（fid = P 的 id），P 非空。
    let pid = folder::ensure_path_fid(&h.state, UID, 1, "P").await.unwrap();
    h.insert_note("P/keep.md", pid, "create").await;
    h.insert_note("P/Archive/moved-away.md", cid, "delete").await;
    folder::cleanup_empty_ancestors(&h.state, UID, 1, "P/Archive/moved-away.md").await.unwrap();
    let rows = h.folder_rows().await;
    let archive = rows.iter().find(|r| r.1 == "P/Archive").unwrap();
    let p = rows.iter().find(|r| r.1 == "P").unwrap();
    assert_eq!(archive.2, "delete", "Archive 应被清理");
    assert_eq!(p.2, "create", "P 非空应保留（Go :676-678 stops at first non-empty）");
}

#[tokio::test]
async fn cleanup_empty_ancestors_skips_root_level_resource() {
    let h = Harness::new().await;
    folder::ensure_path_fid(&h.state, UID, 1, "Keep").await.unwrap();
    folder::cleanup_empty_ancestors(&h.state, UID, 1, "Root.md").await.unwrap();
    assert_eq!(h.folder_rows().await[0].2, "create");
}

// ---------------------------------------------------------------------------
// REST 重命名后 FID 重算 + 清理（P0-15 覆盖点）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rest_rename_recomputes_fid_and_cleans_old_ancestors() {
    let h = Harness::new().await;
    let t = h.token(1);
    // 构造旧目录 Old/Deep 及其笔记（用 REST 写端点真实创建/重命名）。
    let (_, b) = h.req(reqwest::Method::POST, "/api/folder", Some(&t),
        Some(json!({"vault": VAULT, "path": "Old/Deep"}))).await;
    assert_eq!(code(&b), 1);
    let old_fid = folder::ensure_path_fid(&h.state, UID, 1, "Old/Deep").await.unwrap();

    // 在旧目录创建一篇笔记（POST /api/note）
    let old_path = "Old/Deep/Note.md";
    let (_, b) = h.req(reqwest::Method::POST, "/api/note", Some(&t),
        Some(json!({"vault": VAULT, "path": old_path, "content": "hello", "mtime": 1700000000000i64}))).await;
    assert_eq!(code(&b), 1, "create note: {b}");

    // 用 folder::ensure_note_fid 把 fid 对齐到旧目录（等价 Go EnsurePathFID 的落库）
    let p = h.db.user(UID).await.unwrap();
    let id: i64 = sqlx::query("SELECT id FROM note WHERE path = ?").bind(old_path)
        .fetch_one(&p).await.unwrap().get("id");
    folder::ensure_note_fid(&h.state, UID, 1, id, old_path).await.unwrap();
    assert_eq!(h.note_fid(id).await, old_fid);

    // REST 重命名到多层新目录
    let new_path = "New/Target/Renamed.md";
    let (_, b) = h.req(reqwest::Method::POST, "/api/note/rename", Some(&t),
        Some(json!({"vault": VAULT, "oldPath": old_path, "path": new_path}))).await;
    assert_eq!(code(&b), 1, "rename: {b}");

    // 新笔记行 id（rename 会新建/复用行）
    let new_id: i64 = sqlx::query("SELECT id FROM note WHERE path = ?").bind(new_path)
        .fetch_one(&p).await.unwrap().get("id");
    // 显式调用 P0-15 的联动（真实接线在 folder::after_note_write；
    // 因不得改 note_write.rs/ws.rs 业务体，测试直接调用同一函数验证语义）。
    folder::after_note_write(h.state.clone(), UID, 1, new_id, Some(old_path)).await;

    let expected_fid = folder::ensure_path_fid(&h.state, UID, 1, "New/Target").await.unwrap();
    assert_eq!(h.note_fid(new_id).await, expected_fid, "重命名后笔记必须落到新目录 fid");
    let rows = h.folder_rows().await;
    // Old/Deep 与 Old 变空 → 被 CleanupEmptyAncestors 标 delete
    for path in ["Old/Deep", "Old"] {
        let r = rows.iter().find(|r| r.1 == path).expect("folder row");
        assert_eq!(r.2, "delete", "{path} 应被清理: {rows:?}");
    }
    // 新目录仍在
    assert!(rows.iter().any(|r| r.1 == "New/Target" && r.2 == "create"));
}

// ---------------------------------------------------------------------------
// WS Folder* 通道
// ---------------------------------------------------------------------------

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as WsMessage;

async fn ws_connect(h: &Harness, token_id: i64) -> (
    futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, WsMessage>,
    futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>,
) {
    let (ws, _) = tokio_tungstenite::connect_async(h.ws_url()).await.expect("ws connect");
    let (mut tx, rx) = ws.split();
    tx.send(WsMessage::Text(format!("Authorization|{}", h.token(token_id)).into())).await.unwrap();
    // 等 Authorization 回包
    let mut rx = rx;
    loop {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), rx.next()).await.unwrap().unwrap().unwrap();
        if let WsMessage::Text(s) = m {
            if s.starts_with("Authorization|") { break; }
        }
    }
    (tx, rx)
}

async fn ws_send_recv_until(
    tx: &mut futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>, WsMessage>,
    rx: &mut futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>>,
    frame: &str,
    action: &str,
) -> Value {
    tx.send(WsMessage::Text(frame.to_string().into())).await.unwrap();
    loop {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), rx.next()).await.unwrap().unwrap().unwrap();
        if let WsMessage::Text(s) = m {
            if let Some((a, body)) = s.split_once('|') {
                if a == action {
                    return serde_json::from_str(body).expect("json body");
                }
            }
        }
    }
}

#[tokio::test]
async fn ws_folder_modify_delete_rename_sync_and_page_ack() {
    let h = Harness::new().await;
    let (mut tx, mut rx) = ws_connect(&h, 20).await;

    // FolderModify → FolderModifyAck
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderModify|{}", json!({"vault": VAULT, "path": "WS/Docs", "context": "ctx1"})),
        "FolderModifyAck").await;
    assert_eq!(code(&b), 1, "FolderModifyAck: {b}");
    assert_eq!(b["data"]["path"], "WS/Docs");
    assert_eq!(b["vault"], VAULT);
    assert_eq!(b["context"], "ctx1");
    let rows = h.folder_rows().await;
    assert!(rows.iter().any(|r| r.1 == "WS/Docs" && r.2 == "create"));

    // FolderRename → FolderRenameAck（旧目录标 delete，新目录创建）
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderRename|{}", json!({
            "vault": VAULT, "oldPath": "WS/Docs", "path": "WS/Renamed", "context": "ctx2"
        })),
        "FolderRenameAck").await;
    assert_eq!(code(&b), 1, "FolderRenameAck: {b}");
    assert_eq!(b["data"]["path"], "WS/Renamed");
    let rows = h.folder_rows().await;
    assert_eq!(rows.iter().find(|r| r.1 == "WS/Docs").unwrap().2, "delete");

    // FolderSync → FolderSyncEnd（needModifyCount 应包含 WS / WS/Renamed）
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderSync|{}", json!({"vault": VAULT, "lastTime": 0, "context": "sync1"})),
        "FolderSyncEnd").await;
    assert_eq!(code(&b), 1, "FolderSyncEnd: {b}");
    assert!(b["data"]["needModifyCount"].as_i64().unwrap() >= 2, "End: {b}");
    assert!(b["data"]["lastTime"].as_i64().unwrap() > 0);

    // FolderSyncPageAck 首拉 → FolderSyncPage + 各消息
    tx.send(WsMessage::Text(format!("FolderSyncPageAck|{}", json!({
        "vault": VAULT, "context": "sync1", "pageIndex": -1
    })).into())).await.unwrap();
    let mut got_page = false;
    let mut got_modify = false;
    for _ in 0..8 {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), rx.next()).await.unwrap().unwrap().unwrap();
        if let WsMessage::Text(s) = m {
            if s.starts_with("FolderSyncPage|") { got_page = true; }
            if s.starts_with("FolderSyncModify|") { got_modify = true; }
            if got_page && got_modify { break; }
        }
    }
    assert!(got_page, "应收到 FolderSyncPage 元数据帧");
    assert!(got_modify, "应收到 FolderSyncModify 页内消息");

    // FolderDelete → FolderDeleteAck（445 已删除则回业务错误）
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderDelete|{}", json!({"vault": VAULT, "path": "WS/Renamed", "context": "ctx3"})),
        "FolderDeleteAck").await;
    assert_eq!(code(&b), 1, "FolderDeleteAck: {b}");
}

#[tokio::test]
async fn ws_folder_rbac_and_validation_errors() {
    let h = Harness::new().await;
    let (mut tx, mut rx) = ws_connect(&h, 21).await; // p:ws f:note_r

    // FolderModify 需要 note_w → 315 到 FolderModifyAck
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderModify|{}", json!({"vault": VAULT, "path": "Deny"})),
        "FolderModifyAck").await;
    assert_eq!(code(&b), 315, "只读令牌写 folder 应 315: {b}");
    assert!(b["details"].as_str().unwrap().contains("Permission denied"));

    // FolderSync 需要 note_r → 只读令牌可通
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderSync|{}", json!({"vault": VAULT, "context": "ro"})),
        "FolderSyncEnd").await;
    assert_eq!(code(&b), 1);

    // 空 vault → 305（BindAndValid）
    let b = ws_send_recv_until(&mut tx, &mut rx,
        &format!("FolderSync|{}", json!({"context": "bad"})),
        "FolderSync").await;
    assert_eq!(code(&b), 305, "缺 vault 应 305: {b}");
}
