//! P0-12（FTS 全文检索）/ P0-13（双链 + fileLinks）的集成测试。
//!
//! 独立成一个测试文件（而不是塞进 `tests/api.rs`）：并行开发期 `tests/api.rs`
//! 是多人共用文件，这里自带一份最小 Harness，避免与其它 worker 冲突。
//!
//! 覆盖点：
//! - 中文检索：bigram 分词能命中（`检索` 命中 `全文检索`）、多 token AND、
//!   单字 `检` **不**命中 `全文检索`（与 Bleve `cjk` 分析器一致）；
//! - 英文检索：小写归并、多词 AND；
//! - 路径也进索引（Go `note_repository.go:1147-1160` 的 doc 同时含 path/content）；
//! - 写路径维护：新建/修改/删除笔记后索引同步（异步任务，测试里轮询等待）；
//! - 分页与 `totalRows`；
//! - `fileLinks`：`![[...]]` / `![...]()` / `<img>` / `<video>` 解析 + 文件表命中；
//! - backlinks / outlinks：命中、`isEmbed` 标记、430、305。

use std::sync::Arc;
use std::time::{Duration, Instant};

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
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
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
        Self {
            base: format!("http://{addr}"),
            cfg,
            db,
            state,
            _tmp: tmp,
        }
    }

    fn token(&self) -> String {
        sign_token(&self.cfg, UID, 1, NONCE, 3600)
    }

    async fn get(&self, path: &str) -> Value {
        let tok = self.token();
        reqwest::Client::new()
            .get(format!("{}{}", self.base, path))
            .bearer_auth(tok)
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json")
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let tok = self.token();
        reqwest::Client::new()
            .post(format!("{}{}", self.base, path))
            .bearer_auth(tok)
            .json(&body)
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json")
    }

    async fn delete(&self, path: &str, body: Value) -> Value {
        let tok = self.token();
        reqwest::Client::new()
            .delete(format!("{}{}", self.base, path))
            .bearer_auth(tok)
            .json(&body)
            .send()
            .await
            .expect("send")
            .json()
            .await
            .expect("json")
    }

    /// 写一篇笔记并返回 `id`。
    async fn write_note(&self, path: &str, content: &str) -> i64 {
        let body = self
            .post(
                "/api/note",
                json!({"vault": VAULT, "path": path, "content": content}),
            )
            .await;
        assert_eq!(body["code"], 1, "write {path} failed: {body}");
        body["data"]["id"].as_i64().expect("id")
    }

    /// `GET /api/notes?searchMode=content&keyword=...` 命中的路径列表。
    async fn search_raw(&self, keyword: &str, extra: &str) -> Value {
        let url = format!(
            "/api/notes?vault={VAULT}&searchMode=content&keyword={}&{extra}",
            urlencode(keyword)
        );
        self.get(&url).await
    }

    async fn search(&self, keyword: &str, extra: &str) -> Vec<String> {
        let body = self.search_raw(keyword, extra).await;
        assert_eq!(body["code"], 1, "search {keyword} failed: {body}");
        body["data"]["list"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|n| n["path"].as_str().unwrap_or_default().to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 轮询等待某关键词的命中数达到 `n`，返回最终命中数。
    async fn wait_hits(&self, keyword: &str, n: usize) -> usize {
        let mut last = 0;
        for _ in 0..100 {
            last = self.search(keyword, "").await.len();
            if last == n {
                return last;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        last
    }

    /// 索引维护是异步的（对齐 Go 的 goroutine），测试轮询等待落地。
    async fn search_until(&self, keyword: &str, want: &[&str]) -> Vec<String> {
        let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        let mut last = Vec::new();
        let mut raw = Value::Null;
        for _ in 0..100 {
            raw = self.search_raw(keyword, "").await;
            last = raw["data"]["list"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|n| n["path"].as_str().unwrap_or_default().to_string())
                        .collect()
                })
                .unwrap_or_default();
            if last == want {
                return last;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("search {keyword:?} 期望 {want:?}，实际 {last:?}；原始响应 {raw}");
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn seed(db: &Db) {
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (1, ?, ?, 'p:rest c:* f:*', '', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token");

    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'fts@example.com', 'fts', '', '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .execute(&db.main)
    .await
    .expect("insert user");

    let vault_db = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, ?, 0, 0, 0, 0, 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(VAULT)
    .execute(&vault_db)
    .await
    .expect("insert vault");
}

/// 生产上 `file` 表由 Go 的 file repository AutoMigrate 建（本仓库还没有 file
/// 端点），测试里按 `internal/model/file.gen.go` 的列建一份最小表。
async fn create_file_table(db: &Db) {
    let user_db = db.user(UID).await.expect("user db");
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS `file` (`id` integer PRIMARY KEY AUTOINCREMENT,
         `vault_id` integer NOT NULL DEFAULT 0,`action` varchar(255) DEFAULT '',
         `fid` integer DEFAULT 0,`path` varchar(1024) DEFAULT '',`path_hash` varchar(1024) DEFAULT '',
         `content_hash` text DEFAULT '',`save_path` text DEFAULT '',`rename` integer DEFAULT 0,
         `size` integer NOT NULL DEFAULT 0,`ctime` integer NOT NULL DEFAULT 0,
         `mtime` integer NOT NULL DEFAULT 0,`updated_timestamp` integer NOT NULL DEFAULT 0,
         `created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL)",
    )
    .execute(&user_db)
    .await
    .expect("create file table");
}

async fn insert_file(db: &Db, path: &str, action: &str) {
    let user_db = db.user(UID).await.expect("user db");
    sqlx::query(
        "INSERT INTO file (vault_id, action, fid, path, path_hash, content_hash, save_path, rename,
         size, ctime, mtime, updated_timestamp) VALUES (1, ?, 0, ?, ?, '', '', 0, 1, 0, 0, 0)",
    )
    .bind(action)
    .bind(path)
    .bind(encode_hash32(path))
    .execute(&user_db)
    .await
    .expect("insert file");
}

// ---------------------------------------------------------------------------
// P0-12 全文检索
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fts_chinese_bigram_search_hits() {
    let h = Harness::new().await;
    h.write_note("笔记/检索.md", "全文检索是倒排索引的基础。").await;

    // bigram `检索` 命中 `全文检索`
    assert_eq!(h.search_until("检索", &["笔记/检索.md"]).await, vec!["笔记/检索.md"]);
    // 3 个字 → 3 个 bigram 全命中（MatchQueryOperatorAnd）
    assert_eq!(h.search_until("全文检索", &["笔记/检索.md"]).await, vec!["笔记/检索.md"]);
    // 2 字词命中
    assert_eq!(h.search_until("索引", &["笔记/检索.md"]).await, vec!["笔记/检索.md"]);
}

#[tokio::test]
async fn fts_single_char_misses_like_bleve() {
    let h = Harness::new().await;
    h.write_note("笔记/检索.md", "全文检索是倒排索引的基础。").await;
    // 先确保索引已建（命中一次）
    assert_eq!(h.search_until("索引", &["笔记/检索.md"]).await, vec!["笔记/检索.md"]);

    // Bleve `cjk_bigram` 默认 `output_unigram=false`：`全文检索` 的 token 是
    // 全文/文检/检索，**没有**单字 `检`，所以单字查不到。这是分词对齐的结果。
    assert!(h.search("检", "").await.is_empty(), "单字不应命中，与 Bleve 一致");
    // 单字笔记（片段长度 1）会输出 unigram，因此能命中。
    h.write_note("笔记/单字.md", "检").await;
    assert_eq!(h.search_until("检", &["笔记/单字.md"]).await, vec!["笔记/单字.md"]);
}

#[tokio::test]
async fn fts_english_is_lowercased_and_anded() {
    let h = Harness::new().await;
    h.write_note("Notes/QuickStart.md", "QuickStart Guide for the sync client.")
        .await;
    assert_eq!(
        h.search_until("quickstart", &["Notes/QuickStart.md"]).await,
        vec!["Notes/QuickStart.md"]
    );
    assert_eq!(
        h.search_until("QUICKSTART guide", &["Notes/QuickStart.md"]).await,
        vec!["Notes/QuickStart.md"]
    );
    // 多词 AND：其中一个词不在正文里 → 不命中
    assert!(h.search("quickstart missing", "").await.is_empty());
}

#[tokio::test]
async fn fts_searches_path_field_too() {
    let h = Harness::new().await;
    h.write_note("项目/Alpha.md", "正文里没有那个词。").await;
    // 对齐 Go `note_repository.go:1215-1223`：path 与 content 是 Disjunction，
    // 所以路径命中也算命中。
    assert_eq!(h.search_until("alpha", &["项目/Alpha.md"]).await, vec!["项目/Alpha.md"]);
}

#[tokio::test]
async fn fts_write_path_creates_updates_and_deletes_index() {
    let h = Harness::new().await;
    // 新建 → 立刻能搜到（验证写路径挂上了索引维护）
    h.write_note("Maintain.md", "初始内容含 柠檬 这个词。").await;
    assert_eq!(h.search_until("柠檬", &["Maintain.md"]).await, vec!["Maintain.md"]);

    // 改内容 → 旧词消失、新词出现
    h.write_note("Maintain.md", "改过之后含 西瓜 这个词。").await;
    assert_eq!(h.search_until("西瓜", &["Maintain.md"]).await, vec!["Maintain.md"]);
    assert!(h.search("柠檬", "").await.is_empty(), "旧内容应已从索引移除");

    // 软删除 → 从索引里摘掉（Go `note_repository.go:574` deleteFTS）
    let del = h
        .delete(
            "/api/note",
            json!({"vault": VAULT, "path": "Maintain.md"}),
        )
        .await;
    assert_eq!(del["code"], 1, "delete failed: {del}");
    let mut last = Vec::new();
    for _ in 0..100 {
        last = h.search("西瓜", "").await;
        if last.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(last.is_empty(), "删除后不应再命中，实际 {last:?}");
}

#[tokio::test]
async fn fts_rebuilds_index_when_empty() {
    let h = Harness::new().await;
    // 绕过 API 直接往库里塞笔记 + content.txt：索引库完全是空的，
    // 首次检索应触发全量重建（触发时机对齐 Go `note_repository.go:1180-1192`，
    // 但重建本身在**后台**跑，见下面的非阻塞用例）。
    seed_note(&h.db, &h.cfg, 7, "Seeded.md", "手工插入的 芒果 笔记").await;

    assert_eq!(h.search_until("芒果", &["Seeded.md"]).await, vec!["Seeded.md"]);
    assert!(
        !h.state.fts_rebuild_in_progress(UID, 1).await,
        "重建完成后应释放防重入占位"
    );
}

// ---------------------------------------------------------------------------
// 索引构建已移出请求路径：非阻塞 / 后台重建 / 防重入 / 只读模式
// ---------------------------------------------------------------------------

/// 直接往用户分库塞一篇笔记 + 落 `content.txt`，**不**走 API。
///
/// 这样写路径的异步索引不会启动，索引库保持为空——用来构造「索引丢失 / 首次部署」
/// 场景（生产实测 9,256 篇 / 423MB / 19 分钟）。
async fn seed_note(db: &Db, cfg: &Config, id: i64, path: &str, content: &str) {
    let user_db = db.user(UID).await.expect("user db");
    sqlx::query(
        "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content, content_hash,
         content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime, mtime,
         updated_timestamp, created_at, updated_at, client_type, client_version)
         VALUES (?, 1, 'create', 0, 0, ?, ?, '', '', '', '', 0, '', ?, 0, 0, 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '', '')",
    )
    .bind(id)
    .bind(path)
    .bind(encode_hash32(path))
    .bind(content.len() as i64)
    .execute(&user_db)
    .await
    .expect("insert note");
    let p = cfg.note_content_path(UID, id);
    std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    std::fs::write(&p, content).expect("write content");
}

/// 轮询等待命中**总数**（`totalRows`）达到 `n`。
///
/// 不能用 `data.list.len()`：列表受分页限制（默认一页 10 条），而这里要断言的是
/// 整个索引的重建结果；`totalRows` 才是全量命中数（`search_count` 的返回值）。
/// 后台重建耗时不可预估，给足预算后返回最后一次观测到的 totalRows。
async fn wait_total_rows_within(h: &Harness, keyword: &str, n: usize, within: Duration) -> i64 {
    let deadline = Instant::now() + within;
    loop {
        let raw = h.search_raw(keyword, "").await;
        assert_eq!(raw["code"], 1, "检索不得报错：{raw}");
        let total = raw["data"]["pager"]["totalRows"].as_i64().unwrap_or(-1);
        if total == n as i64 || Instant::now() >= deadline {
            return total;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// 索引为空时，content 检索**必须立即返回**，全量重建在后台跑。
///
/// 「请求不再阻塞」的证明方式（三层，见注释 ①②③）：
/// - ① 请求超时断言：`tokio::time::timeout` 包裹整个 HTTP 请求，超时即失败；
/// - ② 请求返回时「该 vault 重建中」标志仍为真：若请求等待了重建，返回时它
///   必然已结束，该标志会为假；
/// - ③ 与同机同步重建耗时对比：先量一次 `rebuild_vault` 的真实耗时，再量本请求
///   的耗时，声明前者远大于后者。
#[tokio::test]
async fn fts_empty_index_search_returns_immediately_while_rebuild_runs_in_background() {
    let h = Harness::new().await;
    // 300 篇：足够让全量重建耗时可观（同步实现不可能在请求超时内跑完）。
    const N: i64 = 300;
    for i in 0..N {
        seed_note(&h.db, &h.cfg, 1000 + i, &format!("Bulk/{i}.md"), "全文 检索 芒果 样本").await;
    }

    // 基准：同机「同步重建」的真实耗时（这就是原来会挡在请求里的那段）。
    let t0 = Instant::now();
    fns_rust::fts::rebuild_vault(&h.state, UID, 1).await.expect("rebuild");
    let sync_rebuild = t0.elapsed();

    // 清空索引，回到「索引丢失」状态。
    let fts_pool = h.db.fts(UID).await.expect("fts db");
    sqlx::query("DELETE FROM note_fts_token").execute(&fts_pool).await.expect("wipe tokens");
    sqlx::query("DELETE FROM note_fts").execute(&fts_pool).await.expect("wipe docs");
    assert_eq!(h.state.fts_rebuilds_started(), 0, "清空索引不会自动启动重建");

    // ① 不阻塞：整个 HTTP 请求必须在 2s 内返回（生产同步重建是 19 分钟）。
    let t0 = Instant::now();
    let raw = tokio::time::timeout(Duration::from_secs(2), h.search_raw("芒果", ""))
        .await
        .expect("content 检索阻塞在索引重建上（>2s）");
    let request_elapsed = t0.elapsed();

    assert_eq!(raw["code"], 1, "检索不应因索引在构建而报错：{raw}");
    // ② 请求返回时重建仍在进行：说明请求与重建是并发的，请求没有等它。
    assert!(
        h.state.fts_rebuild_in_progress(UID, 1).await,
        "请求返回时后台重建应仍在进行（若已结束，说明请求等了重建）"
    );
    assert_eq!(h.state.fts_rebuilds_started(), 1, "首次检索应触发一次后台重建");
    // 首次检索只返回「当前已有结果」（这是有意的取舍）：本次查询跑在重建**刚开始**
    // 的时刻，所以命中总数必然远小于 N。同步实现会在这里给出全部 N 条，
    // 因此 `first_total < N` 本身就是「请求没有等重建跑完」的确定性证据。
    let first_total = raw["data"]["pager"]["totalRows"]
        .as_i64()
        .unwrap_or_else(|| panic!("totalRows 缺失：{raw}"));
    assert!(
        (0..N).contains(&first_total),
        "首次检索应只返回当前已建好的部分（< {N}），实际 {first_total}：{raw}"
    );
    // 空结果时段（totalRows=0）必须序列化为 `list: null`（对齐 Go 空切片）。
    if first_total == 0 {
        assert!(raw["data"]["list"].is_null(), "{raw}");
    }
    // ③ 与同步重建的耗时对比。
    assert!(
        request_elapsed < sync_rebuild,
        "请求耗时 {request_elapsed:?} 应远小于同步重建耗时 {sync_rebuild:?}"
    );

    // ④ 后台任务最终把索引建好：后续检索命中全部 300 篇，分页语义不变。
    assert_eq!(
        wait_total_rows_within(&h, "芒果", N as usize, Duration::from_secs(120)).await,
        N,
        "后台重建完成后应命中全部 {N} 篇（同步重建耗时 {sync_rebuild:?}）"
    );
    assert!(
        !h.state.fts_rebuild_in_progress(UID, 1).await,
        "重建结束后应释放防重入占位"
    );
    let body = h
        .get(&format!(
            "/api/notes?vault={VAULT}&searchMode=content&keyword={}&page=1&pageSize=2",
            urlencode("芒果")
        ))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["pager"]["totalRows"], N, "totalRows 仍是全量命中数");
    assert_eq!(body["data"]["list"].as_array().map(|a| a.len()), Some(2), "分页不变");
}

/// 防重入：并发请求只启动一次后台重建。
#[tokio::test]
async fn fts_concurrent_searches_start_only_one_rebuild() {
    let h = Harness::new().await;
    for i in 0..200 {
        seed_note(&h.db, &h.cfg, 2000 + i, &format!("Conc/{i}.md"), "并发 防重入 芒果").await;
    }

    // 8 个并发检索，每个都会经过 `ensure_index`（发现索引为空）。
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let state = h.state.clone();
        tasks.push(tokio::spawn(async move {
            fns_rust::fts::search_ids(&state, UID, 1, "芒果", false, "mtime", "desc", 20, 0).await
        }));
    }
    for t in tasks {
        let ids = t.await.expect("join").expect("索引构建期间检索不得报错");
        assert!(ids.len() <= 20, "分页上限仍生效");
    }

    assert_eq!(
        h.state.fts_rebuilds_started(),
        1,
        "8 个并发请求只能启动 1 次重建（防重入）"
    );
    // 后台会继续把索引建完，且只需要建一次。
    assert_eq!(
        wait_total_rows_within(&h, "芒果", 200, Duration::from_secs(120)).await,
        200
    );
    assert_eq!(h.state.fts_rebuilds_started(), 1, "重建完成后不应再启动第二次");
}

/// 启动后台检查：立即返回、不阻塞 HTTP、为空索引触发一次后台重建。
#[tokio::test]
async fn fts_startup_check_is_non_blocking_and_triggers_background_rebuild() {
    let h = Harness::new().await;
    for i in 0..200 {
        seed_note(&h.db, &h.cfg, 3000 + i, &format!("Boot/{i}.md"), "启动 检查 芒果").await;
    }

    // 启动检查函数本身必须**立即**返回（不能等 19 分钟的重建）。
    let t0 = Instant::now();
    fns_rust::fts::spawn_startup_index_check(h.state.clone());
    let call_cost = t0.elapsed();
    assert!(
        call_cost < Duration::from_millis(200),
        "启动索引检查必须立即返回，实际 {call_cost:?}"
    );

    // HTTP 立刻可用（重建在后台，不在启动/请求路径上）。
    let health = tokio::time::timeout(Duration::from_secs(2), h.get("/api/health"))
        .await
        .expect("启动索引检查阻塞了 HTTP 服务");
    assert_eq!(health["code"], 1, "{health}");

    // 启动扫描确实为「空索引 + 有笔记」的 vault 触发了一次重建。
    let mut started = 0;
    for _ in 0..100 {
        started = h.state.fts_rebuilds_started();
        if started > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(started, 1, "启动检查应为空索引触发一次重建");

    // 后台建完后可检索到全部 200 篇。
    assert_eq!(
        wait_total_rows_within(&h, "芒果", 200, Duration::from_secs(120)).await,
        200
    );
    assert!(!h.state.fts_rebuild_in_progress(UID, 1).await);
}

/// `FNS_READONLY=true`：既不触发重建，也不写索引库。
#[tokio::test]
async fn fts_readonly_mode_never_triggers_rebuild() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 可写阶段：造出「索引为空 + 2 篇待索引笔记」的状态，并让空索引库落盘。
    {
        let cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed(&db).await;
        seed_note(&db, &cfg, 11, "RO/A.md", "只读 校验 芒果").await;
        seed_note(&db, &cfg, 12, "RO/B.md", "只读 校验 芒果").await;
        // 建出空的 rust_fts 索引库（0 行）——只读阶段要能打开它。
        let _pool = db.fts(UID).await.expect("fts db");
    }

    // 只读阶段
    let mut cfg = Config::test_fixture(tmp.path().to_path_buf());
    cfg.readonly = true;
    let cfg = Arc::new(cfg);
    let db = Db::init(cfg.clone()).await.expect("db init readonly");
    let state = Arc::new(AppState::new(cfg.clone(), db.clone()));

    // 检索：索引为空 → 返回空结果，不报错、不触发重建。
    let ids = fns_rust::fts::search_ids(&state, UID, 1, "芒果", false, "mtime", "desc", 20, 0)
        .await
        .expect("只读检索不得报错");
    assert!(ids.is_empty(), "只读模式索引为空，应返回空结果");

    // 启动检查同样不得触发。
    fns_rust::fts::spawn_startup_index_check(state.clone());
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(
        state.fts_rebuilds_started(),
        0,
        "FNS_READONLY=true 不得触发任何重建"
    );
    assert!(!state.fts_rebuild_in_progress(UID, 1).await);

    // 索引库仍是空的（只读模式没有写任何东西）。
    let pool = db.fts(UID).await.expect("fts db");
    let c: i64 = sqlx::query("SELECT COUNT(*) AS c FROM note_fts")
        .fetch_one(&pool)
        .await
        .expect("count")
        .get("c");
    assert_eq!(c, 0, "只读模式不得写索引库");
}

#[tokio::test]
async fn fts_index_lives_in_independent_directory() {
    let h = Harness::new().await;
    h.write_note("Iso.md", "隔离 目录 校验").await;
    assert_eq!(h.wait_hits("隔离", 1).await, 1);

    let p = h.cfg.fts_db_path(UID);
    assert!(p.exists(), "索引库应在 {} 被创建", p.display());
    let s = p.to_string_lossy().to_string();
    assert!(s.contains("rust_fts"), "索引库应在 rust_fts/ 下：{s}");
    // 绝不允许落到 Go 的 Bleve 索引目录（`storage/vault_fts/`），否则回滚会毁掉 Go 检索。
    assert!(!s.contains("vault_fts"), "不得写入 Go 的 vault_fts/：{s}");
    // 也不写进生产用户分库
    assert!(!s.contains("db_user_1.sqlite3"), "{s}");
}

#[tokio::test]
async fn fts_pagination_and_total_rows() {
    let h = Harness::new().await;
    for i in 0..3 {
        h.write_note(&format!("Page/{i}.md"), "共同关键词 香蕉").await;
    }
    // 等索引落地（3 篇都进索引）
    assert_eq!(h.wait_hits("香蕉", 3).await, 3);

    let body = h
        .get(&format!(
            "/api/notes?vault={VAULT}&searchMode=content&keyword={}&page=1&pageSize=2",
            urlencode("香蕉")
        ))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 3, "totalRows 是全量命中数");
    assert_eq!(body["data"]["list"].as_array().map(|a| a.len()), Some(2));

    // 越界页：list 为 null（Go 的空切片最终序列化成 null），totalRows 仍是 3
    let body = h
        .get(&format!(
            "/api/notes?vault={VAULT}&searchMode=content&keyword={}&page=9&pageSize=2",
            urlencode("香蕉")
        ))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["pager"]["totalRows"], 3);
    assert!(body["data"]["list"].is_null(), "空页应为 null：{body}");
}

#[tokio::test]
async fn fts_search_mode_other_than_content_still_uses_path_like() {
    let h = Harness::new().await;
    h.write_note("Path/Only.md", "正文含 菠萝 但路径不含关键词").await;
    // searchMode 缺省 → 路径 LIKE，正文命中不算
    let body = h
        .get(&format!(
            "/api/notes?vault={VAULT}&keyword={}",
            urlencode("菠萝")
        ))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    assert!(body["data"]["list"].is_null(), "路径 LIKE 不应命中正文：{body}");
    // 路径命中则正常
    let body = h
        .get(&format!("/api/notes?vault={VAULT}&keyword=Only"))
        .await;
    assert_eq!(body["data"]["pager"]["totalRows"], 1, "{body}");
}

// ---------------------------------------------------------------------------
// P0-13 fileLinks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn file_links_resolve_embeds_against_file_table() {
    let h = Harness::new().await;
    create_file_table(&h.db).await;
    insert_file(&h.db, "assets/a.png", "create").await;
    insert_file(&h.db, "img/b.jpg", "create").await;
    insert_file(&h.db, "media/clip.mp4", "create").await;
    // 已删除的文件不应被解析出来
    insert_file(&h.db, "assets/gone.png", "delete").await;

    h.write_note(
        "Folder/Note.md",
        "![[a.png]]\n![alt](img/b.jpg)\n<video src=\"media/clip.mp4\"></video>\n![[gone.png]]\n",
    )
    .await;

    let body = h
        .get(&format!("/api/note?vault={VAULT}&path=Folder%2FNote.md"))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    let links = &body["data"]["fileLinks"];
    assert_eq!(links["a.png"], "assets/a.png", "命中 Folder/assets/a.png 兜底到根相对");
    assert_eq!(links["img/b.jpg"], "img/b.jpg");
    assert_eq!(links["media/clip.mp4"], "media/clip.mp4");
    assert!(links.get("gone.png").is_none(), "action=delete 的文件不解析：{links}");
}

#[tokio::test]
async fn file_links_empty_without_embeds() {
    let h = Harness::new().await;
    h.write_note("Plain.md", "没有任何嵌入链接").await;
    let body = h.get(&format!("/api/note?vault={VAULT}&path=Plain.md")).await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["fileLinks"], json!({}));
}

#[tokio::test]
async fn file_links_tolerates_missing_file_table() {
    // 生产/本仓库目前都还没有 file 端点 → `file` 表可能不存在。
    // 此时 fileLinks 必须是空对象，而不是 500/300。
    let h = Harness::new().await;
    h.write_note("NoTable.md", "![[a.png]]").await;
    let body = h.get(&format!("/api/note?vault={VAULT}&path=NoTable.md")).await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["fileLinks"], json!({}));
}

// ---------------------------------------------------------------------------
// P0-13 backlinks / outlinks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backlinks_and_outlinks_round_trip() {
    let h = Harness::new().await;
    h.write_note("Source.md", "看这里 [[Target]] 还有 ![[pic.png|300]] 以及 [[Folder/Deep|别名]]")
        .await;
    h.write_note("Target.md", "我是目标").await;

    // 等 note_link 落地（异步）
    let mut body = Value::Null;
    for _ in 0..100 {
        body = h
            .get(&format!("/api/note/backlinks?vault={VAULT}&path=Target.md"))
            .await;
        if body["data"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(body["code"], 1, "{body}");
    let items = body["data"].as_array().expect("backlinks array");
    assert_eq!(items.len(), 1, "{body}");
    assert_eq!(items[0]["path"], "Source.md");
    assert_eq!(items[0]["isEmbed"], false);
    assert!(
        items[0]["context"].as_str().unwrap_or("").contains("[[Target]]"),
        "context 应包含链接：{body}"
    );

    // outlinks：Source.md 的全部出链（3 条，含 embed 与别名）
    let body = h
        .get(&format!("/api/note/outlinks?vault={VAULT}&path=Source.md"))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    let items = body["data"].as_array().expect("outlinks array");
    assert_eq!(items.len(), 3, "{body}");
    assert_eq!(items[0]["path"], "Target");
    assert_eq!(items[0]["isEmbed"], false);
    assert_eq!(items[1]["path"], "pic.png");
    assert_eq!(items[1]["isEmbed"], true);
    assert_eq!(items[1]["linkText"], "300");
    assert_eq!(items[2]["path"], "Folder/Deep");
    assert_eq!(items[2]["linkText"], "别名");
}

#[tokio::test]
async fn backlinks_match_partial_path_variations() {
    let h = Harness::new().await;
    // 链接写成短路径 `[[Target]]`，目标笔记在深层目录 → 变体匹配应命中
    h.write_note("Notes/Source.md", "引用 [[Target]]").await;
    h.write_note("Projects/Area/Target.md", "目标").await;

    let mut body = Value::Null;
    for _ in 0..100 {
        body = h
            .get(&format!(
                "/api/note/backlinks?vault={VAULT}&path=Projects%2FArea%2FTarget.md"
            ))
            .await;
        if body["data"].as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let items = body["data"].as_array().expect("array");
    assert_eq!(items.len(), 1, "{body}");
    assert_eq!(items[0]["path"], "Notes/Source.md");
}

#[tokio::test]
async fn backlinks_without_matches_returns_null() {
    let h = Harness::new().await;
    h.write_note("Lonely.md", "没有链接").await;
    let body = h
        .get(&format!("/api/note/backlinks?vault={VAULT}&path=Lonely.md"))
        .await;
    assert_eq!(body["code"], 1, "{body}");
    // Go `var results []*dto.NoteLinkItem` 为 nil → `data: null`
    assert!(body["data"].is_null(), "{body}");
}

#[tokio::test]
async fn outlinks_missing_note_returns_430() {
    let h = Harness::new().await;
    let body = h
        .get(&format!("/api/note/outlinks?vault={VAULT}&path=NoSuch.md"))
        .await;
    assert_eq!(body["code"], 430, "{body}");
    assert_eq!(body["status"], Value::Null, "AppError 形状没有 status 字段");
    assert!(body.get("timestamp").is_some(), "{body}");
}

#[tokio::test]
async fn link_endpoints_require_vault_and_path() {
    let h = Harness::new().await;
    for ep in ["backlinks", "outlinks"] {
        let body = h.get(&format!("/api/note/{ep}?vault={VAULT}")).await;
        assert_eq!(body["code"], 305, "{ep}: {body}");
        let body = h.get(&format!("/api/note/{ep}?path=X.md")).await;
        assert_eq!(body["code"], 305, "{ep}: {body}");
    }
}

#[tokio::test]
async fn link_endpoints_unknown_vault_returns_420() {
    let h = Harness::new().await;
    let body = h
        .get("/api/note/backlinks?vault=nope&path=Target.md")
        .await;
    assert_eq!(body["code"], 420, "{body}");
}
