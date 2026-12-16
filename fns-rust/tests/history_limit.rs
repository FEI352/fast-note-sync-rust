//! 历史版本数上限清理（Go `noteHistoryService.cleanupExcessVersions`）。
//!
//! 行为基准：`sources/server/internal/service/note_history_service.go:483-529`
//! * 上限 = `app.history-keep-versions`（本 crate `FNS_HISTORY_MAX_VERSIONS`，默认 100）；
//! * 显式 `0` = 不限，跳过清理；
//! * 排序 `ORDER BY version DESC`（版本号大 = 新），保留前 N 条；
//! * 删除时同时删 DB 行与 `history/h_<id>/` 目录。
//!
//! 用例：
//! 1. `excess_versions_trimmed_to_limit`：直接造 105 个版本 → 清理后剩 100（版本 6..105），
//!    最旧 5 个的**行与目录都不在**，最新版目录仍可读；重复清理幂等。
//! 2. `write_path_trims_to_limit`：走真实写入路径（`process_now`）连续产出 5 个版本、
//!    上限设 3 → 每次写入后自动清理，最终留版本 3..5。
//! 3. `under_limit_is_untouched`：少于上限时不误删。
//! 4. `zero_means_unlimited`：显式 0（Go 语义）不清理。
//! 5. `negative_falls_back_to_default_100`：负数在 Go 里 `keepVersions` 保持默认 100，
//!    本实现同样回退默认（而不是当作不限）。
//! 6. `default_limit_is_100` / `env_override_parsed`：默认值与环境变量。
//! 7. `cleanup_is_scoped_to_one_note`：只裁目标笔记。

use std::sync::Arc;

use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::history::{cleanup_excess_versions, process_now};
use fns_rust::state::AppState;
use sqlx::Row;

const UID: i64 = 7;
const NOTE_ID: i64 = 42;

struct Fixture {
    cfg: Arc<Config>,
    db: Db,
    state: Arc<AppState>,
    _tmp: tempfile::TempDir,
}

impl Fixture {
    async fn new(max_versions: i64) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(Config {
            history_max_versions: max_versions,
            ..Config::test_fixture(tmp.path().to_path_buf())
        });
        let db = Db::init(cfg.clone()).await.expect("db init");
        let state = Arc::new(AppState::new(cfg.clone(), db.clone()));
        Self {
            cfg,
            db,
            state,
            _tmp: tmp,
        }
    }

    /// 直接插一条历史行 + 建对应磁盘目录（模拟积压的历史版本）。
    async fn insert_history(&self, note_id: i64, version: i64) -> i64 {
        let pool = self.db.history(UID).await.expect("history db");
        let res = sqlx::query(
            "INSERT INTO note_history (note_id, vault_id, path, content, content_hash,
             diff_patch, client_name, version, created_at, updated_at, client_type, client_version)
             VALUES (?, 1, 'Note.md', ?, ?, '', '', ?, '2026-01-01 00:00:00',
             '2026-01-01 00:00:00', '', '')",
        )
        .bind(note_id)
        .bind(format!("历史内容 v{version}"))
        .bind(format!("hash-{version}"))
        .bind(version)
        .execute(&pool)
        .await
        .expect("insert note_history");
        let id = res.last_insert_rowid();
        let folder = self.cfg.history_folder(UID, id);
        std::fs::create_dir_all(&folder).expect("mkdir history folder");
        std::fs::write(folder.join("content.txt"), format!("历史内容 v{version}"))
            .expect("content");
        std::fs::write(folder.join("diff.patch"), format!("@@ v{version} @@")).expect("patch");
        id
    }

    /// 返回按 version 升序的 `(version, id)`。
    async fn versions(&self, note_id: i64) -> Vec<(i64, i64)> {
        let pool = self.db.history(UID).await.expect("history db");
        let rows = sqlx::query(
            "SELECT version, id FROM note_history WHERE note_id = ? ORDER BY version ASC",
        )
        .bind(note_id)
        .fetch_all(&pool)
        .await
        .expect("select versions");
        rows.into_iter()
            .map(|r| (r.get::<i64, _>("version"), r.get::<i64, _>("id")))
            .collect()
    }

    /// 在 user 分库造一条笔记行 + `content.txt`，供 `history::process_now` 使用。
    async fn seed_note(&self, note_id: i64, content: &str, content_hash: &str) {
        let pool = self.db.user(UID).await.expect("user db");
        sqlx::query(
            "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content,
             content_hash, content_last_snapshot, content_last_snapshot_hash, version,
             client_name, size, ctime, mtime, updated_timestamp, created_at, updated_at,
             client_type, client_version)
             VALUES (?, 1, 'create', 0, 0, 'Note.md', 'ph', '', ?, '', '', 0, '', 0, 0, 0, 0,
             '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'ObsidianPlugin', '')",
        )
        .bind(note_id)
        .bind(content_hash)
        .execute(&pool)
        .await
        .expect("insert note");
        let path = self.cfg.note_content_path(UID, note_id);
        std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir note folder");
        std::fs::write(&path, content).expect("write content.txt");
    }

    /// 造一轮「正文变更」：改 `content.txt` + 笔记行的 `content_hash`，让下一次
    /// `process_now` 必然写出一条新历史。
    async fn touch_note(&self, note_id: i64, content: &str, content_hash: &str) {
        let pool = self.db.user(UID).await.expect("user db");
        sqlx::query("UPDATE note SET content_hash = ? WHERE id = ?")
            .bind(content_hash)
            .bind(note_id)
            .execute(&pool)
            .await
            .expect("update content_hash");
        tokio::fs::write(self.cfg.note_content_path(UID, note_id), content)
            .await
            .expect("write content.txt");
    }

    fn folder(&self, history_id: i64) -> std::path::PathBuf {
        self.cfg.history_folder(UID, history_id)
    }
}

#[tokio::test]
async fn excess_versions_trimmed_to_limit() {
    // 默认上限 100：造 105 个版本（绕过写路径，模拟已积压的历史）。
    let f = Fixture::new(100).await;
    assert_eq!(f.cfg.history_max_versions, 100, "默认保留 100 版");

    let mut created = Vec::new();
    for v in 1..=105 {
        created.push((v, f.insert_history(NOTE_ID, v).await));
    }
    assert_eq!(f.versions(NOTE_ID).await.len(), 105);

    let removed = cleanup_excess_versions(&f.state, UID, NOTE_ID)
        .await
        .expect("cleanup");
    assert_eq!(removed, 5, "105 - 100 = 5 条被删");

    // 只剩版本 6..105（最新 100 条保留）
    let left = f.versions(NOTE_ID).await;
    assert_eq!(left.len(), 100);
    let versions: Vec<i64> = left.iter().map(|(v, _)| *v).collect();
    assert_eq!(versions, (6..=105).collect::<Vec<_>>());

    // 最旧的 5 个：行删除 + 目录整个删除
    for (v, id) in created.iter().filter(|(v, _)| *v <= 5) {
        assert!(!f.folder(*id).exists(), "version {v} 的目录应已删除");
        let pool = f.db.history(UID).await.expect("history db");
        let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM note_history WHERE id = ?")
            .bind(id)
            .fetch_one(&pool)
            .await
            .expect("count row")
            .get("n");
        assert_eq!(n, 0, "version {v} 的行应已删除");
    }

    // 最新版：行在，目录与正文完好（绝不能删掉最新版）
    let (newest_version, newest_id) = *created.last().unwrap();
    assert_eq!(newest_version, 105);
    let pool = f.db.history(UID).await.expect("history db");
    let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM note_history WHERE id = ?")
        .bind(newest_id)
        .fetch_one(&pool)
        .await
        .expect("count newest")
        .get("n");
    assert_eq!(n, 1);
    assert_eq!(
        std::fs::read_to_string(f.folder(newest_id).join("content.txt")).expect("newest content"),
        "历史内容 v105"
    );
    // 保留区间边界：版本 6 的目录也必须在
    assert!(f.folder(created[5].1).exists());

    // 幂等：再跑一次不报错、不误删
    let removed_again = cleanup_excess_versions(&f.state, UID, NOTE_ID)
        .await
        .expect("cleanup idempotent");
    assert_eq!(removed_again, 0);
    let left = f.versions(NOTE_ID).await;
    assert_eq!(left.len(), 100);
    assert_eq!(left.first().unwrap().0, 6);
    assert_eq!(left.last().unwrap().0, 105);
    assert!(f.folder(newest_id).exists(), "幂等清理不得动最新版");
}

#[tokio::test]
async fn write_path_trims_to_limit() {
    // 上限 3：走真实写入路径连续产出 5 个版本，每次写入后自动清理。
    let f = Fixture::new(3).await;
    f.seed_note(NOTE_ID, "v0", "hash-0").await;

    let mut last_history_id = 0;
    for i in 1..=5 {
        // process 用「上一版快照」作为历史正文，首次为空串。
        f.touch_note(NOTE_ID, &format!("v{i}"), &format!("hash-{i}"))
            .await;
        let wrote = process_now(&f.state, UID, NOTE_ID).await.expect("process");
        assert!(wrote, "第 {i} 轮应写出历史");
        let pool = f.db.history(UID).await.expect("history db");
        last_history_id = sqlx::query(
            "SELECT id FROM note_history WHERE note_id = ? ORDER BY version DESC LIMIT 1",
        )
        .bind(NOTE_ID)
        .fetch_one(&pool)
        .await
        .expect("latest history")
        .get("id");
    }

    let left = f.versions(NOTE_ID).await;
    let versions: Vec<i64> = left.iter().map(|(v, _)| *v).collect();
    assert_eq!(versions, vec![3, 4, 5], "只保留最新的 3 个版本");
    assert_eq!(left.len(), 3);

    // 版本 1、2 的目录（含 DB 行）已被删掉
    let pool = f.db.history(UID).await.expect("history db");
    let orphans: i64 =
        sqlx::query("SELECT COUNT(*) AS n FROM note_history WHERE note_id = ? AND version < 3")
            .bind(NOTE_ID)
            .fetch_one(&pool)
            .await
            .expect("count old")
            .get("n");
    assert_eq!(orphans, 0);

    // 最新版本的历史正文是从上一版快照算出来的：v5 的历史正文 = v4 的正文。
    let content: String = sqlx::query("SELECT content FROM note_history WHERE id = ?")
        .bind(last_history_id)
        .fetch_one(&pool)
        .await
        .expect("latest row")
        .get("content");
    assert_eq!(content, "v4");
    // 落盘文件仍在（读取端优先读文件）
    assert!(f.folder(last_history_id).join("content.txt").exists());
    assert!(f.folder(last_history_id).join("diff.patch").exists());

    // snapshot.txt 指向当前正文
    let snapshot =
        std::fs::read_to_string(f.cfg.note_snapshot_path(UID, NOTE_ID)).expect("snapshot");
    assert_eq!(snapshot, "v5");
}

#[tokio::test]
async fn under_limit_is_untouched() {
    // 少于上限（3 < 100）：一条都不删，目录与行全部保留。
    let f = Fixture::new(100).await;
    let mut ids = Vec::new();
    for v in 1..=3 {
        ids.push(f.insert_history(NOTE_ID, v).await);
    }

    let removed = cleanup_excess_versions(&f.state, UID, NOTE_ID)
        .await
        .expect("cleanup");
    assert_eq!(removed, 0);
    assert_eq!(f.versions(NOTE_ID).await.len(), 3);
    for id in &ids {
        assert!(f.folder(*id).join("content.txt").exists(), "不应删任何目录");
    }

    // 恰好等于上限也不删
    let f = Fixture::new(3).await;
    let mut ids = Vec::new();
    for v in 1..=3 {
        ids.push(f.insert_history(NOTE_ID, v).await);
    }
    let removed = cleanup_excess_versions(&f.state, UID, NOTE_ID)
        .await
        .expect("cleanup");
    assert_eq!(removed, 0);
    assert_eq!(f.versions(NOTE_ID).await.len(), 3);
    for id in &ids {
        assert!(f.folder(*id).exists());
    }
}

#[tokio::test]
async fn zero_means_unlimited() {
    // Go 语义：配置显式为 0 → 无限保留，不做清理。
    let f = Fixture::new(0).await;
    let mut ids = Vec::new();
    for v in 1..=5 {
        ids.push(f.insert_history(NOTE_ID, v).await);
    }
    assert_eq!(
        cleanup_excess_versions(&f.state, UID, NOTE_ID)
            .await
            .expect("cleanup"),
        0
    );
    assert_eq!(f.versions(NOTE_ID).await.len(), 5);
    for id in &ids {
        assert!(f.folder(*id).exists());
    }
}

#[tokio::test]
async fn negative_falls_back_to_default_100() {
    // Go `cleanupExcessVersions`：`*HistoryKeepVersions < 0` 时 `== 0` 与 `> 0`
    // 两个分支都不命中，`keepVersions` 保持默认 100 —— 不是「不限」。
    let f = Fixture::new(-1).await;
    assert_eq!(fns_rust::history::max_versions(&f.cfg), 100);

    let mut created = Vec::new();
    for v in 1..=105 {
        created.push((v, f.insert_history(NOTE_ID, v).await));
    }
    let removed = cleanup_excess_versions(&f.state, UID, NOTE_ID)
        .await
        .expect("cleanup");
    assert_eq!(removed, 5, "负数按默认 100 裁剪，而不是不限");

    let left = f.versions(NOTE_ID).await;
    let versions: Vec<i64> = left.iter().map(|(v, _)| *v).collect();
    assert_eq!(versions, (6..=105).collect::<Vec<_>>());
    for (v, id) in created.iter().filter(|(v, _)| *v <= 5) {
        assert!(!f.folder(*id).exists(), "version {v} 的目录应已删除");
    }
    assert!(f.folder(created.last().unwrap().1).exists());
}

#[tokio::test]
async fn cleanup_is_scoped_to_one_note() {
    // 另一个 note_id 的版本不受影响（Go 的 ListByNoteID 同样按 note_id 过滤）。
    let f = Fixture::new(2).await;
    let other_note = NOTE_ID + 1;
    let other: Vec<i64> = {
        let mut v = Vec::new();
        for ver in 1..=2 {
            v.push(f.insert_history(other_note, ver).await);
        }
        v
    };
    for ver in 1..=4 {
        f.insert_history(NOTE_ID, ver).await;
    }

    let removed = cleanup_excess_versions(&f.state, UID, NOTE_ID)
        .await
        .expect("cleanup");
    assert_eq!(removed, 2, "只清理目标笔记，保留 2 条");
    assert_eq!(f.versions(NOTE_ID).await.len(), 2);
    assert_eq!(f.versions(other_note).await.len(), 2);
    for id in &other {
        assert!(f.folder(*id).exists(), "别的笔记的历史目录不得被删");
    }
}

#[test]
fn default_limit_is_100() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = Config::test_fixture(tmp.path().to_path_buf());
    assert_eq!(cfg.history_max_versions, 100);
    assert_eq!(
        cfg.history_max_versions,
        fns_rust::config::DEFAULT_HISTORY_MAX_VERSIONS
    );
    assert_eq!(fns_rust::history::max_versions(&cfg), 100);
    // 生产默认值同源：`from_env` 未设置 `FNS_HISTORY_MAX_VERSIONS` 时取 100。
    // （不在本用例里动 env，避免与其他用例并发冲突；env 覆盖见 `env_override_parsed`。）
}

#[test]
fn env_override_parsed() {
    // 单独验证 `FNS_HISTORY_MAX_VERSIONS` 的解析：7 → 7；显式 0 → 0（不限）；
    // 负数原样解析、但 `max_versions` 回退默认 100。
    // 本文件仅此用例读写该环境变量，且它不并发调用 `from_env`。
    std::env::set_var("FNS_HISTORY_MAX_VERSIONS", "7");
    assert_eq!(Config::from_env().history_max_versions, 7);
    std::env::set_var("FNS_HISTORY_MAX_VERSIONS", "0");
    assert_eq!(Config::from_env().history_max_versions, 0);
    std::env::set_var("FNS_HISTORY_MAX_VERSIONS", "-5");
    assert_eq!(Config::from_env().history_max_versions, -5);
    assert_eq!(
        fns_rust::history::max_versions(&Config::from_env()),
        100,
        "负数回退默认 100（与 Go 一致）"
    );
    std::env::set_var("FNS_HISTORY_MAX_VERSIONS", "not-a-number");
    assert_eq!(
        Config::from_env().history_max_versions,
        100,
        "非法值回退默认 100"
    );
    std::env::remove_var("FNS_HISTORY_MAX_VERSIONS");
}
