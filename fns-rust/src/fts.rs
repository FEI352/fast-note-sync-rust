//! 全文检索（GAP P0-12）：索引写入 / 删除 / 查询 / 重建。
//!
//! # 结论一：Go 生产实际用的是 **Bleve**，`note_fts*` 三表是死代码
//!
//! 证据（逐条可查）：
//!
//! 1. `internal/config/app.go:82` `FtsBleveEnabled *bool ... default:"true"` —— 默认开。
//! 2. `internal/app/infra.go:57` 构造 `dao.NewBleveManager(...)`，`infra.go:64`
//!    `dao.WithBleveManager(bleveMgr)` 注入 DAO。
//! 3. `internal/dao/note_repository.go:673-698`：`List` 的
//!    `searchMode == "content" && r.dao.BleveMgr.IsEnabled()` 分支走
//!    `searchFTS`（`note_repository.go:1173`），查的是 Bleve 索引。
//! 4. `internal/dao/note_fts_repository.go:32-63`：`noteFTSRepository.Upsert`
//!    第一件事就是 `r.dao.BleveMgr.GetIndex(uid, note.VaultID)` 然后
//!    `index.Index(doc.ID, doc)` —— **这个"FTS 仓库"其实是 Bleve 的包装层**，
//!    它一个 SQL 也不写 `note_fts*` 三表。
//! 5. `note_fts*` 三表唯一的使用点是 `internal/model/note_fts.go:45`
//!    `CreateNoteFTSTable`，调用点只有 `note_repository.go:57`
//!    （`r.note(uid)` 初始化时顺手 AutoMigrate）。
//!
//! 注意一个易误判的点：这三张是 **user 分库 `db_user_<uid>.sqlite3` 里的表**
//! （`note_repository.go:35` 库键 `user_`），**不是独立的 `.sqlite3` 文件**，
//! 所以 `ls storage/database | grep fts` 无结果既不能证明表存在、也不能证明
//! 不存在——真正的证据是上面第 3/4 条：检索数据全在 Bleve 里。
//!
//! 生产索引位置（实测）：`storage/vault_fts/u_<uid>/v_<vaultID>/`，
//! `index_meta.json` 为 `{"storage":"boltdb","index_type":"scorch"}`，
//! 对应 `bleve_manager.go:284-287` `GetIndexPath`。
//!
//! # 结论二：Rust 自建索引，放**独立目录** `storage/rust_fts/`
//!
//! Bleve 的 scorch/boltdb 格式在 Rust 侧无实现，且索引是**派生数据**
//! （`note_fts_repository.go:214-256` `rebuildVault` 可从 `note` 表 +
//! `content.txt` 全量重建）。所以：
//!
//! - 自建索引存放在**独立的 SQLite 库** `storage/rust_fts/db_user_fts_<uid>.sqlite3`；
//! - **绝不触碰** `storage/vault_fts/`（Go 的索引）与生产用户分库 schema，
//!   因此「Rust 上线后回滚到 Go」不会破坏 Go 的检索能力；
//! - **运维代价（必须写进切流手册）**：切换到 Rust 后，FTS 索引需要**重建一次**
//!   ——首次 `searchMode=content` 检索发现本 vault 索引为空时会自动全量重建
//!   （[`ensure_index`]，对齐 Go `note_repository.go:1180-1192` 的
//!   `docCount == 0 → RebuildVaultIndex`）；也可以预先手动跑
//!   [`rebuild_vault`]。反向（Rust → Go）不需要动作：Go 的 Bleve 索引一直没被动过。
//!
//! 为什么不用 SQLite FTS5：FTS5 的 `unicode61` 把整段汉字当一个 token，
//! `trigram` 又要求查询 >= 3 字符，都无法复刻下面这套 CJK bigram 语义；
//! 自管倒排表可以**逐字复刻** Bleve `cjk` 分析器，这是中文能否搜出来的关键。
//!
//! 表结构向 Go `internal/model/note_fts.go:9-41` 对齐（同名三表 + 同名列），
//! 额外两列是自用所需：`vault_id`（本库每用户一个，需 vault 维度）与
//! `field`（`'path'`/`'content'`，见下文查询语义）。`note_fts.content`
//! 恒为空串——正文只存 `content.txt`，不重复落库。
//!
//! # 结论三：中文分词 —— Bleve `cjk` 分析器，逐字复刻
//!
//! `bleve_manager.go:447-449`：`textFieldMapping.Analyzer = "cjk"`，作用于
//! `path` 与 `content` 两个字段。
//!
//! Bleve v2.6.0 `analysis/lang/cjk/analyzer_cjk.go:24-56` 的 `cjk` 分析器是
//! 四段串联：`unicode` tokenizer → `cjk_width` → `lowercase` → `cjk_bigram`。
//!
//! - `unicode` tokenizer（`analysis/tokenizer/unicode/unicode.go:31-95`）按
//!   UAX#29 切词，并把 segment 类型 `Ideo`/`Kana` 标成 `analysis.Ideographic`；
//! - `cjk_bigram`（`analysis/lang/cjk/cjk_bigram.go:44-155`）默认
//!   `output_unigram=false`：把**连续对齐的 ideographic 片段**按 2 字符滑窗
//!   切成 bigram；片段长度恰好为 1 时（结尾 flush 分支 `cjk_bigram.go:143-153`）
//!   输出该单字；长度 >= 2 时**不输出**结尾单字。
//!
//! 于是（这是中文检索能不能命中的关键）：
//!
//! | 原文 | 索引 token |
//! |---|---|
//! | `全文检索` | `全文` `文检` `检索` |
//! | `中文` | `中文` |
//! | `检` | `检` |
//! | `第1章` | `第` `1` `章`（数字切断汉字片段，两侧各成 1 长度片段→各出 unigram） |
//!
//! UAX#29 会把连续汉字切成单字，再由 `cjk_bigram` 的"对齐检查"
//! （`token.Start - curr.End != 0`）把相邻单字粘成 bigram，所以"按汉字连续
//! 片段直接出 n-1 个 bigram"与 Bleve 逐 token 的结果**完全一致**；
//! 本模块就是按这个等价结论实现的。
//!
//! 查询侧对齐 `note_fts_repository.go:137-150` / `note_repository.go:1215-1230`：
//! `bleve.NewMatchQuery(keyword)` + `Operator = MatchQueryOperatorAnd`，即
//! **关键词也用同一分析器切词，然后要求目标字段命中全部 token**（AND）。
//!
//! 因此 `检索` 能命中 `全文检索`（bigram `检索` 在索引里），而单字 `检`
//! **不能**命中 `全文检索`（该文档的 token 里没有 `检`）——这与 Bleve 的
//! 行为一致，是"分词对齐"而不是 bug。

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::{Row, SqlitePool};

use crate::code::{FnsError, ERR_DB_QUERY};
use crate::state::AppState;

/// 对齐 Go `internal/model/note_fts.go:9` `NoteFTSVersion = 4`。
pub const FTS_VERSION: &str = "4";

/// 一条命中记录（用于在笔记库侧排序/分页）。
#[derive(Debug, Clone)]
pub struct MatchRow {
    pub id: i64,
    pub ctime: i64,
    pub mtime: i64,
    pub path: String,
}

// ---------------------------------------------------------------------------
// 分词（Bleve `cjk` 分析器复刻）
// ---------------------------------------------------------------------------

/// Bleve `cjk_width` 过滤器的全角 ASCII 折叠（`analysis/lang/cjk/cjk_width.go:31-34`）。
///
/// 偏差：同文件 35-48 行的**半角片假名 → 全角**归一化未实现（`kanaNorm` 表）。
/// 片假名笔记检索时字符形态与 Bleve 不同，中文笔记不受影响。
fn width_normalize(c: char) -> char {
    let u = c as u32;
    if (0xFF01..=0xFF5E).contains(&u) {
        char::from_u32(u - 0xFEE0).unwrap_or(c)
    } else {
        c
    }
}

/// 是否归入 `analysis.Ideographic`（Bleve `unicode` tokenizer 的
/// `convertType`，`analysis/tokenizer/unicode/unicode.go:88-97`：`Ideo`/`Kana`）。
fn is_ideographic(c: char) -> bool {
    let u = c as u32;
    matches!(u,
        0x1100..=0x11FF     // Hangul Jamo
        | 0x2E80..=0x2EFF   // CJK Radicals Supplement
        | 0x2F00..=0x2FDF   // Kangxi Radicals
        | 0x3005..=0x3007   // 〇 々 〆
        | 0x3021..=0x3029
        | 0x3038..=0x303B
        | 0x3041..=0x309F   // Hiragana
        | 0x30A1..=0x30FF   // Katakana
        | 0x3131..=0x318E   // Hangul Compatibility Jamo
        | 0x31F0..=0x31FF   // Katakana Phonetic Extensions
        | 0x3400..=0x4DBF   // CJK Ext A
        | 0x4E00..=0x9FFF   // CJK Unified Ideographs
        | 0xA000..=0xA4CF   // Yi
        | 0xAC00..=0xD7A3   // Hangul Syllables
        | 0xF900..=0xFAFF   // CJK Compatibility Ideographs
        | 0xFF66..=0xFF9F   // Halfwidth Katakana
        | 0x20000..=0x2FA1F // CJK Ext B..F / Compatibility Supplement
    )
}

fn flush_cjk(run: &mut Vec<char>, out: &mut Vec<String>) {
    match run.len() {
        0 => {}
        // `cjk_bigram.go:143-153` 结尾 flush：长度为 1 的片段输出单字。
        1 => out.push(run[0].to_string()),
        // 长度 >= 2 且 `output_unigram=false`：只出 n-1 个 bigram，无尾字。
        n => {
            for i in 0..n - 1 {
                let mut s = String::with_capacity(8);
                s.push(run[i]);
                s.push(run[i + 1]);
                out.push(s);
            }
        }
    }
    run.clear();
}

fn flush_word(word: &mut String, out: &mut Vec<String>) {
    if !word.is_empty() {
        // `lowercase` 过滤器（Bleve `analysis/token/lowercase`）。
        out.push(word.to_lowercase());
        word.clear();
    }
}

/// 按 Bleve `cjk` 分析器切词。返回**保留重复**的 token 序列（索引用）。
pub fn tokenize(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cjk: Vec<char> = Vec::new();
    let mut word = String::new();

    for raw in text.chars() {
        let c = width_normalize(raw);
        if is_ideographic(c) {
            flush_word(&mut word, &mut out);
            cjk.push(c);
        } else if c.is_alphanumeric() || c == '_' {
            flush_cjk(&mut cjk, &mut out);
            word.push(c);
        } else {
            // 空白 / 标点 / 其它符号：既是汉字片段边界也是词边界。
            flush_cjk(&mut cjk, &mut out);
            flush_word(&mut word, &mut out);
        }
    }
    flush_cjk(&mut cjk, &mut out);
    flush_word(&mut word, &mut out);
    out
}

/// 查询侧 token（去重后按首次出现顺序）。去重不影响 AND 语义，但避免
/// `COUNT(DISTINCT token) = N` 里 N 被重复计数。
pub fn query_tokens(keyword: &str) -> Vec<String> {
    dedup(tokenize(keyword))
}

fn dedup(tokens: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::with_capacity(tokens.len());
    let mut out = Vec::with_capacity(tokens.len());
    for t in tokens {
        if seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 索引写入（独立分库 `rust_fts/db_user_fts_<uid>.sqlite3`）
// ---------------------------------------------------------------------------

async fn insert_tokens(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    note_id: i64,
    vault_id: i64,
    field: &str,
    tokens: &[String],
) -> Result<(), sqlx::Error> {
    const CHUNK: usize = 200;
    for chunk in tokens.chunks(CHUNK) {
        let mut qb = sqlx::QueryBuilder::new(
            "INSERT INTO note_fts_token (note_id, vault_id, token, `field`) ",
        );
        qb.push_values(chunk, |mut b, t| {
            b.push_bind(note_id)
                .push_bind(vault_id)
                .push_bind(t.clone())
                .push_bind(field);
        });
        qb.build().execute(&mut **tx).await?;
    }
    Ok(())
}

/// 写入/更新一篇笔记的索引（`path` 与 `content` 两个字段）。
///
/// 对齐 Go 写路径 `note_repository.go:385`（Create）与 `:454`（Update）里的
/// `r.upsertFTS(m, content, uid)`，doc 字段见 `note_repository.go:1147-1160`
/// （`Path`/`Content` 都进索引）。
///
/// 与 Go 的差异：Go 是**异步攒批**（`bleve_manager.go:120-141` `EnqueueUpsert`
/// + `:200-280` 后台 worker，200ms/200 条刷一次），本实现是**同步落库**。
/// 理由：索引就在同一个进程里的 SQLite 文件，同步写才能保证"写完立刻能搜到"，
/// 且不需要维护后台 worker 与优雅关闭的排空逻辑。
pub async fn index_note(
    state: &Arc<AppState>,
    uid: i64,
    note_id: i64,
    vault_id: i64,
    path: &str,
    content: &str,
) {
    if state.cfg().readonly {
        // 影子/只读模式：绝不写任何库（含自建索引库）。
        return;
    }
    let pool = match state.db.fts(uid).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(target: "fns_rust::fts", uid, "open fts db failed: {e}");
            return;
        }
    };
    if let Err(e) = index_note_in(&pool, note_id, vault_id, path, content).await {
        // 索引是派生数据，失败只记日志，不能影响笔记写入本身
        //（Go 侧 `upsertFTS` 同样是 fire-and-forget，错误不向上抛）。
        tracing::warn!(
            target: "fns_rust::fts",
            uid, note_id, "index_note failed: {e}"
        );
    }
}

async fn index_note_in(
    pool: &SqlitePool,
    note_id: i64,
    vault_id: i64,
    path: &str,
    content: &str,
) -> Result<(), sqlx::Error> {
    let path_tokens = dedup(tokenize(path));
    let content_tokens = dedup(tokenize(content));

    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM note_fts_token WHERE note_id = ?")
        .bind(note_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO note_fts (note_id, vault_id, path, content) VALUES (?, ?, ?, '')
         ON CONFLICT(note_id) DO UPDATE SET vault_id = excluded.vault_id, path = excluded.path",
    )
    .bind(note_id)
    .bind(vault_id)
    .bind(path)
    .execute(&mut *tx)
    .await?;
    insert_tokens(&mut tx, note_id, vault_id, "path", &path_tokens).await?;
    insert_tokens(&mut tx, note_id, vault_id, "content", &content_tokens).await?;
    sqlx::query(
        "INSERT INTO note_fts_meta (key, value) VALUES ('version', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(FTS_VERSION)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// 写路径入口：**异步**重建某篇笔记的索引（fire-and-forget）。
///
/// 对齐 Go 写路径的两处异步语义：`note_repository.go:1147` `upsertFTS` 只
/// `EnqueueUpsert` 不等待（`bleve_manager.go:120-141`），后台 worker 攒批写。
/// Rust 侧索引就是本地 SQLite，但**仍然异步**，原因有二：
/// 1. 写路径不能被索引维护拖慢（历史快照的延迟定时器、WS ack 时延都受它影响）；
/// 2. 与 Go 的时序对齐（Go 写完笔记立刻回 ack，索引随后落地）。
///
/// 并发安全：任务体**不用**调用方传来的 path/content，而是按 `note_id`
/// 重新读库里的 `path` 和磁盘上的 `content.txt`。这样即使同一篇笔记的两次
/// 写入的索引任务乱序执行，两边读到的都是"最新一次写入"的状态，后落地的
/// 那个任务覆盖前一个也是同样的数据，不会把旧内容写回索引。
pub fn spawn_reindex(state: &Arc<AppState>, uid: i64, note_id: i64, vault_id: i64) {
    if state.cfg().readonly {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let Ok(pool) = state.db.user(uid).await else { return };
        let Ok(row) = sqlx::query("SELECT path FROM note WHERE id = ? LIMIT 1")
            .bind(note_id)
            .fetch_optional(&pool)
            .await
        else {
            return;
        };
        let Some(row) = row else { return };
        let path: String = row.try_get("path").unwrap_or_default();
        let content = tokio::fs::read_to_string(state.cfg().note_content_path(uid, note_id))
            .await
            .unwrap_or_default();
        index_note(&state, uid, note_id, vault_id, &path, &content).await;
    });
}

/// 写路径入口：**异步**从索引里摘掉一篇笔记（对齐 Go `deleteFTS` 的
/// `EnqueueDelete`，同样是 fire-and-forget）。
pub fn spawn_delete(state: &Arc<AppState>, uid: i64, note_id: i64) {
    if state.cfg().readonly {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        delete_note(&state, uid, note_id).await;
    });
}

/// 从索引里删除一篇笔记。对齐 Go `note_repository.go:1167-1171` `deleteFTS`
/// 的调用点 `:574`（`Delete`）与 `:603`（`DeletePhysicalByTime`）。
pub async fn delete_note(state: &Arc<AppState>, uid: i64, note_id: i64) {
    if state.cfg().readonly {
        return;
    }
    let pool = match state.db.fts(uid).await {
        Ok(p) => p,
        Err(_) => return,
    };
    let mut tx = match pool.begin().await {
        Ok(t) => t,
        Err(_) => return,
    };
    let r = async {
        sqlx::query("DELETE FROM note_fts_token WHERE note_id = ?")
            .bind(note_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM note_fts WHERE note_id = ?")
            .bind(note_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
    .await;
    if let Err(e) = r {
        tracing::warn!(target: "fns_rust::fts", uid, note_id, "delete_note failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// 重建
// ---------------------------------------------------------------------------

/// 重建整个 vault 的索引。对齐 Go `note_repository.go:1336` `RebuildVaultIndex`
/// / `note_fts_repository.go:214-256` `rebuildVault`：遍历 `note` 表，
/// 正文从 `content.txt` 读。
///
/// 这是**同步**版本，只给「显式重建」入口（`POST /api/vault/rebuild-index`）和
/// 后台任务用。**请求路径不要直接调它**：生产实测 9,256 篇 / 423MB / 19 分钟，
/// 放进请求里就是「卡死」。检索侧的入口是 [`ensure_index`]（非阻塞触发）。
pub async fn rebuild_vault(state: &Arc<AppState>, uid: i64, vault_id: i64) -> Result<(), FnsError> {
    rebuild_vault_inner(state, uid, vault_id, None)
        .await
        .map(|_| ())
}

/// 某 vault 的笔记总数（`note` 表行数，不分 action——对齐 Go `rebuildVault` 的
/// `Find(&notes)`）。用于判断「有没有东西可索引」与进度分母。
async fn count_notes(state: &Arc<AppState>, uid: i64, vault_id: i64) -> i64 {
    match state.db.user(uid).await {
        Ok(p) => sqlx::query("SELECT COUNT(*) AS c FROM note WHERE vault_id = ?")
            .bind(vault_id)
            .fetch_one(&p)
            .await
            .map(|r| r.get("c"))
            .unwrap_or(0),
        Err(_) => 0,
    }
}

/// 重建实现。`expected` 是已知的篇数（省一次 COUNT，同时让进度日志的分母
/// 在开始阶段就准确）；`None` 时遍历到的行数即总数。
///
/// 进度日志：**每 500 篇或每 10 秒**一条（两者取先到者），带已处理篇数 /
/// 总篇数 / 已耗时——生产单次 19 分钟，没有进度日志等于黑盒。
async fn rebuild_vault_inner(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    expected: Option<i64>,
) -> Result<usize, FnsError> {
    if state.cfg().readonly {
        return Ok(0);
    }
    let note_pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let rows = sqlx::query("SELECT id, path FROM note WHERE vault_id = ?")
        .bind(vault_id)
        .fetch_all(&note_pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let total = expected.unwrap_or(rows.len() as i64);
    let started = Instant::now();
    let mut last_report = Instant::now();
    let mut done: usize = 0;
    for row in rows {
        let id: i64 = row.get("id");
        let path: String = row.get("path");
        let content = tokio::fs::read_to_string(state.cfg().note_content_path(uid, id))
            .await
            .unwrap_or_default();
        index_note(state, uid, id, vault_id, &path, &content).await;
        done += 1;
        if done % 500 == 0 || last_report.elapsed() >= Duration::from_secs(10) {
            last_report = Instant::now();
            tracing::info!(
                target: "fns_rust::fts",
                uid, vault_id, done, total,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "fts 索引重建进度"
            );
        }
    }
    Ok(done)
}

/// **后台**启动某个 vault 的全量索引重建，立即返回。
///
/// 返回 `true` = 本次真的启动了一个任务；`false` = 只读模式，或该 vault
/// 已有重建在跑（防重入），或没有需要索引的笔记。
///
/// 防重入的占位（[`AppState::begin_fts_rebuild`]）在**起任务之前**完成，
/// 且无论是「启动扫描」「首次检索」还是并发检索撞在一起，都只有一个调用方
/// 能拿到 `true`。任务结束（成功/失败）时一定释放占位。
pub async fn spawn_vault_rebuild(state: &Arc<AppState>, uid: i64, vault_id: i64) -> bool {
    if state.cfg().readonly {
        // 只读/影子模式：绝不写索引库，也绝不起重建任务。
        return false;
    }
    if !state.begin_fts_rebuild(uid, vault_id).await {
        tracing::debug!(
            target: "fns_rust::fts",
            uid, vault_id,
            "该 vault 已有后台重建在进行，忽略重复触发"
        );
        return false;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let started = Instant::now();
        let notes = count_notes(&state, uid, vault_id).await;
        if notes == 0 {
            state.end_fts_rebuild(uid, vault_id).await;
            tracing::debug!(
                target: "fns_rust::fts",
                uid, vault_id,
                "fts 后台重建跳过：该 vault 没有笔记"
            );
            return;
        }
        tracing::info!(
            target: "fns_rust::fts",
            uid, vault_id, notes,
            "fts 后台索引重建开始（不占用请求路径）"
        );
        let result = rebuild_vault_inner(&state, uid, vault_id, Some(notes)).await;
        state.end_fts_rebuild(uid, vault_id).await;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        match result {
            Ok(done) => {
                // 索引库大小:主 db 文件 + WAL（WAL 可能比主文件还大）。
                let index_bytes = index_size_bytes(&*state.cfg().fts_db_path(uid));
                tracing::info!(
                    target: "fns_rust::fts",
                    uid, vault_id, notes = done, index_bytes, elapsed_ms,
                    "fts 后台索引重建完成"
                );
            }
            Err(e) => tracing::warn!(
                target: "fns_rust::fts",
                uid, vault_id, elapsed_ms, error = ?e,
                "fts 后台索引重建失败"
            ),
        }
    });
    true
}

/// 索引库磁盘占用（主文件 + `-wal`）。索引是派生数据，读不到就报 0。
fn index_size_bytes(path: &std::path::Path) -> u64 {
    let main = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut wal = path.as_os_str().to_os_string();
    wal.push("-wal");
    main + std::fs::metadata(wal).map(|m| m.len()).unwrap_or(0)
}

/// **服务启动后的后台索引检查**：对每个 `user × vault` 检查索引行数，
/// 为 0 且该 vault 有笔记时触发一次后台重建。
///
/// 关键约束：本函数**立即返回**——枚举用户、开库、COUNT、重建全在
/// `tokio::spawn` 出来的任务里。`main.rs` 在 TCP 监听已就绪之后调用它，
/// 所以 HTTP 服务不会等索引（生产首建要 19 分钟，绝不能挡在启动路径上）。
///
/// 用户集合取主库 `user.is_deleted = 0`；vault 集合取用户分库 `note` 里出现过的
/// 全部 `vault_id`（只认「有笔记的 vault」——没有笔记就没有可索引的东西）。
pub fn spawn_startup_index_check(state: Arc<AppState>) {
    if state.cfg().readonly {
        tracing::info!(
            target: "fns_rust::fts",
            "FNS_READONLY=true：跳过 FTS 索引启动检查，不触发任何重建"
        );
        return;
    }
    tokio::spawn(async move {
        let started = Instant::now();
        let uids: Vec<i64> = match sqlx::query_scalar::<_, i64>(
            "SELECT uid FROM user WHERE is_deleted = 0 ORDER BY uid",
        )
        .fetch_all(&state.db.main)
        .await
        {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    target: "fns_rust::fts",
                    error = %e,
                    "fts 启动检查：枚举用户失败，跳过（不影响服务可用性）"
                );
                return;
            }
        };

        let mut vaults_checked = 0usize;
        let mut triggered = 0usize;
        for uid in &uids {
            let uid = *uid;
            let user_pool = match state.db.user(uid).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(
                        target: "fns_rust::fts",
                        uid, error = %e,
                        "fts 启动检查：打开用户分库失败，跳过该用户"
                    );
                    continue;
                }
            };
            let vault_ids: Vec<i64> = sqlx::query_scalar::<_, i64>(
                "SELECT DISTINCT vault_id FROM note ORDER BY vault_id",
            )
            .fetch_all(&user_pool)
            .await
            .unwrap_or_default();

            let fts_pool = match state.db.fts(uid).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(
                        target: "fns_rust::fts",
                        uid, error = %e,
                        "fts 启动检查：打开索引库失败，跳过该用户"
                    );
                    continue;
                }
            };
            for vault_id in vault_ids {
                vaults_checked += 1;
                let indexed: i64 =
                    sqlx::query("SELECT COUNT(*) AS c FROM note_fts WHERE vault_id = ?")
                        .bind(vault_id)
                        .fetch_one(&fts_pool)
                        .await
                        .map(|r| r.get("c"))
                        .unwrap_or(0);
                if indexed > 0 {
                    continue;
                }
                if spawn_vault_rebuild(&state, uid, vault_id).await {
                    triggered += 1;
                }
            }
        }
        tracing::info!(
            target: "fns_rust::fts",
            users = uids.len(), vaults_checked, rebuilds_triggered = triggered,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "fts 启动索引检查完成"
        );
    });
}

/// 索引为空时的**非阻塞**兜底：触发一次后台全量重建并立即返回。
///
/// # 为什么不再在请求里同步重建（有意的取舍）
/// 生产实测：9,256 篇 / 423MB 索引 / **19 分钟**。放在这里意味着「索引丢失或
/// 首次部署后的第一个 `searchMode=content` 请求挂 19 分钟」，客户端看到的是卡死。
/// 因此现在的语义是：
/// 1. 发现本 vault 索引为空 → **立即返回**（本次检索结果为空，因为索引确实是空的）；
/// 2. 后台起一次全量重建（[`spawn_vault_rebuild`]，防重入）；
/// 3. 重建完成后，之后的检索自然命中——不需要重启、不需要重试逻辑。
///
/// **首次调用者会拿到空结果**，这是有意的取舍（宁可真结果晚 19 分钟拿到，
/// 不要请求挂 19 分钟），日志里会明确说明。
///
/// 对齐 Go 的触发时机（`note_repository.go:1180-1192` `docCount == 0 →
/// RebuildVaultIndex`），但**不再跟随 Go 的同步执行**：Go 那边 Bleve 开索引是
/// 增量/异步的，不存在 19 分钟的全量重建，所以 Go 的做法在这边不能照搬。
async fn ensure_index(state: &Arc<AppState>, uid: i64, vault_id: i64, fts_pool: &SqlitePool) {
    if state.cfg().readonly {
        // 只读/影子模式：绝不触发重建（也不写任何库）。
        return;
    }
    let indexed: i64 = sqlx::query("SELECT COUNT(*) AS c FROM note_fts WHERE vault_id = ?")
        .bind(vault_id)
        .fetch_one(fts_pool)
        .await
        .map(|r| r.get("c"))
        .unwrap_or(0);
    if indexed > 0 {
        return;
    }
    let total = count_notes(state, uid, vault_id).await;
    if total == 0 {
        return;
    }
    // 注意：这里 `started=false` 也是正常路径——并发请求 / 启动扫描已经先占位了。
    let started = spawn_vault_rebuild(state, uid, vault_id).await;
    tracing::info!(
        target: "fns_rust::fts",
        uid, vault_id, notes = total, started,
        "fts 索引为空：本次检索立即返回当前（空）结果（有意取舍，不等 19 分钟的全量重建）；\
         后台重建{}（防重入）",
        if started { "已触发" } else { "早已在跑，未重复启动" }
    );
}

// ---------------------------------------------------------------------------
// 查询
// ---------------------------------------------------------------------------

/// 命中集合的 CTE。
///
/// 语义逐条对齐 Bleve 的
/// `Conjunction(Disjunction(MatchQuery(path), MatchQuery(content)), actionQuery)`：
/// 对某个字段而言，**该字段必须命中全部查询 token**；path 与 content 之间是 OR。
/// `m` 按 (note_id, field) 聚合命中数，`c = N` 即"该字段命中全部 token"，
/// 再按 note_id 分组取并集（任一字段满足即可）。
fn hits_cte(token_count: usize) -> String {
    let marks = vec!["?"; token_count].join(",");
    format!(
        "WITH m AS (
            SELECT note_id, `field`, COUNT(DISTINCT token) AS c
            FROM note_fts_token
            WHERE token IN ({marks})
            GROUP BY note_id, `field`
        ),
        h AS (SELECT note_id FROM m WHERE c = ? GROUP BY note_id)"
    )
}

/// 可见性条件，与 `routes/notes.rs` 的 `visible` 逐字一致
/// （Go `note_repository.go:1194-1212` 的 actionQuery 同一语义）。
fn visibility(is_recycle: bool) -> &'static str {
    if is_recycle {
        "action = 'delete' AND rename = 0"
    } else {
        "action != 'delete'"
    }
}

/// 第一步：在索引库拿到候选 note_id。
async fn candidate_ids(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    keyword: &str,
    fts_pool: &SqlitePool,
) -> Result<Vec<i64>, FnsError> {
    let tokens = query_tokens(keyword);
    if tokens.is_empty() {
        // Bleve 的 MatchQuery 在分析结果为空时等价于 MatchNoneQuery。
        return Ok(Vec::new());
    }
    ensure_index(state, uid, vault_id, fts_pool).await;

    let sql = format!("{} SELECT note_id FROM h", hits_cte(tokens.len()));
    let mut q = sqlx::query(&sql);
    for t in &tokens {
        q = q.bind(t.clone());
    }
    let rows = q
        .bind(tokens.len() as i64)
        .fetch_all(fts_pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(rows.iter().map(|r| r.get::<i64, _>("note_id")).collect())
}

/// 第二步：回笔记库套可见性条件，取回排序/分页需要的字段。
///
/// 两个库不能 JOIN（索引在 `rust_fts/`，笔记在 `database/`），所以分两趟。
/// 候选 id 分块绑定，避免 SQLite 变量数上限（默认 32766）。
async fn collect_matches(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    keyword: &str,
    is_recycle: bool,
) -> Result<Vec<MatchRow>, FnsError> {
    let fts_pool = state
        .db
        .fts(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let ids = candidate_ids(state, uid, vault_id, keyword, &fts_pool).await?;
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let note_pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    const CHUNK: usize = 800;
    let mut out: Vec<MatchRow> = Vec::new();
    for chunk in ids.chunks(CHUNK) {
        let marks = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT id, ctime, mtime, path FROM note
             WHERE vault_id = ? AND {} AND id IN ({marks})",
            visibility(is_recycle)
        );
        let mut q = sqlx::query(&sql).bind(vault_id);
        for id in chunk {
            q = q.bind(*id);
        }
        let rows = q
            .fetch_all(&note_pool)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        for r in rows {
            out.push(MatchRow {
                id: r.get("id"),
                ctime: r.get("ctime"),
                mtime: r.get("mtime"),
                path: r.try_get("path").unwrap_or_default(),
            });
        }
    }
    Ok(out)
}

/// 排序，对齐 Go `note_repository.go:1177-1210`：
/// `sortBy` 走 `getSortField`（`ctime`/`path`/默认 `mtime`），方向只认
/// `asc`，其余一律 `desc`；`path` 在 Bleve 侧映射到 `path_raw`（keyword
/// 分析器、不分词），这里用 `String` 的字节序比较，与 SQLite BINARY
/// 排序及 Bleve keyword 项的字典序一致。
fn sort_matches(rows: &mut [MatchRow], sort_by: &str, sort_order: &str) {
    let desc = sort_order.trim() != "asc";
    match sort_by.trim() {
        "ctime" => rows.sort_by(|a, b| {
            if desc {
                b.ctime.cmp(&a.ctime)
            } else {
                a.ctime.cmp(&b.ctime)
            }
        }),
        "path" => rows.sort_by(|a, b| {
            if desc {
                b.path.cmp(&a.path)
            } else {
                a.path.cmp(&b.path)
            }
        }),
        _ => rows.sort_by(|a, b| {
            if desc {
                b.mtime.cmp(&a.mtime)
            } else {
                a.mtime.cmp(&b.mtime)
            }
        }),
    }
}

/// 全文检索：返回命中笔记 id（已按 `sort_by`/`sort_order` 排序并分页）。
///
/// 对齐 Go `note_repository.go:1173-1276` `searchFTS`。
#[allow(clippy::too_many_arguments)]
pub async fn search_ids(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    keyword: &str,
    is_recycle: bool,
    sort_by: &str,
    sort_order: &str,
    limit: i64,
    offset: i64,
) -> Result<Vec<i64>, FnsError> {
    let mut rows = collect_matches(state, uid, vault_id, keyword, is_recycle).await?;
    sort_matches(&mut rows, sort_by, sort_order);
    let skip = offset.max(0) as usize;
    let take = if limit <= 0 { 0 } else { limit as usize };
    Ok(rows
        .into_iter()
        .skip(skip)
        .take(take)
        .map(|r| r.id)
        .collect())
}

/// 命中总数（不分页）。对齐 Go `note_repository.go:1280-1330` `searchFTSCount`
/// 与 `ListCount` 的 content 分支（`note_repository.go:802`）。
pub async fn search_count(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    keyword: &str,
    is_recycle: bool,
) -> Result<i64, FnsError> {
    Ok(collect_matches(state, uid, vault_id, keyword, is_recycle)
        .await?
        .len() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_run_becomes_bigrams() {
        assert_eq!(tokenize("全文检索"), vec!["全文", "文检", "检索"]);
    }

    #[test]
    fn two_chars_one_bigram() {
        assert_eq!(tokenize("中文"), vec!["中文"]);
    }

    #[test]
    fn single_char_kept_as_unigram() {
        assert_eq!(tokenize("检"), vec!["检"]);
        // 与 Bleve 一致：>=2 字的片段不输出尾字 unigram。
        assert!(!tokenize("全文检").contains(&"检".to_string()));
        assert_eq!(tokenize("全文检"), vec!["全文", "文检"]);
    }

    #[test]
    fn digit_splits_han_run() {
        assert_eq!(tokenize("第1章"), vec!["第", "1", "章"]);
    }

    #[test]
    fn latin_is_lowercased_and_grouped() {
        assert_eq!(tokenize("Hello World"), vec!["hello", "world"]);
        assert_eq!(tokenize("abc123"), vec!["abc123"]);
        assert_eq!(tokenize("a_b"), vec!["a_b"]);
    }

    #[test]
    fn mixed_scripts_are_separated() {
        assert_eq!(tokenize("abc中文"), vec!["abc", "中文"]);
        assert_eq!(tokenize("中文abc"), vec!["中文", "abc"]);
    }

    #[test]
    fn punctuation_is_a_boundary() {
        assert_eq!(tokenize("全文，检索"), vec!["全文", "检索"]);
        assert_eq!(tokenize("a-b"), vec!["a", "b"]);
    }

    #[test]
    fn fullwidth_ascii_is_folded() {
        assert_eq!(tokenize("ＡＢＣ"), vec!["abc"]);
    }

    #[test]
    fn query_tokens_dedup() {
        // "中文中文" 的汉字片段是 中/文/中/文 → bigram 中文、文中、中文，
        // 去重后保留首次出现的两条（Bleve 的 MatchQuery 同样对重复项无感）。
        assert_eq!(tokenize("中文中文"), vec!["中文", "文中", "中文"]);
        assert_eq!(query_tokens("中文中文"), vec!["中文", "文中"]);
    }

    #[test]
    fn sort_matches_follows_whitelist() {
        let mut rows = vec![
            MatchRow { id: 1, ctime: 10, mtime: 30, path: "b.md".into() },
            MatchRow { id: 2, ctime: 30, mtime: 10, path: "a.md".into() },
        ];
        sort_matches(&mut rows, "mtime", "desc");
        assert_eq!(rows[0].id, 1);
        sort_matches(&mut rows, "mtime", "asc");
        assert_eq!(rows[0].id, 2);
        sort_matches(&mut rows, "ctime", "asc");
        assert_eq!(rows[0].id, 1);
        sort_matches(&mut rows, "path", "asc");
        assert_eq!(rows[0].id, 2);
        sort_matches(&mut rows, "bogus", "bogus");
        assert_eq!(rows[0].id, 1);
    }

    #[test]
    fn visibility_whitelist() {
        assert_eq!(visibility(false), "action != 'delete'");
        assert_eq!(visibility(true), "action = 'delete' AND rename = 0");
    }
}
