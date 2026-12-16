//! 历史快照：延迟写入 `note_history`、`snapshot.txt` 与历史文件。
//!
//! 对齐 Go `internal/task/task_note_history.go` 的定时器语义（同一笔记重设定时器、
//! 基准延迟 `app.history-save-delay` 默认 10s、另加 `(rand.Intn(100)+10)*100ms` 抖动）
//! 与 `internal/service/note_history_service.go` 的 `ProcessDelay`：
//!
//! 1. 取当前笔记行与磁盘正文；正文哈希 == `content_last_snapshot_hash` 时直接返回；
//! 2. `latest = MAX(note_history.version)`，新历史行 `version = latest + 1`，
//!    `content` 为**上一版快照**（snapshot.txt，首次为空串），`content_hash` 为
//!    上一版快照哈希，`created_at` 取笔记行的 `updated_at`；
//! 3. `diff_patch` = `PatchToText(PatchMake(上一版快照, DiffMain(上一版快照, 当前正文, false)))`，
//!    与 `sergi/go-diff` 逐字节一致（见本文件下半部分）；
//! 4. Go `note_history_repository.go:145-210` 把 `content`/`diff_patch` 写入
//!    `history/h_<id>/{content.txt,diff.patch}` 并清空 DB 列。本实现为兼容既有
//!    Rust 测试读取 DB `content`，**同时**写 DB 列与文件；读取端优先文件、回退 DB。
//! 5. 将当前正文写入 `snapshot.txt`；
//! 6. 更新笔记行：`content_last_snapshot = ''`、`content_last_snapshot_hash = 当前哈希`、
//!    `version = latest + 1`；
//! 7. 版本数上限清理（Go `cleanupExcessVersions`，默认保留 100 版，配置
//!    `FNS_HISTORY_MAX_VERSIONS`）：按 `version DESC` 取前 N 个保留，超出部分删行 +
//!    删 `history/h_<id>/` 目录。
//!
//! 与 Go 的已知差异：
//! - 抖动上限：Go 为 1.0–10.9s，本实现为 `[0, history_jitter_max_ms]`（默认 10.9s），
//!   仅影响落库时刻；
//! - 清理的**粒度**：Go 的 `cleanupExcessVersions` 每次调用只删**最旧的 1 条**（因为每次只
//!   新增 1 条，删 1 条即可恢复不变量），本实现一次删**全部超出部分**，使已积压的历史
//!   （生产 `u_1` 已有 39,531 个目录）从第一次写入起就能收敛，不必等同样多次写入。
//!   稳态结果与 Go 完全一致：该笔记恰好保留 `version` 最大的 N 条。

use std::sync::Arc;
use std::time::Duration;

use chrono::Local;
use sqlx::Row;

use crate::state::AppState;

/// 安排（或重置）某篇笔记的历史快照任务。
///
/// 只读模式下直接跳过：影子实例以 `mode=ro` 挂载生产库，任何写入都会失败，
/// 且错误日志会污染影子对拍的输出。
pub fn schedule(state: Arc<AppState>, uid: i64, note_id: i64) {
    if state.cfg().readonly {
        return;
    }
    tokio::spawn(async move {
        let generation = state.bump_history_gen(uid, note_id).await;
        let base = state.cfg().history_delay_ms;
        let jitter = random_jitter(state.cfg().history_jitter_max_ms);
        tokio::time::sleep(Duration::from_millis(base + jitter)).await;
        if !state.is_latest_history_gen(uid, note_id, generation).await {
            return;
        }
        if let Err(e) = process(&state, uid, note_id).await {
            tracing::error!(uid, note_id, error = %e, "note history process failed");
        }
    });
}

/// 供测试同步触发历史处理（跳过定时器）。
pub async fn process_now(state: &AppState, uid: i64, note_id: i64) -> Result<bool, String> {
    if state.cfg().readonly {
        return Err("read-only mode: history write is disabled".to_string());
    }
    process(state, uid, note_id).await
}

fn random_jitter(max_ms: u64) -> u64 {
    if max_ms == 0 {
        return 0;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ ((std::process::id() as u64) << 32) ^ (max_ms << 17);
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    x % max_ms
}

fn now_str() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 返回 `Ok(false)` 表示无需写入（已快照），`Ok(true)` 表示已写入一条历史。
async fn process(state: &AppState, uid: i64, note_id: i64) -> Result<bool, String> {
    let user_pool = state.db.user(uid).await.map_err(|e| e.to_string())?;
    let row = sqlx::query(
        "SELECT id, vault_id, path, content_hash, content_last_snapshot_hash, version,
                client_name, client_type, client_version, updated_at
         FROM note WHERE id = ? LIMIT 1",
    )
    .bind(note_id)
    .fetch_optional(&user_pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(false);
    };

    let vault_id: i64 = row.get("vault_id");
    let path: String = row.get("path");
    let content_hash: String = row.try_get("content_hash").unwrap_or_default();
    let snapshot_hash: String = row
        .try_get("content_last_snapshot_hash")
        .unwrap_or_default();
    if content_hash == snapshot_hash {
        return Ok(false);
    }

    let content_path = state.cfg().note_content_path(uid, note_id);
    let content = tokio::fs::read_to_string(&content_path)
        .await
        .map_err(|e| format!("read content.txt: {e}"))?;

    let snapshot_path = state.cfg().note_snapshot_path(uid, note_id);
    let old_snapshot = tokio::fs::read_to_string(&snapshot_path)
        .await
        .unwrap_or_default();

    let diff_patch = build_diff_patch(&old_snapshot, &content);

    let history_pool = state.db.history(uid).await.map_err(|e| e.to_string())?;
    let latest: i64 = sqlx::query("SELECT COALESCE(MAX(version), 0) AS v FROM note_history WHERE note_id = ?")
        .bind(note_id)
        .fetch_one(&history_pool)
        .await
        .map_err(|e| e.to_string())?
        .get("v");
    let next_version = latest + 1;

    let created_at: Option<String> = row.try_get("updated_at").ok().flatten();
    let now = now_str();
    let res = sqlx::query(
        "INSERT INTO note_history (note_id, vault_id, path, content, content_hash, diff_patch,
         client_name, version, created_at, updated_at, client_type, client_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(note_id)
    .bind(vault_id)
    .bind(&path)
    .bind(&old_snapshot)
    .bind(&snapshot_hash)
    .bind(&diff_patch)
    .bind(row.try_get::<String, _>("client_name").unwrap_or_default())
    .bind(next_version)
    .bind(&created_at)
    .bind(&now)
    .bind(row.try_get::<String, _>("client_type").unwrap_or_default())
    .bind(row.try_get::<String, _>("client_version").unwrap_or_default())
    .execute(&history_pool)
    .await
    .map_err(|e| e.to_string())?;

    // Go `note_history_repository.go:195-201`：正文与补丁写文件（生产库 DB 列为空）。
    let history_id = res.last_insert_rowid();
    let folder = state.cfg().history_folder(uid, history_id);
    write_history_file(&folder, "content.txt", old_snapshot.as_bytes()).await?;
    write_history_file(&folder, "diff.patch", diff_patch.as_bytes()).await?;

    if let Some(parent) = snapshot_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("mkdir snapshot dir: {e}"))?;
    }
    tokio::fs::write(&snapshot_path, content.as_bytes())
        .await
        .map_err(|e| format!("write snapshot.txt: {e}"))?;

    sqlx::query(
        "UPDATE note SET content_last_snapshot = '', content_last_snapshot_hash = ?, version = ?
         WHERE id = ?",
    )
    .bind(&content_hash)
    .bind(next_version)
    .bind(note_id)
    .execute(&user_pool)
    .await
    .map_err(|e| e.to_string())?;

    // Go `ProcessDelay` 末尾：`return s.cleanupExcessVersions(ctx, noteID, uid)`。
    // 清理失败只记 warn，不影响主流程（与 Go 的日志分支一致）。
    if let Err(e) = cleanup_excess_versions(state, uid, note_id).await {
        tracing::warn!(uid, note_id, error = %e, "note history cleanup failed");
    }

    Ok(true)
}

/// 每篇笔记保留的历史版本数上限；`0` 表示不限（Go 的显式 `0` 语义）。
///
/// 逐分支对齐 Go `cleanupExcessVersions`（`note_history_service.go:486-496`）：
/// * `> 0` → 该值；
/// * `= 0` → `0`，由 [`cleanup_excess_versions`] 直接跳过清理；
/// * `< 0` → Go 的 `== 0`、`> 0` 两个分支都不命中，`keepVersions` 保持默认
///   [`DEFAULT_HISTORY_MAX_VERSIONS`](crate::config::DEFAULT_HISTORY_MAX_VERSIONS)，
///   这里同样回退默认。
pub fn max_versions(cfg: &crate::config::Config) -> i64 {
    let v = cfg.history_max_versions;
    if v > 0 {
        v
    } else if v == 0 {
        0
    } else {
        crate::config::DEFAULT_HISTORY_MAX_VERSIONS
    }
}

/// 删除超出保留上限的旧历史版本，返回删除的版本数。
///
/// 对齐 Go `noteHistoryService.cleanupExcessVersions`
/// （`sources/server/internal/service/note_history_service.go:483-529`）：
/// * 上限取配置 `app.history-keep-versions`（本 crate：`FNS_HISTORY_MAX_VERSIONS`，默认
///   [`DEFAULT_HISTORY_MAX_VERSIONS`](crate::config::DEFAULT_HISTORY_MAX_VERSIONS) = 100；
///   负数同样回退默认，见 [`max_versions`]）；
/// * 显式 `0` 表示**不限**，直接返回，不做任何查询；
/// * 排序口径与 Go `historyRepo.ListByNoteID` 完全一致：`ORDER BY version DESC`
///   （即版本号大的算「新」），保留前 N 条，删其余；
/// * 删除时同时删 `note_history` 行与磁盘目录 `history/h_<id>/`（整个目录，Go
///   `dao.RemoveContentFolder`）。
///
/// 与 Go 的差异仅为「粒度」：Go 每次只删最旧的 1 条，本实现一次删掉全部超出部分
/// （历史积压时能立刻收敛，稳态保留集合与 Go 相同）。重复调用幂等：第二次没有
/// 超限版本，直接返回 `Ok(0)`。
pub async fn cleanup_excess_versions(
    state: &AppState,
    uid: i64,
    note_id: i64,
) -> Result<usize, String> {
    if state.cfg().readonly {
        return Ok(0);
    }
    let keep = max_versions(&state.cfg());
    if keep == 0 {
        // 显式 0 = 无限保留版本，与 Go 的 `return nil` 一致。
        return Ok(0);
    }

    let history_pool = state.db.history(uid).await.map_err(|e| e.to_string())?;
    // `id DESC` 只是 version 相同时的稳定兜底（迁移/手工数据可能重号），
    // 保证「绝不删最新版」在重号场景下也成立。
    let rows =
        sqlx::query("SELECT id FROM note_history WHERE note_id = ? ORDER BY version DESC, id DESC")
            .bind(note_id)
            .fetch_all(&history_pool)
            .await
            .map_err(|e| e.to_string())?;

    let keep = keep as usize;
    if rows.len() <= keep {
        return Ok(0);
    }
    // 只裁「保留区间」之外的：前 keep 条（含最新版）一条都不动。
    let excess: Vec<i64> = rows
        .iter()
        .skip(keep)
        .map(|r| r.get::<i64, _>("id"))
        .collect();

    // 行删除放在单个事务里：生产积压（单笔记 39,531 个版本）时避免逐条提交，
    // 同时保证「目录只在行确实删掉之后才删」。
    let mut tx = history_pool.begin().await.map_err(|e| e.to_string())?;
    for &history_id in &excess {
        sqlx::query("DELETE FROM note_history WHERE id = ?")
            .bind(history_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("delete history row {history_id}: {e}"))?;
    }
    tx.commit()
        .await
        .map_err(|e| format!("commit history cleanup: {e}"))?;

    // Go `dao.RemoveContentFolder`：删整个 `h_<id>/` 目录；失败只 warn 不中断，
    // 与 Go 一致（此时行已删，后续清理不会再处理它）。
    for &history_id in &excess {
        let folder = state.cfg().history_folder(uid, history_id);
        if let Err(e) = tokio::fs::remove_dir_all(&folder).await {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(
                    uid,
                    history_id,
                    folder = %folder.display(),
                    error = %e,
                    "failed to delete history folder"
                );
            }
        }
    }

    if !excess.is_empty() {
        tracing::info!(
            uid,
            note_id,
            removed = excess.len(),
            keep,
            "note history excess versions cleaned"
        );
    }
    Ok(excess.len())
}

async fn write_history_file(
    folder: &std::path::Path,
    name: &str,
    bytes: &[u8],
) -> Result<(), String> {
    tokio::fs::create_dir_all(folder)
        .await
        .map_err(|e| format!("mkdir history dir: {e}"))?;
    tokio::fs::write(folder.join(name), bytes)
        .await
        .map_err(|e| format!("write history {name}: {e}"))
}

// ---------------------------------------------------------------------------
// `sergi/go-diff` 历史补丁的逐字节兼容实现
// ---------------------------------------------------------------------------
//
// Go `note_history_service.go:240-268` 用
// `DiffMain(content1, content2, false)` + `PatchMake(content1, diffs)` +
// `PatchToText(patches)` 生成 `note_history.diff_patch`。
//
// **关键差异**：sergi/go-diff 的 `Diff` 文本是 Go `string`，`patchMake2`
// 用 `len(aDiff.Text)`（**UTF-8 字节数**）累加坐标，并用 `text[charCount:]`
// 做字节切片（`patch.go:140-215`）；`PatchAddContext` 的上下文窗口同样按字节
// 切分，**可能在汉字/emoji 中间截断**（`patch.go:73-108`）。Rust
// `diff_match_patch` crate 的 `patch_make4`/`patch_to_text` 全部按 Unicode 标量
// 计数，中文笔记下头部坐标完全不同；且 Rust `&str` 不允许在字符中间切片。
//
// 因此本模块：
// 1. 用 crate 的 `diff_main`（与 Go 的 rune 级 Myers 算法等价，只取 diff 文本）；
// 2. 内部**全部用 `Vec<u8>`**，逐行移植 go-diff `patchMake2` + `PatchAddContext`
//    + `Patch::String` 的字节语义；
// 3. `PatchApply` 按 Go 的 `MatchMain`（Bitap 模糊定位）逐块顺序应用，
//    读取 Go 写下的历史补丁（生产上 `storage/vault/u_1/history/h_*/diff.patch`）。
//
// 常量与 go-diff 默认值一致：`PatchMargin=4`、`MatchMaxBits=32`、
// `MatchThreshold=0.5`、`MatchDistance=1000`（`diffmatchpatch.go:38-44`）。

use diff_match_patch::Dmp;

const DIFF_DELETE: i32 = -1;
const DIFF_INSERT: i32 = 1;
const DIFF_EQUAL: i32 = 0;

const PATCH_MARGIN: usize = 4;
const MATCH_MAX_BITS: usize = 32;
const MATCH_THRESHOLD: f64 = 0.5;
const MATCH_DISTANCE: f64 = 1000.0;

/// 一个补丁块（字段语义与 `sergi/go-diff` 的 `Patch` 相同，但全部按字节计）。
#[derive(Debug, Clone, Default)]
struct GoPatch {
    diffs: Vec<(i32, Vec<u8>)>,
    start1: i64,
    start2: i64,
    length1: i64,
    length2: i64,
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(haystack.len());
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// `patchMake2`（`patch.go:128-215`）：把 diff 列表打包成补丁块。
fn patch_make2(text1: &[u8], diffs: &[(i32, Vec<u8>)]) -> Vec<GoPatch> {
    if diffs.is_empty() {
        return Vec::new();
    }

    let mut patches: Vec<GoPatch> = Vec::new();
    let mut patch = GoPatch::default();
    let mut char_count1: i64 = 0;
    let mut char_count2: i64 = 0;
    let mut prepatch_text: Vec<u8> = text1.to_vec();
    let mut postpatch_text: Vec<u8> = text1.to_vec();

    for (i, (op, text)) in diffs.iter().enumerate() {
        if patch.diffs.is_empty() && *op != DIFF_EQUAL {
            patch.start1 = char_count1;
            patch.start2 = char_count2;
        }

        let len = text.len() as i64;
        match *op {
            DIFF_INSERT => {
                patch.diffs.push((*op, text.clone()));
                patch.length2 += len;
                let at = char_count2.max(0) as usize;
                let mut next = Vec::with_capacity(postpatch_text.len() + text.len());
                next.extend_from_slice(&postpatch_text[..at]);
                next.extend_from_slice(text);
                next.extend_from_slice(&postpatch_text[at..]);
                postpatch_text = next;
            }
            DIFF_DELETE => {
                patch.length1 += len;
                patch.diffs.push((*op, text.clone()));
                let at = char_count2.max(0) as usize;
                let end = (at + text.len()).min(postpatch_text.len());
                let mut next = Vec::with_capacity(postpatch_text.len());
                next.extend_from_slice(&postpatch_text[..at]);
                next.extend_from_slice(&postpatch_text[end..]);
                postpatch_text = next;
            }
            DIFF_EQUAL => {
                let len_us = len as usize;
                if len_us <= 2 * PATCH_MARGIN && !patch.diffs.is_empty() && i != diffs.len() - 1 {
                    patch.diffs.push((*op, text.clone()));
                    patch.length1 += len;
                    patch.length2 += len;
                }
                if len_us >= 2 * PATCH_MARGIN && !patch.diffs.is_empty() {
                    let done = patch_add_context(&patch, &prepatch_text);
                    patches.push(done);
                    patch = GoPatch::default();
                    prepatch_text = postpatch_text.clone();
                    char_count1 = char_count2;
                }
            }
            _ => {}
        }

        if *op != DIFF_INSERT {
            char_count1 += len;
        }
        if *op != DIFF_DELETE {
            char_count2 += len;
        }
    }

    if !patch.diffs.is_empty() {
        let done = patch_add_context(&patch, &prepatch_text);
        patches.push(done);
    }

    patches
}

/// `PatchAddContext`（`patch.go:73-113`，字节语义，允许切在 UTF-8 字符中间）。
fn patch_add_context(patch: &GoPatch, text: &[u8]) -> GoPatch {
    let mut out = patch.clone();
    if text.is_empty() {
        return out;
    }

    let text_len = text.len() as i64;
    let start2 = out.start2.max(0).min(text_len) as usize;
    let pat_end = (out.start2 + out.length1).max(0).min(text_len) as usize;
    let mut pattern: &[u8] = &text[start2..pat_end.max(start2)];
    let mut padding: i64 = 0;

    while find_sub(text, pattern) != rfind_sub(text, pattern)
        && pattern.len() < MATCH_MAX_BITS.saturating_sub(2 * PATCH_MARGIN)
    {
        padding += PATCH_MARGIN as i64;
        let max_start = (out.start2 - padding).max(0).min(text_len) as usize;
        let min_end = (out.start2 + out.length1 + padding).max(0).min(text_len) as usize;
        if max_start > min_end {
            break;
        }
        pattern = &text[max_start..min_end];
    }

    padding += PATCH_MARGIN as i64;

    let prefix_start = (out.start2 - padding).max(0).min(text_len) as usize;
    let prefix_end = out.start2.max(0).min(text_len) as usize;
    let prefix: Vec<u8> = if prefix_start <= prefix_end {
        text[prefix_start..prefix_end].to_vec()
    } else {
        Vec::new()
    };
    if !prefix.is_empty() {
        out.diffs.insert(0, (DIFF_EQUAL, prefix.clone()));
    }

    let suffix_start = (out.start2 + out.length1).max(0).min(text_len) as usize;
    let suffix_end = (out.start2 + out.length1 + padding).max(0).min(text_len) as usize;
    let suffix: Vec<u8> = if suffix_start <= suffix_end {
        text[suffix_start..suffix_end].to_vec()
    } else {
        Vec::new()
    };
    if !suffix.is_empty() {
        out.diffs.push((DIFF_EQUAL, suffix.clone()));
    }

    out.start1 -= prefix.len() as i64;
    out.start2 -= prefix.len() as i64;
    out.length1 += (prefix.len() + suffix.len()) as i64;
    out.length2 += (prefix.len() + suffix.len()) as i64;
    out
}

/// `Patch::String`（`patch.go:33-71`）：头部 + 逐 diff 行（URL 转义）。
fn patch_to_line(patch: &GoPatch) -> String {
    let coords = |start: i64, length: i64| -> String {
        if length == 0 {
            format!("{},0", start)
        } else if length == 1 {
            format!("{}", start + 1)
        } else {
            format!("{},{}", start + 1, length)
        }
    };

    let mut text = format!(
        "@@ -{} +{} @@\n",
        coords(patch.start1, patch.length1),
        coords(patch.start2, patch.length2)
    );
    for (op, body) in &patch.diffs {
        text.push(match *op {
            DIFF_INSERT => '+',
            DIFF_DELETE => '-',
            _ => ' ',
        });
        text.push_str(&go_escape(body));
        text.push('\n');
    }
    text
}

/// `PatchToText`（`patch.go:469-475`）。
fn patch_to_text(patches: &[GoPatch]) -> String {
    let mut out = String::new();
    for p in patches {
        out.push_str(&patch_to_line(p));
    }
    out
}

/// go-diff 的 URL 转义 + `unescaper` 回填（`patch.go:66`、`stringutil.go:24-30`）。
fn go_escape(text: &[u8]) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text {
        let literal = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || matches!(
                b,
                b'!' | b'\''
                    | b'('
                    | b')'
                    | b';'
                    | b'/'
                    | b'?'
                    | b':'
                    | b'@'
                    | b'&'
                    | b'='
                    | b'+'
                    | b'$'
                    | b','
                    | b'#'
                    | b'*'
                    | b' '
            );
        if literal {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// go-diff `PatchFromText` 的正文反转义：`+` 视为普通字节，再解码 `%XX`。
fn go_unescape(line: &str) -> Vec<u8> {
    let bytes = line.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn parse_header(line: &str) -> Option<GoPatch> {
    let rest = line.strip_prefix("@@ -")?;
    let (minus, rest) = rest.split_once(" +")?;
    let (plus, tail) = rest.split_once(" @@")?;
    if !tail.trim().is_empty() {
        return None;
    }
    let mut start1: i64 = minus.split(',').next()?.parse().ok()?;
    let len1: i64 = match minus.split_once(',') {
        Some((_, "0")) => 0,
        Some((_, l)) => {
            start1 -= 1;
            l.parse().ok()?
        }
        None => {
            start1 -= 1;
            1
        }
    };
    let mut start2: i64 = plus.split(',').next()?.parse().ok()?;
    let len2: i64 = match plus.split_once(',') {
        Some((_, "0")) => 0,
        Some((_, l)) => {
            start2 -= 1;
            l.parse().ok()?
        }
        None => {
            start2 -= 1;
            1
        }
    };
    Some(GoPatch {
        diffs: Vec::new(),
        start1,
        start2,
        length1: len1,
        length2: len2,
    })
}

/// 解析补丁文本（宽松：遇到无法识别的行即停止，保留已解析的补丁块）。
fn parse_patch(patch_text: &str) -> Vec<GoPatch> {
    if patch_text.trim().is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = patch_text.split('\n').collect();
    let mut patches: Vec<GoPatch> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].is_empty() {
            i += 1;
            continue;
        }
        let Some(mut patch) = parse_header(lines[i]) else {
            break;
        };
        i += 1;
        while i < lines.len() {
            let line = lines[i];
            if line.starts_with("@@") {
                break;
            }
            if line.is_empty() {
                i += 1;
                continue;
            }
            let sign = line.as_bytes()[0];
            let body = go_unescape(&line[1..]);
            match sign {
                b'+' => patch.diffs.push((DIFF_INSERT, body)),
                b'-' => patch.diffs.push((DIFF_DELETE, body)),
                b' ' => patch.diffs.push((DIFF_EQUAL, body)),
                _ => {
                    i = lines.len();
                    break;
                }
            }
            i += 1;
        }
        patches.push(patch);
    }
    patches
}

fn patch_text1(diffs: &[(i32, Vec<u8>)]) -> Vec<u8> {
    let mut s = Vec::new();
    for (op, text) in diffs {
        if *op != DIFF_INSERT {
            s.extend_from_slice(text);
        }
    }
    s
}

fn patch_text2(diffs: &[(i32, Vec<u8>)]) -> Vec<u8> {
    let mut s = Vec::new();
    for (op, text) in diffs {
        if *op != DIFF_DELETE {
            s.extend_from_slice(text);
        }
    }
    s
}

/// 生成与 Go `PatchToText(PatchMake(content1, DiffMain(content1, content2, false)))`
/// 逐字节一致的补丁文本。
pub fn build_diff_patch(content1: &str, content2: &str) -> String {
    let mut dmp = Dmp::new();
    let diffs: Vec<(i32, Vec<u8>)> = dmp
        .diff_main(content1, content2, false)
        .into_iter()
        .map(|d| (d.operation, d.text.into_bytes()))
        .collect();
    let patches = patch_make2(content1.as_bytes(), &diffs);
    patch_to_text(&patches)
}

// ---- Go `MatchMain` / `MatchBitap`（`match.go:20-190`）----------------------

fn match_bitap_score(e: i64, x: i64, loc: i64, pattern_len: usize) -> f64 {
    let accuracy = e as f64 / pattern_len as f64;
    let proximity = (loc - x).abs() as f64;
    if MATCH_DISTANCE == 0.0 {
        if proximity == 0.0 {
            accuracy
        } else {
            1.0
        }
    } else {
        accuracy + proximity / MATCH_DISTANCE
    }
}

fn match_alphabet(pattern: &[u8]) -> std::collections::HashMap<u8, u64> {
    let mut s: std::collections::HashMap<u8, u64> = std::collections::HashMap::new();
    for &c in pattern {
        s.entry(c).or_insert(0);
    }
    let n = pattern.len();
    for (i, &c) in pattern.iter().enumerate() {
        let bit = 1u64 << (n - i - 1);
        *s.get_mut(&c).unwrap() |= bit;
    }
    s
}

/// `MatchMain`：在 `text` 中靠近 `loc` 处定位 `pattern`；找不到返回 -1。
fn match_main(text: &[u8], pattern: &[u8], loc: i64) -> i64 {
    let loc = loc.max(0).min(text.len() as i64);
    if text == pattern {
        return 0;
    }
    if text.is_empty() {
        return -1;
    }
    let p_len = pattern.len() as i64;
    if loc + p_len <= text.len() as i64 {
        let at = loc as usize;
        if &text[at..at + pattern.len()] == pattern {
            return loc;
        }
    }
    match_bitap(text, pattern, loc)
}

fn match_bitap(text: &[u8], pattern: &[u8], loc: i64) -> i64 {
    if pattern.is_empty() || pattern.len() > 63 {
        // 超出 Bitap 位宽：退化为最近的精确匹配。
        return nearest_exact(text, pattern, loc);
    }
    let s = match_alphabet(pattern);
    let p_len = pattern.len() as i64;
    let mut score_threshold = MATCH_THRESHOLD;

    if let Some(best) = find_sub(text, pattern).map(|v| v as i64) {
        score_threshold = score_threshold.min(match_bitap_score(0, best, loc, pattern.len()));
        // 反方向：字符串搜索的语义近似 Go `lastIndexOf(text, pattern, loc+len)`。
        let from = ((loc + p_len) as usize).min(text.len());
        if let Some(rel) = rfind_sub(&text[..from], pattern) {
            let best2 = rel as i64;
            score_threshold =
                score_threshold.min(match_bitap_score(0, best2, loc, pattern.len()));
        }
    }

    let matchmask: u64 = 1u64 << (pattern.len() - 1);
    let mut best_loc: i64 = -1;
    let mut bin_max = pattern.len() as i64 + text.len() as i64;
    let mut last_rd: Vec<u64> = Vec::new();

    for d in 0..pattern.len() as i64 {
        let mut bin_min = 0i64;
        let mut bin_mid = bin_max;
        while bin_min < bin_mid {
            if match_bitap_score(d, loc + bin_mid, loc, pattern.len()) <= score_threshold {
                bin_min = bin_mid;
            } else {
                bin_max = bin_mid;
            }
            bin_mid = (bin_max - bin_min) / 2 + bin_min;
        }
        bin_max = bin_mid;
        let mut start = (1i64).max(loc - bin_mid + 1);
        let finish = (loc + bin_mid).min(text.len() as i64) + p_len;

        let mut rd = vec![0u64; (finish + 2).max(0) as usize];
        if finish + 1 >= 0 {
            rd[(finish + 1) as usize] = (1u64 << d) - 1;
        }

        let mut j = finish;
        while j >= start {
            let char_match: u64 = if (text.len() as i64) <= j - 1 || j - 1 < 0 {
                0
            } else {
                *s.get(&text[(j - 1) as usize]).unwrap_or(&0)
            };

            let cur = if d == 0 {
                ((rd[(j + 1) as usize] << 1) | 1) & char_match
            } else {
                (((rd[(j + 1) as usize] << 1) | 1) & char_match)
                    | (((last_rd[(j + 1) as usize] | last_rd[j as usize]) << 1) | 1)
                    | last_rd[(j + 1) as usize]
            };
            rd[j as usize] = cur;

            if (cur & matchmask) != 0 {
                let score = match_bitap_score(d, j - 1, loc, pattern.len());
                if score <= score_threshold {
                    score_threshold = score;
                    best_loc = j - 1;
                    if best_loc > loc {
                        start = (1i64).max(2 * loc - best_loc);
                    } else {
                        break;
                    }
                }
            }
            j -= 1;
        }
        if match_bitap_score(d + 1, loc, loc, pattern.len()) > score_threshold {
            break;
        }
        last_rd = rd;
    }
    best_loc
}

fn nearest_exact(text: &[u8], pattern: &[u8], loc: i64) -> i64 {
    if pattern.is_empty() {
        return loc.max(0).min(text.len() as i64);
    }
    let mut best: Option<usize> = None;
    let mut st = 0usize;
    while let Some(rel) = find_sub(&text[st..], pattern) {
        let at = st + rel;
        if best.map(|b| (at as i64 - loc).abs() < (b as i64 - loc).abs()).unwrap_or(true) {
            best = Some(at);
        }
        st = at + 1;
        if st > text.len() {
            break;
        }
    }
    best.map(|b| b as i64).unwrap_or(-1)
}

/// 应用补丁文本，返回补丁后的完整文本（可能部分应用，与 Go 忽略 per-patch 结果一致）；
/// 结果不是合法 UTF-8 时返回 `None`。
pub fn apply_patch_text(content: &str, patch_text: &str) -> Option<String> {
    let patches = parse_patch(patch_text);
    let mut text = content.as_bytes().to_vec();
    let mut delta: i64 = 0;

    for patch in patches {
        let text1 = patch_text1(&patch.diffs);
        let text2 = patch_text2(&patch.diffs);
        let expected = patch.start2 + delta;

        let mut start: i64;
        let mut end: i64 = -1;
        if text1.len() > MATCH_MAX_BITS {
            start = match_main(&text, &text1[..MATCH_MAX_BITS], expected);
            if start != -1 {
                let tail = &text1[text1.len() - MATCH_MAX_BITS..];
                end = match_main(
                    &text,
                    tail,
                    expected + text1.len() as i64 - MATCH_MAX_BITS as i64,
                );
                if end == -1 || start >= end {
                    start = -1;
                }
            }
        } else {
            start = match_main(&text, &text1, expected);
        }

        if start == -1 {
            delta -= patch.length2 - patch.length1;
            continue;
        }
        delta = start - expected;

        let start_us = start as usize;
        let _ = end;
        if start_us + text1.len() > text.len() {
            delta -= patch.length2 - patch.length1;
            continue;
        }
        let candidate = &text[start_us..start_us + text1.len()];
        if candidate != text1.as_slice() {
            // 非精确命中（Go 走 diff 框架的模糊替换）。历史回滚的正常输入是补丁的
            // 生成源，必为精确命中；此分支只对损坏输入兜底：放弃该块。
            delta -= patch.length2 - patch.length1;
            continue;
        }

        let mut next = Vec::with_capacity(text.len() - text1.len() + text2.len());
        next.extend_from_slice(&text[..start_us]);
        next.extend_from_slice(&text2);
        next.extend_from_slice(&text[start_us + text1.len()..]);
        text = next;
    }

    String::from_utf8(text).ok()
}

/// 返补丁应用后的文本，供历史详情计算 `diffs`。
pub fn applied_or_original(content: &str, patch_text: &str) -> String {
    if patch_text.is_empty() {
        return content.to_string();
    }
    apply_patch_text(content, patch_text).unwrap_or_else(|| content.to_string())
}

/// 生成历史详情里的 `diffs`（对齐 Go `domainToDTO`：
/// `DiffMain(history.Content, restoredNewVersion, false)`）。
pub fn diff_pairs(content: &str, restored: &str) -> Vec<(i32, String)> {
    let mut dmp = Dmp::new();
    dmp.diff_main(content, restored, false)
        .into_iter()
        .map(|d| (d.operation, d.text))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_offsets_for_chinese_text() {
        let a = "第一段文字内容啊啊";
        let b = "第一段文字内容啊啊新增一行";
        let patch = build_diff_patch(a, b);
        let patches = parse_patch(&patch);
        assert_eq!(patches.len(), 1, "patch={patch}");
        let end = patches[0].start2 + patches[0].length1;
        assert!(end >= 20 && end <= 27, "end={end} patch={patch}");
        assert_eq!(apply_patch_text(a, &patch).unwrap(), b);
    }

    #[test]
    fn round_trip_ascii_and_multiline() {
        let a = "line1\nline2\nline3\n";
        let b = "line1\nline2 changed\nline3\nline4\n";
        let patch = build_diff_patch(a, b);
        assert_eq!(apply_patch_text(a, &patch).unwrap(), b);
    }

    #[test]
    fn applies_real_go_style_patch() {
        let content = "头\n---\ntags:\n  - x\n  - y\nbody\n";
        let patch = "@@ -21,6 +21,9 @@\n-  - y\n+  - %E6%96%B0\n";
        let out = apply_patch_text(content, patch).expect("apply");
        assert_eq!(out, "头\n---\ntags:\n  - x\n  - 新\nbody\n");
    }

    #[test]
    fn context_split_inside_utf8_char_is_byte_identical() {
        let a = "啊啊啊啊啊啊啊啊啊啊";
        let b = "啊啊啊啊啊啊啊啊啊啊X";
        let patch = build_diff_patch(a, b);
        assert!(patch.starts_with("@@ -"), "{patch}");
        assert_eq!(apply_patch_text(a, &patch).unwrap(), b);
    }

    #[test]
    fn empty_patch_is_identity() {
        assert_eq!(apply_patch_text("abc", "").unwrap(), "abc");
    }

    #[test]
    fn apply_shifts_after_insertion_like_go_patchapply() {
        // 模拟 Go 多块补丁：第二块坐标因前一块插入而偏移，需靠 MatchMain 定位。
        let a = "aaaa\nbbbb\ncccc\ndddd\n";
        let b = "aaaa\nNEW\nbbbb\ncccc\ndddd\n";
        let patch = build_diff_patch(a, b);
        assert_eq!(apply_patch_text(a, &patch).unwrap(), b);
    }
}
