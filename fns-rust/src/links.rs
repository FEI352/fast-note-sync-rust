//! 双链（GAP P0-13）：`[[wiki]]` / `![[embed]]` 解析、`note_link` 索引维护、
//! backlinks / outlinks 查询，以及 `GET /api/note` 的 `fileLinks` 解析。
//!
//! # 证据（Go v3.6.1）
//!
//! - **独立分库**：`internal/dao/note_link_repository.go:26` 库键
//!   `user_note_link_`，SQLite 文件名由 `dao.go:361-364` 拼成
//!   `<base>_<key>.sqlite3`，即 `db_user_note_link_<uid>.sqlite3`。
//! - **表结构**：`internal/model/note_link.gen.go:9-21`（`note_link`，列
//!   `id/source_note_id/target_path/target_path_hash/link_text/is_embed/vault_id/uid/created_at`，
//!   索引 `idx_source_note(source_note_id)`、
//!   `idx_target_path_hash(target_path_hash,vault_id,uid)`）。
//! - **解析**：`pkg/util/link_parser.go:20-58` `ParseWikiLinks`，正则
//!   `(!?)\[\[([^\]|]+)(?:\|([^\]]+))?\]\]`，按 `(path, isEmbed)` 去重。
//! - **写路径**：`internal/service/note_service.go:1302-1336` `UpdateNoteLinks`
//!   —— 先 `DeleteBySourceNoteID` 再 `CreateBatch`。调用点：
//!   `note_service.go:465`（Modify 分支）、`:507`（Create 分支）、`:638`（Restore）、
//!   `note_history_service.go:394`（历史回滚）。**Delete / Rename 不调用**
//!   （Go 侧确实不清理，见模块末尾"已知偏差"）。
//! - **backlinks**：`internal/service/note_link_service.go:52-102`，用
//!   `util.GeneratePathVariations` 生成路径变体（去掉 `.md`、由右向左逐级拼接）
//!   再按 hash 批量查，按 `source_note_id` 去重；上下文由
//!   `extractLinkContext`（`note_link_service.go:150-205`）取链接前后各 25 字符。
//! - **outlinks**：`note_link_service.go:104-148`，先按 pathHash 取笔记（
//!   `note_repository.go:361` `GetByPathHash`，`action != 'delete'`），查不到回 430。
//! - **fileLinks**：`internal/routers/api_router/handler_note.go:85` 调
//!   `FileService.ResolveEmbedLinks`（`internal/service/file_service.go:733-756`），
//!   引用提取在 `internal/service/share_service.go:928-1000`
//!   `extractSharedNoteFileRefs`，逐条走 `share_service.go:910-936`
//!   `resolveSharedFileReference`（`file` 表按精确路径 → 再按 `%后缀` 兜底）。
//!
//! # 已知偏差（如实记录）
//!
//! 1. `file` 表由 file worker 负责建（本模块只读）。表不存在时 `fileLinks`
//!    降级为空映射而不是报错——Rust 侧目前没有任何创建文件的路径，表不存在
//!    时本来也不可能命中。
//! 2. Go 的 `fileLinks` 走 `file` 表；`resolveSharedFileReference` 里
//!    `GetByPath` **不带** `action != 'delete'` 过滤，但调用方检查了
//!    `file.Action != delete`，这里等价实现。
//! 3. `note_link` 的 `uid` 列在 Go 侧也会写入（`note_link_repository.go:88`），
//!    但所有查询都靠分库隔离、不按 uid 过滤；这里同样写 uid、查询不带上它。
//! 4. 删除/重命名笔记时 Go 不清理 `note_link`，本实现**同样不清理**以保持
//!    一致（backlinks 时源笔记查不到会被跳过，与 Go 的 `continue` 等价）。
//! 5. MCP 的 `note_get_backlinks` / `note_get_outlinks` 工具未接入（`src/mcp.rs`
//!    属其它 worker 的文件，本次不动）；本模块已提供纯函数，接入只需一行。

use std::collections::HashSet;
use std::sync::Arc;

use regex::Regex;
use serde_json::{Map, Value};
use sqlx::{Row, SqlitePool};

use crate::code::{FnsError, ERR_DB_QUERY, ERR_NOTE_NOT_FOUND};
use crate::hash::encode_hash32;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// `[[wiki]]` 解析（对齐 pkg/util/link_parser.go）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WikiLink {
    pub path: String,
    pub alias: String,
    pub is_embed: bool,
}

fn wiki_link_re() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(!?)\[\[([^\]|]+)(?:\|([^\]]+))?\]\]").expect("wiki link re"))
}

/// 提取 `[[link]]` / `[[link|alias]]` / `![[embed]]`，按 `(path, is_embed)` 去重。
///
/// 对齐 `pkg/util/link_parser.go:25-58`。
pub fn parse_wiki_links(content: &str) -> Vec<WikiLink> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut seen: HashSet<(String, bool)> = HashSet::new();
    let mut out = Vec::new();
    for cap in wiki_link_re().captures_iter(content) {
        let is_embed = cap.get(1).map(|m| m.as_str()) == Some("!");
        let path = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if !seen.insert((path.to_string(), is_embed)) {
            continue;
        }
        out.push(WikiLink {
            path: path.to_string(),
            alias: cap.get(3).map(|m| m.as_str().to_string()).unwrap_or_default(),
            is_embed,
        });
    }
    out
}

/// 路径变体，对齐 `pkg/util/GeneratePathVariations`：
/// `projects/folder/note.md` → `["note", "folder/note", "projects/folder/note"]`。
pub fn path_variations(path: &str) -> Vec<String> {
    let p = path.strip_suffix(".md").unwrap_or(path);
    if p.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = p.split('/').collect();
    let mut out = Vec::with_capacity(parts.len());
    for i in (0..parts.len()).rev() {
        out.push(parts[i..].join("/"));
    }
    out
}

/// 链接上下文，对齐 `note_link_service.go:150-205` `extractLinkContext`：
/// 找 `[[target]]` 或 `[[target|`，取前后各 25 个字符、换行替空格、
/// 被截断的一侧补 `...`。
///
/// 偏差：Go 按**字节**切片（可能切碎 UTF-8），这里按**字符**切片，中文
/// 上下文不会被切坏（Go 会把坏字节序列化成 U+FFFD）。
pub fn extract_link_context(content: &str, target_path: &str) -> String {
    let patterns = [format!("[[{target_path}]]"), format!("[[{target_path}|")];
    let chars: Vec<char> = content.chars().collect();
    let mut pos: Option<usize> = None;
    let mut match_len = 0usize;
    for pat in &patterns {
        let pc: Vec<char> = pat.chars().collect();
        if pc.is_empty() || pc.len() > chars.len() {
            continue;
        }
        for start in 0..=(chars.len() - pc.len()) {
            if chars[start..start + pc.len()] == pc[..] {
                if pos.is_none() || start < pos.unwrap() {
                    pos = Some(start);
                    match_len = pc.len();
                }
                break;
            }
        }
    }
    let Some(pos) = pos else { return String::new() };

    let radius = 25usize;
    let start = pos.saturating_sub(radius);

    // 找链接结尾的 `]]`
    let mut link_end = None;
    if pos + 1 < chars.len() {
        for i in pos..chars.len().saturating_sub(1) {
            if chars[i] == ']' && chars[i + 1] == ']' {
                link_end = Some(i + 2 - pos);
                break;
            }
        }
    }
    let link_len = link_end.unwrap_or(match_len);

    let end = (pos + link_len + radius).min(chars.len());
    let mut ctx: String = chars[start..end].iter().collect();
    ctx = ctx.replace('\n', " ");
    ctx = ctx.trim().to_string();
    if start > 0 {
        ctx = format!("...{ctx}");
    }
    if end < chars.len() {
        ctx.push_str("...");
    }
    ctx
}

// ---------------------------------------------------------------------------
// 路径工具（对齐 share_service.go:1221-1305）
// ---------------------------------------------------------------------------

/// `path.Clean` 的等价实现（含 `..` 上溯与绝对路径标记）。
fn clean_path(p: &str) -> String {
    let abs = p.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => match out.last() {
                Some(&last) if last != ".." => {
                    out.pop();
                }
                _ => {
                    if !abs {
                        out.push("..");
                    }
                }
            },
            s => out.push(s),
        }
    }
    let joined = out.join("/");
    if abs {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

/// 对齐 `share_service.go:1270-1283` `normalizeShareVaultPath`。
pub fn normalize_share_vault_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    let p = p.trim();
    let p = p.strip_prefix("./").unwrap_or(p);
    let p = p.strip_prefix('/').unwrap_or(p);
    if p.is_empty() {
        return String::new();
    }
    let cleaned = clean_path(p);
    if cleaned == "." || cleaned == "/" || cleaned.starts_with("../") {
        return String::new();
    }
    cleaned.strip_prefix('/').unwrap_or(&cleaned).to_string()
}

/// 对齐 `share_service.go:1285-1310` `isLocalSharePath`。
pub fn is_local_share_path(r: &str) -> bool {
    let r = r.trim();
    if r.is_empty() {
        return false;
    }
    let lower = r.to_lowercase();
    if r.starts_with('#') || r.starts_with('/') || lower.starts_with("//") {
        return false;
    }
    for scheme in [
        "http://", "https://", "data:", "mailto:", "tel:", "obsidian://",
    ] {
        if lower.starts_with(scheme) {
            return false;
        }
    }
    true
}

/// 百分号解码（`url.PathUnescape` 语义：`%XX`，**不**处理 `+`）。
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let v = u8::from_str_radix(hex, 16).ok()?;
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 对齐 `share_service.go:1221-1268` `buildSharePathCandidates`。
pub fn build_share_path_candidates(note_path: &str, raw_ref: &str) -> Vec<String> {
    let mut r = raw_ref.replace('\\', "/");
    r = r.trim().to_string();
    if r.is_empty() || !is_local_share_path(&r) {
        return Vec::new();
    }
    if let Some(decoded) = percent_decode(&r) {
        if !decoded.is_empty() {
            r = decoded;
        }
    }

    let np = note_path.replace('\\', "/");
    let note_dir_raw = match np.rfind('/') {
        Some(i) => &np[..i],
        None => ".",
    };
    let mut note_dir = normalize_share_vault_path(note_dir_raw);
    if note_dir == "." {
        note_dir = String::new();
    }

    let mut candidates: Vec<String> = Vec::new();
    let mut add = |c: &str| {
        let c = normalize_share_vault_path(c);
        if c.is_empty() {
            return;
        }
        if !candidates.iter().any(|e| e == &c) {
            candidates.push(c);
        }
    };
    if !note_dir.is_empty() {
        add(&clean_path(&format!("{note_dir}/{r}")));
    } else {
        add(&r);
    }
    if r.contains('/') && !r.starts_with("./") && !r.starts_with("../") {
        add(&r);
    }
    candidates
}

/// `extractObsidianEmbedPath`（`share_service.go:1011-1017`）：`![[a|b#c]]` 取 `a`。
fn extract_obsidian_embed_path(inner: &str) -> String {
    let cut = inner.find(['|', '#']).unwrap_or(inner.len());
    inner[..cut].trim().to_string()
}

/// `parseMarkdownLinkTarget`（`share_service.go:1019-1058`）的等价实现。
fn parse_markdown_link_target(raw: &str) -> &str {
    let s = raw.trim_start_matches([' ', '\t', '\n']);
    if s.is_empty() {
        return "";
    }
    if let Some(rest) = s.strip_prefix('<') {
        return match rest.find('>') {
            Some(i) => &rest[..i],
            None => "",
        };
    }
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            ' ' | '\t' | '\n' => return &s[..i],
            _ => {}
        }
    }
    s
}

fn re_md_image() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"!\[([^\]]*)\]\(([^)]+)\)").expect("md image re"))
}

fn re_html_img() -> &'static Regex {
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<img\b([^>]*?)\bsrc\s*=\s*(['"])(.*?)['"]([^>]*)>"#).expect("html img re")
    })
}

fn re_html_media() -> &'static [Regex] {
    static RE: std::sync::OnceLock<Vec<Regex>> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        ["video", "audio", "source"]
            .iter()
            .map(|tag| {
                Regex::new(&format!(
                    r#"(?i)<{tag}\b([^>]*?)\bsrc\s*=\s*(['"])(.*?)['"]([^>]*)>"#
                ))
                .expect("html media re")
            })
            .collect()
    })
}

/// 提取笔记正文里需要解析的本地文件引用（去重、保序）。
///
/// 对齐 `share_service.go:928-1000` `extractSharedNoteFileRefs`：附件
/// `![[...]]`、Markdown 图片、`<img>`、`<video>/<audio>/<source>` 四类。
pub fn extract_file_refs(content: &str) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut refs: Vec<String> = Vec::new();
    let mut push = |r: String| {
        if r.is_empty() || !is_local_share_path(&r) {
            return;
        }
        if seen.insert(r.clone()) {
            refs.push(r);
        }
    };

    for cap in wiki_link_re().captures_iter(content) {
        // Go 的 `attachmentRegex` 是 `!\[\[(.*?)\]\]`，只吃带 `!` 的嵌入。
        if cap.get(1).map(|m| m.as_str()) != Some("!") {
            continue;
        }
        let inner = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let raw = match cap.get(3) {
            Some(m) => format!("{inner}|{}", m.as_str()),
            None => inner.to_string(),
        };
        push(extract_obsidian_embed_path(&raw));
    }
    for cap in re_md_image().captures_iter(content) {
        if let Some(m) = cap.get(2) {
            push(parse_markdown_link_target(m.as_str()).trim().to_string());
        }
    }
    for cap in re_html_img().captures_iter(content) {
        if let Some(m) = cap.get(3) {
            push(m.as_str().trim().to_string());
        }
    }
    for re in re_html_media() {
        for cap in re.captures_iter(content) {
            if let Some(m) = cap.get(3) {
                push(m.as_str().trim().to_string());
            }
        }
    }
    refs
}

// ---------------------------------------------------------------------------
// fileLinks（GET /api/note）
// ---------------------------------------------------------------------------

fn is_missing_table(e: &sqlx::Error) -> bool {
    e.to_string().contains("no such table")
}

/// `file` 表按精确路径查一条（`file_repository.go:GetByPath`，无 action 过滤）。
async fn file_by_path(pool: &SqlitePool, vault_id: i64, path: &str) -> Option<String> {
    match sqlx::query("SELECT path, action FROM file WHERE vault_id = ? AND path = ? LIMIT 1")
        .bind(vault_id)
        .bind(path)
        .fetch_optional(pool)
        .await
    {
        Ok(row) => row.and_then(|r| {
            let action: String = r.try_get("action").unwrap_or_default();
            if action == "delete" {
                None
            } else {
                r.try_get::<String, _>("path").ok()
            }
        }),
        Err(e) => {
            if !is_missing_table(&e) {
                tracing::warn!(target: "fns_rust::links", "file by path query failed: {e}");
            }
            None
        }
    }
}

/// `file` 表按路径后缀查（`file_repository.go:GetByPathLike`：`path LIKE '%<ref>'`
/// 且 `action != 'delete'`）。
async fn file_by_path_like(pool: &SqlitePool, vault_id: i64, suffix: &str) -> Option<String> {
    match sqlx::query(
        "SELECT path FROM file WHERE vault_id = ? AND path LIKE ? AND action != 'delete' LIMIT 1",
    )
    .bind(vault_id)
    .bind(format!("%{suffix}"))
    .fetch_optional(pool)
    .await
    {
        Ok(row) => row.and_then(|r| r.try_get::<String, _>("path").ok()),
        Err(e) => {
            if !is_missing_table(&e) {
                tracing::warn!(target: "fns_rust::links", "file by path-like query failed: {e}");
            }
            None
        }
    }
}

/// `ResolveEmbedLinks`（`file_service.go:733-756`）：返回
/// `{原始引用: 文件真实路径}` 映射。解析失败/文件不存在时该条不出现。
///
/// 注意 Go 侧的容错：`handler_note.go:85-88` 在 `ResolveEmbedLinks` 报错时
/// **只记日志**，响应仍然返回（`fileLinks` 为 null）。这里把 vault 不存在
/// 等错误一律降级为空映射，保证 `GET /api/note` 不会因为 `file` 表/文件解析
/// 而多出一个错误分支。
pub async fn resolve_embed_links(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    note_path: &str,
    content: &str,
) -> Value {
    let refs = extract_file_refs(content);
    let mut map = Map::new();
    if refs.is_empty() {
        return Value::Object(map);
    }
    let pool = match state.db.user(uid).await {
        Ok(p) => p,
        Err(_) => return Value::Object(map),
    };
    for raw_ref in refs {
        let mut resolved: Option<String> = None;
        for candidate in build_share_path_candidates(note_path, &raw_ref) {
            if let Some(p) = file_by_path(&pool, vault_id, &candidate).await {
                resolved = Some(p);
                break;
            }
        }
        if resolved.is_none() {
            let normalized = normalize_share_vault_path(&raw_ref);
            if !normalized.is_empty() && !normalized.contains('/') {
                resolved = file_by_path_like(&pool, vault_id, &normalized).await;
            }
        }
        if let Some(p) = resolved {
            map.insert(raw_ref, Value::String(p));
        }
    }
    Value::Object(map)
}

// ---------------------------------------------------------------------------
// note_link 索引维护（写路径）
// ---------------------------------------------------------------------------

/// 重建一篇笔记的 `note_link` 行。
///
/// 对齐 `note_service.go:1302-1336` `UpdateNoteLinks`：先按
/// `source_note_id` 删干净，再按 `ParseWikiLinks` 结果批量插入。
/// `target_path_hash = EncodeHash32(target_path)`（`note_service.go:1328`）。
pub async fn update_note_links(
    state: &Arc<AppState>,
    uid: i64,
    note_id: i64,
    vault_id: i64,
    content: &str,
) {
    if state.cfg().readonly {
        return;
    }
    let pool = match state.db.note_link(uid).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(target: "fns_rust::links", uid, "open note_link db failed: {e}");
            return;
        }
    };
    if let Err(e) = update_note_links_in(&pool, uid, note_id, vault_id, content).await {
        // 与 Go 一致：`_ = s.noteLinkRepo.DeleteBySourceNoteID(...)` /
        // `_ = s.noteLinkRepo.CreateBatch(...)`，错误全部吞掉。
        tracing::warn!(
            target: "fns_rust::links",
            uid, note_id, "update_note_links failed: {e}"
        );
    }
}

async fn update_note_links_in(
    pool: &SqlitePool,
    uid: i64,
    note_id: i64,
    vault_id: i64,
    content: &str,
) -> Result<(), sqlx::Error> {
    let links = parse_wiki_links(content);
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM note_link WHERE source_note_id = ?")
        .bind(note_id)
        .execute(&mut *tx)
        .await?;
    if !links.is_empty() {
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        const CHUNK: usize = 100; // 对齐 Go `CreateInBatches(models, 100)`
        for chunk in links.chunks(CHUNK) {
            let mut qb = sqlx::QueryBuilder::new(
                "INSERT INTO note_link (source_note_id, target_path, target_path_hash,
                 link_text, is_embed, vault_id, uid, created_at) ",
            );
            qb.push_values(chunk, |mut b, l| {
                b.push_bind(note_id)
                    .push_bind(l.path.clone())
                    .push_bind(encode_hash32(&l.path))
                    .push_bind(l.alias.clone())
                    .push_bind(if l.is_embed { 1i64 } else { 0i64 })
                    .push_bind(vault_id)
                    .push_bind(uid)
                    .push_bind(now.clone());
            });
            qb.build().execute(&mut *tx).await?;
        }
    }
    tx.commit().await
}

/// 写路径入口：**异步**重建某篇笔记的 `note_link` 行。
///
/// 对齐 Go `note_service.go:465`/`:507`/`:638`：`go s.UpdateNoteLinks(...)`
/// —— goroutine 里 fire-and-forget。任务体按 `note_id` 从磁盘重读正文，
/// 与 [`update_note_links`] 的入参无关，避免并发写入乱序时把旧内容写回。
pub fn spawn_update_links(state: &Arc<AppState>, uid: i64, note_id: i64, vault_id: i64) {
    if state.cfg().readonly {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let content = tokio::fs::read_to_string(state.cfg().note_content_path(uid, note_id))
            .await
            .unwrap_or_default();
        update_note_links(&state, uid, note_id, vault_id, &content).await;
    });
}

/// 删除一篇笔记的全部出链（当前无调用点，对齐 Go 现状：Go 也只在
/// `UpdateNoteLinks` 里删，笔记删除时不清理）。
pub async fn delete_links_for_note(state: &Arc<AppState>, uid: i64, note_id: i64) {
    if state.cfg().readonly {
        return;
    }
    let Ok(pool) = state.db.note_link(uid).await else { return };
    let _ = sqlx::query("DELETE FROM note_link WHERE source_note_id = ?")
        .bind(note_id)
        .execute(&pool)
        .await;
}

// ---------------------------------------------------------------------------
// backlinks / outlinks
// ---------------------------------------------------------------------------

fn item_value(path: &str, link_text: &str, context: &str, is_embed: bool) -> Value {
    // `dto.NoteLinkItem`（`internal/dto/note_dto.go:271-276`）：
    // `linkText`/`context` 带 `omitempty`，`isEmbed` 恒定输出。
    let mut m = Map::new();
    m.insert("path".to_string(), Value::String(path.to_string()));
    if !link_text.is_empty() {
        m.insert("linkText".to_string(), Value::String(link_text.to_string()));
    }
    if !context.is_empty() {
        m.insert("context".to_string(), Value::String(context.to_string()));
    }
    m.insert("isEmbed".to_string(), Value::Bool(is_embed));
    Value::Object(m)
}

async fn note_path_by_id(pool: &SqlitePool, note_id: i64) -> Option<String> {
    // Go `GetByID`（`note_repository.go:349`）不过滤 action。
    sqlx::query("SELECT path FROM note WHERE id = ? LIMIT 1")
        .bind(note_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<String, _>("path").ok())
}

/// backlinks：哪些笔记链接到了 `path`。对齐 `note_link_service.go:52-102`。
///
/// 返回 `Value::Null` 表示 Go 的 nil slice（`data: null`）。
pub async fn get_backlinks(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    path: &str,
) -> Result<Value, FnsError> {
    let variations = path_variations(path);
    if variations.is_empty() {
        return Ok(Value::Null);
    }
    let hashes: Vec<String> = variations.iter().map(|v| encode_hash32(v)).collect();
    let pool = state
        .db
        .note_link(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let note_pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let mut qb = sqlx::QueryBuilder::new(
        "SELECT source_note_id, link_text, is_embed FROM note_link
         WHERE target_path_hash IN (",
    );
    {
        let mut sep = qb.separated(", ");
        for h in &hashes {
            sep.push_bind(h.clone());
        }
    }
    qb.push(") AND vault_id = ")
        .push_bind(vault_id)
        .push(" ORDER BY id");
    let rows = qb
        .build()
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let mut seen: HashSet<i64> = HashSet::new();
    let mut items: Vec<Value> = Vec::new();
    for row in rows {
        let source_id: i64 = row.get("source_note_id");
        // `GetBacklinksByHashes` 按 source_note_id 去重（保留先出现的那条）。
        if !seen.insert(source_id) {
            continue;
        }
        let Some(src_path) = note_path_by_id(&note_pool, source_id).await else {
            continue; // Go: 源笔记查不到就 continue
        };
        let content = tokio::fs::read_to_string(state.cfg().note_content_path(uid, source_id))
            .await
            .unwrap_or_default();
        let mut context = String::new();
        for v in &variations {
            context = extract_link_context(&content, v);
            if !context.is_empty() {
                break;
            }
        }
        let link_text: String = row.try_get("link_text").unwrap_or_default();
        let is_embed: i64 = row.try_get("is_embed").unwrap_or(0);
        items.push(item_value(&src_path, &link_text, &context, is_embed == 1));
    }
    if items.is_empty() {
        return Ok(Value::Null);
    }
    Ok(Value::Array(items))
}

/// outlinks：`path` 这篇笔记链接到了哪些笔记。对齐 `note_link_service.go:104-148`。
pub async fn get_outlinks(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    path: &str,
    path_hash: Option<&str>,
) -> Result<Value, FnsError> {
    let hash = match path_hash {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => encode_hash32(path),
    };
    let note_pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    // Go `GetByPathHash`：`vault_id = ? AND path_hash = ? AND action != 'delete'`
    // 查不到 → `code.ErrorNoteNotFound`（430）。
    let note = sqlx::query(
        "SELECT id FROM note WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1",
    )
    .bind(vault_id)
    .bind(&hash)
    .fetch_optional(&note_pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
    .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;
    let note_id: i64 = note.get("id");
    let content = tokio::fs::read_to_string(state.cfg().note_content_path(uid, note_id))
        .await
        .unwrap_or_default();

    let pool = state
        .db
        .note_link(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let rows = sqlx::query(
        "SELECT target_path, link_text, is_embed FROM note_link
         WHERE source_note_id = ? ORDER BY id",
    )
    .bind(note_id)
    .fetch_all(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let mut items: Vec<Value> = Vec::new();
    for row in rows {
        let target: String = row.try_get("target_path").unwrap_or_default();
        let link_text: String = row.try_get("link_text").unwrap_or_default();
        let is_embed: i64 = row.try_get("is_embed").unwrap_or(0);
        let context = extract_link_context(&content, &target);
        items.push(item_value(&target, &link_text, &context, is_embed == 1));
    }
    if items.is_empty() {
        return Ok(Value::Null);
    }
    Ok(Value::Array(items))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wiki_links_with_alias_and_embed() {
        let links = parse_wiki_links("a [[Note]] b [[Folder/N|别名]] c ![[img.png]]");
        assert_eq!(
            links,
            vec![
                WikiLink { path: "Note".into(), alias: "".into(), is_embed: false },
                WikiLink { path: "Folder/N".into(), alias: "别名".into(), is_embed: false },
                WikiLink { path: "img.png".into(), alias: "".into(), is_embed: true },
            ]
        );
    }

    #[test]
    fn wiki_links_dedup_by_path_and_embed() {
        let links = parse_wiki_links("[[a]] [[a]] ![[a]] ![[a]]");
        assert_eq!(links.len(), 2);
        assert!(!links[0].is_embed);
        assert!(links[1].is_embed);
    }

    #[test]
    fn path_variations_match_go() {
        assert_eq!(
            path_variations("projects/folder/note.md"),
            vec!["note", "folder/note", "projects/folder/note"]
        );
        assert_eq!(path_variations("note.md"), vec!["note"]);
        assert!(path_variations("").is_empty());
    }

    #[test]
    fn extracts_context_around_link() {
        let content = "abcdefghij [[Target]] klmnopqrst";
        let ctx = extract_link_context(content, "Target");
        assert!(ctx.contains("[[Target]]"), "ctx={ctx}");
        let long = "x".repeat(40) + "[[T]]" + &"y".repeat(40);
        let ctx = extract_link_context(&long, "T");
        assert!(ctx.starts_with("..."), "ctx={ctx}");
        assert!(ctx.ends_with("..."), "ctx={ctx}");
        assert_eq!(extract_link_context("no link here", "T"), "");
    }

    #[test]
    fn normalizes_and_rejects_paths() {
        assert_eq!(normalize_share_vault_path("./a/b"), "a/b");
        assert_eq!(normalize_share_vault_path("/a//b/./c"), "a/b/c");
        assert_eq!(normalize_share_vault_path("../a"), "");
        assert_eq!(normalize_share_vault_path(""), "");
        assert_eq!(normalize_share_vault_path("a\\b"), "a/b");
    }

    #[test]
    fn local_path_filter() {
        assert!(is_local_share_path("assets/a.png"));
        assert!(!is_local_share_path("https://x/a.png"));
        assert!(!is_local_share_path("//cdn/a.png"));
        assert!(!is_local_share_path("#heading"));
        assert!(!is_local_share_path("/abs/a.png"));
        assert!(!is_local_share_path("obsidian://open"));
        assert!(!is_local_share_path("data:image/png;base64,xx"));
    }

    #[test]
    fn candidates_are_relative_to_note_dir() {
        // 对齐 Go `buildSharePathCandidates`：先补「笔记所在目录 + 引用」，
        // 引用自身含 `/` 时再补一个 vault 根相对候选（`share_service.go:1256-1266`）。
        assert_eq!(
            build_share_path_candidates("Folder/Note.md", "assets/a.png"),
            vec!["Folder/assets/a.png", "assets/a.png"]
        );
        assert_eq!(
            build_share_path_candidates("Note.md", "assets/a.png"),
            vec!["assets/a.png"]
        );
        assert_eq!(
            build_share_path_candidates("Folder/Note.md", "other/b.png"),
            vec!["Folder/other/b.png", "other/b.png"]
        );
        // 无 `/` 的引用只出目录相对候选，不再补根相对候选。
        assert_eq!(
            build_share_path_candidates("Folder/Note.md", "a.png"),
            vec!["Folder/a.png"]
        );
        assert!(build_share_path_candidates("Folder/Note.md", "https://x/a.png").is_empty());
    }

    #[test]
    fn percent_decoded_candidate() {
        assert_eq!(
            build_share_path_candidates("Note.md", "img/foo%201.jpg"),
            vec!["img/foo 1.jpg"]
        );
    }

    #[test]
    fn extracts_file_refs_of_all_kinds() {
        let content = concat!(
            "![[a.png]]\n",
            "![alt](img/b.jpg)\n",
            "<img src=\"c.gif\">\n",
            "<video src='v.mp4'></video>\n",
            "![[d.png|300]]\n",
            "![[note#heading]]\n",
            "![x](https://remote/e.png)\n"
        );
        // 顺序对齐 Go `extractSharedNoteFileRefs`：四类正则**依次**遍历
        // （附件 → markdown 图片 → html img → html 媒体），不是文档顺序。
        let refs = extract_file_refs(content);
        assert_eq!(
            refs,
            vec!["a.png", "d.png", "note", "img/b.jpg", "c.gif", "v.mp4"]
        );
    }
}
