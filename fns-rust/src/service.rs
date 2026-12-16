//! 笔记 / 笔记库业务服务层：REST handler 与 MCP tool handler 共享。
//!
//! 语义对齐 Go `internal/service/note_service.go` 与 `vault_service.go`：
//! - 笔记正文**只落磁盘**（`content.txt`），DB `content` 列留空；
//! - `MustGetID` 语义：vault 不存在 → 420；
//! - `Get`：正常态 `action != 'delete'`，回收站 `action='delete' AND rename=0`；
//! - `ModifyOrCreate`：内容变化才刷新 mtime，版本号在更新时 `+1`，新建为 0；
//! - `UpdateDelete`：软删除，保留正文文件；
//! - `RecycleClear`：只把回收站行的 `rename` 置 2（不是物理删除，对齐 Go）。
//!
//! 这里只放「从库里取 / 往库里写 + 正文落盘」的核心逻辑，不构造任何 HTTP
//! 响应外壳；REST 与 MCP 各自把 [`NoteRecord`] / [`VaultRecord`] 映射成自己的
//! DTO 形状。

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::code::*;
use crate::hash::{encode_hash32, validate_path};
use crate::state::AppState;

fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 一条笔记记录（正文已按需从磁盘读入）。
#[derive(Debug, Clone)]
pub struct NoteRecord {
    pub id: i64,
    pub path: String,
    pub path_hash: String,
    pub content: String,
    pub content_hash: String,
    pub version: i64,
    pub ctime: i64,
    pub mtime: i64,
    pub size: i64,
    pub client_name: String,
    pub client_type: String,
    pub client_version: String,
    pub updated_timestamp: i64,
    /// DB 原始值（`YYYY-MM-DD HH:MM:SS`），缺失为 `None`。
    pub updated_at: Option<String>,
    pub created_at: Option<String>,
}

impl NoteRecord {
    /// Go `McpNoteDTO`（含正文，时间字段为字符串、零值转空串）。
    pub fn to_mcp_value(&self) -> Value {
        json!({
            "path": self.path,
            "pathHash": self.path_hash,
            "content": self.content,
            "contentHash": self.content_hash,
            "version": self.version,
            "ctime": self.ctime,
            "mtime": self.mtime,
            "size": self.size,
            "clientName": self.client_name,
            "clientType": self.client_type,
            "clientVersion": self.client_version,
            "lastTime": self.updated_timestamp,
            "updatedAt": self.updated_at.clone().unwrap_or_default(),
            "createdAt": self.created_at.clone().unwrap_or_default(),
        })
    }

    /// Go `McpNoteNoContentDTO`（列表用）。
    pub fn to_mcp_no_content(&self) -> Value {
        json!({
            "path": self.path,
            "pathHash": self.path_hash,
            "version": self.version,
            "ctime": self.ctime,
            "mtime": self.mtime,
            "size": self.size,
            "clientName": self.client_name,
            "clientType": self.client_type,
            "clientVersion": self.client_version,
            "lastTime": self.updated_timestamp,
            "updatedAt": self.updated_at.clone().unwrap_or_default(),
            "createdAt": self.created_at.clone().unwrap_or_default(),
        })
    }

    /// REST `GET /api/note` 的 data 形状（不含笔记主键）。
    ///
    /// `fileLinks` 固定为空对象，仅供无状态调用方（MCP）使用；REST 侧请用
    /// [`NoteRecord::to_rest_get_value_with_links`] 传入真实的 `![[...]]` 解析结果
    /// （对齐 Go `handler_note.go:85-99`）。
    pub fn to_rest_get_value(&self) -> Value {
        self.to_rest_get_value_with_links(json!({}))
    }

    /// 同上，但由调用方提供 `fileLinks` 映射（Go `NoteWithFileLinksResponse.FileLinks`，
    /// `internal/dto/note_dto.go:286`，`map[string]string`）。
    pub fn to_rest_get_value_with_links(&self, file_links: Value) -> Value {
        json!({
            "path": self.path,
            "pathHash": self.path_hash,
            "content": self.content,
            "contentHash": self.content_hash,
            "fileLinks": file_links,
            "version": self.version,
            "ctime": self.ctime,
            "mtime": self.mtime,
            "lastTime": self.updated_timestamp,
            "updatedAt": self.updated_at.clone().map(Value::String).unwrap_or(Value::Null),
            "createdAt": self.created_at.clone().map(Value::String).unwrap_or(Value::Null),
        })
    }

    /// REST `POST /api/note` 的 data 形状。
    pub fn to_rest_post_value(&self) -> Value {
        json!({
            "id": self.id,
            "path": self.path,
            "pathHash": self.path_hash,
            "content": self.content,
            "contentHash": self.content_hash,
            "version": self.version,
            "ctime": self.ctime,
            "mtime": self.mtime,
            "size": self.size,
            "clientName": self.client_name,
            "clientType": self.client_type,
            "clientVersion": self.client_version,
            "lastTime": self.updated_timestamp,
            "updatedAt": self.updated_at.clone().map(Value::String).unwrap_or(Value::Null),
            "createdAt": self.created_at.clone().map(Value::String).unwrap_or(Value::Null),
        })
    }
}

/// 一次笔记写入的参数（REST body / MCP 参数归一化后共用）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertReq {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub path_hash: String,
    #[serde(default)]
    pub base_hash: String,
    #[serde(default)]
    pub base_hash_missing: bool,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub create_only: bool,
}


// ---------------------------------------------------------------------------
// Frontmatter（对齐 Go `pkg/util/frontmatter.go`）
// ---------------------------------------------------------------------------

/// YAML 映射键按字典序递归重排。
///
/// Go 的 `yaml.Marshal` 对 `map` 输出**有序**键；`serde_yaml::Mapping` 保留插入序，
/// 直接序列化会与 Go 逐字节不一致，因此输出前统一排序。
fn sort_yaml(value: &serde_yaml::Value) -> serde_yaml::Value {
    use serde_yaml::Value as Y;
    match value {
        Y::Mapping(m) => {
            let mut pairs: Vec<(&serde_yaml::Value, &serde_yaml::Value)> = m.iter().collect();
            pairs.sort_by(|a, b| match (a.0, b.0) {
                (Y::String(x), Y::String(y)) => x.cmp(y),
                _ => std::cmp::Ordering::Equal,
            });
            let mut out = serde_yaml::Mapping::new();
            for (k, v) in pairs {
                out.insert(k.clone(), sort_yaml(v));
            }
            Y::Mapping(out)
        }
        Y::Sequence(s) => Y::Sequence(s.iter().map(sort_yaml).collect()),
        other => other.clone(),
    }
}

/// 拆出 frontmatter（YAML 映射）与正文。无 frontmatter 时映射为空。
///
/// 分隔符规则与 Go `ParseFrontmatter` 一致：内容以 `---\n` / `---\r\n` 开头，
/// 结束分隔符为前面带换行的 `\n---`。
pub fn parse_frontmatter(content: &str) -> (serde_yaml::Mapping, String) {
    let prefix_len = if content.starts_with("---\n") {
        4
    } else if content.starts_with("---\r\n") {
        5
    } else {
        return (serde_yaml::Mapping::new(), content.to_string());
    };
    let rest = &content[prefix_len..];
    let idx = match rest.find("\n---") {
        Some(i) => i,
        None => return (serde_yaml::Mapping::new(), content.to_string()),
    };
    // 结束分隔符前可能有 \r
    let yaml_end = if idx > 0 && rest.as_bytes()[idx - 1] == b'\r' {
        idx - 1
    } else {
        idx
    };
    let yaml_text = &rest[..yaml_end];

    let after = &rest[idx + 1..];
    let closing_len = if after.starts_with("---\r\n") {
        5
    } else if after.starts_with("---\n") {
        4
    } else if after == "---" {
        3
    } else {
        return (serde_yaml::Mapping::new(), content.to_string());
    };
    let body = rest[idx + 1 + closing_len..].to_string();

    let map = match serde_yaml::from_str::<serde_yaml::Value>(yaml_text) {
        Ok(serde_yaml::Value::Mapping(m)) => m,
        Ok(serde_yaml::Value::Null) | Err(_) => serde_yaml::Mapping::new(),
        Ok(_) => serde_yaml::Mapping::new(),
    };
    (map, body)
}

/// 用 frontmatter + 正文重建内容，对齐 Go `ReconstructContent`。
pub fn reconstruct_content(map: &serde_yaml::Mapping, body: &str) -> String {
    if map.is_empty() {
        return body.to_string();
    }
    let sorted = sort_yaml(&serde_yaml::Value::Mapping(map.clone()));
    match serde_yaml::to_string(&sorted) {
        Ok(yaml) => {
            // serde_yaml 已以换行结尾；Go 亦为 `---\n<yaml>---\n<body>`。
            let mut out = String::from("---\n");
            out.push_str(&yaml);
            out.push_str("---\n");
            out.push_str(body);
            out
        }
        Err(_) => body.to_string(),
    }
}

/// MCP `note_patch_frontmatter`：更新 / 删除 frontmatter 字段后走 `upsert_note`。
pub async fn patch_frontmatter(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    path: &str,
    updates: &serde_json::Map<String, Value>,
    remove: &[String],
    client_type: &str,
) -> Result<NoteRecord, FnsError> {
    let existing = get_note(state, uid, vault, path, None, false).await?;
    let (mut map, body) = parse_frontmatter(&existing.content);

    for (k, v) in updates {
        let yv = serde_yaml::to_value(v)
            .unwrap_or(serde_yaml::Value::Null);
        map.insert(serde_yaml::Value::String(k.clone()), yv);
    }
    for k in remove {
        map.remove(serde_yaml::Value::String(k.clone()));
    }

    let new_content = reconstruct_content(&map, &body);
    let req = UpsertReq {
        path: path.to_string(),
        path_hash: String::new(),
        base_hash: String::new(),
        base_hash_missing: true,
        content_hash: encode_hash32(&new_content),
        content: new_content,
        ctime: existing.ctime,
        mtime: now_millis(),
        create_only: false,
    };
    upsert_note(state, uid, vault, client_type, &req).await
}

/// `vault` 名 → `vault.id`，对齐 Go `VaultService.MustGetID`（缺失 420）。
pub async fn resolve_vault_id(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
) -> Result<i64, FnsError> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(vault)
        .fetch_optional(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    row.map(|r| r.get::<i64, _>("id"))
        .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, ""))
}

/// 读一条笔记（不读正文），`is_recycle` 决定可见性条件。
async fn fetch_note_row(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    path_hash: &str,
    is_recycle: bool,
) -> Result<Option<NoteRecord>, FnsError> {
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let sql = if is_recycle {
        "SELECT id, path, path_hash, content_hash, version, size, ctime, mtime,
                client_name, client_type, client_version, updated_timestamp, updated_at, created_at
         FROM note WHERE vault_id = ? AND path_hash = ? AND action = 'delete' AND rename = 0 LIMIT 1"
    } else {
        "SELECT id, path, path_hash, content_hash, version, size, ctime, mtime,
                client_name, client_type, client_version, updated_timestamp, updated_at, created_at
         FROM note WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1"
    };
    let row = sqlx::query(sql)
        .bind(vault_id)
        .bind(path_hash)
        .fetch_optional(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(row.map(|r| NoteRecord {
        id: r.get("id"),
        path: r.get("path"),
        path_hash: r.get("path_hash"),
        content: String::new(),
        content_hash: r.get("content_hash"),
        version: r.get("version"),
        ctime: r.get("ctime"),
        mtime: r.get("mtime"),
        size: r.get("size"),
        client_name: r.try_get("client_name").unwrap_or_default(),
        client_type: r.try_get("client_type").unwrap_or_default(),
        client_version: r.try_get("client_version").unwrap_or_default(),
        updated_timestamp: r.get("updated_timestamp"),
        updated_at: r.try_get("updated_at").ok().flatten(),
        created_at: r.try_get("created_at").ok().flatten(),
    }))
}

/// 正文从磁盘读取。
pub async fn read_content(
    state: &Arc<AppState>,
    uid: i64,
    note_id: i64,
) -> Result<String, FnsError> {
    tokio::fs::read_to_string(state.cfg().note_content_path(uid, note_id))
        .await
        .map_err(|e| {
            FnsError::app_with_details(
                ERR_SERVER_INTERNAL,
                "",
                vec![format!("note content file: {e}")],
            )
        })
}

/// `GET /api/note` / MCP `note_get`：取笔记 + 正文。
pub async fn get_note(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: Option<&str>,
    is_recycle: bool,
) -> Result<NoteRecord, FnsError> {
    let path_hash = match path_hash {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => encode_hash32(path),
    };
    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let mut record = fetch_note_row(state, uid, vault_id, &path_hash, is_recycle)
        .await?
        .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;
    record.content = read_content(state, uid, record.id).await?;
    Ok(record)
}

/// 列表查询参数。
#[derive(Debug, Clone, Default)]
pub struct ListQuery {
    pub keyword: String,
    pub is_recycle: bool,
    pub page: i64,
    pub page_size: i64,
    pub paths: Vec<String>,
    pub sort_by: String,
    pub sort_order: String,
}

fn order_clause(sort_by: &str, sort_order: &str) -> &'static str {
    let field = match sort_by.trim() {
        "ctime" => "ctime",
        "path" => "path",
        _ => "mtime",
    };
    let dir = match sort_order.trim() {
        "asc" => "asc",
        _ => "desc",
    };
    match (field, dir) {
        ("ctime", "asc") => "ctime asc",
        ("ctime", _) => "ctime desc",
        ("path", "asc") => "path asc",
        ("path", _) => "path desc",
        ("mtime", "asc") => "mtime asc",
        _ => "mtime desc",
    }
}

/// `GET /api/notes` / MCP `note_list`：返回 (记录, totalRows)。
pub async fn list_notes(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    q: &ListQuery,
) -> Result<(Vec<NoteRecord>, i64), FnsError> {
    list_notes_with_mode(state, uid, vault, q, "").await
}

/// 同上，但显式指定 `searchMode`（Go `dto.NoteListRequest.SearchMode`）。
///
/// `search_mode == "content"` 且有 `keyword` 时走 [`crate::fts`] 全文检索，
/// 对齐 Go `note_repository.go:673-698`（List）/`:802`（ListCount）的分支。
///
/// 说明：`src/mcp.rs` 的 `note_list` 工具虽然 schema 里声明了 `searchMode`，
/// 但 dispatch 侧没有读取（属其它 worker 的文件，本次不改），因此它仍走
/// [`list_notes`] 的路径 LIKE 行为；接入只需改一行调用本函数。
pub async fn list_notes_with_mode(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    q: &ListQuery,
    search_mode: &str,
) -> Result<(Vec<NoteRecord>, i64), FnsError> {
    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let page = if q.page > 0 { q.page } else { 1 };
    let page_size = if q.page_size <= 0 {
        10
    } else if q.page_size > 100 {
        100
    } else {
        q.page_size
    };
    let offset = if page > 1 { (page - 1) * page_size } else { 0 };

    let visible = if q.is_recycle {
        "vault_id = ? AND action = 'delete' AND rename = 0"
    } else {
        "vault_id = ? AND action != 'delete'"
    };
    let order = order_clause(&q.sort_by, &q.sort_order);

    // 对齐 Go `note_repository.go:673-698`：只有 `searchMode == "content"` 且
    // FTS 可用时才走全文检索，其余情况仍是 `path LIKE`。
    let mut fts_total: Option<i64> = None;
    let (where_sql, bind_keyword, bind_paths) = if !q.paths.is_empty() {
        let marks = vec!["?"; q.paths.len()].join(",");
        (format!("{visible} AND path IN ({marks})"), None, Some(q.paths.clone()))
    } else if !q.keyword.is_empty() && search_mode == "content" {
        let ids = crate::fts::search_ids(
            state,
            uid,
            vault_id,
            &q.keyword,
            q.is_recycle,
            &q.sort_by,
            &q.sort_order,
            page_size,
            offset,
        )
        .await?;
        fts_total = Some(
            crate::fts::search_count(state, uid, vault_id, &q.keyword, q.is_recycle).await?,
        );
        if ids.is_empty() {
            return Ok((Vec::new(), fts_total.unwrap_or(0)));
        }
        let marks = vec!["?"; ids.len()].join(",");
        (format!("{visible} AND id IN ({marks})"), None, Some(
            ids.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
        ))
    } else if !q.keyword.is_empty() {
        (
            format!("{visible} AND path LIKE ?"),
            Some(format!("%{}%", q.keyword)),
            None,
        )
    } else {
        (visible.to_string(), None, None)
    };

    let count_sql = format!("SELECT COUNT(*) AS c FROM note WHERE {where_sql}");
    let mut count_q = sqlx::query(&count_sql).bind(vault_id);
    if let Some(k) = &bind_keyword {
        count_q = count_q.bind(k);
    }
    if let Some(ps) = &bind_paths {
        for p in ps {
            // FTS 分支的 ids 已以字符串形式携带（`id IN (...)` 用），
            // SQLite 会把 '123' 与整数列隐式比较，语义不变。
            count_q = count_q.bind(p);
        }
    }
    let total_rows: i64 = match fts_total {
        Some(t) => t,
        None => count_q
            .fetch_one(&pool)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
            .get("c"),
    };

    let list_sql = format!(
        "SELECT id, path, path_hash, content_hash, version, size, ctime, mtime,
                client_name, client_type, client_version, updated_timestamp,
                strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt,
                strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt
         FROM note WHERE {where_sql} ORDER BY {order} LIMIT ? OFFSET ?"
    );
    let mut list_q = sqlx::query(&list_sql).bind(vault_id);
    if let Some(k) = &bind_keyword {
        list_q = list_q.bind(k);
    }
    if let Some(ps) = &bind_paths {
        for p in ps {
            list_q = list_q.bind(p);
        }
    }
    list_q = list_q.bind(page_size).bind(offset);
    let rows = list_q
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let list = rows
        .into_iter()
        .map(|r| NoteRecord {
            id: r.get("id"),
            path: r.get("path"),
            path_hash: r.get("path_hash"),
            content: String::new(),
            content_hash: r.get("content_hash"),
            version: r.get("version"),
            ctime: r.get("ctime"),
            mtime: r.get("mtime"),
            size: r.get("size"),
            client_name: r.try_get("client_name").unwrap_or_default(),
            client_type: r.try_get("client_type").unwrap_or_default(),
            client_version: r.try_get("client_version").unwrap_or_default(),
            updated_timestamp: r.get("updated_timestamp"),
            updated_at: r.try_get("updated_fmt").ok().flatten(),
            created_at: r.try_get("created_fmt").ok().flatten(),
        })
        .collect();

    Ok((list, total_rows))
}

/// 写入正文文件（含父目录创建）。
pub async fn write_content(
    state: &Arc<AppState>,
    uid: i64,
    note_id: i64,
    content: &str,
) -> Result<(), FnsError> {
    let path = state.cfg().note_content_path(uid, note_id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| {
                FnsError::with_details(ERR_SERVER_INTERNAL, format!("mkdir: {e}"))
            })?;
    }
    tokio::fs::write(&path, content.as_bytes())
        .await
        .map_err(|e| {
            FnsError::with_details(ERR_SERVER_INTERNAL, format!("write content: {e}"))
        })?;
    Ok(())
}

/// `POST /api/note` / MCP `note_create_or_update`：upinsert + 正文落盘 + 历史调度。
pub async fn upsert_note(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    client_type: &str,
    req: &UpsertReq,
) -> Result<NoteRecord, FnsError> {
    if req.path.is_empty() {
        return Err(validation_error(&["path"], false));
    }
    if !validate_path(&req.path) {
        return Err(FnsError::new(ERR_INVALID_PATH));
    }

    let path_hash = if req.path_hash.is_empty() {
        encode_hash32(&req.path)
    } else {
        req.path_hash.clone()
    };
    let content_hash = if req.content_hash.is_empty() {
        encode_hash32(&req.content)
    } else {
        req.content_hash.clone()
    };
    let mtime_in = if req.mtime == 0 { now_millis() } else { req.mtime };
    let ctime_in = if req.ctime == 0 { mtime_in } else { req.ctime };

    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let existing = sqlx::query(
        "SELECT id, content_hash, version, ctime, created_at, client_name, client_type, client_version
         FROM note WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1",
    )
    .bind(vault_id)
    .bind(&path_hash)
    .fetch_optional(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    if existing.is_some() && req.create_only {
        return Err(FnsError::app(ERR_NOTE_EXIST, ""));
    }

    if state.cfg().rest_basehash_conflict {
        if let Some(row) = &existing {
            let old_hash: String = row.get("content_hash");
            if !req.base_hash_missing && !req.base_hash.is_empty() && req.base_hash != old_hash {
                return Err(FnsError::new(ERR_NOTE_CONFLICT));
            }
        }
    }

    let size = req.content.as_bytes().len() as i64;
    let now_ts = now_millis();
    let now_s = now_str();
    // 新建/修改判定要在 `existing` 被 move 进 match 之前取出（同步日志用）。
    let is_new = existing.is_none();

    let (id, version, ctime, mtime, updated_ts, created_at, client_name, db_client_type, client_version) =
        match existing {
            Some(row) => {
                let id: i64 = row.get("id");
                let old_hash: String = row.get("content_hash");
                let old_version: i64 = row.get("version");
                let old_ctime: i64 = row.get("ctime");
                let existing_created_at: Option<String> =
                    row.try_get("created_at").ok().flatten();
                let client_name: String = row.try_get("client_name").unwrap_or_default();
                let client_version: String =
                    row.try_get("client_version").unwrap_or_default();
                let mut mtime = mtime_in;
                if content_hash != old_hash {
                    mtime = now_millis();
                }
                let version = old_version + 1;
                sqlx::query(
                    "UPDATE note SET path = ?, action = 'modify', content_hash = ?, size = ?,
                     mtime = ?, version = ?, updated_timestamp = ?, updated_at = ?,
                     client_type = ?, client_version = ? WHERE id = ?",
                )
                .bind(&req.path)
                .bind(&content_hash)
                .bind(size)
                .bind(mtime)
                .bind(version)
                .bind(now_ts)
                .bind(&now_s)
                .bind(client_type)
                .bind("")
                .bind(id)
                .execute(&pool)
                .await
                .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
                (
                    id,
                    version,
                    old_ctime,
                    mtime,
                    now_ts,
                    existing_created_at.unwrap_or_else(|| now_s.clone()),
                    client_name,
                    client_type.to_string(),
                    client_version,
                )
            }
            None => {
                let res = sqlx::query(
                    "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
                     content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime, mtime,
                     updated_timestamp, created_at, updated_at, client_type, client_version)
                     VALUES (?, 'create', 0, 0, ?, ?, '', ?, '', '', 0, '', ?, ?, ?, ?, ?, ?, ?, '')",
                )
                .bind(vault_id)
                .bind(&req.path)
                .bind(&path_hash)
                .bind(&content_hash)
                .bind(size)
                .bind(ctime_in)
                .bind(mtime_in)
                .bind(now_ts)
                .bind(&now_s)
                .bind(&now_s)
                .bind(client_type)
                .execute(&pool)
                .await
                .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
                (
                    res.last_insert_rowid(),
                    0i64,
                    ctime_in,
                    mtime_in,
                    now_ts,
                    now_s.clone(),
                    String::new(),
                    client_type.to_string(),
                    String::new(),
                )
            }
        };

    write_content(state, uid, id, &req.content).await?;
    crate::history::schedule(state.clone(), uid, id);

    // P0-12/P0-13 写路径副作用：正文落盘之后维护 FTS 索引与 note_link。
    // 对齐 Go `note_repository.go:385`/`:454`（`upsertFTS`，在
    // `SaveContentToFile` 之后）与 `note_service.go:465`/`:507`
    // （`UpdateNoteLinks`，同一处写路径）。
    // 与 Go 一样是**异步**（Go 是 `go s.UpdateNoteLinks(...)` + Bleve 攒批队列）：
    // 写路径不能被索引维护拖慢（历史快照的延迟定时器、WS ack 时延都受它影响）。
    // 任务体按 note_id 重读库里的 path 与磁盘上的 content.txt，因此并发乱序
    // 也不会把旧内容写回索引。
    crate::fts::spawn_reindex(state, uid, id, vault_id);
    crate::links::spawn_update_links(state, uid, id, vault_id);

    // 同步日志（写路径联动）：
    // - 新建 → `create` / changed_fields 空（Go `note_service.go:500-502`）；
    // - 修改 → `modify` / `content,mtime`（Go `note_service.go:458-460`）。
    // best-effort：失败只告警，不影响本次写入结果（Go `sync_log_service.go:132-140`）。
    // 注：Go 还有一条「内容未变、仅 mtime 变」的分支（`note_service.go:422-424`），
    // 只在 WS 的 mtimeCheck 路径可达，`upsert_note` 没有这条分支。
    if is_new {
        crate::sync_log::record(
            state,
            uid,
            vault_id,
            crate::sync_log::TYPE_NOTE,
            crate::sync_log::ACTION_CREATE,
            "",
            &req.path,
            &path_hash,
            client_type,
            size,
        );
    } else {
        crate::sync_log::record(
            state,
            uid,
            vault_id,
            crate::sync_log::TYPE_NOTE,
            crate::sync_log::ACTION_MODIFY,
            "content,mtime",
            &req.path,
            &path_hash,
            client_type,
            size,
        );
    }

    // 写路径副作用：库内计数/体积汇总（Go `note_service.go` 写成功后刷 vault 统计）。
    crate::effects::schedule_count_size_sum(state.clone(), uid, vault_id);

    // 写路径副作用：维护 note.fid（Go `EnsurePathFID`，`note_service.go:721/754`）。
    // 异步 spawn 以免阻塞写路径（Go 亦为 goroutine）；失败只记日志，不影响写入结果。
    {
        let st = state.clone();
        tokio::spawn(async move {
            crate::folder::after_note_write(st, uid, vault_id, id, None).await;
        });
    }

    // P0-3：写成功后广播 `NoteSyncModify` 给该 uid 的其它 WS 连接。
    // 对齐 Go `handler_note.go:263` 的 `h.WSS.BroadcastToUser(uid, ..., "NoteSyncModify")`
    // 与 `pkg/app/websocket.go:1860` 的 `BroadcastToUser`（`Action|Res` 帧）。
    // REST 调用方本身不是 WS 连接 → exclude=None（扇出到该 uid 的所有连接）。
    // 消息形状复用 `crate::ws::note_sync_modify_data`，与 WS 下行完全一致（不写两套）。
    crate::ws::broadcast_to_user(
        state,
        uid,
        crate::ws::ACT_NOTE_SYNC_MODIFY,
        vault,
        crate::ws::note_sync_modify_data(
            &req.path,
            &path_hash,
            &req.content,
            &content_hash,
            ctime,
            mtime,
            updated_ts,
        ),
        None,
    )
    .await;

    Ok(NoteRecord {
        id,
        path: req.path.clone(),
        path_hash,
        content: req.content.clone(),
        content_hash,
        version,
        ctime,
        mtime,
        size,
        client_name,
        client_type: db_client_type,
        client_version,
        updated_timestamp: updated_ts,
        updated_at: Some(now_s),
        created_at: Some(created_at),
    })
}

/// `NoteDelete` / MCP `note_delete`：软删除（保留正文），返回删除后的记录。
pub async fn soft_delete_note(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: Option<&str>,
    client_type: &str,
) -> Result<NoteRecord, FnsError> {
    let hash = match path_hash {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => encode_hash32(path),
    };
    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let mut record = fetch_note_row(state, uid, vault_id, &hash, false)
        .await?
        .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let now = now_millis();
    sqlx::query(
        "UPDATE note SET action = 'delete', rename = 0, client_type = ?,
         mtime = ?, updated_timestamp = ? WHERE id = ?",
    )
    .bind(client_type)
    .bind(record.mtime)
    .bind(now)
    .bind(record.id)
    .execute(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    crate::history::schedule(state.clone(), uid, record.id);
    // 对齐 Go `note_repository.go:574`（`Delete` 里 `r.deleteFTS(id, vaultID, uid)`）。
    crate::fts::spawn_delete(state, uid, record.id);
    // 同步日志：软删除（Go `note_service.go:568-570`）。
    crate::sync_log::record(
        state,
        uid,
        vault_id,
        crate::sync_log::TYPE_NOTE,
        crate::sync_log::ACTION_SOFT_DELETE,
        "",
        &record.path,
        &record.path_hash,
        client_type,
        record.size,
    );
    // 分享联动：笔记进回收站 → 撤掉该笔记的在用分享（Go `share_service` 随删除撤销）。
    if let Ok(pool) = state.db.share(uid).await {
        let _ = sqlx::query("UPDATE user_share SET status=2, updated_at=? WHERE uid=? AND res_type='note' AND res_id=? AND status=1")
            .bind(now_str()).bind(uid).bind(record.id).execute(&pool).await;
    }
    // 写路径副作用：库内计数/体积汇总。
    crate::effects::schedule_count_size_sum(state.clone(), uid, vault_id);
    record.updated_timestamp = now;
    record.client_type = client_type.to_string();
    Ok(record)
}

/// `NoteRestore` / MCP `note_restore`：回收站 → `action='modify'`。
pub async fn restore_note(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: Option<&str>,
    client_type: &str,
) -> Result<NoteRecord, FnsError> {
    let hash = match path_hash {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => encode_hash32(path),
    };
    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let mut record = fetch_note_row(state, uid, vault_id, &hash, true)
        .await?
        .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;
    if record.version < 0 {
        return Err(FnsError::app(ERR_NOTE_NOT_FOUND, ""));
    }
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let now = now_millis();
    let now_s = now_str();
    sqlx::query(
        "UPDATE note SET action = 'modify', rename = 0, client_type = ?,
         mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(client_type)
    .bind(now)
    .bind(now)
    .bind(&now_s)
    .bind(record.id)
    .execute(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    record.content = read_content(state, uid, record.id).await.unwrap_or_default();
    record.mtime = now;
    record.updated_timestamp = now;
    record.updated_at = Some(now_s);
    record.client_type = client_type.to_string();
    crate::history::schedule(state.clone(), uid, record.id);
    // 对齐 Go `note_service.go:638`：恢复后重跑 `UpdateNoteLinks`；同时把正文
    // 重新灌回 FTS 索引（Go 侧走 `UpdateDelete`→`Update`→`upsertFTS`）。
    crate::fts::spawn_reindex(state, uid, record.id, vault_id);
    crate::links::spawn_update_links(state, uid, record.id, vault_id);
    // 同步日志：从回收站恢复（Go `note_service.go:624-626`）。
    crate::sync_log::record(
        state,
        uid,
        vault_id,
        crate::sync_log::TYPE_NOTE,
        crate::sync_log::ACTION_RESTORE,
        "",
        &record.path,
        &record.path_hash,
        client_type,
        record.size,
    );
    // 写路径副作用：库内计数/体积汇总。
    crate::effects::schedule_count_size_sum(state.clone(), uid, vault_id);
    Ok(record)
}

/// `NoteRename` / MCP `note_rename`：旧路径软删除（rename=1），新路径复用/新建。
pub async fn rename_note(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    old_path: &str,
    new_path: &str,
    client_type: &str,
) -> Result<(NoteRecord, NoteRecord), FnsError> {
    let old_hash = encode_hash32(old_path);
    let new_hash = encode_hash32(new_path);
    let new_path = new_path.to_string();
    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let target = sqlx::query(
        "SELECT id, action, fid, path, path_hash, content_hash, version, size, ctime, mtime,
                updated_timestamp, client_name, client_type, client_version, updated_at, created_at
         FROM note WHERE vault_id = ? AND path_hash = ? LIMIT 1",
    )
    .bind(vault_id)
    .bind(&new_hash)
    .fetch_optional(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    if let Some(t) = &target {
        let action: String = t.get("action");
        if action != "delete" {
            return Err(FnsError::app(ERR_NOTE_EXIST, ""));
        }
    }

    let old = sqlx::query(
        "SELECT id, action, fid, path, path_hash, content_hash, version, size, ctime, mtime,
                updated_timestamp, client_name, client_type, client_version, updated_at, created_at
         FROM note WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1",
    )
    .bind(vault_id)
    .bind(&old_hash)
    .fetch_optional(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
    .ok_or_else(|| FnsError::app(ERR_NOTE_NOT_FOUND, ""))?;

    let old_id: i64 = old.get("id");
    let old_fid: i64 = old.get("fid");
    let old_content_hash: String = old.get("content_hash");
    let old_version: i64 = old.get("version");
    let old_ctime: i64 = old.get("ctime");
    let old_mtime: i64 = old.get("mtime");
    let old_size: i64 = old.get("size");
    let old_path_db: String = old.get("path");
    let old_path_hash_db: String = old.get("path_hash");
    let old_content = read_content(state, uid, old_id).await.unwrap_or_default();

    let now = now_millis();
    let now_s = now_str();

    sqlx::query(
        "UPDATE note SET action = 'delete', rename = 1, client_type = ?,
         updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(client_type)
    .bind(now)
    .bind(&now_s)
    .bind(old_id)
    .execute(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let (new_id, new_ctime, new_size) = if let Some(t) = &target {
        let tid: i64 = t.get("id");
        let t_ctime: i64 = t.get("ctime");
        let t_size: i64 = t.get("size");
        sqlx::query(
            "UPDATE note SET action = 'create', rename = 0, path = ?, path_hash = ?,
             content_hash = ?, version = ?, mtime = ?, client_type = ?,
             updated_timestamp = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&new_path)
        .bind(&new_hash)
        .bind(&old_content_hash)
        .bind(old_version)
        .bind(old_mtime)
        .bind(client_type)
        .bind(now)
        .bind(&now_s)
        .bind(tid)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        write_content(state, uid, tid, &old_content).await?;
        (tid, t_ctime, t_size)
    } else {
        let res = sqlx::query(
            "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
             content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime,
             mtime, updated_timestamp, created_at, updated_at, client_type, client_version)
             VALUES (?, 'create', 0, ?, ?, ?, '', ?, '', '', ?, '', 0, ?, ?, ?, ?, ?, ?, '')",
        )
        .bind(vault_id)
        .bind(old_fid)
        .bind(&new_path)
        .bind(&new_hash)
        .bind(&old_content_hash)
        .bind(old_version)
        .bind(old_ctime)
        .bind(old_mtime)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .bind(client_type)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        let id = res.last_insert_rowid();
        write_content(state, uid, id, &old_content).await?;
        (id, old_ctime, 0)
    };

    crate::history::schedule(state.clone(), uid, old_id);
    crate::history::schedule(state.clone(), uid, new_id);

    // 对齐 Go：`Rename`（`note_service.go:653`）内部两次 `noteRepo.Update`
    // → `upsertFTS`（`note_repository.go:454`），旧行 path 变、新行 path 变，
    // 两条都要重灌索引（旧行 `action=delete`，检索侧会按 action 过滤掉）。
    crate::fts::spawn_reindex(state, uid, old_id, vault_id);
    crate::fts::spawn_reindex(state, uid, new_id, vault_id);

    // 分享联动：重命名要迁移分享记录到新笔记 id（Go `share_service` 随重命名迁移）。
    if let Ok(pool) = state.db.share(uid).await {
        let _ = sqlx::query("UPDATE user_share SET res_id=?, updated_at=? WHERE uid=? AND res_type='note' AND res_id=? AND status=1")
            .bind(new_id).bind(now_str()).bind(uid).bind(old_id).execute(&pool).await;
    }
    // 写路径副作用：库内计数/体积汇总。
    crate::effects::schedule_count_size_sum(state.clone(), uid, vault_id);

    // 写路径副作用：重命名后重算 fid 并清理旧路径的空父目录
    // （Go `note_service.go:721/754/768` 的 SyncResourceFID + CleanupEmptyAncestors）。
    {
        let st = state.clone();
        let old_p = old_path.to_string();
        tokio::spawn(async move {
            crate::folder::after_note_write(st, uid, vault_id, new_id, Some(&old_p)).await;
        });
    }

    let old_note = NoteRecord {
        id: old_id,
        path: old_path_db,
        path_hash: old_path_hash_db,
        content: old_content.clone(),
        content_hash: old_content_hash.clone(),
        version: old_version,
        ctime: old_ctime,
        mtime: old_mtime,
        size: old_size,
        client_name: old.try_get("client_name").unwrap_or_default(),
        client_type: client_type.to_string(),
        client_version: old.try_get("client_version").unwrap_or_default(),
        updated_timestamp: now,
        updated_at: Some(now_s.clone()),
        created_at: old.try_get("created_at").ok().flatten(),
    };
    let new_note = NoteRecord {
        id: new_id,
        path: new_path,
        path_hash: new_hash,
        content: old_content,
        content_hash: old_content_hash,
        version: old_version,
        ctime: new_ctime,
        mtime: old_mtime,
        size: new_size,
        client_name: old_note.client_name.clone(),
        client_type: client_type.to_string(),
        client_version: old_note.client_version.clone(),
        updated_timestamp: now,
        updated_at: Some(now_s),
        created_at: Some(now_str()),
    };
    // 同步日志：重命名（Go `note_service.go:762-764`），记的是**新**笔记的
    // path / pathHash / size，changed_fields 为 `path`。
    crate::sync_log::record(
        state,
        uid,
        vault_id,
        crate::sync_log::TYPE_NOTE,
        crate::sync_log::ACTION_RENAME,
        "path",
        &new_note.path,
        &new_note.path_hash,
        client_type,
        new_note.size,
    );
    Ok((old_note, new_note))
}

/// `RecycleClear` / MCP `note_recycle_clear`：回收站行 `rename = 2`（非物理删除）。
pub async fn recycle_clear(
    state: &Arc<AppState>,
    uid: i64,
    vault: &str,
    path: &str,
) -> Result<(), FnsError> {
    let vault_id = resolve_vault_id(state, uid, vault).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let now = now_millis();
    let now_s = now_str();
    // Go `note_service.go:1348-1362`：先捕获待彻底删除的条目（日志要逐条记）。
    let cleared: Vec<(String, String, i64)> = {
        let sql = if path.is_empty() {
            "SELECT path, path_hash, size FROM note
             WHERE vault_id = ? AND action = 'delete' AND rename = 0"
        } else {
            "SELECT path, path_hash, size FROM note
             WHERE vault_id = ? AND action = 'delete' AND rename = 0 AND path_hash = ?"
        };
        let mut q = sqlx::query(sql).bind(vault_id);
        if !path.is_empty() {
            q = q.bind(encode_hash32(path));
        }
        q.fetch_all(&pool)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
            .iter()
            .map(|r| {
                (
                    r.try_get::<String, _>("path").unwrap_or_default(),
                    r.try_get::<String, _>("path_hash").unwrap_or_default(),
                    r.try_get::<i64, _>("size").unwrap_or(0),
                )
            })
            .collect()
    };
    if path.is_empty() {
        sqlx::query(
            "UPDATE note SET rename = 2, updated_timestamp = ?, updated_at = ?
             WHERE vault_id = ? AND action = 'delete' AND rename = 0",
        )
        .bind(now)
        .bind(&now_s)
        .bind(vault_id)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    } else {
        sqlx::query(
            "UPDATE note SET rename = 2, updated_timestamp = ?, updated_at = ?
             WHERE vault_id = ? AND action = 'delete' AND rename = 0 AND path_hash = ?",
        )
        .bind(now)
        .bind(&now_s)
        .bind(vault_id)
        .bind(encode_hash32(path))
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    }
    // 同步日志：清空回收站 = 逐条 `delete`（Go `note_service.go:1371-1376`）。
    //
    // 已知偏差：Go 记的是 `s.clientType`；本函数签名里没有 client_type（只有 MCP
    // `note_recycle_clear` 调用它，而 `src/mcp.rs` 不在本 worker 可改范围内），
    // 因此这里写空串。
    for (p, ph, sz) in cleared {
        crate::sync_log::record(
            state,
            uid,
            vault_id,
            crate::sync_log::TYPE_NOTE,
            crate::sync_log::ACTION_DELETE,
            "",
            &p,
            &ph,
            "",
            sz,
        );
    }
    // 写路径副作用：库内计数/体积汇总。
    crate::effects::schedule_count_size_sum(state.clone(), uid, vault_id);
    Ok(())
}

// ---------------------------------------------------------------------------
// vault
// ---------------------------------------------------------------------------

/// 笔记库记录（DTO 形状对齐 Go `VaultDTO`）。
#[derive(Debug, Clone)]
pub struct VaultRecord {
    pub id: i64,
    pub name: String,
    pub note_count: i64,
    pub note_size: i64,
    pub file_count: i64,
    pub file_size: i64,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

impl VaultRecord {
    pub fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "vault": self.name,
            "noteCount": self.note_count,
            "noteSize": self.note_size,
            "fileCount": self.file_count,
            "fileSize": self.file_size,
            "size": self.note_size + self.file_size,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        })
    }
}

async fn vault_row_to_record(
    state: &Arc<AppState>,
    uid: i64,
    id: i64,
) -> Result<VaultRecord, FnsError> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let row = sqlx::query(
        "SELECT id, vault, note_count, note_size, file_count, file_size,
                strftime('%Y-%m-%d %H:%M', created_at) AS created_fmt,
                strftime('%Y-%m-%d %H:%M', updated_at) AS updated_fmt
         FROM vault WHERE id = ? AND is_deleted = 0 LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
    .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, ""))?;
    Ok(VaultRecord {
        id: row.get("id"),
        name: row.get("vault"),
        note_count: row.try_get("note_count").unwrap_or(0),
        note_size: row.try_get("note_size").unwrap_or(0),
        file_count: row.try_get("file_count").unwrap_or(0),
        file_size: row.try_get("file_size").unwrap_or(0),
        created_at: row.try_get("created_fmt").ok().flatten(),
        updated_at: row.try_get("updated_fmt").ok().flatten(),
    })
}

/// `GET /api/vault` / MCP `vault_list`：按令牌白名单过滤（过滤不是报错）。
pub async fn list_vaults(
    state: &Arc<AppState>,
    uid: i64,
    allowed: &str,
) -> Result<Vec<VaultRecord>, FnsError> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let rows = sqlx::query(
        "SELECT id, vault, note_count, note_size, file_count, file_size,
                strftime('%Y-%m-%d %H:%M', created_at) AS created_fmt,
                strftime('%Y-%m-%d %H:%M', updated_at) AS updated_fmt
         FROM vault WHERE is_deleted = 0 ORDER BY created_at, updated_at LIMIT 100",
    )
    .fetch_all(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let name: String = row.get("vault");
        if !crate::auth::verify_vault_access(allowed, &name) {
            continue;
        }
        out.push(VaultRecord {
            id: row.get("id"),
            name,
            note_count: row.try_get("note_count").unwrap_or(0),
            note_size: row.try_get("note_size").unwrap_or(0),
            file_count: row.try_get("file_count").unwrap_or(0),
            file_size: row.try_get("file_size").unwrap_or(0),
            created_at: row.try_get("created_fmt").ok().flatten(),
            updated_at: row.try_get("updated_fmt").ok().flatten(),
        });
    }
    Ok(out)
}

/// `vault_get`：按 ID 取库。
pub async fn get_vault(
    state: &Arc<AppState>,
    uid: i64,
    id: i64,
) -> Result<VaultRecord, FnsError> {
    vault_row_to_record(state, uid, id).await
}

/// `vault_create_or_update`：id>0 改名，否则新建（重名 421）。
pub async fn upsert_vault(
    state: &Arc<AppState>,
    uid: i64,
    id: i64,
    name: &str,
) -> Result<(VaultRecord, &'static str), FnsError> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let now = now_str();
    if id > 0 {
        vault_row_to_record(state, uid, id).await?;
        sqlx::query("UPDATE vault SET vault = ?, updated_at = ? WHERE id = ? AND is_deleted = 0")
            .bind(name)
            .bind(&now)
            .bind(id)
            .execute(&pool)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        Ok((vault_row_to_record(state, uid, id).await?, "update"))
    } else {
        let exists = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0 LIMIT 1")
            .bind(name)
            .fetch_optional(&pool)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        if exists.is_some() {
            return Err(FnsError::app(ERR_VAULT_EXIST, ""));
        }
        let res = sqlx::query(
            "INSERT INTO vault (vault, note_count, note_size, file_count, file_size, is_deleted,
             created_at, updated_at) VALUES (?, 0, 0, 0, 0, 0, ?, ?)",
        )
        .bind(name)
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        Ok((vault_row_to_record(state, uid, res.last_insert_rowid()).await?, "create"))
    }
}

/// `vault_delete`：删除库及其笔记行 / 正文 / 历史（Rust 侧无 file/folder/setting 域）。
pub async fn delete_vault(
    state: &Arc<AppState>,
    uid: i64,
    id: i64,
) -> Result<(), FnsError> {
    let rec = vault_row_to_record(state, uid, id).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let ids: Vec<i64> = sqlx::query("SELECT id FROM note WHERE vault_id = ?")
        .bind(id)
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
        .into_iter()
        .map(|r| r.get::<i64, _>("id"))
        .collect();
    sqlx::query("DELETE FROM note WHERE vault_id = ?")
        .bind(id)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    for nid in &ids {
        let _ = tokio::fs::remove_dir_all(state.cfg().note_folder(uid, *nid)).await;
    }
    let hpool = state
        .db
        .history(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let _ = sqlx::query("DELETE FROM note_history WHERE vault_id = ?")
        .bind(id)
        .execute(&hpool)
        .await;
    let vpool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    sqlx::query("DELETE FROM vault WHERE id = ? AND is_deleted = 0")
        .bind(rec.id)
        .execute(&vpool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(())
}
