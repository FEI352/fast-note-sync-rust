//! 附件域共用层（P0-4 WS / P0-5 REST 共用）。
//!
//! 逐项对齐 Go：
//! - 行模型 `file`：`internal/model/file.gen.go:11-30`；
//! - 库键 `user_file_` → 文件 `db_user_file_<uid>.sqlite3`：`internal/dao/file_repository.go:34`
//!   + `internal/upgrade/upgrade_note_history_rename.go:63`（同名规则）；
//! - 磁盘布局 `storage/vault/u_<uid>/file/f_<id>/file.dat`：`internal/dao/dao_helper.go:22-25`
//!   + `file_repository.go:264/283`（Create/Update 把临时文件 rename 成固定 `file.dat`，
//!   且 **DB 的 `save_path` 恒为空**，读取时由 `fillFilePath`（`file_repository.go:121-168`）用
//!   id 反推路径）；
//! - 内容哈希 `EncodeHash32Bytes`：`pkg/util/hash.go:52-76`（按**字节**哈希，>10MB 只取
//!   首 5MB + 尾 5MB —— 与按 UTF-16 单元的 `EncodeHash32` 是两套不同算法）；
//! - `UpdateOrCreate` 语义：`internal/service/file_service.go:240-391`；
//! - 分片上传会话：`internal/routers/websocket_router/ws_file.go:43-112`（结构 + Cleanup）、
//!   `1183-1295`（`handleFileUploadSessionCreate`）。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use serde_json::{json, Value};
use sqlx::Row;

use crate::code::*;
use crate::config::Config;
use crate::state::AppState;

/// `file` 行统一列集合（与 [`FileRow::from_row`] 对应）。
pub const FILE_COLS: &str = "id, vault_id, action, fid, path, path_hash, content_hash, size, \
                             ctime, mtime, updated_timestamp, rename, created_at, updated_at";

pub fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Go `timex.Time` 的落库/序列化格式（`pkg/timex/time.go:10` `TimeFormat = "2006-01-02 15:04:05"`）。
pub fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

#[derive(Clone, Debug, Default)]
pub struct FileRow {
    pub id: i64,
    pub vault_id: i64,
    pub action: String,
    pub fid: i64,
    pub path: String,
    pub path_hash: String,
    pub content_hash: String,
    pub size: i64,
    pub ctime: i64,
    pub mtime: i64,
    pub updated_timestamp: i64,
    pub rename: i64,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

impl FileRow {
    pub fn from_row(r: &sqlx::sqlite::SqliteRow) -> Self {
        Self {
            id: r.get("id"),
            vault_id: r.get("vault_id"),
            action: r.try_get("action").unwrap_or_default(),
            fid: r.try_get("fid").unwrap_or(0),
            path: r.try_get("path").unwrap_or_default(),
            path_hash: r.try_get("path_hash").unwrap_or_default(),
            content_hash: r.try_get("content_hash").unwrap_or_default(),
            size: r.try_get("size").unwrap_or(0),
            ctime: r.try_get("ctime").unwrap_or(0),
            mtime: r.try_get("mtime").unwrap_or(0),
            updated_timestamp: r.try_get("updated_timestamp").unwrap_or(0),
            rename: r.try_get("rename").unwrap_or(0),
            created_at: r.try_get("created_at").ok().flatten(),
            updated_at: r.try_get("updated_at").ok().flatten(),
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.action == "delete"
    }
}

/// Go `FileDTO`（`internal/dto/file_dto.go`）。`action` / `savePath` 为 `json:"-"`，不输出。
pub fn file_dto(f: &FileRow) -> Value {
    json!({
        "id": f.id,
        "path": f.path,
        "pathHash": f.path_hash,
        "contentHash": f.content_hash,
        "rename": f.rename,
        "size": f.size,
        "ctime": f.ctime,
        "mtime": f.mtime,
        "lastTime": f.updated_timestamp,
        "updatedAt": f.updated_at.clone().map(Value::String).unwrap_or(Value::Null),
        "createdAt": f.created_at.clone().map(Value::String).unwrap_or(Value::Null),
    })
}

// ---------------------------------------------------------------------------
// 行查询（对齐 internal/dao/file_repository.go）
// ---------------------------------------------------------------------------

/// `GetByPathHash`（`file_repository.go:182-194`）：**不过滤 action**，回收站里的行也能取到。
/// gorm `First()` 自带 `ORDER BY id`，此处显式 `ORDER BY id LIMIT 1` 对齐。
pub async fn find_by_path_hash(
    pool: &sqlx::sqlite::SqlitePool,
    vault_id: i64,
    path_hash: &str,
) -> Result<Option<FileRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {FILE_COLS} FROM file WHERE vault_id = ? AND path_hash = ? ORDER BY id LIMIT 1"
    );
    sqlx::query(&sql)
        .bind(vault_id)
        .bind(path_hash)
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| FileRow::from_row(&r)))
}

/// `GetByPath`（`file_repository.go:214`）：按完整路径精确取，不过滤 action。
pub async fn find_by_path(
    pool: &sqlx::sqlite::SqlitePool,
    vault_id: i64,
    path: &str,
) -> Result<Option<FileRow>, sqlx::Error> {
    let sql =
        format!("SELECT {FILE_COLS} FROM file WHERE vault_id = ? AND path = ? ORDER BY id LIMIT 1");
    sqlx::query(&sql)
        .bind(vault_id)
        .bind(path)
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| FileRow::from_row(&r)))
}

/// `GetByPathLike`（`file_repository.go:228-241`）：`path LIKE '%<path>'` 且排除已删除。
pub async fn find_by_path_like(
    pool: &sqlx::sqlite::SqlitePool,
    vault_id: i64,
    path: &str,
) -> Result<Option<FileRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {FILE_COLS} FROM file WHERE vault_id = ? AND path LIKE ? AND action != 'delete' \
         ORDER BY id LIMIT 1"
    );
    sqlx::query(&sql)
        .bind(vault_id)
        .bind(format!("%{path}"))
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| FileRow::from_row(&r)))
}

pub async fn find_by_id(
    pool: &sqlx::sqlite::SqlitePool,
    id: i64,
) -> Result<Option<FileRow>, sqlx::Error> {
    let sql = format!("SELECT {FILE_COLS} FROM file WHERE id = ? LIMIT 1");
    sqlx::query(&sql)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map(|r| r.map(|r| FileRow::from_row(&r)))
}

/// `ListByUpdatedTimestampPage`（`file_repository.go:550-576`）：`updated_timestamp > ?`，
/// 按 `updated_timestamp desc` 排序；`file_service.go:510-540` 再按 `path_hash` 去重（保留首条）。
pub async fn list_by_updated_timestamp(
    pool: &sqlx::sqlite::SqlitePool,
    vault_id: i64,
    timestamp: i64,
) -> Result<Vec<FileRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {FILE_COLS} FROM file WHERE vault_id = ? AND updated_timestamp > ? \
         ORDER BY updated_timestamp DESC"
    );
    let rows = sqlx::query(&sql)
        .bind(vault_id)
        .bind(timestamp)
        .fetch_all(pool)
        .await?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for r in rows {
        let f = FileRow::from_row(&r);
        if seen.insert(f.path_hash.clone()) {
            out.push(f);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// vault 解析
// ---------------------------------------------------------------------------

fn db_err(e: impl std::fmt::Display) -> FnsError {
    FnsError::with_details(ERR_DB_QUERY, e.to_string())
}

/// Go `VaultService.MustGetID`：`is_deleted = 0` 查不到回 420（`App` 形状）。
pub async fn lookup_vault(state: &AppState, uid: i64, name: &str) -> Result<i64, FnsError> {
    let pool = state.db.vault(uid).await.map_err(db_err)?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(name)
        .fetch_optional(&pool)
        .await
        .map_err(db_err)?;
    row.map(|r| r.get::<i64, _>("id"))
        .ok_or_else(|| FnsError::app(ERR_VAULT_NOT_FOUND, ""))
}

/// Go `VaultService.GetOrCreate`（WS 写路径与 `POST /api/file` 都会先确保 vault 存在）。
pub async fn ensure_vault(state: &AppState, uid: i64, name: &str) -> Result<i64, FnsError> {
    match lookup_vault(state, uid, name).await {
        Ok(id) => Ok(id),
        Err(e) if e.code == ERR_VAULT_NOT_FOUND => {
            let pool = state.db.vault(uid).await.map_err(db_err)?;
            let ts = now_str();
            let res = sqlx::query(
                "INSERT INTO vault (vault, note_count, note_size, file_count, file_size, is_deleted,
                 created_at, updated_at) VALUES (?, 0, 0, 0, 0, 0, ?, ?)",
            )
            .bind(name)
            .bind(&ts)
            .bind(&ts)
            .execute(&pool)
            .await
            .map_err(db_err)?;
            Ok(res.last_insert_rowid())
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// 磁盘布局
// ---------------------------------------------------------------------------

/// 把上传的临时文件搬到 `f_<id>/file.dat`（`file_repository.go:243-300` Create /
/// `302-353` Update 的 `os.Rename`）。
///
/// `src == dst` 时直接返回（Go 的 `os.Rename(x, x)` 在 Linux 上是成功的空操作）。
pub fn move_into_place(src: &Path, dst: &Path) -> std::io::Result<()> {
    if src == dst {
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        // 跨设备（storage/temp 与 vault 不在同一挂载点）时退化为拷贝 + 删除。
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            std::fs::copy(src, dst)?;
            let _ = std::fs::remove_file(src);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// 物理删除 `f_<id>/` 目录（`file_repository.go:390-407` `Delete` 的 `RemoveContentFolder`）。
/// 注意：本切片**不调用**它 —— 生产上 Rust 只做「新增/更新」，不做清理性删除。
pub fn remove_file_folder(cfg: &Config, uid: i64, file_id: i64) {
    let folder = cfg.file_folder(uid, file_id);
    if folder.exists() {
        let _ = std::fs::remove_dir_all(&folder);
    }
}

// ---------------------------------------------------------------------------
// UpdateOrCreate（file_service.go:245-420）
// ---------------------------------------------------------------------------

pub struct UpdateParams {
    pub vault: String,
    pub path: String,
    pub path_hash: String,
    pub content_hash: String,
    /// 新内容的临时文件路径；`None` 表示只改元数据、不动磁盘。
    pub save_path: Option<PathBuf>,
    pub size: i64,
    pub ctime: i64,
    pub mtime: i64,
}

/// Go `fileService.UpdateOrCreate(ctx, uid, params, mtimeCheck)`（`file_service.go:240-391`）。
///
/// `mtime_check=true`（WS 路径）时先做「内容相同→只同步 mtime / 完全一致→不写」的短路；
/// `false`（REST `POST /api/file`）时无条件覆盖内容。
pub async fn update_or_create(
    state: &AppState,
    uid: i64,
    p: UpdateParams,
    mtime_check: bool,
) -> Result<FileRow, FnsError> {
    let vault_id = lookup_vault(state, uid, &p.vault).await?;
    let pool = state.db.file(uid).await.map_err(db_err)?;

    if let Some(existing) = find_by_path_hash(&pool, vault_id, &p.path_hash).await.map_err(db_err)? {
        // 内容与 mtime 全一致且非删除态 → 不写。
        if mtime_check
            && !existing.is_deleted()
            && existing.mtime == p.mtime
            && existing.content_hash == p.content_hash
        {
            return Ok(existing);
        }
        // 内容一致但 mtime 更新 → 只刷 mtime（`UpdateActionMtime`，file_repository.go:372-388）。
        if mtime_check && existing.mtime < p.mtime && existing.content_hash == p.content_hash {
            let now = now_millis();
            sqlx::query(
                "UPDATE file SET action = 'modify', mtime = ?, updated_timestamp = ?, updated_at = ?
                 WHERE id = ?",
            )
            .bind(p.mtime)
            .bind(now)
            .bind(now_str())
            .bind(existing.id)
            .execute(&pool)
            .await
            .map_err(db_err)?;
            return find_by_id(&pool, existing.id)
                .await
                .map_err(db_err)?
                .ok_or_else(|| FnsError::app(ERR_FILE_GET_FAILED, ""));
        }

        // 有临时文件时先落盘（失败则不写库，保留旧 file.dat —— file_repository.go:318-340）。
        if let Some(src) = &p.save_path {
            let dst = state.cfg().file_dat_path(uid, existing.id);
            move_into_place(src, &dst)
                .map_err(|e| FnsError::app_with_details(ERR_FILE_SAVE_FAILED, "", vec![e.to_string()]))?;
        }

        let action = if existing.is_deleted() { "create" } else { "modify" };
        let now = now_millis();
        sqlx::query(
            "UPDATE file SET vault_id = ?, action = ?, rename = 0, path = ?, path_hash = ?,
             content_hash = ?, save_path = '', size = ?, mtime = ?, ctime = ?,
             updated_timestamp = ?, updated_at = ? WHERE id = ?",
        )
        .bind(vault_id)
        .bind(action)
        .bind(&p.path)
        .bind(&p.path_hash)
        .bind(&p.content_hash)
        .bind(p.size)
        .bind(p.mtime)
        .bind(p.ctime)
        .bind(now)
        .bind(now_str())
        .bind(existing.id)
        .execute(&pool)
        .await
        .map_err(db_err)?;
        return find_by_id(&pool, existing.id)
            .await
            .map_err(db_err)?
            .ok_or_else(|| FnsError::app(ERR_FILE_GET_FAILED, ""));
    }

    // 新建（`file_repository.go:243-300`）：先插行拿 id，再把临时文件搬到 f_<id>/file.dat。
    let now = now_millis();
    let ts = now_str();
    let res = sqlx::query(
        "INSERT INTO file (vault_id, action, fid, path, path_hash, content_hash, save_path, rename,
         size, ctime, mtime, updated_timestamp, created_at, updated_at)
         VALUES (?, 'create', 0, ?, ?, ?, '', 0, ?, ?, ?, ?, ?, ?)",
    )
    .bind(vault_id)
    .bind(&p.path)
    .bind(&p.path_hash)
    .bind(&p.content_hash)
    .bind(p.size)
    .bind(p.ctime)
    .bind(p.mtime)
    .bind(now)
    .bind(&ts)
    .bind(&ts)
    .execute(&pool)
    .await
    .map_err(db_err)?;
    let id = res.last_insert_rowid();

    if let Some(src) = &p.save_path {
        let dst = state.cfg().file_dat_path(uid, id);
        if let Err(e) = move_into_place(src, &dst) {
            // 落盘失败 → 删掉孤儿行（file_repository.go:276-296）。
            let _ = sqlx::query("DELETE FROM file WHERE id = ?")
                .bind(id)
                .execute(&pool)
                .await;
            return Err(FnsError::app_with_details(
                ERR_FILE_SAVE_FAILED,
                "",
                vec![e.to_string()],
            ));
        }
    }

    find_by_id(&pool, id)
        .await
        .map_err(db_err)?
        .ok_or_else(|| FnsError::app(ERR_FILE_GET_FAILED, ""))
}

// ---------------------------------------------------------------------------
// 分片上传会话（ws_file.go:43-116 / 1404-1460）
// ---------------------------------------------------------------------------

/// 会话快照（跨模块传递用；`File` 句柄不外泄）。
#[derive(Clone, Debug)]
pub struct SessionSnapshot {
    pub id: String,
    pub vault: String,
    pub path: String,
    pub path_hash: String,
    pub content_hash: String,
    pub size: i64,
    pub ctime: i64,
    pub mtime: i64,
    pub chunk_size: i64,
    pub total_chunks: i64,
    pub save_path: PathBuf,
    pub context: String,
}

struct UploadSession {
    id: String,
    uid: i64,
    vault: String,
    path: String,
    path_hash: String,
    content_hash: String,
    size: i64,
    ctime: i64,
    mtime: i64,
    total_chunks: i64,
    chunk_size: i64,
    save_path: PathBuf,
    file: Option<std::fs::File>,
    uploaded: HashSet<u32>,
    uploaded_bytes: i64,
    is_completed: bool,
    context: String,
    created_at: Instant,
}

impl UploadSession {
    fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            id: self.id.clone(),
            vault: self.vault.clone(),
            path: self.path.clone(),
            path_hash: self.path_hash.clone(),
            content_hash: self.content_hash.clone(),
            size: self.size,
            ctime: self.ctime,
            mtime: self.mtime,
            chunk_size: self.chunk_size,
            total_chunks: self.total_chunks,
            save_path: self.save_path.clone(),
            context: self.context.clone(),
        }
    }

    fn cleanup(&mut self) {
        self.file = None;
        if self.save_path.as_os_str().is_empty() {
            return;
        }
        let p = std::mem::take(&mut self.save_path);
        let _ = std::fs::remove_file(p);
    }
}

/// 进程内全局会话表，键 `(uid, session_id)`。
///
/// Go 的会话挂在 `WebsocketServer.binaryChunkSessions`（`pkg/app/websocket.go:927`）上，
/// 是**进程级**而非连接级 —— 断线重连后仍可按 sessionID 续传（`ws_file.go:246` 注释
/// "supports cross-connection"）。这里用进程级静态表复刻同一语义。
fn sessions() -> &'static Mutex<HashMap<(i64, String), UploadSession>> {
    static TABLE: OnceLock<Mutex<HashMap<(i64, String), UploadSession>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 清理超时会话（Go 用 20 分钟的定时器，`ws_file.go:1145-1181`；默认 20m 见 `1277/1280`；
/// 这里改为惰性清理：
/// 每次建/取会话时顺带扫一遍过期项，语义等价且不需要后台任务）。
fn prune_expired(table: &mut HashMap<(i64, String), UploadSession>, ttl: std::time::Duration) {
    let now = Instant::now();
    let dead: Vec<(i64, String)> = table
        .iter()
        .filter(|(_, s)| !s.is_completed && now.duration_since(s.created_at) > ttl)
        .map(|(k, _)| k.clone())
        .collect();
    for k in dead {
        if let Some(mut s) = table.remove(&k) {
            s.cleanup();
        }
    }
}

pub fn new_session_id() -> String {
    crate::config::random_uuid()
}

/// Go `handleFileUploadSessionCreate`（`ws_file.go:1183-1295`）。
///
/// - 同 `path_hash` 已有会话且 `content_hash`/`vault`/`size` 全等 → 复用（只更新 context）；
/// - 否则先清掉同 `path_hash` 的陈旧会话，再新建。
pub fn create_upload_session(
    cfg: &Config,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
    content_hash: &str,
    size: i64,
    ctime: i64,
    mtime: i64,
    context: &str,
) -> Result<SessionSnapshot, String> {
    let mut table = sessions().lock().map_err(|e| e.to_string())?;
    prune_expired(&mut table, cfg.upload_session_ttl());

    // 复用（ws_file.go:1185-1202）
    for s in table.values_mut() {
        if s.uid == uid
            && s.path_hash == path_hash
            && s.content_hash == content_hash
            && s.vault == vault
            && s.size == size
        {
            s.context = context.to_string();
            return Ok(s.snapshot());
        }
    }
    // 清掉同 path_hash 的陈旧会话（ws_file.go:1204-1213 `CleanSessionsByPathHash`）
    let stale: Vec<(i64, String)> = table
        .iter()
        .filter(|(_, s)| s.uid == uid && s.path_hash == path_hash)
        .map(|(k, _)| k.clone())
        .collect();
    for k in stale {
        if let Some(mut s) = table.remove(&k) {
            s.cleanup();
        }
    }

    let temp_dir = cfg.temp_dir();
    std::fs::create_dir_all(&temp_dir).map_err(|e| e.to_string())?;
    let save_path = temp_dir.join(new_session_id());
    let chunk_size = cfg.file_chunk_size.max(1);
    let total_chunks = if size <= 0 {
        0
    } else {
        (size + chunk_size - 1) / chunk_size
    };

    let session = UploadSession {
        id: new_session_id(),
        uid,
        vault: vault.to_string(),
        path: path.to_string(),
        path_hash: path_hash.to_string(),
        content_hash: content_hash.to_string(),
        size,
        ctime,
        mtime,
        total_chunks,
        chunk_size,
        save_path,
        file: None,
        uploaded: HashSet::new(),
        uploaded_bytes: 0,
        is_completed: false,
        context: context.to_string(),
        created_at: Instant::now(),
    };
    let snap = session.snapshot();
    table.insert((uid, session.id.clone()), session);
    Ok(snap)
}

/// 是否存在该 `path_hash` 的活跃上传会话（`ws_file.go:486` FileRename 用）。
pub fn has_session_by_path_hash(uid: i64, path_hash: &str) -> bool {
    let Ok(table) = sessions().lock() else {
        return false;
    };
    table
        .values()
        .any(|s| s.uid == uid && s.path_hash == path_hash && !s.is_completed)
}

/// 重命名活跃会话的目标路径（`ws_file.go:489-496`）。
pub fn redirect_session_path(uid: i64, old_path_hash: &str, path: &str, path_hash: &str) {
    let Ok(mut table) = sessions().lock() else {
        return;
    };
    for s in table.values_mut() {
        if s.uid == uid && s.path_hash == old_path_hash {
            s.path = path.to_string();
            s.path_hash = path_hash.to_string();
        }
    }
}

/// 分片写入结果。
pub enum ChunkResult {
    /// 会话不存在 → 463。
    SessionNotFound,
    /// 已彻底完成或该分片已收过 → 直接回 Success（幂等）。
    Duplicate,
    /// 已写入，尚未集齐。
    Progress,
    /// 集齐了 → 调用方执行 `update_or_create` + Ack + 广播。
    Completed(SessionSnapshot),
    /// 写盘失败（会话已被清理）。
    Error(String),
}

/// Go `FileUploadChunkBinary`（`ws_file.go:217-429`）的核心写盘部分。
///
/// 帧格式（`ws_file.go:229-235`）：`[36 字节 sessionID][4 字节大端 chunkIndex][chunk data]`，
/// 写入偏移 `chunkIndex * chunkSize`（`ws_file.go:286`）。
pub fn write_chunk(uid: i64, session_id: &str, chunk_index: u32, data: &[u8]) -> ChunkResult {
    let Ok(mut table) = sessions().lock() else {
        return ChunkResult::Error("session table poisoned".to_string());
    };
    let Some(session) = table.get_mut(&(uid, session_id.to_string())) else {
        return ChunkResult::SessionNotFound;
    };
    if session.is_completed {
        return ChunkResult::Duplicate;
    }
    if session.uploaded.contains(&chunk_index) {
        return ChunkResult::Duplicate;
    }

    if session.file.is_none() {
        match std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&session.save_path)
        {
            Ok(f) => session.file = Some(f),
            Err(e) => {
                let mut dead = table.remove(&(uid, session_id.to_string())).unwrap();
                dead.cleanup();
                return ChunkResult::Error(e.to_string());
            }
        }
    }

    let offset = (chunk_index as i64) * session.chunk_size;
    let write_res = {
        use std::os::unix::fs::FileExt;
        session
            .file
            .as_ref()
            .expect("file handle")
            .write_at(data, offset as u64)
    };
    match write_res {
        Ok(n) if n == data.len() => {}
        Ok(n) => {
            let mut dead = table.remove(&(uid, session_id.to_string())).unwrap();
            dead.cleanup();
            return ChunkResult::Error(format!("short write: {n}/{}", data.len()));
        }
        Err(e) => {
            let mut dead = table.remove(&(uid, session_id.to_string())).unwrap();
            dead.cleanup();
            return ChunkResult::Error(e.to_string());
        }
    }

    session.uploaded.insert(chunk_index);
    session.uploaded_bytes += data.len() as i64;
    let uploaded_bytes = session.uploaded_bytes;
    let uploaded_chunks = session.uploaded.len() as i64;
    let total_chunks = session.total_chunks;
    let size = session.size;

    if uploaded_bytes >= size || uploaded_chunks >= total_chunks {
        ChunkResult::Completed(session.snapshot())
    } else {
        ChunkResult::Progress
    }
}

/// 上传彻底完成：标记并移除会话（`ws_file.go:396-403`）。`Drop` 会关闭文件句柄，
/// 但临时文件已被 `update_or_create` 搬走，不会误删。
pub fn finish_session(uid: i64, session_id: &str) {
    let Ok(mut table) = sessions().lock() else {
        return;
    };
    if let Some(mut s) = table.remove(&(uid, session_id.to_string())) {
        s.is_completed = true;
        // 临时文件已 rename 走，这里避免 cleanup() 去删一个不存在的路径。
        s.save_path = PathBuf::new();
    }
}

/// 供测试断言用：当前活跃会话数。
pub fn session_count() -> usize {
    sessions().lock().map(|t| t.len()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// REST / MCP 共用查询与写入原语（P0-11 MCP 工具补齐时抽出）
//
// 抽出动机：REST（`src/routes/file.rs`）与 MCP（`src/mcp_file_tools.rs`）必须
// **完全同源**，否则两条链路会漂移。以下函数把 Go 侧 service 层的核心逻辑
// （`internal/service/file_service.go`）落成纯函数，两个调用方只保留各自的
// 参数绑定 / 错误码映射 / WS 广播。
// ---------------------------------------------------------------------------

/// Go `McpFileDTO`（`internal/dto/mcp_dto.go:43-54` + `ToMcpFileDTO` `:113-129`）。
///
/// 与 [`file_dto`]（REST 的 `FileDTO`）的差异：**没有 `id`**，且
/// `updatedAt` / `createdAt` 走 `formatMcpTime`（`mcp_dto.go:58-63`）——零值转空串。
pub fn mcp_file_dto(f: &FileRow) -> Value {
    json!({
        "path": f.path,
        "pathHash": f.path_hash,
        "contentHash": f.content_hash,
        "rename": f.rename,
        "size": f.size,
        "ctime": f.ctime,
        "mtime": f.mtime,
        "lastTime": f.updated_timestamp,
        "updatedAt": f.updated_at.clone().unwrap_or_default(),
        "createdAt": f.created_at.clone().unwrap_or_default(),
    })
}

/// `GET /api/files` 与 MCP `file_list` 共用的查询参数。
#[derive(Debug, Clone, Default)]
pub struct ListParams {
    pub keyword: String,
    pub is_recycle: bool,
    pub page: i64,
    pub page_size: i64,
    /// 白名单 `ctime|path|mtime`（空 → mtime，`file_repository.go:475-497`）。
    pub sort_by: String,
    pub sort_order: String,
}

/// Go `fileService.List`（`file_service.go:481-508`）→ `fileRepo.List` /
/// `fileRepo.ListCount`（`file_repository.go:458-497`、`:531-548`）。
///
/// 返回 `(rows, total)`。行的 `created_at` / `updated_at` 用 `strftime` 归一成
/// `YYYY-MM-DD HH:MM:SS`（Go 侧 `timex.TimeFormat`），与 REST 原实现逐字一致。
pub async fn list_page(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    p: &ListParams,
) -> Result<(Vec<FileRow>, i64), FnsError> {
    let pool = state.db.file(uid).await.map_err(db_err)?;

    // 可见性（`file_repository.go:458-490`）：回收站 `action='delete' AND rename=0`。
    let visible = if p.is_recycle {
        "vault_id = ? AND action = 'delete' AND rename = 0"
    } else {
        "vault_id = ? AND action != 'delete'"
    };
    // 排序（`file_repository.go:475-497`）：白名单 ctime|path|mtime(默认)，非 path 时追加 path 升序。
    let sort_asc = p.sort_order.to_lowercase() == "asc";
    let field = match p.sort_by.as_str() {
        "ctime" => "ctime",
        "path" => "path",
        _ => "mtime",
    };
    let dir = if sort_asc { "asc" } else { "desc" };
    let order = if field == "path" {
        format!("{field} {dir}")
    } else {
        format!("{field} {dir}, path asc")
    };

    let (where_sql, kw) = if p.keyword.is_empty() {
        (visible.to_string(), None)
    } else {
        (
            format!("{visible} AND path LIKE ?"),
            Some(format!("%{}%", p.keyword)),
        )
    };

    let count_sql = format!("SELECT COUNT(*) AS c FROM file WHERE {where_sql}");
    let mut cq = sqlx::query(&count_sql).bind(vault_id);
    if let Some(k) = &kw {
        cq = cq.bind(k);
    }
    let total_rows: i64 = cq.fetch_one(&pool).await.map_err(db_err)?.get("c");

    let list_sql = format!(
        "SELECT id, vault_id, action, fid, path, path_hash, content_hash, size, ctime, mtime,
                updated_timestamp, rename,
                strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_at,
                strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_at
         FROM file WHERE {where_sql} ORDER BY {order} LIMIT ? OFFSET ?"
    );
    let mut lq = sqlx::query(&list_sql).bind(vault_id);
    if let Some(k) = &kw {
        lq = lq.bind(k);
    }
    let offset = if p.page > 1 {
        (p.page - 1) * p.page_size
    } else {
        0
    };
    lq = lq.bind(p.page_size).bind(offset);
    let rows = lq.fetch_all(&pool).await.map_err(db_err)?;

    Ok((rows.iter().map(FileRow::from_row).collect(), total_rows))
}

/// Go `fileService.GetContentInfo`（`file_service.go:672-738`）+ `GetContent`
/// （`:609-670`）的「定位行 + 校验回收站可见性 + 读 `f_<id>/file.dat`」部分。
///
/// 三种结果必须分开：Go 对「行不存在」和「回收站可见性不符」给了**不同**的错误码
/// （`code.ErrorNoteNotFound` vs `code.ErrorFileNotFound`），合并会丢语义。
pub enum ContentLookup {
    /// 命中且可见（含磁盘内容）。
    Hit(FileRow, Vec<u8>),
    /// 精确与后缀模糊都没命中 → Go `code.ErrorNoteNotFound`。
    Missing,
    /// 行存在但 `is_recycle` 与行的 `action` 不符 → Go `code.ErrorFileNotFound`。
    Hidden,
}

/// 见 [`ContentLookup`]。磁盘读失败 → `Err(466)`（Go
/// `code.ErrorFileReadFailed.WithDetails`）。
pub async fn content_row(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    path: &str,
    path_hash: &str,
    is_recycle: bool,
) -> Result<ContentLookup, FnsError> {
    let pool = state.db.file(uid).await.map_err(db_err)?;
    // 精确命中失败且 path 不含 "/" 时按后缀模糊查找（`file_service.go:697-702`）。
    let mut found = find_by_path_hash(&pool, vault_id, path_hash).await.ok().flatten();
    if found.is_none() && !path.contains('/') {
        found = find_by_path_like(&pool, vault_id, path).await.ok().flatten();
    }
    let Some(row) = found else {
        return Ok(ContentLookup::Missing);
    };
    // 回收站可见性（`file_service.go:718-728`）。
    if is_recycle {
        if !row.is_deleted() {
            return Ok(ContentLookup::Hidden);
        }
    } else if row.is_deleted() {
        return Ok(ContentLookup::Hidden);
    }

    match std::fs::read(state.cfg().file_dat_path(uid, row.id)) {
        Ok(bytes) => Ok(ContentLookup::Hit(row, bytes)),
        Err(_) => Err(FnsError::app_with_details(
            ERR_FILE_READ_FAILED,
            "",
            vec![message(ERR_FILE_READ_FAILED).to_string()],
        )),
    }
}

/// Go `fileService.Delete`（`file_service.go:393-429`）的软删部分：
/// `action='delete'`、`rename=0`、刷新 `updated_timestamp`/`updated_at`。
///
/// `Ok(None)` 表示路径不存在（Go 侧 `GetByPathHash` 返回 `gorm.ErrRecordNotFound`，
/// 由调用方决定映射成 455 还是别的文案）。
pub async fn soft_delete_row(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    path_hash: &str,
) -> Result<Option<FileRow>, FnsError> {
    let pool = state.db.file(uid).await.map_err(db_err)?;
    let Some(row) = find_by_path_hash(&pool, vault_id, path_hash)
        .await
        .map_err(db_err)?
    else {
        return Ok(None);
    };
    let now = now_millis();
    sqlx::query(
        "UPDATE file SET action = 'delete', rename = 0, updated_timestamp = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(now)
    .bind(now_str())
    .bind(row.id)
    .execute(&pool)
    .await
    .map_err(db_err)?;
    Ok(find_by_id(&pool, row.id).await.map_err(db_err)?)
}

/// Go `fileService.Restore`（`file_service.go:431-479`）：
/// 只有回收站里的行可恢复，否则 `code.ErrorNoteNotFound`（由调用方映射）。
pub async fn restore_row(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    path_hash: &str,
) -> Result<Option<FileRow>, FnsError> {
    let pool = state.db.file(uid).await.map_err(db_err)?;
    let Some(row) = find_by_path_hash(&pool, vault_id, path_hash)
        .await
        .map_err(db_err)?
        .filter(|f| f.is_deleted())
    else {
        return Ok(None);
    };
    let now = now_millis();
    sqlx::query(
        "UPDATE file SET action = 'modify', rename = 0, mtime = ?, updated_timestamp = ?,
         updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(now)
    .bind(now_str())
    .bind(row.id)
    .execute(&pool)
    .await
    .map_err(db_err)?;
    Ok(find_by_id(&pool, row.id).await.map_err(db_err)?)
}

/// Go `fileService.RecycleClear`（`file_service.go:960-1000`）→
/// `fileRepository.RecycleClear`（`file_repository.go:759-773`）。
///
/// 只处理 `action='delete' AND rename=0`，命中后置 `rename=2`
/// （永久删除标记，行与磁盘文件都保留到 Cleanup 任务）。
/// `path_hash` 为 `None` 时清空整个回收站；`Some(h)` 时只清该 `path_hash`。
pub async fn recycle_clear_rows(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    path_hash: Option<&str>,
) -> Result<(), FnsError> {
    let pool = state.db.file(uid).await.map_err(db_err)?;
    let now = now_millis();
    let ts = now_str();
    match path_hash {
        Some(ph) => sqlx::query(
            "UPDATE file SET rename = 2, updated_timestamp = ?, updated_at = ?
             WHERE vault_id = ? AND action = 'delete' AND rename = 0 AND path_hash = ?",
        )
        .bind(now)
        .bind(&ts)
        .bind(vault_id)
        .bind(ph)
        .execute(&pool)
        .await
        .map_err(db_err)?,
        None => sqlx::query(
            "UPDATE file SET rename = 2, updated_timestamp = ?, updated_at = ?
             WHERE vault_id = ? AND action = 'delete' AND rename = 0",
        )
        .bind(now)
        .bind(&ts)
        .bind(vault_id)
        .execute(&pool)
        .await
        .map_err(db_err)?,
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_write_and_reassemble() {
        // 用 3 个分片拼出 1000 字节，验证「分片 → 重组 → 内容一致」。
        let dir = std::env::temp_dir().join(format!(
            "fns-file-common-{}-{}",
            std::process::id(),
            now_millis()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut cfg = Config::test_fixture(dir.clone());
        cfg.file_chunk_size = 400;

        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let snap = create_upload_session(
            &cfg, 77, "v", "a/b.png", "ph", "ch", 1000, 1, 2, "ctx",
        )
        .expect("session");
        assert_eq!(snap.total_chunks, 3);
        assert_eq!(snap.chunk_size, 400);

        for (idx, chunk) in data.chunks(400).enumerate() {
            let r = write_chunk(77, &snap.id, idx as u32, chunk);
            if idx < 2 {
                assert!(matches!(r, ChunkResult::Progress), "idx={idx}");
            } else {
                match r {
                    ChunkResult::Completed(s) => assert_eq!(s.size, 1000),
                    _ => panic!("expected Completed at last chunk"),
                }
            }
        }
        let got = std::fs::read(&snap.save_path).expect("read temp");
        assert_eq!(got, data, "分片重组后必须与原文一致");

        // 幂等：重复分片回 Duplicate。
        assert!(matches!(write_chunk(77, &snap.id, 0, &data[..400]), ChunkResult::Duplicate));
        // 未知会话。
        assert!(matches!(write_chunk(77, "nope", 0, b"x"), ChunkResult::SessionNotFound));

        finish_session(77, &snap.id);
        assert!(matches!(write_chunk(77, &snap.id, 0, b"x"), ChunkResult::SessionNotFound));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_reuse_and_stale_cleanup() {
        let dir = std::env::temp_dir().join(format!(
            "fns-file-common2-{}-{}",
            std::process::id(),
            now_millis()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cfg = Config::test_fixture(dir.clone());

        let a = create_upload_session(&cfg, 91, "v", "x.png", "ph1", "ch1", 10, 1, 2, "c1")
            .expect("a");
        // 同 pathHash 同属性 → 复用同一 sessionID，context 被更新。
        let b = create_upload_session(&cfg, 91, "v", "x.png", "ph1", "ch1", 10, 1, 2, "c2")
            .expect("b");
        assert_eq!(a.id, b.id);
        assert_eq!(b.context, "c2");

        // 同 pathHash 但内容不同 → 旧会话被清掉，新建。
        let c = create_upload_session(&cfg, 91, "v", "x.png", "ph1", "ch2", 10, 1, 2, "c3")
            .expect("c");
        assert_ne!(a.id, c.id);
        assert!(!Path::new(&a.save_path).exists(), "陈旧会话的临时文件应被清理");

        finish_session(91, &c.id);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
