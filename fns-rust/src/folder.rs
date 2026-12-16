//! 文件夹域核心（P0-6 / P0-7 + P0-15 的 FID/祖先清理部分）。
//!
//! ## 权威 Go 源码
//!
//! | 本文件概念 | Go 位置 |
//! |---|---|
//! | `folder` 分库与模型 | `internal/dao/folder_repository.go:20-42`、`internal/model/folder.gen.go:9-30` |
//! | `EnsurePathFID` | `internal/service/folder_service.go:604-638`（底层 `:562-602`） |
//! | `CleanupEmptyAncestors` | `internal/service/folder_service.go:640-697`（`folderIDsAreEmpty` 699-723） |
//! | `SyncResourceFID` / `doSyncResourceFID` | `internal/service/folder_service.go:734-829` |
//! | `Get/List/UpdateOrCreate/Delete/Rename/ListNotes/ListFiles/GetTree` | `internal/service/folder_service.go:97-491, 831-948` |
//! | REST 端点 | `internal/routers/api_router/handler_folder.go:30/58/87/116/145/176/205`；注册 `router_api.go:132-138` |
//! | WS action | `internal/routers/websocket_router/ws_folder.go:24/351/372/405/438`；注册 `router_websocket.go:36-40` |
//! | RBAC 映射 | `internal/routers/websocket_router/interceptor.go:98-114` |
//! | 错误码 445-451 | `pkg/code/common.go:69-76` |
//! | 笔记 FID 联动 | `internal/service/note_service.go:463/505/636/721/754/767/768` |
//!
//! ## FID 算法（Go `folder_service.go:604-638` 逐行复刻）
//!
//! `EnsurePathFID(uid, vaultID, path)`：
//! 1. `strings.Trim(path, "/")`；空串直接返回 `0`（根目录没有 folder 行）。
//! 2. `strings.Split(path, "/")` 拆成层级分量，`currentFID = 0`。
//! 3. 对第 `i` 个分量：`currentPath = Join(parts[:i+1], "/")`，
//!    `pathHash = EncodeHash32(currentPath)`（JS 风格 32 位哈希，见 `pkg/util/hash.go:24-37`，
//!    Rust 侧 `crate::hash::encode_hash32`）。
//! 4. 查 `folder` 表 `vault_id = ? AND path_hash = ?` 的**第一条**：
//!    - 不存在 → 插入 `action='create'`、`path=currentPath`、`path_hash=pathHash`、
//!      `level=i+1`、`fid=currentFID`、`ctime=mtime=now_ms`（`folder_service.go:566-576`）；
//!    - 存在但 `action='delete'` → 复活为 `action='create'`，重置 ctime/mtime（`:587-600`）；
//!    - 否则原样复用（`:601`）。
//! 5. `currentFID = 该行 id`，继续下一层；返回最深一层的 `id`。
//!
//! 因此 `note.fid` = 其父目录的 `folder.id`，根目录笔记 `fid=0`。Go 在
//! `note_service.go:721/754`（Rename 新行）、`folder_service.go:786/820`
//! （`SyncResourceFID`）用同一个函数计算；本实现提供
//! [`sync_note_fid`]（Go `UpdateFID`，`note_repository.go:1128-1134`，只改 fid、
//! **不动 `updated_timestamp`**，避免污染增量同步时间戳）。
//!
//! Go 用 singleflight 按 `(uid, vaultID, pathHash)` 合并并发创建（`:619-626`），
//! 并明确注释并发下仍会产生重复行（`:547-559`），查询侧用 `GetAllByPathHash`
//! + `FID IN` 兼容。本实现用 `INSERT ... WHERE NOT EXISTS` + 事务级 BusyTimeout
//! 达到「同路径不重复创建」的更强约束（**已知偏差**，见交付报告），查询侧仍实现
//! `GetAllByPathHash` 等价的 `folder_rows_by_path_hash`，以兼容生产上**已存在**的
//! Go 重复行。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Value};
use sqlx::Row;
use sqlx::sqlite::SqlitePool;

use crate::code::*;
use crate::hash::encode_hash32;
use crate::state::AppState;

/// Go `timex.TimeFormat = "2006-01-02 15:04:05"`；零值序列化为 `null`。
fn now_millis() -> i64 {
    chrono::Local::now().timestamp_millis()
}

fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// 去掉首尾 `/`（Go `strings.Trim(path, "/")`）。
pub fn trim_path(path: &str) -> String {
    path.trim_matches('/').to_string()
}

/// Go `parentPath`（`folder_service.go:725-730`）。
fn parent_path(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[..i].to_string(),
        None => String::new(),
    }
}

/// 目录部分（Go `note_service.go:717-720/749-752`、`folder_service.go:785`）。
pub fn dir_of(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[..i].to_string(),
        None => String::new(),
    }
}

#[derive(Debug, Clone)]
pub struct FolderRow {
    pub id: i64,
    pub action: String,
    pub path: String,
    pub path_hash: String,
    pub ctime: i64,
    pub mtime: i64,
    pub updated_timestamp: i64,
}

const FOLDER_COLS: &str = "id, action, path, path_hash, ctime, mtime, updated_timestamp";

impl FolderRow {
    fn from_row(r: &sqlx::sqlite::SqliteRow) -> Self {
        Self {
            id: r.get("id"),
            action: r.get("action"),
            path: r.get("path"),
            path_hash: r.get("path_hash"),
            ctime: r.get("ctime"),
            mtime: r.get("mtime"),
            updated_timestamp: r.try_get("updated_timestamp").unwrap_or(0),
        }
    }

    /// Go `dto.FolderDTO`（`internal/dto/folder_dto.go:99-111`）：`ID/Action/Level/FID`
    /// 标了 `json:"-"`，所以只剩 8 个键；时间用 `timex.Time` → `YYYY-MM-DD HH:MM:SS`
    /// 或零值 `null`。
    pub fn dto(&self, created_at: Option<String>, updated_at: Option<String>) -> Value {
        json!({
            "path": self.path,
            "pathHash": self.path_hash,
            "ctime": self.ctime,
            "mtime": self.mtime,
            "lastTime": self.updated_timestamp,
            "updatedAt": updated_at,
            "createdAt": created_at,
        })
    }
}

/// `folder` 分库连接池（错误统一转 301 `ERR_DB_QUERY`，与 Rust 现有风格一致）。
pub async fn folder_pool(state: &AppState, uid: i64) -> FnsResult<SqlitePool> {
    state
        .db
        .folder(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))
}

/// vault 名 → `vault.id`（Go `VaultService.MustGetID`，`folder_service.go:98/131/169/...`）。
/// 查不到回 420（AppError 形状由调用方决定）。
pub async fn must_vault_id(state: &AppState, uid: i64, vault: &str) -> FnsResult<i64> {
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
        .ok_or_else(|| FnsError::new(ERR_VAULT_NOT_FOUND))
}

/// Go `folderRepository.GetByPathHash`（`folder_repository.go:53-60`）：
/// `WHERE vault_id=? AND path_hash=?` 取第一条（含 `action='delete'` 的行）。
pub async fn folder_by_path_hash(
    folder_db: &SqlitePool,
    vault_id: i64,
    path_hash: &str,
) -> FnsResult<Option<FolderRow>> {
    let sql = format!("SELECT {FOLDER_COLS} FROM folder WHERE vault_id = ? AND path_hash = ? LIMIT 1");
    let row = sqlx::query(&sql)
        .bind(vault_id)
        .bind(path_hash)
        .fetch_optional(folder_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_FOLDER_GET_FAILED, e.to_string()))?;
    Ok(row.map(|r| FolderRow::from_row(&r)))
}

/// Go `folderRepository.GetAllByPathHash`（`folder_repository.go:62-73`）：
/// `WHERE vault_id=? AND path_hash=? AND action != 'delete'`（**排除已删除**）。
/// 用于兼容 Go 并发创建的重复行。
pub async fn folder_rows_by_path_hash(
    folder_db: &SqlitePool,
    vault_id: i64,
    path_hash: &str,
) -> FnsResult<Vec<FolderRow>> {
    let sql = format!(
        "SELECT {FOLDER_COLS} FROM folder WHERE vault_id = ? AND path_hash = ? AND action != 'delete'"
    );
    let rows = sqlx::query(&sql)
        .bind(vault_id)
        .bind(path_hash)
        .fetch_all(folder_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_FOLDER_GET_FAILED, e.to_string()))?;
    Ok(rows.iter().map(FolderRow::from_row).collect())
}

/// 按 id 取一行（Go `GetByID`，`folder_repository.go:44-51`）。
pub async fn folder_by_id(folder_db: &SqlitePool, id: i64) -> FnsResult<Option<FolderRow>> {
    let sql = format!("SELECT {FOLDER_COLS} FROM folder WHERE id = ?");
    let row = sqlx::query(&sql)
        .bind(id)
        .fetch_optional(folder_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(row.map(|r| FolderRow::from_row(&r)))
}

/// folder 行的时间字段（DTO 用；Go `folderService.domainToDTO` `UpdatedAt/CreatedAt`）。
pub async fn folder_times(
    folder_db: &SqlitePool,
    id: i64,
) -> (Option<String>, Option<String>) {
    let row = sqlx::query(
        "SELECT strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt,
                strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt FROM folder WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(folder_db)
    .await;
    match row {
        Ok(Some(r)) => (
            r.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
            r.try_get::<Option<String>, _>("updated_fmt").ok().flatten(),
        ),
        _ => (None, None),
    }
}

/// Go `folderRepository.GetByFID`（`folder_repository.go:75-87`）：
/// `WHERE vault_id=? AND fid=? AND action != 'delete'`。
pub async fn folders_by_fid(
    folder_db: &SqlitePool,
    vault_id: i64,
    fid: i64,
) -> FnsResult<Vec<FolderRow>> {
    let sql = format!(
        "SELECT {FOLDER_COLS} FROM folder WHERE vault_id = ? AND fid = ? AND action != 'delete'"
    );
    let rows = sqlx::query(&sql)
        .bind(vault_id)
        .bind(fid)
        .fetch_all(folder_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_FOLDER_LIST_FAILED, e.to_string()))?;
    Ok(rows.iter().map(FolderRow::from_row).collect())
}

/// Go `folderRepository.ListByUpdatedTimestamp`（`folder_repository.go:138-150`）：
/// `WHERE vault_id=? AND updated_timestamp > ?`（**包含** `action='delete'` 的行，
/// 这样删除 tombstone 才能下发；WS `FolderSync` 靠它分发 `FolderSyncDelete`）。
pub async fn folders_since(
    folder_db: &SqlitePool,
    vault_id: i64,
    last_time: i64,
) -> FnsResult<Vec<FolderRow>> {
    let sql = format!(
        "SELECT {FOLDER_COLS} FROM folder WHERE vault_id = ? AND updated_timestamp > ? ORDER BY id"
    );
    let rows = sqlx::query(&sql)
        .bind(vault_id)
        .bind(last_time)
        .fetch_all(folder_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_FOLDER_LIST_FAILED, e.to_string()))?;
    Ok(rows.iter().map(FolderRow::from_row).collect())
}

/// 把 folder 行的 `action`/`updated_timestamp` 更新（Go `folderRepository.Update`，
/// `folder_repository.go:110-128`：写 `updated_at` + `updated_timestamp=now`）。
async fn set_folder_action(
    folder_db: &SqlitePool,
    id: i64,
    action: &str,
    now: i64,
    ctime_mtime: Option<(i64, i64)>,
) -> FnsResult<()> {
    let sql = match ctime_mtime {
        Some(_) => "UPDATE folder SET action = ?, updated_timestamp = ?, updated_at = ?, ctime = ?, mtime = ? WHERE id = ?",
        None => "UPDATE folder SET action = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
    };
    let mut q = sqlx::query(sql).bind(action).bind(now).bind(now_str());
    if let Some((c, m)) = ctime_mtime {
        q = q.bind(c).bind(m);
    }
    q.bind(id)
        .execute(folder_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_FOLDER_DELETE_FAILED, e.to_string()))?;
    Ok(())
}

/// **`EnsurePathFID`**（Go `folder_service.go:604-638` + `ensurePathFIDSingle` 562-602）。
///
/// 保证 `path` 的每层目录都有 `folder` 行，返回最深一层的 `folder.id`。
/// 空路径 / 根目录返回 `0`。`fid` 链按 `parts` 前缀逐级串起来，`level = i+1`，
/// `path_hash = encode_hash32(prefix)`。
///
/// 实现差异：Go 是「先查后插」+ singleflight（仍可能重复，见其 :547-559 注释），
/// 这里用单条 `INSERT ... SELECT ... WHERE NOT EXISTS` 原子插入，避免重复行；
/// 已存在的重复行仍由 `folder_rows_by_path_hash` 兼容。
pub async fn ensure_path_fid(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    path: &str,
) -> FnsResult<i64> {
    let path = trim_path(path);
    if path.is_empty() {
        return Ok(0);
    }
    let folder_db = folder_pool(state, uid).await?;
    let parts: Vec<&str> = path.split('/').collect();
    let mut current_fid = 0i64;
    for (i, _) in parts.iter().enumerate() {
        let current_path = parts[..=i].join("/");
        let path_hash = encode_hash32(&current_path);
        let existing = folder_by_path_hash(&folder_db, vault_id, &path_hash).await?;
        let id = match existing {
            Some(f) if f.action == "delete" => {
                // Go :587-600：复活 tombstone，action='create'，ctime/mtime=now。
                let now = now_millis();
                set_folder_action(&folder_db, f.id, "create", now, Some((now, now))).await?;
                f.id
            }
            Some(f) => f.id,
            None => {
                let now = now_millis();
                let ts = now_str();
                // Go :566-576：Create 写 created_at/updated_at/updated_timestamp = now。
                let res = sqlx::query(
                    "INSERT INTO folder (vault_id, action, path, path_hash, level, fid,
                     ctime, mtime, updated_timestamp, created_at, updated_at)
                     SELECT ?, 'create', ?, ?, ?, ?, ?, ?, ?, ?, ?
                     WHERE NOT EXISTS (SELECT 1 FROM folder WHERE vault_id = ? AND path_hash = ?)",
                )
                .bind(vault_id)
                .bind(&current_path)
                .bind(&path_hash)
                .bind((i + 1) as i64)
                .bind(current_fid)
                .bind(now)
                .bind(now)
                .bind(now)
                .bind(&ts)
                .bind(&ts)
                .bind(vault_id)
                .bind(&path_hash)
                .execute(&folder_db)
                .await
                .map_err(|e| FnsError::with_details(ERR_FOLDER_MODIFY_OR_CREATE_FAILED, e.to_string()))?;
                if res.rows_affected() > 0 {
                    res.last_insert_rowid()
                } else {
                    // 并发下另一连接刚插入：重查复用（等价 Go singleflight 合并后的结果）。
                    folder_by_path_hash(&folder_db, vault_id, &path_hash)
                        .await?
                        .ok_or_else(|| {
                            FnsError::with_details(
                                ERR_FOLDER_MODIFY_OR_CREATE_FAILED,
                                "race in ensure_path_fid",
                            )
                        })?
                        .id
                }
            }
        };
        current_fid = id;
    }
    Ok(current_fid)
}

/// **`SyncResourceFID` 的同步版**（Go `folder_service.go:734-829`，取 `doSyncResourceFID`
/// 核心语义，但**同步执行**而非 `go`/协程池，保证写后立即一致、可测试）。
///
/// 对每篇给定笔记（或 `note_ids` 与 `file_ids` 皆空时全量）：
/// - `action='delete'` 跳过（Go :773-775）；
/// - 路径无 `/` → 目标 fid=0；
/// - 有 `/` → `EnsurePathFID(父目录)`；
/// - 只在 `n.FID != fid` 时 `UpdateFID`（`note_repository.go:1128-1134`），
///   **不更新 `updated_timestamp`**。
///
/// Go 在 `note_service.go:463/505/636/767`、`file_service.go:334/371/909`、
/// `note_history_service.go:392` 于「新增/修改/重命名笔记」后异步调用；本模块在
/// REST/WS 的 create/modify/rename 成功后调用同一函数。
pub async fn sync_note_fid(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    note_ids: &[i64],
) -> FnsResult<()> {
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    // 全量：Go :766 `ListByUpdatedTimestamp(0, vaultID, uid)`。
    let sql = if note_ids.is_empty() {
        "SELECT id, fid, action, path FROM note WHERE vault_id = ? AND updated_timestamp > 0"
            .to_string()
    } else {
        let marks = vec!["?"; note_ids.len()].join(",");
        format!("SELECT id, fid, action, path FROM note WHERE id IN ({marks})")
    };
    let mut q = sqlx::query(&sql);
    if note_ids.is_empty() {
        q = q.bind(vault_id);
    } else {
        for id in note_ids {
            q = q.bind(*id);
        }
    }
    let rows = q
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    for r in rows {
        let id: i64 = r.get("id");
        let old_fid: i64 = r.get("fid");
        let action: String = r.get("action");
        let path: String = r.get("path");
        if action == "delete" {
            continue;
        }
        let p = trim_path(&path);
        let fid = if p.contains('/') {
            ensure_path_fid(state, uid, vault_id, &dir_of(&p)).await?
        } else {
            0
        };
        if fid != old_fid {
            sqlx::query("UPDATE note SET fid = ? WHERE id = ?")
                .bind(fid)
                .bind(id)
                .execute(&pool)
                .await
                .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        }
    }
    Ok(())
}

/// 单篇笔记的 FID 修正便捷入口（新建/移动/重命名后调用）。
/// 等价于 Go `note_service.go:721/754` 的 `EnsurePathFID(newPathDir)` + 落 `fid`，
/// 且额外补 `SyncResourceFID` 的一致性（只改 fid，不动 updated_timestamp）。
pub async fn ensure_note_fid(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    note_id: i64,
    note_path: &str,
) -> FnsResult<i64> {
    let fid = ensure_path_fid(state, uid, vault_id, &dir_of(&trim_path(note_path))).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    sqlx::query("UPDATE note SET fid = ? WHERE id = ?")
        .bind(fid)
        .bind(note_id)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(fid)
}

/// **`CleanupEmptyAncestors`**（Go `folder_service.go:640-697` + `folderIDsAreEmpty` 699-723）。
///
/// 从 `resourcePath` 的父目录起向上逐级：
/// - 路径无 `/`（根级资源）→ 直接返回；
/// - 按 `encode_hash32(parent)` 取 `GetAllByPathHash`（**只取非删除行**）；
/// - 没有活跃行 → 继续上一级；
/// - 对每个活跃 id 检查 `GetByFID(id)` 是否有子目录（有 → 非空，立即返回，
///   Go :676-678「stops at first non-empty folder」）；
///   再查 `note.fid IN ids AND action != 'delete'` 与 `file.fid IN ids AND action != 'delete'`
///   的计数（Go `ListByFIDsCount`，`note_repository.go:1061-1070` /
///   `file_repository.go:696-705`），任一 >0 → 非空，返回；
/// - 空 → 把这些 folder 行标 `action='delete'` + `updated_timestamp=now`（Go :680-692），
///   继续上一级。
///
/// 注意：Go 的 `ListByFIDsCount` 用 `FID.In(ids...)` 但**不加** `vault_id` 过滤
/// （见 `note_repository.go:1063-1067`），此处照抄（只按 fid 计）。
pub async fn cleanup_empty_ancestors(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    resource_path: &str,
) -> FnsResult<()> {
    let path = trim_path(resource_path);
    if path.is_empty() || !path.contains('/') {
        return Ok(());
    }
    let folder_db = folder_pool(state, uid).await?;
    let note_db = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    // `file` 计数同样在 `note_db`（用户分库）上查询：若别的 worker 已在该库建立
    // `file` 表则能正确计数，表不存在时 `fetch_one` 失败按 0 处理（Go 的
    // `fileRepo.ListByFIDsCount` 在表不存在时不可能成功，此处为切片兼容）。

    let mut parent = parent_path(&path);
    while !parent.is_empty() {
        let hash = encode_hash32(&parent);
        let folders = folder_rows_by_path_hash(&folder_db, vault_id, &hash).await?;
        let ids: Vec<i64> = folders.iter().map(|f| f.id).collect();
        if ids.is_empty() {
            parent = parent_path(&parent);
            continue;
        }
        // 1) 子目录检查（Go :700-708）
        for id in &ids {
            if !folders_by_fid(&folder_db, vault_id, *id).await?.is_empty() {
                return Ok(());
            }
        }
        // 2) note 计数（Go :710-716）
        let marks = vec!["?"; ids.len()].join(",");
        let note_sql = format!(
            "SELECT COUNT(*) AS c FROM note WHERE fid IN ({marks}) AND action != 'delete'"
        );
        let mut nq = sqlx::query(&note_sql);
        for id in &ids {
            nq = nq.bind(*id);
        }
        let note_count: i64 = nq
            .fetch_one(&note_db)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
            .get("c");
        if note_count > 0 {
            return Ok(());
        }
        // 3) file 计数（Go :718-722）：若 `file` 表可用则检查，否则视为 0。
        let file_sql = format!(
            "SELECT COUNT(*) AS c FROM file WHERE fid IN ({marks}) AND action != 'delete'"
        );
        let mut fq = sqlx::query(&file_sql);
        for id in &ids {
            fq = fq.bind(*id);
        }
        if let Ok(row) = fq.fetch_one(&note_db).await {
            let c: i64 = row.get("c");
            if c > 0 {
                return Ok(());
            }
        }
        // 4) 标记删除（Go :680-692）
        let now = now_millis();
        for f in &folders {
            set_folder_action(&folder_db, f.id, "delete", now, None).await?;
        }
        parent = parent_path(&parent);
    }
    Ok(())
}

/// Go `folderService.List`（`folder_service.go:97-128`）：
/// `path` 非空则解析其 `path_hash` → `GetByPathHash` → `fid = f.ID`（查不到仍 0），
/// 再 `GetByFID(fid)` 拿直接子目录。同时拒绝头尾带 `/` 的非空 path（305）。
pub async fn list_folders_service(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
) -> FnsResult<Vec<Value>> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    check_trim_path(path)?;
    let folder_db = folder_pool(state, uid).await?;
    let mut fid = 0i64;
    if !path.is_empty() {
        let hash = non_empty_or_hash(path_hash, path);
        if let Some(f) = folder_by_path_hash(&folder_db, vault_id, &hash).await? {
            fid = f.id;
        }
    }
    let rows = folders_by_fid(&folder_db, vault_id, fid).await?;
    let mut out = Vec::with_capacity(rows.len());
    for f in &rows {
        let (ca, ua) = folder_times(&folder_db, f.id).await;
        out.push(f.dto(ca, ua));
    }
    Ok(out)
}

/// Go `folderService.UpdateOrCreate`（`folder_service.go:130-165`）：
/// `EnsurePathFID(path)` 后 `GetByID(fid)` 返回该目录的 DTO。
/// 注意：Create 的 `path` 是**目录自身**路径（不是父目录），所以 fid = 该行的 id。
pub async fn update_or_create(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
) -> FnsResult<Value> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    check_trim_path(path)?;
    let _ = path_hash; // Go 侧 Create 的 pathHash 只用于请求参数，EnsurePathFID 自行算 hash。
    let fid = ensure_path_fid(state, uid, vault_id, path)
        .await
        .map_err(|e| FnsError::with_details(ERR_FOLDER_MODIFY_OR_CREATE_FAILED, e.details.unwrap_or_default()))?;
    let folder_db = folder_pool(state, uid).await?;
    let f = folder_by_id(&folder_db, fid)
        .await?
        .ok_or_else(|| FnsError::new(ERR_DB_QUERY))?;
    let (ca, ua) = folder_times(&folder_db, f.id).await;
    Ok(f.dto(ca, ua))
}

/// Go `folderService.Delete`（`folder_service.go:167-208`）：软删
/// `action='delete'` + `updated_timestamp=now`；找不到回 445。
pub async fn delete_folder(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
) -> FnsResult<Value> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    check_trim_path(path)?;
    let hash = non_empty_or_hash(path_hash, path);
    let folder_db = folder_pool(state, uid).await?;
    let f = folder_by_path_hash(&folder_db, vault_id, &hash)
        .await?
        .ok_or_else(|| FnsError::new(ERR_FOLDER_NOT_FOUND))?;
    let now = now_millis();
    set_folder_action(&folder_db, f.id, "delete", now, None).await?;
    let (ca, ua) = folder_times(&folder_db, f.id).await;
    let mut out = f.dto(ca, ua);
    out["lastTime"] = json!(now);
    Ok(out)
}

/// Go `folderService.Rename`（`folder_service.go:327-413`）返回值：
/// `(oldFolder, newFolder)`；旧目录不存在时视为「新增」（old = null）。
/// 目标已有有效目录时，Go 走 `Delete(oldPath)` 并返回 `(oldFolder DTO, deleted DTO)`，
/// 广播 `FolderSyncRename` 的形状与正常重命名一致（见 `ws_folder.go:474-482`），
/// 此处返回 `(Some(old), Some(new))` 由 WS 侧统一广播。
pub async fn rename_folder(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
    old_path: &str,
    old_path_hash: &str,
) -> FnsResult<(Option<Value>, Value)> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    check_trim_path(path)?;
    check_trim_path(old_path)?;
    let new_hash = non_empty_or_hash(path_hash, path);
    let old_hash = non_empty_or_hash(old_path_hash, old_path);
    let folder_db = folder_pool(state, uid).await?;

    let old = match folder_by_path_hash(&folder_db, vault_id, &old_hash).await? {
        Some(f) => f,
        None => {
            // Go :353-363：旧目录不存在 → UpdateOrCreate(新路径)，old = nil。
            let created = update_or_create(state, uid, vault, path, &new_hash).await?;
            return Ok((None, created));
        }
    };
    let (oca, oua) = folder_times(&folder_db, old.id).await;
    let old_dto = old.dto(oca, oua);

    // Go :369-380：目标路径已有有效目录 → 删掉旧目录，返回 (old, deleted)。
    if let Some(existing) = folder_by_path_hash(&folder_db, vault_id, &new_hash).await? {
        if existing.action != "delete" {
            let deleted = delete_folder(state, uid, vault, old_path, &old_hash).await?;
            return Ok((Some(old_dto), deleted));
        }
    }

    // Go :382-389：旧目录标 delete。
    let now = now_millis();
    set_folder_action(&folder_db, old.id, "delete", now, None).await?;
    // Go :393-402：EnsurePathFID(新路径) → GetByID(fid)。
    let fid = ensure_path_fid(state, uid, vault_id, path).await?;
    let newf = folder_by_id(&folder_db, fid)
        .await?
        .ok_or_else(|| FnsError::new(ERR_DB_QUERY))?;
    let (ca, ua) = folder_times(&folder_db, newf.id).await;
    Ok((Some(old_dto), newf.dto(ca, ua)))
}

/// Go `folderService.ListNotes`（`folder_service.go:444-491`）：
/// `fid` 解析 → `noteRepo.ListByFID(fid, vaultID, uid, page, pageSize, sortBy, sortOrder)`
/// （`note_repository.go:982-1014`）+ `ListByFIDCount`（`:1017-1026`），
/// 可见性 `action != 'delete'`，排序 `getSortField` 白名单 `ctime|path|mtime(默认)`。
pub async fn list_notes_service(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
    sort_by: &str,
    sort_order: &str,
    page: i64,
    page_size: i64,
) -> FnsResult<(Vec<Value>, i64)> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    check_trim_path(path)?;
    let fid = resolve_fid(state, uid, vault_id, path, path_hash).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let where_sql = "vault_id = ? AND fid = ? AND action != 'delete'";
    let count_sql = format!("SELECT COUNT(*) AS c FROM note WHERE {where_sql}");
    let total: i64 = sqlx::query(&count_sql)
        .bind(vault_id)
        .bind(fid)
        .fetch_one(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
        .get("c");
    let order = order_clause(sort_by, sort_order);
    let list_sql = format!(
        "SELECT id, path, path_hash, version, size, ctime, mtime, client_name, client_type,
                client_version, updated_timestamp,
                strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt,
                strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt
         FROM note WHERE {where_sql} ORDER BY {order} LIMIT ? OFFSET ?"
    );
    let offset = if page > 1 { (page - 1) * page_size } else { 0 };
    let rows = sqlx::query(&list_sql)
        .bind(vault_id)
        .bind(fid)
        .bind(page_size)
        .bind(offset)
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "path": r.get::<String, _>("path"),
                "pathHash": r.get::<String, _>("path_hash"),
                "version": r.get::<i64, _>("version"),
                "size": r.get::<i64, _>("size"),
                "ctime": r.get::<i64, _>("ctime"),
                "mtime": r.get::<i64, _>("mtime"),
                "clientName": r.try_get::<String, _>("client_name").unwrap_or_default(),
                "clientType": r.try_get::<String, _>("client_type").unwrap_or_default(),
                "clientVersion": r.try_get::<String, _>("client_version").unwrap_or_default(),
                "lastTime": r.get::<i64, _>("updated_timestamp"),
                "updatedAt": r.try_get::<Option<String>, _>("updated_fmt").ok().flatten(),
                "createdAt": r.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
            })
        })
        .collect();
    Ok((list, total))
}

/// Go `folderService.ListFiles`（`folder_service.go:493-542`）+
/// `fileRepository.ListByFID`（`file_repository.go:625-655`）。
///
/// **依赖**：`file` 表在 `db_user_file_<uid>.sqlite3`（生产实测），当前 Rust 的
/// `Db` 未提供该分库。这里尝试在用户分库里查 `file` 表；表不存在时返回空列表
/// （与 Go 在无附件数据时的结果一致），并在报告中标注为已知偏差。
pub async fn list_files_service(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
    sort_by: &str,
    sort_order: &str,
    page: i64,
    page_size: i64,
) -> FnsResult<(Vec<Value>, i64)> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    check_trim_path(path)?;
    let fid = resolve_fid(state, uid, vault_id, path, path_hash).await?;
    let pool = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let exists: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='file'",
    )
    .fetch_optional(&pool)
    .await
    .unwrap_or(None);
    if exists.is_none() {
        return Ok((Vec::new(), 0));
    }
    let where_sql = "vault_id = ? AND fid = ? AND action != 'delete'";
    let total: i64 = match sqlx::query(&format!("SELECT COUNT(*) AS c FROM file WHERE {where_sql}"))
        .bind(vault_id)
        .bind(fid)
        .fetch_one(&pool)
        .await
    {
        Ok(r) => r.get("c"),
        Err(_) => return Ok((Vec::new(), 0)),
    };
    let order = order_clause(sort_by, sort_order);
    let offset = if page > 1 { (page - 1) * page_size } else { 0 };
    let rows = match sqlx::query(&format!(
        "SELECT id, path, path_hash, content_hash, size, ctime, mtime, rename, updated_timestamp,
                strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt,
                strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt
         FROM file WHERE {where_sql} ORDER BY {order} LIMIT ? OFFSET ?"
    ))
    .bind(vault_id)
    .bind(fid)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&pool)
    .await
    {
        Ok(v) => v,
        Err(_) => return Ok((Vec::new(), 0)),
    };
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "path": r.get::<String, _>("path"),
                "pathHash": r.get::<String, _>("path_hash"),
                "contentHash": r.try_get::<String, _>("content_hash").unwrap_or_default(),
                "rename": r.try_get::<i64, _>("rename").unwrap_or(0),
                "size": r.get::<i64, _>("size"),
                "ctime": r.get::<i64, _>("ctime"),
                "mtime": r.get::<i64, _>("mtime"),
                "lastTime": r.get::<i64, _>("updated_timestamp"),
                "updatedAt": r.try_get::<Option<String>, _>("updated_fmt").ok().flatten(),
                "createdAt": r.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
            })
        })
        .collect();
    Ok((list, total))
}

/// Go `folderService.GetTree`（`folder_service.go:831-948`）。
///
/// - 用 `ListByUpdatedTimestamp(0, vaultID, uid)` 取**全部** folder 行，
///   跳过 `action='delete'`，按 `path` 去重并收集同路径的所有 `ids`（:852-866）；
/// - 按 fid 分组聚合 note/file 计数（:875-891），失败回落空 map；
/// - `rootNoteCount/rootFileCount` = `ListByFIDCount(0)`（:893-903）；
/// - 按父路径建树，`depth>0 && currentDepth>=depth` 时不再展开子节点（:926-928）；
/// - 节点键 `path/name/noteCount/fileCount/children?`（`folder_dto.go:115-121`）。
pub async fn get_tree_service(
    state: &AppState,
    uid: i64,
    vault: &str,
    depth: i64,
) -> FnsResult<Value> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    let folder_db = folder_pool(state, uid).await?;
    let all = folders_since(&folder_db, vault_id, 0).await?;
    struct Info {
        parent: String,
        ids: Vec<i64>,
    }
    let mut by_path: HashMap<String, Info> = HashMap::new();
    for f in &all {
        if f.action == "delete" {
            continue;
        }
        let e = by_path.entry(f.path.clone()).or_insert_with(|| Info {
            parent: parent_path(&f.path),
            ids: Vec::new(),
        });
        e.ids.push(f.id);
    }
    let all_ids: Vec<i64> = by_path.values().flat_map(|i| i.ids.iter().copied()).collect();
    let note_counts = count_by_fids(state, uid, vault_id, &all_ids, "note").await;
    let file_counts = count_by_fids(state, uid, vault_id, &all_ids, "file").await;
    let mut note_by_path: HashMap<String, i64> = HashMap::new();
    let mut file_by_path: HashMap<String, i64> = HashMap::new();
    for (p, info) in &by_path {
        let mut n = 0;
        let mut f = 0;
        for id in &info.ids {
            n += note_counts.get(id).copied().unwrap_or(0);
            f += file_counts.get(id).copied().unwrap_or(0);
        }
        note_by_path.insert(p.clone(), n);
        file_by_path.insert(p.clone(), f);
    }
    // root counts（Go :893-903）
    let root_note_count = count_by_fid(state, uid, vault_id, 0, "note").await;
    let root_file_count = count_by_fid(state, uid, vault_id, 0, "file").await;
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for (p, info) in &by_path {
        children.entry(info.parent.clone()).or_default().push(p.clone());
    }
    for v in children.values_mut() {
        v.sort();
    }
    fn node(
        path: &str,
        depth_now: i64,
        max_depth: i64,
        children: &HashMap<String, Vec<String>>,
        note_by_path: &HashMap<String, i64>,
        file_by_path: &HashMap<String, i64>,
    ) -> Value {
        let name = path.rsplit('/').next().unwrap_or(path).to_string();
        let mut out = json!({
            "path": path,
            "name": name,
            "noteCount": note_by_path.get(path).copied().unwrap_or(0),
            "fileCount": file_by_path.get(path).copied().unwrap_or(0),
        });
        if max_depth > 0 && depth_now >= max_depth {
            return out;
        }
        if let Some(kids) = children.get(path) {
            if !kids.is_empty() {
                let arr: Vec<Value> = kids
                    .iter()
                    .map(|p| node(p, depth_now + 1, max_depth, children, note_by_path, file_by_path))
                    .collect();
                out["children"] = Value::Array(arr);
            }
        }
        out
    }
    let roots: Vec<Value> = children
        .get("")
        .map(|v| {
            v.iter()
                .map(|p| node(p, 1, depth, &children, &note_by_path, &file_by_path))
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({
        "folders": roots,
        "rootNoteCount": root_note_count,
        "rootFileCount": root_file_count,
    }))
}

/// Go `CountByFIDs`（`note_repository.go:1076-1105` / `file_repository.go:711-737`）：
/// `SELECT fid, COUNT(*) AS count FROM <t> WHERE vault_id=? AND fid IN (...) AND action != 'delete' GROUP BY fid`。
/// 表不存在 / 查询失败回落空 map（Go :876-882 对失败也是回落空 map）。
async fn count_by_fids(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    ids: &[i64],
    table: &str,
) -> HashMap<i64, i64> {
    if ids.is_empty() {
        return HashMap::new();
    }
    let Ok(pool) = state.db.user(uid).await else {
        return HashMap::new();
    };
    let marks = vec!["?"; ids.len()].join(",");
    let sql = format!(
        "SELECT fid, COUNT(*) AS c FROM {table} WHERE vault_id = ? AND fid IN ({marks}) AND action != 'delete' GROUP BY fid"
    );
    let mut q = sqlx::query(&sql).bind(vault_id);
    for id in ids {
        q = q.bind(*id);
    }
    let Ok(rows) = q.fetch_all(&pool).await else {
        return HashMap::new();
    };
    rows.iter()
        .map(|r| (r.get::<i64, _>("fid"), r.get::<i64, _>("c")))
        .collect()
}

/// Go `ListByFIDCount(0, vaultID, uid)`（`note_repository.go:1017-1026`）。
async fn count_by_fid(state: &AppState, uid: i64, vault_id: i64, fid: i64, table: &str) -> i64 {
    let Ok(pool) = state.db.user(uid).await else {
        return 0;
    };
    let sql = format!(
        "SELECT COUNT(*) AS c FROM {table} WHERE vault_id = ? AND fid = ? AND action != 'delete'"
    );
    match sqlx::query(&sql).bind(vault_id).bind(fid).fetch_one(&pool).await {
        Ok(r) => r.get("c"),
        Err(_) => 0,
    }
}

/// Go `folderService` 五个入口共用的 path 校验：
/// `if params.Path != strings.Trim(params.Path, "/") && params.Path != ""` → 305
/// + details `"path cannot be empty"`（`folder_service.go:103-105,136-138,...`）。
fn check_trim_path(path: &str) -> FnsResult<()> {
    if trim_path(path) != path && !path.is_empty() {
        return Err(FnsError::with_details(
            ERR_INVALID_PARAMS,
            "path cannot be empty",
        ));
    }
    Ok(())
}

/// Go `folder_service.go:109-111,140-142,425-427,...`：`pathHash` 为空时用
/// `util.EncodeHash32(path)` 补齐；非空时**信任调用方传入值**。
pub fn non_empty_or_hash(path_hash: &str, path: &str) -> String {
    if path_hash.is_empty() {
        encode_hash32(path)
    } else {
        path_hash.to_string()
    }
}

/// `path` → `fid`（Go `List/ListNotes/ListFiles` 的 :107-116 / :454-463 / :503-512）。
/// 查不到 folder 行时 fid 保持 0（**不报错**）。
pub async fn resolve_fid(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    path: &str,
    path_hash: &str,
) -> FnsResult<i64> {
    if path.is_empty() {
        return Ok(0);
    }
    let hash = non_empty_or_hash(path_hash, path);
    let folder_db = folder_pool(state, uid).await?;
    Ok(folder_by_path_hash(&folder_db, vault_id, &hash)
        .await?
        .map(|f| f.id)
        .unwrap_or(0))
}

/// Go `getSortField` + `buildOrderClause`（`note_repository.go:752-777`；file 版
/// `file_repository.go:816-844` 语义相同）。
fn order_clause(sort_by: &str, sort_order: &str) -> &'static str {
    let field = match sort_by {
        "ctime" => "ctime",
        "path" => "path",
        _ => "mtime",
    };
    let dir = if sort_order == "asc" { "asc" } else { "desc" };
    match (field, dir) {
        ("ctime", "asc") => "ctime asc",
        ("ctime", _) => "ctime desc",
        ("path", "asc") => "path asc",
        ("path", _) => "path desc",
        ("mtime", "asc") => "mtime asc",
        _ => "mtime desc",
    }
}

/// 供 WS `FolderSync` 用：Go `ListByUpdatedTimestamp` 的 DTO 去重
/// （`folder_service.go:302-325` 按 `pathHash` 去重；`doFolderSync` 在 :248 用返回值）。
/// 返回的 `(dto, action)` 供分页队列使用。
pub async fn folders_since_dedup(
    state: &AppState,
    uid: i64,
    vault: &str,
    last_time: i64,
) -> FnsResult<Vec<(FolderRow, Value)>> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    let folder_db = folder_pool(state, uid).await?;
    let rows = folders_since(&folder_db, vault_id, last_time).await?;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for f in rows {
        if !seen.insert(f.path_hash.clone()) {
            continue;
        }
        let (ca, ua) = folder_times(&folder_db, f.id).await;
        out.push((f.clone(), f.dto(ca, ua)));
    }
    Ok(out)
}

/// REST/WS 写操作成功后统一调用：Go `note_service.go:463/505/636/767` 的
/// `SyncResourceFID` + `:768` 的 `CleanupEmptyAncestors`。
/// 失败只记 warn（Go 对 CleanupEmptyAncestors 也是 Warn 后继续，:768-775）。
pub async fn after_note_write(
    state: Arc<AppState>,
    uid: i64,
    vault_id: i64,
    note_id: i64,
    old_path: Option<&str>,
) {
    if let Err(e) = sync_note_fid(&state, uid, vault_id, &[note_id]).await {
        tracing::warn!(target: "fns_rust::folder", "sync_note_fid failed: {:?}", e);
    }
    if let Some(p) = old_path {
        if let Err(e) = cleanup_empty_ancestors(&state, uid, vault_id, p).await {
            tracing::warn!(target: "fns_rust::folder", "cleanup_empty_ancestors failed: {:?}", e);
        }
    }
}

// ---------------------------------------------------------------------------
// DeleteTree（Go `folder_service.go:210-303`，MCP `folder_delete` 专用）
// ---------------------------------------------------------------------------

/// `isPathWithinPrefix`（Go `internal/dao/path_prefix.go:5-12`）：
/// `path` 去掉首尾 `/` 后必须严格位于 `prefix + "/"` 之下（不等于 prefix）。
fn is_path_within_prefix(path: &str, prefix: &str) -> bool {
    let path = path.trim_matches('/');
    let prefix = prefix.trim_matches('/');
    if path.is_empty() || prefix.is_empty() || path == prefix {
        return false;
    }
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// Go `folderService.DeleteTree`（`folder_service.go:210-303`）：
/// **递归**软删一个目录（含其下所有笔记、附件与子目录）。
///
/// 与 [`delete_folder`]（Go `Delete`，`folder_service.go:167-208`）的区别：
/// `Delete` 只软删目录行本身（REST `DELETE /api/folder` 用它），
/// `DeleteTree` 会把子树里的资源一并软删（只有 MCP `folder_delete` 用它）。
///
/// 逐条对齐：
/// 1. `path` 去首尾 `/` 后为空 → 305 + `"path cannot be empty"`（`:216-219`）；
/// 2. `GetAllByPathHash`（`folder_repository.go:62-73`，排除 `action='delete'`）
///    一条都没有 → 445（`:224-233`），取第 0 条为 `root`；
/// 3. 子目录 / 笔记 / 附件按 `path LIKE '<path>/%'` 收集（`*_repository.go` 的
///    `ListByPathPrefix`，均排除 `action='delete'`，并再用 `isPathWithinPrefix` 过滤）；
/// 4. 笔记走 `UpdateDelete`（`note_repository.go:474-499`：只写
///    `action/rename/client*/updated_timestamp`，**不动 `updated_at`**）；
///    附件走 `fileRepository.Update`（`file_repository.go:302-345`：整行 `Save`，
///    `updated_at` 刷新、`save_path` 清空）；
/// 5. 子目录按层级**由深到浅**软删，再删 `root`（`:275-294`）；
/// 6. 返回值是 `root` 的 DTO，其 `lastTime` = 本次的 now，但 `updatedAt` /
///    `createdAt` 仍是**更新前**的库值 —— 因为 Go 的 `folderRepository.Update`
///    （`folder_repository.go:110-128`）写的是新建的 model，没有回填 domain 对象。
pub async fn delete_tree(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
    client_type: &str,
) -> FnsResult<Value> {
    let vault_id = must_vault_id(state, uid, vault).await?;
    let path = trim_path(path);
    if path.is_empty() {
        return Err(FnsError::with_details(
            ERR_INVALID_PARAMS,
            "path cannot be empty",
        ));
    }
    let hash = non_empty_or_hash(path_hash, &path);
    let folder_db = folder_pool(state, uid).await?;

    let roots = folder_rows_by_path_hash(&folder_db, vault_id, &hash).await?;
    let Some(root) = roots.first().cloned() else {
        return Err(FnsError::new(ERR_FOLDER_NOT_FOUND));
    };
    // 更新前的时间（见上方第 6 条）。
    let (created_at, updated_at) = folder_times(&folder_db, root.id).await;

    let note_db = state
        .db
        .user(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let file_db = state
        .db
        .file(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let like = format!("{path}/%");
    let now = now_millis();

    // 1) 子路径下的笔记。
    let note_rows = sqlx::query(
        "SELECT id, path FROM note WHERE vault_id = ? AND path LIKE ? AND action != 'delete'",
    )
    .bind(vault_id)
    .bind(&like)
    .fetch_all(&note_db)
    .await
    .map_err(|e| FnsError::with_details(ERR_NOTE_LIST_FAILED, e.to_string()))?;
    for row in &note_rows {
        let p: String = row.try_get("path").unwrap_or_default();
        if !is_path_within_prefix(&p, &path) {
            continue;
        }
        let id: i64 = row.get("id");
        sqlx::query(
            "UPDATE note SET action = 'delete', rename = 0, client_name = ?, client_type = ?,
             client_version = ?, updated_timestamp = ? WHERE id = ?",
        )
        .bind("")
        .bind(client_type)
        .bind("")
        .bind(now_millis())
        .bind(id)
        .execute(&note_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    }

    // 2) 子路径下的附件。
    let file_rows = sqlx::query(
        "SELECT id, path FROM file WHERE vault_id = ? AND path LIKE ? AND action != 'delete'",
    )
    .bind(vault_id)
    .bind(&like)
    .fetch_all(&file_db)
    .await
    .map_err(|e| FnsError::with_details(ERR_FILE_LIST_FAILED, e.to_string()))?;
    for row in &file_rows {
        let p: String = row.try_get("path").unwrap_or_default();
        if !is_path_within_prefix(&p, &path) {
            continue;
        }
        let id: i64 = row.get("id");
        sqlx::query(
            "UPDATE file SET action = 'delete', rename = 0, save_path = '',
             updated_timestamp = ?, updated_at = ? WHERE id = ?",
        )
        .bind(now_millis())
        .bind(now_str())
        .bind(id)
        .execute(&file_db)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    }

    // 3) 子目录按层级由深到浅软删，再删 root。
    let mut children = sqlx::query(&format!(
        "SELECT {FOLDER_COLS} FROM folder WHERE vault_id = ? AND path LIKE ? AND action != 'delete'"
    ))
    .bind(vault_id)
    .bind(&like)
    .fetch_all(&folder_db)
    .await
    .map_err(|e| FnsError::with_details(ERR_FOLDER_LIST_FAILED, e.to_string()))?
    .iter()
    .map(FolderRow::from_row)
    .filter(|f| is_path_within_prefix(&f.path, &path))
    .collect::<Vec<_>>();
    // `sort.SliceStable`：按 `/` 个数降序（`folder_service.go:275-279`）。
    children.sort_by(|a, b| {
        let da = a.path.matches('/').count();
        let db = b.path.matches('/').count();
        db.cmp(&da)
    });

    let mut targets = children;
    targets.extend(roots.iter().cloned());
    for f in &targets {
        if f.action == "delete" {
            continue;
        }
        set_folder_action(&folder_db, f.id, "delete", now, None).await?;
    }

    let mut out = root.dto(created_at, updated_at);
    out["lastTime"] = json!(now);
    Ok(out)
}
