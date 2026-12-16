//! 同步日志（sync log）：写路径 + 查询。
//!
//! 对齐 Go：
//! - 领域模型与枚举：`internal/domain/domain_sync_log.go:14-62`；
//! - 写服务：`internal/service/sync_log_service.go:105-145`（`Log()`）；
//! - 数据访问：`internal/dao/sync_log_repository.go:63`（`Create`）/ `:124`（`List`）；
//! - 读端点：`internal/routers/api_router/handler_sync_log.go:40-91`；
//! - 表结构：`internal/model/sync_log.gen.go:12-28`，生产 `db_user_sync_log_<uid>.sqlite3` 实测一致。
//!
//! 分库：每个 uid 一个库（Go 库键 `user_sync_log_<uid>`，`sync_log_repository.go:33`），
//! 因此 `List` 的 SQL **不带 uid 过滤**（Go 同样只靠分库隔离）。
//!
//! ## 与 Go 的三处有意差异（均已在交付报告记录）
//!
//! 1. **批量 flush**：Go 把条目推进容量 4096 的有界 channel，由后台 worker 每 500ms 或
//!    攒满 100 条批量 flush（`sync_log_service.go:22-31,157-215`），队列满时丢弃。
//!    本实现同样「写路径只入队、不落库」，但由单 worker **逐条** INSERT（无批量合并、
//!    无界队列不丢条目）。可见语义（异步、永不改变调用方结果）一致；差别只在批量粒度。
//!    之所以不做批量：批量要额外的定时器/停机 flush，收益仅是写入次数，与 v1 优先级不符。
//! 2. **只读模式**：`FNS_READONLY=true`（影子实例）时直接跳过写入，避免每个写请求都产生
//!    一条 SQLite 只读错误日志。Go 无此模式。
//! 3. **client_name / client_version**：恒为空串，原因见 [`record`] 的注释。

use std::sync::Arc;

use serde_json::{json, Value};
use sqlx::Row;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::code::*;
use crate::config::Config;
use crate::db::Db;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// 枚举（Go `internal/domain/domain_sync_log.go:14-62`）
// ---------------------------------------------------------------------------

/// 资源类型：笔记。
pub const TYPE_NOTE: &str = "note";
/// 资源类型：附件。
pub const TYPE_FILE: &str = "file";
/// 资源类型：配置。
pub const TYPE_SETTING: &str = "setting";
/// 资源类型：文件夹。
pub const TYPE_FOLDER: &str = "folder";

/// 动作：新建。
pub const ACTION_CREATE: &str = "create";
/// 动作：修改（内容或 mtime）。
pub const ACTION_MODIFY: &str = "modify";
/// 动作：软删除（移入回收站）。
pub const ACTION_SOFT_DELETE: &str = "soft_delete";
/// 动作：彻底删除（清空回收站）。
pub const ACTION_DELETE: &str = "delete";
/// 动作：重命名。
pub const ACTION_RENAME: &str = "rename";
/// 动作：从回收站恢复。
pub const ACTION_RESTORE: &str = "restore";

/// 状态：成功（Go `sync_log_service.go:130` 恒写 1）。
pub const STATUS_SUCCESS: i64 = 1;

/// 时间格式（Go `timex.TimeFormat`，`pkg/timex/time.go:10`）。
fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

// ---------------------------------------------------------------------------
// 写路径
// ---------------------------------------------------------------------------

/// 一条待落库的同步日志（队列元素）。
#[derive(Debug, Clone)]
pub struct Entry {
    pub uid: i64,
    pub vault_id: i64,
    pub log_type: String,
    pub action: String,
    pub changed_fields: String,
    pub path: String,
    pub path_hash: String,
    pub client_type: String,
    pub size: i64,
}

/// 记录一条同步日志（best-effort，**永不**影响调用方结果）。
///
/// 对应 Go `SyncLogService.Log`（`internal/service/sync_log_service.go:105-145`）：
/// 只做一次入队，任何失败只记录警告并丢弃，不向上返回错误。参数顺序与 Go 的 `Log()`
/// 一致，便于逐调用点对拍。
///
/// 已知差异：`client_name` / `client_version` 恒为空串 —— Rust 的 `service` 层只拿到
/// `client_type`（`routes/note.rs:203`、`mcp.rs:388` 传的是 `auth.client_type`），
/// 而 Go 从请求头 `x-client-name` / `x-client-version` 取（`api_router/handler.go:40-52`）。
/// 生产实测 `sync_log.client_name` 绝大多数为空、`client_type` 有值，故影响有限。
#[allow(clippy::too_many_arguments)]
pub fn record(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    log_type: &str,
    action: &str,
    changed_fields: &str,
    path: &str,
    path_hash: &str,
    client_type: &str,
    size: i64,
) {
    if state.cfg().readonly {
        return;
    }
    state.send_sync_log(Entry {
        uid,
        vault_id,
        log_type: log_type.to_string(),
        action: action.to_string(),
        changed_fields: changed_fields.to_string(),
        path: path.to_string(),
        path_hash: path_hash.to_string(),
        client_type: client_type.to_string(),
        size,
    });
}

/// 后台 worker：串行消费队列并逐条落库（保证 FIFO，与 Go 的批量 flush 同序）。
///
/// 由 [`AppState::new`](crate::state::AppState::new) 在 tokio 运行时内启动；
/// 队列的发送端随 `AppState` 一起存活，进程退出时任务自然结束。
pub async fn run_worker(cfg: Arc<Config>, db: Db, mut rx: UnboundedReceiver<Entry>) {
    while let Some(entry) = rx.recv().await {
        if cfg.readonly {
            continue;
        }
        if let Err(e) = insert(&db, &entry).await {
            tracing::warn!(
                "sync_log: insert failed uid={} type={} action={}: {e}",
                entry.uid,
                entry.log_type,
                entry.action
            );
        }
    }
}

/// 落库一条（列与 Go `sync_log_repository.go:63-88` 的 `Create` 完全一致：
/// `message` 不写（空串默认）、`status` 恒 1、`created_at` 给本地时间字符串）。
async fn insert(db: &Db, entry: &Entry) -> Result<(), sqlx::Error> {
    let pool = db.sync_log(entry.uid).await?;
    sqlx::query(
        "INSERT INTO sync_log (uid, vault_id, type, action, changed_fields, path, path_hash,
         size, client_name, client_type, client_version, status, message, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', ?, '', ?)",
    )
    .bind(entry.uid)
    .bind(entry.vault_id)
    .bind(&entry.log_type)
    .bind(&entry.action)
    .bind(&entry.changed_fields)
    .bind(&entry.path)
    .bind(&entry.path_hash)
    .bind(entry.size)
    .bind(&entry.client_type)
    .bind(STATUS_SUCCESS)
    .bind(now_str())
    .execute(&pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 读路径
// ---------------------------------------------------------------------------

/// 分页查询结果：`(list, totalRows)`。
///
/// `total` 是 **不带 vault 过滤** 的计数 —— 与 Go 一致：vault 过滤在 service 层内存里做
/// （`internal/service/sync_log_service.go:255-263`），因此 `totalRows` 可能大于
/// 过滤后可见的行数。这是 Go 的既有行为，此处照抄不修。
pub struct Page {
    pub list: Vec<Value>,
    pub total_rows: i64,
}

/// 查询同步日志（对齐 Go `sync_log_repository.go:124-176` 的 `List` +
/// `sync_log_service.go:226-239` 的 vault 过滤 + `domainToDTO`）。
///
/// - `log_type` / `action` 为空串表示不过滤（`WHERE type = ?` 按需拼接）；
/// - 排序恒为 `ORDER BY id DESC`；
/// - `page < 1` → 1，`page_size < 1` → 20（repo 侧兜底，见 `sync_log_repository.go:140-145`）；
/// - `vault_id > 0` 时**在内存里**过滤（不在 SQL 里），`total` 不变。
pub async fn list(
    state: &Arc<AppState>,
    uid: i64,
    vault_id: i64,
    log_type: &str,
    action: &str,
    page: i64,
    page_size: i64,
) -> Result<Page, FnsError> {
    let pool = state
        .db
        .sync_log(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let mut where_sql = String::new();
    if !log_type.is_empty() {
        where_sql.push_str(" AND type = ?");
    }
    if !action.is_empty() {
        where_sql.push_str(" AND action = ?");
    }

    let count_sql = format!("SELECT COUNT(*) AS c FROM sync_log WHERE 1=1{where_sql}");
    let mut q = sqlx::query(&count_sql);
    if !log_type.is_empty() {
        q = q.bind(log_type);
    }
    if !action.is_empty() {
        q = q.bind(action);
    }
    let total_rows: i64 = q
        .fetch_one(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?
        .get("c");

    let page = if page < 1 { 1 } else { page };
    let page_size = if page_size < 1 { 20 } else { page_size };
    let offset = (page - 1) * page_size;

    let list_sql = format!(
        "SELECT vault_id, type, action, changed_fields, path, path_hash, size,
                client_name, client_type, client_version, status, message,
                strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt
         FROM sync_log WHERE 1=1{where_sql} ORDER BY id DESC LIMIT ? OFFSET ?"
    );
    let mut q = sqlx::query(&list_sql);
    if !log_type.is_empty() {
        q = q.bind(log_type);
    }
    if !action.is_empty() {
        q = q.bind(action);
    }
    let rows = q
        .bind(page_size)
        .bind(offset)
        .fetch_all(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    let mut list: Vec<Value> = Vec::with_capacity(rows.len());
    for row in rows {
        let row_vault_id: i64 = row.try_get("vault_id").unwrap_or(0);
        // Go `sync_log_service.go:226-239`：vault 过滤在 service 层做，total 不变。
        if vault_id > 0 && row_vault_id != vault_id {
            continue;
        }
        list.push(json!({
            // Go `SyncLogDTO.ID` 是 `json:"-"`，不出现在响应里。
            "vaultId": row_vault_id,
            "type": row.try_get::<String, _>("type").unwrap_or_default(),
            "action": row.try_get::<String, _>("action").unwrap_or_default(),
            "changedFields": row.try_get::<String, _>("changed_fields").unwrap_or_default(),
            "path": row.try_get::<String, _>("path").unwrap_or_default(),
            "pathHash": row.try_get::<String, _>("path_hash").unwrap_or_default(),
            "size": row.try_get::<i64, _>("size").unwrap_or(0),
            "clientName": row.try_get::<String, _>("client_name").unwrap_or_default(),
            "clientType": row.try_get::<String, _>("client_type").unwrap_or_default(),
            "clientVersion": row.try_get::<String, _>("client_version").unwrap_or_default(),
            "status": row.try_get::<i64, _>("status").unwrap_or(0),
            "message": row.try_get::<String, _>("message").unwrap_or_default(),
            // Go `timex.Time.MarshalJSON`：零值输出 null，否则 `YYYY-MM-DD HH:MM:SS`。
            "createdAt": row.try_get::<Option<String>, _>("created_fmt").ok().flatten(),
        }));
    }

    Ok(Page { list, total_rows })
}
