//! 写路径副作用（P0-14）：`CountSizeSum` 防抖统计与 REST 访问日志。
//!
//! 对齐 Go：
//! - `internal/service/note_service.go:902-935`：`CountSizeSum` 每次调用重置同一
//!   `(uid, vaultID)` 的 10s 计时器，届时执行
//!   `internal/dao/note_repository.go:957-978` 的
//!   `SUM(size)/COUNT(size) WHERE vault_id=? AND action != 'delete' AND rename = 0`，
//!   并写 `vault.note_count/note_size/updated_at`（`vault_repository.go:163-176`）；
//! - `internal/middleware/user_auth_token.go:153-173`：鉴权成功后异步记录
//!   `auth_token_log`，并更新 `auth_token.last_used_at`；
//!   `internal/service/token_service.go:434-448` 对 `(tokenID, protocol)` 做 30s 限流
//!   （`last_used_at` 每请求都更新，日志行 30s 内只写一条）。

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use sqlx::Row;

use crate::state::AppState;

/// 防抖延迟（Go `time.AfterFunc(10*time.Second, ...)`）。
const COUNT_SIZE_DELAY: Duration = Duration::from_secs(10);
/// 访问日志限流窗口（Go `30*time.Second`）。
const ACCESS_LOG_WINDOW: Duration = Duration::from_secs(30);

fn now_str() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Go/GORM 写 `time.Time` 列（如 `auth_token.last_used_at`）的默认格式：
/// `2006-01-02 15:04:05.999999999-07:00`（空格分隔、最多 9 位小数、去尾 0）。
fn last_used_at_str() -> String {
    let now = Local::now();
    let nanos = now.timestamp_subsec_nanos();
    let base = now.format("%Y-%m-%d %H:%M:%S").to_string();
    if nanos == 0 {
        return format!("{base}{}", now.format("%:z"));
    }
    let frac = format!("{nanos:09}");
    let frac = frac.trim_end_matches('0');
    format!("{base}.{frac}{}", now.format("%:z"))
}

/// 安排一次 `CountSizeSum`（后写覆盖前写，10s 后执行）。
pub fn schedule_count_size_sum(state: Arc<AppState>, uid: i64, vault_id: i64) {
    if state.cfg().readonly {
        return;
    }
    tokio::spawn(async move {
        let gen = {
            let mut guard = state.count_size_gen.lock().await;
            let g = guard.entry((uid, vault_id)).or_insert(0);
            *g += 1;
            *g
        };
        tokio::time::sleep(COUNT_SIZE_DELAY).await;
        {
            let guard = state.count_size_gen.lock().await;
            if guard.get(&(uid, vault_id)).copied() != Some(gen) {
                return;
            }
        }
        if let Err(e) = count_size_sum_once(&state, uid, vault_id).await {
            tracing::error!(uid, vault_id, error = %e, "count_size_sum failed");
        }
    });
}

/// 立即统计并回写 vault（供测试与内部调用）。
pub async fn count_size_sum_once(
    state: &AppState,
    uid: i64,
    vault_id: i64,
) -> Result<(), String> {
    if state.cfg().readonly {
        return Err("read-only mode: write is disabled".to_string());
    }
    let user_pool = state.db.user(uid).await.map_err(|e| e.to_string())?;
    let row = sqlx::query(
        "SELECT COALESCE(SUM(size), 0) AS size, COUNT(size) AS count
         FROM note WHERE vault_id = ? AND action != 'delete' AND rename = 0",
    )
    .bind(vault_id)
    .fetch_one(&user_pool)
    .await
    .map_err(|e| e.to_string())?;
    let size: i64 = row.get("size");
    let count: i64 = row.get("count");

    let vault_pool = state.db.vault(uid).await.map_err(|e| e.to_string())?;
    sqlx::query("UPDATE vault SET note_count = ?, note_size = ?, updated_at = ? WHERE id = ?")
        .bind(count)
        .bind(size)
        .bind(now_str())
        .bind(vault_id)
        .execute(&vault_pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// 鉴权成功后记录的访问日志字段（`user_auth_token.go:161-171`）。
#[derive(Debug, Clone, Default)]
pub struct AccessLog {
    pub token_id: i64,
    pub uid: i64,
    pub protocol: String,
    pub client: String,
    pub client_name: String,
    pub client_version: String,
    pub ip: String,
    pub ua: String,
    pub status_code: i64,
}

/// 异步记录访问日志。等价 Go 的 `go func(){ RecordAccessLog(...) }()`。
pub fn record_access_log(state: &Arc<AppState>, log: AccessLog) {
    if state.cfg().readonly {
        return;
    }
    let state = Arc::clone(state);
    tokio::spawn(async move {
        if let Err(e) = process_access_log(&state, &log).await {
            tracing::debug!(error = %e, "auth token log failed");
        }
    });
}

async fn process_access_log(state: &AppState, log: &AccessLog) -> Result<(), String> {
    // Go `UpdateLastUsedAt` 在限流判断之前，每请求都写。
    sqlx::query("UPDATE auth_token SET last_used_at = ? WHERE id = ?")
        .bind(last_used_at_str())
        .bind(log.token_id)
        .execute(&state.db.main)
        .await
        .map_err(|e| e.to_string())?;

    let key = (log.token_id, log.protocol.clone());
    {
        let now = Instant::now();
        let mut guard = state.auth_log_last.lock().await;
        if let Some(last) = guard.get(&key) {
            if now.duration_since(*last) < ACCESS_LOG_WINDOW {
                return Ok(());
            }
        }
        guard.insert(key, now);
    }

    // Go `note_history_repository` 同名 Create 只写这十个字段：`path`/`method` 恒空。
    sqlx::query(
        "INSERT INTO auth_token_log (token_id, uid, protocol, client, client_name,
         client_version, path, method, ip, ua, status_code, created_at)
         VALUES (?, ?, ?, ?, ?, ?, '', '', ?, ?, ?, ?)",
    )
    .bind(log.token_id)
    .bind(log.uid)
    .bind(&log.protocol)
    .bind(&log.client)
    .bind(&log.client_name)
    .bind(&log.client_version)
    .bind(&log.ip)
    .bind(&log.ua)
    .bind(log.status_code)
    .bind(now_str())
    .execute(&state.db.main)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}
