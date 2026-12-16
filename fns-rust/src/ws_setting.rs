//! WebSocket 配置写通道与配置同步（P0-8 `Setting*`）。
//!
//! 逐 action 对齐 Go `internal/routers/websocket_router/ws_setting.go`：
//!
//! | 接收 action | Go handler | 行 | RBAC |
//! |---|---|---|---|
//! | `SettingModify` | `SettingModify` | ws_setting.go:35 | `config_w` |
//! | `SettingCheck` | `SettingModifyCheck` | ws_setting.go:95 | `config_r` |
//! | `SettingDelete` | `SettingDelete` | ws_setting.go:147 | `config_w` |
//! | `SettingSync` | `SettingSync`/`doSettingSync` | ws_setting.go:190/302 | `config_r` |
//! | `SettingSyncPageAck` | `SettingSyncPageAck` | ws_setting.go:671 | 无（随 Sync） |
//! | `SettingClear` | `SettingClear` | ws_setting.go:690 | `config_w` |
//! | `SettingRePush` | `SettingRePush` | ws_setting.go:713 | `config_r` |
//!
//! 发送 action：`SettingModifyAck`、`SettingDeleteAck`、`SettingSyncModify`、
//! `SettingSyncDelete`、`SettingSyncMtime`、`SettingSyncNeedUpload`、
//! `SettingSyncEnd`、`SettingSyncClear`、`SettingSyncBatchAck`、`SettingSyncPage`。
//!
//! 存储：独立分库 `db_user_setting_<uid>.sqlite3`，表 `setting`；正文落
//! `storage/vault/u_<uid>/setting/s_<id>/content.txt`（与 REST 端点共用
//! [`crate::routes::setting`] 的读写辅助）。
//!
//! RBAC / vault 白名单由本模块在进入各 handler 前执行（等价 Go
//! `websocket_router/interceptor.go`：vault 白名单 → RBAC）。`config_w` 被拒时
//! 先回 315 到 `<Action>Ack`，再触发等价 `SettingRePush` 的重推（`config_w` →
//! `SettingRePush`，见 interceptor.go:288）。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, SqlitePool};

use crate::auth::{verify_permissions, verify_vault_access, AuthContext};
use crate::code::*;
use crate::routes::setting::{
    app_db_err, fetch_by_path_hash, read_setting_content, row_to_setting, write_setting_content,
    SettingRow, SETTING_COLS,
};
use crate::state::AppState;
use crate::ws::{
    ensure_vault, err_value, now_millis, now_str, res_with, send_frame, ClientMeta, Queued,
    SyncEntry, WsTx,
};

pub(crate) const ACT_SETTING_SYNC: &str = "SettingSync";
pub(crate) const ACT_SETTING_MODIFY: &str = "SettingModify";
pub(crate) const ACT_SETTING_CHECK: &str = "SettingCheck";
pub(crate) const ACT_SETTING_DELETE: &str = "SettingDelete";
pub(crate) const ACT_SETTING_SYNC_PAGE_ACK: &str = "SettingSyncPageAck";
pub(crate) const ACT_SETTING_CLEAR: &str = "SettingClear";
pub(crate) const ACT_SETTING_REPUSH: &str = "SettingRePush";

const ACT_SETTING_SYNC_MODIFY: &str = "SettingSyncModify";
const ACT_SETTING_SYNC_DELETE: &str = "SettingSyncDelete";
const ACT_SETTING_SYNC_MTIME: &str = "SettingSyncMtime";
const ACT_SETTING_SYNC_END: &str = "SettingSyncEnd";
const ACT_SETTING_SYNC_NEED_UPLOAD: &str = "SettingSyncNeedUpload";
const ACT_SETTING_SYNC_CLEAR: &str = "SettingSyncClear";
const ACT_SETTING_MODIFY_ACK: &str = "SettingModifyAck";
const ACT_SETTING_DELETE_ACK: &str = "SettingDeleteAck";
const ACT_SETTING_SYNC_BATCH_ACK: &str = "SettingSyncBatchAck";
const ACT_SETTING_SYNC_PAGE: &str = "SettingSyncPage";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultOnly {
    #[serde(default)]
    vault: String,
}

/// `SettingModify` / `SettingCheck` 共用的检查参数（Go `SettingUpdateCheckRequest`）。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // `ctime` / `context` 随 Go DTO 保留，当前检查逻辑不消费。
struct SettingCheckReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    ctime: i64,
    #[serde(default)]
    mtime: i64,
    #[serde(default)]
    context: String,
}

/// `SettingModify` 请求体（Go `SettingModifyOrCreateRequest`）。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingModifyReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    ctime: i64,
    #[serde(default)]
    mtime: i64,
    #[serde(default)]
    context: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingDeleteReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    context: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingGetReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SettingSyncCheck {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    mtime: i64,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SettingSyncDel {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingSyncReq {
    #[serde(default)]
    context: String,
    #[serde(default)]
    vault: String,
    #[serde(default)]
    last_time: i64,
    #[serde(default)]
    cover: bool,
    #[serde(default)]
    batch_index: i64,
    #[serde(default)]
    total_batches: i64,
    #[serde(default)]
    settings: Vec<SettingSyncCheck>,
    #[serde(default)]
    del_settings: Vec<SettingSyncDel>,
    #[serde(default)]
    missing_settings: Vec<SettingSyncDel>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageAck {
    #[serde(default)]
    context: String,
    #[serde(default)]
    page_index: i64,
}

/// `SettingSync` 多批次归集（等价 Go `syncBatchGetOrCreate` 的 type=setting 条目）。
#[derive(Default)]
pub(crate) struct SettingBatch {
    received: i64,
    total: i64,
    seen: HashSet<i64>,
    settings: Vec<SettingSyncCheck>,
    del_settings: Vec<SettingSyncDel>,
    missing: Vec<SettingSyncDel>,
}

enum UpdateMode {
    Create,
    UpdateContent,
    UpdateMtime,
    NoUpdate,
}

/// 统一入口：由 [`crate::ws`] 调度。`entries` 与 note 共用，但 setting 条目键为
/// `"<context>|setting"`，避免与 note 的 `<context>` 冲突。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &ClientMeta,
    ctx: &AuthContext,
    exclude: Option<u64>,
    action: &str,
    data: &str,
    entries: &mut HashMap<String, SyncEntry>,
    setting_batches: &mut HashMap<String, SettingBatch>,
) -> Result<(), ()> {
    // vault 白名单（Go `checkVaultAccess`）：仅当令牌限定 vault 且消息带 vault 时生效。
    let vault = serde_json::from_str::<VaultOnly>(data)
        .map(|v| v.vault)
        .unwrap_or_default();
    if !vault.is_empty() && !ctx.vaults.is_empty() && !verify_vault_access(&ctx.vaults, &vault) {
        let body = res_with(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Vault access restricted: {vault}")),
        );
        let ack = format!("{action}Ack");
        return send_frame(tx, &ack, &body).await;
    }

    // RBAC（Go `resolveRBACFunction`）。
    let function = match action {
        ACT_SETTING_MODIFY | ACT_SETTING_DELETE | ACT_SETTING_CLEAR => "config_w",
        _ => "config_r",
    };
    if !verify_permissions(&ctx.scope, "ws", &meta.client, Some(function)) {
        // Go `handlePermissionDenied` 的 details 取 `resolveResourcePath(msg)`：
        // 优先 data.path，其次 data.name，最后 action 名（interceptor.go:142-155）。
        let res_path = serde_json::from_str::<Value>(data)
            .ok()
            .and_then(|v| {
                v.get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        v.get("name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    })
            })
            .unwrap_or_else(|| action.to_string());
        let body = res_with(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Permission denied: {res_path}")),
        );
        let ack = format!("{action}Ack");
        send_frame(tx, &ack, &body).await?;
        // config_w 被拒：等价 `triggerRePush` → SettingRePush（interceptor.go:288）。
        if function == "config_w" {
            return repush(tx, state, ctx, data).await;
        }
        return Ok(());
    }

    match action {
        ACT_SETTING_MODIFY => setting_modify(tx, state, ctx, exclude, data).await,
        ACT_SETTING_CHECK => setting_check(tx, state, ctx, data).await,
        ACT_SETTING_DELETE => setting_delete(tx, state, ctx, exclude, data).await,
        ACT_SETTING_SYNC => {
            setting_sync(tx, state, ctx, meta, exclude, data, entries, setting_batches).await
        }
        ACT_SETTING_SYNC_PAGE_ACK => setting_page_ack(tx, state, data, entries).await,
        ACT_SETTING_CLEAR => setting_clear(tx, state, ctx, data).await,
        ACT_SETTING_REPUSH => repush(tx, state, ctx, data).await,
        _ => Ok(()),
    }
}

async fn send_err(
    tx: &mut WsTx,
    action: &'static str,
    err: &FnsError,
) -> Result<(), ()> {
    send_frame(tx, action, &err_value(err)).await
}

/// `UpdateCheck`：对齐 `setting_service.go:UpdateCheck`。
async fn update_check(
    pool: &SqlitePool,
    vault_id: i64,
    path_hash: &str,
    content_hash: &str,
    mtime: i64,
    trace_id: &str,
) -> Result<(UpdateMode, Option<SettingRow>), FnsError> {
    let Some(row) = fetch_by_path_hash(pool, vault_id, path_hash)
        .await
        .map_err(|e| app_db_err(trace_id, e))?
    else {
        return Ok((UpdateMode::Create, None));
    };
    if row.action == "delete" {
        return Ok((UpdateMode::Create, None));
    }
    if row.content_hash == content_hash {
        if mtime < row.mtime {
            return Ok((UpdateMode::UpdateMtime, Some(row)));
        }
        if mtime > row.mtime {
            let now = now_millis();
            let now_s = now_str();
            sqlx::query(
                "UPDATE setting SET mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
            )
            .bind(mtime)
            .bind(now)
            .bind(&now_s)
            .bind(row.id)
            .execute(pool)
            .await
            .map_err(|e| app_db_err(trace_id, e))?;
        }
        return Ok((UpdateMode::NoUpdate, Some(row)));
    }
    Ok((UpdateMode::UpdateContent, Some(row)))
}

/// `ModifyOrCreate(mtimeCheck=true)`：对齐 `setting_service.go:ModifyOrCreate`。
async fn modify_or_create(
    state: &AppState,
    uid: i64,
    pool: &SqlitePool,
    vault_id: i64,
    req: &SettingModifyReq,
    trace_id: &str,
) -> Result<SettingRow, FnsError> {
    let now = now_millis();
    let now_s = now_str();
    let size = req.content.len() as i64;

    if let Some(cur) = fetch_by_path_hash(pool, vault_id, &req.path_hash)
        .await
        .map_err(|e| app_db_err(trace_id, e))?
    {
        // 同内容同 mtime、且未被删除：无操作。
        if cur.action != "delete" && cur.mtime == req.mtime && cur.content_hash == req.content_hash {
            return Ok(cur);
        }
        // 同内容、客户端 mtime 更新：只推进 mtime 与 action=modify。
        if cur.mtime < req.mtime && cur.content_hash == req.content_hash {
            sqlx::query(
                "UPDATE setting SET action = 'modify', mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
            )
            .bind(req.mtime)
            .bind(now)
            .bind(&now_s)
            .bind(cur.id)
            .execute(pool)
            .await
            .map_err(|e| app_db_err(trace_id, e))?;
        } else {
            let action = if cur.action == "delete" { "create" } else { "modify" };
            sqlx::query(
                "UPDATE setting SET vault_id = ?, action = ?, path = ?, path_hash = ?, content_hash = ?, \
                 size = ?, mtime = ?, ctime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
            )
            .bind(vault_id)
            .bind(action)
            .bind(&req.path)
            .bind(&req.path_hash)
            .bind(&req.content_hash)
            .bind(size)
            .bind(req.mtime)
            .bind(req.ctime)
            .bind(now)
            .bind(&now_s)
            .bind(cur.id)
            .execute(pool)
            .await
            .map_err(|e| app_db_err(trace_id, e))?;
            write_setting_content(state, uid, cur.id, &req.content, trace_id).await?;
        }
    } else {
        let res = sqlx::query(
            "INSERT INTO setting (vault_id, action, rename, path, path_hash, content, content_hash, \
             size, ctime, mtime, updated_timestamp, created_at, updated_at) \
             VALUES (?, 'create', 0, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(vault_id)
        .bind(&req.path)
        .bind(&req.path_hash)
        .bind(&req.content_hash)
        .bind(size)
        .bind(req.ctime)
        .bind(req.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .execute(pool)
        .await
        .map_err(|e| app_db_err(trace_id, e))?;
        write_setting_content(state, uid, res.last_insert_rowid(), &req.content, trace_id).await?;
    }

    fetch_by_path_hash(pool, vault_id, &req.path_hash)
        .await
        .map_err(|e| app_db_err(trace_id, e))?
        .ok_or_else(|| FnsError::app(ERR_SETTING_NOT_FOUND, trace_id))
}

fn sync_modify_data(row: &SettingRow, vault: &str, content: &str) -> Value {
    json!({
        "vault": vault,
        "path": row.path,
        "pathHash": row.path_hash,
        "content": content,
        "contentHash": row.content_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
    })
}

fn sync_delete_data(row: &SettingRow) -> Value {
    json!({
        "path": row.path,
        "pathHash": row.path_hash,
        "ctime": row.ctime,
        "mtime": row.mtime,
        "lastTime": row.updated_timestamp,
    })
}

// ---------------------------------------------------------------------------
// SettingModify
// ---------------------------------------------------------------------------

async fn setting_modify(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    let req: SettingModifyReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_MODIFY_ACK, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault and path are required".to_string()),
        );
        return send_frame(tx, ACT_SETTING_MODIFY_ACK, &body).await;
    }

    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_err(tx, ACT_SETTING_MODIFY, &e).await,
    };
    let pool = match state.db.setting(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_MODIFY_ACK, &body).await;
        }
    };

    let (mode, check) = match update_check(
        &pool,
        vault_id,
        &req.path_hash,
        &req.content_hash,
        req.mtime,
        &ctx.uid.to_string(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return send_err(tx, ACT_SETTING_MODIFY, &e).await,
    };

    match mode {
        UpdateMode::Create | UpdateMode::UpdateContent => {
            let row = match modify_or_create(state, ctx.uid, &pool, vault_id, &req, "").await {
                Ok(r) => r,
                Err(e) => return send_err(tx, ACT_SETTING_MODIFY, &e).await,
            };
            let mut ack = res_with(
                SUCCESS,
                Some(json!({
                    "lastTime": row.updated_timestamp,
                    "path": row.path,
                    "pathHash": row.path_hash,
                })),
                None,
            );
            ack["vault"] = Value::String(req.vault.clone());
            ack["context"] = Value::String(req.context.clone());
            send_frame(tx, ACT_SETTING_MODIFY_ACK, &ack).await?;

            let data = sync_modify_data(&row, &req.vault, &req.content);
            crate::ws::broadcast_to_user(
                state,
                ctx.uid,
                ACT_SETTING_SYNC_MODIFY,
                &req.vault,
                data,
                exclude,
            )
            .await;
            Ok(())
        }
        UpdateMode::UpdateMtime => {
            let row = check.expect("UpdateMtime 必有行");
            let mut ack = res_with(
                SUCCESS,
                Some(json!({
                    "lastTime": row.updated_timestamp,
                    "path": row.path,
                    "pathHash": row.path_hash,
                })),
                None,
            );
            ack["vault"] = Value::String(req.vault.clone());
            ack["context"] = Value::String(req.context.clone());
            send_frame(tx, ACT_SETTING_MODIFY_ACK, &ack).await
        }
        UpdateMode::NoUpdate => {
            let mut ack = res_with(
                SUCCESS_NO_UPDATE,
                Some(json!({
                    "lastTime": req.mtime,
                    "path": req.path,
                    "pathHash": req.path_hash,
                })),
                None,
            );
            ack["vault"] = Value::String(req.vault.clone());
            ack["context"] = Value::String(req.context.clone());
            send_frame(tx, ACT_SETTING_MODIFY_ACK, &ack).await
        }
    }
}

// ---------------------------------------------------------------------------
// SettingCheck（Go SettingModifyCheck）
// ---------------------------------------------------------------------------

async fn setting_check(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let req: SettingCheckReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_CHECK, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() || req.path_hash.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault, path and pathHash are required".to_string()),
        );
        return send_frame(tx, ACT_SETTING_CHECK, &body).await;
    }

    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_err(tx, ACT_SETTING_CHECK, &e).await,
    };
    let pool = match state.db.setting(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_CHECK, &body).await;
        }
    };
    let (mode, check) = match update_check(
        &pool,
        vault_id,
        &req.path_hash,
        &req.content_hash,
        req.mtime,
        &ctx.uid.to_string(),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return send_err(tx, ACT_SETTING_CHECK, &e).await,
    };

    match mode {
        UpdateMode::Create | UpdateMode::UpdateContent => {
            let body = res_with(
                SUCCESS,
                Some(json!({"path": req.path})),
                None,
            );
            // Go `SettingModifyCheck` 未 `.WithVault`：Envelope 不带 vault。
            send_frame(tx, ACT_SETTING_SYNC_NEED_UPLOAD, &body).await
        }
        UpdateMode::UpdateMtime => {
            let row = check.expect("UpdateMtime 必有行");
            let body = res_with(
                SUCCESS,
                Some(json!({
                    "path": row.path,
                    "ctime": row.ctime,
                    "mtime": row.mtime,
                    "lastTime": row.updated_timestamp,
                })),
                None,
            );
            // Go `SettingModifyCheck` 未 `.WithVault`：Envelope 不带 vault。
            send_frame(tx, ACT_SETTING_SYNC_MTIME, &body).await
        }
        // Go 默认分支 `code.SuccessNoUpdate.WithVault(vault)` 且不带 action，实际不发帧。
        UpdateMode::NoUpdate => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// SettingDelete
// ---------------------------------------------------------------------------

async fn setting_delete(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    let req: SettingDeleteReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_DELETE_ACK, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault and path are required".to_string()),
        );
        return send_frame(tx, ACT_SETTING_DELETE_ACK, &body).await;
    }
    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_err(tx, ACT_SETTING_DELETE, &e).await,
    };
    let pool = match state.db.setting(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_DELETE_ACK, &body).await;
        }
    };

    let Some(cur) = (match fetch_by_path_hash(&pool, vault_id, &req.path_hash).await {
        Ok(v) => v,
        Err(e) => {
            let err = app_db_err("", e);
            return send_err(tx, ACT_SETTING_DELETE, &err).await;
        }
    }) else {
        let err = FnsError::app(ERR_SETTING_NOT_FOUND, "");
        return send_err(tx, ACT_SETTING_DELETE, &err).await;
    };

    let now = now_millis();
    let now_s = now_str();
    if let Err(e) = sqlx::query(
        "UPDATE setting SET action = 'delete', content = '', content_hash = '', size = 0, \
         updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(&now_s)
    .bind(cur.id)
    .execute(&pool)
    .await
    {
        let err = app_db_err("", e);
        return send_err(tx, ACT_SETTING_DELETE, &err).await;
    }
    let _ = write_setting_content(state, ctx.uid, cur.id, "", "").await;

    let row = match fetch_by_path_hash(&pool, vault_id, &req.path_hash).await {
        Ok(Some(r)) => r,
        _ => cur,
    };
    let mut ack = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": row.updated_timestamp,
            "path": row.path,
            "pathHash": row.path_hash,
        })),
        None,
    );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send_frame(tx, ACT_SETTING_DELETE_ACK, &ack).await?;

    crate::ws::broadcast_to_user(
        state,
        ctx.uid,
        ACT_SETTING_SYNC_DELETE,
        &req.vault,
        sync_delete_data(&row),
        exclude,
    )
    .await;
    Ok(())
}

// ---------------------------------------------------------------------------
// SettingSync
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn setting_sync(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    meta: &ClientMeta,
    exclude: Option<u64>,
    data: &str,
    entries: &mut HashMap<String, SyncEntry>,
    setting_batches: &mut HashMap<String, SettingBatch>,
) -> Result<(), ()> {
    let mut req: SettingSyncReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_SYNC, &body).await;
        }
    };
    if req.vault.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault is required".to_string()),
        );
        return send_frame(tx, ACT_SETTING_SYNC, &body).await;
    }

    // 多批次归集（对齐 Go `SettingSync` 的 totalBatches>1 分支）。
    if req.total_batches > 1 {
        let key = format!("{}|setting", req.context);
        let total = req.total_batches;
        let entry = setting_batches.entry(key.clone()).or_default();
        entry.total = total;
        let is_new = entry.seen.insert(req.batch_index);
        if is_new {
            entry.settings.extend(req.settings.drain(..));
            entry.del_settings.extend(req.del_settings.drain(..));
            entry.missing.extend(req.missing_settings.drain(..));
            entry.received += 1;
        }
        let (received, total_n) = (entry.received, entry.total);
        let mut ack = res_with(
            SUCCESS,
            Some(json!({"context": req.context, "batchIndex": req.batch_index})),
            None,
        );
        ack["vault"] = Value::String(req.vault.clone());
        ack["context"] = Value::String(req.context.clone());
        send_frame(tx, ACT_SETTING_SYNC_BATCH_ACK, &ack).await?;
        if received < total_n {
            return Ok(());
        }
        let done = setting_batches.remove(&key).unwrap_or_default();
        req.settings = done.settings;
        req.del_settings = done.del_settings;
        req.missing_settings = done.missing;
    }

    do_sync(tx, state, ctx, meta, exclude, &req, entries).await
}

async fn do_sync(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    meta: &ClientMeta,
    exclude: Option<u64>,
    req: &SettingSyncReq,
    entries: &mut HashMap<String, SyncEntry>,
) -> Result<(), ()> {
    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_err(tx, ACT_SETTING_SYNC, &e).await,
    };
    let pool = match state.db.setting(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_SYNC, &body).await;
        }
    };
    let sync_start = now_millis();
    let has_write = verify_permissions(&ctx.scope, "ws", &meta.client, Some("config_w"));

    // 服务端在 last_time 之后更新的配置（按 updated_timestamp 倒序，path_hash 去重）。
    let rows = match sqlx::query(&format!(
        "{SETTING_COLS} WHERE vault_id = ? AND updated_timestamp > ? \
         ORDER BY updated_timestamp DESC"
    ))
    .bind(vault_id)
    .bind(req.last_time)
    .fetch_all(&pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            let err = FnsError::app_with_details(ERR_SETTING_LIST_FAILED, "", vec![e.to_string()]);
            return send_err(tx, ACT_SETTING_SYNC, &err).await;
        }
    };

    let csettings: HashMap<String, SettingSyncCheck> = req
        .settings
        .iter()
        .cloned()
        .map(|s| (s.path_hash.clone(), s))
        .collect();
    let mut csettings_keys: HashSet<String> = csettings.keys().cloned().collect();
    let mut client_deleted: HashSet<String> = HashSet::new();
    let mut queue: Vec<Queued> = Vec::new();

    let mut need_upload = 0i64;
    let mut need_modify = 0i64;
    let mut need_mtime = 0i64;
    let mut need_delete = 0i64;

    // 客户端主动删除：服务端存在且未删 → 需 config_w 才落库；否则仅广播。
    for del in &req.del_settings {
        let existing = fetch_by_path_hash(&pool, vault_id, &del.path_hash)
            .await
            .ok()
            .flatten();
        match existing {
            Some(row) if row.action != "delete" => {
                if !has_write {
                    continue;
                }
                if soft_delete(&pool, row.id).await.is_ok() {
                    let _ = write_setting_content(state, ctx.uid, row.id, "", "").await;
                    client_deleted.insert(del.path_hash.clone());
                    crate::ws::broadcast_to_user(
                        state,
                        ctx.uid,
                        ACT_SETTING_SYNC_DELETE,
                        &req.vault,
                        json!({"path": row.path}),
                        exclude,
                    )
                    .await;
                }
            }
            _ => {
                client_deleted.insert(del.path_hash.clone());
                crate::ws::broadcast_to_user(
                    state,
                    ctx.uid,
                    ACT_SETTING_SYNC_DELETE,
                    &req.vault,
                    json!({"path": del.path}),
                    exclude,
                )
                .await;
            }
        }
    }

    // 客户端缺失但服务端存在（仅增量同步）：补发 Modify。
    if req.last_time > 0 {
        for miss in &req.missing_settings {
            if let Ok(Some(row)) = fetch_by_path_hash(&pool, vault_id, &miss.path_hash).await {
                if row.action != "delete" {
                    let content = read_setting_content(state, ctx.uid, row.id).await;
                    queue.push(Queued {
                        action: ACT_SETTING_SYNC_MODIFY,
                        data: sync_modify_data(&row, &req.vault, &content),
                        note_id: None,
                    });
                    need_modify += 1;
                    client_deleted.insert(row.path_hash.clone());
                }
            }
        }
    }

    let mut seen_hashes: HashSet<String> = HashSet::new();
    for raw in &rows {
        let row = row_to_setting(raw);
        // Go `ListByLastTime` 按 updated_timestamp 倒序后按 path_hash 去重（首次出现者保留）。
        if !seen_hashes.insert(row.path_hash.clone()) {
            continue;
        }
        if client_deleted.contains(&row.path_hash) {
            continue;
        }
        if row.action == "delete" {
            csettings_keys.remove(&row.path_hash);
            queue.push(Queued {
                action: ACT_SETTING_SYNC_DELETE,
                data: sync_delete_data(&row),
                note_id: None,
            });
            need_delete += 1;
            continue;
        }
        if let Some(client) = csettings.get(&row.path_hash) {
            csettings_keys.remove(&row.path_hash);
            if row.content_hash == client.content_hash && row.mtime == client.mtime {
                continue;
            }
            if req.cover {
                let content = read_setting_content(state, ctx.uid, row.id).await;
                queue.push(Queued {
                    action: ACT_SETTING_SYNC_MODIFY,
                    data: sync_modify_data(&row, &req.vault, &content),
                    note_id: None,
                });
                need_modify += 1;
                continue;
            }
            if row.content_hash != client.content_hash {
                if row.mtime >= client.mtime {
                    let content = read_setting_content(state, ctx.uid, row.id).await;
                    queue.push(Queued {
                        action: ACT_SETTING_SYNC_MODIFY,
                        data: sync_modify_data(&row, &req.vault, &content),
                        note_id: None,
                    });
                    need_modify += 1;
                } else {
                    queue.push(Queued {
                        action: ACT_SETTING_SYNC_NEED_UPLOAD,
                        data: json!({"path": row.path}),
                        note_id: None,
                    });
                    need_upload += 1;
                }
            } else {
                queue.push(Queued {
                    action: ACT_SETTING_SYNC_MTIME,
                    data: json!({
                        "path": row.path,
                        "ctime": row.ctime,
                        "mtime": row.mtime,
                        "lastTime": row.updated_timestamp,
                    }),
                    note_id: None,
                });
                need_mtime += 1;
            }
        } else {
            let content = read_setting_content(state, ctx.uid, row.id).await;
            queue.push(Queued {
                action: ACT_SETTING_SYNC_MODIFY,
                data: sync_modify_data(&row, &req.vault, &content),
                note_id: None,
            });
            need_modify += 1;
        }
    }

    // 客户端独有（服务端无）：需 config_w 才能要求上传。
    for hash in csettings_keys {
        let Some(client) = csettings.get(&hash) else {
            continue;
        };
        if has_write {
            queue.push(Queued {
                action: ACT_SETTING_SYNC_NEED_UPLOAD,
                data: json!({"path": client.path}),
                note_id: None,
            });
            need_upload += 1;
        }
    }

    let mut end = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": sync_start,
            "needUploadCount": need_upload,
            "needModifyCount": need_modify,
            "needSyncMtimeCount": need_mtime,
            "needDeleteCount": need_delete,
        })),
        None,
    );
    end["vault"] = Value::String(req.vault.clone());
    end["context"] = Value::String(req.context.clone());
    send_frame(tx, ACT_SETTING_SYNC_END, &end).await?;

    if !queue.is_empty() {
        entries.insert(
            format!("{}|setting", req.context),
            SyncEntry {
                uid: ctx.uid,
                context: req.context.clone(),
                vault: req.vault.clone(),
                queue,
                page_size: if state.cfg().sync_down_chunk_num == 0 {
                    50
                } else {
                    state.cfg().sync_down_chunk_num
                },
                sent: 0,
            },
        );
    }
    Ok(())
}

async fn soft_delete(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE setting SET action = 'delete', content = '', content_hash = '', size = 0, \
         updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(now_millis())
    .bind(now_str())
    .bind(id)
    .execute(pool)
    .await
    .map(|_| ())
}

// ---------------------------------------------------------------------------
// SettingSyncPageAck
// ---------------------------------------------------------------------------

async fn setting_page_ack(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    data: &str,
    entries: &mut HashMap<String, SyncEntry>,
) -> Result<(), ()> {
    let Ok(ack) = serde_json::from_str::<PageAck>(data) else {
        return Ok(());
    };
    let key = format!("{}|setting", ack.context);
    let Some(entry) = entries.get_mut(&key) else {
        return Ok(());
    };
    let sent_page = entry.sent as i64;
    // stop-and-wait 下 `AckedPage` 恒为 `SentPage - 1`（未发过页时同为 0）。
    let acked_page = (sent_page - 1).max(0);
    if ack.page_index == -1 {
        if entry.sent != 0 {
            return Ok(());
        }
    } else if ack.page_index < acked_page - 1 {
        // 过期重复 ack：忽略。
        return Ok(());
    } else if ack.page_index == acked_page - 1 {
        // 客户端重发上一条 ack：回退 SentPage=AckedPage，重发该页（Go handlePageAck §4.2）。
        entry.sent = acked_page as usize;
    } else if ack.page_index >= sent_page {
        // ack 了从未发出的页：忽略。
        return Ok(());
    }

    let total_pages = entry.queue.len().div_ceil(entry.page_size);
    if entry.sent >= total_pages {
        entries.remove(&key);
        return Ok(());
    }
    let page = entry.sent;
    let start = page * entry.page_size;
    let end = (start + entry.page_size).min(entry.queue.len());
    let is_last = end == entry.queue.len();

    let mut meta = res_with(
        SUCCESS,
        Some(json!({
            "pageIndex": page,
            "pageSize": entry.page_size,
            "totalCount": end - start,
            "isLast": is_last,
        })),
        None,
    );
    meta["vault"] = Value::String(entry.vault.clone());
    meta["context"] = Value::String(entry.context.clone());
    send_frame(tx, ACT_SETTING_SYNC_PAGE, &meta).await?;

    for item in &entry.queue[start..end] {
        let mut body = res_with(SUCCESS, Some(item.data.clone()), None);
        body["vault"] = Value::String(entry.vault.clone());
        body["context"] = Value::String(entry.context.clone());
        send_frame(tx, item.action, &body).await?;
    }
    entry.sent += 1;
    if is_last {
        if let Some(e) = entries.get_mut(&key) {
            e.queue.clear();
            e.queue.shrink_to_fit();
        }
        entries.remove(&key);
    }
    let _ = state;
    Ok(())
}

// ---------------------------------------------------------------------------
// SettingClear
// ---------------------------------------------------------------------------

async fn setting_clear(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let req: VaultOnly = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_CLEAR, &body).await;
        }
    };
    if req.vault.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault is required".to_string()),
        );
        return send_frame(tx, ACT_SETTING_CLEAR, &body).await;
    }
    // Go `ClearByVault` 用 MustGetID：vault 不存在回 420，而非自动创建。
    let vault_id = match crate::ws::lookup_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_err(tx, ACT_SETTING_CLEAR, &e).await,
    };
    let pool = match state.db.setting(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_SETTING_CLEAR, &body).await;
        }
    };
    let ids = match sqlx::query("SELECT id FROM setting WHERE vault_id = ?")
        .bind(vault_id)
        .fetch_all(&pool)
        .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let err = FnsError::app_with_details(ERR_SETTING_DELETE_FAILED, "", vec![e.to_string()]);
            return send_err(tx, ACT_SETTING_CLEAR, &err).await;
        }
    };
    for id_row in &ids {
        let id: i64 = id_row.get("id");
        let folder = state.cfg().setting_folder(ctx.uid, id);
        let _ = tokio::fs::remove_dir_all(folder).await;
    }
    if let Err(e) = sqlx::query("DELETE FROM setting WHERE vault_id = ?")
        .bind(vault_id)
        .execute(&pool)
        .await
    {
        let err = FnsError::app_with_details(ERR_SETTING_DELETE_FAILED, "", vec![e.to_string()]);
        return send_err(tx, ACT_SETTING_CLEAR, &err).await;
    }

    // `BroadcastResponse(..., false, SettingSyncClear)`：包含自身。
    crate::ws::broadcast_to_user(
        state,
        ctx.uid,
        ACT_SETTING_SYNC_CLEAR,
        &req.vault,
        Value::Null,
        None,
    )
    .await;
    Ok(())
}

// ---------------------------------------------------------------------------
// SettingRePush
// ---------------------------------------------------------------------------

async fn repush(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let req: SettingGetReq = serde_json::from_str(data).unwrap_or_default();
    if req.vault.is_empty() {
        return Ok(());
    }
    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(_) => return Ok(()),
    };
    let pool = match state.db.setting(ctx.uid).await {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };
    let row = fetch_by_path_hash(&pool, vault_id, &req.path_hash)
        .await
        .ok()
        .flatten();
    match row {
        Some(row) if row.action != "delete" => {
            let content = read_setting_content(state, ctx.uid, row.id).await;
            let mut body = res_with(
                SUCCESS,
                Some(sync_modify_data(&row, &req.vault, &content)),
                None,
            );
            body["vault"] = Value::String(req.vault.clone());
            send_frame(tx, ACT_SETTING_SYNC_MODIFY, &body).await
        }
        _ => {
            let mut body = res_with(SUCCESS, Some(json!({"path": req.path})), None);
            body["vault"] = Value::String(req.vault.clone());
            send_frame(tx, ACT_SETTING_SYNC_DELETE, &body).await
        }
    }
}
