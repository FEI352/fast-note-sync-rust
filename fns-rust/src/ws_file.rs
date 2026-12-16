//! WS 附件通道（P0-4）。
//!
//! 对齐 Go `internal/routers/websocket_router/ws_file.go`（1,452 行）与
//! `internal/routers/router_websocket.go:52-62` 的注册表：
//!
//! | action | 方向 | Go handler | 行 | RBAC |
//! |---|---|---|---|---|
//! | `FileSync` | C→S | `FileSync` | 625（`doFileSync` 712） | `file_r` |
//! | `FileSyncPageAck` | C→S | `FileSyncPageAck` | 1109 | 无 |
//! | `FileUploadCheck` | C→S | `FileUploadCheck` | 131 | `file_w` |
//! | `FileDelete` | C→S | `FileDelete` | 431 | `file_w` |
//! | `FileRename` | C→S | `FileRename` | 479 | `file_w` |
//! | `FileChunkDownload` | C→S | `FileChunkDownload` | 547 | `file_r` |
//! | `FileRePush` | C→S | `FileRePush` | 1404 | `file_r` |
//! | 二进制 `00` | C→S | `FileUploadChunkBinary` | 217 | `file_w` |
//!
//! 下行 action（`action.go:171-205/248-263`）：`FileSyncUpdate` / `FileSyncDelete` /
//! `FileSyncRename` / `FileSyncMtime` / `FileSyncEnd` / `FileSyncPage` / `FileUpload` /
//! `FileUploadAck` / `FileDeleteAck` / `FileRenameAck` / `FileSyncChunkDownload` /
//! `FileSyncBatchAck`。
//!
//! ## 二进制帧协议（`00` + 分片）
//!
//! 两个方向都用同一帧格式（`pkg/app/websocket.go:839-852` `SendBinary` 加 2 字节前缀，
//! `ws_file.go:230-236` 解析）：
//!
//! ```text
//! binary frame = "00" (2B ASCII) ‖ sessionID (36B ASCII) ‖ chunkIndex (4B, big-endian u32) ‖ chunkData
//! ```
//!
//! - 上传：客户端按 `chunkIndex * chunkSize` 偏移写盘（`ws_file.go:286`），服务端集齐
//!   （`uploadedBytes >= size || uploadedChunks >= totalChunks`）后走 `UploadComplete`，
//!   回 `FileUploadAck` 并广播 `FileSyncUpdate`（`ws_file.go:355-425`）。
//! - 下载：服务端建下载会话，先回 `FileSyncChunkDownload`（含 `sessionId/chunkSize/totalChunks`），
//!   随后按序推 `totalChunks` 个上述二进制帧（`ws_file.go:1360-1400`）。
//!
//! `pb` 前缀（protobuf 信封）**不实现**：本项目全链路走 JSON（`ClientInfo.protobuf` 一律回落），
//! 收到 `pb` 帧回明确错误而不是静默丢弃。
//!
//! ## 已知偏差
//!
//! - 分片下载在本连接的处理循环内**同步**发送（Go `ws_file.go:1298` 用 `safego.Go` 起协程）。协议与字节流
//!   完全一致，只是传输期间该连接不处理其他入站帧；对 stop-and-wait 客户端无影响。
//! - `FileRename` 不改 `fid`：Go 调 `folderService.EnsurePathFID/SyncResourceFID`
//!   （`file_service.go:876/916`），文件夹域在本切片不存在，沿用旧 `fid`。
//! - 未写 `sync_log` / backup / git-sync 副作用（同 note 域现状，见 GAP-ANALYSIS P0-14）。

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use axum::extract::ws::Message;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthContext;
use crate::code::*;
use crate::file_common::{
    self, file_dto, find_by_path_hash, find_by_id, list_by_updated_timestamp, now_millis,
    update_or_create, UpdateParams,
};
use crate::hash::{encode_hash32, encode_hash32_bytes};
use crate::state::AppState;
use crate::ws::{broadcast_to_user, WsTx};

// ---------------------------------------------------------------------------
// action 常量（Go `action.go`）
// ---------------------------------------------------------------------------

const ACT_FILE_SYNC: &str = "FileSync";
const ACT_FILE_SYNC_PAGE_ACK: &str = "FileSyncPageAck";
const ACT_FILE_UPLOAD_CHECK: &str = "FileUploadCheck";
const ACT_FILE_DELETE: &str = "FileDelete";
const ACT_FILE_RENAME: &str = "FileRename";
const ACT_FILE_CHUNK_DOWNLOAD: &str = "FileChunkDownload";
const ACT_FILE_RE_PUSH: &str = "FileRePush";

pub const ACT_FILE_SYNC_UPDATE: &str = "FileSyncUpdate";
pub const ACT_FILE_SYNC_DELETE: &str = "FileSyncDelete";
pub const ACT_FILE_SYNC_RENAME: &str = "FileSyncRename";
const ACT_FILE_SYNC_MTIME: &str = "FileSyncMtime";
const ACT_FILE_SYNC_END: &str = "FileSyncEnd";
const ACT_FILE_SYNC_PAGE: &str = "FileSyncPage";
const ACT_FILE_SYNC_BATCH_ACK: &str = "FileSyncBatchAck";
const ACT_FILE_UPLOAD: &str = "FileUpload";
const ACT_FILE_UPLOAD_ACK: &str = "FileUploadAck";
const ACT_FILE_DELETE_ACK: &str = "FileDeleteAck";
const ACT_FILE_RENAME_ACK: &str = "FileRenameAck";
const ACT_FILE_SYNC_CHUNK_DOWNLOAD: &str = "FileSyncChunkDownload";

/// 二进制前缀（Go `action.go:9` `VaultFileMsgType = "00"`）。
pub const BINARY_FILE_PREFIX: &str = "00";
/// 二进制帧头长度：36 字节 sessionID + 4 字节分片索引（`ws_file.go:230-236`）。
const CHUNK_HEADER_LEN: usize = 40;
const SESSION_ID_LEN: usize = 36;

/// 是否为附件通道负责的 action。
pub fn is_file_action(action: &str) -> bool {
    matches!(
        action,
        ACT_FILE_SYNC
            | ACT_FILE_SYNC_PAGE_ACK
            | ACT_FILE_UPLOAD_CHECK
            | ACT_FILE_DELETE
            | ACT_FILE_RENAME
            | ACT_FILE_CHUNK_DOWNLOAD
            | ACT_FILE_RE_PUSH
    )
}

/// Go `resolveRBACFunction`（`interceptor.go:110-124`）的 file 分支。
fn rbac_function(action: &str) -> Option<&'static str> {
    match action {
        ACT_FILE_CHUNK_DOWNLOAD | ACT_FILE_RE_PUSH | ACT_FILE_SYNC => Some("file_r"),
        ACT_FILE_UPLOAD_CHECK | ACT_FILE_DELETE | ACT_FILE_RENAME => Some("file_w"),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 请求体（Go `internal/dto/file_dto.go`）
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct FileSyncCheckReq {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    mtime: i64,
    #[serde(default)]
    ctime: i64,
    #[serde(default)]
    size: i64,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct FileSyncDelReq {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileSyncReq {
    #[serde(default)]
    context: String,
    #[serde(default)]
    vault: String,
    #[serde(default)]
    last_time: i64,
    #[serde(default)]
    batch_index: i64,
    #[serde(default)]
    total_batches: i64,
    #[serde(default)]
    files: Vec<FileSyncCheckReq>,
    #[serde(default)]
    del_files: Vec<FileSyncDelReq>,
    #[serde(default)]
    missing_files: Vec<FileSyncDelReq>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileUploadCheckReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    size: i64,
    #[serde(default)]
    ctime: i64,
    #[serde(default)]
    mtime: i64,
    #[serde(default)]
    context: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileDeleteReq {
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
struct FileRenameReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    old_path: String,
    #[serde(default)]
    old_path_hash: String,
    #[serde(default)]
    context: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileGetReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    /// Go `FileGetRequest.IsRecycle`：WS 侧的 `Get`/`FileChunkDownload` 不消费它
    /// （`file_service.go:190-196` 无过滤），仅为协议字段完整保留。
    #[serde(default)]
    #[allow(dead_code)]
    is_recycle: bool,
    #[serde(default)]
    context: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageAckReq {
    #[serde(default)]
    context: String,
    /// Go `SyncPageAckRequest.Vault`（binding required，但 handler 不消费）。
    #[serde(default)]
    #[allow(dead_code)]
    vault: String,
    #[serde(default)]
    page_index: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultOnly {
    #[serde(default)]
    vault: String,
}

// ---------------------------------------------------------------------------
// 帧发送
// ---------------------------------------------------------------------------

async fn send_frame(
    tx: &mut WsTx,
    action: &str,
    body: &Value,
) -> Result<(), ()> {
    // 与 ws.rs 共用同一发送实现：pb 协商连接走二进制编码，JSON 连接保持文本帧。
    crate::ws::send_frame(tx, action, body).await
}

/// 无 action 前缀的裸 JSON 帧。
///
/// Go `ToResponse(code)` 不带 action 时 `actionType == ""`，写出的是**不带 `Action|`
/// 前缀**的裸 JSON（`pkg/app/websocket.go:664-684`）。二进制通道的权限拒绝就走这条路
/// （`websocket.go:1747`）。
async fn send_bare(tx: &mut WsTx, body: &Value) -> Result<(), ()> {
    // 裸帧无 action（Go `actionType == ""` 时从不走 pb 编码），恒为 JSON 文本。
    tx.send_msg(Message::Text(body.to_string().into())).await
}

fn body_with(code: i32, data: Option<Value>, details: Option<String>, vault: &str, ctx: &str) -> Value {
    let mut b = res_body(code, data, details);
    if !vault.is_empty() {
        b["vault"] = Value::String(vault.to_string());
    }
    if !ctx.is_empty() {
        b["context"] = Value::String(ctx.to_string());
    }
    b
}

fn invalid_params(details: String) -> Value {
    res_body(ERR_INVALID_PARAMS, None, Some(details))
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

/// 文本帧的附件类 action 分派（由 `ws.rs` 在拦截器之后调用）。
///
/// 本函数自己完成 vault 白名单与 RBAC（对齐 Go `MessageInterceptor` 的
/// `checkVaultAccess` → `checkRBAC` 顺序），这样 `ws.rs` 只需一行分派。
#[allow(clippy::too_many_arguments)]
pub async fn handle_file_action(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    client_type: &str,
    ctx: &AuthContext,
    exclude: Option<u64>,
    action: &str,
    data: &str,
) -> Result<(), ()> {
    // 1) vault 白名单（Go `interceptor.go:55-79`）：解析失败或 vault 为空时放行。
    let vault = serde_json::from_str::<VaultOnly>(data)
        .map(|v| v.vault)
        .unwrap_or_default();
    if !vault.is_empty() && !crate::auth::verify_vault_access(&ctx.vaults, &vault) {
        let body = res_body(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Vault access restricted: {vault}")),
        );
        return send_frame(tx, &format!("{action}Ack"), &body).await;
    }

    // 1.5) 只读影子模式（`FNS_READONLY=true`）：所有附件写路径一律拒绝，绝不写生产库/盘。
    if state.cfg().readonly
        && matches!(
            action,
            ACT_FILE_UPLOAD_CHECK | ACT_FILE_DELETE | ACT_FILE_RENAME
        )
    {
        let body = res_body(
            ERR_SERVER_INTERNAL,
            None,
            Some("read-only mode: write is disabled".to_string()),
        );
        return send_frame(tx, action, &body).await;
    }

    // 2) RBAC（Go `interceptor.go:81-105`）。
    if let Some(function) = rbac_function(action) {
        if !crate::auth::verify_permissions(&ctx.scope, "ws", client_type, Some(function)) {
            return permission_denied(tx, state, ctx, action, data, function).await;
        }
    }

    match action {
        ACT_FILE_SYNC => file_sync(tx, state, client_type, ctx, data).await,
        ACT_FILE_SYNC_PAGE_ACK => file_sync_page_ack(tx, state, data).await,
        ACT_FILE_UPLOAD_CHECK => file_upload_check(tx, state, ctx, data).await,
        ACT_FILE_DELETE => file_delete(tx, state, ctx, exclude, data).await,
        ACT_FILE_RENAME => file_rename(tx, state, ctx, exclude, data).await,
        ACT_FILE_CHUNK_DOWNLOAD => file_chunk_download(tx, state, ctx, data).await,
        ACT_FILE_RE_PUSH => file_re_push(tx, state, ctx, data).await,
        _ => Ok(()),
    }
}

/// Go `handlePermissionDenied`（`interceptor.go:140-170`）：315 → `<Action>Ack`，
/// 写类再按 `Rename` 回滚 / 其余触发 `FileRePush`。
async fn permission_denied(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    action: &str,
    data: &str,
    function: &str,
) -> Result<(), ()> {
    // Go `resolveResourcePath`：path → name → msgType。
    let res_path = serde_json::from_str::<Value>(data)
        .ok()
        .map(|v| {
            let p = v.get("path").and_then(|x| x.as_str()).unwrap_or("");
            if !p.is_empty() {
                return p.to_string();
            }
            let n = v.get("name").and_then(|x| x.as_str()).unwrap_or("");
            if !n.is_empty() {
                return n.to_string();
            }
            action.to_string()
        })
        .unwrap_or_else(|| action.to_string());
    let body = res_body(
        ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
        None,
        Some(format!("Permission denied: {res_path}")),
    );
    send_frame(tx, &format!("{action}Ack"), &body).await?;

    if !function.ends_with("_w") {
        return Ok(());
    }

    // Rename：发反向 `FileSyncRename`（Go `rollbackRename`）。
    if action == ACT_FILE_RENAME {
        let Ok(req) = serde_json::from_str::<FileRenameReq>(data) else {
            return Ok(());
        };
        let new_path = req.path.trim_matches('/').to_string();
        let old_path = req.old_path.trim_matches('/').to_string();
        if new_path.is_empty() || old_path.is_empty() {
            return Ok(());
        }
        let new_hash = if req.path_hash.is_empty() {
            encode_hash32(&new_path)
        } else {
            req.path_hash
        };
        let old_hash = if req.old_path_hash.is_empty() {
            encode_hash32(&old_path)
        } else {
            req.old_path_hash
        };
        let body = body_with(
            SUCCESS,
            Some(json!({
                "path": old_path,
                "pathHash": old_hash,
                "oldPath": new_path,
                "oldPathHash": new_hash,
            })),
            None,
            &req.vault,
            "",
        );
        return send_frame(tx, ACT_FILE_SYNC_RENAME, &body).await;
    }

    // Delete / UploadCheck：内联 `FileRePush`（Go `triggerRePush`）。
    let (vault, path, path_hash) = match serde_json::from_str::<Value>(data) {
        Ok(v) => (
            v.get("vault").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            v.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            v.get("pathHash")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        Err(_) => (String::new(), String::new(), String::new()),
    };
    re_push_inline(tx, state, ctx, &vault, &path, path_hash).await
}

// ---------------------------------------------------------------------------
// FileRePush（ws_file.go:1404）
// ---------------------------------------------------------------------------

async fn file_re_push(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let req: FileGetReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_RE_PUSH, &invalid_params(e.to_string())).await,
    };
    let path_hash = if req.path_hash.is_empty() {
        encode_hash32(&req.path)
    } else {
        req.path_hash.clone()
    };
    re_push_inline(tx, state, ctx, &req.vault, &req.path, path_hash).await
}

/// `FileRePush` 主体：有记录且非删除态 → `FileSyncUpdate`；否则 → `FileSyncDelete`。
async fn re_push_inline(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    vault: &str,
    path: &str,
    path_hash: String,
) -> Result<(), ()> {
    let found = async {
        let vault_id = file_common::ensure_vault(state, ctx.uid, vault).await.ok()?;
        let pool = state.db.file(ctx.uid).await.ok()?;
        find_by_path_hash(&pool, vault_id, &path_hash).await.ok()?
    }
    .await;

    if let Some(f) = found {
        if !f.is_deleted() {
            let body = body_with(
                SUCCESS,
                Some(json!({
                    "path": f.path,
                    "pathHash": f.path_hash,
                    "contentHash": f.content_hash,
                    "size": f.size,
                    "ctime": f.ctime,
                    "mtime": f.mtime,
                    "lastTime": f.updated_timestamp,
                })),
                None,
                vault,
                "",
            );
            return send_frame(tx, ACT_FILE_SYNC_UPDATE, &body).await;
        }
    }
    let body = body_with(
        SUCCESS,
        Some(json!({"path": path, "pathHash": path_hash})),
        None,
        vault,
        "",
    );
    send_frame(tx, ACT_FILE_SYNC_DELETE, &body).await
}

// ---------------------------------------------------------------------------
// FileUploadCheck（ws_file.go:131）
// ---------------------------------------------------------------------------

async fn file_upload_check(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let req: FileUploadCheckReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &invalid_params(e.to_string())).await,
    };
    // 必填校验顺序与文案对齐 Go `ws_file.go:145-161`。
    for (field, msg) in [
        (&req.path_hash, "pathHash is required"),
        (&req.content_hash, "contentHash is required"),
    ] {
        if field.is_empty() {
            let body = res_body(ERR_INVALID_PARAMS, None, Some(msg.to_string()));
            return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
        }
    }
    if req.mtime == 0 {
        let body = res_body(ERR_INVALID_PARAMS, None, Some("mtime is required".to_string()));
        return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
    }
    if req.ctime == 0 {
        let body = res_body(ERR_INVALID_PARAMS, None, Some("ctime is required".to_string()));
        return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
    }

    let vault_id = match file_common::ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(e.code, e.data.clone(), e.details.clone());
            return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
        }
    };
    let pool = match state.db.file(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_body(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
        }
    };

    let existing = match find_by_path_hash(&pool, vault_id, &req.path_hash).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(ERR_FILE_UPLOAD_CHECK_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
        }
    };

    // Go `fileService.UpdateCheck`（file_service.go:196-234）。
    let mut mode = "Create";
    let mut existing_row = None;
    if let Some(f) = existing {
        if f.is_deleted() {
            mode = "Create";
        } else if f.content_hash == req.content_hash {
            if req.mtime < f.mtime {
                mode = "UpdateMtime";
            } else if req.mtime > f.mtime {
                // 客户端更新 → 只刷 mtime（`UpdateMtime`，file_repository.go:355）。
                let now = now_millis();
                let _ = sqlx::query(
                    "UPDATE file SET mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
                )
                .bind(req.mtime)
                .bind(now)
                .bind(file_common::now_str())
                .bind(f.id)
                .execute(&pool)
                .await;
                mode = "";
            } else {
                mode = "";
            }
            existing_row = Some(f);
        } else {
            mode = "UpdateContent";
            existing_row = Some(f);
        }
    }

    match mode {
        "UpdateContent" | "Create" => {
            let session = match file_common::create_upload_session(
                &*state.cfg(),
                ctx.uid,
                &req.vault,
                &req.path,
                &req.path_hash,
                &req.content_hash,
                req.size,
                req.ctime,
                req.mtime,
                &req.context,
            ) {
                Ok(s) => s,
                Err(e) => {
                    let body = res_body(ERR_FILE_UPLOAD_CHECK_FAILED, None, Some(e));
                    return send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await;
                }
            };
            let body = body_with(
                SUCCESS,
                Some(json!({
                    "path": session.path,
                    "pathHash": session.path_hash,
                    "sessionId": session.id,
                    "chunkSize": session.chunk_size,
                })),
                None,
                &req.vault,
                &req.context,
            );
            send_frame(tx, ACT_FILE_UPLOAD, &body).await
        }
        "UpdateMtime" => {
            let f = existing_row.expect("UpdateMtime 必有记录");
            // Go 此处**不带 vault**（ws_file.go:186-196）。
            let body = body_with(
                SUCCESS,
                Some(json!({
                    "path": f.path,
                    "ctime": f.ctime,
                    "mtime": f.mtime,
                    "lastTime": f.updated_timestamp,
                })),
                None,
                "",
                &req.context,
            );
            send_frame(tx, ACT_FILE_SYNC_MTIME, &body).await
        }
        _ => {
            // Go `SuccessNoUpdate`（码 6，`status=true`）。
            let body = body_with(SUCCESS_NO_UPDATE, None, None, &req.vault, &req.context);
            send_frame(tx, ACT_FILE_UPLOAD_CHECK, &body).await
        }
    }
}

// ---------------------------------------------------------------------------
// 二进制分片上传（ws_file.go:217）
// ---------------------------------------------------------------------------

/// 处理 `00` 前缀的二进制帧。`payload` 已去掉 2 字节前缀。
///
/// 权限校验与 Go `websocket.go:1745-1749` 一致：需要 `file_w`，拒绝时回**裸 JSON** 315
/// （`Permission denied: binary 00`）。
pub async fn handle_upload_chunk(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    client_type: &str,
    ctx: &AuthContext,
    exclude: Option<u64>,
    payload: &[u8],
) -> Result<(), ()> {
    if state.cfg().readonly {
        let body = res_body(
            ERR_SERVER_INTERNAL,
            None,
            Some("read-only mode: write is disabled".to_string()),
        );
        return send_bare(tx, &body).await;
    }
    if !crate::auth::verify_permissions(&ctx.scope, "ws", client_type, Some("file_w")) {
        let body = res_body(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Permission denied: binary {BINARY_FILE_PREFIX}")),
        );
        return send_bare(tx, &body).await;
    }
    // Go `ws_file.go:238-242`：长度不足只记日志、不回应。
    if payload.len() < CHUNK_HEADER_LEN {
        return Ok(());
    }
    let session_id = String::from_utf8_lossy(&payload[..SESSION_ID_LEN]).to_string();
    let chunk_index = u32::from_be_bytes([
        payload[SESSION_ID_LEN],
        payload[SESSION_ID_LEN + 1],
        payload[SESSION_ID_LEN + 2],
        payload[SESSION_ID_LEN + 3],
    ]);
    let chunk_data = &payload[CHUNK_HEADER_LEN..];

    match file_common::write_chunk(ctx.uid, &session_id, chunk_index, chunk_data) {
        file_common::ChunkResult::SessionNotFound => {
            let body = res_body(
                ERR_FILE_UPLOAD_SESSION_NOT_FOUND,
                Some(json!({"sessionID": session_id})),
                None,
            );
            send_bare(tx, &body).await
        }
        file_common::ChunkResult::Duplicate | file_common::ChunkResult::Progress => {
            // Go：幂等分片回 `code.Success`（裸帧，无 action）。
            let body = res_body(SUCCESS, None, None);
            send_bare(tx, &body).await
        }
        file_common::ChunkResult::Error(e) => {
            let body = res_body(
                ERR_FILE_UPLOAD_FAILED,
                Some(json!({"sessionID": session_id})),
                Some(e),
            );
            send_bare(tx, &body).await
        }
        file_common::ChunkResult::Completed(session) => {
            // Go `ws_file.go:355-425`：UploadComplete → Ack → 标记完成 → 广播。
            let _ = file_common::ensure_vault(state, ctx.uid, &session.vault).await;
            let params = UpdateParams {
                vault: session.vault.clone(),
                path: session.path.clone(),
                path_hash: session.path_hash.clone(),
                content_hash: session.content_hash.clone(),
                save_path: Some(session.save_path.clone()),
                size: session.size,
                ctime: session.ctime,
                mtime: session.mtime,
            };
            match update_or_create(state, ctx.uid, params, true).await {
                Ok(row) => {
                    file_common::finish_session(ctx.uid, &session.id);
                    let body = body_with(
                        SUCCESS,
                        Some(json!({
                            "lastTime": row.updated_timestamp,
                            "path": session.path,
                            "pathHash": session.path_hash,
                        })),
                        None,
                        &session.vault,
                        &session.context,
                    );
                    send_frame(tx, ACT_FILE_UPLOAD_ACK, &body).await?;
                    let mut ev = res_body(
                        SUCCESS,
                        Some(json!({
                            "path": row.path,
                            "pathHash": row.path_hash,
                            "contentHash": row.content_hash,
                            "size": row.size,
                            "ctime": row.ctime,
                            "mtime": row.mtime,
                            "lastTime": row.updated_timestamp,
                        })),
                        None,
                    );
                    ev["vault"] = Value::String(session.vault.clone());
                    broadcast_to_user(
                        state,
                        ctx.uid,
                        ACT_FILE_SYNC_UPDATE,
                        &session.vault,
                        ev["data"].clone(),
                        exclude,
                    )
                    .await;
                    Ok(())
                }
                Err(e) => {
                    // Go `ws_file.go:378-388`：错误里带 sessionID + path，客户端据此释放槽位。
                    let body = res_body(
                        ERR_FILE_MODIFY_OR_CREATE_FAILED,
                        Some(json!({"sessionID": session.id, "path": session.path})),
                        e.details.clone().or_else(|| e.data.map(|v| v.to_string())),
                    );
                    send_bare(tx, &body).await
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// FileDelete（ws_file.go:431）
// ---------------------------------------------------------------------------

async fn file_delete(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    let req: FileDeleteReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_DELETE, &invalid_params(e.to_string())).await,
    };
    let missing: Vec<&str> = [("vault", &req.vault), ("path", &req.path), ("pathHash", &req.path_hash)]
        .iter()
        .filter(|(_, v)| v.is_empty())
        .map(|(k, _)| *k)
        .collect();
    if !missing.is_empty() {
        let body = crate::code::validation_error(&missing, false);
        return send_frame(tx, ACT_FILE_DELETE, &res_body(body.code, body.data, body.details)).await;
    }
    let path_hash = if req.path_hash.is_empty() {
        encode_hash32(&req.path)
    } else {
        req.path_hash.clone()
    };

    let vault_id = match file_common::ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(e.code, e.data.clone(), e.details.clone());
            return send_frame(tx, ACT_FILE_DELETE, &body).await;
        }
    };
    let pool = match state.db.file(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_body(ERR_FILE_DELETE_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_DELETE, &body).await;
        }
    };
    let Some(row) = (match find_by_path_hash(&pool, vault_id, &path_hash).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(ERR_FILE_DELETE_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_DELETE, &body).await;
        }
    }) else {
        let body = res_body(ERR_FILE_NOT_FOUND, None, None);
        return send_frame(tx, ACT_FILE_DELETE, &body).await;
    };

    // 软删除（`file_service.go:432-460` + `file_repository.go:302` Update）。
    let now = now_millis();
    if let Err(e) = sqlx::query(
        "UPDATE file SET action = 'delete', rename = 0, updated_timestamp = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(now)
    .bind(file_common::now_str())
    .bind(row.id)
    .execute(&pool)
    .await
    {
        let body = res_body(ERR_FILE_DELETE_FAILED, None, Some(e.to_string()));
        return send_frame(tx, ACT_FILE_DELETE, &body).await;
    }
    let updated = find_by_id(&pool, row.id).await.ok().flatten().unwrap_or(row);

    let body = body_with(
        SUCCESS,
        Some(json!({
            "lastTime": updated.updated_timestamp,
            "path": updated.path,
            "pathHash": updated.path_hash,
        })),
        None,
        &req.vault,
        &req.context,
    );
    send_frame(tx, ACT_FILE_DELETE_ACK, &body).await?;

    broadcast_to_user(
        state,
        ctx.uid,
        ACT_FILE_SYNC_DELETE,
        &req.vault,
        json!({
            "path": updated.path,
            "pathHash": updated.path_hash,
            "ctime": updated.ctime,
            "mtime": updated.mtime,
            "size": updated.size,
            "lastTime": updated.updated_timestamp,
        }),
        exclude,
    )
    .await;
    Ok(())
}

// ---------------------------------------------------------------------------
// FileRename（ws_file.go:479）
// ---------------------------------------------------------------------------

/// 重命名主体，REST `POST /api/file/rename` 复用。
///
/// 对齐 `file_service.go:800-957`：
/// 1. 目标路径已有非删除记录 → 467 `ErrorFileExist`；
/// 2. 旧记录不存在 → 455 `ErrorFileNotFound`；
/// 3. 旧记录 `action='delete' + rename=1`；
/// 4. 目标路径有**已删除**记录 → 复用该行，否则新建；
/// 5. 物理文件从 `f_<old>/file.dat` 搬到 `f_<new>/file.dat`。
pub struct RenameOutcome {
    pub old_row: file_common::FileRow,
    pub new_row: file_common::FileRow,
}

pub async fn rename_file(
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
    old_path: &str,
    old_path_hash: &str,
) -> Result<RenameOutcome, FnsError> {
    let vault_id = file_common::lookup_vault(state, uid, vault).await?;
    let pool = state.db.file(uid).await.map_err(|e| {
        FnsError::app_with_details(ERR_DB_QUERY, "", vec![e.to_string()])
    })?;

    let new_path = path.trim_matches('/').to_string();
    let new_path_hash = if path_hash.is_empty() {
        encode_hash32(&new_path)
    } else {
        path_hash.to_string()
    };
    let old_path = old_path.trim_matches('/').to_string();
    let old_path_hash = if old_path_hash.is_empty() {
        encode_hash32(&old_path)
    } else {
        old_path_hash.to_string()
    };

    // 1) 目标已存在且非删除 → 467。
    let exist = find_by_path_hash(&pool, vault_id, &new_path_hash)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, "", vec![e.to_string()]))?;
    if let Some(f) = &exist {
        if !f.is_deleted() {
            return Err(FnsError::app(ERR_FILE_EXIST, ""));
        }
    }

    // 2) 旧记录。
    let old = find_by_path_hash(&pool, vault_id, &old_path_hash)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, "", vec![e.to_string()]))?;
    let Some(old) = old else {
        return Err(FnsError::app(ERR_FILE_NOT_FOUND, ""));
    };

    // 3) 旧行标记删除 + rename=1。
    let now = now_millis();
    let ts = file_common::now_str();
    sqlx::query(
        "UPDATE file SET action = 'delete', rename = 1, updated_timestamp = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(now)
    .bind(&ts)
    .bind(old.id)
    .execute(&pool)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, "", vec![e.to_string()]))?;

    // 4) 复用已删除行或新建。
    let new_id = match &exist {
        Some(e) => {
            sqlx::query(
                "UPDATE file SET action = 'create', rename = 0, path = ?, path_hash = ?,
                 content_hash = ?, size = ?, mtime = ?, updated_timestamp = ?, updated_at = ?
                 WHERE id = ?",
            )
            .bind(&new_path)
            .bind(&new_path_hash)
            .bind(&old.content_hash)
            .bind(old.size)
            .bind(old.mtime)
            .bind(now)
            .bind(&ts)
            .bind(e.id)
            .execute(&pool)
            .await
            .map_err(|err| FnsError::app_with_details(ERR_DB_QUERY, "", vec![err.to_string()]))?;
            e.id
        }
        None => {
            let res = sqlx::query(
                "INSERT INTO file (vault_id, action, fid, path, path_hash, content_hash, save_path,
                 rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
                 VALUES (?, 'create', ?, ?, ?, ?, '', 0, ?, ?, ?, ?, ?, ?)",
            )
            .bind(vault_id)
            .bind(old.fid)
            .bind(&new_path)
            .bind(&new_path_hash)
            .bind(&old.content_hash)
            .bind(old.size)
            .bind(old.ctime)
            .bind(old.mtime)
            .bind(now)
            .bind(&ts)
            .bind(&ts)
            .execute(&pool)
            .await
            .map_err(|err| FnsError::app_with_details(ERR_DB_QUERY, "", vec![err.to_string()]))?;
            res.last_insert_rowid()
        }
    };

    // 5) 物理文件搬家（Go 在 Create/Update 里用 `SavePath=旧路径` 触发 rename）。
    let from = state.cfg().file_dat_path(uid, old.id);
    let to = state.cfg().file_dat_path(uid, new_id);
    if from.exists() {
        file_common::move_into_place(&from, &to).map_err(|e| {
            FnsError::app_with_details(ERR_FILE_SAVE_FAILED, "", vec![e.to_string()])
        })?;
    }

    let old_row = find_by_id(&pool, old.id)
        .await
        .ok()
        .flatten()
        .unwrap_or(old);
    let new_row = find_by_id(&pool, new_id)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, "", vec![e.to_string()]))?
        .ok_or_else(|| FnsError::app(ERR_FILE_GET_FAILED, ""))?;
    Ok(RenameOutcome { old_row, new_row })
}

async fn file_rename(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    let req: FileRenameReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_RENAME, &invalid_params(e.to_string())).await,
    };
    let missing: Vec<&str> = [("vault", &req.vault), ("path", &req.path), ("oldPath", &req.old_path)]
        .iter()
        .filter(|(_, v)| v.is_empty())
        .map(|(k, _)| *k)
        .collect();
    if !missing.is_empty() {
        let e = crate::code::validation_error(&missing, false);
        let body = res_body(e.code, e.data, e.details);
        return send_frame(tx, ACT_FILE_RENAME, &body).await;
    }
    // Go 路径校验（handler 层有，WS 无；WS 只靠 trim + 哈希）。这里与 Go WS 一致不做校验。
    let old_path_hash = if req.old_path_hash.is_empty() {
        encode_hash32(&req.old_path)
    } else {
        req.old_path_hash.clone()
    };
    let new_path_hash = if req.path_hash.is_empty() {
        encode_hash32(&req.path)
    } else {
        req.path_hash.clone()
    };

    // 活跃上传会话跟着改目标路径（`ws_file.go:486-497`）。
    let had_session = file_common::has_session_by_path_hash(ctx.uid, &old_path_hash);
    if had_session {
        file_common::redirect_session_path(ctx.uid, &old_path_hash, &req.path, &new_path_hash);
    }

    match rename_file(
        state,
        ctx.uid,
        &req.vault,
        &req.path,
        &new_path_hash,
        &req.old_path,
        &old_path_hash,
    )
    .await
    {
        Ok(outcome) => {
            let body = body_with(
                SUCCESS,
                Some(json!({
                    "lastTime": outcome.new_row.updated_timestamp,
                    "path": outcome.new_row.path,
                    "pathHash": outcome.new_row.path_hash,
                })),
                None,
                &req.vault,
                &req.context,
            );
            send_frame(tx, ACT_FILE_RENAME_ACK, &body).await?;
            broadcast_to_user(
                state,
                ctx.uid,
                ACT_FILE_SYNC_RENAME,
                &req.vault,
                json!({
                    "path": outcome.new_row.path,
                    "pathHash": outcome.new_row.path_hash,
                    "contentHash": outcome.new_row.content_hash,
                    "ctime": outcome.new_row.ctime,
                    "mtime": outcome.new_row.mtime,
                    "size": outcome.new_row.size,
                    "lastTime": outcome.new_row.updated_timestamp,
                    "oldPath": outcome.old_row.path,
                    "oldPathHash": outcome.old_row.path_hash,
                }),
                exclude,
            )
            .await;
            Ok(())
        }
        Err(e) => {
            // Go `ws_file.go:505-517`：DB 找不到但内存里有活跃会话 → 伪造成功 ack、不广播。
            if e.code == ERR_FILE_NOT_FOUND && had_session {
                let body = body_with(
                    SUCCESS,
                    Some(json!({
                        "lastTime": now_millis(),
                        "path": req.path,
                        "pathHash": new_path_hash,
                    })),
                    None,
                    &req.vault,
                    &req.context,
                );
                return send_frame(tx, ACT_FILE_RENAME_ACK, &body).await;
            }
            let body = res_body(e.code, e.data.clone(), e.details.clone());
            send_frame(tx, ACT_FILE_RENAME, &body).await
        }
    }
}

// ---------------------------------------------------------------------------
// FileChunkDownload（ws_file.go:547）
// ---------------------------------------------------------------------------

async fn file_chunk_download(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let req: FileGetReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_CHUNK_DOWNLOAD, &invalid_params(e.to_string())).await,
    };
    let path_hash = if req.path_hash.is_empty() {
        encode_hash32(&req.path)
    } else {
        req.path_hash.clone()
    };
    let vault_id = match file_common::ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(e.code, e.data.clone(), e.details.clone());
            return send_frame(tx, ACT_FILE_CHUNK_DOWNLOAD, &body).await;
        }
    };
    let pool = match state.db.file(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_body(ERR_FILE_GET_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_CHUNK_DOWNLOAD, &body).await;
        }
    };
    // Go `fileService.Get` 不过滤 action（回收站里的文件也能下载）。
    let Some(row) = (match find_by_path_hash(&pool, vault_id, &path_hash).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(ERR_FILE_GET_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_CHUNK_DOWNLOAD, &body).await;
        }
    }) else {
        let body = res_body(ERR_FILE_GET_FAILED, None, None);
        return send_frame(tx, ACT_FILE_CHUNK_DOWNLOAD, &body).await;
    };

    let save_path = state.cfg().file_dat_path(ctx.uid, row.id);
    let bytes = match std::fs::read(&save_path) {
        Ok(b) => b,
        Err(e) => {
            let body = res_body(
                ERR_FILE_GET_FAILED,
                None,
                Some(format!("file not found on disk: {} ({e})", save_path.display())),
            );
            return send_frame(tx, ACT_FILE_CHUNK_DOWNLOAD, &body).await;
        }
    };

    let chunk_size = state.cfg().file_chunk_size.max(1);
    let total_chunks = if bytes.is_empty() {
        0
    } else {
        (bytes.len() as i64 + chunk_size - 1) / chunk_size
    };
    let session_id = crate::config::random_uuid();

    let body = body_with(
        SUCCESS,
        Some(json!({
            "path": row.path,
            "contentHash": row.content_hash,
            "ctime": row.ctime,
            "mtime": row.mtime,
            "sessionId": session_id,
            "chunkSize": chunk_size,
            "totalChunks": total_chunks,
            "size": row.size,
        })),
        None,
        &req.vault,
        &req.context,
    );
    send_frame(tx, ACT_FILE_SYNC_CHUNK_DOWNLOAD, &body).await?;

    // 逐片推二进制帧：`00` ‖ sessionID(36) ‖ index(4, BE) ‖ data（Go `ws_file.go:1360-1400`）。
    for (idx, chunk) in bytes.chunks(chunk_size as usize).enumerate() {
        let mut packet = Vec::with_capacity(2 + CHUNK_HEADER_LEN + chunk.len());
        packet.extend_from_slice(BINARY_FILE_PREFIX.as_bytes());
        packet.extend_from_slice(session_id.as_bytes());
        packet.extend_from_slice(&(idx as u32).to_be_bytes());
        packet.extend_from_slice(chunk);
        // `00` 附件分片直发，不走 pb 编码（Go 同：二进制通道独立于 ProtobufEncoder）。
        if tx.send_msg(Message::Binary(packet.into())).await.is_err() {
            return Err(());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// FileSync（ws_file.go:625）
// ---------------------------------------------------------------------------

/// 分批缓存条目（Go `syncBatchEntry`，`ws_sync_batch_cache.go:9-26`）。
struct BatchEntry {
    files: Vec<FileSyncCheckReq>,
    del_files: Vec<FileSyncDelReq>,
    missing_files: Vec<FileSyncDelReq>,
    received: HashSet<i64>,
    total_batches: i64,
    updated_at: Instant,
}

fn batch_table() -> &'static Mutex<HashMap<String, BatchEntry>> {
    static TABLE: OnceLock<Mutex<HashMap<String, BatchEntry>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

const BATCH_TTL: std::time::Duration = std::time::Duration::from_secs(300);

async fn file_sync(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    client_type: &str,
    ctx: &AuthContext,
    data: &str,
) -> Result<(), ()> {
    let mut req: FileSyncReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_SYNC, &invalid_params(e.to_string())).await,
    };
    if req.vault.is_empty() {
        let e = crate::code::validation_error(&["vault"], false);
        let body = res_body(e.code, e.data, e.details);
        return send_frame(tx, ACT_FILE_SYNC, &body).await;
    }

    if req.total_batches > 1 {
        let key = format!("{}_{}", req.context, "file");
        let (received, total) = {
            let mut table = batch_table().lock().map_err(|_| ())?;
            let now = Instant::now();
            table.retain(|_, e| now.duration_since(e.updated_at) <= BATCH_TTL);
            let entry = table.entry(key.clone()).or_insert_with(|| BatchEntry {
                files: Vec::new(),
                del_files: Vec::new(),
                missing_files: Vec::new(),
                received: HashSet::new(),
                total_batches: req.total_batches,
                updated_at: now,
            });
            // Go `markBatchReceived`：首次收到返回 false → append；重复批次跳过。
            if entry.received.insert(req.batch_index) {
                entry.files.extend(req.files.drain(..));
                entry.del_files.extend(req.del_files.drain(..));
                entry.missing_files.extend(req.missing_files.drain(..));
            }
            entry.updated_at = now;
            (entry.received.len() as i64, entry.total_batches)
        };

        // 无条件先回 `FileSyncBatchAck`（含集齐的最后一批）。
        let body = body_with(
            SUCCESS,
            Some(json!({"context": req.context, "batchIndex": req.batch_index})),
            None,
            &req.vault,
            &req.context,
        );
        send_frame(tx, ACT_FILE_SYNC_BATCH_ACK, &body).await?;
        if received < total {
            return Ok(());
        }

        let entry = batch_table().lock().map_err(|_| ())?.remove(&key);
        if let Some(e) = entry {
            req.files = e.files;
            req.del_files = e.del_files;
            req.missing_files = e.missing_files;
        }
    }

    do_file_sync(tx, state, client_type, ctx, req).await
}

/// 下行队列项（Go `dto.WSQueuedMessage`）。
struct Queued {
    action: &'static str,
    data: Value,
}

struct DownloadEntry {
    vault: String,
    context: String,
    queue: Vec<Queued>,
    page_size: usize,
    sent: usize,
    acked: usize,
    updated_at: Instant,
}

fn download_table() -> &'static Mutex<HashMap<String, DownloadEntry>> {
    static TABLE: OnceLock<Mutex<HashMap<String, DownloadEntry>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

const DOWNLOAD_TTL: std::time::Duration = std::time::Duration::from_secs(600);

fn modify_msg(f: &file_common::FileRow) -> Value {
    json!({
        "path": f.path,
        "pathHash": f.path_hash,
        "contentHash": f.content_hash,
        "size": f.size,
        "ctime": f.ctime,
        "mtime": f.mtime,
        "lastTime": f.updated_timestamp,
    })
}

fn delete_msg(f: &file_common::FileRow) -> Value {
    json!({
        "path": f.path,
        "pathHash": f.path_hash,
        "ctime": f.ctime,
        "mtime": f.mtime,
        "size": f.size,
        "lastTime": f.updated_timestamp,
    })
}

/// Go `doFileSync`（`ws_file.go:712-1107`）。
async fn do_file_sync(
    tx: &mut WsTx,
    state: &std::sync::Arc<AppState>,
    client_type: &str,
    ctx: &AuthContext,
    params: FileSyncReq,
) -> Result<(), ()> {
    let vault_id = match file_common::ensure_vault(state, ctx.uid, &params.vault).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(e.code, e.data.clone(), e.details.clone());
            return send_frame(tx, ACT_FILE_SYNC, &body).await;
        }
    };
    let pool = match state.db.file(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_body(ERR_FILE_LIST_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_SYNC, &body).await;
        }
    };

    // 查询前记录快照时间戳，避免查询期间的写入在下次增量时被永久漏掉
    // （`ws_file.go:735-738`）。
    let sync_start = now_millis();

    let list = match list_by_updated_timestamp(&pool, vault_id, params.last_time).await {
        Ok(v) => v,
        Err(e) => {
            let body = res_body(ERR_FILE_LIST_FAILED, None, Some(e.to_string()));
            return send_frame(tx, ACT_FILE_SYNC, &body).await;
        }
    };

    let mut c_files: HashMap<String, FileSyncCheckReq> = HashMap::new();
    let mut c_files_keys: HashSet<String> = HashSet::new();
    for f in &params.files {
        c_files.insert(f.path_hash.clone(), f.clone());
        c_files_keys.insert(f.path_hash.clone());
    }

    // 只读影子：FileSync 只做下行比对，绝不代客户端删除服务端行、绝不建上传会话。
    let can_write = !state.cfg().readonly
        && crate::auth::verify_permissions(&ctx.scope, "ws", client_type, Some("file_w"));
    let mut queue: Vec<Queued> = Vec::new();
    let mut need_upload = 0i64;
    let mut need_modify = 0i64;
    let mut need_mtime = 0i64;
    let mut need_delete = 0i64;
    let mut c_del: HashSet<String> = HashSet::new();

    // 1) 客户端告知的删除（`ws_file.go:775-855`）。
    for del in &params.del_files {
        let found = find_by_path_hash(&pool, vault_id, &del.path_hash).await.ok().flatten();
        match found {
            Some(f) if !f.is_deleted() => {
                if !can_write {
                    continue;
                }
                let now = now_millis();
                if sqlx::query(
                    "UPDATE file SET action = 'delete', rename = 0, updated_timestamp = ?,
                     updated_at = ? WHERE id = ?",
                )
                .bind(now)
                .bind(file_common::now_str())
                .bind(f.id)
                .execute(&pool)
                .await
                .is_err()
                {
                    continue;
                }
                c_del.insert(del.path_hash.clone());
                let updated = find_by_id(&pool, f.id).await.ok().flatten().unwrap_or(f);
                broadcast_to_user(
                    state,
                    ctx.uid,
                    ACT_FILE_SYNC_DELETE,
                    &params.vault,
                    delete_msg(&updated),
                    None,
                )
                .await;
            }
            _ => {
                // 服务端没有（或已删）→ 仍广播删除，保证其他端一致（`ws_file.go:830-858`）。
                c_del.insert(del.path_hash.clone());
                broadcast_to_user(
                    state,
                    ctx.uid,
                    ACT_FILE_SYNC_DELETE,
                    &params.vault,
                    json!({
                        "path": del.path,
                        "pathHash": del.path_hash,
                        "ctime": 0,
                        "mtime": 0,
                        "size": 0,
                        "lastTime": 0,
                    }),
                    None,
                )
                .await;
            }
        }
    }

    // 2) 客户端缺失的文件（仅增量同步，`ws_file.go:857-900`）。
    if params.last_time > 0 {
        for m in &params.missing_files {
            let found = find_by_path_hash(&pool, vault_id, &m.path_hash).await.ok().flatten();
            if let Some(f) = found {
                if !f.is_deleted() {
                    queue.push(Queued {
                        action: ACT_FILE_SYNC_UPDATE,
                        data: modify_msg(&f),
                    });
                    need_modify += 1;
                    c_del.insert(f.path_hash.clone());
                }
            }
        }
    }

    // 3) 遍历服务端变更列表（`ws_file.go:902-1020`）。
    for f in &list {
        if c_del.contains(&f.path_hash) {
            continue;
        }
        if f.is_deleted() {
            c_files_keys.remove(&f.path_hash);
            queue.push(Queued {
                action: ACT_FILE_SYNC_DELETE,
                data: delete_msg(f),
            });
            need_delete += 1;
            continue;
        }
        match c_files.get(&f.path_hash) {
            Some(cf) => {
                c_files_keys.remove(&f.path_hash);
                if f.content_hash == cf.content_hash && f.mtime == cf.mtime {
                    continue;
                }
                if f.content_hash != cf.content_hash {
                    if f.mtime > cf.mtime {
                        // 服务端更新 → 通知下载。
                        queue.push(Queued {
                            action: ACT_FILE_SYNC_UPDATE,
                            data: modify_msg(f),
                        });
                        need_modify += 1;
                    } else if can_write {
                        // 客户端更新 → 建上传会话。
                        match file_common::create_upload_session(
                            &*state.cfg(),
                            ctx.uid,
                            &params.vault,
                            &cf.path,
                            &cf.path_hash,
                            &cf.content_hash,
                            cf.size,
                            f.ctime,
                            cf.mtime,
                            &params.context,
                        ) {
                            Ok(s) => {
                                queue.push(Queued {
                                    action: ACT_FILE_UPLOAD,
                                    data: json!({
                                        "path": s.path,
                                        "pathHash": s.path_hash,
                                        "sessionId": s.id,
                                        "chunkSize": s.chunk_size,
                                    }),
                                });
                                need_upload += 1;
                            }
                            Err(_) => continue,
                        }
                    }
                } else {
                    // 内容一致、mtime 不同 → 让客户端对齐 mtime。
                    queue.push(Queued {
                        action: ACT_FILE_SYNC_MTIME,
                        data: json!({
                            "path": f.path,
                            "ctime": f.ctime,
                            "mtime": f.mtime,
                            "lastTime": f.updated_timestamp,
                        }),
                    });
                    need_mtime += 1;
                }
            }
            None => {
                queue.push(Queued {
                    action: ACT_FILE_SYNC_UPDATE,
                    data: modify_msg(f),
                });
                need_modify += 1;
            }
        }
    }

    // 4) 客户端有、服务端没有 → 请求上传（`ws_file.go:1022-1058`）。
    if !c_files_keys.is_empty() && can_write {
        for ph in c_files_keys.iter() {
            let cf = match c_files.get(ph) {
                Some(v) => v,
                None => continue,
            };
            match file_common::create_upload_session(
                &*state.cfg(),
                ctx.uid,
                &params.vault,
                &cf.path,
                &cf.path_hash,
                &cf.content_hash,
                cf.size,
                cf.ctime,
                cf.mtime,
                &params.context,
            ) {
                Ok(s) => {
                    queue.push(Queued {
                        action: ACT_FILE_UPLOAD,
                        data: json!({
                            "path": s.path,
                            "pathHash": s.path_hash,
                            "sessionId": s.id,
                            "chunkSize": s.chunk_size,
                        }),
                    });
                    need_upload += 1;
                }
                Err(_) => continue,
            }
        }
    }

    let body = body_with(
        SUCCESS,
        Some(json!({
            "lastTime": sync_start,
            "needUploadCount": need_upload,
            "needModifyCount": need_modify,
            "needSyncMtimeCount": need_mtime,
            "needDeleteCount": need_delete,
        })),
        None,
        &params.vault,
        &params.context,
    );
    send_frame(tx, ACT_FILE_SYNC_END, &body).await?;

    // 5) 队列非空 → 挂到全局分页缓存，等 `FileSyncPageAck` 拉取
    //    （`ws_file.go:1088-1107`；Window=0，等价 stop-and-wait）。
    if !queue.is_empty() {
        let mut table = download_table().lock().map_err(|_| ())?;
        let now = Instant::now();
        table.retain(|_, e| now.duration_since(e.updated_at) <= DOWNLOAD_TTL);
        table.insert(
            format!("{}_{}", params.context, "file"),
            DownloadEntry {
                vault: params.vault.clone(),
                context: params.context.clone(),
                queue,
                page_size: state.cfg().sync_down_chunk_num.max(1),
                sent: 0,
                acked: 0,
                updated_at: now,
            },
        );
    }
    Ok(())
}

/// Go `FileSyncPageAck` + `handlePageAck`（`ws_file.go:1109` / `ws_sync_download_cache.go:258`）。
///
/// `Window = 0`（Go 对 pv<2 连接的取值）→ 每次 ack 只推一页，与 stop-and-wait 逐消息等价。
async fn file_sync_page_ack(
    tx: &mut WsTx,
    _state: &std::sync::Arc<AppState>,
    data: &str,
) -> Result<(), ()> {
    let ack: PageAckReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => return send_frame(tx, ACT_FILE_SYNC_PAGE_ACK, &invalid_params(e.to_string())).await,
    };
    let key = format!("{}_{}", ack.context, "file");

    // 锁的作用域严格限定在「推进水位 + 取出一页」，绝不跨 await 持有 std MutexGuard。
    let page = {
        let mut table = download_table().lock().map_err(|_| ())?;
        let Some(entry) = table.get_mut(&key) else {
            return Ok(());
        };
        // 分支表（`ws_sync_download_cache.go:275-330`）。
        if ack.page_index == -1 {
            entry.acked = 0;
        } else if ack.page_index < entry.acked as i64 - 1 {
            return Ok(());
        } else if ack.page_index == entry.acked as i64 - 1 {
            if entry.sent == 0 {
                return Ok(());
            }
            entry.sent = entry.acked;
        } else if ack.page_index < entry.sent as i64 {
            entry.acked = ack.page_index as usize + 1;
        } else {
            return Ok(());
        }

        let total_pages = entry.queue.len().div_ceil(entry.page_size);
        if entry.sent >= total_pages {
            table.remove(&key);
            return Ok(());
        }
        let page = entry.sent;
        let start = page * entry.page_size;
        let end = (start + entry.page_size).min(entry.queue.len());
        let is_last = end == entry.queue.len();
        let items: Vec<(String, Value)> = entry.queue[start..end]
            .iter()
            .map(|q| (q.action.to_string(), q.data.clone()))
            .collect();
        let out = (
            entry.vault.clone(),
            entry.context.clone(),
            entry.page_size,
            page,
            end - start,
            is_last,
            items,
        );
        entry.sent += 1;
        entry.updated_at = Instant::now();
        if is_last {
            table.remove(&key);
        }
        out
    };

    let (vault, context, page_size, page_index, count, is_last, items) = page;
    let page_body = body_with(
        SUCCESS,
        Some(json!({
            "pageIndex": page_index,
            "pageSize": page_size,
            "totalCount": count,
            "isLast": is_last,
        })),
        None,
        &vault,
        &context,
    );
    send_frame(tx, ACT_FILE_SYNC_PAGE, &page_body).await?;
    for (action, data) in items {
        let body = body_with(SUCCESS, Some(data), None, &vault, &context);
        send_frame(tx, &action, &body).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 供 REST 复用的小工具
// ---------------------------------------------------------------------------

/// 计算附件内容哈希（REST `POST /api/file` 与测试共用）。
pub fn content_hash_of(bytes: &[u8]) -> String {
    encode_hash32_bytes(bytes)
}

/// `file` 行 → `FileDTO`（REST 响应复用）。
pub fn dto_of(row: &file_common::FileRow) -> Value {
    file_dto(row)
}
