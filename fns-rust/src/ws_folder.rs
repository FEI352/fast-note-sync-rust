//! WS `Folder*` 通道（P0-6）。
//!
//! 逐 action 对齐 Go `internal/routers/websocket_router/ws_folder.go`
//! （注册见 `internal/routers/router_websocket.go:36-40`）：
//!
//! | action | Go 行 |
//! |---|---|
//! | `FolderSync` | 24（`doFolderSync` 110-347） |
//! | `FolderSyncPageAck` | 351 |
//! | `FolderModify` | 372 |
//! | `FolderDelete` | 405 |
//! | `FolderRename` | 438 |
//!
//! RBAC（`interceptor.go:98-114`）：`FolderSync` → `note_r`；
//! `FolderModify`/`FolderDelete`/`FolderRename` → `note_w`。
//! 拦截器顺序（Go `NewMessageInterceptor`）：vault 白名单先于 RBAC；
//! 权限不足回 315 到 `<Action>Ack`（`handlePermissionDenied` `interceptor.go:120-137`）。
//!
//! 下行分页协议对齐 `ws_sync_download_cache.go:258-313` 与
//! Rust `ws.rs::ACT_NOTE_SYNC_PAGE_ACK` 的 stop-and-wait 实现：
//! `FolderSyncEnd` 先发，随后客户端 `FolderSyncPageAck{context,vault,pageIndex}` 拉页，
//! 每页先发 `FolderSyncPage` 元数据帧，再发该页各消息帧。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_permissions, verify_vault_access, AuthContext};
use crate::code::*;
use crate::folder;
use crate::hash::encode_hash32;
use crate::state::AppState;
use crate::ws::WsTx;

pub const ACT_FOLDER_SYNC: &str = "FolderSync";
pub const ACT_FOLDER_MODIFY: &str = "FolderModify";
pub const ACT_FOLDER_DELETE: &str = "FolderDelete";
pub const ACT_FOLDER_RENAME: &str = "FolderRename";
pub const ACT_FOLDER_SYNC_PAGE_ACK: &str = "FolderSyncPageAck";

const ACT_FOLDER_SYNC_MODIFY: &str = "FolderSyncModify";
const ACT_FOLDER_SYNC_DELETE: &str = "FolderSyncDelete";
const ACT_FOLDER_SYNC_RENAME: &str = "FolderSyncRename";
const ACT_FOLDER_SYNC_END: &str = "FolderSyncEnd";
const ACT_FOLDER_SYNC_PAGE: &str = "FolderSyncPage";
const ACT_FOLDER_MODIFY_ACK: &str = "FolderModifyAck";
const ACT_FOLDER_DELETE_ACK: &str = "FolderDeleteAck";
const ACT_FOLDER_RENAME_ACK: &str = "FolderRenameAck";
const ACT_FOLDER_SYNC_BATCH_ACK: &str = "FolderSyncBatchAck";

/// 该模块处理的 action（供 `ws.rs` 做最小分派）。
pub const FOLDER_ACTIONS: &[&str] = &[
    ACT_FOLDER_SYNC,
    ACT_FOLDER_MODIFY,
    ACT_FOLDER_DELETE,
    ACT_FOLDER_RENAME,
    ACT_FOLDER_SYNC_PAGE_ACK,
];

fn now_millis() -> i64 {
    chrono::Local::now().timestamp_millis()
}

fn res_with(code: i32, data: Option<Value>, details: Option<String>) -> Value {
    res_body(code, data, details)
}

fn err_value(err: &FnsError) -> Value {
    res_body(err.code, err.data.clone(), err.details.clone())
}

async fn send(
    tx: &mut WsTx,
    action: &str,
    body: &Value,
) -> Result<(), ()> {
    // 与 ws.rs 共用同一发送实现：pb 协商连接走二进制编码，JSON 连接保持文本帧。
    crate::ws::send_frame(tx, action, body).await
}

/// Go `dto.FolderSyncModifyMessage` / `FolderSyncDeleteMessage`
/// （`folder_dto_ws.go:33-41` / `:25-31`）：5 个键共用。
fn sync_data(d: &Value) -> Value {
    json!({
        "path": d.get("path").cloned().unwrap_or(Value::Null),
        "pathHash": d.get("pathHash").cloned().unwrap_or(Value::Null),
        "ctime": d.get("ctime").cloned().unwrap_or(json!(0)),
        "mtime": d.get("mtime").cloned().unwrap_or(json!(0)),
        "lastTime": d.get("lastTime").cloned().unwrap_or(json!(0)),
    })
}

/// 构造广播帧（Go `c.BroadcastResponse(code.Success.WithData(...).WithVault(params.Vault), true, action)`）。
fn broadcast_frame(action: &str, vault: &str, data: Value, context: Option<&str>) -> String {
    let mut body = res_body(SUCCESS, Some(data), None);
    body["vault"] = Value::String(vault.to_string());
    if let Some(c) = context {
        body["context"] = Value::String(c.to_string());
    }
    format!("{action}|{body}")
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderSyncReq {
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
    folders: Vec<SyncCheck>,
    #[serde(default)]
    del_folders: Vec<SyncDel>,
    #[serde(default)]
    missing_folders: Vec<SyncDel>,
}

/// Go `dto.FolderSyncCheckRequest`（`folder_dto.go:41-45`）：pathHash/mtime required。
#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct SyncCheck {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    mtime: i64,
}

/// Go `dto.FolderSyncDelFolder`（`folder_dto.go:49-52`）：path/pathHash required。
#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SyncDel {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FolderCreateReq {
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
struct FolderDeleteReq {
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
struct FolderRenameReq {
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
#[allow(dead_code)]
struct PageAck {
    #[serde(default)]
    context: String,
    #[serde(default)]
    vault: String,
    #[serde(default, rename = "pageIndex")]
    page_index: i64,
}

/// 下行分页队列条目（对齐 Go `syncDownloadEntry`，`ws_sync_download_cache.go`）。
struct FolderEntry {
    context: String,
    vault: String,
    queue: Vec<(&'static str, Value)>,
    page_size: usize,
    sent: usize,
}

/// 每连接的状态（由 `ws.rs` 的 `handle_socket` 持有并传入）。
#[derive(Default)]
pub struct FolderState {
    /// 下行分页队列，按 `(context, "folder")` 索引（Go `syncDownloadStore`）。
    downloads: HashMap<String, FolderEntry>,
    /// 多批次上行归集（Go `syncBatchGetOrCreate`，`ws_folder.go:34-103`）。
    batches: HashMap<String, FolderBatch>,
}

#[derive(Default)]
struct FolderBatch {
    folders: Vec<SyncCheck>,
    del_folders: Vec<SyncDel>,
    missing_folders: Vec<SyncDel>,
    received: Vec<i64>,
    total: i64,
}

/// 分派入口：`ws.rs` 的 `handle_text` 只需在 match 里加一个 arm 调本函数。
///
/// `auth`/`client`/`vaults` 由 `AuthContext` 提供；`exclude` 是本连接 conn_id
/// （Go `BroadcastResponse(..., isExcludeSelf=true)`）。
pub async fn handle_folder_action(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    client: &str,
    exclude: Option<u64>,
    action: &str,
    data: &str,
    fs: &mut FolderState,
) -> Result<(), ()> {
    // 拦截器：vault 白名单（`interceptor.go` checkVaultAccess 先于 checkRBAC）。
    let vault = serde_json::from_str::<VaultField>(data)
        .map(|v| v.vault)
        .unwrap_or_default();
    if !vault.is_empty() && !verify_vault_access(&ctx.vaults, &vault) {
        let body = res_with(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Vault access restricted: {vault}")),
        );
        let ack = format!("{action}Ack");
        return send(tx, &ack, &body).await;
    }
    let function = if action == ACT_FOLDER_SYNC || action == ACT_FOLDER_SYNC_PAGE_ACK {
        "note_r"
    } else {
        "note_w"
    };
    // Go `resolveRBACFunction`（interceptor.go:98-114）：FolderSync → note_r，
    // FolderModify/Delete/Rename → note_w；拒绝回 315 到 `<Action>Ack`。
    if !verify_permissions(&ctx.scope, "ws", client, Some(function)) {
        let res_path = serde_json::from_str::<PathField>(data)
            .map(|p| p.path)
            .unwrap_or_default();
        let body = res_with(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!(
                "Permission denied: {}",
                if res_path.is_empty() { action } else { &res_path }
            )),
        );
        let ack = format!("{action}Ack");
        return send(tx, &ack, &body).await;
    }

    match action {
        ACT_FOLDER_SYNC => folder_sync(tx, state, ctx, client, exclude, data, fs).await,
        ACT_FOLDER_SYNC_PAGE_ACK => folder_page_ack(tx, state, data, fs).await,
        ACT_FOLDER_MODIFY => folder_modify(tx, state, ctx, exclude, data).await,
        ACT_FOLDER_DELETE => folder_delete_ws(tx, state, ctx, exclude, data).await,
        ACT_FOLDER_RENAME => folder_rename(tx, state, ctx, exclude, data).await,
        _ => Ok(()),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultField {
    #[serde(default)]
    vault: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PathField {
    #[serde(default)]
    path: String,
}

/// `FolderSync`（Go `ws_folder.go:24-106` 分批 + `doFolderSync` 110-347）。
async fn folder_sync(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    client: &str,
    exclude: Option<u64>,
    data: &str,
    fs: &mut FolderState,
) -> Result<(), ()> {
    let mut req: FolderSyncReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send(tx, ACT_FOLDER_SYNC, &body).await;
        }
    };
    if req.vault.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            Some(Value::String(
                serde_json::to_string(&vec![json!(r#"{"Key":"Vault","Message":"Vault为必填字段"}"#)])
                    .unwrap_or_default(),
            )),
            Some("Vault为必填字段".to_string()),
        );
        return send(tx, ACT_FOLDER_SYNC, &body).await;
    }

    // 分批协议（Go :34-103）：totalBatches>1 时归集，重复 batchIndex 只重发 ack。
    if req.total_batches > 1 {
        let key = format!("{}|folder", req.context);
        let entry = fs.batches.entry(key.clone()).or_insert_with(|| FolderBatch {
            total: req.total_batches,
            ..Default::default()
        });
        if !entry.received.contains(&req.batch_index) {
            entry.folders.extend(req.folders.iter().cloned());
            entry.del_folders.extend(req.del_folders.iter().cloned());
            entry.missing_folders.extend(req.missing_folders.iter().cloned());
            entry.received.push(req.batch_index);
        }
        let (received, total) = (entry.received.len() as i64, entry.total);
        // 无条件先回 BatchAck（Go :69-77）。
        let mut ack = res_with(
            SUCCESS,
            Some(json!({"context": req.context, "batchIndex": req.batch_index})),
            None,
        );
        ack["vault"] = Value::String(req.vault.clone());
        ack["context"] = Value::String(req.context.clone());
        send(tx, ACT_FOLDER_SYNC_BATCH_ACK, &ack).await?;
        if received < total {
            return Ok(());
        }
        if let Some(e) = fs.batches.remove(&key) {
            req.folders = e.folders;
            req.del_folders = e.del_folders;
            req.missing_folders = e.missing_folders;
        }
    }

    do_folder_sync(tx, state, ctx, client, exclude, &req, fs).await
}

/// `doFolderSync` 核心（Go `ws_folder.go:110-347`）。
async fn do_folder_sync(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    client: &str,
    exclude: Option<u64>,
    req: &FolderSyncReq,
    fs: &mut FolderState,
) -> Result<(), ()> {
    // Go :114-115 `VaultService.GetOrCreate`。
    let vault_id = match folder::must_vault_id(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(_) => {
            let body = res_with(ERR_VAULT_NOT_FOUND, None, None);
            return send(tx, ACT_FOLDER_SYNC, &body).await;
        }
    };
    let folder_db = match folder::folder_pool(state, ctx.uid).await {
        Ok(p) => p,
        Err(e) => return send(tx, ACT_FOLDER_SYNC, &err_value(&e)).await,
    };

    // Go :119-128：客户端上报的 folders 按 pathHash 建 map + key 集合。
    let mut c_folders: HashMap<String, SyncCheck> = HashMap::new();
    let mut c_keys: HashSet<String> = HashSet::new();
    for f in &req.folders {
        c_folders.insert(f.path_hash.clone(), f.clone());
        c_keys.insert(f.path_hash.clone());
    }
    let mut message_queue: Vec<(&'static str, Value)> = Vec::new();
    let mut need_modify = 0i64;
    let mut need_delete = 0i64;
    let mut c_del_keys: HashSet<String> = HashSet::new();

    // Go :135-200 处理客户端删除（需 note_w 才能真删，Go :137-154）。
    let has_write = verify_permissions(&ctx.scope, "ws", client, Some("note_w"));
    if !req.del_folders.is_empty() {
        for d in &req.del_folders {
            let existing = folder::folder_by_path_hash(&folder_db, vault_id, &d.path_hash).await;
            match existing {
                Ok(Some(f)) if f.action != "delete" => {
                    if !has_write {
                        continue;
                    }
                    if let Err(e) = folder::delete_folder(
                        state,
                        ctx.uid,
                        &req.vault,
                        &d.path,
                        &d.path_hash,
                    )
                    .await
                    {
                        tracing::warn!(target: "fns_rust::ws_folder", "FolderSync.Delete: {:?}", e);
                        continue;
                    }
                    c_del_keys.insert(d.path_hash.clone());
                    let frame = broadcast_frame(
                        ACT_FOLDER_SYNC_DELETE,
                        &req.vault,
                        sync_data(&json!({
                            "path": f.path, "pathHash": f.path_hash,
                            "ctime": f.ctime, "mtime": f.mtime,
                            "lastTime": now_millis(),
                        })),
                        Some(&req.context),
                    );
                    state.ws.broadcast(ctx.uid, exclude, frame).await;
                }
                _ => {
                    // Go :181-197：找不到/已删除，仍广播一条零值 delete。
                    c_del_keys.insert(d.path_hash.clone());
                    let frame = broadcast_frame(
                        ACT_FOLDER_SYNC_DELETE,
                        &req.vault,
                        sync_data(&json!({"path": d.path, "pathHash": d.path_hash})),
                        Some(&req.context),
                    );
                    state.ws.broadcast(ctx.uid, exclude, frame).await;
                }
            }
        }
    }

    // Go :202-233 missingFolders：仅 lastTime>0 时查 Get 并排队下发 modify。
    if req.last_time > 0 && !req.missing_folders.is_empty() {
        for m in &req.missing_folders {
            let f = folder::folder_by_path_hash(&folder_db, vault_id, &m.path_hash).await;
            if let Ok(Some(f)) = f {
                if f.action == "delete" {
                    continue;
                }
                let (ca, ua) = folder::folder_times(&folder_db, f.id).await;
                let d = f.dto(ca, ua);
                message_queue.push((ACT_FOLDER_SYNC_MODIFY, sync_data(&d)));
                need_modify += 1;
                c_del_keys.insert(f.path_hash.clone());
            }
        }
    }

    // Go :238-246：查询前记 syncStartTime 防止漏掉查询期间的写入。
    let sync_start_time = now_millis();
    let list = match folder::folders_since_dedup(state, ctx.uid, &req.vault, req.last_time).await {
        Ok(v) => v,
        Err(e) => return send(tx, ACT_FOLDER_SYNC, &err_value(&e)).await,
    };
    for (f, d) in list {
        if c_del_keys.contains(&f.path_hash) {
            continue;
        }
        c_keys.remove(&f.path_hash);
        if f.action == "delete" {
            message_queue.push((ACT_FOLDER_SYNC_DELETE, sync_data(&d)));
            need_delete += 1;
        } else if !c_folders.contains_key(&f.path_hash) {
            message_queue.push((ACT_FOLDER_SYNC_MODIFY, sync_data(&d)));
            need_modify += 1;
        }
    }

    // Go :288-311：客户端有而服务端没有的 folder → UpdateOrCreate 并广播 modify。
    for ph in c_keys {
        let f = c_folders.get(&ph).cloned().unwrap_or_default();
        let newf = match folder::update_or_create(state, ctx.uid, &req.vault, &f.path, &f.path_hash).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(target: "fns_rust::ws_folder", "FolderSync.UpdateOrCreate: {:?}", e);
                continue;
            }
        };
        let frame = broadcast_frame(
            ACT_FOLDER_SYNC_MODIFY,
            &req.vault,
            sync_data(&newf),
            Some(&req.context),
        );
        state.ws.broadcast(ctx.uid, exclude, frame).await;
    }

    // Go :313-321 FolderSyncEnd。
    let mut end = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": sync_start_time,
            "needModifyCount": need_modify,
            "needDeleteCount": need_delete,
        })),
        None,
    );
    end["vault"] = Value::String(req.vault.clone());
    end["context"] = Value::String(req.context.clone());
    send(tx, ACT_FOLDER_SYNC_END, &end).await?;

    // Go :323-346：End 之后启动受控分页发送（默认不自动发，等客户端拉）。
    if !message_queue.is_empty() {
        let page_size = state.cfg().sync_down_chunk_num.max(1);
        fs.downloads.insert(
            format!("{}|folder", req.context),
            FolderEntry {
                context: req.context.clone(),
                vault: req.vault.clone(),
                queue: message_queue,
                page_size,
                sent: 0,
            },
        );
    }
    Ok(())
}

/// `FolderSyncPageAck`（Go `ws_folder.go:351-368` → `handlePageAck`
/// `ws_sync_download_cache.go:258-313`），与 Rust `ws.rs` 的 note 版水位语义一致。
async fn folder_page_ack(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    data: &str,
    fs: &mut FolderState,
) -> Result<(), ()> {
    let Ok(ack) = serde_json::from_str::<PageAck>(data) else {
        return Ok(());
    };
    let key = format!("{}|folder", ack.context);
    let Some(entry) = fs.downloads.get(&key) else {
        return Ok(());
    };
    let acked = entry.sent as i64;
    let sent_page = entry.sent as i64;
    if ack.page_index == -1 {
        if entry.sent != 0 {
            return Ok(());
        }
    } else if ack.page_index < acked - 1 {
        return Ok(());
    } else if ack.page_index == acked - 1 {
        if entry.sent == 0 {
            return Ok(());
        }
    } else if ack.page_index >= sent_page {
        return Ok(());
    }
    let total_pages = entry.queue.len().div_ceil(entry.page_size);
    if entry.sent >= total_pages {
        fs.downloads.remove(&key);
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
    send(tx, ACT_FOLDER_SYNC_PAGE, &meta).await?;
    let items = entry.queue[start..end].to_vec();
    let (vault, context) = (entry.vault.clone(), entry.context.clone());
    for (action, d) in items {
        let mut body = res_with(SUCCESS, Some(d), None);
        body["vault"] = Value::String(vault.clone());
        body["context"] = Value::String(context.clone());
        send(tx, action, &body).await?;
    }
    if let Some(e) = fs.downloads.get_mut(&key) {
        e.sent += 1;
    }
    if is_last {
        fs.downloads.remove(&key);
    }
    let _ = state; // 保留参数以便后续接入 window 协商
    Ok(())
}

/// `FolderModify`（Go `ws_folder.go:372-401`）。
async fn folder_modify(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    if state.cfg().readonly {
        let body = res_with(ERR_SERVER_INTERNAL, None, Some("read-only mode: write is disabled".into()));
        return send(tx, ACT_FOLDER_MODIFY, &body).await;
    }
    let req: FolderCreateReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send(tx, ACT_FOLDER_MODIFY, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() {
        let body = res_with(ERR_INVALID_PARAMS, None, Some("vault/path required".into()));
        return send(tx, ACT_FOLDER_MODIFY, &body).await;
    }
    let d = match folder::update_or_create(state, ctx.uid, &req.vault, &req.path, &req.path_hash).await {
        Ok(v) => v,
        Err(e) => {
            let body = err_value(&FnsError::with_details(ERR_FOLDER_MODIFY_OR_CREATE_FAILED, e.details.clone().unwrap_or_default()));
            return send(tx, ACT_FOLDER_MODIFY, &body).await;
        }
    };
    // Go :387-391 FolderModifyAck。
    let mut ack = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": d.get("lastTime").cloned().unwrap_or(json!(0)),
            "path": d.get("path").cloned().unwrap_or(Value::Null),
            "pathHash": d.get("pathHash").cloned().unwrap_or(Value::Null),
        })),
        None,
    );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send(tx, ACT_FOLDER_MODIFY_ACK, &ack).await?;
    // Go :392-400 广播 FolderSyncModify（isExcludeSelf=true，不带 context）。
    let frame = broadcast_frame(ACT_FOLDER_SYNC_MODIFY, &req.vault, sync_data(&d), None);
    state.ws.broadcast(ctx.uid, exclude, frame).await;
    Ok(())
}

/// `FolderDelete`（Go `ws_folder.go:405-434`）。
async fn folder_delete_ws(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    if state.cfg().readonly {
        let body = res_with(ERR_SERVER_INTERNAL, None, Some("read-only mode: write is disabled".into()));
        return send(tx, ACT_FOLDER_DELETE, &body).await;
    }
    let req: FolderDeleteReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send(tx, ACT_FOLDER_DELETE, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() {
        let body = res_with(ERR_INVALID_PARAMS, None, Some("vault/path required".into()));
        return send(tx, ACT_FOLDER_DELETE, &body).await;
    }
    let d = match folder::delete_folder(state, ctx.uid, &req.vault, &req.path, &req.path_hash).await {
        Ok(v) => v,
        Err(e) => {
            let body = err_value(&FnsError::with_details(ERR_FOLDER_DELETE_FAILED, e.details.clone().unwrap_or_default()));
            return send(tx, ACT_FOLDER_DELETE, &body).await;
        }
    };
    let mut ack = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": d.get("lastTime").cloned().unwrap_or(json!(0)),
            "path": d.get("path").cloned().unwrap_or(Value::Null),
            "pathHash": d.get("pathHash").cloned().unwrap_or(Value::Null),
        })),
        None,
    );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send(tx, ACT_FOLDER_DELETE_ACK, &ack).await?;
    let frame = broadcast_frame(ACT_FOLDER_SYNC_DELETE, &req.vault, sync_data(&d), None);
    state.ws.broadcast(ctx.uid, exclude, frame).await;
    Ok(())
}

/// `FolderRename`（Go `ws_folder.go:438-484`）。
async fn folder_rename(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    if state.cfg().readonly {
        let body = res_with(ERR_SERVER_INTERNAL, None, Some("read-only mode: write is disabled".into()));
        return send(tx, ACT_FOLDER_RENAME, &body).await;
    }
    let req: FolderRenameReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send(tx, ACT_FOLDER_RENAME, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() || req.old_path.is_empty() {
        let body = res_with(ERR_INVALID_PARAMS, None, Some("vault/path/oldPath required".into()));
        return send(tx, ACT_FOLDER_RENAME, &body).await;
    }
    let (old, newf) = match folder::rename_folder(
        state,
        ctx.uid,
        &req.vault,
        &req.path,
        &req.path_hash,
        &req.old_path,
        &req.old_path_hash,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            let body = err_value(&FnsError::with_details(ERR_FOLDER_RENAME_FAILED, e.details.clone().unwrap_or_default()));
            return send(tx, ACT_FOLDER_RENAME, &body).await;
        }
    };
    // Go :454-458 FolderRenameAck。
    let mut ack = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": newf.get("lastTime").cloned().unwrap_or(json!(0)),
            "path": newf.get("path").cloned().unwrap_or(Value::Null),
            "pathHash": newf.get("pathHash").cloned().unwrap_or(Value::Null),
        })),
        None,
    );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send(tx, ACT_FOLDER_RENAME_ACK, &ack).await?;

    // Go :460-472 oldFolder 为空 → 广播 FolderSyncModify（新增文件夹）。
    let Some(oldf) = old else {
        let frame = broadcast_frame(ACT_FOLDER_SYNC_MODIFY, &req.vault, sync_data(&newf), None);
        state.ws.broadcast(ctx.uid, exclude, frame).await;
        return Ok(());
    };
    // Go :474-482 FolderSyncRenameMessage（`folder_dto_ws.go:13-21`）。
    let mut d = sync_data(&newf);
    d["oldPath"] = oldf.get("path").cloned().unwrap_or(Value::Null);
    d["oldPathHash"] = oldf.get("pathHash").cloned().unwrap_or(Value::Null);
    let frame = broadcast_frame(ACT_FOLDER_SYNC_RENAME, &req.vault, d, None);
    state.ws.broadcast(ctx.uid, exclude, frame).await;
    Ok(())
}

/// 供 `ws.rs` 判断某 action 是否属于 folder 域。
pub fn is_folder_action(action: &str) -> bool {
    FOLDER_ACTIONS.contains(&action)
}

/// 计算 hash 的便捷封装（保持与 Go `util.EncodeHash32` 一致）。
pub fn path_hash(path: &str) -> String {
    encode_hash32(path)
}
