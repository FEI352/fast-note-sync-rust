//! MCP 工具补齐（P0-11）：附件域 8 个 + 文件夹 1 个 + 双链 2 个，共 11 个。
//!
//! ## 权威 Go 源码
//!
//! | 工具 | Go 位置 |
//! |---|---|
//! | `file_list` | `internal/routers/mcp_router/file_tools.go:28-75` |
//! | `file_get_info` | 同上 `:78-114` |
//! | `file_read` | 同上 `:117-160` |
//! | `file_delete` | 同上 `:163-201` |
//! | `file_rename` | 同上 `:204-257` |
//! | `file_restore` | 同上 `:260-298` |
//! | `file_recycle_clear` | 同上 `:301-336` |
//! | `file_write` | 同上 `:340-420` |
//! | `folder_delete` | `folder_tools.go:21-66` |
//! | `note_get_backlinks` | `note_tools.go:557-599` |
//! | `note_get_outlinks` | `note_tools.go:602-644` |
//!
//! ## 复用而非重写
//!
//! 每个工具都直接调既有能力，本模块只保留「参数读取 → 权限校验 → 调服务 → 组织
//! `structuredContent` / 文本 / WS 广播」这一层：
//!
//! - 附件读/写/删/恢复/清空 → [`crate::file_common`] 的
//!   `list_page` / `content_row` / `soft_delete_row` / `restore_row` /
//!   `recycle_clear_rows` / `update_or_create`（与 REST `src/routes/file.rs` **同源**）；
//! - 附件改名 → [`crate::ws_file::rename_file`]（与 REST `POST /api/file/rename` 同源）；
//! - 目录递归删除 → [`crate::folder::delete_tree`]（Go `folderService.DeleteTree`）；
//! - 双链 → [`crate::links::get_backlinks`] / [`crate::links::get_outlinks`]。
//!
//! ## 已知偏差（诚实记录）
//!
//! 1. **错误文案**：Go 的 `code.Code.Error()` 是 `"{Msg}: {details}"`（`pkg/code/code.go:110-116`），
//!    本仓既有 MCP 实现（`src/mcp.rs::err_text`）取的是 `details`（有则用），为保持 15 个既有
//!    工具的文案不变，新工具沿用同一函数。因此带 details 的错误文案会比 Go 少 `"{Msg}: "` 前缀。
//! 2. **`file_get_info` / `file_delete` 的「不存在」**：Go 直接把 `gorm.ErrRecordNotFound`
//!    透出（`file_service.go:185-189`、`:401-404`），文案是 `record not found`；此处逐字复刻。
//! 3. **WS 广播载荷**：Go 广播的是完整 `FileDTO` / `FolderDTO`；本仓 REST/WS 侧既有的
//!    `FileSyncDelete` / `FileSyncUpdate` / `FileSyncRename` / `FolderSyncDelete` 载荷是精简字段集
//!    （见 `src/routes/file.rs`、`src/ws_folder.rs`）。MCP 沿用同一精简集，避免同一次写入在两条
//!    链路上广播出两种形状。
//! 4. **`file_write` 的 base64 解码错误文案**：Go 是 `failed to decode base64 content: %v`，
//!    `%v` 的底层文案来自 Go 的 `encoding/base64`，Rust 无法逐字复刻，只保证前缀一致。
//! 5. **`file_recycle_clear` 空 path 的语义**：Go 的 MCP handler 恒传
//!    `PathHash: util.EncodeHash32(path)`（`file_tools.go:322-326`），空 path 会得到
//!    `"0"` 而非 `""`，于是 `fileRepository.RecycleClear` 走「按 hash 过滤」分支
//!    （`file_repository.go:763-765`），**实际什么都不会清**。这与工具描述里
//!    「or all if path is empty」不符，是 Go 侧的真实行为，此处如实复刻（不擅自"修好"）。
//! 6. **`folder_delete` 返回 DTO 的 `updatedAt`/`createdAt`**：Go 的 `folderRepository.Update`
//!    写的是新建的 model，不回填 domain 对象（`folder_repository.go:110-128`），所以 DTO 里
//!    这两个字段仍是更新前的值；此处逐条复刻。

use std::sync::Arc;

use base64::Engine as _;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::code::{message, ERR_FILE_NOT_FOUND, ERR_NOTE_NOT_FOUND};
use crate::file_common::{self, ListParams, UpdateParams};
use crate::folder;
use crate::hash::{encode_hash32, encode_hash32_bytes, validate_path};
use crate::links;
use crate::mcp::{client_type, ensure_perm, err_text, p_str, resolve_vault, sarg, schema_object, tool_def};
use crate::state::AppState;
use crate::ws::broadcast_to_user;

/// `FNS_READONLY=true` 时拒绝写类工具。
///
/// Go 侧 MCP 工具没有这层判断（只靠 scope），但本仓 REST 写端点统一在入口拒绝
/// （`src/routes/file.rs`、`src/routes/folder.rs`），MCP 必须与之一致，否则
/// 「只读模式」可被 MCP 绕过。
fn ensure_writable(state: &AppState) -> Result<(), String> {
    if state.cfg().readonly {
        return Err("read-only mode: write is disabled".to_string());
    }
    Ok(())
}

/// `X-Default-Vault-Name` 等解析 + `vaults` 白名单校验（与 `src/mcp.rs` 同源）。
async fn vault_of(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<String, String> {
    resolve_vault(state, auth, default_vault, &sarg(args, "vault")).await
}

async fn vault_id_of(state: &Arc<AppState>, uid: i64, vault: &str) -> Result<i64, String> {
    file_common::lookup_vault(state, uid, vault)
        .await
        .map_err(|e| err_text(&e))
}

// ---------------------------------------------------------------------------
// 附件工具（Go `file_tools.go`）
// ---------------------------------------------------------------------------

/// Go `file_list`（`file_tools.go:28-75`）：`fileSvc.List(page=1, pageSize=100)`。
async fn file_list(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_r")?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    // Go：`pkgapp.GetPage(1)` / `pkgapp.GetPageSize(100)`（`file_tools.go:49-52`）。
    let (rows, _total) = file_common::list_page(
        state,
        auth.uid,
        vault_id,
        &ListParams {
            keyword: sarg(args, "keyword"),
            is_recycle: false,
            page: 1,
            page_size: 100,
            sort_by: String::new(),
            sort_order: String::new(),
        },
    )
    .await
    .map_err(|e| err_text(&e))?;

    let mut text = format!("Found {} files:\n", rows.len());
    for f in &rows {
        text.push_str(&format!("- {} (Size: {})\n", f.path, f.size));
    }
    let files: Vec<Value> = rows.iter().map(file_common::mcp_file_dto).collect();
    Ok((
        json!({"vault": vault, "count": rows.len(), "files": files}),
        text,
    ))
}

/// Go `file_get_info`（`file_tools.go:78-114`）：`fileSvc.Get` → 单条元数据。
async fn file_get_info(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_r")?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    let pool = state
        .db
        .file(auth.uid)
        .await
        .map_err(|e| e.to_string())?;
    // Go `fileService.Get`（`file_service.go:175-190`）：`GetByPathHash` 不过滤 action，
    // 未命中直接透出 `gorm.ErrRecordNotFound`（文案 `record not found`）。
    let row = file_common::find_by_path_hash(&pool, vault_id, &encode_hash32(&path))
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "record not found".to_string())?;
    let text = format!(
        "File path: {}\nSize: {} bytes\nMtime: {}",
        row.path, row.size, row.mtime
    );
    Ok((
        json!({"vault": vault, "file": file_common::mcp_file_dto(&row)}),
        text,
    ))
}

/// Go `file_read`（`file_tools.go:117-160`）：`GetContent` → base64 正文。
async fn file_read(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_r")?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    let lookup = file_common::content_row(
        state,
        auth.uid,
        vault_id,
        &path,
        &encode_hash32(&path),
        false,
    )
    .await;
    match lookup {
        Ok(file_common::ContentLookup::Hit(_row, bytes)) => {
            let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let size = bytes.len();
            Ok((
                json!({
                    "vault": vault,
                    "path": path,
                    "contentBase64": b64,
                    "size": size,
                }),
                format!("Base64 Content follows:\n{b64}"),
            ))
        }
        // Go `GetContent` 的兜底出口（`file_service.go:663`）→ `code.ErrorNoteNotFound`。
        Ok(file_common::ContentLookup::Missing) => {
            Err(message(ERR_NOTE_NOT_FOUND).to_string())
        }
        // 回收站可见性不符（`file_service.go:631-641`）→ `code.ErrorFileNotFound`。
        Ok(file_common::ContentLookup::Hidden) => {
            Err(message(ERR_FILE_NOT_FOUND).to_string())
        }
        Err(e) => Err(err_text(&e)),
    }
}

/// Go `file_delete`（`file_tools.go:163-201`）：软删 + 广播 `FileSyncDelete`。
async fn file_delete(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_w")?;
    ensure_writable(state)?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    let row = file_common::soft_delete_row(state, auth.uid, vault_id, &encode_hash32(&path))
        .await
        .map_err(|e| err_text(&e))?
        .ok_or_else(|| "record not found".to_string())?;

    // Go `handler_file.go:216-228` 的 `FileSyncDelete` 帧。
    broadcast_to_user(
        state,
        auth.uid,
        "FileSyncDelete",
        &vault,
        json!({
            "path": row.path,
            "pathHash": row.path_hash,
            "ctime": row.ctime,
            "mtime": row.mtime,
            "size": row.size,
            "lastTime": row.updated_timestamp,
        }),
        None,
    )
    .await;

    let text = format!("Deleted file: {}", row.path);
    Ok((
        json!({
            "vault": vault,
            "operation": "delete",
            "file": file_common::mcp_file_dto(&row),
        }),
        text,
    ))
}

/// Go `file_rename`（`file_tools.go:204-257`）：`fileSvc.Rename` → `(old, new)`。
///
/// Go 的 MCP handler **不做** `ValidatePath`（对比 REST `handler_file.go:427-430`），
/// 这里同样不校验，保持两边行为一致。
async fn file_rename(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_w")?;
    ensure_writable(state)?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    // Go 的 MCP handler 对空 path **不做**前置校验（只有 mcp-go 的 JSON Schema 挡在
    // 协议层）；空串会走到 `EncodeHash32("") == "0"`，由 Rename 自身回 467/455。
    let old_path = sarg(args, "oldPath");
    let new_path = sarg(args, "newPath");
    // Go 传的是「未 trim 的 path 的 hash」（`file_tools.go:230/232`），
    // 而 `fileService.Rename` 只用 hash 查行、用 trim 后的 path 落库（`:809-822`）。
    let outcome = crate::ws_file::rename_file(
        state,
        auth.uid,
        &vault,
        &new_path,
        &encode_hash32(&new_path),
        &old_path,
        &encode_hash32(&old_path),
    )
    .await
    .map_err(|e| err_text(&e))?;

    // Go `file_tools.go:239-249` 的 `FileSyncRename` 帧。
    broadcast_to_user(
        state,
        auth.uid,
        "FileSyncRename",
        &vault,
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
        None,
    )
    .await;

    let text = format!(
        "Renamed file from {} to {}",
        outcome.old_row.path, outcome.new_row.path
    );
    Ok((
        json!({
            "vault": vault,
            "operation": "rename",
            "oldFile": file_common::mcp_file_dto(&outcome.old_row),
            "newFile": file_common::mcp_file_dto(&outcome.new_row),
        }),
        text,
    ))
}

/// Go `file_restore`（`file_tools.go:260-298`）：从回收站恢复 + 广播 `FileSyncUpdate`。
async fn file_restore(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_w")?;
    ensure_writable(state)?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    // Go `file_service.go:474-486`：取不到或不在回收站 → `code.ErrorNoteNotFound`。
    let row = file_common::restore_row(state, auth.uid, vault_id, &encode_hash32(&path))
        .await
        .map_err(|e| err_text(&e))?
        .ok_or_else(|| message(ERR_NOTE_NOT_FOUND).to_string())?;

    broadcast_to_user(
        state,
        auth.uid,
        "FileSyncUpdate",
        &vault,
        json!({
            "path": row.path,
            "pathHash": row.path_hash,
            "contentHash": row.content_hash,
            "size": row.size,
            "ctime": row.ctime,
            "mtime": row.mtime,
            "lastTime": row.updated_timestamp,
        }),
        None,
    )
    .await;

    let text = format!("Restored file: {}", row.path);
    Ok((
        json!({
            "vault": vault,
            "operation": "restore",
            "file": file_common::mcp_file_dto(&row),
        }),
        text,
    ))
}

/// Go `file_recycle_clear`（`file_tools.go:301-336`）：回收站彻底删除。
async fn file_recycle_clear(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_w")?;
    ensure_writable(state)?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    // Go 恒传 `EncodeHash32(path)`（空 path → `"0"`），因此 `RecycleClear` 总走
    // 「按 hash 过滤」分支 —— 空 path 实际清不掉任何东西（见模块文档第 5 条）。
    let filter = encode_hash32(&path);
    file_common::recycle_clear_rows(state, auth.uid, vault_id, Some(&filter))
        .await
        .map_err(|e| err_text(&e))?;

    let mut structured = json!({"vault": vault});
    // `mcpFileRecycleClearOutput.Path` 带 `omitempty`。
    if !path.is_empty() {
        structured["path"] = Value::String(path);
    }
    Ok((structured, "Recycle clear successful".to_string()))
}

/// Go `file_write`（`file_tools.go:340-420`）：base64 正文 → 临时文件 → `UpdateOrCreate`。
///
/// MCP 侧的 `content` 是 **base64 字符串参数**（不是 multipart），所以不需要
/// `POST /api/file` 的 multipart 解析；落盘走的是同一个
/// [`crate::file_common::update_or_create`]。
async fn file_write(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "file_w")?;
    ensure_writable(state)?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let content = sarg(args, "content");
    // Go `file_tools.go:363-365`：`util.ValidatePath` 失败 → `"invalid file path"`
    // （空 path 也走这条出口）。
    if !validate_path(&path) {
        return Err("invalid file path".to_string());
    }
    let data = base64::engine::general_purpose::STANDARD
        .decode(content.as_bytes())
        .map_err(|e| format!("failed to decode base64 content: {e}"))?;

    // Go `file_tools.go:373-385`：落到 `App.TempPath` 下的 uuid 临时文件。
    let temp_dir = state.cfg().temp_dir();
    std::fs::create_dir_all(&temp_dir).map_err(|e| format!("failed to write temp file: {e}"))?;
    let temp_path = temp_dir.join(crate::config::random_uuid());
    std::fs::write(&temp_path, &data)
        .map_err(|e| format!("failed to write temp file: {e}"))?;

    let now = chrono::Utc::now().timestamp_millis();
    let params = UpdateParams {
        vault: vault.clone(),
        path: path.clone(),
        path_hash: encode_hash32(&path),
        content_hash: encode_hash32_bytes(&data),
        save_path: Some(temp_path.clone()),
        size: data.len() as i64,
        ctime: now,
        mtime: now,
    };
    let row = match file_common::update_or_create(state, auth.uid, params, false).await {
        Ok(r) => r,
        Err(e) => {
            let _ = std::fs::remove_file(&temp_path);
            return Err(err_text(&e));
        }
    };

    // Go `file_tools.go:406-414` 的 `FileSyncUpdate` 帧。
    broadcast_to_user(
        state,
        auth.uid,
        "FileSyncUpdate",
        &vault,
        json!({
            "path": row.path,
            "pathHash": row.path_hash,
            "contentHash": row.content_hash,
            "size": row.size,
            "ctime": row.ctime,
            "mtime": row.mtime,
            "lastTime": row.updated_timestamp,
        }),
        None,
    )
    .await;

    let text = format!(
        "Successfully wrote file: {} (Size: {} bytes)",
        row.path, row.size
    );
    Ok((
        json!({"vault": vault, "file": file_common::mcp_file_dto(&row)}),
        text,
    ))
}

// ---------------------------------------------------------------------------
// 文件夹工具（Go `folder_tools.go`）
// ---------------------------------------------------------------------------

/// Go `folder_delete`（`folder_tools.go:21-66`）：`folderSvc.DeleteTree` 递归软删。
async fn folder_delete(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "note_w")?;
    ensure_writable(state)?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    // Go `folder_tools.go:41`：`path = strings.Trim(path, "/")`。
    let path = sarg(args, "path").trim_matches('/').to_string();
    let dto = folder::delete_tree(
        state,
        auth.uid,
        &vault,
        &path,
        &encode_hash32(&path),
        &client_type(auth),
    )
    .await
    .map_err(|e| err_text(&e))?;

    // Go `folder_tools.go:51-59` 的 `FolderSyncDelete` 帧。
    broadcast_to_user(
        state,
        auth.uid,
        "FolderSyncDelete",
        &vault,
        json!({
            "path": dto["path"],
            "pathHash": dto["pathHash"],
            "ctime": dto["ctime"],
            "mtime": dto["mtime"],
            "lastTime": dto["lastTime"],
        }),
        None,
    )
    .await;

    let text = format!(
        "Deleted folder recursively: {}",
        dto["path"].as_str().unwrap_or_default()
    );
    Ok((
        json!({"vault": vault, "operation": "delete", "folder": dto}),
        text,
    ))
}

// ---------------------------------------------------------------------------
// 双链工具（Go `note_tools.go`）
// ---------------------------------------------------------------------------

/// `note_get_backlinks` / `note_get_outlinks` 的公共出口。
///
/// Go 两者都是 `mcp.NewToolResultStructured(mcpNoteLinksOutput{...}, string(b))`，
/// 其中 `b = json.Marshal(links)`，`links` 为 nil 切片时序列化成 `null`。
fn links_result(vault: String, path: String, links: Value) -> (Value, String) {
    let count = links.as_array().map(|a| a.len()).unwrap_or(0);
    let text = serde_json::to_string(&links).unwrap_or_else(|_| "null".to_string());
    (
        json!({"vault": vault, "path": path, "count": count, "links": links}),
        text,
    )
}

/// Go `note_get_backlinks`（`note_tools.go:557-599`）。
async fn note_get_backlinks(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "note_r")?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    let links = links::get_backlinks(state, auth.uid, vault_id, &path)
        .await
        .map_err(|e| err_text(&e))?;
    Ok(links_result(vault, path, links))
}

/// Go `note_get_outlinks`（`note_tools.go:602-644`）。
async fn note_get_outlinks(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    args: &Value,
) -> Result<(Value, String), String> {
    ensure_perm(auth, "note_r")?;
    let vault = vault_of(state, auth, default_vault, args).await?;
    let path = sarg(args, "path");
    let vault_id = vault_id_of(state, auth.uid, &vault).await?;
    let links = links::get_outlinks(state, auth.uid, vault_id, &path, Some(&encode_hash32(&path)))
        .await
        .map_err(|e| err_text(&e))?;
    Ok(links_result(vault, path, links))
}

// ---------------------------------------------------------------------------
// 分发
// ---------------------------------------------------------------------------

/// `tools/call` 的入口。命中本模块的工具返回 `Some(..)`，否则 `None`
/// （由 [`crate::mcp`] 继续匹配既有 15 个工具）。
pub(crate) async fn dispatch(
    state: &Arc<AppState>,
    auth: &AuthUser,
    default_vault: Option<&str>,
    name: &str,
    args: &Value,
) -> Option<Result<(Value, String), String>> {
    Some(match name {
        "file_list" => file_list(state, auth, default_vault, args).await,
        "file_get_info" => file_get_info(state, auth, default_vault, args).await,
        "file_read" => file_read(state, auth, default_vault, args).await,
        "file_delete" => file_delete(state, auth, default_vault, args).await,
        "file_rename" => file_rename(state, auth, default_vault, args).await,
        "file_restore" => file_restore(state, auth, default_vault, args).await,
        "file_recycle_clear" => file_recycle_clear(state, auth, default_vault, args).await,
        "file_write" => file_write(state, auth, default_vault, args).await,
        "folder_delete" => folder_delete(state, auth, default_vault, args).await,
        "note_get_backlinks" => note_get_backlinks(state, auth, default_vault, args).await,
        "note_get_outlinks" => note_get_outlinks(state, auth, default_vault, args).await,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// 工具清单（逐字段对齐 Go `tool_metadata.go` / `tool_outputs.go`）
// ---------------------------------------------------------------------------

/// Go `dto.McpFileDTO`（`internal/dto/mcp_dto.go:43-54`）的 JSON Schema。
/// 全部字段都**没有** `omitempty`，因此全部 required。
fn file_mcp_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "pathHash": {"type": "string"},
            "contentHash": {"type": "string"},
            "rename": {"type": "integer"},
            "size": {"type": "integer"},
            "ctime": {"type": "integer"},
            "mtime": {"type": "integer"},
            "lastTime": {"type": "integer"},
            "updatedAt": {"type": "string"},
            "createdAt": {"type": "string"},
        },
        "required": [
            "path", "pathHash", "contentHash", "rename", "size",
            "ctime", "mtime", "lastTime", "updatedAt", "createdAt"
        ],
    })
}

/// Go `dto.FolderDTO`（`internal/dto/folder_dto.go:99-111`）：`ID/Action/Level/FID`
/// 是 `json:"-"`，只剩 7 个键；均无 `omitempty`。
fn folder_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "pathHash": {"type": "string"},
            "ctime": {"type": "integer"},
            "mtime": {"type": "integer"},
            "lastTime": {"type": "integer"},
            "updatedAt": {"type": "string"},
            "createdAt": {"type": "string"},
        },
        "required": [
            "path", "pathHash", "ctime", "mtime", "lastTime", "updatedAt", "createdAt"
        ],
    })
}

/// Go `dto.NoteLinkItem`（`internal/dto/note_dto.go:271-276`）：
/// `linkText` / `context` 带 `omitempty`。
fn note_link_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "linkText": {"type": "string"},
            "context": {"type": "string"},
            "isEmbed": {"type": "boolean"},
        },
        "required": ["path", "isEmbed"],
    })
}

fn file_mutation_out() -> Value {
    schema_object(
        json!({
            "vault": {"type": "string"},
            "operation": {"type": "string"},
            "file": file_mcp_schema(),
            "oldFile": file_mcp_schema(),
            "newFile": file_mcp_schema(),
        }),
        vec!["vault", "operation"],
    )
}

/// 本模块 11 个工具的定义，顺序与 Go `registerXxxTools` 的注册顺序一致。
pub(crate) fn tool_defs() -> Vec<Value> {
    let vault_ref = p_str("Vault name. Omitting this or providing 'default' will use the client-configured default vault.");
    let file_path = json!({"type": "string", "description": "File path"});

    vec![
        // ---- 附件域（Go `file_tools.go`）----
        tool_def(
            "file_list",
            "List files in a vault",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "keyword": p_str("Search keyword"),
                }),
                vec![],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "count": {"type": "integer"},
                    "files": {"type": "array", "items": file_mcp_schema()},
                }),
                vec!["vault", "count", "files"],
            ),
            true,
            false,
            true,
            vec!["files:read"],
        ),
        tool_def(
            "file_get_info",
            "Get file metadata information",
            schema_object(
                json!({"vault": vault_ref.clone(), "path": file_path.clone()}),
                vec!["path"],
            ),
            schema_object(
                json!({"vault": {"type": "string"}, "file": file_mcp_schema()}),
                vec!["vault", "file"],
            ),
            true,
            false,
            true,
            vec!["files:read"],
        ),
        tool_def(
            "file_read",
            "Read file content and return. Returned as base64 string because it might be binary.",
            schema_object(
                json!({"vault": vault_ref.clone(), "path": file_path.clone()}),
                vec!["path"],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "path": {"type": "string"},
                    "contentBase64": {"type": "string"},
                    "size": {"type": "integer"},
                }),
                vec!["vault", "path", "contentBase64", "size"],
            ),
            true,
            false,
            true,
            vec!["files:read"],
        ),
        tool_def(
            "file_delete",
            "Delete a file",
            schema_object(
                json!({"vault": vault_ref.clone(), "path": file_path.clone()}),
                vec!["path"],
            ),
            file_mutation_out(),
            false,
            true,
            false,
            vec!["files:write"],
        ),
        tool_def(
            "file_rename",
            "Rename a file",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "oldPath": {"type": "string", "description": "Old file path"},
                    "newPath": {"type": "string", "description": "New file path"},
                }),
                vec!["oldPath", "newPath"],
            ),
            file_mutation_out(),
            false,
            true,
            false,
            vec!["files:write"],
        ),
        tool_def(
            "file_restore",
            "Restore a deleted file from recycle bin",
            schema_object(
                json!({"vault": vault_ref.clone(), "path": file_path.clone()}),
                vec!["path"],
            ),
            file_mutation_out(),
            false,
            true,
            false,
            vec!["files:write"],
        ),
        tool_def(
            "file_recycle_clear",
            "Permanently delete a file from recycle bin (or all if path is empty)",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "path": {"type": "string", "description": "File path. If empty, potentially clear all"},
                }),
                vec![],
            ),
            schema_object(
                json!({"vault": {"type": "string"}, "path": {"type": "string"}}),
                vec!["vault"],
            ),
            false,
            true,
            false,
            vec!["files:write"],
        ),
        tool_def(
            "file_write",
            "Create or update a file (attachment) in the vault by uploading its base64 encoded content",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "path": {
                        "type": "string",
                        "description": "Target file path in the vault (e.g. 'images/my_pic.png')"
                    },
                    "content": {
                        "type": "string",
                        "description": "Base64 encoded file content"
                    },
                }),
                vec!["path", "content"],
            ),
            schema_object(
                json!({"vault": {"type": "string"}, "file": file_mcp_schema()}),
                vec!["vault", "file"],
            ),
            false,
            false,
            false,
            vec!["files:write"],
        ),
        // ---- 文件夹域（Go `folder_tools.go`）----
        tool_def(
            "folder_delete",
            "Recursively delete a folder in a vault. Requires the exact vault-relative folder path. The root folder cannot be deleted.",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "path": {
                        "type": "string",
                        "description": "Exact vault-relative folder path to delete recursively."
                    },
                }),
                vec!["path"],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "operation": {"type": "string"},
                    "folder": folder_schema(),
                }),
                vec!["vault", "operation"],
            ),
            false,
            true,
            false,
            vec!["notes:write"],
        ),
        // ---- 双链域（Go `note_tools.go:557/602`）----
        tool_def(
            "note_get_backlinks",
            "Get backlinks to a note",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "path": {"type": "string", "description": "Note path"},
                }),
                vec!["path"],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "path": {"type": "string"},
                    "count": {"type": "integer"},
                    "links": {"type": "array", "items": note_link_schema()},
                }),
                vec!["vault", "path", "count", "links"],
            ),
            true,
            false,
            true,
            vec!["notes:read"],
        ),
        tool_def(
            "note_get_outlinks",
            "Get outlinks from a note",
            schema_object(
                json!({
                    "vault": vault_ref.clone(),
                    "path": {"type": "string", "description": "Note path"},
                }),
                vec!["path"],
            ),
            schema_object(
                json!({
                    "vault": {"type": "string"},
                    "path": {"type": "string"},
                    "count": {"type": "integer"},
                    "links": {"type": "array", "items": note_link_schema()},
                }),
                vec!["vault", "path", "count", "links"],
            ),
            true,
            false,
            true,
            vec!["notes:read"],
        ),
    ]
}
