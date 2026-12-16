//! WS 剩余 action：`NoteCheck`（笔记状态比对）与 `NoteRePush`（笔记重推）。
//!
//! 权威语义来自 Go v3.6.1 上游源码（`sources/server/`）：
//! - 注册：`internal/routers/router_websocket.go:30-31`
//!   （`NoteReceiveRePush`→`NoteRePush`、`NoteReceiveCheck`→`NoteModifyCheck`）；
//! - `NoteCheck` handler：`websocket_router/ws_note.go:484-538`；
//!   判定逻辑：`service/note_service.go:308-318`（`UpdateCheckWithNote`）+
//!   `note_service.go:319-346`（`evalUpdateCheck`）；
//! - `NoteRePush` handler：`websocket_router/ws_note.go:662-700`；
//!   取数：`note_service.go:272-287`（`Get`）→ `dao/note_repository.go:284-302`
//!   （`GetByPathHashIncludeRecycle`，`isRecycle=false` 时 `action != 'delete'`）；
//! - 请求 DTO：`dto/note_dto.go:12-19`（`NoteUpdateCheckRequest`）、`dto/note_dto.go:173-178`
//!   （`NoteGetRequest`）；响应 DTO：`dto/note_dto_ws.go:39-53`、
//!   `note_dto_ws.go:23-34`（`NoteSyncModifyMessage`）、`note_dto_ws.go:55-64`
//!   （`NoteSyncDeleteMessage`）；
//! - 拦截器：`websocket_router/interceptor.go:20-28`（auth→vault→RBAC 顺序）、
//!   `interceptor.go:100`（`NoteReceiveSync/Check/RePush` → `note_r`）、
//!   `interceptor.go:120-135`（拒绝时回 `<Action>Ack` + 315；**读类不回滚**）。
//!
//! ## 与 Go 的已知偏差（详见交付报告）
//! 1. Go `NoteCheck` 的 `Create` 分支会解引用 nil `*dto.NoteDTO`
//!    （`ws_note.go:514-520`，`evalUpdateCheck` 在 `Create` 时返回 `nil` DTO，
//!    见 `note_service.go:329-331/338-341`）→ 生产上是一条 nil-deref panic 路径。
//!    本实现按显然的意图回 `NoteSyncNeedPush{path,pathHash}`，取值用**请求**里的
//!    `path`/`pathHash`（服务端无此笔记，无从取服务端值）。
//! 2. `NoteCheck` 的「无需更新」分支（`evalUpdateCheck` 返回空 mode）在 Go 里走
//!    `c.ToResponse(code.SuccessNoUpdate.WithVault(...))`（`ws_note.go:534-536`），
//!    **不带 action 参数**；`pkg/app/websocket.go:667` 的发送条件是
//!    `IsReturnSussess() || actionType != "" || code > 200 || HaveData || HaveDetails`，
//!    而 `is-return-sussess` 默认 `false`（`internal/config/app.go:21`，生产
//!    配置亦为 `false`）→ **Go 实际上一个字节都不发**。
//!    本实现同样静默（见 [`note_check`] 的 `NoUpdate` 分支）。
//!    （若某天 `is-return-sussess=true`，Go 会发一帧**无 action 前缀**的裸 JSON；
//!    本实现不模拟该配置项。）
//! 3. `NoteCheck` 里 Go 先 `VaultService.GetOrCreate`（`ws_note.go:502`）再
//!    `MustGetID`，即「比对」也会顺手建库。只读影子（`FNS_READONLY=true`）不建库，
//!    缺库回 420——与 `ws.rs::build_sync` 的既有约定一致。

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_permissions, verify_vault_access, AuthContext};
use crate::code::*;
use crate::state::AppState;
use crate::ws::{
    ensure_vault, lookup_vault, note_sync_modify_data, now_millis, now_str, read_content,
    send_frame, NoteRow, WsTx, ACT_NOTE_SYNC_DELETE, ACT_NOTE_SYNC_MODIFY, ACT_NOTE_SYNC_MTIME,
    ACT_NOTE_SYNC_NEED_PUSH, NOTE_SELECT,
};

pub(crate) const ACT_NOTE_CHECK: &str = "NoteCheck";
pub(crate) const ACT_NOTE_RE_PUSH: &str = "NoteRePush";

/// `NoteCheck` 请求体，字段对齐 Go `dto.NoteUpdateCheckRequest`（`dto/note_dto.go:12-19`）。
///
/// `binding` 约束：`vault`/`path`/`pathHash` 必填（非空字符串）、`ctime`/`mtime` 必填
/// （validator 的 `required` 对 int64 **零值同样失败**）、`contentHash` 可空。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteCheckReq {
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
}

/// `NoteRePush` 请求体，字段对齐 Go `dto.NoteGetRequest`（`dto/note_dto.go:173-178`）。
///
/// `binding` 约束：`vault`/`path` 必填；`pathHash`、`isRecycle` 可空。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteGetReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    is_recycle: bool,
}

/// 拦截器取 `vault` 的最小结构（对齐 Go `checkVaultAccess` 的匿名结构）。
#[derive(Debug, Default, Deserialize)]
struct VaultField {
    #[serde(default)]
    vault: String,
}

/// `evalUpdateCheck` 的四种结果，一一对应 Go 的 mode 字符串
/// （`note_service.go:319-346`：`"Create"` / `"UpdateContent"` / `"UpdateMtime"` / `""`）。
enum CheckMode {
    /// 服务端无此笔记，或该 pathHash 对应行已软删除（`action == "delete"`）→ 客户端上传。
    Create,
    /// 正文哈希不同 → 客户端上传（覆盖服务端）。
    UpdateContent,
    /// 正文哈希相同、客户端 mtime 更小 → 只同步服务端 mtime。
    SyncMtime,
    /// 正文哈希相同、客户端 mtime 更大（服务端已把 mtime 改成客户端值）或完全相等 → 不回包。
    NoUpdate,
}

/// `NoteCheck` / `NoteRePush` 的统一入口：先过拦截器（vault 白名单 → RBAC），再分派。
///
/// `client` 为 `ClientInfo` 协商后的客户端类型（RBAC 的 `c:` 维度），
/// `zh_fields` 决定参数校验字段文案语言（Go 只有 `lang=zh` 时字段文案为中文）。
pub(crate) async fn dispatch(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    client: &str,
    zh_fields: bool,
    ctx: &AuthContext,
    action: &str,
    data: &str,
) -> Result<(), ()> {
    // 拦截器顺序对齐 Go `NewMessageInterceptor`（`interceptor.go:20-28`）：vault 先于 RBAC。
    // 解析失败或 vault 为空时放行（Go `checkVaultAccess` 同）。
    let vault = serde_json::from_str::<VaultField>(data)
        .map(|v| v.vault)
        .unwrap_or_default();
    if !vault.is_empty() && !verify_vault_access(&ctx.vaults, &vault) {
        // `interceptor.go:56-64`：315 + `Vault access restricted: <vault>`，回 `<Action>Ack`。
        let body = res_body(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Vault access restricted: {vault}")),
        );
        return send_frame(tx, &format!("{action}Ack"), &body).await;
    }

    // `NoteReceiveCheck` / `NoteReceiveRePush` → `note_r`（`interceptor.go:100`）。
    if !verify_permissions(&ctx.scope, "ws", client, Some("note_r")) {
        // `handlePermissionDenied`（`interceptor.go:120-135`）：`note_r` 不带 `_w` 后缀，
        // 发完 315 立即返回，**不做** rename 回滚 / re-push。
        let res_path = resolve_resource_path(data, action);
        let body = res_body(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Permission denied: {res_path}")),
        );
        return send_frame(tx, &format!("{action}Ack"), &body).await;
    }

    match action {
        ACT_NOTE_CHECK => note_check(tx, state, ctx, zh_fields, data).await,
        ACT_NOTE_RE_PUSH => note_repush(tx, state, ctx, zh_fields, data).await,
        _ => Ok(()),
    }
}

/// `NoteCheck`：客户端上报本地笔记状态，服务端比对后告知「上传 / 只同步 mtime / 无需更新」。
async fn note_check(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    zh_fields: bool,
    data: &str,
) -> Result<(), ()> {
    let req: NoteCheckReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            return send_frame(
                tx,
                ACT_NOTE_CHECK,
                &res_body(ERR_INVALID_PARAMS, None, Some(e.to_string())),
            )
            .await
        }
    };

    // 参数校验（Go `BindAndValidWithAction` + validator `required`）。
    let mut missing: Vec<&str> = Vec::new();
    if req.vault.is_empty() {
        missing.push("Vault");
    }
    if req.path.is_empty() {
        missing.push("Path");
    }
    if req.path_hash.is_empty() {
        missing.push("PathHash");
    }
    if req.ctime == 0 {
        missing.push("Ctime");
    }
    if req.mtime == 0 {
        missing.push("Mtime");
    }
    if !missing.is_empty() {
        // Go `respondErrorWithData`（`handler.go:156-183`）：305 + `data` 为
        // `errs.MapsToString()`（JSON 字符串）、`details` 为逗号拼接文案，
        // 并按请求元数据富化 `vault`/`path`。
        let err = validation_error(&missing, zh_fields);
        let mut body = res_body(err.code, err.data.clone(), err.details.clone());
        body["vault"] = Value::String(req.vault.clone());
        body["path"] = Value::String(req.path.clone());
        return send_frame(tx, ACT_NOTE_CHECK, &body).await;
    }

    // Go `ws_note.go:502`：`VaultService.GetOrCreate`；只读影子不建库（见模块注释 3）。
    let vault_id = match if state.cfg().readonly {
        lookup_vault(state, ctx.uid, &req.vault).await
    } else {
        ensure_vault(state, ctx.uid, &req.vault).await
    } {
        Ok(id) => id,
        Err(e) => return send_error(tx, ACT_NOTE_CHECK, &e, &req.vault, &req.path).await,
    };

    let pool = match state.db.user(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let err = FnsError::with_details(ERR_DB_QUERY, e.to_string());
            return send_error(tx, ACT_NOTE_CHECK, &err, &req.vault, &req.path).await;
        }
    };

    // Go `UpdateCheckWithNote`：`GetAllByPathHash` → `dao/note_repository.go:306-316`
    // （`WHERE vault_id = ? AND path_hash = ?` **不过滤 action**，软删除行也算命中）。
    // 注意 Go 的 `note, _ := ...` **吞掉了查询错误**（`note_service.go:315`），
    // 此处同样只记日志并当作「不存在」处理，避免与 Go 行为分叉。
    let sql = format!("{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? LIMIT 1");
    let row = sqlx::query(&sql)
        .bind(vault_id)
        .bind(&req.path_hash)
        .fetch_optional(&pool)
        .await;
    let note = match row {
        Ok(Some(r)) => Some(NoteRow::from_row(&r)),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(
                target: "fns_rust::ws",
                uid = ctx.uid,
                path_hash = %req.path_hash,
                error = %e,
                "NoteCheck 查询失败，按「不存在」处理（对齐 Go note_service.go:315 吞错）"
            );
            None
        }
    };

    let mode = eval_update_check(state, ctx.uid, note.as_ref(), &req).await;

    match mode {
        CheckMode::Create => {
            // 偏差 1：Go 在 `ws_note.go:514-520` 解引用 nil DTO（panic 路径）。
            // NeedPush 只需要 path/pathHash，服务端没有该行 → 取请求值。
            let body = res_body(
                SUCCESS,
                Some(json!({"path": req.path, "pathHash": req.path_hash})),
                None,
            );
            send_frame(tx, ACT_NOTE_SYNC_NEED_PUSH, &body).await
        }
        CheckMode::UpdateContent => {
            // `ws_note.go:514-521`：用服务端行的 path/pathHash（与请求值等价；
            // 万一取不到行则回落到请求值，不 panic）。
            let (path, path_hash) = note
                .as_ref()
                .map(|n| (n.path.clone(), n.path_hash.clone()))
                .unwrap_or_else(|| (req.path.clone(), req.path_hash.clone()));
            let body = res_body(
                SUCCESS,
                Some(json!({"path": path, "pathHash": path_hash})),
                None,
            );
            send_frame(tx, ACT_NOTE_SYNC_NEED_PUSH, &body).await
        }
        CheckMode::SyncMtime => {
            // `ws_note.go:522-533`：`NoteSyncMtimeMessage`（`dto/note_dto_ws.go:46-53`）。
            let Some(n) = note.as_ref() else {
                return Ok(());
            };
            let body = res_body(
                SUCCESS,
                Some(json!({
                    "path": n.path,
                    "ctime": n.ctime,
                    "mtime": n.mtime,
                    "lastTime": n.updated_timestamp,
                })),
                None,
            );
            send_frame(tx, ACT_NOTE_SYNC_MTIME, &body).await
        }
        // 偏差 2：Go 走 `SuccessNoUpdate`（无 action 前缀）+ 默认配置 `is-return-sussess=false`
        // → 实际不发任何帧。这里保持静默。
        CheckMode::NoUpdate => Ok(()),
    }
}

/// `evalUpdateCheck`（`note_service.go:319-346`）的逐条搬运。
///
/// `mtime <` 分支只判定、`mtime >` 分支会顺手把服务端 mtime 改成客户端值
/// （`note_service.go:333-338` → `note_repository.go:513-526` `UpdateMtime`，
/// 只写 `mtime/updated_timestamp/updated_at`，**不改 action**）。
async fn eval_update_check(
    state: &AppState,
    uid: i64,
    note: Option<&NoteRow>,
    req: &NoteCheckReq,
) -> CheckMode {
    let Some(n) = note else {
        return CheckMode::Create;
    };
    // `note.Action == "delete"` → "Create"（软删除行按「需要重新上传」处理）。
    if n.action == "delete" {
        return CheckMode::Create;
    }
    if n.content_hash != req.content_hash {
        return CheckMode::UpdateContent;
    }
    if req.mtime < n.mtime {
        return CheckMode::SyncMtime;
    }
    if req.mtime > n.mtime {
        // Go 失败只 `zap.Warn`，不阻断（`note_service.go:333-341`）。
        if !state.cfg().readonly {
            match state.db.user(uid).await {
                Ok(pool) => {
                    let res = sqlx::query(
                        "UPDATE note SET mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
                    )
                    .bind(req.mtime)
                    .bind(now_millis())
                    .bind(now_str())
                    .bind(n.id)
                    .execute(&pool)
                    .await;
                    if let Err(e) = res {
                        tracing::warn!(
                            target: "fns_rust::ws",
                            uid,
                            note_id = n.id,
                            mtime = req.mtime,
                            error = %e,
                            "NoteCheck UpdateMtime 失败（不阻断流程，对齐 Go）"
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    target: "fns_rust::ws",
                    uid,
                    error = %e,
                    "NoteCheck UpdateMtime 打开用户库失败（不阻断流程，对齐 Go）"
                ),
            }
        }
    }
    CheckMode::NoUpdate
}

/// `NoteRePush`：客户端请求重新下发某篇笔记（缺失重拉）。
async fn note_repush(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    zh_fields: bool,
    data: &str,
) -> Result<(), ()> {
    let req: NoteGetReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            return send_frame(
                tx,
                ACT_NOTE_RE_PUSH,
                &res_body(ERR_INVALID_PARAMS, None, Some(e.to_string())),
            )
            .await
        }
    };

    let mut missing: Vec<&str> = Vec::new();
    if req.vault.is_empty() {
        missing.push("Vault");
    }
    if req.path.is_empty() {
        missing.push("Path");
    }
    if !missing.is_empty() {
        let err = validation_error(&missing, zh_fields);
        let mut body = res_body(err.code, err.data.clone(), err.details.clone());
        body["vault"] = Value::String(req.vault.clone());
        body["path"] = Value::String(req.path.clone());
        return send_frame(tx, ACT_NOTE_RE_PUSH, &body).await;
    }

    if req.is_recycle {
        // Go `GetByPathHashIncludeRecycle(isRecycle=true)` 只查 `action='delete' AND rename=0`
        // （`note_repository.go:291-292`），随后 `note.Action != "delete"` 为假
        // （`ws_note.go:684`）→ 必定下发 `NoteSyncDelete`。无需查库。
        return send_repush_delete(tx, &req.vault, &req.path, &req.path_hash).await;
    }

    send_repush(tx, state, ctx.uid, &req.vault, &req.path, &req.path_hash).await
}

/// 「重推」的唯一实现：按 `(vault, pathHash)` 取笔记 → 下发 `NoteSyncModify`（带正文）；
/// 取不到则下发 `NoteSyncDelete` 让客户端清掉本地未授权/已删的笔记。
///
/// 对齐 Go `ws_note.go:662-700`；RBAC 拒绝后的回滚（`interceptor.go:212-235`
/// `triggerRePush` → 同一个 `NoteRePush` handler）也复用本函数，避免出现两套实现。
///
/// - `NoteSyncModify` 的 data 由 [`note_sync_modify_data`] 构造（WS 分页下行、
///   写通道广播、REST 广播共用的**唯一构造点**），正文由 [`read_content`] 从
///   `content.txt` 读；
/// - 正文读失败按 Go `fillNoteContent`（`note_repository.go:198-201`）的处理：
///   视为记录取不到 → `NoteSyncDelete`。
pub(crate) async fn send_repush(
    tx: &mut WsTx,
    state: &AppState,
    uid: i64,
    vault: &str,
    path: &str,
    path_hash: &str,
) -> Result<(), ()> {
    let hit = repush_hit(state, uid, vault, path_hash).await;
    match hit {
        Some((n, content)) => {
            let mut body = res_body(
                SUCCESS,
                Some(note_sync_modify_data(
                    &n.path,
                    &n.path_hash,
                    &content,
                    &n.content_hash,
                    n.ctime,
                    n.mtime,
                    n.updated_timestamp,
                )),
                None,
            );
            // Go `.WithVault(params.Vault)`（`ws_note.go:683-695`）。
            body["vault"] = Value::String(vault.to_string());
            send_frame(tx, ACT_NOTE_SYNC_MODIFY, &body).await
        }
        None => send_repush_delete(tx, vault, path, path_hash).await,
    }
}

/// `NoteSyncDelete`（`dto/note_dto_ws.go:55-64`）：**路径取请求值**，五个时间/大小字段
/// 无 `omitempty`，Go 序列化为 0，这里显式补零保持逐字节一致。
async fn send_repush_delete(
    tx: &mut WsTx,
    vault: &str,
    path: &str,
    path_hash: &str,
) -> Result<(), ()> {
    let mut body = res_body(
        SUCCESS,
        Some(json!({
            "path": path,
            "pathHash": path_hash,
            "ctime": 0,
            "mtime": 0,
            "size": 0,
            "lastTime": 0,
        })),
        None,
    );
    body["vault"] = Value::String(vault.to_string());
    send_frame(tx, ACT_NOTE_SYNC_DELETE, &body).await
}

/// 取 `(笔记行, 正文)`：`vault` → `note`（`action != 'delete'` 且 `path_hash` 命中）→ `content.txt`。
///
/// 任何一步失败都返回 `None`（Go 侧 `Get` 出错只 `Logger().Debug` 后继续下发 delete，
/// `ws_note.go:676-681`）。
async fn repush_hit(
    state: &AppState,
    uid: i64,
    vault: &str,
    path_hash: &str,
) -> Option<(NoteRow, String)> {
    if path_hash.is_empty() {
        return None;
    }
    let vault_id = lookup_vault(state, uid, vault).await.ok()?;
    let pool = state.db.user(uid).await.ok()?;
    let sql = format!(
        "{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1"
    );
    let row = sqlx::query(&sql)
        .bind(vault_id)
        .bind(path_hash)
        .fetch_optional(&pool)
        .await
        .ok()??;
    let n = NoteRow::from_row(&row);
    let content = read_content(state, uid, n.id).await.ok()?;
    Some((n, content))
}

/// 统一的错误回包：`res_body` 外壳 + `vault`/`path` 富化（Go `handler.go:109-153`
/// `respondError` 会从请求体里提取 `vault`/`context`/`path` 附加到错误响应）。
async fn send_error(
    tx: &mut WsTx,
    action: &str,
    err: &FnsError,
    vault: &str,
    path: &str,
) -> Result<(), ()> {
    let mut body = res_body(err.code, err.data.clone(), err.details.clone());
    if !vault.is_empty() {
        body["vault"] = Value::String(vault.to_string());
    }
    if !path.is_empty() {
        body["path"] = Value::String(path.to_string());
    }
    send_frame(tx, action, &body).await
}

/// 权限拒绝时的资源路径（Go `interceptor.go` `resolveResourcePath`）：
/// 优先 `path`，其次 `name`，最后回落 action 名。
fn resolve_resource_path(data: &str, action: &str) -> String {
    #[derive(Deserialize)]
    struct Meta {
        #[serde(default)]
        path: String,
        #[serde(default)]
        name: String,
    }
    match serde_json::from_str::<Meta>(data) {
        Ok(m) if !m.path.is_empty() => m.path,
        Ok(m) if !m.name.is_empty() => m.name,
        _ => action.to_string(),
    }
}
