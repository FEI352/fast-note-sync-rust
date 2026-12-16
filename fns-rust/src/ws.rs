//! WebSocket `/api/user/sync`：首帧鉴权、`Action|JSON` 分帧、心跳、NoteSync 下行、
//! 笔记写通道（NoteModify/NoteDelete/NoteRename）。
//!
//! 对齐 Go `pkg/app/websocket.go` 与 `internal/routers/websocket_router/ws_note.go`：
//! - 升级：GET `/api/user/sync`，查询参数 `client/clientName/clientVersion/protocol/pv/pb/lang`；
//! - 首帧：`Authorization|<JWT>`（data 为裸 JWT 字符串，不是 JSON），成功后回
//!   `Authorization|{code:1,...,data:{version,gitTag,buildTime,changelog}}`；
//!   失败回同 action 的错误体，等待 `ws_auth_fail_delay_ms` 后以 1000 `AuthorizationFaild` 关闭；
//! - 分帧：文本帧首个 `|` 前为 action，其后为 JSON 载荷；
//! - 心跳：每 `ws_ping_interval_secs` 发 Ping（Go `WSPingInterval=25`）；
//! - NoteSync：按内容哈希/mtime 比对，下发 `NoteSyncModify/Delete/Mtime/NeedPush`，
//!   先发 `NoteSyncEnd`，再由客户端 `NoteSyncPageAck` 拉页（stop-and-wait）。
//!
//! 写通道（对齐 Go `ws_note.go` 的 `NoteModify` / `NoteDelete` / `NoteRename`）：
//! - 每条写消息先过拦截器链：鉴权 → vault 白名单 → `note_w` RBAC（403/315）；
//!   RBAC 拒绝按 Go `handlePermissionDenied` 回滚：Rename 发反向 `NoteSyncRename`，
//!   Modify/Delete 走内联 re-push（`NoteSyncModify` 或 `NoteSyncDelete`）。
//! - `NoteModify`：`UpdateCheck` 语义（同哈希只同步 mtime / 相同则无更新）→
//!   `manualMerge` 未解决冲突硬拦截 530 → **三方合并**（`DiffMergePaths` 命中时）→
//!   写库 + 正文落盘 + `version++` + 延迟历史 →
//!   `NoteModifyAck`，并向**其他**连接广播 `NoteSyncModify`。
//! - `NoteDelete`：软删除（`action='delete'`、`rename=0`，保留正文文件）→
//!   `NoteDeleteAck` + 广播 `NoteSyncDelete`。
//! - `NoteRename`：旧路径软删除（`rename=1`）、新路径 create/复用（复制正文/哈希/版本）→
//!   **历史归属与快照迁移** → `NoteRenameAck` + 广播 `NoteSyncRename`。
//! - `readonly` 模式下三条写路径一律拒绝（与 REST `POST /api/note` 一致）。
//!
//! `NoteCheck` / `NoteRePush` 见 [`crate::ws_extra`]（读/比对类，`note_r`）。
//!
//! pv>=2 protobuf 已实现（[`crate::ws_pb`]）：协商成功（`protocol=protobuf && pb=1`）后
//! Authorization 响应仍恒为 JSON 文本，随后 ClientInfo 起上行收 `pb` 二进制帧、下行回
//! pb 二进制帧；未协商的连接 pb 帧按 Go 语义丢弃。`00` 附件分片通道与 pb 互不干扰。
//! 下行仍固定 stop-and-wait 单页发送（本实现不做 pv2 窗口流水线，见 PageAck 水位逻辑），
//! 跨连接广播经文本通道预拼帧发送（插件对文本/二进制混排均可解析）。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::sync::mpsc::UnboundedSender;

use crate::auth::{authenticate, AuthContext, TokenParams};
use crate::code::*;
use crate::hash::encode_hash32;
use crate::merge;
use crate::state::{broadcast_channel, AppState, WsConnMeta};
use crate::trace::resolve_ws as resolve_trace;

/// 写通道读取 note 行时统一的列集合（与 [`NoteRow::from_row`] 对应）。
pub(crate) const NOTE_SELECT: &str = "SELECT id, action, fid, path, path_hash, content_hash, version, size, \
                           ctime, mtime, updated_timestamp FROM note";

const ACT_AUTHORIZATION: &str = "Authorization";
const ACT_CLIENT_INFO: &str = "ClientInfo";
const ACT_NOTE_SYNC: &str = "NoteSync";
const ACT_NOTE_SYNC_BATCH_ACK: &str = "NoteSyncBatchAck";
const ACT_NOTE_SYNC_END: &str = "NoteSyncEnd";
const ACT_NOTE_SYNC_PAGE: &str = "NoteSyncPage";
const ACT_NOTE_SYNC_PAGE_ACK: &str = "NoteSyncPageAck";
pub const ACT_NOTE_SYNC_MODIFY: &str = "NoteSyncModify";
pub const ACT_NOTE_SYNC_DELETE: &str = "NoteSyncDelete";
pub const ACT_NOTE_SYNC_RENAME: &str = "NoteSyncRename";
pub(crate) const ACT_NOTE_SYNC_MTIME: &str = "NoteSyncMtime";
pub(crate) const ACT_NOTE_SYNC_NEED_PUSH: &str = "NoteSyncNeedPush";
const ACT_NOTE_MODIFY: &str = "NoteModify";
const ACT_NOTE_DELETE: &str = "NoteDelete";
const ACT_NOTE_RENAME: &str = "NoteRename";
const ACT_NOTE_MODIFY_ACK: &str = "NoteModifyAck";
const ACT_NOTE_DELETE_ACK: &str = "NoteDeleteAck";
const ACT_NOTE_RENAME_ACK: &str = "NoteRenameAck";
/// Go `internal/routers/websocket_router/action.go:241` `ShareSyncRefresh`
/// （"notify clients to refresh share state" / 通知客户端刷新分享状态）。
///
/// 纯下行 action：Go 只在两个 REST 写端点成功后 `BroadcastToUser` 扇出
/// （`api_router/handler_share.go:75` 创建、`api_router/handler_share.go:287` 取消），
/// 与 `NoteSync*` 一样由服务端发出，客户端不会上行同名 action。
/// 载荷对齐 Go `BroadcastToUser(uid, code.Success.WithVault(vault), action)`：
/// `{"code":1,"status":true,"message":"Success","vault":"<vault>"}`（无 `data`/`context`）。
pub const ACT_SHARE_SYNC_REFRESH: &str = "ShareSyncRefresh";

/// 其余写类 action：仍未实现的继续明确拒绝。
///
/// `FileSync` / `FileDelete` / `FileRename` / `FileUploadCheck` / `FileChunkDownload` /
/// `FileRePush` / `FileSyncPageAck` 已由 [`crate::ws_file`] 接管（P0-4），不在此列表。
/// `FileModify` 在 Go 侧**并不存在**（附件写入只有 `FileUploadCheck` + `00` 分片），
/// 保留在此仅为不改变既有「未实现动作明确拒绝」的行为。
const WRITE_ACTIONS: &[&str] = &[
    "FileModify",
];

#[derive(Clone)]
pub(crate) struct ClientMeta {
    pub(crate) client: String,
    pub(crate) client_name: String,
    pub(crate) client_version: String,
    pub(crate) protocol: String,
    pub(crate) proto_version: i64,
    pub(crate) pb_enabled: bool,
    pub(crate) use_protobuf: bool,
    pub(crate) lang: String,
    pub(crate) strategy: String,
    pub(crate) user_agent: String,
    pub(crate) ip: String,
    pub(crate) trace_id: String,
    /// 连接建立时刻，格式对齐 Go `timex.Time` JSON（`2006-01-02 15:04:05`）。
    pub(crate) start_time: String,
}

pub(crate) struct Queued {
    pub(crate) action: &'static str,
    pub(crate) data: Value,
    /// `NoteSyncModify` 需要正文：正文在**翻页发送时**才从磁盘读取，
    /// 避免一次 NoteSync 把整库 9k+ 篇正文全部读进内存（Go 同样在 `sendSyncPage`
    /// 按需回填，见 `ws_note.go` 的 `NoteID` 字段）。
    pub(crate) note_id: Option<i64>,
}

pub(crate) struct SyncEntry {
    pub(crate) uid: i64,
    pub(crate) context: String,
    pub(crate) vault: String,
    pub(crate) queue: Vec<Queued>,
    pub(crate) page_size: usize,
    pub(crate) sent: usize,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteSyncReq {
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
    notes: Vec<SyncNote>,
    #[serde(default)]
    del_notes: Vec<SyncDelNote>,
    #[serde(default)]
    missing_notes: Vec<SyncDelNote>,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SyncNote {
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
#[allow(dead_code)] // `path` 仅随客户端上报，下行判定只用 path_hash。
struct SyncDelNote {
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientInfoMsg {
    #[serde(default, alias = "clientName")]
    name: String,
    #[serde(default, alias = "clientVersion")]
    version: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    offline_sync_strategy: String,
    #[serde(default)]
    protobuf: bool,
    // Go `ClientInfoMessage` (`pkg/app/websocket.go:1278+`): 平台标记。
    #[serde(default)]
    is_desktop: bool,
    #[serde(default)]
    is_mobile: bool,
    #[serde(default)]
    is_phone: bool,
    #[serde(default)]
    is_tablet: bool,
    #[serde(default)]
    is_mac_os: bool,
    #[serde(default)]
    is_win: bool,
    #[serde(default)]
    is_linux: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PageAck {
    #[serde(default)]
    context: String,
    #[serde(default)]
    page_index: i64,
}

/// `NoteModify` 请求体，字段对齐 Go `dto.NoteModifyOrCreateRequest`。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteModifyReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    base_hash: String,
    #[serde(default)]
    base_hash_missing: bool,
    #[serde(default)]
    content: String,
    #[serde(default)]
    content_hash: String,
    #[serde(default)]
    ctime: i64,
    #[serde(default)]
    mtime: i64,
    #[serde(default)]
    create_only: bool,
    #[serde(default)]
    context: String,
    #[serde(default)]
    is_conflict_resolved: bool,
}

/// `NoteDelete` 请求体，字段对齐 Go `dto.NoteDeleteRequest`。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteDeleteReq {
    #[serde(default)]
    vault: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    path_hash: String,
    #[serde(default)]
    context: String,
}

/// `NoteRename` 请求体，字段对齐 Go `dto.NoteRenameRequest`。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NoteRenameReq {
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

/// 拦截器提取 `path` / `name` 用的最小结构（对齐 Go `resolveResourcePath`）。
#[derive(Debug, Default, Deserialize)]
struct ResourcePath {
    #[serde(default)]
    path: String,
    #[serde(default)]
    name: String,
}

/// 拦截器提取 `vault` 用的最小结构（对齐 Go `checkVaultAccess`）。
#[derive(Debug, Default, Deserialize)]
struct VaultField {
    #[serde(default)]
    vault: String,
}

/// 数据库中的笔记行（WS 写入路径只取需要的列）。
#[derive(Debug, Clone)]
pub(crate) struct NoteRow {
    pub(crate) id: i64,
    pub(crate) action: String,
    pub(crate) fid: i64,
    pub(crate) path: String,
    pub(crate) path_hash: String,
    pub(crate) content_hash: String,
    pub(crate) version: i64,
    pub(crate) size: i64,
    pub(crate) ctime: i64,
    pub(crate) mtime: i64,
    pub(crate) updated_timestamp: i64,
}

impl NoteRow {
    pub(crate) fn from_row(row: &sqlx::sqlite::SqliteRow) -> Self {
        Self {
            id: row.get("id"),
            action: row.get("action"),
            fid: row.get("fid"),
            path: row.get("path"),
            path_hash: row.get("path_hash"),
            content_hash: row.try_get("content_hash").unwrap_or_default(),
            version: row.get("version"),
            size: row.get("size"),
            ctime: row.get("ctime"),
            mtime: row.get("mtime"),
            updated_timestamp: row.get("updated_timestamp"),
        }
    }
}

pub(crate) fn now_millis() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub(crate) fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

#[derive(Deserialize)]
struct ServerNote {
    id: i64,
    action: String,
    path: String,
    path_hash: String,
    content_hash: String,
    ctime: i64,
    mtime: i64,
    size: i64,
    updated_timestamp: i64,
}

pub async fn sync_handler(
    State(state): State<Arc<AppState>>,
    ws: WebSocketUpgrade,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let meta = ClientMeta {
        client: q.get("client").cloned().unwrap_or_default(),
        client_name: q.get("clientName").cloned().unwrap_or_default(),
        client_version: q.get("clientVersion").cloned().unwrap_or_default(),
        protocol: q.get("protocol").cloned().unwrap_or_default(),
        proto_version: q
            .get("pv")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        pb_enabled: q.get("pb").map(|v| v == "1").unwrap_or(false),
        use_protobuf: false,
        lang: q
            .get("lang")
            .cloned()
            .or_else(|| {
                headers
                    .get("lang")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default()
            .to_lowercase()
            .replace('-', "_"),
        strategy: String::new(),
        user_agent: headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string(),
        ip: headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next().map(|s| s.trim().to_string()))
            .unwrap_or_default(),
        trace_id: resolve_trace(&headers),
        // Go timex.Time MarshalJSON: "2006-01-02 15:04:05" (local time, no tz suffix).
        start_time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };
    tracing::info!(
        client = %meta.client,
        client_name = %meta.client_name,
        protocol = %meta.protocol,
        proto_version = meta.proto_version,
        lang = %meta.lang,
        trace_id = %meta.trace_id,
        "ws upgrade 建立连接"
    );
    ws.on_upgrade(move |socket| {
        // 升级后是新 task，中间件的语言作用域已失效，这里按握手请求的语言重新作用域化。
        let lang = crate::i18n::resolve_code_lang(&meta.lang);
        crate::i18n::code_lang_scope(lang, handle_socket(socket, state, meta))
    })
}

pub(crate) fn res_with(code: i32, data: Option<Value>, details: Option<String>) -> Value {
    res_body(code, data, details)
}

pub(crate) fn err_value(err: &FnsError) -> Value {
    res_body(err.code, err.data.clone(), err.details.clone())
}

/// 构造 `NoteSyncModify` 的 data 负载（**唯一构造点**）。
///
/// WS 下行翻页、WS 写通道广播、REST 写端点广播、内联 re-push 共用本函数，
/// 保证四处发出的消息形状逐字节一致（不写两套）。
pub fn note_sync_modify_data(
    path: &str,
    path_hash: &str,
    content: &str,
    content_hash: &str,
    ctime: i64,
    mtime: i64,
    last_time: i64,
) -> Value {
    json!({
        "path": path,
        "pathHash": path_hash,
        "content": content,
        "contentHash": content_hash,
        "ctime": ctime,
        "mtime": mtime,
        "lastTime": last_time,
    })
}

/// 构造一条 WS 下行帧：`{Action}|{Res}`。
///
/// `Res` 外壳由 [`res_body`] 生成（与 WS 下行完全同一函数），`vault` 作为顶层字段注入。
pub fn sync_frame(action: &str, vault: &str, data: Value) -> String {
    let mut body = res_body(SUCCESS, Some(data), None);
    body["vault"] = Value::String(vault.to_string());
    format!("{action}|{body}")
}

/// 向某用户的全部 WS 连接广播一帧（REST 写端点用）。
///
/// 对齐 Go REST handler 的 `h.WSS.BroadcastToUser(uid, ..., action)`（`pkg/app/websocket.go:1860`）：
/// REST 调用方不是 WS 连接，因此 `exclude=None`（扇出到该 uid 的所有连接，
/// 无「自身连接」可排除）。WS 写通道自身调用时传 `Some(conn_id)` 实现 `isExcludeSelf`。
pub async fn broadcast_to_user(
    state: &std::sync::Arc<crate::state::AppState>,
    uid: i64,
    action: &str,
    vault: &str,
    data: Value,
    exclude: Option<u64>,
) {
    let frame = sync_frame(action, vault, data);
    state.ws.broadcast(uid, exclude, frame).await;
}

/// 连接级发送端：持有 socket 写半 + 本连接的 protobuf 协商结果。
///
/// 所有业务回帧统一经 [`send_frame`]，由 `use_protobuf` 决定文本帧
/// （`Action|JSON`）还是二进制 pb 帧（见 [`crate::ws_pb`]）。
/// `00` 附件分片与裸帧（无 action）不经此路径、恒直发文本/二进制原帧，
/// 与 Go 编码器仅在 `UseProtobuf() && actionType != ""` 时介入一致。
/// `use_protobuf` 与 [`ClientMeta::use_protobuf`] 同步赋值（Authorization
/// 提前升级 / ClientInfo 两处），初始恒 false。
pub struct WsTx {
    sink: SplitSink<WebSocket, Message>,
    pub(crate) use_protobuf: bool,
}

impl WsTx {
    /// 直发原始帧（Ping/Pong/Close/`00` 分片/裸 JSON），不走 pb 编码。
    pub(crate) async fn send_msg(&mut self, msg: Message) -> Result<(), ()> {
        self.sink.send(msg).await.map_err(|_| ())
    }
}

pub(crate) async fn send_frame(
    tx: &mut WsTx,
    action: &str,
    body: &Value,
) -> Result<(), ()> {
    if tx.use_protobuf {
        match crate::ws_pb::encode_response_frame(action, body) {
            Ok(bytes) => return tx.send_msg(Message::Binary(bytes.into())).await,
            Err(e) => {
                // 对齐 Go ToResponse 的编码失败回落：记日志后改发 JSON 文本帧。
                tracing::warn!(action, error = %e, "WS protobuf 编码失败，回落 JSON 文本帧");
            }
        }
    }
    let text = format!("{action}|{body}");
    tx.send_msg(Message::Text(text.into())).await
}

async fn send_close(tx: &mut WsTx, reason: &str) {
    let _ = tx
        .send_msg(Message::Close(Some(CloseFrame {
            code: 1000,
            reason: reason.to_string().into(),
        })))
        .await;
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>, mut meta: ClientMeta) {
    let (sink, mut rx) = socket.split();
    let mut tx = WsTx {
        sink,
        use_protobuf: false,
    };
    let mut auth: Option<AuthContext> = None;
    let mut entries: HashMap<String, SyncEntry> = HashMap::new();
    let mut batches: HashMap<String, (Vec<SyncNote>, Vec<SyncDelNote>)> = HashMap::new();
    let mut setting_batches: HashMap<String, crate::ws_setting::SettingBatch> = HashMap::new();
    // folder 域新增（P0-6）：每连接的 FolderSync 分页/分批状态。
    let mut folder_state = crate::ws_folder::FolderState::default();
    // 连接级「待三方合并路径」（对齐 Go `WebsocketClient.DiffMergePaths`）：
    // NoteSync 判定「客户端与服务端都有改动」时登记，随后该路径的 NoteModify 走合并。
    let mut diff_merge_paths: HashSet<String> = HashSet::new();
    // 同 uid 扇出总线：鉴权成功后登记，本连接的广播接收端参与 select。
    let (bc_tx, mut bc_rx) = broadcast_channel();
    // 管理端踢人信号（DELETE /api/admin/ws_client/:traceId）。保留本地 _kick_tx
    // 使 receiver 不会因 registry 未注册/已注销而收到 None 误触发关闭。
    let (kick_tx, mut kick_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    let _kick_tx_keepalive = kick_tx.clone();
    let mut conn_id: Option<u64> = None;
    let mut conn_uid: Option<i64> = None;

    let ping_every = Duration::from_secs(state.cfg().ws_ping_interval_secs.max(1));
    let mut ping = tokio::time::interval(ping_every);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;

    loop {
        tokio::select! {
            _ = ping.tick() => {
                if tx.send_msg(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = kick_rx.recv() => {
                // 对齐 Go KickClient: client.conn.WriteClose(1000, "kicked by admin")
                send_close(&mut tx, "kicked by admin").await;
                break;
            }
            broadcast = bc_rx.recv() => {
                match broadcast {
                    Some(frame) => {
                        // 跨连接广播走无界文本通道（sync_frame 预拼帧），pb 连接亦收文本帧：
                        // 插件 onmessage 对文本/二进制帧无条件分别走 JSON/pb 解析，混排可达。
                        if tx.send_msg(Message::Text(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    // 发送端（本连接自己持有的 bc_tx）仍存活，正常不会 None；
                    // 若出现说明总线已被拆除，继续读客户端帧即可。
                    None => {}
                }
            }
            incoming = rx.next() => {
                let Some(Ok(message)) = incoming else { break };
                // 每帧记一行（仅 action/前缀与长度，绝不记令牌原文）：
                // 真实插件首帧若是 ClientInfo/Binary 而非 Authorization，
                // 无此日志会误判为“已连接未鉴权”。
                match &message {
                    Message::Text(t) => {
                        let act = t.split('|').next().unwrap_or("");
                        tracing::debug!(trace_id = %meta.trace_id, action = %act, len = t.len(), authenticated = auth.is_some(), "WS 收到文本帧");
                    }
                    Message::Binary(b) => {
                        let pre = if b.len() >= 2 { String::from_utf8_lossy(&b[..2]).to_string() } else { String::new() };
                        tracing::debug!(trace_id = %meta.trace_id, prefix = %pre, len = b.len(), authenticated = auth.is_some(), "WS 收到二进制帧");
                    }
                    _ => {}
                }
                match message {
                    Message::Text(text) => {
                        if text.as_str() == "close" {
                            send_close(&mut tx, "ClientClose").await;
                            break;
                        }
                        if handle_text(
                            &mut tx, &state, &mut meta, &mut auth, &mut entries, &mut batches,
                            &mut setting_batches, &bc_tx, &kick_tx, &mut conn_id, &mut conn_uid,
                            &mut diff_merge_paths, &mut folder_state, text.as_str(),
                        ).await.is_err() {
                            break;
                        }
                    }
                    Message::Binary(bytes) => {
                        // 二进制帧 = 2 字节前缀 + 载荷（Go `pkg/app/websocket.go:1714-1721`）。
                        let prefix = if bytes.len() >= 2 {
                            String::from_utf8_lossy(&bytes[..2]).to_string()
                        } else {
                            String::new()
                        };
                        if prefix == crate::ws_file::BINARY_FILE_PREFIX {
                            // 附件分片上传（Go `FileUploadChunkBinary`，ws_file.go:217）。
                            match auth.as_ref().cloned() {
                                Some(ctx) => {
                                    let exclude = conn_id;
                                    if crate::ws_file::handle_upload_chunk(
                                        &mut tx,
                                        &state,
                                        &meta.client,
                                        &ctx,
                                        exclude,
                                        &bytes[2..],
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                None => {
                                    let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                                    let _ = tx.send_msg(Message::Text(body.to_string().into())).await;
                                }
                            }
                        } else if prefix == "pb" {
                            // protobuf 信封：对齐 Go `OnMessage` 的 pb 分支——仅协商
                            // 成功（UseProtobuf）的连接才解码，未协商直接丢弃；解码后
                            // 转为与文本路径相同的 (action, JSON) 再复用同一分发。
                            if !tx.use_protobuf {
                                tracing::warn!(prefix = %prefix, len = bytes.len(), trace_id = %meta.trace_id, authenticated = auth.is_some(), "WS 收到 pb 帧但连接未协商 protobuf，按 Go 语义丢弃");
                            } else {
                                match crate::ws_pb::decode_request_frame(&bytes[2..]) {
                                    Ok((action, payload)) => {
                                        if handle_action(
                                            &mut tx, &state, &mut meta, &mut auth, &mut entries, &mut batches,
                                            &mut setting_batches, &bc_tx, &kick_tx, &mut conn_id, &mut conn_uid,
                                            &mut diff_merge_paths, &mut folder_state, &action, &payload,
                                        ).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!(error = %e, len = bytes.len(), trace_id = %meta.trace_id, "WS pb 帧解码失败，已回复 Error");
                                        let body = res_with(
                                            ERR_SERVER_INTERNAL,
                                            None,
                                            Some(format!("protobuf decode failed: {e}")),
                                        );
                                        let _ = send_frame(&mut tx, "Error", &body).await;
                                    }
                                }
                            }
                        } else {
                            tracing::warn!(prefix = %prefix, len = bytes.len(), trace_id = %meta.trace_id, authenticated = auth.is_some(), "WS 未知二进制帧前缀，已回复 Error");
                            let body = res_with(
                                ERR_SERVER_INTERNAL,
                                None,
                                Some(format!("binary channel '{prefix}' not implemented")),
                            );
                            let _ = send_frame(&mut tx, "Error", &body).await;
                        }
                    }
                    Message::Ping(payload) => {
                        if tx.send_msg(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    Message::Pong(_) => {}
                }
            }
        }
    }

    if let (Some(uid), Some(id)) = (conn_uid, conn_id) {
        state.ws.unregister(uid, id).await;
    }
}

/// 文本帧入口：切 `Action|Payload` 后汇入 [`handle_action`]。
/// pb 二进制帧在 `handle_socket` 解码为 (action, JSON) 后走同一分发，业务逻辑只有一份。
#[allow(clippy::too_many_arguments)]
async fn handle_text(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &mut ClientMeta,
    auth: &mut Option<AuthContext>,
    entries: &mut HashMap<String, SyncEntry>,
    batches: &mut HashMap<String, (Vec<SyncNote>, Vec<SyncDelNote>)>,
    setting_batches: &mut HashMap<String, crate::ws_setting::SettingBatch>,
    bc_tx: &UnboundedSender<String>,
    kick_tx: &UnboundedSender<()>,
    conn_id: &mut Option<u64>,
    conn_uid: &mut Option<i64>,
    diff_merge_paths: &mut HashSet<String>,
    folder_state: &mut crate::ws_folder::FolderState,
    text: &str,
) -> Result<(), ()> {
    let Some((action, data)) = text.split_once('|') else {
        // Go 对无分隔符的消息只记日志、不回应；此处同样丢弃。
        return Ok(());
    };
    handle_action(
        tx, state, meta, auth, entries, batches, setting_batches, bc_tx, kick_tx,
        conn_id, conn_uid, diff_merge_paths, folder_state, action, data,
    )
    .await
}

/// 统一分发：`data` 为载荷字符串（文本路径是 `|` 后的原文，pb 路径是 typed
/// 解码后的 JSON；Authorization 的 data 在两条路径上都是裸 JWT 字符串）。
#[allow(clippy::too_many_arguments)]
async fn handle_action(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &mut ClientMeta,
    auth: &mut Option<AuthContext>,
    entries: &mut HashMap<String, SyncEntry>,
    batches: &mut HashMap<String, (Vec<SyncNote>, Vec<SyncDelNote>)>,
    setting_batches: &mut HashMap<String, crate::ws_setting::SettingBatch>,
    bc_tx: &UnboundedSender<String>,
    kick_tx: &UnboundedSender<()>,
    conn_id: &mut Option<u64>,
    conn_uid: &mut Option<i64>,
    diff_merge_paths: &mut HashSet<String>,
    folder_state: &mut crate::ws_folder::FolderState,
    action: &str,
    data: &str,
) -> Result<(), ()> {

    match action {
        ACT_AUTHORIZATION => {
            let token = data.trim();
            let params = TokenParams {
                client: meta.client.clone(),
                user_agent: meta.user_agent.clone(),
                ip: meta.ip.clone(),
                protocol: "ws".to_string(),
                function: None,
                res_path: String::new(),
            };
            match authenticate(state, token, &params).await {
                Ok(ctx) => {
                    // 登记/迁移本连接的广播接收端（同 uid 重新鉴权保持原登记）。
                    let new_uid = ctx.uid;
                    if let (Some(old_uid), Some(id)) = (*conn_uid, *conn_id) {
                        if old_uid != new_uid {
                            state.ws.unregister(old_uid, id).await;
                            *conn_id = None;
                            *conn_uid = None;
                        }
                    }
                    if conn_id.is_none() {
                        let id = state.ws.next_conn_id();
                        // nickname 从主库 user.username 读取；查不到则空串（不伪造）。
                        let nickname = sqlx::query_scalar::<_, String>(
                            "SELECT username FROM user WHERE uid = ? LIMIT 1",
                        )
                        .bind(new_uid)
                        .fetch_optional(&state.db.main)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                        let conn_meta = WsConnMeta {
                            uid: new_uid,
                            conn_id: id,
                            nickname,
                            client_name: meta.client_name.clone(),
                            client_type: meta.client.clone(),
                            client_version: meta.client_version.clone(),
                            platform_info: std::collections::BTreeMap::new(),
                            remote_addr: meta.ip.clone(),
                            start_time: meta.start_time.clone(),
                            trace_id: meta.trace_id.clone(),
                            token_id: ctx.token_id,
                        };
                        state
                            .ws
                            .register(conn_meta, bc_tx.clone(), kick_tx.clone())
                            .await;
                        *conn_id = Some(id);
                        *conn_uid = Some(new_uid);
                    }
                    *auth = Some(ctx);
                    tracing::info!(uid = new_uid, token_id = auth.as_ref().map(|c| c.token_id).unwrap_or(0), trace_id = %meta.trace_id, client = %meta.client, "WS Authorization 成功，已注册");
                    let mut body_data = json!({
                        "version": state.cfg().version,
                        "gitTag": "",
                        "buildTime": "",
                        "changelog": "",
                    });
                    // Go `websocket.go:1252` 语义：`protocol=protobuf && pb=1` 才 ack。
                    // pb 编解码已在 `crate::ws_pb` 实现（27 上行 typed 解码 + 38 下行
                    // typed 编码，golden 向量独立于参考 protobuf 实现验证），协商恢复。
                    let protobuf_ack = meta.protocol == "protobuf" && meta.pb_enabled;
                    if meta.proto_version >= 2 {
                        let (sync_up, sync_down) = state.cfg().sync_chunk_nums();
                        let (window_up, window_down) = state.cfg().pipeline_windows();
                        body_data["syncUpChunkNum"] = json!(sync_up);
                        body_data["syncDownChunkNum"] = json!(sync_down);
                        body_data["pipelineWindowUp"] = json!(window_up);
                        body_data["pipelineWindowDown"] = json!(window_down);
                        body_data["protobufAck"] = json!(protobuf_ack);
                    }
                    let body = res_with(SUCCESS, Some(body_data), None);

                    let send_result = send_frame(tx, ACT_AUTHORIZATION, &body).await;
                    // Go `websocket.go:1264-1270`：auth 响应恒为 JSON 文本，响应发出后才
                    // 按协商结果切换本连接的编码模式（pv>=2 才提前升级）。发送端标志
                    // 与 meta 同步：auth 响应本身必须在切换前发出（此处 send_frame 已走文本）。
                    if meta.proto_version >= 2 {
                        meta.use_protobuf = protobuf_ack;
                        tx.use_protobuf = protobuf_ack;
                    }
                    send_result
                }
                Err(err) => {
                    tracing::warn!(code = err.code, details = ?err.details, trace_id = %meta.trace_id, client = %meta.client, proto_version = meta.proto_version, pb = meta.pb_enabled, "WS Authorization 失败");
                    let body = err_value(&err);
                    let _ = send_frame(tx, ACT_AUTHORIZATION, &body).await;
                    tokio::time::sleep(Duration::from_millis(state.cfg().ws_auth_fail_delay_ms)).await;
                    send_close(tx, "AuthorizationFaild").await;
                    Err(())
                }
            }
        }
        ACT_CLIENT_INFO => {
            // Go 将 ClientInfo 列为免登录处理器（UseWithoutAuth, websocket.go:1039）：
            // 插件可先发 ClientInfo 再发 Authorization。未鉴权时不拒绝：先存元数据，
            // 随后 Authorization 时从 meta 取名取版本；已注册则回写注册表。
            // 修复前：未鉴权 ClientInfo 被 307 拒，插件可能直接断开重连，
            // Authorization 永远到不了——在线列表为空、同步假连接。
            if auth.is_none() {
                tracing::info!(
                    trace_id = %meta.trace_id,
                    client = %meta.client,
                    proto_version = meta.proto_version,
                    "WS ClientInfo(未鉴权, Go 兼容路径)"
                );
            }
            if let Ok(info) = serde_json::from_str::<ClientInfoMsg>(data) {
                if !info.kind.is_empty() {
                    meta.client = info.kind.clone();
                }
                if !info.name.is_empty() {
                    meta.client_name = info.name.clone();
                }
                if !info.version.is_empty() {
                    meta.client_version = info.version.clone();
                }
                if !info.offline_sync_strategy.is_empty() {
                    meta.strategy = info.offline_sync_strategy.clone();
                }
                // Go `websocket.go:1278+` ClientInfo：useProtobuf = protocol=protobuf && info.protobuf。
                meta.use_protobuf = meta.protocol == "protobuf" && info.protobuf;
                // 发送端同步切换：ClientInfo 响应起按新模式编码（Go 在 ToResponse 前定格）。
                tx.use_protobuf = meta.use_protobuf;
                // 回写注册表元数据（Authorization 已注册；未注册时 update_meta 为 no-op）。
                if let (Some(uid), Some(id)) = (*conn_uid, *conn_id) {
                    let mut platform_info = std::collections::BTreeMap::new();
                    platform_info.insert("isDesktop".to_string(), info.is_desktop);
                    platform_info.insert("isMobile".to_string(), info.is_mobile);
                    platform_info.insert("isPhone".to_string(), info.is_phone);
                    platform_info.insert("isTablet".to_string(), info.is_tablet);
                    platform_info.insert("isMacOS".to_string(), info.is_mac_os);
                    platform_info.insert("isWin".to_string(), info.is_win);
                    platform_info.insert("isLinux".to_string(), info.is_linux);
                    state
                        .ws
                        .update_meta(
                            uid,
                            id,
                            meta.client_name.clone(),
                            meta.client.clone(),
                            meta.client_version.clone(),
                            platform_info,
                        )
                        .await;
                }
            }
            let client_version = meta.client_version.clone();
            let data_out = {
                // Go `CheckVersion(clientVersion)` 的响应是 VersionDTO
                // （`internal/dto/app_dto.go:9-24`）：字段集必须齐全。
                // 此前缺 `version`/`gitTag`/`buildTime`/`pluginVersionNewChangelog`，
                // 插件以 Go 时代存下的上游「最新版本 V3.6.1」旧数据为准在界面上
                // 亮起假升级（New 徽标 + 上游更新日志）。补齐后：`version` 为本实现
                // 当前版本，`versionIsNew=false` 且 New* 全空，插件收下即覆盖旧值。
                // 更新渠道是我们自己的（FEI352/fast-note-sync-rust，配置见 FNS_UPDATE_*）；
                // 暂无公开版本清单时恒报「无新版本」，不编造上游信息。
                let _ = client_version;
                json!({
                    "githubAvailable": false,
                    "version": state.cfg().version,
                    "gitTag": "",
                    "buildTime": "",
                    "versionIsNew": false,
                    "versionNewName": "",
                    "versionNewLink": "",
                    "versionNewChangelog": "",
                    "versionNewChangelogContent": "",
                    "versionHistory": [],
                    "pluginVersionIsNew": false,
                    "pluginVersionNewName": "",
                    "pluginVersionNewLink": "",
                    "pluginVersionNewChangelog": "",
                    "pluginVersionNewChangelogContent": "",
                    "pluginVersionHistory": [],
                })
            };
            let body = res_with(SUCCESS, Some(data_out), None);
            send_frame(tx, ACT_CLIENT_INFO, &body).await
        }
        ACT_NOTE_SYNC => {
            let Some(ctx) = auth.as_ref().cloned() else {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            };
            let mut req: NoteSyncReq = match serde_json::from_str(data) {
                Ok(v) => v,
                Err(e) => {
                    let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
                    return send_frame(tx, action, &body).await;
                }
            };
            if req.vault.is_empty() {
                let body = res_with(
                    ERR_INVALID_PARAMS,
                    Some(Value::String(
                        serde_json::to_string(&vec![json!({"Key": "Vault", "Message": "Vault为必填字段"})])
                            .unwrap_or_default(),
                    )),
                    Some("Vault为必填字段".to_string()),
                );
                return send_frame(tx, action, &body).await;
            }
            if !crate::auth::verify_vault_access(&ctx.vaults, &req.vault) {
                let body = res_with(
                    ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
                    None,
                    Some(format!("Vault access restricted: {}", req.vault)),
                );
                return send_frame(tx, action, &body).await;
            }

            // 多批次：缓存并在最后一批合并（Go 用 5 分钟 TTL 的全局缓存，本实现随连接存活）。
            if req.total_batches > 1 {
                let key = format!("{}|{}", req.context, "note");
                let slot = batches.entry(key).or_default();
                slot.0.extend(req.notes.drain(..));
                slot.1.extend(req.del_notes.drain(..));
                if req.batch_index < req.total_batches - 1 {
                    // 对齐 Go `ws_note.go:756-759`：每个**中间批次**回一个 `NoteSyncBatchAck`。
                    //
                    // Go 原注释：「new clients rely on it to slide the window」——
                    // 客户端靠这个 ack 推进分批窗口。此前这里直接 `return Ok(())` 不回帧，
                    // 会让「等 ack 再发下一批」的客户端在大库首同步时永久卡住（现象是毫无反应）。
                    //
                    // 信封对齐 `code.Success.WithData(...).WithVault(...).WithContext(...)`：
                    // `vault` / `context` 位于**顶层**（非 data 内），与 Go 一致。
                    let mut body = res_with(
                        SUCCESS,
                        Some(json!({
                            "context": req.context,
                            "batchIndex": req.batch_index,
                        })),
                        None,
                    );
                    body["vault"] = json!(req.vault);
                    body["context"] = json!(req.context);
                    return send_frame(tx, ACT_NOTE_SYNC_BATCH_ACK, &body).await;
                }
                let (notes, dels) = batches.remove(&format!("{}|{}", req.context, "note")).unwrap_or_default();
                req.notes = notes;
                req.del_notes = dels;
            }

            let deferred_deletes = req.del_notes.len();
            tracing::debug!(
                target: "fns_rust::ws",
                context = %req.context,
                vault = %req.vault,
                last_time = req.last_time,
                total_batches = req.total_batches,
                batch_index = req.batch_index,
                client_notes = req.notes.len(),
                "note sync 请求进入 build_sync"
            );
            let end = match build_sync(state, &ctx, &req, &meta.strategy, diff_merge_paths).await {
                Ok(v) => v,
                Err(err) => {
                    let body = err_value(&err);
                    return send_frame(tx, action, &body).await;
                }
            };
            let (mut end_body, queue) = end;
            if deferred_deletes > 0 {
                let mut details = format!(
                    "read-only shadow: {deferred_deletes} client-side deletion(s) not applied"
                );
                if let Some(prev) = end_body.get("details").and_then(|v| v.as_str()) {
                    details = format!("{prev};{details}");
                }
                end_body["details"] = Value::String(details);
            }
            send_frame(tx, ACT_NOTE_SYNC_END, &end_body).await?;
            if !queue.is_empty() {
                entries.insert(
                    req.context.clone(),
                    SyncEntry {
                        uid: ctx.uid,
                        context: req.context.clone(),
                        vault: req.vault.clone(),
                        queue,
                        page_size: state.cfg().sync_down_chunk_num.max(1),
                        sent: 0,
                    },
                );
            }
            Ok(())
        }
        ACT_NOTE_SYNC_PAGE_ACK => {
            if auth.is_none() {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            }
            let Ok(ack) = serde_json::from_str::<PageAck>(data) else {
                return Ok(());
            };
            let Some(entry) = entries.get_mut(&ack.context) else {
                return Ok(());
            };
            // 分页水位语义对齐 Go `handlePageAck`（ws_sync_download_cache.go:258）：
            // - `pageIndex == -1`：首拉，从第 0 页开始；
            // - `pageIndex == AckedPage-1`：客户端重发上一 ack（没收到后续页）→ 回退重发；
            // - `AckedPage-1 < pageIndex < SentPage`：正常推进水位（允许乱序 ack，取最高水位）；
            // - 其余（过期重复 ack / 越界 ack）：忽略。
            // Rust 侧只维护单一 `sent` 计数（已发页数），AckedPage 等价于 `sent`。
            let acked_page = entry.sent as i64;
            let sent_page = entry.sent as i64;
            if ack.page_index == -1 {
                if entry.sent != 0 {
                    return Ok(());
                }
            } else if ack.page_index < acked_page - 1 {
                // 过期重复 ack：忽略（Go 同）。
                return Ok(());
            } else if ack.page_index == acked_page - 1 {
                // 重发上一 ack：Go 回退 SentPage=AckedPage 并重发窗口。
                // Rust 的 sent 已等于 acked_page（单页窗口），回退即保持不变，继续发下一页。
                if entry.sent == 0 {
                    return Ok(());
                }
            } else if ack.page_index >= sent_page {
                // 越界 ack（客户端 ack 了尚未发出的页）：忽略。
                return Ok(());
            }
            let total_pages = entry.queue.len().div_ceil(entry.page_size);
            if entry.sent >= total_pages {
                entries.remove(&ack.context);
                return Ok(());
            }
            let page = entry.sent;
            let start = page * entry.page_size;
            let end = (start + entry.page_size).min(entry.queue.len());
            let is_last = end == entry.queue.len();
            let meta_body = res_with(
                SUCCESS,
                Some(json!({
                    "pageIndex": page,
                    "pageSize": entry.page_size,
                    "totalCount": end - start,
                    "isLast": is_last,
                })),
                None,
            );
            let mut meta_body = meta_body;
            meta_body["vault"] = Value::String(entry.vault.clone());
            meta_body["context"] = Value::String(entry.context.clone());
            send_frame(tx, ACT_NOTE_SYNC_PAGE, &meta_body).await?;
            for item in &entry.queue[start..end] {
                let mut body = res_with(SUCCESS, Some(item.data.clone()), None);
                if let Some(note_id) = item.note_id {
                    // 正文按需回填（对齐 Go `sendSyncPage`），避免整库正文驻留内存。
                    match read_content(state, entry.uid, note_id).await {
                        Ok(content) => {
                            if let Some(obj) = body.get_mut("data").and_then(|v| v.as_object_mut())
                            {
                                obj.insert("content".to_string(), Value::String(content));
                            }
                        }
                        Err(err) => {
                            let body = err_value(&err);
                            send_frame(tx, item.action, &body).await?;
                            continue;
                        }
                    }
                }
                body["vault"] = Value::String(entry.vault.clone());
                body["context"] = Value::String(entry.context.clone());
                send_frame(tx, item.action, &body).await?;
            }
            entry.sent += 1;
            if is_last {
                let key = entry.context.clone();
                // 先把队列显式清空再移除：否则整条 9k+ 条的 Vec 只会随 entry 一起 drop，
                // glibc 会把该 arena 留在进程里不还给 OS（实测全量拉取后 RSS 从 13.8 MB
                // 涨到 47 MB 且不回落）。先 clear() 让各元素先析构，再由 trim 归还 arena。
                if let Some(e) = entries.get_mut(&key) {
                    e.queue.clear();
                    e.queue.shrink_to_fit();
                }
                entries.remove(&key);
                release_heap();
            }
            Ok(())
        }
        ACT_NOTE_MODIFY | ACT_NOTE_DELETE | ACT_NOTE_RENAME => {
            let Some(ctx) = auth.as_ref().cloned() else {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            };
            let exclude = *conn_id;
            handle_note_write(
                tx, state, meta, &ctx, exclude, action, data, diff_merge_paths,
            )
            .await
        }
        // 附件域（P0-4）：vault 白名单 / RBAC 由 `ws_file::handle_file_action` 内部完成，
        // 这里只做鉴权存在性检查（Go `checkAuth` → 307）。
        a if crate::ws_file::is_file_action(a) => {
            let Some(ctx) = auth.as_ref().cloned() else {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            };
            let exclude = *conn_id;
            crate::ws_file::handle_file_action(
                tx, state, &meta.client, &ctx, exclude, action, data,
            )
            .await
        }
        // folder 域新增（P0-6）：最小分派，逻辑全在 `src/ws_folder.rs`。
        a if crate::ws_folder::is_folder_action(a) => {
            let Some(ctx) = auth.as_ref().cloned() else {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            };
            crate::ws_folder::handle_folder_action(
                tx, state, &ctx, &meta.client, *conn_id, action, data, folder_state,
            )
            .await
        }
        a if a == crate::ws_setting::ACT_SETTING_MODIFY
            || a == crate::ws_setting::ACT_SETTING_CHECK
            || a == crate::ws_setting::ACT_SETTING_DELETE
            || a == crate::ws_setting::ACT_SETTING_SYNC
            || a == crate::ws_setting::ACT_SETTING_SYNC_PAGE_ACK
            || a == crate::ws_setting::ACT_SETTING_CLEAR
            || a == crate::ws_setting::ACT_SETTING_REPUSH =>
        {
            let Some(ctx) = auth.as_ref().cloned() else {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            };
            let exclude = *conn_id;
            crate::ws_setting::handle(
                tx, state, meta, &ctx, exclude, action, data, entries, setting_batches,
            )
            .await
        }
        a if a == crate::ws_extra::ACT_NOTE_CHECK || a == crate::ws_extra::ACT_NOTE_RE_PUSH => {
            let Some(ctx) = auth.as_ref().cloned() else {
                let body = res_with(ERR_NOT_USER_AUTH_TOKEN, None, None);
                return send_frame(tx, action, &body).await;
            };
            // 参数校验字段文案语言：Go 只有 `lang=zh` 时字段文案才是中文。
            let zh_fields = meta.lang == "zh";
            crate::ws_extra::dispatch(tx, state, &meta.client, zh_fields, &ctx, action, data).await
        }
        a if WRITE_ACTIONS.contains(&a) => {
            let body = res_with(
                ERR_SERVER_INTERNAL,
                None,
                Some(format!("read-only shadow: {a} not implemented")),
            );
            send_frame(tx, action, &body).await
        }
        _ => {
            // Go 对未知 action 只记日志不回包；为便于客户端排障，这里回 304。
            let body = res_with(ERR_NOT_FOUND_API, None, Some(format!("unknown ws action: {action}")));
            send_frame(tx, action, &body).await
        }
    }
}

/// 构建 NoteSync 的下行队列与 `NoteSyncEnd` 响应体。
async fn build_sync(
    state: &AppState,
    ctx: &AuthContext,
    req: &NoteSyncReq,
    strategy: &str,
    diff_merge_paths: &mut HashSet<String>,
) -> Result<(Value, Vec<Queued>), FnsError> {
    let vault_pool = state
        .db
        .vault(ctx.uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let vault_row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(&req.vault)
        .fetch_optional(&vault_pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    // Go 走 `VaultService.GetOrCreate`（缺库自动建）；只读影子不建库，按 420 返回。
    let vault_id: i64 = vault_row
        .map(|r| r.get("id"))
        .ok_or_else(|| FnsError::new(ERR_VAULT_NOT_FOUND))?;

    let sync_start = chrono::Utc::now().timestamp_millis();
    let pool = state
        .db
        .user(ctx.uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let rows = sqlx::query(
        "SELECT id, action, path, path_hash, content_hash, ctime, mtime, size, updated_timestamp
         FROM note WHERE vault_id = ? AND updated_timestamp > ? ORDER BY updated_timestamp DESC",
    )
    .bind(vault_id)
    .bind(req.last_time)
    .fetch_all(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    tracing::debug!(
        target: "fns_rust::ws",
        vault_id,
        rows = rows.len(),
        "note sync 查询完成"
    );

    let mut server_notes: Vec<ServerNote> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for row in rows {
        let n = ServerNote {
            id: row.get("id"),
            action: row.get("action"),
            path: row.get("path"),
            path_hash: row.get("path_hash"),
            content_hash: row.try_get("content_hash").unwrap_or_default(),
            ctime: row.get("ctime"),
            mtime: row.get("mtime"),
            size: row.get("size"),
            updated_timestamp: row.get("updated_timestamp"),
        };
        if seen.contains(&n.path_hash) {
            continue;
        }
        seen.insert(n.path_hash.clone());
        server_notes.push(n);
    }

    let mut c_notes: HashMap<String, SyncNote> = HashMap::new();
    let mut c_keys: HashSet<String> = HashSet::new();
    for n in &req.notes {
        c_notes.insert(n.path_hash.clone(), n.clone());
        c_keys.insert(n.path_hash.clone());
    }

    let mut del_keys: HashSet<String> = HashSet::new();
    for d in &req.del_notes {
        // 只读：不执行服务端删除，仅在本轮下行中排除，避免把客户端已删的笔记推回去。
        del_keys.insert(d.path_hash.clone());
    }

    let mut queue: Vec<Queued> = Vec::new();
    let mut need_upload = 0i64;
    let mut need_modify = 0i64;
    let mut need_mtime = 0i64;
    let mut need_delete = 0i64;

    // 客户端缺失的笔记（仅增量同步，与 Go 一致）。
    if req.last_time > 0 {
        for missing in &req.missing_notes {
            let hit = server_notes
                .iter()
                .find(|n| n.path_hash == missing.path_hash && n.action != "delete");
            let Some(n) = hit else { continue };
            queue.push(modify(n));
            need_modify += 1;
            del_keys.insert(n.path_hash.clone());
        }
    }

    for n in &server_notes {
        if del_keys.contains(&n.path_hash) {
            continue;
        }
        if n.action == "delete" {
            if c_notes.contains_key(&n.path_hash) {
                c_keys.remove(&n.path_hash);
            }
            queue.push(Queued {
                action: ACT_NOTE_SYNC_DELETE,
                data: json!({
                    "path": n.path,
                    "pathHash": n.path_hash,
                    "ctime": n.ctime,
                    "mtime": n.mtime,
                    "size": n.size,
                    "lastTime": n.updated_timestamp,
                }),
                note_id: None,
            });
            need_delete += 1;
            continue;
        }

        match c_notes.get(&n.path_hash) {
            Some(c) => {
                c_keys.remove(&n.path_hash);
                if c.content_hash == n.content_hash && c.mtime == n.mtime {
                    continue;
                }
                if c.content_hash != n.content_hash {
                    if c.mtime < n.mtime {
                        if matches!(meta_strategy(strategy), MetaStrategy::NeedPush)
                        {
                            // Go `ws_note.go:1030-1036`：ignoreTimeMerge/manualMerge 时登记合并标记。
                            if marks_merge(strategy) {
                                diff_merge_paths.insert(n.path.clone());
                            }
                            queue.push(need_push(n));
                            need_upload += 1;
                        } else {
                            queue.push(modify(n));
                            need_modify += 1;
                        }
                    } else {
                        // Go `ws_note.go:1075-1081`：客户端较新时三种合并策略都登记标记。
                        if marks_merge(strategy) {
                            diff_merge_paths.insert(n.path.clone());
                        }
                        queue.push(need_push(n));
                        need_upload += 1;
                    }
                } else {
                    queue.push(Queued {
                        action: ACT_NOTE_SYNC_MTIME,
                        data: json!({
                            "path": n.path,
                            "ctime": n.ctime,
                            "mtime": n.mtime,
                            "lastTime": n.updated_timestamp,
                        }),
                        note_id: None,
                    });
                    need_mtime += 1;
                }
            }
            None => {
                queue.push(modify(n));
                need_modify += 1;
            }
        }
    }

    // 客户端有、服务端没有：通知上传（只读影子不接收上传，客户端会收到写类拒绝）。
    for path_hash in c_keys {
        if let Some(c) = c_notes.get(&path_hash) {
            // Go `ws_note.go:1144-1146`：客户端独有笔记也登记合并标记。
            if marks_merge(strategy) {
                diff_merge_paths.insert(c.path.clone());
            }
            queue.push(Queued {
                action: ACT_NOTE_SYNC_NEED_PUSH,
                data: json!({"path": c.path, "pathHash": c.path_hash}),
                note_id: None,
            });
            need_upload += 1;
        }
    }

    let body = res_with(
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
    let mut body = body;
    body["vault"] = Value::String(req.vault.clone());
    body["context"] = Value::String(req.context.clone());
    Ok((body, queue))
}

/// 把 glibc 堆中已释放的空闲 arena 归还给 OS。
///
/// Rust 的 `Vec` drop 后，glibc 往往把该 arena 保留在进程地址空间里不还给内核，
/// 导致「一次性大分配 + 释放」之后 RSS 居高不下（如全量同步队列 9k+ 条）。
/// `malloc_trim(0)` 强制归还；非 glibc 平台（musl / Windows）直接跳过。
fn release_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        extern "C" {
            fn malloc_trim(pad: usize) -> i32;
        }
        // SAFETY: `malloc_trim` 是标准 glibc API，无参数依赖，线程安全。
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

fn modify(n: &ServerNote) -> Queued {
    Queued {
        action: ACT_NOTE_SYNC_MODIFY,
        data: json!({
            "path": n.path,
            "pathHash": n.path_hash,
            "content": "",
            "contentHash": n.content_hash,
            "ctime": n.ctime,
            "mtime": n.mtime,
            "lastTime": n.updated_timestamp,
        }),
        note_id: Some(n.id),
    }
}

fn need_push(n: &ServerNote) -> Queued {
    Queued {
        action: ACT_NOTE_SYNC_NEED_PUSH,
        data: json!({"path": n.path, "pathHash": n.path_hash}),
        note_id: None,
    }
}

pub(crate) async fn read_content(state: &AppState, uid: i64, note_id: i64) -> Result<String, FnsError> {
    tokio::fs::read_to_string(state.cfg().note_content_path(uid, note_id))
        .await
        .map_err(|e| FnsError::with_details(ERR_SERVER_INTERNAL, format!("note content file: {e}")))
}

/// 按 `(note_id, content_hash)` 查历史快照正文，对齐 Go
/// `NoteHistoryService.GetByNoteIDAndHash`（`note_history_service.go:169`）→
/// `noteHistoryRepository.GetByNoteIDAndHash`（`dao/note_history_repository.go:148`，
/// `WHERE note_id = ? AND content_hash = ? LIMIT 1`）。
///
/// 返回 `Ok(None)` 表示「历史里没有这个哈希」（Go 把 `ErrRecordNotFound` 转成
/// `(nil, nil)`，调用方自行回落），`Err` 才是真的库错误（Go 转 `ErrorDBQuery`）。
async fn history_content(
    state: &AppState,
    uid: i64,
    note_id: i64,
    content_hash: &str,
) -> Result<Option<String>, FnsError> {
    let pool = state
        .db
        .history(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let row = sqlx::query(
        "SELECT content FROM note_history WHERE note_id = ? AND content_hash = ? LIMIT 1",
    )
    .bind(note_id)
    .bind(content_hash)
    .fetch_optional(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(row.map(|r| r.try_get::<String, _>("content").unwrap_or_default()))
}

/// 冲突副本路径，对齐 Go `conflict_service.go:106` `generateConflictPath`：
/// `{baseName}.conflict.{YYYYMMDDHHMMSS}{ext}`。
fn conflict_path(original_path: &str) -> String {
    let (dir, file) = match original_path.rfind('/') {
        Some(i) => (&original_path[..i], &original_path[i + 1..]),
        None => ("", original_path),
    };
    let (base, ext) = match file.rfind('.') {
        Some(i) => (&file[..i], &file[i..]),
        None => (file, ""),
    };
    let ts = chrono::Local::now().format("%Y%m%d%H%M%S");
    if dir.is_empty() {
        format!("{base}.conflict.{ts}{ext}")
    } else {
        format!("{dir}/{base}.conflict.{ts}{ext}")
    }
}

/// 落一个冲突副本笔记（对齐 Go `internal/service/conflict_service.go:52`
/// `CreateConflictFile`）：
/// - `path` = `generateConflictPath(原始路径)`，`path_hash = EncodeHash32(path)`；
/// - `content` = **客户端本次上传的正文**（原样保存，这是「不丢数据」的底线）；
/// - `content_hash` = 客户端上报的 `contentHash`（Go 直接用 `params.ClientContentHash`）；
/// - `client_name = "conflict-service"`，`client_type`/`client_version` 为空；
/// - `version = 0`、`action = 'create'`、`rename = 0`、`fid = 0`；
/// - `mtime`/`ctime` 取客户端上报值，`size = len(content)`，`updated_timestamp = now`。
///
/// 与 Go 的差异：Go 的 `noteRepo.Create` 还会 `upsertFTS`（Bleve 索引）；Rust 侧
/// 无 FTS 表（P0-12），冲突副本因此暂不入检索索引。
async fn create_conflict_file(
    state: &AppState,
    uid: i64,
    vault_id: i64,
    pool: &sqlx::sqlite::SqlitePool,
    req: &NoteModifyReq,
) -> Result<String, FnsError> {
    let path = conflict_path(&req.path);
    let path_hash = encode_hash32(&path);
    let now = now_millis();
    let now_s = now_str();
    let size = req.content.len() as i64;
    let res = sqlx::query(
        "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
         content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime,
         mtime, updated_timestamp, created_at, updated_at, client_type, client_version)
         VALUES (?, 'create', 0, 0, ?, ?, '', ?, '', '', 0, 'conflict-service', ?, ?, ?, ?, ?, ?, '', '')",
    )
    .bind(vault_id)
    .bind(&path)
    .bind(&path_hash)
    .bind(&req.content_hash)
    .bind(size)
    .bind(req.ctime)
    .bind(req.mtime)
    .bind(now)
    .bind(&now_s)
    .bind(&now_s)
    .execute(pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let id = res.last_insert_rowid();
    write_content_file(state, uid, id, &req.content).await?;
    Ok(path)
}

/// 客户端离线同步策略（ClientInfo 上报）。Go 默认空串走 `newTimeMerge`。
enum MetaStrategy {
    NeedPush,
    ServerWins,
}

fn meta_strategy(strategy: &str) -> MetaStrategy {
    match strategy {
        "ignoreTimeMerge" | "manualMerge" => MetaStrategy::NeedPush,
        _ => MetaStrategy::ServerWins,
    }
}

/// 是否登记「待三方合并」标记（对齐 Go `ws_note.go:1030/1079/1144` 的三处登记）。
///
/// Go 在三处按策略开关：
/// - 服务端较新：`ignoreTimeMerge` / `manualMerge`；
/// - 客户端较新：`ignoreTimeMerge` / `newTimeMerge` / `manualMerge`；
/// - 客户端独有：同上三者。
/// 合起来就是「策略非空」——空串（客户端未上报 ClientInfo）不登记，
/// 与 Go `ws_note.go:176` 的 `OfflineSyncStrategy() == ""` 分支直接覆盖服务端一致。
fn marks_merge(strategy: &str) -> bool {
    matches!(strategy, "ignoreTimeMerge" | "newTimeMerge" | "manualMerge")
}

// ---------------------------------------------------------------------------
// 写通道实现（NoteModify / NoteDelete / NoteRename）
// ---------------------------------------------------------------------------

/// `UpdateCheck` 的判定结果（对齐 Go `note_service.evalUpdateCheck`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateMode {
    Create,
    UpdateContent,
    UpdateMtime,
    NoUpdate,
}

/// 写入完成后的笔记快照（Ack 与广播用）。
#[derive(Debug, Clone)]
#[allow(dead_code)] // `version` / `size` 供后续诊断使用，当前不参与下行帧。
struct WrittenNote {
    path: String,
    path_hash: String,
    content: String,
    content_hash: String,
    version: i64,
    size: i64,
    ctime: i64,
    mtime: i64,
    updated_timestamp: i64,
}

async fn handle_note_write(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &ClientMeta,
    ctx: &AuthContext,
    exclude: Option<u64>,
    action: &str,
    data: &str,
    diff_merge_paths: &mut HashSet<String>,
) -> Result<(), ()> {
    // 只读影子：三条写路径一律拒绝（与 REST `POST /api/note` 一致）。
    if state.cfg().readonly {
        let body = res_with(
            ERR_SERVER_INTERNAL,
            None,
            Some("read-only mode: write is disabled".to_string()),
        );
        return send_frame(tx, action, &body).await;
    }

    // 拦截器顺序（Go `NewMessageInterceptor`）：vault 白名单先于 RBAC。
    // 解析失败或 vault 为空时放行（对齐 Go `checkVaultAccess`）。
    let vault = serde_json::from_str::<VaultField>(data)
        .map(|v| v.vault)
        .unwrap_or_default();
    if !vault.is_empty() && !crate::auth::verify_vault_access(&ctx.vaults, &vault) {
        let body = res_with(
            ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
            None,
            Some(format!("Vault access restricted: {vault}")),
        );
        let ack = format!("{action}Ack");
        return send_frame(tx, &ack, &body).await;
    }

    // RBAC：本切片三条写动作均要求 `note_w`（Go `resolveRBACFunction`）。
    if !crate::auth::verify_permissions(&ctx.scope, "ws", &meta.client, Some("note_w")) {
        return handle_permission_denied(tx, state, ctx, action, data).await;
    }

    match action {
        ACT_NOTE_MODIFY => {
            note_modify(tx, state, meta, ctx, exclude, data, diff_merge_paths).await
        }
        ACT_NOTE_DELETE => note_delete(tx, state, meta, ctx, exclude, data).await,
        ACT_NOTE_RENAME => note_rename(tx, state, meta, ctx, exclude, data).await,
        _ => Ok(()),
    }
}

/// RBAC 拒绝：回 315 到 `<Action>Ack`，并按 Go `handlePermissionDenied` 回滚。
async fn handle_permission_denied(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    ctx: &AuthContext,
    action: &str,
    data: &str,
) -> Result<(), ()> {
    let res_path = serde_json::from_str::<ResourcePath>(data)
        .map(|r| {
            if !r.path.is_empty() {
                r.path
            } else if !r.name.is_empty() {
                r.name
            } else {
                action.to_string()
            }
        })
        .unwrap_or_else(|_| action.to_string());
    let body = res_with(
        ERR_AUTH_TOKEN_SCOPE_RESTRICTED,
        None,
        Some(format!("Permission denied: {res_path}")),
    );
    let ack = format!("{action}Ack");
    send_frame(tx, &ack, &body).await?;

    // Rename：发反向 `NoteSyncRename`，让客户端回退到旧路径（Go `rollbackRename`）。
    if action == ACT_NOTE_RENAME {
        let Ok(req) = serde_json::from_str::<NoteRenameReq>(data) else {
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
        let mut rollback = res_with(
            SUCCESS,
            Some(json!({
                "path": old_path,
                "pathHash": old_hash,
                "oldPath": new_path,
                "oldPathHash": new_hash,
            })),
            None,
        );
        rollback["vault"] = Value::String(req.vault);
        return send_frame(tx, ACT_NOTE_SYNC_RENAME, &rollback).await;
    }

    // Modify / Delete：内联 re-push（Go `triggerRePush` → `NoteRePush`）。
    let (vault, path, path_hash) = match action {
        ACT_NOTE_MODIFY => serde_json::from_str::<NoteModifyReq>(data)
            .map(|r| (r.vault, r.path, r.path_hash))
            .unwrap_or_default(),
        _ => serde_json::from_str::<NoteDeleteReq>(data)
            .map(|r| (r.vault, r.path, r.path_hash))
            .unwrap_or_default(),
    };
    let hash = if path_hash.is_empty() {
        encode_hash32(&path)
    } else {
        path_hash
    };

    let mut repushed: Option<(NoteRow, String)> = None;
    if let Ok(vault_id) = lookup_vault(state, ctx.uid, &vault).await {
        if let Ok(pool) = state.db.user(ctx.uid).await {
            let sql = format!(
                "{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1"
            );
            if let Ok(Some(row)) = sqlx::query(&sql)
                .bind(vault_id)
                .bind(&hash)
                .fetch_optional(&pool)
                .await
            {
                let nr = NoteRow::from_row(&row);
                let content = read_content(state, ctx.uid, nr.id).await.unwrap_or_default();
                repushed = Some((nr, content));
            }
        }
    }

    if let Some((n, content)) = repushed {
        let mut body = res_with(
            SUCCESS,
            Some(json!({
                "path": n.path,
                "pathHash": n.path_hash,
                "content": content,
                "contentHash": n.content_hash,
                "ctime": n.ctime,
                "mtime": n.mtime,
                "lastTime": n.updated_timestamp,
            })),
            None,
        );
        body["vault"] = Value::String(vault);
        send_frame(tx, ACT_NOTE_SYNC_MODIFY, &body).await
    } else {
        let mut body = res_with(
            SUCCESS,
            Some(json!({"path": path, "pathHash": hash})),
            None,
        );
        body["vault"] = Value::String(vault);
        send_frame(tx, ACT_NOTE_SYNC_DELETE, &body).await
    }
}

/// `NoteModify`：`UpdateCheck` → 冲突门禁 → 写库/落盘 → Ack + 广播。
async fn note_modify(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &ClientMeta,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
    diff_merge_paths: &mut HashSet<String>,
) -> Result<(), ()> {
    let mut req: NoteModifyReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
        }
    };
    // 合并成功后需要改写待写入的内容/哈希/mtime（Go 同：直接改 `params`）。
    // `exclude` 在合并路径上会变成 `None`（广播给所有端，含触发端）。
    let mut exclude = exclude;
    if req.vault.is_empty() || req.path.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault and path are required".to_string()),
        );
        return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
    }
    for (missing, flag) in [
        ("pathHash", req.path_hash.is_empty()),
        ("contentHash", req.content_hash.is_empty()),
        ("mtime", req.mtime == 0),
        ("ctime", req.ctime == 0),
    ] {
        if flag {
            let body = res_with(
                ERR_INVALID_PARAMS,
                None,
                Some(format!("{missing} is required")),
            );
            return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
        }
    }

    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_frame(tx, ACT_NOTE_MODIFY, &err_value(&e)).await,
    };
    let pool = match state.db.user(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
        }
    };

    let sql = format!("{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? LIMIT 1");
    let existing = match sqlx::query(&sql)
        .bind(vault_id)
        .bind(&req.path_hash)
        .fetch_optional(&pool)
        .await
    {
        Ok(row) => row.map(|r| NoteRow::from_row(&r)),
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
        }
    };
    let existing_content = match &existing {
        Some(n) => read_content(state, ctx.uid, n.id).await.unwrap_or_default(),
        None => String::new(),
    };

    // evalUpdateCheck：注意 `mtime >` 分支会在判定阶段就写入 mtime（Go 行为）。
    let (mode, node_check): (UpdateMode, Option<NoteRow>) = match &existing {
        None => (UpdateMode::Create, None),
        Some(n) if n.action == "delete" => (UpdateMode::Create, None),
        Some(n) if n.content_hash == req.content_hash => {
            if req.mtime < n.mtime {
                (UpdateMode::UpdateMtime, Some(n.clone()))
            } else {
                if req.mtime > n.mtime {
                    let now = now_millis();
                    if let Err(e) = sqlx::query(
                        "UPDATE note SET mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
                    )
                    .bind(req.mtime)
                    .bind(now)
                    .bind(now_str())
                    .bind(n.id)
                    .execute(&pool)
                    .await
                    {
                        let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
                        return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
                    }
                }
                (UpdateMode::NoUpdate, Some(n.clone()))
            }
        }
        Some(n) => (UpdateMode::UpdateContent, Some(n.clone())),
    };

    match mode {
        UpdateMode::UpdateContent | UpdateMode::Create => {
            if let Some(n) = &node_check {
                // 内容已一致：回 Ack 让客户端消费 pendingNoteModifies，避免无限重传。
                if n.content_hash == req.content_hash {
                    return send_modify_ack(tx, &req, n.updated_timestamp).await;
                }
                // manualMerge 硬冲突：未带解决标记且服务端哈希 ≠ 基准哈希 → 530。
                //
                // `baseContent` 必须取**历史快照**（Go `ws_note.go:141-149`：
                // `NoteHistoryService.GetByNoteIDAndHash(ctx, uid, nodeCheck.ID, baseHash)`），
                // 查不到才退回服务端当前正文。旧实现恒用服务端正文，会把服务端已有
                // 改动误判为「客户端新增/删除」。
                if meta.strategy == "manualMerge"
                    && !req.is_conflict_resolved
                    && (n.content_hash != req.base_hash
                        || req.base_hash_missing
                        || req.base_hash.is_empty())
                {
                    let mut base_content = String::new();
                    if !req.base_hash_missing && !req.base_hash.is_empty() {
                        // Go `ws_note.go:142-146`：查历史失败**不**中断，`err == nil` 才取内容，
                        // 否则 `baseContent` 保持空串、由下面的回落分支补成服务端正文。
                        match history_content(state, ctx.uid, n.id, &req.base_hash).await {
                            Ok(Some(c)) => base_content = c,
                            Ok(None) => {}
                            Err(e) => {
                                tracing::warn!(
                                    target: "fns_rust::ws",
                                    base_hash = %req.base_hash,
                                    code = e.code,
                                    "GetByNoteIDAndHash failed, falling back to server content"
                                );
                            }
                        }
                    }
                    if base_content.is_empty() {
                        base_content = existing_content.clone();
                    }
                    let mut body = res_with(
                        ERR_SYNC_CONFLICT,
                        Some(json!({
                            "path": req.path.clone(),
                            "pathHash": req.path_hash.clone(),
                            "serverContent": existing_content.clone(),
                            "baseContent": base_content,
                            "serverHash": n.content_hash,
                        })),
                        None,
                    );
                    body["vault"] = Value::String(req.vault.clone());
                    body["context"] = Value::String(req.context.clone());
                    return send_frame(tx, ACT_NOTE_SYNC_NEED_PUSH, &body).await;
                }

                // DiffMergePaths（Go `ws_note.go:166-420`）：本连接在 NoteSync 中已登记
                // 「客户端与服务端都有改动」，此处做三方合并，**绝不静默覆盖**。
                if diff_merge_paths.remove(&req.path) {
                    if req.is_conflict_resolved {
                        // 客户端已手动解决冲突：直接写入并广播给所有端（含自己）。
                        tracing::info!(
                            target: "fns_rust::ws",
                            path = %req.path,
                            "conflict resolved manually by client, writing directly"
                        );
                        exclude = None;
                    } else if meta.strategy.is_empty() {
                        // 未上报离线同步策略：Go 跳过合并，客户端覆盖服务端。
                        // 注意 Go 此分支**不**把 `isExcludeSelf` 置 false（`ws_note.go:176-193`），
                        // 广播仍排除触发端，所以这里保持 `exclude` 不变。
                        tracing::debug!(
                            target: "fns_rust::ws",
                            path = %req.path,
                            "no offline sync strategy, skipping merge, using client to override server"
                        );
                    } else if n.content_hash == req.base_hash {
                        // 服务端版本是客户端版本的前身：跳过合并，客户端覆盖。
                        // 同样保持 `exclude`（Go `ws_note.go:194-219` 未改 isExcludeSelf）。
                        tracing::debug!(
                            target: "fns_rust::ws",
                            path = %req.path,
                            "server version is client version's ancestor, skipping merge"
                        );
                    } else {
                        // 找合并基准（Go `ws_note.go:235-287`）。
                        let mut base_content = String::new();
                        let mut base_hash_not_found = false;
                        if !req.base_hash_missing {
                            match history_content(state, ctx.uid, n.id, &req.base_hash).await {
                                Ok(Some(c)) => base_content = c,
                                Ok(None) => {
                                    tracing::warn!(
                                        target: "fns_rust::ws",
                                        base_hash = %req.base_hash,
                                        "history record not found for baseHash"
                                    );
                                    base_hash_not_found = true;
                                }
                                Err(e) => {
                                    // Go `ws_note.go:241-244`：合并分支里历史查询失败是 433。
                                    let body = res_with(
                                        ERR_NOTE_MODIFY_OR_CREATE_FAILED,
                                        None,
                                        e.details.clone(),
                                    );
                                    return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
                                }
                            }
                        } else {
                            base_hash_not_found = true;
                        }
                        if base_hash_not_found {
                            // 历史记录延迟创建（默认 10s）期间另一设备上线时会走到这里：
                            // 用服务端当前正文当 base 继续合并（Go 同）。
                            tracing::warn!(
                                target: "fns_rust::ws",
                                base_hash = %req.base_hash,
                                "baseHash not found, using server content as merge base"
                            );
                            base_content = existing_content.clone();
                        }

                        let client_content = req.content.clone();
                        let server_content = existing_content.clone();

                        if meta.strategy == "manualMerge" {
                            let mut body = res_with(
                                ERR_SYNC_CONFLICT,
                                Some(json!({
                                    "path": req.path.clone(),
                                    "pathHash": req.path_hash.clone(),
                                    "serverContent": server_content,
                                    "baseContent": base_content,
                                    "serverHash": n.content_hash,
                                })),
                                None,
                            );
                            body["vault"] = Value::String(req.vault.clone());
                            body["context"] = Value::String(req.context.clone());
                            return send_frame(tx, ACT_NOTE_SYNC_NEED_PUSH, &body).await;
                        }

                        // patch 应用顺序（Go `ws_note.go:316-326`）：
                        // ignoreTimeMerge 固定客户端优先，其余按 mtime 决定。
                        let pc1_first = if meta.strategy == "ignoreTimeMerge" {
                            true
                        } else {
                            req.mtime <= n.mtime
                        };

                        let mut merge_result = if !base_hash_not_found {
                            merge::merge_texts(
                                &base_content,
                                &client_content,
                                &server_content,
                                pc1_first,
                            )
                        } else {
                            merge::MergeResult::default()
                        };

                        if merge_result.has_conflict || base_hash_not_found {
                            // 强制合并：保留双方全部文本（忽略冲突与删除）。
                            match merge::merge_texts_ignore_conflict_ignore_delete(
                                &base_content,
                                &client_content,
                                &server_content,
                                pc1_first,
                            ) {
                                Ok(c) => merge_result.content = c,
                                Err(e) => {
                                    let body = res_with(
                                        ERR_NOTE_MODIFY_OR_CREATE_FAILED,
                                        None,
                                        Some(e),
                                    );
                                    return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
                                }
                            }
                            // 落冲突副本保存客户端原文（Go `conflict_service.go:52`）。
                            let conflict_path = match create_conflict_file(
                                state,
                                ctx.uid,
                                vault_id,
                                &pool,
                                &req,
                            )
                            .await
                            {
                                Ok(p) => p,
                                Err(e) => {
                                    // Go `ws_note.go:378-382`：冲突副本创建失败也是 433。
                                    let body = res_with(
                                        ERR_NOTE_MODIFY_OR_CREATE_FAILED,
                                        None,
                                        e.details.clone(),
                                    );
                                    return send_frame(tx, ACT_NOTE_MODIFY, &body).await;
                                }
                            };
                            tracing::info!(
                                target: "fns_rust::ws",
                                path = %req.path,
                                %conflict_path,
                                conflict_info = %merge_result.conflict_info,
                                "merge conflict detected, conflict file created"
                            );
                            // 通知触发端出现合并冲突；强制合并结果仍写回原路径。
                            let mut body = res_with(
                                ERR_SYNC_CONFLICT,
                                Some(json!({
                                    "path": req.path.clone(),
                                    "pathHash": req.path_hash.clone(),
                                })),
                                None,
                            );
                            body["vault"] = Value::String(req.vault.clone());
                            body["context"] = Value::String(req.context.clone());
                            send_frame(tx, ACT_NOTE_SYNC_NEED_PUSH, &body).await?;
                        }

                        req.content = merge_result.content;
                        req.content_hash = encode_hash32(&req.content);
                        req.mtime = now_millis();
                        exclude = None;
                    }
                }
            }

            let written = match modify_or_create(
                state,
                meta,
                ctx.uid,
                vault_id,
                &pool,
                &req,
                existing.as_ref(),
                &existing_content,
            )
            .await
            {
                Ok(w) => w,
                Err(e) => return send_frame(tx, ACT_NOTE_MODIFY, &err_value(&e)).await,
            };

            let mut ack = res_with(
                SUCCESS,
                Some(json!({
                    "lastTime": written.updated_timestamp,
                    "path": written.path.clone(),
                    "pathHash": written.path_hash.clone(),
                })),
                None,
            );
            ack["vault"] = Value::String(req.vault.clone());
            ack["context"] = Value::String(req.context.clone());
            send_frame(tx, ACT_NOTE_MODIFY_ACK, &ack).await?;

            let mut broadcast = res_with(
                SUCCESS,
                Some(json!({
                    "path": written.path,
                    "pathHash": written.path_hash,
                    "content": written.content,
                    "contentHash": written.content_hash,
                    "ctime": written.ctime,
                    "mtime": written.mtime,
                    "lastTime": written.updated_timestamp,
                })),
                None,
            );
            broadcast["vault"] = Value::String(req.vault.clone());
            let frame = format!("{ACT_NOTE_SYNC_MODIFY}|{broadcast}");
            state.ws.broadcast(ctx.uid, exclude, frame).await;
            Ok(())
        }
        UpdateMode::UpdateMtime => {
            let Some(n) = node_check else { return Ok(()) };
            let mut body = res_with(
                SUCCESS,
                Some(json!({
                    "path": n.path,
                    "ctime": n.ctime,
                    "mtime": n.mtime,
                    "lastTime": n.updated_timestamp,
                })),
                None,
            );
            body["vault"] = Value::String(req.vault.clone());
            send_frame(tx, ACT_NOTE_SYNC_MTIME, &body).await
        }
        UpdateMode::NoUpdate => {
            let Some(n) = node_check else { return Ok(()) };
            send_modify_ack(tx, &req, n.updated_timestamp).await
        }
    }
}

async fn send_modify_ack(
    tx: &mut WsTx,
    req: &NoteModifyReq,
    last_time: i64,
) -> Result<(), ()> {
            let mut ack = res_with(
                SUCCESS,
                Some(json!({
                    "lastTime": last_time,
                    "path": req.path.clone(),
                    "pathHash": req.path_hash.clone(),
                })),
                None,
            );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send_frame(tx, ACT_NOTE_MODIFY_ACK, &ack).await
}

/// `ModifyOrCreate`：创建/复活/更新，版本递增，正文落盘，调度延迟历史。
#[allow(clippy::too_many_arguments)]
async fn modify_or_create(
    state: &Arc<AppState>,
    meta: &ClientMeta,
    uid: i64,
    vault_id: i64,
    pool: &sqlx::sqlite::SqlitePool,
    req: &NoteModifyReq,
    existing: Option<&NoteRow>,
    existing_content: &str,
) -> Result<WrittenNote, FnsError> {
    let now = now_millis();
    let now_s = now_str();
    let size = req.content.len() as i64;

    if let Some(n) = existing {
        // createOnly 且目标未删除 → 431。
        if n.action != "delete" && req.create_only {
            return Err(FnsError::new(ERR_NOTE_EXIST));
        }
        // 内容与 mtime 均一致：无写入。
        if n.action != "delete" && n.mtime == req.mtime && n.content_hash == req.content_hash {
            return Ok(WrittenNote {
                path: n.path.clone(),
                path_hash: n.path_hash.clone(),
                content: existing_content.to_string(),
                content_hash: n.content_hash.clone(),
                version: n.version,
                size: n.size,
                ctime: n.ctime,
                mtime: n.mtime,
                updated_timestamp: n.updated_timestamp,
            });
        }
        // 内容一致、仅 mtime 变新：只更新 action/mtime（版本不变，不写正文）。
        if n.mtime < req.mtime && n.content_hash == req.content_hash {
            sqlx::query(
                "UPDATE note SET action = 'modify', mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
            )
            .bind(req.mtime)
            .bind(now)
            .bind(&now_s)
            .bind(n.id)
            .execute(pool)
            .await
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
            return Ok(WrittenNote {
                path: n.path.clone(),
                path_hash: n.path_hash.clone(),
                content: existing_content.to_string(),
                content_hash: n.content_hash.clone(),
                version: n.version,
                size: n.size,
                ctime: n.ctime,
                mtime: req.mtime,
                updated_timestamp: now,
            });
        }

        // 全量更新（复活软删除时为 create），version++。
        let action = if n.action == "delete" { "create" } else { "modify" };
        let version = n.version + 1;
        sqlx::query(
            "UPDATE note SET vault_id = ?, action = ?, rename = 0, path = ?, path_hash = ?,
             content_hash = ?, version = ?, client_name = ?, client_type = ?, client_version = ?,
             size = ?, ctime = ?, mtime = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
        )
        .bind(vault_id)
        .bind(action)
        .bind(&req.path)
        .bind(&req.path_hash)
        .bind(&req.content_hash)
        .bind(version)
        .bind(&meta.client_name)
        .bind(&meta.client)
        .bind(&meta.client_version)
        .bind(size)
        .bind(req.ctime)
        .bind(req.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(n.id)
        .execute(pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        write_content_file(state, uid, n.id, &req.content).await?;
        crate::history::schedule(state.clone(), uid, n.id);
        // P0-12/P0-13：FTS 索引 + note_link 维护（对齐 Go `note_repository.go:454`
        // 的 `upsertFTS` 与 `note_service.go:465` 的 `UpdateNoteLinks`，
        // 都在 `SaveContentToFile` 之后）。
        crate::fts::spawn_reindex(state, uid, n.id, vault_id);
        crate::links::spawn_update_links(state, uid, n.id, vault_id);

        Ok(WrittenNote {
            path: req.path.clone(),
            path_hash: req.path_hash.clone(),
            content: req.content.clone(),
            content_hash: req.content_hash.clone(),
            version,
            size,
            ctime: req.ctime,
            mtime: req.mtime,
            updated_timestamp: now,
        })
    } else {
        let res = sqlx::query(
            "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
             content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime,
             mtime, updated_timestamp, created_at, updated_at, client_type, client_version)
             VALUES (?, 'create', 0, 0, ?, ?, '', ?, '', '', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(vault_id)
        .bind(&req.path)
        .bind(&req.path_hash)
        .bind(&req.content_hash)
        .bind(&meta.client_name)
        .bind(size)
        .bind(req.ctime)
        .bind(req.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .bind(&meta.client)
        .bind(&meta.client_version)
        .execute(pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        let id = res.last_insert_rowid();
        write_content_file(state, uid, id, &req.content).await?;
        crate::history::schedule(state.clone(), uid, id);
        // P0-12/P0-13：新建分支同样维护索引（Go `note_repository.go:385` /
        // `note_service.go:507`）。
        crate::fts::spawn_reindex(state, uid, id, vault_id);
        crate::links::spawn_update_links(state, uid, id, vault_id);

        Ok(WrittenNote {
            path: req.path.clone(),
            path_hash: req.path_hash.clone(),
            content: req.content.clone(),
            content_hash: req.content_hash.clone(),
            version: 0,
            size,
            ctime: req.ctime,
            mtime: req.mtime,
            updated_timestamp: now,
        })
    }
}

/// `NoteDelete`：软删除（`action='delete'`、`rename=0`，正文文件保留）。
async fn note_delete(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &ClientMeta,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    let req: NoteDeleteReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_DELETE, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault and path are required".to_string()),
        );
        return send_frame(tx, ACT_NOTE_DELETE, &body).await;
    }

    let vault_id = match ensure_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_frame(tx, ACT_NOTE_DELETE, &err_value(&e)).await,
    };
    let pool = match state.db.user(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_DELETE, &body).await;
        }
    };

    let sql = format!(
        "{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1"
    );
    let note = match sqlx::query(&sql)
        .bind(vault_id)
        .bind(&req.path_hash)
        .fetch_optional(&pool)
        .await
    {
        Ok(row) => row.map(|r| NoteRow::from_row(&r)),
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_DELETE, &body).await;
        }
    };
    let Some(n) = note else {
        let body = res_with(ERR_NOTE_NOT_FOUND, None, None);
        return send_frame(tx, ACT_NOTE_DELETE, &body).await;
    };

    let now = now_millis();
    if let Err(e) = sqlx::query(
        "UPDATE note SET action = 'delete', rename = 0, client_name = ?, client_type = ?,
         client_version = ?, mtime = ?, updated_timestamp = ? WHERE id = ?",
    )
    .bind(&meta.client_name)
    .bind(&meta.client)
    .bind(&meta.client_version)
    .bind(n.mtime)
    .bind(now)
    .bind(n.id)
    .execute(&pool)
    .await
    {
        let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
        return send_frame(tx, ACT_NOTE_DELETE, &body).await;
    }
    crate::history::schedule(state.clone(), ctx.uid, n.id);
    // 对齐 Go `note_repository.go:574`：软删除后从 FTS 索引里摘掉。
    crate::fts::spawn_delete(state, ctx.uid, n.id);

    let mut ack = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": now,
            "path": n.path.clone(),
            "pathHash": n.path_hash.clone(),
        })),
        None,
    );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send_frame(tx, ACT_NOTE_DELETE_ACK, &ack).await?;

    let mut broadcast = res_with(
        SUCCESS,
        Some(json!({
            "path": n.path,
            "pathHash": n.path_hash,
            "ctime": n.ctime,
            "mtime": n.mtime,
            "size": n.size,
            "lastTime": now,
        })),
        None,
    );
    broadcast["vault"] = Value::String(req.vault.clone());
    let frame = format!("{ACT_NOTE_SYNC_DELETE}|{broadcast}");
    state.ws.broadcast(ctx.uid, exclude, frame).await;
    Ok(())
}

/// `NoteRename`：旧路径软删除（`rename=1`）、新路径 create/复用。
async fn note_rename(
    tx: &mut WsTx,
    state: &Arc<AppState>,
    meta: &ClientMeta,
    ctx: &AuthContext,
    exclude: Option<u64>,
    data: &str,
) -> Result<(), ()> {
    let req: NoteRenameReq = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(e) => {
            let body = res_with(ERR_INVALID_PARAMS, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_RENAME, &body).await;
        }
    };
    if req.vault.is_empty() || req.path.is_empty() || req.old_path.is_empty() {
        let body = res_with(
            ERR_INVALID_PARAMS,
            None,
            Some("vault, path and oldPath are required".to_string()),
        );
        return send_frame(tx, ACT_NOTE_RENAME, &body).await;
    }

    // 重命名不走 GetOrCreate（Go handler 未调用），vault 缺失直接 420。
    let vault_id = match lookup_vault(state, ctx.uid, &req.vault).await {
        Ok(id) => id,
        Err(e) => return send_frame(tx, ACT_NOTE_RENAME, &err_value(&e)).await,
    };
    let pool = match state.db.user(ctx.uid).await {
        Ok(p) => p,
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_RENAME, &body).await;
        }
    };

    let new_path = req.path.trim_matches('/').to_string();
    let new_hash = if req.path_hash.is_empty() {
        encode_hash32(&new_path)
    } else {
        req.path_hash.clone()
    };
    let old_path = req.old_path.trim_matches('/').to_string();
    let old_hash = if req.old_path_hash.is_empty() {
        encode_hash32(&old_path)
    } else {
        req.old_path_hash.clone()
    };

    // 1. 目标路径存在有效笔记 → 431（service ErrorNoteExist 直接透出）。
    let target_sql = format!("{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? LIMIT 1");
    let target = match sqlx::query(&target_sql)
        .bind(vault_id)
        .bind(&new_hash)
        .fetch_optional(&pool)
        .await
    {
        Ok(row) => row.map(|r| NoteRow::from_row(&r)),
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_RENAME, &body).await;
        }
    };
    if let Some(t) = &target {
        if t.action != "delete" {
            let body = res_with(ERR_NOTE_EXIST, None, None);
            return send_frame(tx, ACT_NOTE_RENAME, &body).await;
        }
    }

    // 2. 旧笔记必须存在且未删除。
    let old_sql = format!(
        "{NOTE_SELECT} WHERE vault_id = ? AND path_hash = ? AND action != 'delete' LIMIT 1"
    );
    let old = match sqlx::query(&old_sql)
        .bind(vault_id)
        .bind(&old_hash)
        .fetch_optional(&pool)
        .await
    {
        Ok(row) => row.map(|r| NoteRow::from_row(&r)),
        Err(e) => {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_RENAME, &body).await;
        }
    };
    let Some(n) = old else {
        let body = res_with(ERR_NOTE_NOT_FOUND, None, None);
        return send_frame(tx, ACT_NOTE_RENAME, &body).await;
    };
    let old_content = read_content(state, ctx.uid, n.id)
        .await
        .unwrap_or_default();

    let now = now_millis();
    let now_s = now_str();

    // 3. 旧笔记标记删除 + rename=1。
    if let Err(e) = sqlx::query(
        "UPDATE note SET action = 'delete', rename = 1, client_name = ?, client_type = ?,
         client_version = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&meta.client_name)
    .bind(&meta.client)
    .bind(&meta.client_version)
    .bind(now)
    .bind(&now_s)
    .bind(n.id)
    .execute(&pool)
    .await
    {
        let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
        return send_frame(tx, ACT_NOTE_RENAME, &body).await;
    }

    // 4. 复用已删除的目标行或新建。
    let (new_id, _version, ctime, mtime, size, content_hash) = if let Some(t) = &target {
        if let Err(e) = sqlx::query(
            "UPDATE note SET action = 'create', rename = 0, path = ?, path_hash = ?,
             content_hash = ?, version = ?, mtime = ?, client_name = ?, client_type = ?,
             client_version = ?, updated_timestamp = ?, updated_at = ? WHERE id = ?",
        )
        .bind(&new_path)
        .bind(&new_hash)
        .bind(&n.content_hash)
        .bind(n.version)
        .bind(n.mtime)
        .bind(&meta.client_name)
        .bind(&meta.client)
        .bind(&meta.client_version)
        .bind(now)
        .bind(&now_s)
        .bind(t.id)
        .execute(&pool)
        .await
        {
            let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
            return send_frame(tx, ACT_NOTE_RENAME, &body).await;
        }
        if let Err(e) = write_content_file(state, ctx.uid, t.id, &old_content).await {
            return send_frame(tx, ACT_NOTE_RENAME, &err_value(&e)).await;
        }
        (t.id, n.version, t.ctime, n.mtime, t.size, n.content_hash.clone())
    } else {
        let res = sqlx::query(
            "INSERT INTO note (vault_id, action, rename, fid, path, path_hash, content, content_hash,
             content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime,
             mtime, updated_timestamp, created_at, updated_at, client_type, client_version)
             VALUES (?, 'create', 0, ?, ?, ?, '', ?, '', '', ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(vault_id)
        .bind(n.fid)
        .bind(&new_path)
        .bind(&new_hash)
        .bind(&n.content_hash)
        .bind(n.version)
        .bind(&meta.client_name)
        .bind(n.ctime)
        .bind(n.mtime)
        .bind(now)
        .bind(&now_s)
        .bind(&now_s)
        .bind(&meta.client)
        .bind(&meta.client_version)
        .execute(&pool)
        .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                let body = res_with(ERR_DB_QUERY, None, Some(e.to_string()));
                return send_frame(tx, ACT_NOTE_RENAME, &body).await;
            }
        };
        let id = res.last_insert_rowid();
        if let Err(e) = write_content_file(state, ctx.uid, id, &old_content).await {
            return send_frame(tx, ACT_NOTE_RENAME, &err_value(&e)).await;
        }
        (id, n.version, n.ctime, n.mtime, 0i64, n.content_hash.clone())
    };

    // 5. 历史归属 + 快照迁移（Go `note_service.go:772` → `Migrate` at 984）。
    //    不迁移 → 重命名后旧 note_id 的历史版本查不到（baseContent / 回滚全部失效）。
    migrate_note_history(state, ctx.uid, n.id, new_id, &pool).await;

    // 6. FTS 索引：Go `Rename`（`note_service.go:653`）里两次 `noteRepo.Update`
    //    都会 `upsertFTS`（`note_repository.go:454`），旧行与新行都要重灌。
    crate::fts::spawn_reindex(state, ctx.uid, n.id, vault_id);
    crate::fts::spawn_reindex(state, ctx.uid, new_id, vault_id);

    let mut ack = res_with(
        SUCCESS,
        Some(json!({
            "lastTime": now,
            "path": new_path.clone(),
            "pathHash": new_hash.clone(),
        })),
        None,
    );
    ack["vault"] = Value::String(req.vault.clone());
    ack["context"] = Value::String(req.context.clone());
    send_frame(tx, ACT_NOTE_RENAME_ACK, &ack).await?;

    let mut broadcast = res_with(
        SUCCESS,
        Some(json!({
            "path": new_path,
            "pathHash": new_hash,
            "contentHash": content_hash,
            "ctime": ctime,
            "mtime": mtime,
            "size": size,
            "lastTime": now,
            "oldPath": n.path,
            "oldPathHash": n.path_hash,
        })),
        None,
    );
    broadcast["vault"] = Value::String(req.vault.clone());
    let frame = format!("{ACT_NOTE_SYNC_RENAME}|{broadcast}");
    state.ws.broadcast(ctx.uid, exclude, frame).await;
    Ok(())
}

/// Rename 后的历史与快照迁移（对齐 Go `internal/service/note_service.go:984` `Migrate`）。
///
/// Go 的 `Migrate(ctx, oldNoteID, newNoteID, uid)` 依次做五件事：
/// 1. `noteRepo.UpdateSnapshot(oldNote.ContentLastSnapshot, oldNote.ContentLastSnapshotHash,
///    oldNote.Version, newNoteID, uid)`（`dao/note_repository.go:548`）——把快照写进
///    **新**笔记目录的 `snapshot.txt`，并把新行 `content_last_snapshot=''`、
///    `content_last_snapshot_hash`、`version` 对齐旧行；
/// 2. 旧行标记 `action='delete'`、`rename=1`（重命名主流程已做）；
/// 3. `shareRepo.MigrateResID`（分享记录改指向新 note_id）——**Rust 无 share 表，跳过**；
/// 4. `historyRepo.Migrate`（`dao/note_history_repository.go:265`）——
///    `UPDATE note_history SET note_id = <new> WHERE note_id = <old>`；
/// 5. `CountSizeSum`（vault 的 note_count/note_size 统计）——**Rust 未维护 vault 统计，跳过**。
///
/// 失败只记日志、不影响重命名结果（Go 也在 `go s.Migrate(...)` 里跑且只 Warn）。
async fn migrate_note_history(
    state: &AppState,
    uid: i64,
    old_id: i64,
    new_id: i64,
    pool: &sqlx::sqlite::SqlitePool,
) {
    // --- 1. UpdateSnapshot：把旧行的快照字段迁到新行 ---
    let row = match sqlx::query(
        "SELECT content_last_snapshot, content_last_snapshot_hash, version FROM note WHERE id = ? LIMIT 1",
    )
    .bind(old_id)
    .fetch_optional(pool)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(target: "fns_rust::ws", uid, old_id, new_id, error = %e,
                "Migrate: read old note snapshot failed");
            return;
        }
    };
    let snapshot: String = row.try_get("content_last_snapshot").unwrap_or_default();
    let snapshot_hash: String = row.try_get("content_last_snapshot_hash").unwrap_or_default();
    let version: i64 = row.try_get("version").unwrap_or(0);

    let snapshot_path = state.cfg().note_snapshot_path(uid, new_id);
    if let Some(parent) = snapshot_path.parent() {
        if let Err(e) = tokio::fs::create_dir_all(parent).await {
            tracing::warn!(target: "fns_rust::ws", uid, new_id, error = %e,
                "Migrate: mkdir snapshot dir failed");
            return;
        }
    }
    if let Err(e) = tokio::fs::write(&snapshot_path, snapshot.as_bytes()).await {
        tracing::warn!(target: "fns_rust::ws", uid, new_id, error = %e,
            "Migrate: write snapshot.txt failed");
        return;
    }
    if let Err(e) = sqlx::query(
        "UPDATE note SET content_last_snapshot = '', content_last_snapshot_hash = ?, version = ? WHERE id = ?",
    )
    .bind(&snapshot_hash)
    .bind(version)
    .bind(new_id)
    .execute(pool)
    .await
    {
        tracing::warn!(target: "fns_rust::ws", uid, new_id, error = %e,
            "Migrate: update new note snapshot fields failed");
        return;
    }

    // --- 2. 历史记录归属迁移（关键：不迁移则重命名后历史查不到） ---
    let history_pool = match state.db.history(uid).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(target: "fns_rust::ws", uid, error = %e,
                "Migrate: open history db failed");
            return;
        }
    };
    if let Err(e) = sqlx::query("UPDATE note_history SET note_id = ? WHERE note_id = ?")
        .bind(new_id)
        .bind(old_id)
        .execute(&history_pool)
        .await
    {
        tracing::warn!(target: "fns_rust::ws", uid, old_id, new_id, error = %e,
            "Migrate: failed to migrate note history records");
    }
}

/// 查 vault.id（仅已存在），缺失回 420。
pub(crate) async fn lookup_vault(state: &AppState, uid: i64, name: &str) -> Result<i64, FnsError> {
    let pool = state
        .db
        .vault(uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let row = sqlx::query("SELECT id FROM vault WHERE vault = ? AND is_deleted = 0")
        .bind(name)
        .fetch_optional(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    row.map(|r| r.get("id"))
        .ok_or_else(|| FnsError::new(ERR_VAULT_NOT_FOUND))
}

/// 查 vault.id，缺失则创建（对齐 Go `VaultService.GetOrCreate`）。
pub(crate) async fn ensure_vault(state: &AppState, uid: i64, name: &str) -> Result<i64, FnsError> {
    match lookup_vault(state, uid, name).await {
        Ok(id) => Ok(id),
        Err(e) if e.code == ERR_VAULT_NOT_FOUND => {
            let pool = state
                .db
                .vault(uid)
                .await
                .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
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
            .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
            Ok(res.last_insert_rowid())
        }
        Err(e) => Err(e),
    }
}

async fn write_content_file(
    state: &AppState,
    uid: i64,
    note_id: i64,
    content: &str,
) -> Result<(), FnsError> {
    let path = state.cfg().note_content_path(uid, note_id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| FnsError::with_details(ERR_SERVER_INTERNAL, format!("mkdir: {e}")))?;
    }
    tokio::fs::write(&path, content.as_bytes())
        .await
        .map_err(|e| FnsError::with_details(ERR_SERVER_INTERNAL, format!("write content: {e}")))?;
    Ok(())
}
