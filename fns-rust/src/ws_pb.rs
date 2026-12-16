//! pv2 protobuf（`pb` 二进制帧）编解码：WSMessage 信封 + 按 action 分派的 typed 消息。
//!
//! 对端权威实现：Go 服务端 `sources/server/internal/proto/v1/sync.proto`（76 个 message）
//! 与 `internal/routers/websocket_router/protobuf_mapper.go` 的
//! `EnSendDTOToProtobuf` / `DeReceiveProtobufToDTO` / `DeReceivePacket`，
//! 以及插件 `src/pb/protobuf_mapper.ts`（与 Go 逐项镜像）。
//!
//! 实现方式（可行性结论，2026-12-12）：
//! - 开发/构建机均无 `protoc`/`go`，`~/.cargo` registry 缓存里
//!   无 `prost*`；网络可达（GitHub release / crates.io 均通），prost + protoc 下载路线可行，
//!   但 `prost-build` 会让每次构建依赖 `protoc` 在构建机就位，且需新增 prost 运行时依赖。
//!   本模块改用**零依赖的手写 wire 编解码**：字段表直接转写自 `sync.proto`
//!   （字段号与类型逐项对照，见下方 [`fields_for`]），编解码只处理该 proto 实际用到的
//!   类型（string / bool / int32 / int64 / repeated message），构建期与运行期都不需要
//!   protoc/prost，离线可构建。
//! - proto3 语义：标量零值不落线；未知字段按 wire type 跳过；int32/int64 负数按
//!   符号扩展的 10 字节 varint 编码；repeated message 每元素一个 length-delim 字段。
//!
//! 覆盖（与 Go `protobuf_mapper.go` 及插件 `protobuf_mapper.ts` 的 switch 一一对应）：
//! - 上行解码 27 个 action（见 [`uplink_message`]）；
//! - 下行编码 38 个 typed action（见 [`downlink_message`]）+ `SettingSyncClear`（空载荷）；
//!   其余下行 action（`NoteSyncBatchAck` 等）走 Go 同款 fallback：内层 data 为 JSON 字节，
//!   外层仍是 pb 信封，插件 `deReceiveProtobufToDTO` 的 default 分支以 JSON 解内层。
//! - 全部 76 个 message 的字段表都在 [`fields_for`] 中（含仅作嵌套类型的
//!   `HistoricalVersion`、`WSResponse` 的对应结构由手写信封代码处理）。

use serde_json::{json, Map, Value};

/// `pb` 二进制帧前缀（2 字节 ASCII），与 Go `EnSendDTOToProtobuf` 及插件常量一致。
pub const PB_PREFIX: &[u8] = b"pb";

// ---------------------------------------------------------------------------
// wire 原语
// ---------------------------------------------------------------------------

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        let byte = *buf
            .get(*pos)
            .ok_or_else(|| "protobuf: varint truncated".to_string())?;
        *pos += 1;
        if shift == 63 {
            // 最后一个合法字节只允许贡献最低 1 bit。
            if byte > 1 {
                return Err("protobuf: varint overflow".to_string());
            }
            result |= (byte as u64) << shift;
            return Ok(result);
        }
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 63 {
            return Err("protobuf: varint too long".to_string());
        }
    }
}

fn encode_tag(field: u32, wire: u32, out: &mut Vec<u8>) {
    encode_varint(((field as u64) << 3) | wire as u64, out);
}

fn encode_len_delim(field: u32, payload: &[u8], out: &mut Vec<u8>) {
    encode_tag(field, 2, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// 读取一个 length-delim 字段内容（假定 wire type 已确认为 2）。
fn read_len_delim<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = decode_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| "protobuf: length-delimited field overruns buffer".to_string())?;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

/// 按 wire type 跳过一个字段值（未知字段 / 已知字段 wire type 不符时）。
fn skip_field(buf: &[u8], pos: &mut usize, wire: u32) -> Result<(), String> {
    match wire {
        0 => {
            decode_varint(buf, pos)?;
        }
        1 => {
            if buf.len() - *pos < 8 {
                return Err("protobuf: 64-bit field truncated".to_string());
            }
            *pos += 8;
        }
        2 => {
            read_len_delim(buf, pos)?;
        }
        5 => {
            if buf.len() - *pos < 4 {
                return Err("protobuf: 32-bit field truncated".to_string());
            }
            *pos += 4;
        }
        other => return Err(format!("protobuf: unsupported wire type {other}")),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 字段表（转写自 sync.proto，字段号/名称/类型逐项对照）
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Str,
    Bool,
    I32,
    I64,
    /// 单值 message（本 proto 实际无此形态，保留以备扩展）。
    #[allow(dead_code)]
    Msg(&'static str),
    /// repeated message。
    Rep(&'static str),
}

struct Fd {
    n: u32,
    name: &'static str,
    k: Kind,
}

macro_rules! fd {
    ($n:expr, $name:expr, $k:expr) => {
        Fd {
            n: $n,
            name: $name,
            k: $k,
        }
    };
}

use Kind::{Bool as B, I32 as I32K, I64 as I64K, Rep as R, Str as S};

const WS_RESPONSE_FIELDS: &[Fd] = &[
    fd!(1, "code", I32K),
    fd!(2, "status", B),
    fd!(3, "message", S),
    // field 4 = data (bytes)，由信封代码单独处理，不进通用字段表。
    fd!(5, "details", S),
    fd!(6, "vault", S),
    fd!(7, "context", S),
    fd!(8, "pageIndex", I32K),
];

fn fields_for(msg: &str) -> Option<&'static [Fd]> {
    Some(match msg {
        // --- envelope / client info ---
        "HistoricalVersion" => &[
            fd!(1, "version", S),
            fd!(2, "changelogContent", S),
        ][..],
        "ClientInfoMessage" => &[
            fd!(1, "name", S),
            fd!(2, "version", S),
            fd!(3, "type", S),
            fd!(4, "isDesktop", B),
            fd!(5, "isMobile", B),
            fd!(6, "isPhone", B),
            fd!(7, "isTablet", B),
            fd!(8, "isMacOS", B),
            fd!(9, "isWin", B),
            fd!(10, "isLinux", B),
            fd!(11, "offlineSyncStrategy", S),
            fd!(12, "protobuf", B),
        ][..],
        "CheckVersionInfo" => &[
            fd!(1, "githubAvailable", B),
            fd!(2, "versionIsNew", B),
            fd!(3, "versionNewName", S),
            fd!(4, "versionNewLink", S),
            fd!(5, "versionNewChangelog", S),
            fd!(6, "versionNewChangelogContent", S),
            fd!(7, "versionHistory", R("HistoricalVersion")),
            fd!(8, "pluginVersionIsNew", B),
            fd!(9, "pluginVersionNewName", S),
            fd!(10, "pluginVersionNewLink", S),
            fd!(11, "pluginVersionNewChangelog", S),
            fd!(12, "pluginVersionNewChangelogContent", S),
            fd!(13, "pluginVersionHistory", R("HistoricalVersion")),
            fd!(14, "syncUpChunkNum", I32K),
            fd!(15, "syncDownChunkNum", I32K),
            fd!(16, "pipelineWindowUp", I32K),
            fd!(17, "pipelineWindowDown", I32K),
        ][..],
        // --- note requests ---
        "NoteSyncCheckRequest" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "contentHash", S),
            fd!(4, "mtime", I64K),
            fd!(5, "ctime", I64K),
        ][..],
        "NoteSyncDelNote" => &[fd!(1, "path", S), fd!(2, "pathHash", S)][..],
        "NoteSyncRequest" => &[
            fd!(1, "context", S),
            fd!(2, "vault", S),
            fd!(3, "lastTime", I64K),
            fd!(4, "notes", R("NoteSyncCheckRequest")),
            fd!(5, "delNotes", R("NoteSyncDelNote")),
            fd!(6, "missingNotes", R("NoteSyncDelNote")),
            fd!(7, "batchIndex", I32K),
            fd!(8, "totalBatches", I32K),
        ][..],
        "NoteModifyOrCreateRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "baseHash", S),
            fd!(5, "baseHashMissing", B),
            fd!(6, "content", S),
            fd!(7, "contentHash", S),
            fd!(8, "ctime", I64K),
            fd!(9, "mtime", I64K),
            fd!(10, "createOnly", B),
            fd!(11, "context", S),
            fd!(12, "isConflictResolved", B),
        ][..],
        "NoteUpdateCheckRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "contentHash", S),
            fd!(5, "ctime", I64K),
            fd!(6, "mtime", I64K),
        ][..],
        "NoteDeleteRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "context", S),
        ][..],
        "NoteRenameRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "oldPath", S),
            fd!(5, "oldPathHash", S),
            fd!(6, "context", S),
        ][..],
        "NoteGetRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "isRecycle", B),
        ][..],
        // --- note responses ---
        "NoteSyncModifyMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "content", S),
            fd!(4, "contentHash", S),
            fd!(5, "ctime", I64K),
            fd!(6, "mtime", I64K),
            fd!(7, "lastTime", I64K),
        ][..],
        "NoteSyncDeleteMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "size", I64K),
            fd!(6, "lastTime", I64K),
        ][..],
        "NoteSyncRenameMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "contentHash", S),
            fd!(4, "ctime", I64K),
            fd!(5, "mtime", I64K),
            fd!(6, "size", I64K),
            fd!(7, "oldPath", S),
            fd!(8, "oldPathHash", S),
            fd!(9, "lastTime", I64K),
        ][..],
        "NoteSyncMtimeMessage" => &[
            fd!(1, "path", S),
            fd!(2, "ctime", I64K),
            fd!(3, "mtime", I64K),
            fd!(4, "lastTime", I64K),
        ][..],
        "NoteSyncEndMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "needUploadCount", I64K),
            fd!(3, "needModifyCount", I64K),
            fd!(4, "needSyncMtimeCount", I64K),
            fd!(5, "needDeleteCount", I64K),
        ][..],
        "NoteSyncNeedPushMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "serverContent", S),
            fd!(4, "baseContent", S),
            fd!(5, "serverHash", S),
        ][..],
        "NoteModifyAckMessage" | "NoteRenameAckMessage" | "NoteDeleteAckMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
        ][..],
        // --- file requests ---
        "FileSyncRequest" => &[
            fd!(1, "context", S),
            fd!(2, "vault", S),
            fd!(3, "lastTime", I64K),
            fd!(4, "files", R("FileSyncCheckRequest")),
            fd!(5, "delFiles", R("FileSyncDelFile")),
            fd!(6, "missingFiles", R("FileSyncDelFile")),
            fd!(7, "batchIndex", I32K),
            fd!(8, "totalBatches", I32K),
        ][..],
        "FileSyncCheckRequest" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "contentHash", S),
            fd!(4, "size", I64K),
            fd!(5, "mtime", I64K),
            fd!(6, "ctime", I64K),
        ][..],
        "FileSyncDelFile" => &[fd!(1, "path", S), fd!(2, "pathHash", S)][..],
        "FileUploadCheckRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "contentHash", S),
            fd!(5, "size", I64K),
            fd!(6, "ctime", I64K),
            fd!(7, "mtime", I64K),
            fd!(8, "context", S),
        ][..],
        "FileDeleteRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "context", S),
        ][..],
        "FileRenameRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "oldPath", S),
            fd!(5, "oldPathHash", S),
            fd!(6, "context", S),
        ][..],
        "FileChunkDownloadRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "sessionId", S),
            fd!(5, "chunkIndex", I64K),
            fd!(6, "context", S),
        ][..],
        "FileGetRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "isRecycle", B),
            fd!(5, "context", S),
        ][..],
        // --- file responses ---
        "FileSyncModifyMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "contentHash", S),
            fd!(4, "size", I64K),
            fd!(5, "ctime", I64K),
            fd!(6, "mtime", I64K),
            fd!(7, "lastTime", I64K),
        ][..],
        "FileSyncDeleteMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "size", I64K),
            fd!(6, "lastTime", I64K),
        ][..],
        "FileSyncRenameMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "contentHash", S),
            fd!(4, "ctime", I64K),
            fd!(5, "mtime", I64K),
            fd!(6, "size", I64K),
            fd!(7, "lastTime", I64K),
            fd!(8, "oldPath", S),
            fd!(9, "oldPathHash", S),
        ][..],
        "FileSyncMtimeMessage" => &[
            fd!(1, "path", S),
            fd!(2, "ctime", I64K),
            fd!(3, "mtime", I64K),
            fd!(4, "lastTime", I64K),
        ][..],
        "FileSyncEndMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "needUploadCount", I64K),
            fd!(3, "needModifyCount", I64K),
            fd!(4, "needSyncMtimeCount", I64K),
            fd!(5, "needDeleteCount", I64K),
        ][..],
        "FileSyncUploadMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "sessionId", S),
            fd!(4, "chunkSize", I64K),
        ][..],
        "FileSyncDownloadMessage" => &[
            fd!(1, "path", S),
            fd!(2, "contentHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "sessionId", S),
            fd!(6, "chunkSize", I64K),
            fd!(7, "totalChunks", I64K),
            fd!(8, "size", I64K),
        ][..],
        "FileRenameAckMessage" | "FileUploadAckMessage" | "FileDeleteAckMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
        ][..],
        // --- setting requests ---
        "SettingSyncRequest" => &[
            fd!(1, "context", S),
            fd!(2, "vault", S),
            fd!(3, "lastTime", I64K),
            fd!(4, "settings", R("SettingSyncCheckRequest")),
            fd!(5, "delSettings", R("SettingSyncDelSetting")),
            fd!(6, "missingSettings", R("SettingSyncDelSetting")),
            fd!(7, "batchIndex", I32K),
            fd!(8, "totalBatches", I32K),
        ][..],
        "SettingSyncCheckRequest" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "contentHash", S),
            fd!(4, "mtime", I64K),
        ][..],
        "SettingSyncDelSetting" => &[fd!(1, "path", S), fd!(2, "pathHash", S)][..],
        "SettingModifyOrCreateRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "content", S),
            fd!(5, "contentHash", S),
            fd!(6, "ctime", I64K),
            fd!(7, "mtime", I64K),
            fd!(8, "context", S),
        ][..],
        "SettingUpdateCheckRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "contentHash", S),
            fd!(5, "ctime", I64K),
            fd!(6, "mtime", I64K),
        ][..],
        "SettingDeleteRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "context", S),
        ][..],
        "SettingGetRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
        ][..],
        "SettingClearRequest" => &[fd!(1, "vault", S)][..],
        // --- setting responses ---
        "SettingSyncModifyMessage" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "content", S),
            fd!(5, "contentHash", S),
            fd!(6, "ctime", I64K),
            fd!(7, "mtime", I64K),
            fd!(8, "lastTime", I64K),
        ][..],
        "SettingSyncDeleteMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "lastTime", I64K),
        ][..],
        "SettingSyncMtimeMessage" => &[
            fd!(1, "path", S),
            fd!(2, "ctime", I64K),
            fd!(3, "mtime", I64K),
            fd!(4, "lastTime", I64K),
        ][..],
        "SettingSyncEndMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "needUploadCount", I64K),
            fd!(3, "needModifyCount", I64K),
            fd!(4, "needSyncMtimeCount", I64K),
            fd!(5, "needDeleteCount", I64K),
        ][..],
        "SettingSyncNeedUploadMessage" => &[fd!(1, "path", S)][..],
        "SettingModifyAckMessage" | "SettingDeleteAckMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
        ][..],
        // --- folder requests ---
        "FolderSyncCheckRequest" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "mtime", I64K),
        ][..],
        "FolderSyncDelFolder" => &[fd!(1, "path", S), fd!(2, "pathHash", S)][..],
        "FolderSyncRequest" => &[
            fd!(1, "context", S),
            fd!(2, "vault", S),
            fd!(3, "lastTime", I64K),
            fd!(4, "folders", R("FolderSyncCheckRequest")),
            fd!(5, "delFolders", R("FolderSyncDelFolder")),
            fd!(6, "missingFolders", R("FolderSyncDelFolder")),
            fd!(7, "batchIndex", I32K),
            fd!(8, "totalBatches", I32K),
        ][..],
        "FolderCreateRequest" | "FolderDeleteRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "context", S),
        ][..],
        "FolderRenameRequest" => &[
            fd!(1, "vault", S),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
            fd!(4, "oldPath", S),
            fd!(5, "oldPathHash", S),
            fd!(6, "context", S),
        ][..],
        // --- folder responses ---
        "FolderSyncModifyMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "lastTime", I64K),
        ][..],
        "FolderSyncDeleteMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "lastTime", I64K),
        ][..],
        "FolderSyncRenameMessage" => &[
            fd!(1, "path", S),
            fd!(2, "pathHash", S),
            fd!(3, "ctime", I64K),
            fd!(4, "mtime", I64K),
            fd!(5, "oldPath", S),
            fd!(6, "oldPathHash", S),
            fd!(7, "lastTime", I64K),
        ][..],
        "FolderSyncEndMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "needModifyCount", I64K),
            fd!(3, "needDeleteCount", I64K),
        ][..],
        "FolderModifyAckMessage" | "FolderDeleteAckMessage" | "FolderRenameAckMessage" => &[
            fd!(1, "lastTime", I64K),
            fd!(2, "path", S),
            fd!(3, "pathHash", S),
        ][..],
        // --- sync page messages ---
        "NoteSyncPageMessage" | "FileSyncPageMessage" | "SettingSyncPageMessage"
        | "FolderSyncPageMessage" => &[
            // field 1 在 proto 中不存在（历史保留），直接从 2 开始。
            fd!(2, "pageIndex", I32K),
            fd!(3, "pageSize", I32K),
            fd!(4, "totalCount", I32K),
            fd!(5, "isLast", B),
        ][..],
        "NoteSyncPageAckRequest" | "FileSyncPageAckRequest" | "SettingSyncPageAckRequest"
        | "FolderSyncPageAckRequest" => &[
            fd!(1, "context", S),
            fd!(2, "vault", S),
            fd!(3, "pageIndex", I32K),
        ][..],
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// action -> message 映射（与 Go protobuf_mapper.go / 插件 protobuf_mapper.ts 对照）
// ---------------------------------------------------------------------------

/// 上行 action（插件 → 服务端）对应的 typed message 名。
fn uplink_message(action: &str) -> Option<&'static str> {
    Some(match action {
        "ClientInfo" => "ClientInfoMessage",
        "NoteSync" => "NoteSyncRequest",
        "NoteModify" => "NoteModifyOrCreateRequest",
        "NoteCheck" => "NoteUpdateCheckRequest",
        "NoteDelete" => "NoteDeleteRequest",
        "NoteRename" => "NoteRenameRequest",
        "NoteRePush" => "NoteGetRequest",
        "FileSync" => "FileSyncRequest",
        "FileUploadCheck" => "FileUploadCheckRequest",
        "FileDelete" => "FileDeleteRequest",
        "FileRename" => "FileRenameRequest",
        "FileChunkDownload" => "FileChunkDownloadRequest",
        "FileRePush" => "FileGetRequest",
        "SettingSync" => "SettingSyncRequest",
        "SettingModify" => "SettingModifyOrCreateRequest",
        "SettingCheck" => "SettingUpdateCheckRequest",
        "SettingDelete" => "SettingDeleteRequest",
        "SettingClear" => "SettingClearRequest",
        "SettingRePush" => "SettingGetRequest",
        "FolderSync" => "FolderSyncRequest",
        "FolderModify" => "FolderCreateRequest",
        "FolderDelete" => "FolderDeleteRequest",
        "FolderRename" => "FolderRenameRequest",
        "NoteSyncPageAck" => "NoteSyncPageAckRequest",
        "FileSyncPageAck" => "FileSyncPageAckRequest",
        "SettingSyncPageAck" => "SettingSyncPageAckRequest",
        "FolderSyncPageAck" => "FolderSyncPageAckRequest",
        _ => return None,
    })
}

/// 下行 action（服务端 → 插件）对应的 typed message 名。
fn downlink_message(action: &str) -> Option<&'static str> {
    Some(match action {
        "ClientInfo" => "CheckVersionInfo",
        "NoteSyncModify" => "NoteSyncModifyMessage",
        "NoteSyncDelete" => "NoteSyncDeleteMessage",
        "NoteSyncRename" => "NoteSyncRenameMessage",
        "NoteSyncMtime" => "NoteSyncMtimeMessage",
        "NoteSyncEnd" => "NoteSyncEndMessage",
        "NoteSyncNeedPush" => "NoteSyncNeedPushMessage",
        "NoteModifyAck" => "NoteModifyAckMessage",
        "NoteRenameAck" => "NoteRenameAckMessage",
        "NoteDeleteAck" => "NoteDeleteAckMessage",
        "FileSyncUpdate" => "FileSyncModifyMessage",
        "FileSyncDelete" => "FileSyncDeleteMessage",
        "FileSyncRename" => "FileSyncRenameMessage",
        "FileSyncMtime" => "FileSyncMtimeMessage",
        "FileSyncEnd" => "FileSyncEndMessage",
        "FileUpload" => "FileSyncUploadMessage",
        "FileSyncChunkDownload" => "FileSyncDownloadMessage",
        "FileRenameAck" => "FileRenameAckMessage",
        "FileUploadAck" => "FileUploadAckMessage",
        "FileDeleteAck" => "FileDeleteAckMessage",
        "SettingSyncModify" => "SettingSyncModifyMessage",
        "SettingSyncDelete" => "SettingSyncDeleteMessage",
        "SettingSyncMtime" => "SettingSyncMtimeMessage",
        "SettingSyncEnd" => "SettingSyncEndMessage",
        "SettingSyncNeedUpload" => "SettingSyncNeedUploadMessage",
        "SettingModifyAck" => "SettingModifyAckMessage",
        "SettingDeleteAck" => "SettingDeleteAckMessage",
        "FolderSyncModify" => "FolderSyncModifyMessage",
        "FolderSyncDelete" => "FolderSyncDeleteMessage",
        "FolderSyncRename" => "FolderSyncRenameMessage",
        "FolderSyncEnd" => "FolderSyncEndMessage",
        "FolderModifyAck" => "FolderModifyAckMessage",
        "FolderDeleteAck" => "FolderDeleteAckMessage",
        "FolderRenameAck" => "FolderRenameAckMessage",
        "NoteSyncPage" => "NoteSyncPageMessage",
        "FileSyncPage" => "FileSyncPageMessage",
        "SettingSyncPage" => "SettingSyncPageMessage",
        "FolderSyncPage" => "FolderSyncPageMessage",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// 通用 message <-> Value 编解码
// ---------------------------------------------------------------------------

fn expected_wire(k: Kind) -> u32 {
    match k {
        Kind::Str | Kind::Msg(_) | Kind::Rep(_) => 2,
        Kind::Bool | Kind::I32 | Kind::I64 => 0,
    }
}

fn decode_message(msg: &str, buf: &[u8]) -> Result<Value, String> {
    let fields = fields_for(msg).ok_or_else(|| format!("unknown protobuf message {msg}"))?;
    let mut obj = Map::new();
    // 预填零值：与插件 `toObject(..., {defaults: true})` 及 Go DTO 零值一致，
    // 使解码结果与文本路径 JSON 同形（wire 上省略的零值在 Value 里显式为 0/false/""）。
    for fd in fields {
        let default = match fd.k {
            Kind::Str => Value::String(String::new()),
            Kind::Bool => Value::Bool(false),
            Kind::I32 | Kind::I64 => json!(0),
            Kind::Msg(_) => Value::Object(Map::new()),
            Kind::Rep(_) => Value::Array(Vec::new()),
        };
        obj.insert(fd.name.to_string(), default);
    }
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let num = (tag >> 3) as u32;
        let wire = (tag & 7) as u32;
        let Some(fd) = fields.iter().find(|f| f.n == num) else {
            skip_field(buf, &mut pos, wire)?;
            continue;
        };
        if wire != expected_wire(fd.k) {
            return Err(format!(
                "protobuf: field {msg}.{}:{} wire type {wire}, want {}",
                fd.n,
                fd.name,
                expected_wire(fd.k)
            ));
        }
        match fd.k {
            Kind::Str => {
                let raw = read_len_delim(buf, &mut pos)?;
                let s = std::str::from_utf8(raw)
                    .map_err(|_| format!("protobuf: field {}.{} is not valid UTF-8", msg, fd.name))?;
                obj.insert(fd.name.to_string(), Value::String(s.to_string()));
            }
            Kind::Bool => {
                let v = decode_varint(buf, &mut pos)?;
                obj.insert(fd.name.to_string(), Value::Bool(v != 0));
            }
            Kind::I32 => {
                let v = decode_varint(buf, &mut pos)?;
                obj.insert(fd.name.to_string(), json!((v as i32) as i64));
            }
            Kind::I64 => {
                let v = decode_varint(buf, &mut pos)?;
                obj.insert(fd.name.to_string(), json!(v as i64));
            }
            Kind::Msg(inner) => {
                let raw = read_len_delim(buf, &mut pos)?;
                obj.insert(fd.name.to_string(), decode_message(inner, raw)?);
            }
            Kind::Rep(inner) => {
                let raw = read_len_delim(buf, &mut pos)?;
                let item = decode_message(inner, raw)?;
                match obj.entry(fd.name.to_string()).or_insert_with(|| Value::Array(Vec::new())) {
                    Value::Array(arr) => arr.push(item),
                    _ => unreachable!("repeated field must hold an array"),
                }
            }
        }
    }
    Ok(Value::Object(obj))
}

fn val_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn val_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().map(|u| u as i64))
            .or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().map(|f| f as i64)),
        _ => None,
    }
}

fn encode_message(msg: &str, data: &Value) -> Result<Vec<u8>, String> {
    let fields = fields_for(msg).ok_or_else(|| format!("unknown protobuf message {msg}"))?;
    let Some(obj) = data.as_object() else {
        return Err(format!("protobuf: {msg} payload is not an object"));
    };
    let mut out = Vec::new();
    for fd in fields {
        let Some(v) = obj.get(fd.name) else { continue };
        if v.is_null() {
            continue;
        }
        match fd.k {
            Kind::Str => {
                if let Some(s) = val_str(v) {
                    if !s.is_empty() {
                        encode_len_delim(fd.n, s.as_bytes(), &mut out);
                    }
                }
            }
            Kind::Bool => {
                if v.as_bool() == Some(true) {
                    encode_tag(fd.n, 0, &mut out);
                    encode_varint(1, &mut out);
                }
            }
            Kind::I32 => {
                if let Some(i) = val_i64(v) {
                    let i32v = i as i32;
                    if i32v != 0 {
                        encode_tag(fd.n, 0, &mut out);
                        encode_varint((i32v as i64) as u64, &mut out);
                    }
                }
            }
            Kind::I64 => {
                if let Some(i) = val_i64(v) {
                    if i != 0 {
                        encode_tag(fd.n, 0, &mut out);
                        encode_varint(i as u64, &mut out);
                    }
                }
            }
            Kind::Msg(inner) => {
                let payload = encode_message(inner, v)?;
                encode_len_delim(fd.n, &payload, &mut out);
            }
            Kind::Rep(inner) => {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        let payload = encode_message(inner, item)?;
                        encode_len_delim(fd.n, &payload, &mut out);
                    }
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// WSMessage 信封
// ---------------------------------------------------------------------------

fn decode_envelope(buf: &[u8]) -> Result<(String, Vec<u8>), String> {
    let mut action = String::new();
    let mut data: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let (num, wire) = ((tag >> 3) as u32, (tag & 7) as u32);
        match (num, wire) {
            (1, 2) => {
                let raw = read_len_delim(buf, &mut pos)?;
                action = std::str::from_utf8(raw)
                    .map_err(|_| "protobuf: WSMessage.type is not valid UTF-8".to_string())?
                    .to_string();
            }
            (2, 2) => {
                data = read_len_delim(buf, &mut pos)?.to_vec();
            }
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok((action, data))
}

/// 解码一帧上行 pb 载荷（`pb` 前缀之后的字节）→ `(action, dispatch 载荷字符串)`。
///
/// 已知 action：typed 解码为 JSON 对象字符串，与文本路径的 `Action|JSON` 载荷完全同形。
/// 未知 action：镜像插件/Go 的 JSON fallback——内层是合法 JSON 时用其原文，
/// 否则按原始 UTF-8 字符串透传（如 pb 的 Authorization 裸 token 场景），再否则报错。
pub fn decode_request_frame(rest: &[u8]) -> Result<(String, String), String> {
    let (action, inner) = decode_envelope(rest)?;
    if action.is_empty() {
        return Err("protobuf: WSMessage.type is empty".to_string());
    }
    if let Some(msg) = uplink_message(&action) {
        let value = decode_message(msg, &inner)?;
        return Ok((action, value.to_string()));
    }
    if inner.is_empty() {
        return Ok((action, "{}".to_string()));
    }
    if let Ok(text) = std::str::from_utf8(&inner) {
        if serde_json::from_str::<Value>(text).is_ok() {
            return Ok((action, text.to_string()));
        }
        return Ok((action, text.to_string()));
    }
    Err(format!("protobuf: unknown action {action} with non-UTF8 payload"))
}

/// WSResponse 解析结果（下行信封字段，`data` 保持原始内层字节）。
struct ResponseEnvelope {
    code: i32,
    status: bool,
    message: String,
    data: Vec<u8>,
    details: String,
    vault: String,
    context: String,
    page_index: i32,
}

fn decode_ws_response(buf: &[u8]) -> Result<ResponseEnvelope, String> {
    let mut env = ResponseEnvelope {
        code: 0,
        status: false,
        message: String::new(),
        data: Vec::new(),
        details: String::new(),
        vault: String::new(),
        context: String::new(),
        page_index: 0,
    };
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let (num, wire) = ((tag >> 3) as u32, (tag & 7) as u32);
        match (num, wire) {
            (1, 0) => env.code = decode_varint(buf, &mut pos)? as i32,
            (2, 0) => env.status = decode_varint(buf, &mut pos)? != 0,
            (3, 2) => {
                let raw = read_len_delim(buf, &mut pos)?;
                env.message = String::from_utf8_lossy(raw).into_owned();
            }
            (4, 2) => env.data = read_len_delim(buf, &mut pos)?.to_vec(),
            (5, 2) => {
                let raw = read_len_delim(buf, &mut pos)?;
                env.details = String::from_utf8_lossy(raw).into_owned();
            }
            (6, 2) => {
                let raw = read_len_delim(buf, &mut pos)?;
                env.vault = String::from_utf8_lossy(raw).into_owned();
            }
            (7, 2) => {
                let raw = read_len_delim(buf, &mut pos)?;
                env.context = String::from_utf8_lossy(raw).into_owned();
            }
            (8, 0) => env.page_index = decode_varint(buf, &mut pos)? as i32,
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }
    Ok(env)
}

/// 编码一帧下行 pb 响应（`pb` 前缀 + WSMessage{type, data=WSResponse}）。
///
/// `body` 是与文本路径相同的 Res 信封 `Value`（`code/status/message/data/details/vault/context`）：
/// - `data` 为对象且 action 在下行 typed 映射内 → 按对应 message 编码；
/// - `SettingSyncClear` → 内层空字节（Go 显式 case 与插件 `return null` 对齐）；
/// - 其余情形（未知 action，或 typed action 但 data 非对象）→ Go fallback：
///   内层为 `data` 的 JSON 字节（无 data 时为空）。
/// - 信封 `pageIndex`（字段 8，1-based）：`*SyncPage` 元数据帧取
///   `data.pageIndex + 1`；顶层 `pageIndex` 若存在（当前 Rust 不产生）优先透传。
///   页内明细消息当前无顶层 pageIndex，不填（与 JSON 路径现状一致，插件回落旧路径归账）。
pub fn encode_response_frame(action: &str, body: &Value) -> Result<Vec<u8>, String> {
    let code = body.get("code").and_then(val_i64).unwrap_or(0) as i32;
    let status = body
        .get("status")
        .and_then(|v| v.as_bool())
        .unwrap_or(code > 0 && code < 300);
    let message = body.get("message").and_then(val_str).unwrap_or_default();
    let details = body.get("details").and_then(val_str).unwrap_or_default();
    let vault = body.get("vault").and_then(val_str).unwrap_or_default();
    let context = body.get("context").and_then(val_str).unwrap_or_default();

    let data = body.get("data");
    let inner: Vec<u8> = if action == "SettingSyncClear" {
        Vec::new()
    } else if let (Some(msg), Some(d)) = (downlink_message(action), data) {
        if d.is_object() {
            encode_message(msg, d)?
        } else if d.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(d).map_err(|e| e.to_string())?
        }
    } else {
        match data {
            Some(d) if !d.is_null() => serde_json::to_vec(d).map_err(|e| e.to_string())?,
            _ => Vec::new(),
        }
    };

    let page_index: i32 = if let Some(pi) = body.get("pageIndex").and_then(val_i64) {
        pi as i32
    } else if matches!(
        action,
        "NoteSyncPage" | "FileSyncPage" | "SettingSyncPage" | "FolderSyncPage"
    ) {
        data.and_then(|d| d.get("pageIndex"))
            .and_then(val_i64)
            .map(|p| p as i32 + 1)
            .unwrap_or(0)
    } else {
        0
    };

    // WSResponse（字段升序；proto3 零值省略）。
    let mut resp = Vec::new();
    if code != 0 {
        encode_tag(1, 0, &mut resp);
        encode_varint((code as i64) as u64, &mut resp);
    }
    if status {
        encode_tag(2, 0, &mut resp);
        encode_varint(1, &mut resp);
    }
    if !message.is_empty() {
        encode_len_delim(3, message.as_bytes(), &mut resp);
    }
    if !inner.is_empty() {
        encode_len_delim(4, &inner, &mut resp);
    }
    if !details.is_empty() {
        encode_len_delim(5, details.as_bytes(), &mut resp);
    }
    if !vault.is_empty() {
        encode_len_delim(6, vault.as_bytes(), &mut resp);
    }
    if !context.is_empty() {
        encode_len_delim(7, context.as_bytes(), &mut resp);
    }
    if page_index != 0 {
        encode_tag(8, 0, &mut resp);
        encode_varint((page_index as i64) as u64, &mut resp);
    }

    // WSMessage{type: action, data: resp} + "pb" 前缀。
    let mut envelope = Vec::new();
    if !action.is_empty() {
        encode_len_delim(1, action.as_bytes(), &mut envelope);
    }
    if !resp.is_empty() {
        encode_len_delim(2, &resp, &mut envelope);
    }
    let mut out = Vec::with_capacity(2 + envelope.len());
    out.extend_from_slice(PB_PREFIX);
    out.extend_from_slice(&envelope);
    Ok(out)
}

/// 解码一帧下行 pb 响应（完整帧，含 `pb` 前缀）→ `(action, Res 信封 Value)`。
///
/// 形状与文本路径一致：`{code,status,message,data?,details?,vault?,context?,pageIndex?}`，
/// 其中 `data` 已按该 action 的 typed message 解码（未知 action 时为内层 JSON，
/// 与插件 `deReceiveProtobufToDTO` 的 fallback 行为一致）。供集成测试与排障使用。
pub fn decode_response_frame(frame: &[u8]) -> Result<(String, Value), String> {
    let rest = frame
        .strip_prefix(PB_PREFIX)
        .ok_or_else(|| "protobuf: frame missing pb prefix".to_string())?;
    let (action, resp_bytes) = decode_envelope(rest)?;
    let env = decode_ws_response(&resp_bytes)?;
    let mut obj = Map::new();
    obj.insert("code".to_string(), json!(env.code));
    obj.insert("status".to_string(), Value::Bool(env.status));
    obj.insert("message".to_string(), Value::String(env.message));
    if env.data.is_empty() {
        obj.insert("data".to_string(), Value::Null);
    } else if let Some(msg) = downlink_message(&action) {
        match decode_message(msg, &env.data) {
            Ok(v) => {
                obj.insert("data".to_string(), v);
            }
            Err(_) => match serde_json::from_slice::<Value>(&env.data) {
                Ok(v) => {
                    obj.insert("data".to_string(), v);
                }
                Err(_) => {
                    obj.insert("data".to_string(), Value::Null);
                }
            },
        }
    } else {
        let v: Value = serde_json::from_slice(&env.data)
            .map_err(|e| format!("protobuf: response data is neither typed nor JSON: {e}"))?;
        obj.insert("data".to_string(), v);
    }
    if !env.details.is_empty() {
        obj.insert("details".to_string(), Value::String(env.details));
    }
    if !env.vault.is_empty() {
        obj.insert("vault".to_string(), Value::String(env.vault));
    }
    if !env.context.is_empty() {
        obj.insert("context".to_string(), Value::String(env.context));
    }
    if env.page_index != 0 {
        obj.insert("pageIndex".to_string(), json!(env.page_index));
    }
    Ok((action, Value::Object(obj)))
}

/// 仅供测试/排障：WSResponse 字段表是否完整（field 4 为 bytes 不在表内）。
#[allow(dead_code)]
fn ws_response_field_count() -> usize {
    WS_RESPONSE_FIELDS.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    // Golden vectors generated independently of this Rust code with the
    // reference protobuf implementation: protoc 29.3 + python protobuf 5.29.3
    // compiled from Go server's sync.proto (sources/server/internal/proto/v1/sync.proto).
    // Regenerate with: protoc --python_out + SerializeToString() on the same inputs.
    const GOLDEN_CLIENT_INFO: &str = "70620a0a436c69656e74496e666f12300a084f6273696469616e1205392e392e391a0f6f6273696469616e2d706c7567696e200140015a0669676e6f72656001";
    const GOLDEN_NOTE_SYNC: &str = "70620a084e6f746553796e6312670a056374782d3112086f6273696469616e1880d095ffbc3122250a0e466f6c6465722f536565642e6d641206682d736565641a0763682d73656564206f286e2a110a07676f6e652e6d641206682d676f6e6532110a076d6973732e6d641206682d6d6973734001";
    const GOLDEN_NOTE_SYNC_PAGE_ACK: &str = "70620a0f4e6f746553796e635061676541636b121c0a056374782d3112086f6273696469616e18ffffffffffffffffff01";
    const GOLDEN_NOTE_MODIFY: &str = "70620a0a4e6f74654d6f6469667912580a086f6273696469616e120e466f6c6465722f536565642e6d641a06682d73656564220763682d7365656432172320e6a087e9a2980a0ae6ada3e69687206c696e65320a3a0663682d6e6577406448c8015a056374782d31";
    const GOLDEN_NOTE_SYNC_END_RESP: &str = "70620a0b4e6f746553796e63456e64122f080110011a0753756363657373220f0880d095ffbc31100218032001280432086f6273696469616e3a056374782d31";
    const GOLDEN_NOTE_SYNC_PAGE_RESP: &str = "70620a0c4e6f746553796e63506167651228080110011a0753756363657373220618192002280132086f6273696469616e3a056374782d314001";
    const GOLDEN_NOTE_MODIFY_ACK_RESP: &str = "70620a0d4e6f74654d6f6469667941636b122e080110011a0753756363657373221f0881d095ffbc31120e466f6c6465722f536565642e6d641a06682d73656564";

    #[test]
    fn golden_client_info_decodes() {
        let frame = hex(GOLDEN_CLIENT_INFO);
        let (action, payload) = decode_request_frame(&frame[2..]).expect("decode");
        assert_eq!(action, "ClientInfo");
        let v: Value = serde_json::from_str(&payload).expect("json");
        assert_eq!(v["name"], "Obsidian");
        assert_eq!(v["version"], "9.9.9");
        assert_eq!(v["type"], "obsidian-plugin");
        assert_eq!(v["isDesktop"], true);
        assert_eq!(v["isMacOS"], true);
        assert_eq!(v["offlineSyncStrategy"], "ignore");
        assert_eq!(v["protobuf"], true);
        // proto3 零值不落线、解码侧预填零值：未设置的 bool 显式为 false。
        assert_eq!(v["isMobile"], false);
    }

    #[test]
    fn golden_note_sync_decodes() {
        let frame = hex(GOLDEN_NOTE_SYNC);
        let (action, payload) = decode_request_frame(&frame[2..]).expect("decode");
        assert_eq!(action, "NoteSync");
        let v: Value = serde_json::from_str(&payload).expect("json");
        assert_eq!(v["context"], "ctx-1");
        assert_eq!(v["vault"], "obsidian");
        assert_eq!(v["lastTime"], 1700000000000i64);
        assert_eq!(v["totalBatches"], 1);
        assert_eq!(v["notes"][0]["path"], "Folder/Seed.md");
        assert_eq!(v["notes"][0]["pathHash"], "h-seed");
        assert_eq!(v["notes"][0]["contentHash"], "ch-seed");
        assert_eq!(v["notes"][0]["mtime"], 111);
        assert_eq!(v["notes"][0]["ctime"], 110);
        assert_eq!(v["delNotes"][0]["pathHash"], "h-gone");
        assert_eq!(v["missingNotes"][0]["path"], "miss.md");
    }

    #[test]
    fn golden_note_sync_page_ack_decodes_negative_page_index() {
        // pageIndex=-1：int32 负数按符号扩展 10 字节 varint，是最易写错的点。
        let frame = hex(GOLDEN_NOTE_SYNC_PAGE_ACK);
        let (action, payload) = decode_request_frame(&frame[2..]).expect("decode");
        assert_eq!(action, "NoteSyncPageAck");
        let v: Value = serde_json::from_str(&payload).expect("json");
        assert_eq!(v["context"], "ctx-1");
        assert_eq!(v["pageIndex"], -1);
    }

    #[test]
    fn golden_note_modify_decodes_unicode() {
        let frame = hex(GOLDEN_NOTE_MODIFY);
        let (action, payload) = decode_request_frame(&frame[2..]).expect("decode");
        assert_eq!(action, "NoteModify");
        let v: Value = serde_json::from_str(&payload).expect("json");
        assert_eq!(v["content"], "# 标题\n\n正文 line2\n");
        assert_eq!(v["baseHash"], "ch-seed");
        assert_eq!(v["mtime"], 200);
    }

    #[test]
    fn golden_note_sync_end_response_encodes_exactly() {
        let body = json!({
            "code": 1, "status": true, "message": "Success",
            "data": {
                "lastTime": 1700000000000i64,
                "needUploadCount": 2,
                "needModifyCount": 3,
                "needSyncMtimeCount": 1,
                "needDeleteCount": 4,
            },
            "vault": "obsidian", "context": "ctx-1",
        });
        let frame = encode_response_frame("NoteSyncEnd", &body).expect("encode");
        assert_eq!(frame, hex(GOLDEN_NOTE_SYNC_END_RESP));
    }

    #[test]
    fn golden_note_modify_ack_response_encodes_exactly() {
        let body = json!({
            "code": 1, "status": true, "message": "Success",
            "data": {"lastTime": 1700000000001i64, "path": "Folder/Seed.md", "pathHash": "h-seed"},
        });
        let frame = encode_response_frame("NoteModifyAck", &body).expect("encode");
        assert_eq!(frame, hex(GOLDEN_NOTE_MODIFY_ACK_RESP));
    }

    #[test]
    fn golden_note_sync_page_response_encodes_exactly_with_envelope_page_index() {
        // data.pageIndex 是内部 0-based（0），信封 pageIndex 线上值必须为 1-based（1）。
        let body = json!({
            "code": 1, "status": true, "message": "Success",
            "data": {"pageIndex": 0, "pageSize": 25, "totalCount": 2, "isLast": true},
            "vault": "obsidian", "context": "ctx-1",
        });
        let frame = encode_response_frame("NoteSyncPage", &body).expect("encode");
        assert_eq!(frame, hex(GOLDEN_NOTE_SYNC_PAGE_RESP));
        let (action, v) = decode_response_frame(&frame).expect("decode own frame");
        assert_eq!(action, "NoteSyncPage");
        assert_eq!(v["pageIndex"], 1);
        assert_eq!(v["data"]["pageIndex"], 0);
    }

    #[test]
    fn decode_golden_downlink_frames() {
        let (action, v) = decode_response_frame(&hex(GOLDEN_NOTE_SYNC_END_RESP)).expect("decode");
        assert_eq!(action, "NoteSyncEnd");
        assert_eq!(v["code"], 1);
        assert_eq!(v["status"], true);
        assert_eq!(v["message"], "Success");
        assert_eq!(v["data"]["needModifyCount"], 3);
        assert_eq!(v["vault"], "obsidian");
        assert_eq!(v["context"], "ctx-1");
    }

    #[test]
    fn unknown_fields_are_skipped_and_defaults_omitted_on_encode() {
        // 在 ClientInfo 内层尾部追加未知字段 99（varint）+ 100（len-delim），解码应忽略。
        let frame = hex(GOLDEN_CLIENT_INFO);
        let (action, inner) = decode_envelope(&frame[2..]).expect("envelope");
        assert_eq!(action, "ClientInfo");
        let mut inner2 = inner.clone();
        encode_tag(99, 0, &mut inner2);
        encode_varint(42, &mut inner2);
        encode_len_delim(100, b"ignored", &mut inner2);
        let v = decode_message("ClientInfoMessage", &inner2).expect("decode with unknown");
        assert_eq!(v["name"], "Obsidian");

        // 全零值 message 编码为空（proto3 默认省略）。
        let empty = encode_message("NoteSyncEndMessage", &json!({})).expect("encode empty");
        assert!(empty.is_empty());
    }

    #[test]
    fn batch_ack_uses_json_inner_fallback() {
        // 对齐 Go：NoteSyncBatchAck 不在 typed switch 内，内层 data 为 JSON，信封仍是 pb。
        let body = json!({
            "code": 1, "status": true, "message": "Success",
            "data": {"context": "ctx-1", "batchIndex": 0},
            "vault": "obsidian", "context": "ctx-1",
        });
        let frame = encode_response_frame("NoteSyncBatchAck", &body).expect("encode");
        let (action, v) = decode_response_frame(&frame).expect("decode");
        assert_eq!(action, "NoteSyncBatchAck");
        assert_eq!(v["data"]["batchIndex"], 0);
    }
}
