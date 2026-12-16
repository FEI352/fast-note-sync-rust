//! 统一响应外壳与业务错误码。
//!
//! 对齐 Go 侧 `pkg/app/app.go` 的 `Res` 与 `pkg/code/code.go`：
//! HTTP 状态码恒为 200，业务状态放在响应体 `code` 字段，`status` 由码表构造期决定
//! （成功码 true、错误码 false）。文案与语言协商见 [`crate::i18n`]：**默认英文**，
//! 仅当请求语言合法（`en`/`zh_cn`）时才输出中文。

use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

pub const SUCCESS: i32 = 1;
/// Go `code.SuccessNoUpdate`（成功、无写入）。`status=true`（6 在 (0,300) 区间）。
pub const SUCCESS_NO_UPDATE: i32 = 6;

pub const ERR_SERVER_INTERNAL: i32 = 300;
pub const ERR_DB_QUERY: i32 = 301;
pub const ERR_SERVER_BUSY: i32 = 302;
/// Go `code.ErrorTooManyRequests`（303）：限流中间件拒绝请求。
///
/// 触发点唯一：`internal/middleware/limiter.go:18-22`，规则表见
/// `internal/routers/router.go:19-42`（`/api/user/login` 5/s、`/api/share/verify` 10/s、
/// `/api/share/note` 10/s）。本实现由 [`crate::ratelimit`] 返回，行为逐条对齐。
pub const ERR_TOO_MANY_REQUESTS: i32 = 303;
pub const ERR_NOT_FOUND_API: i32 = 304;
pub const ERR_INVALID_PARAMS: i32 = 305;
/// Go `code.ErrorInvalidAuthToken`（306）：访问令牌校验失败（`/api/user/token/*`、分享中间件等）。
pub const ERR_INVALID_AUTH_TOKEN: i32 = 306;
pub const ERR_NOT_USER_AUTH_TOKEN: i32 = 307;
pub const ERR_INVALID_USER_AUTH_TOKEN: i32 = 308;
/// Go `code.ErrorInvalidToken`（309）。
///
/// **Go 3.6.1 里声明但无任何返回点**（`grep -rn '\bErrorInvalidToken\b'` 只命中
/// `pkg/code/common.go:21`）：属码表化石，不在本实现里造返回点。
pub const ERR_INVALID_TOKEN: i32 = 309;
pub const ERR_TOKEN_EXPIRED: i32 = 310;
pub const ERR_TOKEN_GENERATE: i32 = 311;
pub const ERR_AUTH_TOKEN_IP_RESTRICTED: i32 = 312;
pub const ERR_AUTH_TOKEN_UA_RESTRICTED: i32 = 313;
pub const ERR_AUTH_TOKEN_CLIENT_RESTRICTED: i32 = 314;
pub const ERR_AUTH_TOKEN_SCOPE_RESTRICTED: i32 = 315;
pub const ERR_LOGIN_FAILED: i32 = 402;
pub const ERR_USER_NOT_FOUND: i32 = 403;
pub const ERR_USER_EXIST: i32 = 404;
pub const ERR_EMAIL_EXIST: i32 = 405;
pub const ERR_VAULT_NOT_FOUND: i32 = 420;
pub const ERR_VAULT_EXIST: i32 = 421;

// ---- git-sync 域新增：对齐 Go `pkg/code/common.go:129-131`（510/511/512）----
/// Go `code.ErrorGitSyncNotFound`（510）：配置不存在 / 不属于当前用户。
pub const ERR_GIT_SYNC_NOT_FOUND: i32 = 510;
/// Go `code.ErrorGitSyncTaskRunning`（511）：同一配置已有同步任务在跑。
pub const ERR_GIT_SYNC_TASK_RUNNING: i32 = 511;
/// Go `code.ErrorGitSyncValidateFailed`（512）：仓库 URL / 凭据 / 分支校验失败。
pub const ERR_GIT_SYNC_VALIDATE_FAILED: i32 = 512;
pub const ERR_NOTE_NOT_FOUND: i32 = 430;
pub const ERR_NOTE_EXIST: i32 = 431;
/// Go `code.ErrorNoteListFailed`（`pkg/code/common.go:59`，436）：
/// 按路径前缀批量列笔记失败（MCP `folder_delete` 的递归删除路径）。
pub const ERR_NOTE_LIST_FAILED: i32 = 436;

/// Go `code.ErrorNoteModifyOrCreateFailed`（433）：`NoteModify` 的合并/落盘内部失败。
pub const ERR_NOTE_MODIFY_OR_CREATE_FAILED: i32 = 433;
pub const ERR_RENAME_TARGET_EXIST: i32 = 438;
pub const ERR_NO_MATCH_FOUND: i32 = 442;
pub const ERR_INVALID_REGEX: i32 = 443;
pub const ERR_NOTE_CONFLICT: i32 = 441;

// ---- success 域新增（storage 块）----
// 成功码 2/3/4：Go `pkg/code/common.go:13-16`（`SuccessCreate/Update/Delete`），
// `/api/storage` 的新建/更新/删除分别用它们（`handler_storage.go:57-61,127`）。
/// Go `code.SuccessCreate`（2）：“Create Success”。
pub const SUCCESS_CREATE: i32 = 2;
/// Go `code.SuccessUpdate`（3）：“Update Success”。
pub const SUCCESS_UPDATE: i32 = 3;
/// Go `code.SuccessDelete`（4）：“Delete Success”。
pub const SUCCESS_DELETE: i32 = 4;
/// Go `code.SuccessPasswordUpdate`（5）：“Password Update Success”。
pub const SUCCESS_PASSWORD_UPDATE: i32 = 5;

// ---- folder 域新增（P0-6/P0-7）：对齐 Go `pkg/code/common.go:69-76`（445-451）。
pub const ERR_FOLDER_NOT_FOUND: i32 = 445;
pub const ERR_FOLDER_EXIST: i32 = 446;
pub const ERR_FOLDER_GET_FAILED: i32 = 447;
pub const ERR_FOLDER_MODIFY_OR_CREATE_FAILED: i32 = 448;
pub const ERR_FOLDER_DELETE_FAILED: i32 = 449;
pub const ERR_FOLDER_LIST_FAILED: i32 = 450;
pub const ERR_FOLDER_RENAME_FAILED: i32 = 451;

pub const ERR_INVALID_PATH: i32 = 444;
pub const ERR_FILE_NOT_FOUND: i32 = 455;

// ---- file 域新增（P0-4 WS 附件通道 / P0-5 REST 附件端点）----
// 编号逐字对齐 Go `pkg/code/common.go:79-91`（File/Attachment Related 455-469）。
/// Go `code.Failed`（`common.go:4`）= 0：`GET /api/file` 内容读取失败的通用出口。
pub const ERR_FAILED: i32 = 0;
pub const ERR_FILE_GET_FAILED: i32 = 456;
pub const ERR_FILE_MODIFY_OR_CREATE_FAILED: i32 = 457;
pub const ERR_FILE_CONTENT_MODIFY_FAILED: i32 = 458;
pub const ERR_FILE_DELETE_FAILED: i32 = 459;
pub const ERR_FILE_LIST_FAILED: i32 = 460;
pub const ERR_FILE_UPLOAD_FAILED: i32 = 461;
pub const ERR_FILE_UPLOAD_CHECK_FAILED: i32 = 462;
pub const ERR_FILE_UPLOAD_SESSION_NOT_FOUND: i32 = 463;
pub const ERR_FILE_SAVE_FAILED: i32 = 464;
pub const ERR_FILE_RENAME_FAILED: i32 = 465;
pub const ERR_FILE_READ_FAILED: i32 = 466;
pub const ERR_FILE_EXIST: i32 = 467;
// ---- file 域新增结束 ----

// ---- share 域（Go `pkg/code/common.go:106-110`，480-484）----
/// Go `code.ErrorShareNotFound`（480）。
pub const ERR_SHARE_NOT_FOUND: i32 = 480;
/// Go `code.ErrorShareExpired`（481）。
pub const ERR_SHARE_EXPIRED: i32 = 481;
/// Go `code.ErrorShareRevoked`（482）。
pub const ERR_SHARE_REVOKED: i32 = 482;
/// Go `code.ErrorSharePasswordRequired`（483）。
pub const ERR_SHARE_PASSWORD_REQUIRED: i32 = 483;
/// Go `code.ErrorSharePasswordInvalid`（484）。
pub const ERR_SHARE_PASSWORD_INVALID: i32 = 484;

// --- history 域新增（对齐 Go pkg/code/common.go:113-114，491-492） ---
/// Go `code.ErrorHistoryNotFound`（491）：历史记录不存在或无法从补丁恢复。
pub const ERR_HISTORY_NOT_FOUND: i32 = 491;
/// Go `code.ErrorHistoryRestoreFailed`（492）：历史记录恢复失败。
pub const ERR_HISTORY_RESTORE_FAILED: i32 = 492;

/// Go `code.ErrorBackupConfigNotFound`（493）。
pub const ERR_BACKUP_CONFIG_NOT_FOUND: i32 = 493;
/// Go `code.ErrorBackupTaskFailed`（494）。
pub const ERR_BACKUP_TASK_FAILED: i32 = 494;
/// Go `code.ErrorBackupTypeUnknown`（495）。
pub const ERR_BACKUP_TYPE_UNKNOWN: i32 = 495;
/// Go `code.ErrorBackupExecuteIDReq`（496）。
pub const ERR_BACKUP_EXECUTE_ID_REQ: i32 = 496;
/// Go `code.ErrorBackupVaultRequired`（497）。
pub const ERR_BACKUP_VAULT_REQUIRED: i32 = 497;
/// Go `code.ErrorBackupStorageIDInvalid`（498）。
pub const ERR_BACKUP_STORAGE_ID_INVALID: i32 = 498;
/// Go `code.ErrorBackupConfigDisabled`（499）。
pub const ERR_BACKUP_CONFIG_DISABLED: i32 = 499;

// --- setting 域新增错误码（对齐 Go pkg/code/common.go:93-102，470-479） ---
/// Go `ErrorSettingNotFound`（470）：配置不存在（Get/Delete/Rename 的旧路径缺失）。
pub const ERR_SETTING_NOT_FOUND: i32 = 470;
/// Go `ErrorSettingExist`（471）：重命名目标已存在且未删除。
pub const ERR_SETTING_EXIST: i32 = 471;
/// Go `ErrorSettingGetFailed`（472）。
pub const ERR_SETTING_GET_FAILED: i32 = 472;
/// Go `ErrorSettingModifyOrCreateFailed`（473）：WS `SettingModify` 写入失败。
pub const ERR_SETTING_MODIFY_OR_CREATE_FAILED: i32 = 473;
/// Go `ErrorSettingContentModifyFailed`（474）。
pub const ERR_SETTING_CONTENT_MODIFY_FAILED: i32 = 474;
/// Go `ErrorSettingDeleteFailed`（475）：`SettingDelete` / `SettingClear` 失败。
pub const ERR_SETTING_DELETE_FAILED: i32 = 475;
/// Go `ErrorSettingListFailed`（476）：WS `SettingSync` 列表查询失败。
pub const ERR_SETTING_LIST_FAILED: i32 = 476;
/// Go `ErrorSettingSyncFailed`（477）。
pub const ERR_SETTING_SYNC_FAILED: i32 = 477;
/// Go `ErrorSettingUpdateCheckFailed`（478）：WS `SettingCheck` 检查失败。
pub const ERR_SETTING_UPDATE_CHECK_FAILED: i32 = 478;
/// Go `ErrorConfigSaveFailed`（479）：配置保存失败。
///
/// `/api/admin/config` 的 POST 用它表示「本实现不支持热更新」（见
/// `routes/admin.rs`），不是「写盘时 IO 出错」。
pub const ERR_CONFIG_SAVE_FAILED: i32 = 479;

// ---- admin 域新增（Go `pkg/code/common.go:41`）----
/// Go `ErrorUserIsNotAdmin`（411）：`This operation requires administrator privileges`。
///
/// `/api/admin/*` 的管理员校验用它（Go 各处理器写法一致，如
/// `handler_admin_control.go:126`）。
pub const ERR_USER_IS_NOT_ADMIN: i32 = 411;
/// Go `code.ErrorUserUpdate`（413）：管理员更新用户失败（`handler_admin_control.go`）。
pub const ERR_USER_UPDATE: i32 = 413;
/// Go `code.ErrorUserAdminBlock`（414）：禁止对 admin 账号执行该操作。
pub const ERR_USER_ADMIN_BLOCK: i32 = 414;

// ---- storage 域新增 ----
// 存储错误码：Go `pkg/code/common.go:124-126`。文案已在 i18n 表（500/501/502）。
/// Go `code.ErrorStorageNotFound`（500）：`Storage configuration does not exist`。
pub const ERR_STORAGE_NOT_FOUND: i32 = 500;
/// Go `code.ErrorStorageTypeDisabled`（501）：`This storage type has been disabled`。
pub const ERR_STORAGE_TYPE_DISABLED: i32 = 501;
/// Go `code.ErrorStorageValidateFailed`（502）：`Storage connection test failed`。
pub const ERR_STORAGE_VALIDATE_FAILED: i32 = 502;

/// Go `code.ErrorSyncConflict`：WS `NoteModify` 手动合并硬冲突（530）。
pub const ERR_SYNC_CONFLICT: i32 = 530;

// ---------------------------------------------------------------------------
// 码表补全：Go 声明了、但**本实现没有返回点**的码
// ---------------------------------------------------------------------------
//
// 下面这些码在 Go 3.6.1 里也都没有可达的返回点（或在 Rust 侧对应的功能整体不存在）。
// 之所以仍然声明，是为了让码表与 Go 的 `pkg/code/common.go` **逐值对齐**：
// FNS 的 HTTP 恒 200，客户端靠 `code` 分支，码表的可信度是契约的一部分。
// 声明它们**不会**凭空造出返回点——每个码的注释都写清了 Go 的触发位置与不可达原因。
// 这与本文件既有的写法一致（如 302/438/446/472-478 等同样是「声明但当前无调用方」）。

/// Go `code.ErrorUserLoginFailed`（401）。
///
/// Go 的唯一返回点是 `internal/service/oidc_service.go:59,64`：OIDC `subject`/`issuer`
/// 为空。**本实现没有 OIDC 登录流程**（`routes/oidc.rs` 只按「OIDC 禁用」返回 305 与
/// 400+HTML 回调页），因此没有对应返回点。按设计不适用。
pub const ERR_USER_LOGIN_FAILED: i32 = 401;

/// Go `code.ErrorUserLocalFSDisabled`（412）。
///
/// **Go 3.6.1 声明但无返回点**（`pkg/storage/storage.go` 里 localfs 分支直接
/// `local_fs.NewClient` 且其 `NewClient` 不会失败）。
pub const ERR_USER_LOCAL_FS_DISABLED: i32 = 412;

/// Go `code.ErrorInvalidStorageType`（422）。
///
/// Go 的返回点是 `pkg/storage/storage.go:74,133` 的 `NewClient`（`config == nil` 或未知
/// 类型）。该函数**只被 `storageService.Validate` 调用**，而调用前已由
/// `isStorageTypeEnabled` 拦成 501（`storage_service.go:237-240`），所以 422 在
/// handler 层不可达，属防御性代码。本实现没有 `NewClient`（只实现 localfs），
/// 未实现的后端返回 502 + details，见 `routes/storage.rs::validate`。
pub const ERR_INVALID_STORAGE_TYPE: i32 = 422;

/// Go `code.ErrorInvalidCloudStorageType`（423）。
///
/// **Go 3.6.1 声明但无返回点**（`grep -rn '\bErrorInvalidCloudStorageType\b'`
/// 只命中 `pkg/code/common.go:50`）。
pub const ERR_INVALID_CLOUD_STORAGE_TYPE: i32 = 423;

/// Go `code.ErrorNoteGetFailed`（432）。
///
/// **Go 3.6.1 声明但无返回点**：笔记读取失败的出口一律是上游自带的
/// `ErrorNoteNotFound`(430) / `ErrorDBQuery`(301)。
pub const ERR_NOTE_GET_FAILED: i32 = 432;

/// Go `code.ErrorNoteContentModifyFailed`（434）。
///
/// **Go 3.6.1 声明但无返回点**（内容写入失败走 `ErrorNoteModifyOrCreateFailed`(433)
/// 与 `ErrorDBQuery`(301)）。
pub const ERR_NOTE_CONTENT_MODIFY_FAILED: i32 = 434;

/// Go `code.ErrorNoteDeleteFailed`（435）。
///
/// Go 只在 `ws_note.go:582` 的 `respondError(c, code.ErrorNoteDeleteFailed, err, ...)`
/// 用到它，且这是**兜底参数**：`respondError`（`websocket_router/handler.go:141-150`）
/// 在 `err` 本身已是 `*code.Code` 时直接回 `err` 的码，只有「非码错误」才会落到 435。
/// 而 `noteService.Delete` 的所有失败分支都返回码对象（430/301/vault 码），
/// 所以 435 实际不可达。本实现的 `ws.rs::note_delete` 同样只回 430/301/420 等，
/// 行为与 Go 一致，不需要新增返回点。
pub const ERR_NOTE_DELETE_FAILED: i32 = 435;

/// Go `code.ErrorNoteRenameFailed`（437）。
///
/// **Go 3.6.1 声明但无返回点**（`NoteRename` 的兜底码用的是
/// `ErrorRenameNoteTargetExist`(438)，见 `ws_note.go:643`）。
pub const ERR_NOTE_RENAME_FAILED: i32 = 437;

/// Go `code.ErrorNoteSyncFailed`（439）。
///
/// **Go 3.6.1 声明但无返回点**（`NoteSync` 的兜底码是 `ErrorNoteListFailed`(436)，
/// 见 `ws_note.go:814`）。
pub const ERR_NOTE_SYNC_FAILED: i32 = 439;

/// Go `code.ErrorNoteUpdateCheckFailed`（440）。
///
/// Go 的唯一用法是 `ws_note.go:507` 的 `NoteModifyCheck` 兜底参数，原因同 435：
/// `UpdateCheck` 的失败分支（`vaultService.MustGetID`）返回的是码对象，
/// `respondError` 会优先用它，故 440 不可达。本实现的 `NoteCheck` 走
/// `ws_extra`，失败同样回具体码。
pub const ERR_NOTE_UPDATE_CHECK_FAILED: i32 = 440;

/// Go `code.ErrorCloudflaredDownloadFailed`（520）。
///
/// Go 的返回点是 `handler_admin_control.go:1496`（cloudflared 二进制下载失败）。
/// **本实现没有 Cloudflare 隧道服务**，`GET /api/admin/cloudflared_tunnel_download`
/// 明确拒绝（`code:0` + `supported:false` + details，见 `routes/admin.rs`），
/// 按设计不适用——不回 520 是因为「我们连下载动作都没有」，回 520 会暗示「下载失败可重试」。
pub const ERR_CLOUDFLARED_DOWNLOAD_FAILED: i32 = 520;

/// Go `code.ErrorCloudflaredBinaryNotFound`（521）。
///
/// Go 的返回点是 `handler_admin_control.go:775`（`POST /api/admin/config/cloudflare`
/// 要求 `enabled` 时二进制必须已存在）。同 520：本实现无隧道服务，按设计不适用。
pub const ERR_CLOUDFLARED_BINARY_NOT_FOUND: i32 = 521;

/// 业务码 -> 当前请求语言的文案（见 [`crate::i18n::message`]）。
pub fn message(code: i32) -> &'static str {
    crate::i18n::message(code)
}

/// 参数校验失败（Go `binding:"required"`）载荷。
///
/// 严格对齐 `pkg/app/form.go`：`data` 是 JSON **字符串** `[{"field":"msg"},...]`，
/// `details` 是逗号拼接的字段文案；字段名取 json tag（小写）。
pub fn validation_error(fields: &[&str], zh_fields: bool) -> FnsError {
    let (data, details) = crate::i18n::validation_payload(fields, zh_fields);
    FnsError::res(ERR_INVALID_PARAMS, Some(details), Some(Value::String(data)))
}

/// 错误响应形状。Go 侧两条完全不同的出口，**不可混用**：
///
/// - `Res`：`pkg/app` 统一外壳 `{code, status, message, data?, details?}`，
///   用于 handler 内部直接构造的码（参数校验 305、鉴权 307/308/310/313/314/315、
///   路径校验 444、未知路由 304、成功响应）。
/// - `App`：`pkg/errors.AppError` `{code, message, details?[数组], traceId?, timestamp}`，
///   **没有 `status`**，用于 service 层返回的 error 经 `apperrors.ErrorResponse` 出口
///   （如 420/430/431/436/402 与内容文件缺失）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrShape {
    Res,
    App,
}

/// 业务错误。
#[derive(Debug, Clone)]
pub struct FnsError {
    pub code: i32,
    pub shape: ErrShape,
    /// `Res` 形状的 details（字符串）。
    pub details: Option<String>,
    /// `Res` 形状的 data。
    pub data: Option<Value>,
    /// `App` 形状的 details（字符串数组）。
    pub app_details: Vec<String>,
    /// `App` 形状的 traceId（来自请求上下文）。
    pub trace_id: String,
}

impl FnsError {
    /// `Res` 形状、无 details。
    pub fn new(code: i32) -> Self {
        Self::res(code, None, None)
    }

    /// `Res` 形状 + 字符串 details。
    pub fn with_details(code: i32, details: impl Into<String>) -> Self {
        Self::res(code, Some(details.into()), None)
    }

    /// `Res` 形状（完整参数）。
    pub fn res(code: i32, details: Option<String>, data: Option<Value>) -> Self {
        Self {
            code,
            shape: ErrShape::Res,
            details,
            data,
            app_details: Vec::new(),
            trace_id: String::new(),
        }
    }

    /// `AppError` 形状、无 details。
    pub fn app(code: i32, trace_id: impl Into<String>) -> Self {
        Self {
            code,
            shape: ErrShape::App,
            details: None,
            data: None,
            app_details: Vec::new(),
            trace_id: trace_id.into(),
        }
    }

    /// `AppError` 形状 + 字符串数组 details。
    pub fn app_with_details(
        code: i32,
        trace_id: impl Into<String>,
        details: Vec<String>,
    ) -> Self {
        Self {
            app_details: details,
            ..Self::app(code, trace_id)
        }
    }
}

/// 构造统一响应体（`Res` 外壳）。
pub fn res_body(code: i32, data: Option<Value>, details: Option<String>) -> Value {
    let mut obj = json!({
        "code": code,
        "status": code > 0 && code < 300,
        "message": message(code),
    });
    if let Some(d) = data {
        obj["data"] = d;
    }
    if let Some(d) = details {
        obj["details"] = Value::String(d);
    }
    obj
}

/// 成功响应。
pub fn ok(data: Value) -> Response {
    (axum::http::StatusCode::OK, Json(res_body(SUCCESS, Some(data), None))).into_response()
}

/// Go `time.Time` 的 JSON 序列化格式（RFC3339Nano）：本地时区偏移 + 最多 9 位小数、
/// **去掉尾部 0**、整秒时不带小数点（实测生产 `2026-12-11T09:38:08.0494799+08:00`）。
pub fn go_timestamp() -> String {
    let now = chrono::Local::now();
    let nanos = now.timestamp_subsec_nanos();
    let base = now.format("%Y-%m-%dT%H:%M:%S").to_string();
    if nanos == 0 {
        return format!("{base}{}", now.format("%:z"));
    }
    let frac = format!("{nanos:09}");
    let frac = frac.trim_end_matches('0');
    format!("{base}.{frac}{}", now.format("%:z"))
}

/// Go `pkg/errors.AppError` 形状（HTTP 200、`details` 为字符串数组且为空时省略、
/// `traceId` 来自请求上下文、`timestamp` 为 RFC3339Nano）。
///
/// 只在 Go 走 `apperrors.ErrorResponse` 的路径使用；`Res` 外壳路径不得使用。
pub fn app_error_body(code: i32, details: Vec<String>, trace_id: &str) -> Value {
    let mut obj = json!({
        "code": code,
        "message": message(code),
        "timestamp": go_timestamp(),
    });
    if !details.is_empty() {
        obj["details"] = json!(details);
    }
    if !trace_id.is_empty() {
        obj["traceId"] = Value::String(trace_id.to_string());
    }
    obj
}

impl IntoResponse for FnsError {
    fn into_response(self) -> Response {
        let body = match self.shape {
            ErrShape::Res => res_body(self.code, self.data, self.details),
            ErrShape::App => {
                app_error_body(self.code, self.app_details.clone(), &self.trace_id)
            }
        };
        (axum::http::StatusCode::OK, Json(body)).into_response()
    }
}

pub type FnsResult<T> = Result<T, FnsError>;

/// register 新增（Go `pkg/code/common.go:30` `ErrorUserRegister`）
pub const ERR_USER_REGISTER: i32 = 400;
/// register 新增（Go `pkg/code/common.go:36` `ErrorUserUsernameNotValid`）
pub const ERR_USERNAME_NOT_VALID: i32 = 406;
/// register 新增（Go `pkg/code/common.go:37` `ErrorPasswordNotValid`）
pub const ERR_PASSWORD_NOT_VALID: i32 = 407;
/// Go `code.ErrorUserOldPasswordFailed`（408）：修改密码时旧密码校验失败。
pub const ERR_USER_OLD_PASSWORD_FAILED: i32 = 408;
/// register 新增（Go `pkg/code/common.go:39` `ErrorUserPasswordNotMatch`）
pub const ERR_PASSWORD_NOT_MATCH: i32 = 409;
/// register 新增（Go `pkg/code/common.go:40` `ErrorUserRegisterIsDisable`）
pub const ERR_REGISTER_DISABLED: i32 = 410;
