//! 码表契约：Go `pkg/code/common.go` 的**码值**必须逐个对齐。
//!
//! FNS 的 HTTP 状态码恒为 200，业务结果全在响应体的 `code` 字段里（客户端按 code 分支），
//! 所以「码值」本身就是对外契约的一部分。`tools/upstream-diff.py diff` 就是按码值比对的。
//!
//! 本文件专门钉住两类容易被改坏的东西：
//! 1. `src/code.rs` 里那些「Go 声明了、但本实现没有返回点」的码——它们的**值**不许漂移，
//!    也不许因为「反正没用到」被顺手删掉（删掉会让 upstream-diff 报缺）。
//! 2. 这些码在 `src/i18n.rs` 文案表里都得有文案（否则响应体的 `message` 会是空串，
//!    与 Go 的 `code.MsgIn()` 行为不一致）。
//!
//! 断言用字面量而不是常量互比：常量互比在值被改坏时会一起漂移，测不出问题。

use fns_rust::code;
use fns_rust::i18n;

#[test]
fn go_declared_codes_keep_their_exact_values() {
    // ---- 限流（唯一在本实现里真的会返回的「新码」）----
    assert_eq!(code::ERR_TOO_MANY_REQUESTS, 303, "Go ErrorTooManyRequests");

    // ---- Go 声明但无返回点 / 本实现无对应功能：值仍须与 Go 一致 ----
    assert_eq!(code::ERR_INVALID_TOKEN, 309, "Go ErrorInvalidToken");
    assert_eq!(code::ERR_USER_LOGIN_FAILED, 401, "Go ErrorUserLoginFailed");
    assert_eq!(code::ERR_USER_LOCAL_FS_DISABLED, 412, "Go ErrorUserLocalFSDisabled");
    assert_eq!(code::ERR_INVALID_STORAGE_TYPE, 422, "Go ErrorInvalidStorageType");
    assert_eq!(
        code::ERR_INVALID_CLOUD_STORAGE_TYPE,
        423,
        "Go ErrorInvalidCloudStorageType"
    );
    assert_eq!(code::ERR_NOTE_GET_FAILED, 432, "Go ErrorNoteGetFailed");
    assert_eq!(
        code::ERR_NOTE_CONTENT_MODIFY_FAILED,
        434,
        "Go ErrorNoteContentModifyFailed"
    );
    assert_eq!(code::ERR_NOTE_DELETE_FAILED, 435, "Go ErrorNoteDeleteFailed");
    assert_eq!(code::ERR_NOTE_RENAME_FAILED, 437, "Go ErrorNoteRenameFailed");
    assert_eq!(code::ERR_NOTE_SYNC_FAILED, 439, "Go ErrorNoteSyncFailed");
    assert_eq!(
        code::ERR_NOTE_UPDATE_CHECK_FAILED,
        440,
        "Go ErrorNoteUpdateCheckFailed"
    );
    assert_eq!(
        code::ERR_CLOUDFLARED_DOWNLOAD_FAILED,
        520,
        "Go ErrorCloudflaredDownloadFailed"
    );
    assert_eq!(
        code::ERR_CLOUDFLARED_BINARY_NOT_FOUND,
        521,
        "Go ErrorCloudflaredBinaryNotFound"
    );
}

#[test]
fn every_declared_code_has_message_text() {
    // 与 `src/code.rs` 的常量一一对应；缺文案 → 响应体 message 为空串。
    for (value, name) in [
        (303, "ErrorTooManyRequests"),
        (309, "ErrorInvalidToken"),
        (401, "ErrorUserLoginFailed"),
        (412, "ErrorUserLocalFSDisabled"),
        (422, "ErrorInvalidStorageType"),
        (423, "ErrorInvalidCloudStorageType"),
        (432, "ErrorNoteGetFailed"),
        (434, "ErrorNoteContentModifyFailed"),
        (435, "ErrorNoteDeleteFailed"),
        (437, "ErrorNoteRenameFailed"),
        (439, "ErrorNoteSyncFailed"),
        (440, "ErrorNoteUpdateCheckFailed"),
        (520, "ErrorCloudflaredDownloadFailed"),
        (521, "ErrorCloudflaredBinaryNotFound"),
    ] {
        assert!(
            !i18n::message(value).is_empty(),
            "码 {value}（Go {name}）缺 message 文案"
        );
    }
}

#[test]
fn err_shape_for_303_is_res_with_status_false() {
    // Go `pkg/app.Res{code,status,message}`：错误码 status=false，HTTP 仍 200。
    let body = code::res_body(code::ERR_TOO_MANY_REQUESTS, None, None);
    assert_eq!(body["code"], 303);
    assert_eq!(body["status"], false);
    assert_eq!(body["message"], "Too Many Requests");
    assert!(body.get("data").is_none(), "无 data 时省略");
    assert!(body.get("details").is_none(), "无 details 时省略");
}
