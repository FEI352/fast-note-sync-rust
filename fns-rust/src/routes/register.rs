//! `POST /api/user/register`：用户注册（SPEC §6 标为 v1-cut，本块补齐）。
//!
//! 逐条对齐 Go：
//! - 路由与鉴权：`internal/routers/router_api.go:60`（`noAuthWebgui.POST("/user/register")`，
//!   挂在 `middleware.RequireWebGUI()` 组内，**免登录**）+ `internal/middleware/webgui_auth.go:22`；
//! - handler：`internal/routers/api_router/handler_user.go:43`——绑定失败走 `Res` 形状的 305，
//!   业务失败走 `apperrors.ErrorResponse` 的 `App` 形状（无 `status`，有 `traceId`/`timestamp`）；
//! - 业务顺序：`internal/service/user_service.go:99` `Register`
//!   410 注册开关 → 406 用户名规则 → 409 两次密码一致 → 405 邮箱重复 → 404 用户名重复
//!   → bcrypt(cost=10) → INSERT → 登录令牌签发（`token_service.CreateForLogin`）；
//! - 开关：`internal/service/user_service.go:449` `IsRegisterEnabled`——
//!   `register-is-enable=false` 直接 false；`admin-uid==0` 时仅当库内无 `is_deleted = 0`
//!   的用户才放行（`internal/dao/user_repository.go:199 GetAllUIDs`）；
//! - 校验：`internal/dto/user_dto.go:9-14`（`binding:"required,email"`，字段顺序即响应顺序）、
//!   `pkg/app/form.go:70`（305 载荷构造）、`pkg/util/validator.go:27`（用户名）、
//!   `pkg/util/password.go:11`（bcrypt cost=10）、
//!   `internal/dao/user_repository.go:114/125`（邮箱/用户名查重，均叠 `is_deleted = 0`）。
//!
//! 与 Go 的两处**有意差异**（均在报告中列明）：
//! 1. 只读模式（`FNS_READONLY`，影子实例）下直接拒绝——Go 无此概念；
//! 2. 签发令牌用的 `client_type` 取 `x-client` 头原值（Go `handler_user.go:57` 只读头、
//!    不回退 query；`RequireWebGUI` 的放行判定才按 `pkg/app/app.go:195 GetClientType`
//!    头优先、回退 `?client=`）——本实现与 Go 一致，而 `login.rs` 用的是回退后的值
//!    （既有实现，未改动）。

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{random_nonce, sign_token_full};
use crate::code::*;
use crate::i18n::{required_message, ReqLang};
use crate::routes::login::{create_login_token, fmt_naive, now_naive};
use crate::state::AppState;
use crate::trace::TraceId;

/// Go `dto.UserCreateRequest`（`internal/dto/user_dto.go:9-14`）。
///
/// 用 `Option<String>` 复刻 `encoding/json` 的两类行为：字段缺失与 `null` 都落到零值
/// `""`（进 `required` 校验）；类型不符（如数字）是解码错误，进 305 的
/// `data:"null"` 分支（`pkg/app/form.go:70`：非 `validator.ValidationErrors` 时
/// `ErrorsToString()==""`、`MapsToString()=="null"`）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
    pub email: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub confirm_password: Option<String>,
}

/// go-playground/validator v10.30.3 `email` 标签的正则段（`regexes.go:emailRegexString`），
/// 由一次性脚本从 Go 源逐字节提取后注入（占位符替换），不得手改。
const EMAIL_REGEX_SRC: &str = r"^(?:(?:(?:(?:[a-zA-Z]|[0-9]|[!#\$%&'\*\+\-\/=\?\^_`{\|}~]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])+(?:\.([a-zA-Z]|[0-9]|[!#\$%&'\*\+\-\/=\?\^_`{\|}~]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])+)*)|(?:(?:\x22)(?:(?:(?:(?:\x20|\x09)*(?:\x0d\x0a))?(?:\x20|\x09)+)?(?:(?:[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]|\x21|[\x23-\x5b]|[\x5d-\x7e]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])|(?:(?:[\x01-\x09\x0b\x0c\x0d-\x7f]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}]))))*(?:(?:(?:\x20|\x09)*(?:\x0d\x0a))?(\x20|\x09)+)?(?:\x22))))@(?:(?:(?:[a-zA-Z]|[0-9]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])|(?:(?:[a-zA-Z]|[0-9]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])(?:[a-zA-Z]|[0-9]|-|\.|~|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])*(?:[a-zA-Z]|[0-9]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])))\.)+(?:(?:[a-zA-Z]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])|(?:(?:[a-zA-Z]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])(?:[a-zA-Z]|[0-9]|-|\.|~|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])*(?:[a-zA-Z]|[\x{00A0}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFEF}])))\.?$";

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(EMAIL_REGEX_SRC).expect("email regex compiles"))
}

/// Go `src/net/mail/message.go` 的 `isVchar`：可见 ASCII（0x21-0x7E）或任意多字节字符
/// （RFC 6532）。
fn is_vchar(c: char) -> bool {
    ('!'..='~').contains(&c) || (c as u32) >= 0x80
}

fn is_wsp(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Go `message.go:isAtext`：`.` 仅在 dot-atom 语境下计入，RFC 5322 specials 恒否。
fn is_atext(c: char, dot: bool) -> bool {
    if c == '.' {
        return dot;
    }
    match c {
        '(' | ')' | '<' | '>' | '[' | ']' | ':' | ';' | '@' | '\\' | ',' | '"' => false,
        _ => is_vchar(c),
    }
}

/// Go `message.go:isQtext`：可打印 ASCII（或任意多字节）但排除 `\` 与 `"`。
fn is_qtext(c: char) -> bool {
    c != '\\' && c != '"' && is_vchar(c)
}

/// `net/mail` `addr-spec` 解析（`message.go` `consumeAddrSpec` + `parseSingleAddress`）。
///
/// validator 的 `isEmail`（`baked_in.go:1887`）先跑 `mail.ParseAddress`，再跑正则，两者
/// **同时**成立才算通过。这里只移植 `addr-spec` 一条路径：Go 的 `name-addr`/`group` 回退
/// 分支必然含 `<`/`:`/`;`/`(`，这些字符在 `emailRegexString` 里一律不被接受，
/// 与正则做 AND 后恒为 false，因此无需复刻。
///
/// 与 Go 的差异仅有两处**对结果无影响**的放宽：
/// - 结尾的空格/制表符：Go `skipCFWS` 会吞掉，本实现直接要求串尾——但正则 `\.?$` 锚点
///   本就会拒掉这类输入，AND 后结论一致；
/// - 尾部 `(...)` 注释：同理被正则拒掉。
fn mail_parse_ok(s: &str) -> bool {
    let mut rest = s.trim_start_matches([' ', '\t']);
    if rest.is_empty() {
        return false;
    }

    // local-part = quoted-string / dot-atom
    if rest.starts_with('"') {
        match consume_quoted_string(rest) {
            Some((next, inner)) if !inner.is_empty() => rest = next,
            _ => return false,
        }
    } else {
        match consume_atom(rest) {
            Some((next, _)) => rest = next,
            None => return false,
        }
    }

    if !rest.starts_with('@') {
        return false;
    }
    rest = &rest[1..];
    rest = rest.trim_start_matches([' ', '\t']);
    if rest.is_empty() {
        return false;
    }

    // domain-literal：正则侧任何 `[...]` 域名都不可能通过，AND 恒 false，直接判否。
    if rest.starts_with('[') {
        return false;
    }
    match consume_atom(rest) {
        Some((next, _)) => rest = next,
        None => return false,
    }

    rest.trim_start_matches([' ', '\t']).is_empty()
}

/// Go `message.go consumeAtom(dot=true, permissive=false)`：消费 dot-atom 并做
/// 首点/双点/尾点检查（`mail: leading dot in atom` 等三条）。
fn consume_atom(s: &str) -> Option<(&str, String)> {
    let mut end = 0usize;
    for (idx, c) in s.char_indices() {
        if is_atext(c, true) {
            end = idx + c.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return None;
    }
    let atom = &s[..end];
    if atom.starts_with('.') || atom.ends_with('.') || atom.contains("..") {
        return None;
    }
    Some((&s[end..], atom.to_string()))
}

/// Go `message.go consumeQuotedString`：qtext / quoted-pair / FWS，闭合引号必需，
/// 空串由调用方判否（Go `mail: empty quoted string in addr-spec`）。
fn consume_quoted_string(s: &str) -> Option<(&str, String)> {
    let mut rest = &s[1..]; // 跳过起始 '"'
    let mut out = String::new();
    let mut escaped = false;
    loop {
        let mut it = rest.chars();
        let c = it.next()?; // Go: size == 0 → `mail: unclosed quoted-string`
        rest = it.as_str();
        if escaped {
            if !(is_vchar(c) || is_wsp(c)) {
                return None; // Go: `mail: bad character in quoted-string`
            }
            out.push(c);
            escaped = false;
        } else if c == '"' {
            return Some((rest, out));
        } else if c == '\\' {
            escaped = true;
        } else if is_qtext(c) || is_wsp(c) {
            out.push(c);
        } else {
            return None;
        }
    }
}

/// validator `email` 标签（`baked_in.go:1887 isEmail`）= `ParseAddress` **且** `emailRegex`。
///
/// 两段缺一不可，已对生产实例逐条实测：
/// - 正则放行、`ParseAddress` 拒绝：`a@b.com.`（域名尾点，`consumeAtom` 的 trailing dot）；
/// - `ParseAddress` 放行、正则拒绝：`a@b`、`a@192.168.0.1`、`user@[127.0.0.1]`、`a@x-.com`、
///   `a@b_.com`、`a@-b.com`。
pub fn is_valid_email_field(s: &str) -> bool {
    mail_parse_ok(s) && email_regex().is_match(s)
}

/// Go `pkg/util/validator.go:27 IsValidUsername`：`^[a-zA-Z0-9_]{3,20}$`。
///
/// 字节长度与 rune 长度只在纯 ASCII 时相等，而非 ASCII 字符会被字符集检查拒掉，
/// 因此按字节判定与 Go 按 rune 判定结论一致。
pub fn is_valid_username(s: &str) -> bool {
    let b = s.as_bytes();
    (3..=20).contains(&b.len()) && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// validator `email` 标签译文（生产实测：`email must be a valid email address` /
/// `email必须是一个有效的邮箱`）。
fn email_message(field: &str, zh: bool) -> String {
    if zh {
        format!("{field}必须是一个有效的邮箱")
    } else {
        format!("{field} must be a valid email address")
    }
}

/// 305 载荷（`pkg/app/form.go:70` + `ValidErrors.ErrorsToString/MapsToString`）：
/// `data` 是 JSON **字符串** `[{"field":"msg"},...]`，`details` 是逗号拼接。
fn invalid_params(errors: Vec<(&str, String)>) -> FnsError {
    let details = errors
        .iter()
        .map(|(_, m)| m.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let arr: Vec<Value> = errors
        .iter()
        .map(|(k, m)| json!({ (*k).to_string(): m.clone() }))
        .collect();
    let data = serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string());
    FnsError::res(ERR_INVALID_PARAMS, Some(details), Some(Value::String(data)))
}

fn header(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Go `pkg/app/app.go:211 IsWebGUI` → `:195 GetClientType`：`x-client` 头优先，
/// 缺失回退 `?client=`，再大小写不敏感比较。
fn is_webgui(headers: &HeaderMap, q: &HashMap<String, String>) -> bool {
    let h = header(headers, "x-client");
    let client = if h.is_empty() {
        q.get("client").cloned().unwrap_or_default()
    } else {
        h
    };
    client.eq_ignore_ascii_case("webgui")
}

/// Go `user_service.go:449 IsRegisterEnabled`。
async fn is_register_enabled(state: &AppState) -> bool {
    if !state.cfg().register_is_enable {
        return false;
    }
    // `admin-uid == 0`：仅当库内没有未删除用户时放行（Go GetAllUIDs 叠 is_deleted = 0）。
    // Go 侧查询出错时 `err == nil` 不成立 → 放行，这里保持一致。
    if state.cfg().admin_uid == 0 {
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user WHERE is_deleted = 0")
            .fetch_one(&state.db.main)
            .await;
        if let Ok(n) = count {
            if n > 0 {
                return false;
            }
        }
    }
    true
}

pub async fn register(
    State(state): State<Arc<AppState>>,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Extension(TraceId(trace_id)): Extension<TraceId>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body_bytes: axum::body::Bytes,
) -> FnsResult<Json<Value>> {
    // 只读模式（影子实例）：注册会写 `user`/`auth_token`，必须拒绝。Go 无此概念。
    if state.cfg().readonly {
        return Err(FnsError::with_details(
            ERR_SERVER_INTERNAL,
            "read-only mode: register is disabled",
        ));
    }
    // RequireWebGUI 第一层（router_api.go:60 挂组 + webgui_auth.go:35）
    if !is_webgui(&headers, &q) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            "This action is restricted to webgui client only",
        ));
    }

    // 参数绑定（handler_user.go:49 BindAndValid）：解码失败 / 字段类型不符
    // → Go 走非 ValidationErrors 分支：data 为字符串 "null"、details 为空串。
    let body: RegisterRequest = match serde_json::from_slice(&body_bytes) {
        Ok(b) => b,
        Err(_) => {
            return Err(FnsError::res(
                ERR_INVALID_PARAMS,
                Some(String::new()),
                Some(Value::String("null".to_string())),
            ))
        }
    };

    let email = body.email.unwrap_or_default();
    let username = body.username.unwrap_or_default();
    let password = body.password.unwrap_or_default();
    let confirm = body.confirm_password.unwrap_or_default();

    // 字段级校验，顺序 = 结构体字段顺序（email → username → password → confirmPassword）
    let mut errs: Vec<(&str, String)> = Vec::new();
    if email.is_empty() {
        errs.push(("email", required_message("email", zh_fields)));
    } else if !is_valid_email_field(&email) {
        errs.push(("email", email_message("email", zh_fields)));
    }
    if username.is_empty() {
        errs.push(("username", required_message("username", zh_fields)));
    }
    if password.is_empty() {
        errs.push(("password", required_message("password", zh_fields)));
    }
    if confirm.is_empty() {
        errs.push((
            "confirmPassword",
            required_message("confirmPassword", zh_fields),
        ));
    }
    if !errs.is_empty() {
        return Err(invalid_params(errs));
    }

    // 410 注册开关（user_service.go:102）
    if !is_register_enabled(&state).await {
        return Err(FnsError::app(ERR_REGISTER_DISABLED, &trace_id));
    }
    // 406 用户名规则（validator.go:27）
    if !is_valid_username(&username) {
        return Err(FnsError::app(ERR_USERNAME_NOT_VALID, &trace_id));
    }
    // 409 两次密码一致（user_service.go:118）
    if password != confirm {
        return Err(FnsError::app(ERR_PASSWORD_NOT_MATCH, &trace_id));
    }

    // 邮箱归一化：trim + 小写（user_service.go:121）
    let email = email.trim().to_lowercase();

    // 405 邮箱查重（user_service.go:124 + dao/user_repository.go:114）
    let dup = sqlx::query("SELECT uid FROM user WHERE email = ? AND is_deleted = 0 LIMIT 1")
        .bind(&email)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    if dup.is_some() {
        return Err(FnsError::app(ERR_EMAIL_EXIST, &trace_id));
    }

    // 404 用户名查重（user_service.go:132 + dao/user_repository.go:125）
    let dup = sqlx::query("SELECT uid FROM user WHERE username = ? AND is_deleted = 0 LIMIT 1")
        .bind(&username)
        .fetch_optional(&state.db.main)
        .await
        .map_err(|e| FnsError::app_with_details(ERR_DB_QUERY, &trace_id, vec![e.to_string()]))?;
    if dup.is_some() {
        return Err(FnsError::app(ERR_USER_EXIST, &trace_id));
    }

    // bcrypt cost=10（pkg/util/password.go:11）；Go 侧失败返回 407（无 details）
    let hash =
        bcrypt::hash(&password, 10).map_err(|_| FnsError::app(ERR_PASSWORD_NOT_VALID, &trace_id))?;

    // 建用户（user_service.go:140 + dao/user_repository.go:133 Create）
    // `salt`/`token`/`avatar` 显式写空串（schema 默认同为 ""），`deleted_at` 保持 NULL。
    let now = now_naive();
    let inserted = sqlx::query(
        "INSERT INTO user (email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, ?, ?, '', '', '', 0, ?, ?)",
    )
    .bind(&email)
    .bind(&username)
    .bind(&hash)
    .bind(&now)
    .bind(&now)
    .execute(&state.db.main)
    .await
    .map_err(|e| FnsError::app_with_details(ERR_USER_REGISTER, &trace_id, vec![e.to_string()]))?;
    let uid = inserted.last_insert_rowid();

    // 登录令牌（user_service.go:151 `tokenService.CreateForLogin`）：
    // `client_type` 只取 `x-client` 头原值（handler_user.go:57），不回退 query。
    let client_type = header(&headers, "x-client");
    let user_agent = header(&headers, "User-Agent");
    let client_ip = header(&headers, "x-forwarded-for")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let nonce = random_nonce(16);
    let token_id = create_login_token(
        &state,
        uid,
        &nonce,
        &client_type,
        &client_ip,
        &user_agent,
        state.cfg().login_token_expiry_secs as i64,
        &now,
    )
    .await
    .map_err(|e| {
        FnsError::app_with_details(
            ERR_TOKEN_GENERATE,
            &trace_id,
            vec![e.details.unwrap_or_default()],
        )
    })?;

    let jwt = sign_token_full(
        &*state.cfg(),
        uid,
        "",
        token_id,
        &nonce,
        state.cfg().jwt_expiry_secs as i64,
    );

    // UserDTO（internal/dto/user_dto.go:38-48）：时间戳走 `timex.Time` 的
    // `2006-01-02 15:04:05`（pkg/timex/time.go:10/34），零值为 null。
    let data = json!({
        "uid": uid,
        "email": email,
        "username": username,
        "token": jwt,
        "tokenId": token_id,
        "avatar": "",
        "isDeleted": false,
        "updatedAt": fmt_naive(Some(now.clone())),
        "createdAt": fmt_naive(Some(now)),
    });
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_accepts_production_matrix() {
        for e in [
            "a@b.com",
            "a@b.c",
            "a@b.co.uk",
            "a@b.ABC",
            "a@b.cc",
            "a@b.museum",
            "a@b.cdefghijklmno",
            "a@ü.com",
            "a@x.测试",
            "ü@x.com",
            "a.b@x.com",
            "a+b@x.com",
            "a!b@c.com",
            "a@example.com",
            "user@example.com",
            "\"a b\"@x.com",
        ] {
            assert!(is_valid_email_field(e), "should accept {e:?}");
        }
    }

    #[test]
    fn email_rejects_production_matrix() {
        for e in [
            "a@b",
            "user@[127.0.0.1]",
            "a@1.2.3.4",
            "a@192.168.0.1",
            "a..b@x.com",
            "a@x-.com",
            "a@-b.com",
            "a@b..com",
            "a@b.com.",
            "a@b.co.",
            "a@.b.com",
            "a@b_.com",
            "a b@x.com",
            "a@b.com ",
            " a@b.com",
            "a@b.com\n",
            "a(x)@b.com",
            "\"\"@x.com",
        ] {
            assert!(!is_valid_email_field(e), "should reject {e:?}");
        }
    }

    #[test]
    fn username_rule_is_three_to_twenty_alnum_underscore() {
        assert!(is_valid_username("abc"));
        assert!(is_valid_username("a_b_c"));
        assert!(is_valid_username("Abc123"));
        assert!(is_valid_username("aaaaaaaaaaaaaaaaaaaa"));
        assert!(!is_valid_username("ab"));
        assert!(!is_valid_username("aaaaaaaaaaaaaaaaaaaaa"));
        assert!(!is_valid_username("ab c"));
        assert!(!is_valid_username("abc-"));
        assert!(!is_valid_username("用户"));
        assert!(!is_valid_username(""));
    }

    #[test]
    fn mail_parse_and_regex_both_required() {
        // Go ParseAddress 放行、正则拒绝
        assert!(!is_valid_email_field("a@b"));
        assert!(!is_valid_email_field("user@[127.0.0.1]"));
        // 正则放行、ParseAddress 拒绝（域名尾点）
        assert!(!is_valid_email_field("a@b.com."));
        // 空 quoted-string：Go `mail: empty quoted string in addr-spec`
        assert!(!is_valid_email_field("\"\"@x.com"));
    }
}
