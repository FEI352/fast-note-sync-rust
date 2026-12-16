//! 附件模拟静态访问入口：`GET /attachments/:uid/:vault/*filepath`。
//!
//! 权威来源：Go `internal/routers/router_static.go:53-164`（`registerStaticFiles` 末尾），
//! 上游注释「附件模拟静态访问入口，主要提供给 nginx 访问」（`:51-52`）。它是
//! **无条件注册**的（不在任何 `if cfg...` 里，`:53`），所有开关都在 handler 内部，
//! 所以本模块也在 [`router`] 里无条件注册、在 [`get_attachment`] 里判配置——
//! 否则「未启用时返回 404」与「路由不存在时返回 200+`code:304`」会不一致。
//!
//! ## Go 的实际行为（逐行）
//!
//! | # | 判断 | Go 行 | 失败时 |
//! |---|---|---|---|
//! | 1 | `cfg.AttachmentStatic.IsEnable` | `:57` | 404 空体 |
//! | 2 | `AllowedVaults` 与 `AllowedTypes` **都非空** | `:64` | 404 空体 |
//! | 3 | `strconv.ParseInt(uidStr, 10, 64)` | `:69-73` | 404 空体 |
//! | 4 | 对 `vault` / `filepath` **再做一次** `url.PathUnescape` | `:78-88` | 解码失败则用原文 |
//! | 5 | `filepath` 去掉**一个**前导 `/`；两者非空 | `:90-94` | 404 空体 |
//! | 6 | `AllowedVaults[uidStr]` 存在且**包含 `vault`** | `:97-110` | 404 空体 |
//! | 7 | `filepath` 的后缀 ∈ `AllowedTypes`（两侧转小写） | `:113-125` | 404 空体 |
//! | 8 | `fileSvc.GetContentInfo`（= 查 `file` 表 + 读盘） | `:140-145` | 404 空体 |
//! | 9 | `os.Open(savePath)` | `:147-152` | 404 空体 |
//! | 10 | 设头后用 `http.ServeContent` 出流 | `:154-163` | — |
//!
//! ### 鉴权：**完全没有**
//!
//! 这条路由不在任何 auth 组里（对比 `/api/file` 走 `UserAuthToken`），
//! 唯一的门禁就是第 1/2/6/7 条配置。设计意图是「nginx 先做鉴权再反代」，
//! 但**服务本身没有身份概念**：任何能连到这个端口的人，只要猜到
//! `uid + vault + 白名单后缀`，就能拿走附件。
//!
//! ### 读的是哪个目录
//!
//! 不是 `storage/uploads`，也不是按请求路径拼的目录。`GetContentInfo`
//! （`internal/service/file_service.go:672-738`）只做两件事：
//!
//! 1. `vaultService.MustGetID`（`:674-677`）→ 库里查 `u_<uid>` 分库的 `vault` 行；
//! 2. 用 `EncodeHash32(path)` 查 `file` 表（`:686-728`，精确 hash 未命中且
//!    path 不含 `/` 时再按 `path LIKE '%<path>'` 后缀模糊查一次，`:697-702`），
//!    命中的行**已被 `fillFilePath`（`internal/dao/file_repository.go:121-168`）
//!    覆写**成 `storage/vault/u_<uid>/file/f_<fileID>/file.dat`。
//!
//! 也就是说**磁盘路径完全由 (uid, file_id) 决定，请求里的 filepath 只参与 DB 查询**，
//! 所以 Go 侧其实「结构上」没有目录穿越——`..` 只会查不到行而 404。
//! 但这依赖「DB 行一定由服务端写」这个前提，一旦有别的写入口（备份恢复、DB 直改、
//! 未来的客户端可控 save_path）就会被绕过；本实现在此之上**再加两道硬防护**，
//! 见下节。
//!
//! ### 返回什么
//!
//! `http.ServeContent`（`router_static.go:160`）：
//! - `Content-Type`：`mime.TypeByExtension(filepath.Ext(file.Path))`，未命中回落
//!   `application/octet-stream`（`file_service.go:712-717`），**不是**按请求后缀猜；
//! - `Cache-Control`：`public, s-maxage=31536000, max-age=31536000, must-revalidate`（`:156-158`）；
//! - `ETag`：`content_hash`，空则 `path_hash`（`file_service.go:719-723`）；
//! - `Last-Modified` / `Accept-Ranges: bytes` / `Content-Length`：`ServeContent` 自己加；
//! - `Range` → 206 + `Content-Range`，不可满足 → 416 + `Content-Range: bytes */<size>`；
//! - `If-None-Match` 命中 → 304；
//! - **没有 `Content-Disposition`**（`ServeContent` 不设这个头，`name` 参数只用于
//!   在 `Content-Type` 缺失时按名字猜类型；这里的 `Content-Type` 已经由 DB 行给出）。
//!
//! 注意 `ServeContent` 的 `If-Modified-Since` 分支在设置了 `ETag` 时被
//! `checkPreconditions` 抢先（`If-None-Match` 优先），两条分支本模块都实现。
//!
//! ## 本实现额外加的路径穿越防护
//!
//! 任务要求「Go 没做我们也要做」，这条路由是暴露给 nginx 的入口：
//!
//! 1. **相对路径净化**（[`safe_rel_path`]）：拒绝 NUL 字节；按 `/` 与 `\` 切段，
//!    任何一段是 `..` 或 `.` 即拒（同时覆盖 `%2e%2e` 解码后的形态）。
//! 2. **落盘路径圈禁**（[`safe_dat_path`]）：拿到行之后，把
//!    `vault/u_<uid>/file/f_<id>/file.dat` **canonicalize**（解掉所有符号链接），
//!    再断言它仍在 canonicalize 后的 `vault/u_<uid>/file/` 之下。这挡住
//!    「`file.dat` 被换成指向 `/etc/passwd`、`/data/fast-note-sync/...` 的符号链接」
//!    这类 Go 侧完全没有防御的逃逸。
//!
//! 两道防护命中时统一 **404 空体**，与 Go 其它失败分支的可见行为一致
//! （不泄露「路径非法」与「文件不存在」的区别）。
//!
//! ## 已知偏差（与 Go 相比）
//!
//! - 416 的响应体是空的，Go 是 `invalid range: failed to overlap` 文本；
//! - `Content-Type` 用 `src/routes/file.rs` 的同一张表（覆盖常见附件后缀），
//!   Go 在 Linux 上还会读 `/etc/mime.types`，两者对生僻后缀可能不同；
//! - 只实现单区间 `Range`（多区间回落整文件 200），与 `GET /api/file` 现状一致；
//! - `HEAD` 由 axum 的 `get()` 一并接住并去掉 body；Go 只注册了 `GET`，
//!   gin 对未注册方法的 `HEAD` 会落到 `NoRoute`。对 nginx 场景无影响。
//!
//! ## 只读模式
//!
//! 这条路由**只读**（查库 + 读盘），`FNS_READONLY=true` 下行为完全不变，
//! 不需要任何门禁——见 `tests/attachment_static.rs` 的 `readonly_mode_still_serves`。

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::config::Config;
use crate::file_common;
use crate::hash::encode_hash32;
use crate::state::AppState;

/// Go `Cache-Control`（`router_static.go:156-158`），逐字节一致。
const CACHE_CONTROL_LONG: &str =
    "public, s-maxage=31536000, max-age=31536000, must-revalidate";

/// 注册路由。与 Go `:53` 一样**无条件**注册（开关在 handler 内），
/// 这样「未启用」返回的是 404 而不是 `NoRoute` 的 200+`code:304`。
pub fn router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/attachments/{uid}/{vault}/{*filepath}",
        get(get_attachment),
    )
}

/// Go `router_static.go:53-164` 的 handler。
async fn get_attachment(
    State(state): State<Arc<AppState>>,
    Path((uid_raw, vault_raw, filepath_raw)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let att = state.cfg().attachment_static.clone();

    // 1. `!IsEnable` → 404（`:57-60`）。
    if !att.is_enable {
        return not_found();
    }
    // 2. 两张白名单任一为空 → 404（`:64-68`）。
    if att.allowed_vaults.is_empty() || att.allowed_types.is_empty() {
        return not_found();
    }
    // 3. uid 必须能按 base10 int64 解析（`:69-73`）。
    let Ok(uid) = uid_raw.parse::<i64>() else {
        return not_found();
    };

    // 4. 再解一次百分号编码（`:78-88`）。axum 的 `Path` 已经解过一层
    //    （等价于 net/http 把 `URL.Path` 解好），Go 在 handler 里又调了一次
    //    `url.PathUnescape`，所以这里补上同样的一次；解码失败回落原文。
    //    注意必须用 PathUnescape 语义（`+` **不**转空格），不能用 query 那套。
    let vault = path_unescape(&vault_raw).unwrap_or(vault_raw);
    // 5. `strings.TrimPrefix(filepath, "/")`——只去**一个**前导斜杠（`:90`）。
    //    gin 的 `*filepath` 带前导 `/`，axum 的 catch-all 通常不带，两种都接住。
    let decoded_fp = path_unescape(&filepath_raw).unwrap_or(filepath_raw);
    let filepath = decoded_fp
        .strip_prefix('/')
        .unwrap_or(decoded_fp.as_str())
        .to_string();
    if vault.is_empty() || filepath.is_empty() {
        return not_found();
    }

    // 硬防护 1：路径穿越 / NUL / 点段（Go 无此检查，这里先挡掉再看库）。
    if !safe_rel_path(&filepath) {
        return not_found();
    }

    // 6. uid → 库名白名单。**键用 URL 里的原始字符串**（Go `:97` 用 `uidStr`）。
    let Some(vaults) = att.allowed_vaults.get(&uid_raw) else {
        return not_found();
    };
    if !vaults.iter().any(|v| v == &vault) {
        return not_found();
    }

    // 7. 后缀白名单，两侧小写比较（`:113-125`）。`filepath.Ext` 语义见 [`go_ext`]。
    let ext = go_ext(&filepath);
    if !att.allowed_types.iter().any(|t| *t == ext) {
        return not_found();
    }

    // 8. `GetContentInfo` 的第一段：`vaultService.MustGetID`（`file_service.go:674-677`）。
    //    Go 的 MustGetID 不建库（`vault_service.go:184-202`），查不到即 err → 404。
    let Ok(vault_id) = file_common::lookup_vault(&state, uid, &vault).await else {
        return not_found();
    };

    // 8'. 按 `EncodeHash32(path)` 精确查；path 不含 `/` 时再走一次
    //     `path LIKE '%<path>'` 后缀模糊（`file_service.go:686-702`）。
    let path_hash = encode_hash32(&filepath);
    let Ok(pool) = state.db.file(uid).await else {
        return not_found();
    };
    let mut found = match file_common::find_by_path_hash(&pool, vault_id, &path_hash).await {
        Ok(v) => v,
        Err(_) => return not_found(),
    };
    if found.is_none() && !filepath.contains('/') {
        found = match file_common::find_by_path_like(&pool, vault_id, &filepath).await {
            Ok(v) => v,
            Err(_) => return not_found(),
        };
    }
    let Some(row) = found else {
        return not_found();
    };
    // 回收站里的行不可见（`file_service.go:718-728`，路由从不传 isRecycle）。
    if row.is_deleted() {
        return not_found();
    }

    // 硬防护 2：落盘路径圈禁（解符号链接后必须仍在 `vault/u_<uid>/file/` 下）。
    let Some(disk_path) = safe_dat_path(&*state.cfg(), uid, row.id) else {
        return not_found();
    };
    // 9. 读盘失败 → 404（Go `:147-152` `os.Open` 失败即 404）。
    let Ok(bytes) = std::fs::read(&disk_path) else {
        return not_found();
    };

    // 10. 头 + `ServeContent`。
    let etag = if row.content_hash.is_empty() {
        row.path_hash.clone()
    } else {
        row.content_hash.clone()
    };
    serve_content(&headers, &row.path, bytes, row.mtime, &etag)
}

// ---------------------------------------------------------------------------
// 解码 / 路径语义
// ---------------------------------------------------------------------------

/// Go `url.PathUnescape`：只解 `%XX`，**不**把 `+` 当空格；非法编码返回 `None`
/// （调用方回落到原文，与 Go `:78-88` 的 `if err != nil { use raw }` 一致）。
fn path_unescape(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return None;
            }
            let hi = (b[i + 1] as char).to_digit(16)?;
            let lo = (b[i + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).to_string())
}

/// Go `path/filepath.Ext`：**最后一个 `/` 之后**的最后一段里的最后一个 `.` 起
/// （所以 `a.b/c` 的后缀是空、`a.b/c.d` 是 `.d`）。返回小写形式，供白名单比较。
///
/// Go 侧是 `ext := strings.ToLower(filepath.Ext(p))`（`router_static.go:114-115`）。
fn go_ext(p: &str) -> String {
    let base = match p.rfind('/') {
        Some(i) => &p[i + 1..],
        None => p,
    };
    match base.rfind('.') {
        Some(i) => base[i..].to_ascii_lowercase(),
        None => String::new(),
    }
}

/// 相对路径净化：拒绝 NUL、拒绝任何 `.` / `..` 段（`/` 与 `\` 都当分隔符）。
///
/// 空段（`a//b`、结尾 `/`）**不**拒：Go 会把它们原样送进 DB 查询，
/// 结果同样是 404（或命中一个真的这么命名的行），保持语义一致。
fn safe_rel_path(p: &str) -> bool {
    if p.contains('\0') {
        return false;
    }
    !p.split(['/', '\\']).any(|seg| seg == ".." || seg == ".")
}

/// 把行对应的物理路径 canonicalize 后圈禁在 `vault/u_<uid>/file/` 之内。
///
/// - `canonicalize` 解掉所有符号链接，并把相对 `data_dir` 变绝对；
/// - 目标不存在 / 目录不可读 / 逃出根 → `None`（调用方回 404）。
///
/// 路径本身由 `(uid, file_id)` 拼出（`config.rs::file_dat_path`），不含任何
/// 请求可控片段；这一层防的是「磁盘上被塞了符号链接或硬替换」。
fn safe_dat_path(cfg: &Config, uid: i64, file_id: i64) -> Option<PathBuf> {
    let candidate = cfg.file_dat_path(uid, file_id);
    let real = std::fs::canonicalize(&candidate).ok()?;
    let root = cfg.data_dir.join("vault").join(format!("u_{uid}")).join("file");
    let root_real = std::fs::canonicalize(&root).ok()?;
    if !real.starts_with(&root_real) {
        return None;
    }
    Some(real)
}

// ---------------------------------------------------------------------------
// 响应
// ---------------------------------------------------------------------------

/// Go 的失败形态：`c.AbortWithStatus(404)` = **404 空体**（不是 `Res` 信封）。
fn not_found() -> Response {
    StatusCode::NOT_FOUND.into_response()
}

/// `http.ServeContent` 的等价实现（对齐 `router_static.go:154-163` 的用法）。
///
/// 覆盖：`If-None-Match` → 304、`If-Modified-Since` → 304（仅当无 `If-None-Match`）、
/// `Range` → 206 / 416、`Last-Modified`、`Accept-Ranges`、`ETag`、`Cache-Control`。
/// `Content-Length` 交给 hyper 按实际 body 计算（206 时是分片长度）。
fn serve_content(
    headers: &HeaderMap,
    db_path: &str,
    bytes: Vec<u8>,
    mtime_ms: i64,
    etag: &str,
) -> Response {
    // `checkPreconditions`：If-None-Match 优先，命中即 304（Go 在 304 时会
    // 删掉 Content-Type/Content-Length，且设置了 ETag 时删 Last-Modified）。
    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    if let Some(inm) = inm {
        if inm
            .split(',')
            .any(|t| t.trim().trim_start_matches("W/") == etag)
        {
            return not_modified(etag);
        }
    } else if let Some(ims) = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|v| v.to_str().ok())
    {
        if mtime_ms > 0 {
            if let Some(t) = parse_http_date(ims) {
                if mtime_ms / 1000 <= t {
                    return not_modified(etag);
                }
            }
        }
    }

    let total = bytes.len() as u64;
    let mut status = StatusCode::OK;
    let mut body = bytes;
    let mut content_range: Option<String> = None;

    if let Some(raw) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        match parse_range(raw, total) {
            RangeSpec::Unsatisfiable => {
                // Go `ServeContent`：416 + `Content-Range: bytes */<size>`。
                let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                let h = resp.headers_mut();
                if let Ok(v) = format!("bytes */{total}").parse() {
                    h.insert(header::CONTENT_RANGE, v);
                }
                h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                return resp;
            }
            RangeSpec::Bytes(start, end) => {
                status = StatusCode::PARTIAL_CONTENT;
                content_range = Some(format!("bytes {start}-{end}/{total}"));
                body = body[start as usize..=end as usize].to_vec();
            }
            RangeSpec::Ignore => {}
        }
    }

    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    // Go 先设 Content-Type（`router_static.go:154-156`），`ServeContent` 不覆盖已有值。
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(crate::routes::file::content_type_for(db_path))
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(CACHE_CONTROL_LONG),
    );
    if !etag.is_empty() {
        if let Ok(v) = etag.parse() {
            h.insert(header::ETAG, v);
        }
    }
    if let Some(d) = http_date(mtime_ms) {
        if let Ok(v) = d.parse() {
            h.insert(header::LAST_MODIFIED, v);
        }
    }
    if let Some(cr) = content_range {
        if let Ok(v) = cr.parse() {
            h.insert(header::CONTENT_RANGE, v);
        }
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp
}

/// 304：只留 `ETag`（Go `writeNotModified` 删掉 Content-Type/Content-Length，
/// 且在 ETag 非空时删 Last-Modified）。
fn not_modified(etag: &str) -> Response {
    let mut resp = StatusCode::NOT_MODIFIED.into_response();
    if !etag.is_empty() {
        if let Ok(v) = etag.parse() {
            resp.headers_mut().insert(header::ETAG, v);
        }
    }
    resp
}

/// `time.Time`（毫秒）→ `Sun, 06 Nov 1994 08:49:37 GMT`（`http.TimeFormat`）。
fn http_date(mtime_ms: i64) -> Option<String> {
    if mtime_ms <= 0 {
        return None;
    }
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(mtime_ms)
        .map(|d| d.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

/// 解析 HTTP-date（`If-Modified-Since`），返回 Unix 秒。
///
/// 固定 `%a, %d %b %Y %H:%M:%S GMT` 等同于 `http.ParseTime` 的 RFC1123 分支
/// （另两种过时格式 `RFC850`/`ANSI C` 现代客户端不会发，忽略）。
fn parse_http_date(s: &str) -> Option<i64> {
    chrono::NaiveDateTime::parse_from_str(s.trim(), "%a, %d %b %Y %H:%M:%S GMT")
        .ok()
        .map(|d| d.and_utc().timestamp())
}

/// `Range: bytes=...` 的单区间解析结果。
enum RangeSpec {
    /// 可满足的单区间（闭区间）。
    Bytes(u64, u64),
    /// 区间全部越界 → 416。
    Unsatisfiable,
    /// 语法不认识 / 多区间 → 忽略 Range，整文件 200。
    Ignore,
}

/// 对齐 Go `ServeContent` 的 `parseRange` 常用子集：
/// `bytes=a-b` / `bytes=a-` / `bytes=-n`；`end` 超过长度时截到末尾；
/// `start >= total` 判不可满足（416）；总长为 0 时任何区间都不可满足。
fn parse_range(value: &str, total: u64) -> RangeSpec {
    let Some(spec) = value.trim().strip_prefix("bytes=") else {
        return RangeSpec::Ignore;
    };
    if spec.contains(',') {
        return RangeSpec::Ignore;
    }
    let Some((a, b)) = spec.split_once('-') else {
        return RangeSpec::Ignore;
    };
    let (a, b) = (a.trim(), b.trim());
    if total == 0 {
        return RangeSpec::Unsatisfiable;
    }
    if a.is_empty() {
        let Ok(n) = b.parse::<u64>() else {
            return RangeSpec::Ignore;
        };
        if n == 0 {
            return RangeSpec::Unsatisfiable;
        }
        let n = n.min(total);
        return RangeSpec::Bytes(total - n, total - 1);
    }
    let Ok(start) = a.parse::<u64>() else {
        return RangeSpec::Ignore;
    };
    if start >= total {
        return RangeSpec::Unsatisfiable;
    }
    let end = if b.is_empty() {
        total - 1
    } else {
        match b.parse::<u64>() {
            Ok(v) => v.min(total - 1),
            Err(_) => return RangeSpec::Ignore,
        }
    };
    if end < start {
        return RangeSpec::Unsatisfiable;
    }
    RangeSpec::Bytes(start, end)
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_unescape_matches_go_path_semantics() {
        assert_eq!(path_unescape("a%20b.png").as_deref(), Some("a b.png"));
        // 关键差异：Go 的 PathUnescape 不把 `+` 变成空格（那是 QueryUnescape）。
        assert_eq!(path_unescape("a+b.png").as_deref(), Some("a+b.png"));
        assert_eq!(path_unescape("%2e%2e").as_deref(), Some(".."));
        assert_eq!(path_unescape("%E4%B8%AD.png").as_deref(), Some("中.png"));
        // 非法编码 → None（调用方回落原文）
        assert_eq!(path_unescape("%zz"), None);
        assert_eq!(path_unescape("%2"), None);
    }

    #[test]
    fn go_ext_matches_filepath_ext() {
        assert_eq!(go_ext("a.png"), ".png");
        assert_eq!(go_ext("dir/a.PNG"), ".png");
        assert_eq!(go_ext("dir.v2/a"), "");
        assert_eq!(go_ext("dir.v2/a.b"), ".b");
        assert_eq!(go_ext("noext"), "");
        assert_eq!(go_ext(".hidden"), ".hidden");
        assert_eq!(go_ext("dir/"), "");
    }

    #[test]
    fn safe_rel_path_rejects_dot_segments() {
        assert!(safe_rel_path("a.png"));
        assert!(safe_rel_path("sub/dir/a.png"));
        assert!(safe_rel_path("中文 名字.png"));
        assert!(safe_rel_path("a..b.png"));
        assert!(!safe_rel_path(".."));
        assert!(!safe_rel_path("../etc/passwd"));
        assert!(!safe_rel_path("a/../../b.png"));
        assert!(!safe_rel_path("./a.png"));
        assert!(!safe_rel_path("a/./b.png"));
        assert!(!safe_rel_path("a\\..\\b.png"));
        assert!(!safe_rel_path("a/b\0.png"));
    }

    #[test]
    fn parse_range_subset() {
        assert!(matches!(parse_range("bytes=0-3", 10), RangeSpec::Bytes(0, 3)));
        assert!(matches!(parse_range("bytes=5-", 10), RangeSpec::Bytes(5, 9)));
        assert!(matches!(parse_range("bytes=-4", 10), RangeSpec::Bytes(6, 9)));
        assert!(matches!(parse_range("bytes=0-99", 10), RangeSpec::Bytes(0, 9)));
        assert!(matches!(parse_range("bytes=10-", 10), RangeSpec::Unsatisfiable));
        assert!(matches!(parse_range("bytes=9-3", 10), RangeSpec::Unsatisfiable));
        assert!(matches!(parse_range("bytes=-0", 10), RangeSpec::Unsatisfiable));
        assert!(matches!(parse_range("bytes=0-1", 0), RangeSpec::Unsatisfiable));
        assert!(matches!(parse_range("bytes=0-1,3-4", 10), RangeSpec::Ignore));
        assert!(matches!(parse_range("items=0-1", 10), RangeSpec::Ignore));
    }

    #[test]
    fn http_date_roundtrip() {
        // 1700000000 = Tue, 14 Nov 2023 22:13:20 GMT
        assert_eq!(
            http_date(1_700_000_000_000).as_deref(),
            Some("Tue, 14 Nov 2023 22:13:20 GMT")
        );
        assert_eq!(http_date(0), None);
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 GMT"), Some(1_700_000_000));
        assert_eq!(parse_http_date("garbage"), None);
    }
}
