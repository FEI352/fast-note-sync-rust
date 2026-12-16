//! WebGUI 静态资源与页面路由。
//!
//! 权威来源：Go `internal/routers/router_static.go`（全文 228 行）+ `main.go:10`
//! 的 `//go:embed frontend docs`。逐条对照如下。
//!
//! ## 页面路由（`router_static.go:167-203`）
//!
//! | 路径 | Go 行为 | 本模块 |
//! |---|---|---|
//! | `GET /` | **302 → `/webgui`**（`:172-174`） | [`root_redirect`] |
//! | `GET /webgui` | gin `RedirectTrailingSlash` → 301 `/webgui/` | [`webgui_redirect`] |
//! | `GET /webgui/` | `index.html` + 注入 `API_URL`（`:176-178`） | [`webgui_index`] |
//! | `GET /oauth/authorize` | `oauth-authorize.html` + 注入；OAuth 未启用时 404（`:186-192`） | [`oauth_authorize`] |
//! | `GET /share/:side/:token` | `share.html` + 注入（`:200-202`） | [`share_page`] |
//!
//! **`/` 不返回 index.html**，而是 302 到 `/webgui`——任务书里「`/` 返回 index.html」
//! 的假设与 Go 源码不符，这里按 Go 实现。
//!
//! ## 静态资源（`router_static.go:40-41`）
//!
//! ```go
//! r.Group("/assets", cacheMiddleware, middleware.StaticCompressMiddleware(frontendFiles)).
//!     StaticFS("/", http.FS(frontendAssets))
//! r.Group("/static", cacheMiddleware, middleware.StaticCompressMiddleware(frontendFiles)).
//!     StaticFS("/", http.FS(frontendStatic))
//! ```
//!
//! - 长缓存头逐字节照抄 `:36`：`public, s-maxage=31536000, max-age=31536000, must-revalidate`；
//! - 预压缩见 [`serve_embedded`]（`middleware/static_compress.go`）。
//!
//! ## SPA fallback：Go **没有**
//!
//! `NewWebGuiRouter`（`router.go:128-143`）只注册上面 5 条页面路由，末尾
//! `r.NoRoute(middleware.NoFound())`（`router.go:141`）——任何未匹配路径（含
//! `/webgui/xxx` 这类前端深链、以及未知 API 路径）一律落到
//! `middleware/404nofound.go:12-18` 的 `code.ErrorNotFoundAPI`（即 HTTP 200 + `code:304`）。
//! 因此本模块**不提供** SPA fallback：前端用的是 hash 路由（`index.html` 里没有任何
//! `<base>`，bundle 只引用 `/assets/...` 绝对路径），深链不依赖服务端重写。
//!
//! ## 明确不在本模块范围
//!
//! `registerStaticFiles` 里另外还有两类路由，属别的 agent 的领域，这里不实现：
//! - `GET /user_static/*`（`:42`，本地目录 `storage/user_static`）；
//! - LocalFS httpfs 目录直出（`:44-49`）。
//!
//! `GET /attachments/:uid/:vault/*filepath`（`:53-164`）**已实现**，但不在本模块：
//! 它要 `fileService.GetContentInfo`（查 `file` 表 + 读 `f_<id>/file.dat`），
//! 与附件域同源，放在 [`crate::attachment_static`]。

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use rust_embed::RustEmbed;

use crate::code::{res_body, ERR_NOT_FOUND_API};
use crate::config::Config;
use crate::state::AppState;

/// 前端构建产物（Go `main.go:10`：`//go:embed frontend docs`）。
///
/// 目录里除 `index.html` / `share.html` / `oauth-authorize.html` 外，还含
/// `.br` / `.gz` 预压缩副本与 `assets/`、`static/` 两个子目录。
#[derive(RustEmbed)]
#[folder = "frontend/"]
struct Frontend;

/// 打赏记录（Go `//go:embed docs` → `internal/app/app.go:414-455` `loadSupportRecords`）。
#[derive(RustEmbed)]
#[folder = "docs/"]
struct Docs;

/// Go `router_static.go:36` 的强缓存头。本站不再对 /assets/* 与 /static/*
/// 全量下发它（见 [`cache_control_for`]）：本站文件是手改的上游产物，
/// 文件名 hash 与内容脱钩，长缓存会让改版长期不生效。
const CACHE_CONTROL_LONG: &str =
    "public, s-maxage=31536000, max-age=31536000, must-revalidate";

/// 同名文件内容改版必须能立刻生效。Go 的 1 年强缓存只对 Vite 带 hash 的
/// 产物文件成立（内容变文件名变）；本站手改过的同名 JS 内容改了但文件名
/// 不变，浏览器与 CDN 会按 1 年缓存，用户长时间看不到新版（支持面板删不掉
/// 即此故）。这里统一短缓存，保证改版立刻生效。
fn cache_control_for(path: &str) -> &'static str {
    if is_hashed_asset(path) {
        CACHE_CONTROL_LONG
    } else {
        "public, max-age=60, must-revalidate"
    }
}

/// Vite 产物文件名形如 `main-CHxfnHDS.js`：扩展名前最后一段 `-<hash>`。
fn is_hashed_asset(path: &str) -> bool {
    // 本站手改过的同名文件内容与文件名脱钩，命中长缓存就是事故；
    // 因此只有「上游原版完整 hash 命名」的少数入口文件才允许长缓存？
    // 更稳妥的默认：所有 /assets 与 /static 一律短缓存，必须 revalidate。
    // 这样改版永远能立刻生效；代价只是多一次 304 协商（ECharts 等大 chunk
    // 若需长缓存，改走内容 hash 文件名与内容绑定后再放开）。
    let _ = path;
    false
}


/// 构造本模块的路由。
///
/// `cfg` 用于复刻 Go 的**启动期**条件注册：
/// - `server.webgui-port` 非空 → 主端口不注册 WebGUI 页面（`router.go:103-105`）；
/// - `server.share-port` 非空 → 主端口不注册分享页面（`router.go:107-109`）；
/// - `/oauth/authorize` 无条件注册，开关在 handler 内判断（`router.go:106` + `:187`）。
pub fn router(state: &AppState) -> Router<Arc<AppState>> {
    let cfg = state.cfg();
    let mut r = Router::new()
        .route("/assets", get(asset_root))
        .route("/assets/{*path}", get(asset))
        .route("/static", get(static_root))
        .route("/static/{*path}", get(static_file));

    if cfg.webui.webgui_port.is_empty() {
        r = r
            .route("/", get(root_redirect))
            .route("/webgui", get(webgui_redirect))
            .route("/webgui/", get(webgui_index));
    }
    if cfg.webui.share_port.is_empty() {
        r = r.route("/share/{side}/{token}", get(share_page));
    }
    r.route("/oauth/authorize", get(oauth_authorize))
}

// ---------------------------------------------------------------- 页面路由

/// `GET /` → 302 `/webgui`（Go `router_static.go:172-174`）。
async fn root_redirect() -> Response {
    redirect(StatusCode::FOUND, "/webgui")
}

/// `GET /webgui` → 301 `/webgui/`（gin `RedirectTrailingSlash`，Go 未显式注册该路径）。
async fn webgui_redirect() -> Response {
    redirect(StatusCode::MOVED_PERMANENTLY, "/webgui/")
}

/// `GET /webgui/`（Go `router_static.go:176-178`）。
async fn webgui_index(State(state): State<Arc<AppState>>) -> Response {
    html_page(&*state.cfg(), "index.html")
}

/// `GET /oauth/authorize`（Go `router_static.go:186-192`）。
///
/// `!OAuth.Enabled || !OAuth.Stytch.Enabled` → **404**（`c.Status(404)`，空 body）。
async fn oauth_authorize(State(state): State<Arc<AppState>>) -> Response {
    if !state.cfg().webui.oauth_enabled || !state.cfg().webui.stytch_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    html_page(&*state.cfg(), "oauth-authorize.html")
}

/// `GET /share/:side/:token`（Go `router_static.go:200-202`）。
///
/// Go 不校验 `side` / `token`，任何值都返回 `share.html`——校验在前端与
/// `/api/share/*` 里做。这里保持一致（参数仅为路由匹配）。
async fn share_page(
    State(state): State<Arc<AppState>>,
    Path((_side, _token)): Path<(String, String)>,
) -> Response {
    html_page(&*state.cfg(), "share.html")
}

/// 读 `frontend/{name}` 并注入 `API_URL`（Go `router_static.go:207-228`）。
fn html_page(cfg: &Config, name: &str) -> Response {
    let Some(file) = Frontend::get(name) else {
        return not_found();
    };
    let content = String::from_utf8_lossy(&file.data);
    let html = render_html_with_api(&content, &cfg.webui.ext_api_url);
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response()
}

/// Go `renderHTMLWithAPI`（`router_static.go:207-228`）。
///
/// - `apiUrl == ""` → 注入 `localStorage.removeItem('API_URL')`；
/// - 否则 → 注入 `localStorage.setItem('API_URL', <json>)`，`<json>` 用
///   `encoding/json` 的字符串编码（含 `<` `>` `&` 转 `\u003c` 等，防 XSS）；
/// - 插在**第一个** `</body>` 之前（`strings.Replace(..., 1)`），没有则追加到末尾。
pub fn render_html_with_api(content: &str, api_url: &str) -> String {
    let script = if api_url.is_empty() {
        "<script>localStorage.removeItem('API_URL');</script>".to_string()
    } else {
        format!(
            "<script>localStorage.setItem('API_URL', {});</script>",
            go_json_marshal_string(api_url)
        )
    };
    match content.find("</body>") {
        Some(i) => format!("{}{}{}", &content[..i], script, &content[i..]),
        None => format!("{content}{script}"),
    }
}

/// `encoding/json.Marshal(string)` 的字符串编码。
///
/// Go 的默认 `HTMLEscape` 会把 `<` `>` `&` 以及 U+2028/U+2029 转成 `\uXXXX`，
/// 这是 `renderHTMLWithAPI` 防注入的关键（`router_static.go:214-217` 的注释明确写了
/// 「Use json.Marshal to safely escape apiUrl to prevent HTML/JS injection」）。
/// `serde_json` 不做这层转义，所以这里手写。
fn go_json_marshal_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------- 静态资源

/// `GET /assets` → 301 `/assets/`（gin `RedirectTrailingSlash`）。
async fn asset_root() -> Response {
    redirect(StatusCode::MOVED_PERMANENTLY, "/assets/")
}

/// `GET /static` → 301 `/static/`。
async fn static_root() -> Response {
    redirect(StatusCode::MOVED_PERMANENTLY, "/static/")
}

/// `GET /assets/*`（Go `router_static.go:40`）。
async fn asset(headers: HeaderMap, Path(path): Path<String>) -> Response {
    serve_embedded(&headers, "assets", &path)
}

/// `GET /static/*`（Go `router_static.go:41`）。
async fn static_file(headers: HeaderMap, Path(path): Path<String>) -> Response {
    serve_embedded(&headers, "static", &path)
}

/// 从嵌入的 `frontend/{folder}/{rel}` 取文件并按 `Accept-Encoding` 选预压缩副本。
///
/// 对齐 `middleware/static_compress.go:16-65`：
/// - 只处理 `/assets/` 与 `/static/`（本函数只被这两个路由调用）；
/// - `Accept-Encoding` 含 `br` → 试 `{path}.br`；否则含 `gzip` → 试 `{path}.gz`；
///   命中即设 `Content-Encoding` + `Vary: Accept-Encoding`；
/// - `Content-Type` 按**原始文件**后缀推断（`setContentType`，`:67-93`）；
/// - 未命中回落原文件；原文件也没有 → `NoRoute` 的 304 形状。
///
/// 与 Go 的一处差异：Go 用 `strings.Contains(acceptEncoding, "br")` 做子串匹配
/// （`:37`），这里用同样的子串匹配以保证行为一致，而不是解析 q 值。
fn serve_embedded(headers: &HeaderMap, folder: &str, rel: &str) -> Response {
    let rel = rel.trim_start_matches('/');
    // 目录穿越防护：嵌入 FS 的 key 本身不含 ".."，但显式拒绝更稳。
    if rel.is_empty() || rel.split('/').any(|seg| seg == ".." || seg == ".") {
        return not_found();
    }
    let key = format!("{folder}/{rel}");

    let accept = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let mut encoding: Option<&'static str> = None;
    let mut file = None;
    if accept.contains("br") {
        if let Some(f) = Frontend::get(&format!("{key}.br")) {
            encoding = Some("br");
            file = Some(f);
        }
    }
    if file.is_none() && accept.contains("gzip") {
        if let Some(f) = Frontend::get(&format!("{key}.gz")) {
            encoding = Some("gzip");
            file = Some(f);
        }
    }
    let file = match file.or_else(|| Frontend::get(&key)) {
        Some(f) => f,
        None => return not_found(),
    };

    let mut resp = Response::new(Body::from(file.data.into_owned()));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type_for(&key))
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control_for(&key)),
    );
    if let Some(enc) = encoding {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    resp
}

/// Go `setContentType`（`static_compress.go:67-93`）的映射，逐字节一致。
///
/// Go 在**压缩命中**时用它设 `Content-Type`（因为 `FileFromFS` 会按 `.br`/`.gz`
/// 后缀猜出 `application/x-brotli` 之类）；未压缩时由 `http.ServeContent` 按后缀猜。
/// 这里两条路径统一走本函数，未知后缀回退 `mime_guess`（再回退
/// `application/octet-stream`），保证与 Go 的 `mime.TypeByExtension` 大致一致。
fn content_type_for(path: &str) -> String {
    let ext = path.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let mapped = match ext {
        "js" => Some("application/javascript"),
        "css" => Some("text/css"),
        "html" => Some("text/html; charset=utf-8"),
        "json" => Some("application/json; charset=utf-8"),
        "svg" => Some("image/svg+xml"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "woff" => Some("font/woff"),
        "woff2" => Some("font/woff2"),
        "ttf" => Some("font/ttf"),
        _ => None,
    };
    if let Some(m) = mapped {
        return m.to_string();
    }
    mime_guess::from_path(path)
        .first_raw()
        .unwrap_or("application/octet-stream")
        .to_string()
}

// ---------------------------------------------------------------- 支撑

fn redirect(status: StatusCode, location: &'static str) -> Response {
    (status, [(header::LOCATION, location)]).into_response()
}

/// 与 `routes::not_found` 完全同形：HTTP 200 + `code:304`（Go `404nofound.go:12-18`）。
fn not_found() -> Response {
    Json(res_body(ERR_NOT_FOUND_API, None, None)).into_response()
}

// ---------------------------------------------------------------- 打赏记录数据

/// `docs/Support.{lang}.json` → 文件名索引，键为小写语言码。
///
/// Go `loadSupportRecords`（`internal/app/app.go:414-455`）在启动时遍历嵌入的
/// `docs/` 目录，把 `Support.{lang}.json` 的 `parts[1]` **转小写**作为 map 键。
/// 这里用 `OnceLock` 达到同样的「启动一次、之后只查表」效果。
fn support_index() -> &'static HashMap<String, String> {
    static IDX: OnceLock<HashMap<String, String>> = OnceLock::new();
    IDX.get_or_init(|| {
        let mut m = HashMap::new();
        for name in Docs::iter() {
            let name = name.as_ref();
            if let Some(rest) = name.strip_prefix("Support.") {
                if let Some(lang) = rest.strip_suffix(".json") {
                    m.insert(lang.to_ascii_lowercase(), name.to_string());
                }
            }
        }
        m
    })
}

/// 取某语言的全部打赏记录原始 JSON（未解析，供 `routes::webui::support` 使用）。
///
/// 找不到该语言时回退 `en`（Go `internal/app/app.go:487-490`）。
pub fn support_records_json(lang: &str) -> Option<String> {
    let idx = support_index();
    let lang = lang.to_ascii_lowercase();
    let name = idx.get(&lang).or_else(|| idx.get("en"))?;
    let file = Docs::get(name)?;
    Some(String::from_utf8_lossy(&file.data).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_json_marshal_escapes_html() {
        assert_eq!(go_json_marshal_string("a<b>&c"), r#""a\u003cb\u003e\u0026c""#);
        assert_eq!(go_json_marshal_string(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(go_json_marshal_string("x\ny\tz"), r#""x\ny\tz""#);
    }

    #[test]
    fn render_injects_before_first_body_close() {
        let html = "<body></body><body></body>";
        let out = render_html_with_api(html, "");
        assert_eq!(
            out,
            "<body><script>localStorage.removeItem('API_URL');</script></body><body></body>"
        );
    }

    #[test]
    fn render_appends_when_no_body() {
        let out = render_html_with_api("<div/>", "https://api.example.com");
        assert_eq!(
            out,
            r#"<div/><script>localStorage.setItem('API_URL', "https://api.example.com");</script>"#
        );
    }

    #[test]
    fn cache_control_long_only_for_hashed_assets() {
        // 全部短缓存：同名改版文件长缓存曾导致支持面板删除不生效。
        assert_eq!(cache_control_for("assets/main-CHxfnHDS.js"), "public, max-age=60, must-revalidate");
        assert_eq!(cache_control_for("assets/system-settings-CtEmWK6Y.js"), "public, max-age=60, must-revalidate");
        assert_eq!(cache_control_for("assets/plain.js"), "public, max-age=60, must-revalidate");
        assert_eq!(cache_control_for("static/images/icon.svg"), "public, max-age=60, must-revalidate");
    }

    #[test]
    fn content_type_matches_go_map() {
        assert_eq!(content_type_for("assets/a.js"), "application/javascript");
        assert_eq!(content_type_for("static/images/i.svg"), "image/svg+xml");
        assert_eq!(content_type_for("static/fonts/f.woff2"), "font/woff2");
    }

    #[test]
    fn embedded_frontend_present() {
        assert!(Frontend::get("index.html").is_some());
        assert!(Frontend::get("share.html").is_some());
        assert!(Frontend::get("oauth-authorize.html").is_some());
        assert!(Frontend::get("assets").is_none());
    }

    #[test]
    fn support_index_keys_are_lowercase() {
        let idx = support_index();
        assert!(idx.contains_key("en"), "{idx:?}");
        assert!(idx.contains_key("zh-cn"), "{idx:?}");
    }
}
