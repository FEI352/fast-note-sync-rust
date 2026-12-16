//! 路由装配。

pub mod admin;
pub mod backup;
pub mod file;
pub mod folder;
pub mod git_sync;
pub mod health;
pub mod history;
pub mod login;
pub mod note;
pub mod note_link;
pub mod note_write;
pub mod oidc;
pub mod register;
pub mod notes;
pub mod setting;
pub mod storage;
pub mod stytch;
pub mod sync_log;
pub mod token;
pub mod user;
pub mod share;
pub mod vault;
pub mod webui;

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::{delete, get, patch, post, put};
use axum::{middleware, Json, Router};

use crate::code::{res_body, ERR_NOT_FOUND_API};
use crate::state::AppState;
use crate::trace::trace_middleware;
use crate::ws;

// 未实现端点（当前全部走 304 fallback，影子双跑阶段需逐个补齐）：
// - 存储配置 `/api/storage*`（Go `router_api.go:213-217`，属 WebGUI 管理面；
//   `storage` 块未交付代码）；
// - 注册 `POST /api/user/register`（Go `router_api.go:60`，属 WebGUI 管理面；
//   `register` 块未交付代码）；
// - 分享域剩余：`POST /api/share/password`、`POST /api/share/short_link`、
//   `GET /api/shares`、`GET /api/notes/share-paths`（Go `router_api.go:102/105/106/130`）；
// - WebGUI 管理面其余：admin/*、backup/*、git-sync/*、sync-logs、tokens、vault 写操作。
//
// 本轮十块已接入：
// - 附件域 `/api/file*`（P0-5）；
// - 文件夹域 `/api/folder*`（P0-7）；
// - 配置域 `/api/setting*`（P0-9）；
// - 历史版本读取/回滚 `/api/note/histor*`（P0-11）；
// - 全文检索（P0-12，走 `/api/notes?searchMode=content`，无独立路由）；
// - 双链（P0-13，`/api/note/backlinks`、`/api/note/outlinks` 与 `GET /api/note` 的 `fileLinks`）；
// - MCP 全传输 `/api/mcp`、`/api/mcp/sse`、`/api/mcp/message`（P0-1）；
// - 分享写/查/撤与只读入口 `/api/share`、`/api/share/note`、`/api/share/file`。
/// 全局 CORS 中间件，逐行对齐 Go `internal/middleware/cors.go`（`middleware.Cors`，
/// 在 `router.go` 三个分组上全局注册）。
///
/// 必须全局存在的原因：插件在连 WS 前用原生 `fetch()` 探 `/api/health`
/// （`probeApiRedirect`，origin 为 `app://obsidian.md`）。没有 CORS 头时浏览器直接
/// 拦响应、探针失败、插件永远走不到 WS 连接——2026-12-12 实测事故。
///
/// 语义（与 Go 一致）：
/// - 每响应恒带 Allow-Methods / Allow-Headers；
/// - `/api/health` 的 ACAO 恒 `*`；其余路径仅当 Origin 命中白名单或内置 scheme 时回显
///   并带 `Allow-Credentials: true`；
/// - `OPTIONS` 在鉴权前短路 204（无 body），不进任何 handler。
async fn cors_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: middleware::Next,
) -> Response {
    let path_is_health = req.uri().path() == "/api/health";
    let is_options = req.method() == Method::OPTIONS;
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let allowed_origin: String = if path_is_health {
        "*".to_string()
    } else if !origin.is_empty() {
        let cfg = state.cfg();
        if crate::mcp::cors_origin_allowed(
            &origin,
            &cfg.webui.cors_allowed_origins,
            &cfg.webui.ext_api_url,
        ) {
            origin // Go 回显原始 Origin（非归一化值）
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let mut resp = if is_options {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::NO_CONTENT;
        r
    } else {
        next.run(req).await
    };
    apply_cors_headers(resp.headers_mut(), &allowed_origin);
    resp
}

fn apply_cors_headers(hdrs: &mut HeaderMap, allowed_origin: &str) {
    hdrs.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static(crate::mcp::CORS_ALLOW_METHODS),
    );
    hdrs.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(crate::mcp::CORS_ALLOW_HEADERS),
    );
    if !allowed_origin.is_empty() {
        if let Ok(v) = HeaderValue::from_str(allowed_origin) {
            hdrs.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        }
        // ACAO 为 `*` 时不带 credentials（Go `cors.go:49-54`）。
        if allowed_origin != "*" {
            hdrs.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/health", get(health::check))
        .route("/api/version", get(health::version))
        // ---- 用户面补齐（Go router_api.go:62/160/209/126）----
        .route("/api/user/info", get(user::info))
        .route("/api/user/change_password", post(user::change_password))
        .route("/api/user/auth/oidc/config", get(oidc::config))
        .route("/api/auth/logout", post(user::logout))
        // ---- 令牌管理域（Go router_api.go:243-249，WebGUI 专属）----
        .route("/api/tokens", get(token::list))
        // Go `router_api.go:244` 只注册 DELETE；前端 bundle 里 `handleCleanExpiredTokens`
        // 也是 `method:"DELETE"`。Rust 原先多挂的 .post(...) 无上游/客户端依据，删掉以对齐契约。
        .route("/api/tokens/clean-expired", delete(token::clean_expired))
        .route("/api/token", post(token::create))
        .route("/api/token/{id}", put(token::update).delete(token::revoke))
        .route("/api/token/{id}/logs", get(token::list_logs))
        .route("/api/token/{id}/rotate", post(token::rotate))
        // ---- 管理面（Go router_api.go:110-113 / 194-204；方法均为 GET）----
        .route("/api/admin/check", get(admin::check))
        .route("/api/admin/ws_clients", get(admin::ws_clients))
        .route("/api/admin/config", get(admin::get_config).post(admin::update_config))
        .route("/api/admin/systeminfo", get(admin::systeminfo))
        .route("/api/admin/gc", get(admin::gc))
        .route("/api/admin/restart", get(admin::restart))
        .route("/api/note", get(note::get_note).post(note::create_or_update).delete(note_write::delete_note))
        .route("/api/notes", get(notes::list_notes))
        // ---- 双链（P0-13）：router_api.go:147-148 ----
        .route("/api/note/backlinks", get(note_link::backlinks))
        .route("/api/note/outlinks", get(note_link::outlinks))
        .route("/api/note/restore", put(note_write::restore_note))
        // ---- 历史版本（P0-11）：router_api.go:162-164 ----
        .route("/api/note/history", get(history::get_history))
        .route("/api/note/histories", get(history::list_histories))
        .route("/api/note/history/restore", put(history::restore_history))
        .route("/api/note/frontmatter", patch(note_write::patch_frontmatter))
        .route("/api/note/append", post(note_write::append_note))
        .route("/api/note/prepend", post(note_write::prepend_note))
        .route("/api/note/replace", post(note_write::replace_note))
        .route("/api/note/rename", post(note_write::rename_note))
        .route("/api/note/recycle-clear", delete(note_write::recycle_clear))
        // ---- 配置域（P0-9）：router_api.go:166-170 ----
        .route("/api/setting", get(setting::get_setting).post(setting::create_or_update).delete(setting::delete_setting))
        .route("/api/settings", get(setting::list_settings))
        .route("/api/setting/rename", post(setting::rename_setting))
        .route(
            "/api/vault",
            get(vault::list_vaults)
                .post(vault::create_or_update)
                .delete(vault::delete),
        )
        .route("/api/vault/rebuild-index", post(vault::rebuild_index))
        .route("/api/vault/force-delete-item", post(vault::force_delete_item))
        .route(
            "/api/storage",
            get(storage::list)
                .post(storage::create_or_update)
                .delete(storage::delete),
        )
        .route("/api/storage/enabled_types", get(storage::enabled_types))
        .route("/api/storage/validate", post(storage::validate))
        .route("/api/sync-logs", get(sync_log::list))
        // ---- 文件夹域（P0-7）：router_api.go:132-138 ----
        .route("/api/folder", get(folder::get_folder).post(folder::create_folder).delete(folder::delete_folder))
        .route("/api/folders", get(folder::list_folders))
        .route("/api/folder/notes", get(folder::list_folder_notes))
        .route("/api/folder/files", get(folder::list_folder_files))
        .route("/api/folder/tree", get(folder::folder_tree))
        // ---- 附件域（P0-5）：router_api.go:150-160 ----
        // `POST /api/file` 是 multipart 上传，需要放大 body 上限（axum 默认 2MB）。
        // 注意 Go 的 handler 名与实际语义相反：`GET /api/file` → `GetInfo`（原始内容，
        // `http.ServeContent`，handler_file.go:147）；`GET /api/file/info` → `Get`（元数据）。
        // Rust 按语义命名：`file::get_content` 挂在 `/api/file`，`file::get_info` 挂在 `/api/file/info`。
        .route(
            "/api/file",
            get(file::get_content)
                .post(file::upload_file)
                .delete(file::delete_file)
                .options(file::preflight)
                .layer(DefaultBodyLimit::max(1024 * 1024 * 1024)),
        )
        .route(
            "/api/file/info",
            get(file::get_info).options(file::preflight),
        )
        .route(
            "/api/files",
            get(file::list_files).options(file::preflight),
        )
        .route("/api/file/restore", put(file::restore_file))
        .route("/api/file/rename", post(file::rename_file))
        .route("/api/file/recycle-clear", delete(file::recycle_clear))
        // ---- MCP（P0-1）：router_mcp.go:21-27 ----
        // 旧版 SSE 传输（向后兼容）：Go `Match([GET, HEAD], "/sse")` + `POST "/message"`。
        // axum 的 `get()` 本身已隐式响应 HEAD（去掉 body），这里显式覆盖为专用 HEAD 处理器。
        .route(
            "/api/mcp/sse",
            get(crate::mcp_sse::handle_sse).on(
                axum::routing::MethodFilter::HEAD,
                crate::mcp_sse::handle_sse_head,
            ),
        )
        .route("/api/mcp/message", post(crate::mcp_sse::handle_message))
        // StreamableHTTP 传输：Go `mcpGroup.Any("")`（router_mcp.go:27）注册了
        // GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS（gin `Any` 展开），契约比对按这 7 个方法算。
        // 实际语义（逐方法，均按 Go 源码定）：
        // - POST（请求）/ GET（监听通知）/ DELETE（终止会话）→ MCP handler（mcp.go）；
        // - OPTIONS → CORS 预检 204（Go 全局 `middleware.Cors` 在 handler 前 Abort，
        //   `cors.go:57-60`），因此不需要鉴权；
        // - HEAD/PUT/PATCH → 进 handler 后落到 mcp-go `default: http.NotFound`
        //   （StreamableHTTP 只分支 POST/GET/DELETE），即 404 + nosniff。
        .route(
            "/api/mcp",
            post(crate::mcp::handle)
                .get(crate::mcp::handle_stream)
                .delete(crate::mcp::handle_delete)
                .options(crate::mcp::preflight)
                .head(crate::mcp::method_not_found)
                .put(crate::mcp::method_not_found)
                .patch(crate::mcp::method_not_found),
        )
        .route("/api/user/login", post(login::login))
        .route("/api/user/register", post(register::register))
        .route("/api/user/auth/oidc/start", get(oidc::start))
        .route("/api/user/auth/oidc/start/{provider}", get(oidc::start))
        .route("/api/user/auth/oidc/callback", get(oidc::callback))
        .route("/api/user/auth/oidc/callback/{provider}", get(oidc::callback))
        // ---- 分享域：router_api.go:87-106 ----
        // 只读入口走 ShareAuthToken 鉴权（Go `share` 组），写入口在 auth 组。
        .route("/api/share", post(share::create).get(share::query).delete(share::cancel))
        .route("/api/share/note", get(share::note_get))
        // ---- 分享域补齐（Go router_api.go:102/105/106/130）----
        .route("/api/share/password", post(share::update_password))
        .route("/api/share/short_link", post(share::create_short_link))
        .route("/api/shares", get(share::list))
        .route("/api/notes/share-paths", get(share::note_share_paths))
        .route("/api/share/file", get(share::file_get))
        .route("/api/user/sync", get(ws::sync_handler))
        // ---- WebGUI 静态资源（对齐 Go main.go:10 //go:embed frontend docs）----
        .merge(crate::webui_static::router(&state))
        // ---- 附件模拟静态访问（Go router_static.go:53-164）----
        // 与 Go 一样**无条件注册**，开关（`attachment-static.is-enable` + 两张白名单）
        // 在 handler 内判；未启用时返回 404 空体，不是 `NoRoute` 的 200+`code:304`。
        .merge(crate::attachment_static::router())
        .route("/api/webgui/config", get(webui::webgui_config))
        .route("/api/support", get(webui::support))
        .route("/api/version/probe", get(webui::version_probe))
        // ---- backup 域（Go router_api.go:221-225）----
        .route(
            "/api/backup/config",
            post(backup::update_config).delete(backup::delete_config),
        )
        .route("/api/backup/configs", get(backup::get_configs))
        .route("/api/backup/historys", get(backup::list_history))
        .route("/api/backup/execute", post(backup::execute))
        // ---- git-sync 域（Go router_api.go:229-235）----
        .route("/api/git-sync/configs", get(git_sync::list_configs))
        .route(
            "/api/git-sync/config",
            post(git_sync::update_config).delete(git_sync::delete_config),
        )
        .route("/api/git-sync/validate", post(git_sync::validate))
        .route("/api/git-sync/config/execute", post(git_sync::execute))
        .route("/api/git-sync/config/clean", delete(git_sync::clean_workspace))
        .route("/api/git-sync/histories", get(git_sync::list_histories))
        // ---- admin 剩余（Go router_api.go:110-113 / 196-209）----
        .route("/api/admin/users/list", get(admin::users_list))
        .route("/api/admin/users/create", post(admin::users_create))
        .route("/api/admin/users/update", post(admin::users_update))
        .route("/api/admin/upgrade", get(admin::upgrade))
        .route("/api/admin/ws_client/{traceId}", delete(admin::kick_ws_client))
        .route(
            "/api/admin/config/cloudflare",
            get(admin::get_cloudflare_config).post(admin::update_cloudflare_config),
        )
        .route(
            "/api/admin/config/user_database",
            get(admin::get_user_database_config).post(admin::update_user_database_config),
        )
        .route("/api/admin/config/user_database/test", post(admin::test_user_database_config))
        .route(
            "/api/admin/cloudflared_tunnel_download",
            get(admin::cloudflared_tunnel_download),
        )
        // ---- Stytch OAuth（Go router_api.go:120-121）----
        .route("/api/oauth/stytch/authorize/start", post(stytch::authorize_start))
        .route("/api/oauth/stytch/authorize/submit", post(stytch::authorize_submit))
        // 中间件执行顺序（axum `Router::layer`：**后加的层在外层、先执行**）。
        // 三条按「后加 = 更外」倒序书写，实际执行为 Trace → RateLimiter → Lang，
        // 与 Go `internal/routers/router_api.go:19-27` 的注册顺序一致：
        // - Trace 最外：303 响应也带 `X-Trace-ID` 响应头（Go 的 Trace 先于 RateLimiter 执行）；
        // - 限流在 Lang 之外：303 的 `message` 不跟请求语言走，码表默认英文
        //   （Go 在限流层还没有 `c.GetString("lang")` 的值）；
        // - Lang 最内：它把 task-local 语言作用域套住 handler（与以前相同）。
        .layer(middleware::from_fn(crate::lang::lang_middleware))
        .layer(middleware::from_fn_with_state(
            state.rate_limit.clone(),
            crate::ratelimit::rate_limit_middleware,
        ))
        .layer(middleware::from_fn(trace_middleware))
        // CORS 最外层：先于限流/鉴权执行，OPTIONS 直接 204 短路（Go `Cors` 在 `Use` 链最前）。
        .layer(middleware::from_fn_with_state(state.clone(), cors_middleware))
        .fallback(not_found)
        .with_state(state)
}

/// 未注册路由：对齐 Go 侧 304 `找不到API`，HTTP 仍为 200。
async fn not_found() -> Json<serde_json::Value> {
    Json(res_body(ERR_NOT_FOUND_API, None, None))
}
