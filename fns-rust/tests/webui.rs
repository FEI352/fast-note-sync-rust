//! WebGUI 静态资源 + 三个零散端点的集成测试。
//!
//! 每个断言都标注了它对照的 Go 行号，便于回归时核对。
//!
//! 服务起法与 `tests/api.rs` 一致：真实 HTTP + 真实 SQLite + 真实 axum router。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::Value;
use tokio::net::TcpListener;

const UID: i64 = 1;
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
const FUTURE: &str = "2099-01-01 00:00:00";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        Self::with_config(|c| c).await
    }

    async fn with_config(patch: impl FnOnce(Config) -> Config) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(patch(Config::test_fixture(tmp.path().to_path_buf())));
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed_token(&db).await;
        let state = Arc::new(AppState::new(cfg.clone(), db));
        let app = routes::router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base: format!("http://{addr}"),
            cfg,
            _tmp: tmp,
        }
    }

    /// 全权 API 令牌（`/api/version/probe` 只要求已认证，不限 issue_type）。
    fn token(&self) -> String {
        sign_token(&self.cfg, UID, 1, NONCE, 3600)
    }

    /// 不跟随重定向的客户端（测 `/` 的 302）。
    fn no_redirect() -> reqwest::Client {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client")
    }

    async fn get_text(&self, path: &str, extra: &[(&str, &str)]) -> (u16, reqwest::header::HeaderMap, String) {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.expect("send");
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.text().await.expect("text");
        (status, headers, body)
    }

    async fn get_json(&self, path: &str, extra: &[(&str, &str)]) -> Value {
        let (_, _, body) = self.get_text(path, extra).await;
        serde_json::from_str(&body).expect("json")
    }
}

fn header<'a>(h: &'a reqwest::header::HeaderMap, name: &str) -> &'a str {
    h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// 建一个用户 + 一条全权令牌（`/api/version/probe` 需要登录态）。
async fn seed_token(db: &Db) {
    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'w@example.com', 'w', '', '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .execute(&db.main)
    .await
    .expect("insert user");

    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
         status, issue_type, expired_at, created_at, updated_at, vaults)
         VALUES (1, ?, ?, 'p:rest c:* f:*', '', '', '', 1, 2, ?,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(UID)
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&db.main)
    .await
    .expect("insert auth_token");
}

// ------------------------------------------------------------ 页面路由

/// Go `router_static.go:172-174`：`GET /` → 302 `/webgui`（**不是** index.html）。
#[tokio::test]
async fn root_redirects_to_webgui() {
    let h = Harness::new().await;
    let resp = Harness::no_redirect()
        .get(format!("{}/", h.base))
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(header(resp.headers(), "location"), "/webgui");
}

/// Go `router_static.go:176-178` + `renderHTMLWithAPI`：`/webgui/` 返回 SPA 入口，
/// 且 `ext-api-url` 为空时注入 `removeItem('API_URL')`。
#[tokio::test]
async fn webgui_index_serves_spa() {
    let h = Harness::new().await;
    let (status, headers, body) = h.get_text("/webgui/", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&headers, "content-type"), "text/html; charset=utf-8");
    assert!(body.contains(r#"<div id="root"></div>"#), "应为 index.html");
    assert!(
        body.contains("<script>localStorage.removeItem('API_URL');</script>"),
        "ext-api-url 为空时必须注入 removeItem"
    );
    // 注入点必须在 </body> 之前（Go `:221-225`）
    let script_at = body.find("localStorage.removeItem").expect("script");
    let body_at = body.find("</body>").expect("</body>");
    assert!(script_at < body_at);
}

/// Go `router_static.go:212-217`：`ext-api-url` 非空时注入 `setItem('API_URL', <json>)`。
#[tokio::test]
async fn webgui_index_injects_ext_api_url() {
    let h = Harness::with_config(|mut c| {
        c.webui.ext_api_url = "https://api.example.com".to_string();
        c
    })
    .await;
    let (_, _, body) = h.get_text("/webgui/", &[]).await;
    assert!(
        body.contains(r#"<script>localStorage.setItem('API_URL', "https://api.example.com");</script>"#),
        "body 片段：{}",
        &body[body.len().saturating_sub(300)..]
    );
}

/// Go `router_static.go:186-192`：OAuth 未启用 → 404（空 body）。
#[tokio::test]
async fn oauth_authorize_404_when_disabled() {
    let h = Harness::new().await;
    let (status, _, body) = h.get_text("/oauth/authorize", &[]).await;
    assert_eq!(status, 404);
    assert!(body.is_empty(), "Go 用 c.Status(404)，无 body");
}

/// Go `router_static.go:187`：`OAuth.Enabled && Stytch.Enabled` 时才出页面。
#[tokio::test]
async fn oauth_authorize_serves_page_when_enabled() {
    let h = Harness::with_config(|mut c| {
        c.webui.oauth_enabled = true;
        c.webui.stytch_enabled = true;
        c
    })
    .await;
    let (status, headers, body) = h.get_text("/oauth/authorize", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(header(&headers, "content-type"), "text/html; charset=utf-8");
    assert!(body.contains("localStorage"), "应注入 API_URL 脚本");
}

/// Go `router_static.go:200-202`：`/share/:side/:token` 一律返回 share.html。
#[tokio::test]
async fn share_page_served_for_any_token() {
    let h = Harness::new().await;
    let (status, _, body) = h.get_text("/share/note/abc123", &[]).await;
    assert_eq!(status, 200);
    assert!(body.contains("localStorage"), "share.html 也应注入 API_URL");
}

// ------------------------------------------------------------ 静态资源

/// 从 `index.html` 里取真实的入口 chunk 路径（避免硬编码 hash）。
async fn entry_asset(h: &Harness) -> String {
    let (_, _, index) = h.get_text("/webgui/", &[]).await;
    let start = index.find("/assets/").expect("assets ref in index.html");
    let rest = &index[start..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

/// Go `router_static.go:40` + `:36`：`/assets/*` 长缓存 + JS 的 Content-Type。
#[tokio::test]
async fn assets_served_with_long_cache() {
    let h = Harness::new().await;
    let path = entry_asset(&h).await;
    let (status, headers, body) = h.get_text(&path, &[]).await;
    assert_eq!(status, 200, "path={path}");
    assert_eq!(
        header(&headers, "cache-control"),
        "public, s-maxage=31536000, max-age=31536000, must-revalidate"
    );
    // Go `static_compress.go:70-71` 的映射：application/javascript（非 text/javascript）
    assert_eq!(header(&headers, "content-type"), "application/javascript");
    assert!(!body.is_empty());
    // 未压缩请求不应带 Content-Encoding
    assert!(headers.get("content-encoding").is_none());
}

/// Go `router_static.go:41`：`/static/*` 同样长缓存。
#[tokio::test]
async fn static_served_with_long_cache() {
    let h = Harness::new().await;
    let (status, headers, body) = h.get_text("/static/images/icon.svg", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(
        header(&headers, "cache-control"),
        "public, s-maxage=31536000, max-age=31536000, must-revalidate"
    );
    assert_eq!(header(&headers, "content-type"), "image/svg+xml");
    assert!(body.contains("<svg"));
}

/// Go `middleware/static_compress.go:37-49`：`Accept-Encoding: br` → `.br` + `Vary`。
#[tokio::test]
async fn static_serves_brotli_when_accepted() {
    let h = Harness::new().await;
    let (status, headers, _) = h
        .get_text("/static/images/icon.svg", &[("accept-encoding", "br")])
        .await;
    assert_eq!(status, 200);
    assert_eq!(header(&headers, "content-encoding"), "br");
    assert_eq!(header(&headers, "vary"), "Accept-Encoding");
    // Content-Type 仍按**原始**后缀推断（`static_compress.go:44` setContentType）
    assert_eq!(header(&headers, "content-type"), "image/svg+xml");
}

/// Go `static_compress.go:51-61`：`Accept-Encoding: gzip` → `.gz`。
#[tokio::test]
async fn static_serves_gzip_when_accepted() {
    let h = Harness::new().await;
    let (status, headers, _) = h
        .get_text("/static/images/icon.svg", &[("accept-encoding", "gzip")])
        .await;
    assert_eq!(status, 200);
    assert_eq!(header(&headers, "content-encoding"), "gzip");
    assert_eq!(header(&headers, "vary"), "Accept-Encoding");
}

/// Go `static_compress.go:34-37`：优先级 `br` > `gzip`。
#[tokio::test]
async fn brotli_wins_over_gzip() {
    let h = Harness::new().await;
    let (_, headers, _) = h
        .get_text("/static/images/icon.svg", &[("accept-encoding", "gzip, br")])
        .await;
    assert_eq!(header(&headers, "content-encoding"), "br");
}

// ------------------------------------------------------------ 兜底（无 SPA fallback）

/// Go `router.go:141` `r.NoRoute(middleware.NoFound())`：**不存在** SPA fallback，
/// 前端深链同样落到 304 的 JSON 壳。
#[tokio::test]
async fn spa_deep_link_has_no_fallback() {
    let h = Harness::new().await;
    let v = h.get_json("/webgui/notes/123", &[]).await;
    assert_eq!(v["code"], 304, "Go 没有 SPA fallback，深链应 304");
    assert_eq!(v["status"], false);
}

/// 未知 API 路径也不得回落到 index.html（与上一条同一兜底）。
#[tokio::test]
async fn unknown_api_path_returns_304() {
    let h = Harness::new().await;
    let v = h.get_json("/api/definitely-not-a-route", &[]).await;
    assert_eq!(v["code"], 304);
}

/// 不存在的资源同样 304（Go `StaticFS` 未命中 → `c.Next()` → NoRoute）。
#[tokio::test]
async fn missing_asset_returns_304() {
    let h = Harness::new().await;
    let v = h.get_json("/assets/does-not-exist.js", &[]).await;
    assert_eq!(v["code"], 304);
}

// ------------------------------------------------------------ /api/webgui/config

/// Go `router_api.go:63` + `webgui_auth.go:35-40`：缺 `x-client` → 314。
#[tokio::test]
async fn webgui_config_requires_client_header() {
    let h = Harness::new().await;
    let v = h.get_json("/api/webgui/config", &[]).await;
    assert_eq!(v["code"], 314);
    assert_eq!(
        v["details"],
        "This action is restricted to webgui client only"
    );
}

/// `?client=webgui` 回退路径同样放行（Go `pkg/app/app.go:195 GetClientType`）。
#[tokio::test]
async fn webgui_config_accepts_query_client() {
    let h = Harness::new().await;
    let v = h.get_json("/api/webgui/config?client=webgui", &[]).await;
    assert_eq!(v["code"], 1);
}

/// 正常返回 `dto.AdminWebGUIConfig`（`internal/dto/admin_dto.go:7-11`）。
#[tokio::test]
async fn webgui_config_returns_public_fields() {
    let h = Harness::new().await;
    let v = h
        .get_json("/api/webgui/config", &[("x-client", "webgui")])
        .await;
    assert_eq!(v["code"], 1);
    assert_eq!(v["status"], true);
    let d = &v["data"];
    assert_eq!(d["fontSet"], "");
    assert_eq!(d["registerIsEnable"], false);
    assert_eq!(d["ftsBleveEnabled"], true, "Go 默认 *bool 为 true");
}

/// `registerIsEnable` 反映 `IsRegisterEnabled`（`user_service.go:449-466`）：
/// 开关打开 + `admin-uid != 0` → true。
#[tokio::test]
async fn webgui_config_register_enable_follows_config() {
    let h = Harness::with_config(|mut c| {
        c.register_is_enable = true;
        c.admin_uid = 1;
        c.webui.font_set = "serif".to_string();
        c
    })
    .await;
    let v = h
        .get_json("/api/webgui/config", &[("x-client", "webgui")])
        .await;
    assert_eq!(v["data"]["registerIsEnable"], true);
    assert_eq!(v["data"]["fontSet"], "serif");
}

// ------------------------------------------------------------ /api/support

/// Go `router_api.go:75` → `handler_version.go:103-121`：分页 + 排序外壳。
#[tokio::test]
async fn support_returns_paged_list() {
    let h = Harness::new().await;
    let v = h.get_json("/api/support?page=1&pageSize=2", &[]).await;
    assert_eq!(v["code"], 1);
    let list = v["data"]["list"].as_array().expect("list array");
    assert!(list.len() <= 2, "pageSize 应生效");
    assert_eq!(v["data"]["pager"]["page"], 1);
    assert_eq!(v["data"]["pager"]["pageSize"], 2);
    let total = v["data"]["pager"]["totalRows"].as_i64().expect("totalRows");
    assert!(total > 0, "en 的 Support.en.json 不应为空");
    // 记录字段（Go `pkg/app/app.go:47-54`）
    if let Some(first) = list.first() {
        for k in ["time", "item", "amount", "unit", "message", "name"] {
            assert!(first.get(k).is_some(), "缺字段 {k}");
        }
    }
}

/// Go `app.go:487-490`：语言缺失回退 `en`。
#[tokio::test]
async fn support_lang_falls_back_to_en() {
    let h = Harness::new().await;
    let en = h.get_json("/api/support?lang=en&page=1&pageSize=100", &[]).await;
    let zz = h.get_json("/api/support?lang=zz&page=1&pageSize=100", &[]).await;
    assert_eq!(
        en["data"]["pager"]["totalRows"],
        zz["data"]["pager"]["totalRows"]
    );
}

/// Go `pkg/app/pagination.go:29-39`：`pageSize` 上限 100、下限默认 10。
#[tokio::test]
async fn support_page_size_clamped() {
    let h = Harness::new().await;
    let big = h.get_json("/api/support?pageSize=1000", &[]).await;
    assert_eq!(big["data"]["pager"]["pageSize"], 100);
    let none = h.get_json("/api/support", &[]).await;
    assert_eq!(none["data"]["pager"]["pageSize"], 10);
    assert_eq!(none["data"]["pager"]["page"], 1);
}

/// `?lang=zh-cn`（小写）应命中 `Support.zh-CN.json`
/// （Go `app.go:438` 把语言码转小写作为 map 键）。
#[tokio::test]
async fn support_lowercase_lang_matches_mixed_case_file() {
    let h = Harness::new().await;
    let v = h.get_json("/api/support?lang=zh-cn&pageSize=1", &[]).await;
    assert_eq!(v["code"], 1);
    assert!(v["data"]["pager"]["totalRows"].as_i64().unwrap_or(0) > 0);
}

// ------------------------------------------------------------ /api/version/probe

/// Go `router_api.go:117`：`/api/version/probe` 在 **auth 组**，无令牌 → 307。
#[tokio::test]
async fn version_probe_requires_auth() {
    let h = Harness::new().await;
    let v = h.get_json("/api/version/probe", &[]).await;
    assert_eq!(v["code"], 307, "应需要登录令牌");
}

/// 带令牌时返回 `dto.SourceProbeDTO` 形状（`internal/dto/app_dto.go:46-51`）。
///
/// 夹具默认 `FNS_UPDATE_PROBE_URLS` 为空 → **一个请求也不发**：两个槽位都不可达、
/// `recommended` 为空串（前端把空串当「无推荐」）。
#[tokio::test]
async fn version_probe_returns_dto_shape_without_configured_sources() {
    let h = Harness::new().await;
    let token = h.token();
    let started = std::time::Instant::now();
    let v = h
        .get_json("/api/version/probe", &[("Authorization", &format!("Bearer {token}"))])
        .await;
    assert_eq!(v["code"], 1, "body={v}");
    let d = &v["data"];
    assert_eq!(d["github"]["ok"], false, "未配置源必须不可达: {v}");
    assert_eq!(d["github"]["latencyMs"], 0, "未探测必须 0: {v}");
    assert_eq!(d["cnb"]["ok"], false, "body={v}");
    assert_eq!(d["cnb"]["latencyMs"], 0, "body={v}");
    assert_eq!(d["recommended"], "", "无配置源时不给推荐: {v}");
    assert_eq!(d["selectedMode"], "auto", "app.pull-source 默认 auto");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "未配置源时不得发任何探测请求"
    );
}

/// 探针列表长度为 0 时不 panic、不请求；1 个地址占用 `github` 槽位。
#[tokio::test]
async fn version_probe_with_single_configured_source() {
    let h = Harness::with_config(|mut c| {
        c.update_probe_urls = vec!["http://127.0.0.1:1/releases".to_string()];
        c
    })
    .await;
    let token = h.token();
    let v = h
        .get_json("/api/version/probe", &[("Authorization", &format!("Bearer {token}"))])
        .await;
    assert_eq!(v["code"], 1, "body={v}");
    let d = &v["data"];
    // 拒连 → 不可达，不得推荐一个死源。
    assert_eq!(d["github"]["ok"], false, "body={v}");
    assert_eq!(d["cnb"]["ok"], false, "body={v}");
    assert_eq!(d["recommended"], "", "body={v}");
}

/// 两个地址分别占用 `github` / `cnb`；可达的那个成为推荐。
#[tokio::test]
async fn version_probe_recommends_reachable_source() {
    // 起一个真实 HTTP 服务（GET/HEAD 都回 200）当「可达源」。
    let live = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let live_addr = live.local_addr().expect("addr");
    tokio::spawn(async move {
        let app = axum::Router::new().route("/releases", axum::routing::any(|| async { "ok" }));
        let _ = axum::serve(live, app).await;
    });

    let h = Harness::with_config(move |mut c| {
        c.update_probe_urls = vec![
            "http://127.0.0.1:1/releases".to_string(),
            format!("http://{live_addr}/releases"),
        ];
        c
    })
    .await;
    let token = h.token();
    let v = h
        .get_json("/api/version/probe", &[("Authorization", &format!("Bearer {token}"))])
        .await;
    assert_eq!(v["code"], 1, "body={v}");
    let d = &v["data"];
    assert_eq!(d["github"]["ok"], false, "槽位 1 拒连: {v}");
    assert_eq!(d["cnb"]["ok"], true, "槽位 2 可达: {v}");
    assert_eq!(d["recommended"], "cnb", "只有 cnb 槽位可达: {v}");
}
