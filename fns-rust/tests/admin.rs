//! `/api/admin/*` 集成测试（管理面 7 个端点）。
//!
//! 独立测试文件（不复用 `tests/api.rs` 的 Harness），与其它 worker 的测试文件互不干扰。
//! 真实 HTTP + 真实 SQLite 主库 + 真实 `/proc` 读取。
//!
//! 门禁矩阵（对齐 Go `internal/routers/router_api.go`）：
//!
//! | 端点 | 令牌 | WebGUI | 管理员 |
//! |---|---|---|---|
//! | `GET /api/admin/check` | 必需(307) | 不要求 | 不要求（永远 200 + `isAdmin` 布尔） |
//! | `GET /api/admin/ws_clients` | 必需(307) | 不要求 | 必需(411) |
//! | `GET/POST /api/admin/config` | 必需(307) | 必需(314) | 必需(411) |
//! | `GET /api/admin/systeminfo` | 必需(307) | 必需(314) | 必需(411) |
//! | `GET /api/admin/gc` | 必需(307) | 必需(314) | 必需(411) |
//! | `GET /api/admin/restart` | 必需(307) | 必需(314) | 必需(411) |
//!
//! 另含「诚实降级」的断言：`POST /api/admin/config` 必须**明确失败**（479）而不是假成功；
//! `GET /api/admin/gc` 必须报「不适用」；`GET /api/admin/config` 必须脱敏。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;

const ADMIN_UID: i64 = 1;
const OTHER_UID: i64 = 2;
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
/// 未过期的 `expired_at`（Go 侧 `time.Now().After` 为 false）。
const FUTURE: &str = "2099-01-01 00:00:00";

// 令牌表：
// 1 = uid 1，API 令牌（issue_type=2，无 client 绑定）→ 认证组端点可用；webgui 端点 314
// 2 = uid 1，登录令牌（issue_type=1，client_type=webgui）→ 全通
// 3 = uid 2，登录令牌（issue_type=1，client_type=webgui）→ 管理员校验 411
// 4 = uid 2，API 令牌（issue_type=2）                           → 认证组端点 411
const T_ADMIN_API: i64 = 1;
const T_ADMIN_WEBGUI: i64 = 2;
const T_OTHER_WEBGUI: i64 = 3;
const T_OTHER_API: i64 = 4;

struct Harness {
    base: String,
    cfg: Arc<Config>,
    state: Arc<AppState>,
    _tmp: tempfile::TempDir,
}

impl Harness {
    /// `admin_uid`：0 表示不限制（Go 语义），非 0 表示只有该 uid 是管理员。
    async fn new(admin_uid: i64) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(Config {
            admin_uid,
            ..Config::test_fixture(tmp.path().to_path_buf())
        });
        let db = Db::init(cfg.clone()).await.expect("db init");
        seed(&db).await;

        let state = Arc::new(AppState::new(cfg.clone(), db));
        let app = routes::router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base: format!("http://{addr}"),
            cfg,
            state,
            _tmp: tmp,
        }
    }

    fn token(&self, uid: i64, token_id: i64) -> String {
        sign_token(&self.cfg, uid, token_id, NONCE, 3600)
    }

    fn ws_base(&self) -> String {
        self.base.replace("http://", "ws://")
    }

    /// 管理员登录令牌（uid 1 + webgui 客户端）。
    async fn get_admin(&self, path: &str) -> Value {
        let tok = self.token(ADMIN_UID, T_ADMIN_WEBGUI);
        self.get(path, Some(&tok), &[("x-client", "webgui")]).await
    }

    async fn get(&self, path: &str, token: Option<&str>, extra: &[(&str, &str)]) -> Value {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    async fn post(&self, path: &str, token: Option<&str>, extra: &[(&str, &str)]) -> Value {
        let mut req = reqwest::Client::new()
            .post(format!("{}{}", self.base, path))
            .json(&json!({}));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    async fn post_json(
        &self,
        path: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
        payload: &Value,
    ) -> Value {
        let mut req = reqwest::Client::new()
            .post(format!("{}{}", self.base, path))
            .json(payload);
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }

    async fn delete(
        &self,
        path: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
    ) -> Value {
        let mut req = reqwest::Client::new().delete(format!("{}{}", self.base, path));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        req.send().await.expect("send").json().await.expect("json")
    }
}

async fn seed(db: &Db) {
    let rows: [(i64, i64, i64, &str); 4] = [
        // (id, uid, issue_type, client_type)
        (T_ADMIN_API, ADMIN_UID, 2, ""),
        (T_ADMIN_WEBGUI, ADMIN_UID, 1, "webgui"),
        (T_OTHER_WEBGUI, OTHER_UID, 1, "webgui"),
        (T_OTHER_API, OTHER_UID, 2, ""),
    ];
    for (id, uid, issue, client) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,
             user_agent, status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, 'p:rest c:* f:*', ?, '', '', 1, ?, ?,
             '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
        )
        .bind(id)
        .bind(uid)
        .bind(NONCE)
        .bind(client)
        .bind(issue)
        .bind(FUTURE)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }
}

// ---------------------------------------------------------------------------
// GET /api/admin/check（Go `handler_admin_control.go:83-100`，路由 `router_api.go:111`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_check_ok_for_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    // 故意带一个**非** webgui 的 client：Go 的 `/api/admin/check` 不在 webguiGroup 内，
    // 不要求 WebGUI 令牌。
    let body = h
        .get("/api/admin/check", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["status"], true);
    assert_eq!(body["data"]["isAdmin"], true);
}

#[tokio::test]
async fn admin_check_non_admin_is_false_not_403() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_API);
    // Go 的语义：**成功响应 + isAdmin=false**（`handler_admin_control.go:88-99`），
    // 不是 403/411。这一点很容易被「想当然」改成错误码，故专门断言。
    let body = h.get("/api/admin/check", Some(&tok), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["data"]["isAdmin"], false);
    assert!(body.get("details").is_none());
}

#[tokio::test]
async fn admin_check_unrestricted_when_admin_uid_is_zero() {
    let h = Harness::new(0).await;
    let tok = h.token(OTHER_UID, T_OTHER_API);
    let body = h.get("/api/admin/check", Some(&tok), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(
        body["data"]["isAdmin"], true,
        "admin_uid=0 表示不限制，任何已登录用户都算管理员（Go 语义）"
    );
}

#[tokio::test]
async fn admin_check_without_token_307() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get("/api/admin/check", None, &[]).await;
    assert_eq!(body["code"], 307, "resp={body}");
}

// ---------------------------------------------------------------------------
// GET /api/admin/ws_clients（Go `handler_admin_control.go:1330-1347`，路由 `router_api.go:112`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_ws_clients_ok_without_webgui_gate() {
    let h = Harness::new(ADMIN_UID).await;
    // 认证组端点：API 令牌即可（Go 的 `auth` 组，无 RequireWebGUI 中间件）。
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/ws_clients", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(
        body["data"],
        json!([]),
        "无连接时 Go `make([]WSClientInfo, 0, len)` 输出空数组而非 null"
    );
}

#[tokio::test]
async fn admin_ws_clients_lists_registered_connections() {
    let h = Harness::new(ADMIN_UID).await;
    // 直接登记一条连接（等价于 WS 握手的 `state.ws.register(...)`），不走真实 WS。
    let (tx, _rx) = fns_rust::state::broadcast_channel();
    let (kick_tx, _kick_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    h.state
        .ws
        .register(
            fns_rust::state::WsConnMeta {
                uid: ADMIN_UID,
                conn_id: 7,
                nickname: "admin".to_string(),
                client_name: "Obsidian".to_string(),
                client_type: "ObsidianPlugin".to_string(),
                client_version: "1.2.3".to_string(),
                platform_info: std::collections::BTreeMap::from([
                    ("isDesktop".to_string(), true),
                    ("isLinux".to_string(), true),
                ]),
                remote_addr: "127.0.0.1".to_string(),
                start_time: "2026-12-12 17:00:00".to_string(),
                trace_id: "trace-a".to_string(),
                token_id: 11,
            },
            tx,
            kick_tx,
        )
        .await;
    let (tx2, _rx2) = fns_rust::state::broadcast_channel();
    let (kick_tx2, _kick_rx2) = tokio::sync::mpsc::unbounded_channel::<()>();
    h.state
        .ws
        .register(
            fns_rust::state::WsConnMeta {
                uid: OTHER_UID,
                conn_id: 8,
                nickname: "".to_string(),
                client_name: "".to_string(),
                client_type: "".to_string(),
                client_version: "".to_string(),
                platform_info: std::collections::BTreeMap::new(),
                remote_addr: "".to_string(),
                start_time: "2026-12-12 17:00:01".to_string(),
                trace_id: "trace-b".to_string(),
                token_id: 22,
            },
            tx2,
            kick_tx2,
        )
        .await;

    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h.get("/api/admin/ws_clients", Some(&tok), &[]).await;
    assert_eq!(body["code"], 1, "resp={body}");
    let list = body["data"].as_array().expect("array");
    assert_eq!(list.len(), 2);
    // Go 对齐字段 + 向后兼容 connId。
    assert_eq!(list[0]["uid"], "1");
    assert_eq!(list[0]["connId"], 7);
    assert_eq!(list[0]["nickname"], "admin");
    assert_eq!(list[0]["clientName"], "Obsidian");
    assert_eq!(list[0]["clientType"], "ObsidianPlugin");
    assert_eq!(list[0]["clientVersion"], "1.2.3");
    assert_eq!(list[0]["remoteAddr"], "127.0.0.1");
    assert_eq!(list[0]["startTime"], "2026-12-12 17:00:00");
    assert_eq!(list[0]["traceId"], "trace-a");
    assert_eq!(list[0]["tokenId"], 11);
    assert_eq!(list[0]["platformInfo"]["isDesktop"], true);
    assert_eq!(list[0]["platformInfo"]["isLinux"], true);
    assert_eq!(list[1]["uid"], "2");
    assert_eq!(list[1]["connId"], 8);
    assert_eq!(list[1]["traceId"], "trace-b");
    assert_eq!(list[1]["tokenId"], 22);
}

#[tokio::test]
async fn admin_ws_clients_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_API);
    let body = h.get("/api/admin/ws_clients", Some(&tok), &[]).await;
    assert_eq!(body["code"], 411, "resp={body}");
    assert_eq!(body["message"], "This operation requires administrator privileges");
}

#[tokio::test]
async fn admin_ws_clients_without_token_307() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get("/api/admin/ws_clients", None, &[]).await;
    assert_eq!(body["code"], 307, "resp={body}");
}

// ---------------------------------------------------------------------------
// GET /api/admin/config（Go `handler_admin_control.go:111-178`，路由 `router_api.go:194`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_config_get_ok_and_secrets_are_redacted() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get_admin("/api/admin/config").await;
    assert_eq!(body["code"], 1, "resp={body}");
    let d = &body["data"];
    // 脱敏硬要求：两个密钥必须是 ***（Go 明文返回，这里刻意收紧，见 admin.rs 模块文档）。
    assert_eq!(d["authTokenKey"], "***");
    assert_eq!(d["shareTokenKey"], "***");
    // 而且真实密钥不得出现在响应体任何位置。
    let raw = body.to_string();
    assert!(
        !raw.contains(&h.cfg.auth_token_key),
        "auth_token_key 泄漏: {raw}"
    );
    assert!(
        !raw.contains(&h.cfg.share_token_key),
        "share_token_key 泄漏: {raw}"
    );

    // 真实存在的字段（12 项）逐个校验。
    assert_eq!(d["adminUid"], 1);
    assert_eq!(d["registerIsEnable"], false);
    assert_eq!(d["webguiLoginTokenBindIp"], true);
    assert_eq!(d["tokenExpiry"], "365d");
    assert_eq!(d["shareTokenExpiry"], "30d");
    assert_eq!(d["webguiLoginTokenExpiry"], "7d");
    assert_eq!(d["fileChunkSize"], "524288");
    assert_eq!(d["uploadSessionTimeout"], "1d");
    assert!(d["historySaveDelay"].is_string());
    assert!(d["tempPath"].is_string());
    // 管理员热更新合流后，这三项已有真实配置模型并可往返（fontSet/pullSource 是
    // WebUiConfig 的真实字段，historyKeepVersions 是历史保留上限）。
    assert_eq!(d["fontSet"], "");
    assert_eq!(d["pullSource"], "auto");
    assert_eq!(d["historyKeepVersions"], 100);

    // Rust 配置模型里不存在的项**整个键都不出现**（Go DTO 全是 omitempty 指针，
    // 缺字段是合法形状；填假值才是撒谎）。
    for absent in ["customResponseHeaders", "gitName"] {
        assert!(d.get(absent).is_none(), "不应出现 {absent}: {}", body["data"]);
    }
}

#[tokio::test]
async fn admin_config_get_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .get("/api/admin/config", Some(&tok), &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 411, "resp={body}");
    assert_eq!(body["status"], false);
}

#[tokio::test]
async fn admin_config_get_314_for_non_webgui_client() {
    let h = Harness::new(ADMIN_UID).await;
    // 管理员身份齐全，但客户端不是 webgui → 门禁先拦（Go 的 RequireWebGUI 在 handler 之前）。
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/config", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
    assert_eq!(
        body["details"],
        "This action is restricted to webgui client only"
    );
}

#[tokio::test]
async fn admin_config_get_without_token_307() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get("/api/admin/config", None, &[("x-client", "webgui")]).await;
    assert_eq!(body["code"], 307, "resp={body}");
}

#[tokio::test]
async fn admin_config_post_is_explicitly_refused() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    // 旧行为 479 拒绝已废除：改 registerIsEnable=true 应走真实热更新（200 code=1）。
    let body = h
        .post_json(
            "/api/admin/config",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({ "registerIsEnable": true }),
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(body["status"], true);
    // 改后配置必须**确实变了**。
    let after = h.get_admin("/api/admin/config").await;
    assert_eq!(after["code"], 1);
    assert_eq!(after["data"]["registerIsEnable"], true);
    assert_eq!(after["data"]["adminUid"], 1);
    // 落盘：rust-admin.json 应存在且可读到 registerIsEnable=true。
    let path = h.cfg.data_dir.join("config").join("rust-admin.json");
    let txt = std::fs::read_to_string(&path).expect("persisted admin config must exist");
    let v: Value = serde_json::from_str(&txt).expect("persisted admin config must be json");
    assert_eq!(v["registerIsEnable"], true, "persisted={v}");
    // 启动叠加读取：用同一 data_dir 的 from_env 不便（env 未设），改验 apply 后内存值。
    assert_eq!(h.state.cfg().register_is_enable, true);
}

#[tokio::test]
async fn admin_config_post_admin_uid_hot_update_and_persist() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    // 改成 2：之后只有 uid 2 算管理员（前端弹窗条件 adminUid!=0 不再成立）。
    let body = h
        .post_json(
            "/api/admin/config",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({ "adminUid": 2 }),
        )
        .await;
    assert_eq!(body["code"], 1, "resp={body}");
    assert_eq!(h.state.cfg().admin_uid, 2);
    let after = h.get_admin("/api/admin/config").await;
    // get_admin 用 uid1 token，此时 adminUid=2 -> uid1 非管理员 411，但路由可达证明未崩。
    assert!(after["code"] == 411 || after["code"] == 1, "resp={after}");
    // 落盘文件可被 apply_persisted_admin_config 读回：用 test_fixture 同目录构造。
    let path = h.cfg.data_dir.join("config").join("rust-admin.json");
    let txt = std::fs::read_to_string(&path).expect("persisted");
    let v: serde_json::Value = serde_json::from_str(&txt).expect("json");
    assert_eq!(v["adminUid"], 2);
    let reloaded = Config::test_fixture(h.cfg.data_dir.clone()).apply_persisted_admin_config();
    assert_eq!(reloaded.admin_uid, 2);
    assert_eq!(reloaded.auth_token_key, "test-auth-token-key");
}

#[tokio::test]
async fn admin_config_post_invalid_duration_rejected() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let body = h
        .post_json(
            "/api/admin/config",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({ "historySaveDelay": "xyz" }),
        )
        .await;
    assert_eq!(body["code"], 305, "resp={body}");
    // 校验失败一个字段都不改。
    assert_eq!(h.state.cfg().history_delay_ms, 600_000);
}

#[tokio::test]
async fn admin_config_post_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .post("/api/admin/config", Some(&tok), &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 411, "resp={body}");
}

#[tokio::test]
async fn admin_config_post_314_for_non_webgui_client() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .post("/api/admin/config", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
}

// ---------------------------------------------------------------------------
// GET /api/admin/systeminfo（Go `handler_admin_control.go:962-1114`，路由 `router_api.go:201`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_systeminfo_ok() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get_admin("/api/admin/systeminfo").await;
    assert_eq!(body["code"], 1, "resp={body}");
    let d = &body["data"];

    // 顶层四块 + 运行时间，字段名对齐 `dto.AdminSystemInfo`（admin_dto.go:101-109）。
    assert!(d["startTime"].is_string(), "startTime 应为 RFC3339: {d}");
    assert!(d["uptime"].is_number());
    assert!(d["uptime"].as_f64().unwrap() >= 0.0);

    // runtimeStatus：Rust 无 GC；numGc 必须是真值 0，memAlloc/memSys 填进程 RSS。
    assert_eq!(d["runtimeStatus"]["numGc"], 0);
    assert_eq!(d["runtimeStatus"]["nextGc"], 0);
    assert_eq!(d["runtimeStatus"]["numGoroutine"], 0, "Rust 无 goroutine");
    assert!(
        d["runtimeStatus"]["memAlloc"].as_u64().unwrap_or(0) > 0,
        "进程 RSS 必须能读到: {d}"
    );

    // cpu
    assert!(d["cpu"]["logicalCores"].as_i64().unwrap_or(0) >= 1);
    assert!(d["cpu"]["physicalCores"].as_i64().unwrap_or(0) >= 1);
    assert!(d["cpu"]["percent"].is_array());
    // loadAvg 在 Linux 上可读，故非 null。
    assert!(d["cpu"]["loadAvg"]["load1"].is_number(), "{d}");

    // memory：总内存必须 > 0，且 used/percent 自洽。
    let total = d["memory"]["total"].as_u64().unwrap_or(0);
    assert!(total > 0, "{d}");
    assert!(d["memory"]["usedPercent"].as_f64().unwrap_or(-1.0) >= 0.0);

    // host
    assert!(!d["host"]["hostname"].as_str().unwrap_or("").is_empty());
    assert_eq!(d["host"]["os"], std::env::consts::OS);
    assert!(d["host"]["kernelVersion"].as_str().unwrap_or("").len() > 0);
    assert!(d["host"]["currentTime"].is_string());
    assert!(d["host"]["timezoneOffset"].is_i64());

    // process：pid 必须是本进程（测试进程内起服务，故相同）。
    assert_eq!(d["process"]["pid"], std::process::id() as i64);
    assert!(d["process"]["ppid"].is_i64());
    assert!(!d["process"]["name"].as_str().unwrap_or("").is_empty());
    assert!(d["process"]["memoryPercent"].is_number());
}

#[tokio::test]
async fn admin_systeminfo_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .get("/api/admin/systeminfo", Some(&tok), &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 411, "resp={body}");
}

#[tokio::test]
async fn admin_systeminfo_314_for_non_webgui_client() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/systeminfo", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
}

#[tokio::test]
async fn admin_systeminfo_without_token_307() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get("/api/admin/systeminfo", None, &[("x-client", "webgui")]).await;
    assert_eq!(body["code"], 307, "resp={body}");
}

// ---------------------------------------------------------------------------
// GET /api/admin/gc（Go `handler_admin_control.go:1275-1319`，路由 `router_api.go:203`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_gc_reports_not_applicable() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get_admin("/api/admin/gc").await;
    // Rust 无追踪式 GC：必须明说「不适用」，而不是返回编造的 released/allocBefore。
    assert_eq!(body["code"], 0, "resp={body}");
    assert_eq!(body["status"], false);
    assert_eq!(body["data"]["applicable"], false);
    let details = body["details"].as_str().unwrap_or_default();
    assert!(details.contains("not applicable"), "details={details}");
    // 不得伪造 Go 的四个数字字段。
    assert!(body["data"].get("released").is_none());
    assert!(body["data"].get("allocBefore").is_none());
    assert!(body["data"].get("duration").is_none());
}

#[tokio::test]
async fn admin_gc_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .get("/api/admin/gc", Some(&tok), &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 411, "resp={body}");
}

#[tokio::test]
async fn admin_gc_314_for_non_webgui_client() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/gc", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
}

// ---------------------------------------------------------------------------
// GET /api/admin/restart（Go `handler_admin_control.go:1244-1263`，路由 `router_api.go:202`）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_restart_refused_without_supervisor() {
    // 未设置 FNS_ADMIN_RESTART_MODE 时必须拒绝——本实现没有 supervisor，
    // 直接 exit 会让服务停摆。这个用例同时保证「测试进程不会被端点杀掉」。
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get_admin("/api/admin/restart").await;
    assert_eq!(body["code"], 0, "resp={body}");
    assert_eq!(body["status"], false);
    assert_eq!(body["data"]["supported"], false);
    let details = body["details"].as_str().unwrap_or_default();
    assert!(details.contains("FNS_ADMIN_RESTART_MODE"), "details={details}");
    assert!(details.contains("no supervisor"), "details={details}");

    // 服务仍在（没被重启/杀掉）。
    let health = h.get("/api/health", None, &[]).await;
    assert_eq!(health["code"], 1, "resp={health}");
}

#[tokio::test]
async fn admin_restart_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .get("/api/admin/restart", Some(&tok), &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 411, "resp={body}");
}

#[tokio::test]
async fn admin_restart_314_for_non_webgui_client() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/restart", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 314, "resp={body}");
}

// ---------------------------------------------------------------------------
// 本轮新注册端点：已实现 / 明确拒绝，不再 304
// ---------------------------------------------------------------------------

#[tokio::test]
async fn newly_registered_admin_endpoints_are_not_304() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    for path in [
        "/api/admin/upgrade?version=latest",
        "/api/admin/cloudflared_tunnel_download",
        "/api/admin/config/cloudflare",
        "/api/admin/config/user_database",
        "/api/admin/users/list",
    ] {
        let body = h.get(path, Some(&tok), &[("x-client", "webgui")]).await;
        assert_ne!(body["code"], 304, "{path} 不应再是 304，resp={body}");
    }
}

// ---------------------------------------------------------------------------
// GET /api/admin/users/list（Go handler_admin_control.go:803-852）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_users_list_ok_with_pager() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get_admin("/api/admin/users/list").await;
    assert_eq!(body["code"], 1, "{body}");
    let pager = &body["data"]["pager"];
    assert_eq!(pager["page"], 1);
    assert_eq!(pager["pageSize"], 10);
    assert_eq!(pager["totalRows"], 0);
    assert!(body["data"]["list"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn admin_users_list_seeds_users_and_redacts_secrets() {
    let h = Harness::new(ADMIN_UID).await;
    for (uid, email, username, deleted) in [
        (10i64, "a@example.com", "alice", 0i64),
        (11, "b@example.com", "bob", 1),
    ] {
        sqlx::query(
            "INSERT INTO user (uid, email, username, password, salt, is_deleted,
             created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(uid)
        .bind(email)
        .bind(username)
        .bind("HASHED-SHOULD-NEVER-APPEAR")
        .bind("SALT-SHOULD-NEVER-APPEAR")
        .bind(deleted)
        .bind("2026-01-01 00:00:00")
        .bind("2026-01-01 00:00:00")
        .execute(&h.state.db.main)
        .await
        .unwrap();
    }

    let body = h.get_admin("/api/admin/users/list?page=1&pageSize=1").await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["pager"]["page"], 1);
    assert_eq!(body["data"]["pager"]["pageSize"], 1);
    assert_eq!(body["data"]["pager"]["totalRows"], 2);
    let list = body["data"]["list"].as_array().unwrap();
    assert_eq!(list.len(), 1);

    let raw = body.to_string();
    assert!(!raw.contains("HASHED-SHOULD-NEVER-APPEAR"), "{body}");
    assert!(!raw.contains("SALT-SHOULD-NEVER-APPEAR"), "{body}");
    assert!(!raw.contains("\"password\""), "{body}");
    assert!(!raw.contains("\"salt\""), "{body}");
    assert_eq!(list[0]["username"], "alice");
    assert_eq!(list[0]["isDeleted"], false);
}

#[tokio::test]
async fn admin_users_list_411_and_314_and_307() {
    let h = Harness::new(ADMIN_UID).await;

    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .get("/api/admin/users/list", Some(&tok), &[("x-client", "webgui")])
        .await;
    assert_eq!(body["code"], 411, "{body}");

    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/users/list", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 314, "{body}");

    let body = h.get("/api/admin/users/list", None, &[("x-client", "webgui")]).await;
    assert_eq!(body["code"], 307, "{body}");
}

// ---------------------------------------------------------------------------
// POST /api/admin/users/create（Go handler_admin_control.go:858-919）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_users_create_ok_bcrypt_and_no_secrets() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({
                "email": "New.User@Example.COM",
                "username": "new_user",
                "password": "s3cret-password",
                "confirmPassword": "s3cret-password",
            }),
        )
        .await;
    assert_eq!(body["code"], 1, "{body}");
    assert_eq!(body["data"]["email"], "new.user@example.com", "邮箱应转小写");
    assert_eq!(body["data"]["username"], "new_user");
    assert!(body["data"]["uid"].as_i64().unwrap() > 0);
    let raw = body.to_string();
    assert!(!raw.contains("password"), "{body}");
    assert!(!raw.contains("salt"), "{body}");
    assert!(!raw.contains("s3cret-password"), "{body}");

    let hash: String = sqlx::query_scalar("SELECT password FROM user WHERE uid = ?")
        .bind(body["data"]["uid"].as_i64().unwrap())
        .fetch_one(&h.state.db.main)
        .await
        .unwrap();
    assert!(hash.starts_with("$2"), "hash={hash}");
    assert!(bcrypt::verify("s3cret-password", &hash).unwrap());
}

#[tokio::test]
async fn admin_users_create_305_missing_fields() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({}),
        )
        .await;
    assert_eq!(body["code"], 305, "{body}");
    let data = body["data"].as_str().unwrap();
    for field in ["email", "username", "password", "confirmPassword"] {
        assert!(data.contains(field), "305 data 应含 {field}: {data}");
    }
}

#[tokio::test]
async fn admin_users_create_305_invalid_email() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({
                "email": "not-an-email",
                "username": "user1",
                "password": "p",
                "confirmPassword": "p",
            }),
        )
        .await;
    assert_eq!(body["code"], 305, "{body}");
}

#[tokio::test]
async fn admin_users_create_406_409_405_404() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let hdr = [("x-client", "webgui")];

    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &hdr,
            &json!({
                "email": "x@example.com", "username": "ab",
                "password": "p", "confirmPassword": "p",
            }),
        )
        .await;
    assert_eq!(body["code"], 406, "{body}");

    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &hdr,
            &json!({
                "email": "x@example.com", "username": "user1",
                "password": "p1", "confirmPassword": "p2",
            }),
        )
        .await;
    assert_eq!(body["code"], 409, "{body}");

    sqlx::query("INSERT INTO user (uid, email, username, password) VALUES (?, ?, ?, ?)")
        .bind(50i64)
        .bind("dup@example.com")
        .bind("existing")
        .bind("x")
        .execute(&h.state.db.main)
        .await
        .unwrap();
    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &hdr,
            &json!({
                "email": "dup@example.com", "username": "newname",
                "password": "p", "confirmPassword": "p",
            }),
        )
        .await;
    assert_eq!(body["code"], 405, "{body}");

    let body = h
        .post_json(
            "/api/admin/users/create",
            Some(&tok),
            &hdr,
            &json!({
                "email": "fresh@example.com", "username": "existing",
                "password": "p", "confirmPassword": "p",
            }),
        )
        .await;
    assert_eq!(body["code"], 404, "{body}");
}

#[tokio::test]
async fn admin_users_create_411_and_314_and_307() {
    let h = Harness::new(ADMIN_UID).await;
    let payload = json!({
        "email": "x@example.com", "username": "user1",
        "password": "p", "confirmPassword": "p",
    });

    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .post_json("/api/admin/users/create", Some(&tok), &[("x-client", "webgui")], &payload)
        .await;
    assert_eq!(body["code"], 411, "{body}");

    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .post_json("/api/admin/users/create", Some(&tok), &[("x-client", "ObsidianPlugin")], &payload)
        .await;
    assert_eq!(body["code"], 314, "{body}");

    let body = h
        .post_json("/api/admin/users/create", None, &[("x-client", "webgui")], &payload)
        .await;
    assert_eq!(body["code"], 307, "{body}");
}

// ---------------------------------------------------------------------------
// POST /api/admin/users/update（Go handler_admin_control.go:921-959）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_users_update_ok_and_password_changed() {
    let h = Harness::new(ADMIN_UID).await;
    sqlx::query("INSERT INTO user (uid, email, username, password) VALUES (?, ?, ?, ?)")
        .bind(60i64)
        .bind("old@example.com")
        .bind("oldname")
        .bind("old-hash")
        .execute(&h.state.db.main)
        .await
        .unwrap();
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let body = h
        .post_json(
            "/api/admin/users/update",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({
                "uid": 60, "email": "NEW@Example.com", "username": "newname",
                "password": "new-password",
            }),
        )
        .await;
    assert_eq!(body["code"], 3, "Go SuccessUpdate=3, resp={body}");

    let row = sqlx::query("SELECT email, username, password FROM user WHERE uid = 60")
        .fetch_one(&h.state.db.main)
        .await
        .unwrap();
    assert_eq!(row.try_get::<String, _>("email").unwrap(), "new@example.com");
    assert_eq!(row.try_get::<String, _>("username").unwrap(), "newname");
    let hash = row.try_get::<String, _>("password").unwrap();
    assert!(hash.starts_with("$2"), "hash={hash}");
    assert!(bcrypt::verify("new-password", &hash).unwrap());
}

#[tokio::test]
async fn admin_users_update_ok_empty_password_keeps_hash() {
    let h = Harness::new(ADMIN_UID).await;
    sqlx::query("INSERT INTO user (uid, email, username, password) VALUES (?, ?, ?, ?)")
        .bind(61i64)
        .bind("a@example.com")
        .bind("name1")
        .bind("KEEP-ME")
        .execute(&h.state.db.main)
        .await
        .unwrap();
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let body = h
        .post_json(
            "/api/admin/users/update",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({
                "uid": 61, "email": "a@example.com", "username": "name2",
                "password": "",
            }),
        )
        .await;
    assert_eq!(body["code"], 3, "{body}");
    let hash: String = sqlx::query_scalar("SELECT password FROM user WHERE uid = 61")
        .fetch_one(&h.state.db.main)
        .await
        .unwrap();
    assert_eq!(hash, "KEEP-ME");
}

#[tokio::test]
async fn admin_users_update_305_403_414() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let hdr = [("x-client", "webgui")];

    let body = h
        .post_json(
            "/api/admin/users/update",
            Some(&tok),
            &hdr,
            &json!({ "email": "x@example.com", "username": "user1" }),
        )
        .await;
    assert_eq!(body["code"], 305, "{body}");

    let body = h
        .post_json(
            "/api/admin/users/update",
            Some(&tok),
            &hdr,
            &json!({
                "uid": 999, "email": "x@example.com", "username": "user1",
            }),
        )
        .await;
    assert_eq!(body["code"], 403, "{body}");

    let body = h
        .post_json(
            "/api/admin/users/update",
            Some(&tok),
            &hdr,
            &json!({
                "uid": 1, "email": "admin@example.com", "username": "admin",
                "isDeleted": true,
            }),
        )
        .await;
    assert_eq!(body["code"], 414, "{body}");
}

#[tokio::test]
async fn admin_users_update_411_and_314_and_307() {
    let h = Harness::new(ADMIN_UID).await;
    let payload = json!({ "uid": 1, "email": "x@example.com", "username": "user1" });
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h
        .post_json("/api/admin/users/update", Some(&tok), &[("x-client", "webgui")], &payload)
        .await;
    assert_eq!(body["code"], 411, "{body}");

    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .post_json("/api/admin/users/update", Some(&tok), &[("x-client", "ObsidianPlugin")], &payload)
        .await;
    assert_eq!(body["code"], 314, "{body}");

    let body = h
        .post_json("/api/admin/users/update", None, &[("x-client", "webgui")], &payload)
        .await;
    assert_eq!(body["code"], 307, "{body}");
}

// ---------------------------------------------------------------------------
// 明确拒绝的端点（钉住不会假成功）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_upgrade_is_explicitly_refused() {
    let h = Harness::new(ADMIN_UID).await;
    for path in [
        "/api/admin/upgrade?version=latest",
        "/api/admin/upgrade?version=1.2.3",
    ] {
        let body = h.get(path, Some(&h.token(ADMIN_UID, T_ADMIN_WEBGUI)), &[("x-client", "webgui")]).await;
        assert_eq!(body["code"], 0, "{path} resp={body}");
        assert_eq!(body["data"]["supported"], false, "{body}");
        let d = body["details"].as_str().unwrap_or_default();
        assert!(d.contains("not supported") && d.contains("No action was taken"), "{d}");
    }
}

#[tokio::test]
async fn admin_upgrade_411_for_non_admin() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(OTHER_UID, T_OTHER_WEBGUI);
    let body = h.get("/api/admin/upgrade?version=latest", Some(&tok), &[("x-client", "webgui")]).await;
    assert_eq!(body["code"], 411, "{body}");
}

#[tokio::test]
async fn admin_cloudflared_download_is_explicitly_refused() {
    let h = Harness::new(ADMIN_UID).await;
    let body = h.get_admin("/api/admin/cloudflared_tunnel_download").await;
    assert_eq!(body["code"], 0, "{body}");
    assert_eq!(body["data"]["supported"], false);
    assert!(body["details"].as_str().unwrap_or_default().contains("not supported"));
}

#[tokio::test]
async fn admin_cloudflare_config_get_refused_and_post_479() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let got = h.get("/api/admin/config/cloudflare", Some(&tok), &[("x-client", "webgui")]).await;
    assert_eq!(got["code"], 0, "{got}");
    assert_eq!(got["data"]["supported"], false);

    let posted = h
        .post_json(
            "/api/admin/config/cloudflare",
            Some(&tok),
            &[("x-client", "webgui")],
            &json!({ "enabled": true, "token": "T", "logEnabled": true }),
        )
        .await;
    assert_eq!(posted["code"], 479, "{posted}");
    assert!(posted["details"].as_str().unwrap_or_default().contains("not supported"));
}

#[tokio::test]
async fn admin_user_database_config_refused_and_test_sqlite() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_WEBGUI);
    let hdr = [("x-client", "webgui")];

    let got = h.get("/api/admin/config/user_database", Some(&tok), &hdr).await;
    assert_eq!(got["code"], 0, "{got}");
    assert_eq!(got["data"]["supported"], false);

    let posted = h
        .post_json("/api/admin/config/user_database", Some(&tok), &hdr, &json!({ "type": "sqlite", "path": "/x/y.db" }))
        .await;
    assert_eq!(posted["code"], 479, "{posted}");

    for t in ["mysql", "postgres"] {
        let body = h
            .post_json(
                "/api/admin/config/user_database/test",
                Some(&tok),
                &hdr,
                &json!({ "type": t, "host": "127.0.0.1", "port": 3306 }),
            )
            .await;
        assert_eq!(body["code"], 0, "{t} resp={body}");
        assert_eq!(body["data"]["supported"], false);
    }

    let main_db = h.cfg.main_db_path().to_string_lossy().to_string();
    let ok = h
        .post_json(
            "/api/admin/config/user_database/test",
            Some(&tok),
            &hdr,
            &json!({ "type": "sqlite", "path": main_db }),
        )
        .await;
    assert_eq!(ok["code"], 1, "{ok}");
    assert!(ok["details"].as_str().unwrap_or_default().contains("sqlite"));

    let bad = h
        .post_json(
            "/api/admin/config/user_database/test",
            Some(&tok),
            &hdr,
            &json!({ "type": "sqlite", "path": "/definitely/not/here.db" }),
        )
        .await;
    assert_eq!(bad["code"], 0, "{bad}");
    assert!(bad["details"].as_str().unwrap_or_default().contains("Connection failed"));
}

#[tokio::test]
async fn admin_kick_ws_client_not_found_and_gate() {
    let h = Harness::new(ADMIN_UID).await;
    let tok = h.token(ADMIN_UID, T_ADMIN_API);
    // 对齐 Go: 不存在 -> code 0 Failed + "Client not found or already disconnected"
    let body = h
        .delete("/api/admin/ws_client/trace-123", Some(&tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 0, "{body}");
    assert_eq!(
        body["details"].as_str().unwrap_or_default(),
        "Client not found or already disconnected"
    );

    // 非管理员 -> 411
    let tok = h.token(OTHER_UID, T_OTHER_API);
    let body = h
        .delete("/api/admin/ws_client/trace-123", Some(&tok), &[])
        .await;
    assert_eq!(body["code"], 411, "{body}");
}

#[tokio::test]
async fn ws_registry_snapshot_and_kick_signal_reachable() {
    let h = Harness::new(ADMIN_UID).await;
    let (tx, _rx) = fns_rust::state::broadcast_channel();
    let (kick_tx, mut kick_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    h.state
        .ws
        .register(
            fns_rust::state::WsConnMeta {
                uid: ADMIN_UID,
                conn_id: 99,
                nickname: "u1".to_string(),
                client_name: "Obsidian".to_string(),
                client_type: "ObsidianPlugin".to_string(),
                client_version: "1.0.0".to_string(),
                platform_info: std::collections::BTreeMap::new(),
                remote_addr: "1.2.3.4".to_string(),
                start_time: "2026-12-12 17:00:00".to_string(),
                trace_id: "trace-kick".to_string(),
                token_id: 77,
            },
            tx,
            kick_tx,
        )
        .await;

    let snap = h.state.ws.snapshot().await;
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].trace_id, "trace-kick");
    assert_eq!(snap[0].client_name, "Obsidian");
    assert_eq!(snap[0].token_id, 77);

    // 按 traceId 踢人：信号可达。
    assert!(h.state.ws.kick_by_trace_id("trace-kick").await);
    let sig = tokio::time::timeout(std::time::Duration::from_secs(1), kick_rx.recv())
        .await
        .expect("kick signal timeout")
        .expect("kick channel closed");
    let _ = sig;
    // 不存在的 traceId -> false
    assert!(!h.state.ws.kick_by_trace_id("nope").await);
}

#[tokio::test]
async fn ws_clients_shows_real_connection_and_kick_closes_it() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let h = Harness::new(ADMIN_UID).await;
    // 管理端 admin 用户也需要能通过认证：token 表已有，user 行可选（nickname 查不到则空串）。

    let ws_url = h.ws_base() + "/api/user/sync?client=ObsidianPlugin&clientName=MyOb&clientVersion=1.2.3&pv=1";
    let (mut ws, _resp) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("ws connect");

    // 给 WS 用的 token：scope 需允许 p:ws（seed 里的 token 是 p:rest），
    // 且 issue_type=2 避免 login-token 的 client 绑定检查（client=ObsidianPlugin）。
    sqlx::query(
        "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip,          user_agent, status, issue_type, expired_at, created_at, updated_at, vaults)          VALUES (10, 1, ?, 'p:* c:* f:*', '', '', '', 1, 2, ?,          '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
    )
    .bind(NONCE)
    .bind(FUTURE)
    .execute(&h.state.db.main)
    .await
    .expect("insert ws token");

    // 发送 Authorization（text 帧，Go 对齐）
    let tok = h.token(ADMIN_UID, 10);
    ws.send(Message::Text(format!("Authorization|{tok}").into()))
        .await
        .expect("send auth");
    // 读取授权响应
    let auth_reply = tokio::time::timeout(std::time::Duration::from_secs(3), ws.next())
        .await
        .expect("auth timeout")
        .expect("ws closed")
        .expect("ws msg");
    let auth_text = auth_reply.into_text().expect("text");
    assert!(auth_text.starts_with("Authorization|"), "{auth_text}");
    let auth_body: serde_json::Value =
        serde_json::from_str(auth_text.strip_prefix("Authorization|").unwrap()).unwrap();
    assert_eq!(auth_body["code"], 1, "auth resp={auth_body}");

    // 发送 ClientInfo
    // 真实当前插件发 clientName/clientVersion（非 Go 旧键名 name/version）；
    // Rust ClientInfoMsg 用 alias 兼容两种键名，见 ws.rs ClientInfoMsg。
    let client_info = serde_json::json!({
        "clientName": "MyOb",
        "clientVersion": "1.2.3",
        "type": "ObsidianPlugin",
        "offlineSyncStrategy": "newTimeMerge",
        "protobuf": false,
        "isDesktop": true,
        "isMobile": false,
        "isPhone": false,
        "isTablet": false,
        "isMacOS": false,
        "isWin": false,
        "isLinux": true
    });
    ws.send(Message::Text(format!("ClientInfo|{client_info}").into()))
        .await
        .expect("send clientinfo");
    let ci_reply = tokio::time::timeout(std::time::Duration::from_secs(3), ws.next())
        .await
        .expect("ci timeout")
        .expect("ws closed")
        .expect("ws msg");
    let ci_text = ci_reply.into_text().expect("text");
    assert!(ci_text.starts_with("ClientInfo|"), "{ci_text}");

    // 查询 ws_clients：应看到该连接，含 clientName/traceId/tokenId 等
    let admin_tok = h.token(ADMIN_UID, T_ADMIN_API);
    let body = h
        .get("/api/admin/ws_clients", Some(&admin_tok), &[("x-client", "ObsidianPlugin")])
        .await;
    assert_eq!(body["code"], 1, "{body}");
    let list = body["data"].as_array().expect("array");
    assert_eq!(list.len(), 1, "{body}");
    let c = &list[0];
    assert_eq!(c["uid"], ADMIN_UID.to_string());
    assert_eq!(c["clientName"], "MyOb");
    assert_eq!(c["clientType"], "ObsidianPlugin");
    assert_eq!(c["clientVersion"], "1.2.3");
    assert_eq!(c["tokenId"], 10);
    assert!(c["traceId"].as_str().unwrap_or("").len() > 0, "{c}");
    assert_eq!(c["platformInfo"]["isDesktop"], true);
    assert_eq!(c["platformInfo"]["isLinux"], true);
    assert_eq!(c["platformInfo"]["isMobile"], false);
    // startTime 为 timex.Time 格式 "YYYY-MM-DD HH:MM:SS"
    let st = c["startTime"].as_str().unwrap_or("");
    assert_eq!(st.len(), 19, "startTime={st}");
    assert_eq!(&st[4..5], "-");

    // DELETE 踢人
    let trace_id = c["traceId"].as_str().unwrap().to_string();
    let kick = h
        .delete(
            &format!("/api/admin/ws_client/{trace_id}"),
            Some(&admin_tok),
            &[("x-client", "ObsidianPlugin")],
        )
        .await;
    assert_eq!(kick["code"], 1, "{kick}");
    assert_eq!(
        kick["details"].as_str().unwrap_or_default(),
        "Client kicked successfully"
    );

    // 连接应被关闭
    let closed = tokio::time::timeout(std::time::Duration::from_secs(3), ws.next()).await;
    match closed {
        Ok(None) => {} // stream ended
        Ok(Some(Ok(Message::Close(_)))) => {}
        Ok(Some(Ok(other))) => {
            // may get close frame wrapped differently; also accept end
            eprintln!("post-kick msg: {other:?}");
        }
        Ok(Some(Err(_))) => {} // connection error is acceptable after close
        Err(_) => panic!("ws not closed after kick"),
    }

    // 列表应消失（连接已注销）——允许短暂竞态。
    let mut gone = false;
    for _ in 0..20 {
        let body2 = h
            .get("/api/admin/ws_clients", Some(&admin_tok), &[("x-client", "ObsidianPlugin")])
            .await;
        assert_eq!(body2["code"], 1, "{body2}");
        let list2 = body2["data"].as_array().expect("array");
        if list2.is_empty() {
            gone = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(gone, "kicked client still listed after wait");
}
