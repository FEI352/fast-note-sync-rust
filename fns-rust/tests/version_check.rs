//! `/api/version` 远端版本检查字段的集成测试。
//!
//! 这里钉住的是本项目对这块功能的硬性要求：
//!
//! 1. **fail-safe**：断网 / 超时 / 404 / 解析失败都只让字段退化成零值，
//!    `/api/version` 的返回结构与被改造前逐字段一致，绝不报错、绝不挂住；
//! 2. **有缓存**：命中缓存时不再打远端（用注入的计数 fetcher 断言请求次数）；
//! 3. **键名与上游 `dto.VersionDTO` 完全一致**（`internal/dto/app_dto.go:8-24`）；
//! 4. **更新源是我们自己的渠道**（`FEI352/fast-note-sync-rust`），不再指向上游
//!    `haierkeys/fast-note-sync-service`，且可通过 `FNS_UPDATE_URL` /
//!    `FNS_UPDATE_CHECK` 完全改掉 / 关掉。
//!
//! 服务装配方式与 `tests/api.rs` 一致（真实 HTTP + 真实 SQLite），版本检查服务用
//! [`AppState::with_version_check`] 注入。需要走**真实 HTTP 栈**的用例（404 / 公开清单）
//! 用本地起的小服务当远端，因此整套测试不依赖外网。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use fns_rust::version_check::{
    real_fetcher, FetchConfig, FetchFn, FetchFuture, HistoricalVersion, VersionFields,
    VersionService, DEFAULT_TTL, DEFAULT_UPDATE_REPO,
};
use serde_json::Value;
use tokio::net::TcpListener;

/// 上游 `dto.VersionDTO` 的全部字段名（`internal/dto/app_dto.go:8-24`）。
const GO_DTO_KEYS: [&str; 14] = [
    "version",
    "gitTag",
    "buildTime",
    "versionIsNew",
    "versionNewName",
    "versionNewLink",
    "versionNewChangelog",
    "versionNewChangelogContent",
    "versionHistory",
    "pluginVersionNewName",
    "pluginVersionNewLink",
    "pluginVersionNewChangelog",
    "pluginVersionNewChangelogContent",
    "pluginVersionHistory",
];

struct Harness {
    base: String,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn with_version_service(vc: Arc<VersionService>) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(cfg.clone()).await.expect("db init");
        let state = Arc::new(AppState::with_version_check(cfg, db, vc));
        Self::serve(state, tmp).await
    }

    async fn serve(state: Arc<AppState>, tmp: tempfile::TempDir) -> Self {
        let app = routes::router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base: format!("http://{addr}"),
            _tmp: tmp,
        }
    }

    /// 返回 `(data, 耗时)`。
    ///
    /// 显式带 `?lang=en`（Go 端点的默认语言），并钉住统一响应外壳的英文文案：
    /// 远端检查的任何失败都只能让 `data` 降级为零值，**不得**改变
    /// `code` / `status` / `message`，也不得引入 `details`。
    async fn version(&self) -> (Value, Duration) {
        let start = Instant::now();
        let resp = reqwest::Client::new()
            .get(format!("{}/api/version?lang=en", self.base))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .expect("send");
        let status = resp.status();
        let body: Value = resp.json().await.expect("json");
        let elapsed = start.elapsed();
        assert!(status.is_success(), "status={status} body={body}");
        assert_eq!(body["code"], 1, "resp={body}");
        assert_eq!(body["status"], Value::Bool(true), "resp={body}");
        assert_eq!(body["message"], Value::String("Success".to_string()), "lang=en 文案: {body}");
        assert!(body.get("details").is_none(), "成功响应不应有 details: {body}");
        (body["data"].clone(), elapsed)
    }
}

fn sorted_keys(v: &Value) -> Vec<String> {
    let mut keys: Vec<String> = v
        .as_object()
        .expect("data 必须是对象")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

/// 零值快照的完整形态（改造前后逐字段一致）。
fn assert_zero_payload(data: &Value) {
    assert_eq!(data["versionIsNew"], Value::Bool(false), "data={data}");
    for k in [
        "versionNewName",
        "versionNewLink",
        "versionNewChangelog",
        "versionNewChangelogContent",
        "pluginVersionNewName",
        "pluginVersionNewLink",
        "pluginVersionNewChangelog",
        "pluginVersionNewChangelogContent",
    ] {
        assert_eq!(data[k], Value::String(String::new()), "键 {k} 应为空串");
    }
    for k in ["versionHistory", "pluginVersionHistory"] {
        assert_eq!(data[k], Value::Array(vec![]), "键 {k} 应为空数组");
    }
}

/// 起一个真实 HTTP 服务，`/` 下所有路径都返回给定的状态码与 body。
async fn fake_remote(status: u16, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(move || async move {
            (
                axum::http::StatusCode::from_u16(status).expect("status"),
                [("content-type", "application/json")],
                body,
            )
        });
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn fetch_config(update_url: String, current_version: &str) -> FetchConfig {
    FetchConfig {
        current_version: current_version.to_string(),
        release_channel: "stable".to_string(),
        update_url,
        update_repo: DEFAULT_UPDATE_REPO.to_string(),
    }
}

// ---------------------------------------------------------------- 1. fail-safe

/// 远端不响应时端点**不能**挂住：fetcher 睡 30s，响应必须立刻回来且字段为零值。
#[tokio::test]
async fn version_endpoint_does_not_block_on_hung_remote() {
    let vc = VersionService::new(
        Arc::new(|| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                None::<VersionFields>
            }) as FetchFuture
        }),
        DEFAULT_TTL,
    );
    let h = Harness::with_version_service(vc).await;

    let (data, elapsed) = h.version().await;
    eprintln!("[meas] 远端挂死30s → /api/version 耗时 {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(2),
        "远端卡死时 /api/version 必须立刻返回，实测 {elapsed:?}"
    );
    assert_zero_payload(&data);
}

/// 真实断网（地址必然拒连）：拉取失败 → 端点立刻返回零值，HTTP/body 结构不变。
#[tokio::test]
async fn version_endpoint_is_fail_safe_when_unreachable() {
    let vc = VersionService::new(
        real_fetcher(fetch_config(
            "http://127.0.0.1:1/releases".to_string(),
            "2.0.0",
        )),
        DEFAULT_TTL,
    );
    let t0 = Instant::now();
    assert!(vc.refresh_now().await.is_none(), "拒连应退化为 None");
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "拒连应在 5s 内收敛，实测 {:?}",
        t0.elapsed()
    );

    let h = Harness::with_version_service(vc).await;
    let (data, elapsed) = h.version().await;
    eprintln!("[meas] 拒连（网络不可达）→ /api/version 耗时 {elapsed:?}");
    assert_eq!(sorted_keys(&data).len(), GO_DTO_KEYS.len(), "键数不能变");
    assert_zero_payload(&data);
    assert!(elapsed < Duration::from_secs(1), "断网时实测 {elapsed:?}");
}

/// **404 容错**：仓库不存在、被限流或网络异常时 GitHub releases API 可能返回 404，
/// 端点必须降级为零值，不能报错、不能挂住。
#[tokio::test]
async fn version_endpoint_is_fail_safe_on_404() {
    let base = fake_remote(404, r#"{"message":"Not Found"}"#).await;
    let vc = VersionService::new(
        real_fetcher(fetch_config(format!("{base}/releases"), "2.0.0")),
        DEFAULT_TTL,
    );
    assert!(
        vc.refresh_now().await.is_none(),
        "404 必须被当成失败（→ 零值），不能 panic"
    );

    let h = Harness::with_version_service(vc).await;
    let (data, elapsed) = h.version().await;
    eprintln!("[meas] 远端 404 → /api/version 耗时 {elapsed:?}");
    assert_zero_payload(&data);
    assert!(elapsed < Duration::from_secs(1), "实测 {elapsed:?}");

    // 404 之后不应在请求路径上反复重试：再取 3 次仍是零值且都很快。
    for _ in 0..3 {
        let (d, e) = h.version().await;
        assert_zero_payload(&d);
        assert!(e < Duration::from_secs(1));
    }
}

/// 空 release 列表同样是零值，不是错误。
#[tokio::test]
async fn empty_release_list_yields_zero_fields() {
    let base = fake_remote(200, "[]").await;
    let vc = VersionService::new(
        real_fetcher(fetch_config(format!("{base}/releases"), "2.0.0")),
        DEFAULT_TTL,
    );
    let fields = vc.refresh_now().await.expect("空列表是成功，不是失败");
    assert_eq!(fields, VersionFields::zero());
    let h = Harness::with_version_service(vc).await;
    let (data, _) = h.version().await;
    assert_zero_payload(&data);
}

// ---------------------------------------------------------------- 2. 真实解析

/// `FNS_UPDATE_URL` 指向一个公开可读的自定义清单 → 字段被真实填充。
///
/// 同时验证「不再指向上游」：清单里的链接是我们自己给的，不是 `haierkeys/*`。
#[tokio::test]
async fn public_manifest_populates_fields() {
    let manifest = r#"{
        "version": "2.4.0",
        "link": "https://example.com/releases/tag/2.4.0",
        "changelog": "https://example.com/changelog/2.4.0.txt",
        "changelogContent": "本次更新：修了 N 个 bug",
        "history": [{"version": "2.3.0", "changelogContent": "上一版"}],
        "plugin": {"version": "1.9.0", "link": "https://example.com/plugin/1.9.0", "changelogContent": "插件更新"}
    }"#;
    let base = fake_remote(200, manifest).await;
    let vc = VersionService::new(
        real_fetcher(fetch_config(format!("{base}/manifest.json"), "0.1.0-test")),
        DEFAULT_TTL,
    );
    let fields = vc.refresh_now().await.expect("应解析成功");
    assert!(fields.version_is_new);
    assert_eq!(fields.version_new_name, "2.4.0");
    assert_eq!(fields.version_new_link, "https://example.com/releases/tag/2.4.0");
    assert_eq!(
        fields.version_new_changelog,
        "https://example.com/changelog/2.4.0.txt"
    );
    assert_eq!(fields.version_new_changelog_content, "本次更新：修了 N 个 bug");
    assert_eq!(fields.version_history, vec![HistoricalVersion {
        version: "2.3.0".to_string(),
        changelog_content: "上一版".to_string(),
    }]);
    assert_eq!(fields.plugin_version_new_name, "1.9.0");
    assert_eq!(fields.plugin_version_new_link, "https://example.com/plugin/1.9.0");

    let h = Harness::with_version_service(vc).await;
    let (data, _) = h.version().await;
    assert_eq!(data["versionIsNew"], Value::Bool(true));
    assert_eq!(data["versionNewName"], "2.4.0");
    assert_eq!(data["versionHistory"][0]["version"], "2.3.0");
    assert_eq!(data["pluginVersionNewName"], "1.9.0");
    // 关键回归：这些字段里不允许再出现上游仓库名。
    let body = data.to_string();
    assert!(!body.contains("haierkeys"), "不得指向上游: {body}");
}

/// GitHub release 数组形态也要能解析（`FNS_UPDATE_URL` 可以直指 releases API）。
#[tokio::test]
async fn github_release_array_is_parsed() {
    let body = r#"[
        {"tag_name":"2.5.0","prerelease":true,"body":"beta","assets":[{"name":"a.zip","state":"uploaded"}]},
        {"tag_name":"2.4.1","prerelease":false,"body":"稳定版","assets":[{"name":"fns.tar.gz","state":"uploaded"}]}
    ]"#;
    let base = fake_remote(200, body).await;
    let vc = VersionService::new(
        real_fetcher(fetch_config(format!("{base}/releases"), "2.4.0")),
        DEFAULT_TTL,
    );
    let f = vc.refresh_now().await.expect("应解析成功");
    assert_eq!(f.version_new_name, "2.4.1", "stable 通道要跳过 prerelease");
    assert!(f.version_is_new);
    // 数组形态只描述服务端仓库；插件字段留零值。
    assert_eq!(f.plugin_version_new_name, "");
}

// ---------------------------------------------------------------- 3. 配置

/// 默认渠道是**我们自己的 fork**，不是上游。
#[tokio::test]
async fn default_config_points_at_our_fork() {
    assert_eq!(DEFAULT_UPDATE_REPO, "FEI352/fast-note-sync-rust");
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = Config::test_fixture(tmp.path().to_path_buf());
    assert_eq!(cfg.update_repo, "FEI352/fast-note-sync-rust");
    let fc = FetchConfig::from_config(&cfg);
    let url = fc.manifest_url().expect("默认应有 GitHub API 地址");
    assert_eq!(url, "https://api.github.com/repos/FEI352/fast-note-sync-rust/releases");
    assert!(!url.contains("haierkeys"), "默认配置不得指向已停维护的上游");
}

/// `FNS_UPDATE_URL` 优先级最高，会完全取代 repo。
#[tokio::test]
async fn update_url_overrides_repo() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut cfg = Config::test_fixture(tmp.path().to_path_buf());
    cfg.update_url = "https://example.com/version.json".to_string();
    let fc = FetchConfig::from_config(&cfg);
    assert_eq!(
        fc.manifest_url().as_deref(),
        Some("https://example.com/version.json")
    );

    // repo 也清空 → 不发请求。
    cfg.update_repo = String::new();
    let fc = FetchConfig::from_config(&cfg);
    assert_eq!(
        fc.manifest_url().as_deref(),
        Some("https://example.com/version.json"),
        "update_url 独立于 repo"
    );
    cfg.update_url = String::new();
    let fc = FetchConfig::from_config(&cfg);
    assert_eq!(fc.manifest_url(), None);
}

/// `FNS_UPDATE_CHECK=false`（夹具默认）→ 恒零值、零请求、零后台任务。
#[tokio::test]
async fn update_check_disabled_never_fetches() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
    assert!(!cfg.update_check_enabled, "夹具必须默认关掉远端检查");
    let db = Db::init(cfg.clone()).await.expect("db init");
    let state = Arc::new(AppState::new(cfg, db));
    assert!(!state.version_check.is_enabled());

    let start = Instant::now();
    let h = Harness::serve(state, tmp).await;
    let (data, elapsed) = h.version().await;
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(elapsed < Duration::from_secs(1));
    assert_zero_payload(&data);
}

// ---------------------------------------------------------------- 4. 缓存 / 键名

/// 缓存命中不重复请求：刷新一次后，任意多次 HTTP 请求都只对应 1 次远端拉取。
#[tokio::test]
async fn cache_hit_does_not_refetch_per_request() {
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_for_fetch = counter.clone();
    let mut fields = VersionFields::zero();
    fields.version_is_new = true;
    fields.version_new_name = "9.9.9".to_string();
    fields.version_new_link = "https://example.invalid/releases/tag/9.9.9".to_string();
    fields.version_history = vec![HistoricalVersion {
        version: "9.9.8".to_string(),
        changelog_content: "older".to_string(),
    }];
    let fields_for_fetch = fields.clone();
    let fetch: FetchFn = Arc::new(move || {
        let counter = counter_for_fetch.clone();
        let fields = fields_for_fetch.clone();
        Box::pin(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Some(fields)
        }) as FetchFuture
    });
    let vc = VersionService::new(fetch, DEFAULT_TTL);
    // 先把缓存填热（等价于后台任务跑完第一轮）。
    assert!(vc.refresh_now().await.is_some());
    let h = Harness::with_version_service(vc).await;

    for i in 0..5 {
        let (data, elapsed) = h.version().await;
        if i == 0 {
            eprintln!("[meas] 命中缓存 → /api/version 耗时 {elapsed:?}");
        }
        assert_eq!(data["versionIsNew"], Value::Bool(true), "第 {i} 次请求");
        assert_eq!(data["versionNewName"], Value::String("9.9.9".to_string()));
        assert_eq!(
            data["versionHistory"][0]["version"],
            Value::String("9.9.8".to_string())
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "命中缓存应无外网往返，第 {i} 次实测 {elapsed:?}"
        );
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "5 次请求只应产生 1 次远端拉取"
    );
}

/// 字段键名与上游 `dto.VersionDTO` 完全一致（不多不少）。
#[tokio::test]
async fn version_data_keys_match_go_dto_exactly() {
    let vc = VersionService::disabled();
    let h = Harness::with_version_service(vc).await;
    let (data, _) = h.version().await;

    let mut expect: Vec<String> = GO_DTO_KEYS.iter().map(|s| s.to_string()).collect();
    expect.sort();
    assert_eq!(sorted_keys(&data), expect);

    // `versionHistory` 条目的键也要对齐上游 `pkg/app/app.go:20-24 HistoricalVersion`。
    let one = VersionFields {
        version_history: vec![HistoricalVersion {
            version: "1.2.3".to_string(),
            changelog_content: "c".to_string(),
        }],
        ..VersionFields::zero()
    }
    .to_json();
    let mut entry_keys: Vec<String> = one["versionHistory"][0]
        .as_object()
        .expect("历史版本必须是对象")
        .keys()
        .cloned()
        .collect();
    entry_keys.sort();
    assert_eq!(
        entry_keys,
        vec!["changelogContent".to_string(), "version".to_string()]
    );
    assert_eq!(
        one["versionHistory"][0]["version"],
        Value::String("1.2.3".into())
    );
    assert_eq!(
        one["versionHistory"][0]["changelogContent"],
        Value::String("c".into())
    );
}

/// `version` / `gitTag` / `buildTime` 不因本次改造而改变（上游 `handler_version.go:39-41`）。
#[tokio::test]
async fn version_git_tag_build_time_unchanged() {
    let vc = VersionService::disabled();
    let h = Harness::with_version_service(vc).await;
    let (data, _) = h.version().await;
    assert_eq!(data["version"], Value::String("0.1.0-test".to_string()));
    assert_eq!(data["gitTag"], Value::String(String::new()));
    assert_eq!(data["buildTime"], Value::String(String::new()));
}
