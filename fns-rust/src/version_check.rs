//! `GET /api/version` 的「远端版本检查」字段（`versionIsNew` / `versionHistory` / `plugin*`）
//! 与 `/api/version/probe` 的探测目标。
//!
//! ## 权威来源
//!
//! | 关注点 | 位置 |
//! |---|---|
//! | 拉取 + 过滤 + 版本比较（上游 Go 实现） | `internal/task/task_check_version.go:120-160,275-320`、`internal/app/app.go:161-232` |
//! | 响应字段名 / JSON 键 | `internal/dto/app_dto.go:8-24`（`dto.VersionDTO`）、`internal/routers/api_router/handler_version.go:34-52` |
//! | 刷新节奏 | 上游 `task_check_version.go:381-387`（`LoopInterval=10m`、`IsStartupRun=true`） |
//!
//! ## 更新渠道已从上游切到我们自己的 fork
//!
//! 上游 `haierkeys/fast-note-sync-service` 已停止维护，本项目（`FEI352/fast-note-sync-rust`）是其
//! fork 维护方，因此**任何版本检查 / 探测都不再指向上游**，也不再使用上游的 CNB 渠道。
//! 全部通过配置项决定（见 [`crate::config::Config`]）：
//!
//! - `FNS_UPDATE_CHECK`（默认 `true`）：总开关，关掉后所有字段恒为零值、**不发任何请求**；
//! - `FNS_UPDATE_URL`：完整版本清单地址，**优先级最高**；
//! - `FNS_UPDATE_REPO`（默认 `FEI352/fast-note-sync-rust`）：未配 `FNS_UPDATE_URL` 时拼
//!   `https://api.github.com/repos/<repo>/releases`；
//! - `FNS_UPDATE_PROBE_URLS`：`/api/version/probe` 的探测地址（逗号分隔，0–2 个）。
//!
//! ### 关于 `FNS_UPDATE_URL`
//!
//! 默认配置匿名请求 GitHub releases API（`https://api.github.com/repos/FEI352/fast-note-sync-rust/releases`）。
//! 如果仓库为私有、被限流或需要使用其他更新渠道，可把 `FNS_UPDATE_URL` 指向一个公开可读的
//! 版本清单（release 列表 JSON 或下文的自定义清单 JSON）；拉取失败时字段降级为零值，
//! 不报错，也不影响 `/api/version` 主流程。
//!
//! ## 清单 JSON 的两种形态
//!
//! 1. **GitHub release 列表**（与上游 Go 完全一致的解析/过滤）：
//!    `[{"tag_name":"2.4.0","prerelease":false,"body":"...","assets":[{"name":"x.zip","state":"uploaded"}]}]`
//! 2. **自定义版本清单**（我们自己的公开渠道可以放这个，无需 GitHub API）：
//!    ```json
//!    {
//!      "version": "2.4.0",
//!      "link": "https://example.com/releases/tag/2.4.0",
//!      "changelog": "https://example.com/changelog/2.4.0.txt",
//!      "changelogContent": "本次更新……",
//!      "history": [{"version": "2.3.0", "changelogContent": "……"}],
//!      "plugin": {"version": "1.9.0", "link": "…", "changelogContent": "…"}
//!    }
//!    ```
//!    数组形态只描述服务端仓库，插件字段留零值（我们不再引用上游插件仓库）；
//!    插件信息只能通过清单对象的 `plugin` 段提供。
//!
//! ## fail-safe 与缓存（不变量）
//!
//! - `snapshot()` 只读内存，**永不 await 网络** —— `/api/version` 的延迟与远端可达性完全解耦；
//! - 网络失败 / 超时（单请求 [`FETCH_TIMEOUT`] = 4s）/ 非 2xx（404、403 …）/ JSON 解析失败
//!   → 快照一律降级为零值（`false` + 空串 + 空数组），**不报错**；
//! - 刷新只在后台任务里发生：启动即拉一次（不阻塞启动），之后每 [`REFRESH_INTERVAL`]
//!   （10 分钟）一次；请求路径最多在缓存超过 TTL 时投递一次（single-flight）。
//!   因此「重试风暴」不可能发生：默认配置下最多 6 次/小时。
//! - 缓存 TTL [`DEFAULT_TTL`] = 1h，比后台刷新间隔长，只在后台任务意外停掉时兜底。
//!
//! ### 与上游 Go 的差异
//!
//! 1. 不再有 CNB 源与「两源 fallback」：只剩配置指定的单一来源。
//! 2. 失败时**清零**而不是保留上一次的值（Go 的任务失败不会清空 `a.checkVersion`）。
//!    这里按本项目「404/403/空列表一律降级为零值」的明确要求实现。
//! 3. `versionHistory` / `pluginVersionHistory` 恒输出 `[]` 而不是 Go 的 `null`
//!    （Go 在「没有新版本」时保留 `nil` 切片；Rust 侧此前就是 `[]`，不改客户端契约）。

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::Config;

/// `FNS_UPDATE_REPO` 的默认值：我们自己的 fork。
pub const DEFAULT_UPDATE_REPO: &str = "FEI352/fast-note-sync-rust";
/// 拼 GitHub release API 用的前缀。
pub const GITHUB_API_REPO_PREFIX: &str = "https://api.github.com/repos/";

/// 单次清单请求的超时（上游 `fetchHTTPTimeout` 为 8s，任务要求 3–5s）。
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
/// 整次刷新（只发 1 个请求，留余量）的上界；只在后台任务里生效。
pub const REFRESH_TIMEOUT: Duration = Duration::from_secs(8);
/// 缓存 TTL。
pub const DEFAULT_TTL: Duration = Duration::from_secs(3600);
/// 后台刷新间隔（上游 `CheckVersionTask.LoopInterval` 返回 10m）。
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(600);

// ---------------------------------------------------------------------------
// 数据模型
// ---------------------------------------------------------------------------

/// 上游 `pkg/app.HistoricalVersion`（`pkg/app/app.go:20-24`）：
/// `{"version": "...", "changelogContent": "..."}`。
///
/// `version` 在**内部**一律带 `v` 前缀（上游同样如此），输出给客户端前才去掉前缀。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoricalVersion {
    pub version: String,
    pub changelog_content: String,
}

impl HistoricalVersion {
    fn to_json(&self) -> Value {
        json!({
            "version": self.version,
            "changelogContent": self.changelog_content,
        })
    }
}

/// 一个渠道（服务端 / 插件）的最新版本信息 + 历史列表。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseChannelData {
    /// 下标 0 = 最新版，其余按清单顺序（与上游 Go 的 `releases[0]` 约定一致）。
    pub releases: Vec<HistoricalVersion>,
    /// 最新版的 release 页面地址（清单没给则按 repo 拼）。
    pub link: String,
    /// 最新版 `changelog.txt` 地址（清单没给则按 repo 拼）。
    pub changelog: String,
}

impl ReleaseChannelData {
    pub fn is_empty(&self) -> bool {
        self.releases.is_empty()
    }
}

/// `/api/version` 里由远端清单决定的 11 个字段。
///
/// 字段名与 `dto.VersionDTO`（`internal/dto/app_dto.go:8-24`）一一对应；JSON 键名的
/// 权威清单见 [`VersionFields::to_json`]。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VersionFields {
    pub version_is_new: bool,
    pub version_new_name: String,
    pub version_new_link: String,
    pub version_new_changelog: String,
    pub version_new_changelog_content: String,
    pub version_history: Vec<HistoricalVersion>,
    pub plugin_version_new_name: String,
    pub plugin_version_new_link: String,
    pub plugin_version_new_changelog: String,
    pub plugin_version_new_changelog_content: String,
    pub plugin_version_history: Vec<HistoricalVersion>,
}

impl VersionFields {
    /// 零值快照：断网 / 超时 / 404 / 解析失败的兜底形态（`false` + 空串 + 空数组）。
    pub fn zero() -> Self {
        Self::default()
    }

    /// 序列化成 `dto.VersionDTO` 的 11 个键。
    ///
    /// 键名逐个取自 `internal/dto/app_dto.go:13-23`，**不得**改名或增删。
    pub fn to_json(&self) -> Value {
        json!({
            "versionIsNew": self.version_is_new,
            "versionNewName": self.version_new_name,
            "versionNewLink": self.version_new_link,
            "versionNewChangelog": self.version_new_changelog,
            "versionNewChangelogContent": self.version_new_changelog_content,
            "versionHistory": self.version_history.iter().map(HistoricalVersion::to_json).collect::<Vec<_>>(),
            "pluginVersionNewName": self.plugin_version_new_name,
            "pluginVersionNewLink": self.plugin_version_new_link,
            "pluginVersionNewChangelog": self.plugin_version_new_changelog,
            "pluginVersionNewChangelogContent": self.plugin_version_new_changelog_content,
            "pluginVersionHistory": self.plugin_version_history.iter().map(HistoricalVersion::to_json).collect::<Vec<_>>(),
        })
    }
}

// ---------------------------------------------------------------------------
// 拉取配置
// ---------------------------------------------------------------------------

/// 拉取所需的配置快照（从 [`Config`] 拷出来，避免后台任务持有 `Arc<Config>`）。
#[derive(Clone, Debug)]
pub struct FetchConfig {
    /// 本机当前版本（`/api/version` 的 `version`），用于 `versionIsNew` 与历史裁剪。
    pub current_version: String,
    /// 更新通道：`stable` 跳过 prerelease，`beta` 全收（上游 `app.pull-release-channel`）。
    pub release_channel: String,
    /// `FNS_UPDATE_URL`：完整清单地址，最高优先级；为空则用 `update_repo`。
    pub update_url: String,
    /// `FNS_UPDATE_REPO`：默认 `FEI352/fast-note-sync-rust`。
    pub update_repo: String,
}

impl FetchConfig {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            current_version: cfg.version.clone(),
            release_channel: cfg.pull_release_channel.clone(),
            update_url: cfg.update_url.clone(),
            update_repo: cfg.update_repo.clone(),
        }
    }

    /// 实际要请求的清单地址。两级配置回退：`FNS_UPDATE_URL` → GitHub API + `FNS_UPDATE_REPO`。
    /// 两者都空则返回 `None`（不发任何请求，字段恒零值）。
    pub fn manifest_url(&self) -> Option<String> {
        let url = self.update_url.trim();
        if !url.is_empty() {
            return Some(url.to_string());
        }
        let repo = self.update_repo.trim().trim_matches('/');
        if repo.is_empty() {
            return None;
        }
        Some(format!("{GITHUB_API_REPO_PREFIX}{repo}/releases"))
    }
}

/// 一次刷新产出的纯数据。`None` 表示拉取失败（调用方据此清零并退避）。
pub type FetchFuture = Pin<Box<dyn Future<Output = Option<VersionFields>> + Send>>;
/// 可注入的拉取器：生产用 [`real_fetcher`]，测试用假实现（计数器 / 长睡 / 直接失败）。
pub type FetchFn = Arc<dyn Fn() -> FetchFuture + Send + Sync>;

// ---------------------------------------------------------------------------
// 解析
// ---------------------------------------------------------------------------

/// GitHub release 列表里的单个资源（上游 `GitHubAsset`，`task_check_version.go:50-53`）。
#[derive(Clone, Debug, Default, Deserialize)]
struct GhAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    state: String,
}

/// GitHub release 列表里的单个 release（上游 `GitHubRelease`，`task_check_version.go:56-63`）。
#[derive(Clone, Debug, Default, Deserialize)]
struct GhRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

/// 清单对象里的单个历史版本。
#[derive(Clone, Debug, Default, Deserialize)]
struct ManifestVersion {
    #[serde(default)]
    version: Option<String>,
    #[serde(
        default,
        rename = "changelogContent",
        alias = "changelog_content",
        alias = "body"
    )]
    changelog_content: Option<String>,
}

/// 自定义版本清单对象（见模块文档）。`plugin` 段可选、结构相同。
#[derive(Clone, Debug, Default, Deserialize)]
struct ManifestObject {
    #[serde(default, alias = "tagName", alias = "tag_name")]
    version: Option<String>,
    #[serde(default)]
    link: Option<String>,
    #[serde(default, alias = "changelogUrl", alias = "changelog_url")]
    changelog: Option<String>,
    #[serde(
        default,
        rename = "changelogContent",
        alias = "changelog_content",
        alias = "body"
    )]
    changelog_content: Option<String>,
    #[serde(default)]
    history: Vec<ManifestVersion>,
    #[serde(default)]
    plugin: Option<Box<ManifestObject>>,
}

/// 清单体：既可以是 GitHub release 数组，也可以是单个清单对象。
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ManifestBody {
    Releases(Vec<GhRelease>),
    Object(ManifestObject),
}

/// 解析结果：服务端渠道（可能为空）+ 插件渠道（可能为空）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedManifest {
    pub service: ReleaseChannelData,
    pub plugin: ReleaseChannelData,
}

/// 上游 `hasValidAssets`（`task_check_version.go:263-273`）：至少要有一个已上传的
/// `.zip` / `.tar.gz` 资源（`state` 为空或 `uploaded`）。
fn has_valid_assets(assets: &[GhAsset]) -> bool {
    assets.iter().any(|a| {
        let name = a.name.to_lowercase();
        (name.ends_with(".zip") || name.ends_with(".tar.gz"))
            && (a.state.is_empty() || a.state == "uploaded")
    })
}

/// 按上游规则过滤 release 列表（`task_check_version.go:301-320`）。
///
/// - `release_channel == "stable"` 跳过 prerelease；
/// - 没有有效资源的 release 丢弃；
/// - 版本号统一补 `v` 前缀。
fn filter_releases(releases: Vec<GhRelease>, release_channel: &str) -> Vec<HistoricalVersion> {
    let stable_only = release_channel == "stable";
    let mut out = Vec::new();
    for r in releases {
        if stable_only && r.prerelease {
            continue;
        }
        if !has_valid_assets(&r.assets) {
            continue;
        }
        out.push(HistoricalVersion {
            version: ensure_v(&r.tag_name),
            changelog_content: r.body,
        });
    }
    out
}

/// 去掉一个前导 `v`（上游 `strings.TrimPrefix(x, "v")`）。
fn trim_v(v: &str) -> &str {
    v.strip_prefix('v').unwrap_or(v)
}

/// 补上 `v` 前缀（上游的 `if !strings.HasPrefix(x, "v") { x = "v" + x }`）。
fn ensure_v(v: &str) -> String {
    if v.starts_with('v') {
        v.to_string()
    } else {
        format!("v{v}")
    }
}

/// 按 repo 拼装最新版的 release 页面与 changelog.txt 下载地址
/// （上游 `buildLinks`，`task_check_version.go:236-261`）。`repo` 为空则不拼。
fn build_links(latest: Option<&HistoricalVersion>, repo_path: &str) -> (String, String) {
    let (Some(latest), false) = (latest, repo_path.trim().is_empty()) else {
        return (String::new(), String::new());
    };
    let base = format!("https://github.com/{}", repo_path.trim().trim_matches('/'));
    let clean = trim_v(&latest.version);
    (
        format!("{base}/releases/tag/{clean}"),
        format!("{base}/releases/download/{clean}/changelog.txt"),
    )
}

fn manifest_channel(obj: &ManifestObject, repo_path: &str) -> Option<ReleaseChannelData> {
    let latest_version = obj.version.as_deref().map(str::trim).unwrap_or("");
    if latest_version.is_empty() {
        return None;
    }
    let latest = HistoricalVersion {
        version: ensure_v(latest_version),
        changelog_content: obj.changelog_content.clone().unwrap_or_default(),
    };
    let (auto_link, auto_changelog) = build_links(Some(&latest), repo_path);
    let mut releases = vec![latest];
    for h in &obj.history {
        let Some(v) = h.version.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        releases.push(HistoricalVersion {
            version: ensure_v(v),
            changelog_content: h.changelog_content.clone().unwrap_or_default(),
        });
    }
    Some(ReleaseChannelData {
        releases,
        link: obj
            .link
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(auto_link),
        changelog: obj
            .changelog
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(auto_changelog),
    })
}

/// 解析清单体。数组形态走 GitHub release 语义；对象形态走自定义清单语义。
///
/// 只有「既不是数组、也不是带 `version` 的对象」才返回 `Err`
/// （例如 GitHub 的错误对象 `{"message":"Not Found"}`）——调用方据此清零。
pub fn parse_manifest(body: &str, release_channel: &str, repo_path: &str) -> Result<ParsedManifest, String> {
    let parsed: ManifestBody = serde_json::from_str(body).map_err(|e| e.to_string())?;
    match parsed {
        ManifestBody::Releases(list) => {
            let releases = filter_releases(list, release_channel);
            let (link, changelog) = build_links(releases.first(), repo_path);
            Ok(ParsedManifest {
                service: ReleaseChannelData {
                    releases,
                    link,
                    changelog,
                },
                plugin: ReleaseChannelData::default(),
            })
        }
        ManifestBody::Object(obj) => {
            let service = manifest_channel(&obj, repo_path)
                .ok_or_else(|| "manifest object has no `version` field".to_string())?;
            let plugin = obj
                .plugin
                .as_deref()
                .and_then(|p| manifest_channel(p, repo_path))
                .unwrap_or_default();
            Ok(ParsedManifest { service, plugin })
        }
    }
}

// ---------------------------------------------------------------------------
// 装配
// ---------------------------------------------------------------------------

/// 把两条渠道的数据装配成 [`VersionFields`]。
///
/// 对应上游 task 层（`task_check_version.go:139-157` 填 `CheckVersionInfo`）与
/// `App.CheckVersion` 的再过滤（`internal/app/app.go:161-232`）。
///
/// `plugin_version` 是客户端上报的插件版本：REST `/api/version` 传 `""`
/// （`handler_version.go:44` 调 `CheckVersion("")`），此时与上游一样**不**裁剪插件历史。
pub fn assemble(
    service: &ReleaseChannelData,
    plugin: &ReleaseChannelData,
    plugin_version: &str,
    current_version: &str,
) -> VersionFields {
    let mut f = VersionFields::zero();
    let current = ensure_v(current_version);

    // ---- 服务端 ----
    let latest = service
        .releases
        .first()
        .map(|r| r.version.clone())
        .unwrap_or_default();
    // 上游 `task_check_version.go:149`：serviceLatest != "" && Compare(latest, current) > 0。
    f.version_is_new = !latest.is_empty() && compare(&latest, &current) > 0;
    // 上游 `task_check_version.go:151` + `app.go:224`（去 v 前缀）。
    f.version_new_name = trim_v(&latest).to_string();
    f.version_new_link = service.link.clone();
    f.version_new_changelog = service.changelog.clone();
    f.version_new_changelog_content = service
        .releases
        .first()
        .map(|r| r.changelog_content.clone())
        .unwrap_or_default();

    // 上游 `app.go:178-191`：只有确实有更新时才裁剪历史；跳过下标 0（最新版本身），
    // 只保留严格大于当前版本的项，版本号去掉 v 前缀。
    if f.version_is_new {
        for r in service.releases.iter().skip(1) {
            if compare(&ensure_v(&r.version), &current) > 0 {
                f.version_history.push(HistoricalVersion {
                    version: trim_v(&r.version).to_string(),
                    changelog_content: r.changelog_content.clone(),
                });
            }
        }
    }

    // ---- 插件 ----
    let plugin_latest = plugin
        .releases
        .first()
        .map(|r| r.version.clone())
        .unwrap_or_default();
    f.plugin_version_new_name = trim_v(&plugin_latest).to_string();
    f.plugin_version_new_link = plugin.link.clone();
    f.plugin_version_new_changelog = plugin.changelog.clone();
    f.plugin_version_new_changelog_content = plugin
        .releases
        .first()
        .map(|r| r.changelog_content.clone())
        .unwrap_or_default();

    // 上游 `app.go:199-220`：`pluginVersion != ""` 才比较并裁剪插件历史。
    if !plugin_version.is_empty() && !f.plugin_version_new_name.is_empty() {
        let cur = ensure_v(plugin_version);
        if compare(&plugin_latest, &cur) > 0 {
            for r in plugin.releases.iter().skip(1) {
                if compare(&ensure_v(&r.version), &cur) > 0 {
                    f.plugin_version_history.push(HistoricalVersion {
                        version: trim_v(&r.version).to_string(),
                        changelog_content: r.changelog_content.clone(),
                    });
                }
            }
        }
    }

    f
}

// ---------------------------------------------------------------------------
// 拉取
// ---------------------------------------------------------------------------

fn http_client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        // GitHub 的 REST API 要求带 User-Agent（Go 的 http.Client 默认带
        // `Go-http-client/1.1`，reqwest 默认不带，会让匿名请求直接 403）。
        .user_agent("fns-rust-update-check/0.1")
        .build()
        .ok()
}

/// 真实拉取器：请求配置指定的清单地址，装配成 [`VersionFields`]。
///
/// **永不 panic、永不向上抛错**：任何失败都退化成 `None`（由 [`VersionService`]
/// 清零快照），保证 `/api/version` 不受影响。
pub fn real_fetcher(fc: FetchConfig) -> FetchFn {
    Arc::new(move || {
        let fc = fc.clone();
        Box::pin(async move { fetch_once(&fc).await }) as FetchFuture
    })
}

async fn fetch_once(fc: &FetchConfig) -> Option<VersionFields> {
    let Some(url) = fc.manifest_url() else {
        return None;
    };
    let client = http_client()?;

    // 404/403 是「私有仓库 + 匿名 releases API」的典型结果，必须单独提示，
    // 否则运维会以为版本检查坏了。
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(url = %url, error = %e, "版本检查：请求失败，字段降级为零值");
            return None;
        }
    };
    let status = resp.status();
    if !status.is_success() {
        tracing::warn!(
            url = %url,
            status = status.as_u16(),
            "版本检查：清单返回非 2xx，字段降级为零值。若目标是 private 仓库的 GitHub \
releases API（匿名请求固定 404），请把 FNS_UPDATE_URL 指向一个公开可读的版本清单"
        );
        return None;
    }
    let body = match resp.text().await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(url = %url, error = %e, "版本检查：读取响应体失败，字段降级为零值");
            return None;
        }
    };
    match parse_manifest(&body, &fc.release_channel, &fc.update_repo) {
        Ok(parsed) => Some(assemble(
            &parsed.service,
            &parsed.plugin,
            // REST `/api/version` 传空（`handler_version.go:44`）。
            "",
            &fc.current_version,
        )),
        Err(e) => {
            tracing::warn!(
                url = %url,
                error = %e,
                "版本检查：清单解析失败，字段降级为零值（数组形态或带 version 的清单对象）"
            );
            None
        }
    }
}

// ---------------------------------------------------------------------------
// 缓存
// ---------------------------------------------------------------------------

struct CacheEntry {
    at: Instant,
    fields: VersionFields,
}

/// 进程内版本快照 + TTL + single-flight 刷新。
///
/// 关键不变量：**`snapshot()` 永不 await 网络**。因此 `/api/version` 的延迟与远端
/// 可达性完全解耦；拉不到数据时它返回零值。
pub struct VersionService {
    enabled: bool,
    ttl: Duration,
    fetch: FetchFn,
    cache: RwLock<Option<CacheEntry>>,
    /// 后台刷新 single-flight：同一时刻最多一个刷新在飞，避免请求路径重复打外网。
    refreshing: AtomicBool,
}

impl VersionService {
    /// 可注入拉取器的构造。返回 `Arc`，因为 `snapshot()` 需要克隆自身去 spawn 后台任务。
    pub fn new(fetch: FetchFn, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            enabled: true,
            ttl,
            fetch,
            cache: RwLock::new(None),
            refreshing: AtomicBool::new(false),
        })
    }

    /// 关闭远端检查（`FNS_UPDATE_CHECK=false`）：恒零值，且不 spawn 任何任务、不发请求。
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            enabled: false,
            ttl: DEFAULT_TTL,
            fetch: Arc::new(|| Box::pin(async { None::<VersionFields> }) as FetchFuture),
            cache: RwLock::new(None),
            refreshing: AtomicBool::new(false),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn read_cache(&self) -> std::sync::RwLockReadGuard<'_, Option<CacheEntry>> {
        // 刷新任务里若 panic 会毒化锁；对只读快照而言直接用内层数据是安全的。
        self.cache.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_cache(&self) -> std::sync::RwLockWriteGuard<'_, Option<CacheEntry>> {
        self.cache.write().unwrap_or_else(|e| e.into_inner())
    }

    /// 当前快照。**不阻塞**：缓存为空或过期时只投递后台刷新，立刻返回已有值。
    pub fn snapshot(self: &Arc<Self>) -> VersionFields {
        if !self.enabled {
            return VersionFields::zero();
        }
        let (fields, stale) = {
            let guard = self.read_cache();
            match guard.as_ref() {
                Some(e) => (e.fields.clone(), e.at.elapsed() >= self.ttl),
                None => (VersionFields::zero(), true),
            }
        };
        if stale {
            self.spawn_refresh();
        }
        fields
    }

    /// 立刻刷新一次（后台周期任务与测试用）。
    ///
    /// - 成功 → 覆盖缓存并返回新快照；
    /// - 失败（断网 / 超时 / 404 / 解析失败）→ 缓存**清零**，返回 `None`。
    ///   这样即使远端永久不可达，`/api/version` 也只是恒为零值，不会报错，
    ///   而且新鲜度时钟被重置 → 不会每个请求都去打外网。
    pub async fn refresh_now(&self) -> Option<VersionFields> {
        if !self.enabled {
            return None;
        }
        let fetched = tokio::time::timeout(REFRESH_TIMEOUT, (self.fetch)()).await;
        let fields = match fetched {
            Ok(Some(f)) => Some(f),
            _ => None,
        };
        let stored = fields.clone().unwrap_or_else(VersionFields::zero);
        *self.write_cache() = Some(CacheEntry {
            at: Instant::now(),
            fields: stored,
        });
        fields
    }

    fn spawn_refresh(self: &Arc<Self>) {
        if self.refreshing.swap(true, Ordering::SeqCst) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            // 没有运行时（纯同步上下文）就不刷新，下一轮 snapshot 再试。
            self.refreshing.store(false, Ordering::SeqCst);
            return;
        };
        let this = self.clone();
        handle.spawn(async move {
            let _ = this.refresh_now().await;
            this.refreshing.store(false, Ordering::SeqCst);
        });
    }

    /// 拉起后台周期刷新：**先立刻拉一次**（对齐上游 `IsStartupRun() == true`），
    /// 之后每 `interval` 拉一次。整个过程在独立 tokio 任务里，不阻塞启动流程。
    pub fn spawn_periodic(self: &Arc<Self>, interval: Duration) {
        if !self.enabled {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let this = self.clone();
        handle.spawn(async move {
            loop {
                let _ = this.refresh_now().await;
                // 失败也按同一节奏重试：默认配置下最多 6 次/小时，不构成重试风暴。
                tokio::time::sleep(interval).await;
            }
        });
    }
}

// ---------------------------------------------------------------------------
// semver（对齐 `golang.org/x/mod/semver`，不引入新依赖）
// ---------------------------------------------------------------------------

/// 解析后的 semver 三段数字 + prerelease。数字保留字符串形式（避免溢出）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct Parsed {
    major: String,
    minor: String,
    patch: String,
    prerelease: String,
}

fn parse_num(s: &str) -> Option<(String, &str)> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 {
        return None;
    }
    let digits = &s[..n];
    // 与 Go 一致：不允许多位前导零。
    if n > 1 && digits.starts_with('0') {
        return None;
    }
    Some((digits.to_string(), &s[n..]))
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// 对齐 Go `semver.parse`：必须 `v` 开头；`minor`/`patch` 可省略；
/// `-prerelease` 与 `+build` 可选，`build` 忽略。
fn parse_semver(v: &str) -> Option<Parsed> {
    let rest = v.strip_prefix('v')?;
    let (major, rest) = parse_num(rest)?;
    if rest.is_empty() {
        return Some(Parsed {
            major,
            minor: "0".into(),
            patch: "0".into(),
            prerelease: String::new(),
        });
    }
    let rest = rest.strip_prefix('.')?;
    let (minor, rest) = parse_num(rest)?;
    if rest.is_empty() {
        return Some(Parsed {
            major,
            minor,
            patch: "0".into(),
            prerelease: String::new(),
        });
    }
    let rest = rest.strip_prefix('.')?;
    let (patch, mut rest) = parse_num(rest)?;
    let mut prerelease = String::new();
    if let Some(after) = rest.strip_prefix('-') {
        let end = after.find('+').unwrap_or(after.len());
        prerelease = after[..end].to_string();
        if !valid_ident(&prerelease) {
            return None;
        }
        rest = &after[end..];
    }
    if let Some(build) = rest.strip_prefix('+') {
        if !valid_ident(build) {
            return None;
        }
        rest = "";
    }
    if !rest.is_empty() {
        return None;
    }
    Some(Parsed {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn cmp_int(a: &str, b: &str) -> std::cmp::Ordering {
    // 无前导零 → 长度即数量级。
    a.len().cmp(&b.len()).then_with(|| a.as_bytes().cmp(b.as_bytes()))
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// 对齐 Go `comparePrerelease`：空 prerelease **大于** 非空（正式版 > 预发布）；
/// 逐段比较，数字段按数值、字母段按字节序，短的一方更小。
fn cmp_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        _ => {
            let mut ai = a.split('.');
            let mut bi = b.split('.');
            loop {
                match (ai.next(), bi.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) => {
                        let c = match (all_digits(x), all_digits(y)) {
                            (true, true) => cmp_int(x, y),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            (false, false) => x.as_bytes().cmp(y.as_bytes()),
                        };
                        if c != Ordering::Equal {
                            return c;
                        }
                    }
                }
            }
        }
    }
}

/// 对齐 Go `semver.Compare`：**非法版本视为小于任何合法版本**，两个非法版本相等。
pub fn compare(v: &str, w: &str) -> i32 {
    use std::cmp::Ordering;
    let c = match (parse_semver(v), parse_semver(w)) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => cmp_int(&a.major, &b.major)
            .then_with(|| cmp_int(&a.minor, &b.minor))
            .then_with(|| cmp_int(&a.patch, &b.patch))
            .then_with(|| cmp_prerelease(&a.prerelease, &b.prerelease)),
    };
    match c {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn rel(v: &str, body: &str) -> HistoricalVersion {
        HistoricalVersion {
            version: v.to_string(),
            changelog_content: body.to_string(),
        }
    }

    fn channel(releases: Vec<HistoricalVersion>) -> ReleaseChannelData {
        ReleaseChannelData {
            releases,
            link: String::new(),
            changelog: String::new(),
        }
    }

    fn release_json(tag: &str, pre: bool, body: &str, asset: Option<(&str, &str)>) -> String {
        let assets = match asset {
            Some((n, s)) => format!(r#"[{{"name":"{n}","state":"{s}"}}]"#),
            None => "[]".to_string(),
        };
        format!(
            r#"{{"tag_name":"{tag}","prerelease":{pre},"body":"{body}","assets":{assets}}}"#
        )
    }

    /// 上游 `task_check_version.go:301-320` 的过滤规则：stable 跳过 prerelease、
    /// 无有效资源的丢弃、tag 补 v。
    #[test]
    fn parse_filters_prerelease_and_requires_assets() {
        let body = format!(
            "[{},{},{},{},{}]",
            release_json("2.2.0-beta.1", true, "beta", Some(("a.tar.gz", "uploaded"))),
            release_json("2.1.4", false, "stable", Some(("fns-linux.tar.gz", "uploaded"))),
            release_json("2.1.3", false, "no assets", Some(("fns.deb", "uploaded"))),
            release_json("2.1.2", false, "empty state", Some(("x.zip", ""))),
            release_json("v2.1.1", false, "already v", Some(("y.zip", "uploaded"))),
        );
        let got = parse_manifest(&body, "stable", "FEI352/fast-note-sync-rust").expect("parse");
        assert_eq!(
            got.service.releases,
            vec![
                rel("v2.1.4", "stable"),
                rel("v2.1.2", "empty state"),
                rel("v2.1.1", "already v"),
            ]
        );
        assert!(got.plugin.is_empty(), "数组形态不带插件信息");
        assert_eq!(
            got.service.link,
            "https://github.com/FEI352/fast-note-sync-rust/releases/tag/2.1.4"
        );
        assert_eq!(
            got.service.changelog,
            "https://github.com/FEI352/fast-note-sync-rust/releases/download/2.1.4/changelog.txt"
        );

        // beta 通道全收（prerelease 也进来）。
        let beta = parse_manifest(&body, "beta", "FEI352/fast-note-sync-rust").expect("parse");
        assert_eq!(beta.service.releases.len(), 4);
        assert_eq!(beta.service.releases[0], rel("v2.2.0-beta.1", "beta"));
    }

    /// 空列表是合法结果（→ 零值），不是错误。
    #[test]
    fn parse_empty_release_list_is_ok() {
        let got = parse_manifest("[]", "stable", "FEI352/fast-note-sync-rust").expect("parse");
        assert!(got.service.is_empty());
        assert_eq!(got.service.link, "");
        assert_eq!(got.service.changelog, "");
    }

    /// GitHub 的错误对象（404 `{"message":"Not Found"}`）→ `Err`，调用方清零。
    #[test]
    fn parse_rejects_github_error_object() {
        assert!(parse_manifest(r#"{"message":"Not Found"}"#, "stable", "FEI352/fast-note-sync-rust").is_err());
        assert!(parse_manifest("not json at all", "stable", "FEI352/fast-note-sync-rust").is_err());
    }

    /// 自定义清单对象：version / link / changelog / changelogContent / history / plugin。
    #[test]
    fn parse_custom_manifest_object() {
        let body = r#"{
            "version": "2.4.0",
            "link": "https://example.com/releases/tag/2.4.0",
            "changelog": "https://example.com/changelog/2.4.0.txt",
            "changelogContent": "本次更新：修了 N 个 bug",
            "history": [
                {"version": "2.3.0", "changelogContent": "上一版"},
                {"version": "2.2.0"}
            ],
            "plugin": {"version": "1.9.0", "changelogContent": "插件更新"}
        }"#;
        let got = parse_manifest(body, "stable", "FEI352/fast-note-sync-rust").expect("parse");
        assert_eq!(
            got.service.releases,
            vec![rel("v2.4.0", "本次更新：修了 N 个 bug"), rel("v2.3.0", "上一版"), rel("v2.2.0", "")]
        );
        assert_eq!(got.service.link, "https://example.com/releases/tag/2.4.0");
        assert_eq!(
            got.service.changelog,
            "https://example.com/changelog/2.4.0.txt"
        );
        assert_eq!(got.plugin.releases, vec![rel("v1.9.0", "插件更新")]);
        // 清单没给插件链接 → 按 repo 拼（与 Go 的 buildLinks 同形）。
        assert_eq!(
            got.plugin.link,
            "https://github.com/FEI352/fast-note-sync-rust/releases/tag/1.9.0"
        );
    }

    /// 上游 `app.go:178-191`：历史版本跳过最新一条，只留严格大于当前版本的项，并去 v 前缀。
    #[test]
    fn assemble_builds_history_and_links() {
        let mut service = channel(vec![
            rel("v2.4.0", "latest body"),
            rel("v2.3.0", "b230"),
            rel("v2.2.0", "b220"),
            rel("v2.1.0", "b210"),
        ]);
        service.link = "https://example.com/tag/2.4.0".to_string();
        service.changelog = "https://example.com/changelog/2.4.0.txt".to_string();

        let f = assemble(&service, &ReleaseChannelData::default(), "", "2.2.0");
        assert!(f.version_is_new);
        assert_eq!(f.version_new_name, "2.4.0");
        assert_eq!(f.version_new_link, "https://example.com/tag/2.4.0");
        assert_eq!(f.version_new_changelog, "https://example.com/changelog/2.4.0.txt");
        assert_eq!(f.version_new_changelog_content, "latest body");
        assert_eq!(
            f.version_history,
            vec![rel("2.3.0", "b230")],
            "只保留 > 2.2.0 且跳过下标 0"
        );
        assert_eq!(f.plugin_version_new_name, "");
        assert!(f.plugin_version_history.is_empty());
    }

    /// 当前版本已是最新 → `versionIsNew=false` 且历史为空（上游同一分支）。
    #[test]
    fn assemble_no_new_version_yields_empty_history() {
        let service = channel(vec![rel("v2.4.0", "x"), rel("v2.3.0", "y")]);
        let f = assemble(&service, &ReleaseChannelData::default(), "", "2.4.0");
        assert!(!f.version_is_new);
        assert_eq!(f.version_new_name, "2.4.0");
        assert!(f.version_history.is_empty());
    }

    /// 插件版本仅在客户端上报时才裁剪（上游 `app.go:199-220`）；REST 传 `""`。
    ///
    /// 注意裁剪用的是**严格大于**：客户端报 1.8.0 时列表里不包含 1.8.0 自己（与上游一致）。
    #[test]
    fn assemble_plugin_history_requires_client_version() {
        let plugin = channel(vec![rel("v1.9.0", "p190"), rel("v1.8.0", "p180")]);
        let f = assemble(&ReleaseChannelData::default(), &plugin, "", "");
        assert_eq!(f.plugin_version_new_name, "1.9.0");
        assert!(f.plugin_version_history.is_empty(), "REST 不传插件版本 → 不裁剪");

        // 客户端已是最新：严格不大于自己 → 历史为空。
        let same = assemble(&ReleaseChannelData::default(), &plugin, "1.9.0", "");
        assert!(same.plugin_version_history.is_empty());

        // 客户端落后一版：只留严格大于 1.7.0 的项。
        let f2 = assemble(&ReleaseChannelData::default(), &plugin, "1.7.0", "");
        assert_eq!(
            f2.plugin_version_history,
            vec![rel("1.8.0", "p180")],
            "跳过下标 0（最新版自己）且只留 > 1.7.0"
        );
    }

    /// `buildLinks`（`task_check_version.go:236-261`）的 URL 形状；repo 为空则不拼。
    #[test]
    fn build_links_matches_go() {
        let latest = rel("v2.4.0", "body");
        assert_eq!(
            build_links(Some(&latest), "FEI352/fast-note-sync-rust"),
            (
                "https://github.com/FEI352/fast-note-sync-rust/releases/tag/2.4.0".to_string(),
                "https://github.com/FEI352/fast-note-sync-rust/releases/download/2.4.0/changelog.txt".to_string(),
            )
        );
        assert_eq!(
            build_links(Some(&latest), ""),
            (String::new(), String::new())
        );
        assert_eq!(
            build_links(None, "FEI352/fast-note-sync-rust"),
            (String::new(), String::new())
        );
    }

    /// 两级配置回退：FNS_UPDATE_URL 优先，其次 GitHub API + repo，都没有则不请求。
    #[test]
    fn manifest_url_precedence() {
        let mut fc = FetchConfig {
            current_version: "2.0.0".into(),
            release_channel: "stable".into(),
            update_url: "https://example.com/manifest.json".into(),
            update_repo: "FEI352/fast-note-sync-rust".into(),
        };
        assert_eq!(
            fc.manifest_url().as_deref(),
            Some("https://example.com/manifest.json")
        );

        fc.update_url = "   ".into();
        assert_eq!(
            fc.manifest_url().as_deref(),
            Some("https://api.github.com/repos/FEI352/fast-note-sync-rust/releases")
        );

        fc.update_repo = "/".into();
        assert_eq!(fc.manifest_url(), None, "两者都空 → 不发请求");
    }

    /// 默认配置就是我们的 fork，不是上游。
    #[test]
    fn default_repo_is_our_fork() {
        assert_eq!(DEFAULT_UPDATE_REPO, "FEI352/fast-note-sync-rust");
    }

    /// `semver.Compare` 的边界（对照 `golang.org/x/mod/semver` 的语义）。
    #[test]
    fn semver_matches_go_semantics() {
        assert_eq!(compare("v2.1.0", "v2.1.0"), 0);
        assert_eq!(compare("v2.10.0", "v2.9.9"), 1);
        assert_eq!(compare("v2.1.0", "v2.10.0"), -1);
        assert_eq!(compare("v2.1.0", "v2.1.0-beta.1"), 1);
        assert_eq!(compare("v2.1.0-beta.2", "v2.1.0-beta.10"), -1);
        assert_eq!(compare("v2.1.0-alpha", "v2.1.0-beta"), -1);
        assert_eq!(compare("v2.1.0-1", "v2.1.0-alpha"), -1);
        assert_eq!(compare("v2.1.0+abc", "v2.1.0"), 0);
        assert_eq!(compare("v2", "v2.0.0"), 0);
        assert_eq!(compare("0.1.0-rust", "v1.0.0"), -1, "缺 v 前缀即非法");
        assert_eq!(compare("v1.0", "v1.0.0"), 0);
        assert_eq!(compare("v01.0.0", "v1.0.0"), -1, "前导零非法");
        assert_eq!(compare("", ""), 0);
    }

    /// `to_json` 的 11 个键名与 `dto.VersionDTO` 逐字一致（`app_dto.go:13-23`）。
    #[test]
    fn to_json_uses_go_key_names() {
        let v = VersionFields::zero().to_json();
        let mut keys: Vec<&str> = v.as_object().expect("obj").keys().map(|k| k.as_str()).collect();
        keys.sort_unstable();
        let mut expect = vec![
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
        expect.sort_unstable();
        assert_eq!(keys, expect);
        assert_eq!(v["versionHistory"], json!([]));
        assert_eq!(v["pluginVersionHistory"], json!([]));
        assert_eq!(v["versionIsNew"], json!(false));
    }

    fn counting_fetcher(counter: Arc<AtomicUsize>, fields: VersionFields) -> FetchFn {
        Arc::new(move || {
            let counter = counter.clone();
            let fields = fields.clone();
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Some(fields)
            }) as FetchFuture
        })
    }

    /// 缓存命中不重复请求：`refresh_now` 一次之后，`snapshot` 任意次都不再拉。
    #[tokio::test]
    async fn cache_hit_does_not_refetch() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut fields = VersionFields::zero();
        fields.version_is_new = true;
        fields.version_new_name = "9.9.9".to_string();
        let svc = VersionService::new(counting_fetcher(counter.clone(), fields), DEFAULT_TTL);

        assert!(svc.refresh_now().await.is_some());
        for _ in 0..50 {
            assert_eq!(svc.snapshot().version_new_name, "9.9.9");
        }
        assert_eq!(counter.load(Ordering::SeqCst), 1, "50 次读取只应打 1 次远端");
    }

    /// TTL 过期后的读取不阻塞：立刻返回旧值，并合并成一次后台重拉（single-flight）。
    #[tokio::test]
    async fn stale_snapshot_returns_old_value_and_refreshes_once() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut fields = VersionFields::zero();
        fields.version_new_name = "1.0.0".to_string();
        let svc = VersionService::new(
            counting_fetcher(counter.clone(), fields),
            Duration::from_millis(0),
        );
        let _ = svc.refresh_now().await;
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        assert_eq!(svc.snapshot().version_new_name, "1.0.0");
        assert_eq!(svc.snapshot().version_new_name, "1.0.0");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            counter.load(Ordering::SeqCst),
            2,
            "single-flight：并发的多次过期读取只应合并成 1 次重拉"
        );
    }

    /// 失败 → 快照清零（本项目要求的字面语义），且不 panic。
    #[tokio::test]
    async fn failure_zeroes_snapshot() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = calls.clone();
        let mut good = VersionFields::zero();
        good.version_new_name = "2.0.0".to_string();
        let svc = VersionService::new(
            Arc::new(move || {
                let calls = calls2.clone();
                let good = good.clone();
                Box::pin(async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Some(good)
                    } else {
                        None
                    }
                }) as FetchFuture
            }),
            DEFAULT_TTL,
        );
        assert!(svc.refresh_now().await.is_some());
        assert!(svc.refresh_now().await.is_none());
        assert_eq!(svc.snapshot(), VersionFields::zero(), "失败后必须清零");
    }

    /// 冷启动失败 → 零值快照。
    #[tokio::test]
    async fn cold_failure_yields_zero_snapshot() {
        let svc = VersionService::new(
            Arc::new(|| Box::pin(async { None::<VersionFields> }) as FetchFuture),
            DEFAULT_TTL,
        );
        assert!(svc.refresh_now().await.is_none());
        assert_eq!(svc.snapshot(), VersionFields::zero());
    }

    /// `disabled()` 恒零值，且不触发任何拉取。
    #[tokio::test]
    async fn disabled_service_never_fetches() {
        let counter = Arc::new(AtomicUsize::new(0));
        let mut fields = VersionFields::zero();
        fields.version_new_name = "1.0.0".to_string();
        let svc = Arc::new(VersionService {
            enabled: false,
            ttl: DEFAULT_TTL,
            fetch: counting_fetcher(counter.clone(), fields),
            cache: RwLock::new(None),
            refreshing: AtomicBool::new(false),
        });
        assert_eq!(svc.snapshot(), VersionFields::zero());
        assert!(svc.refresh_now().await.is_none());
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert!(!svc.is_enabled());
    }
}
