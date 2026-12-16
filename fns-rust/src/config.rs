//! 配置与路径推导。
//!
//! 对齐 Go 侧：签名密钥 = `auth_token_key + "_" + machineID`，
//! 磁盘布局 = `<data>/vault/u_<uid>/note/n_<id>/content.txt`。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::version_check;

/// 存储后端开关（对齐 Go `internal/config/storage.go` 的 `StorageConfig`）。
///
/// 默认值与 Go 的 `default:` 标签一致：
/// - `local-fs.is-enable` 默认 **false**（`config/storage.go:20`）；
/// - `aliyun-oss / aws-s3 / cloudflare-r2 / minio / webdav` 的 `is-enable` 默认 **true**
///   （`config/storage.go:26` 的 `*bool default:"true"`）。
///
/// 生产 `config/config.yaml:114-128` 实测即：localfs false、其余五个 true。
#[derive(Clone, Debug)]
pub struct StorageConfig {
    pub local_fs_enabled: bool,
    /// Go `storage.local-fs.save-path` 默认 `storage/uploads`。
    pub local_fs_save_path: String,
    pub oss_enabled: bool,
    pub s3_enabled: bool,
    pub r2_enabled: bool,
    pub minio_enabled: bool,
    pub webdav_enabled: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            local_fs_enabled: false,
            local_fs_save_path: "storage/uploads".to_string(),
            oss_enabled: true,
            s3_enabled: true,
            r2_enabled: true,
            minio_enabled: true,
            webdav_enabled: true,
        }
    }
}

impl StorageConfig {
    /// Go `storageService.GetEnabledTypes`（`service/storage_service.go:239-258`）的顺序：
    /// `localfs, oss, s3, r2, minio, webdav`（常量见 `pkg/storage/storage.go:20-25`）。
    pub fn enabled_types(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(6);
        if self.local_fs_enabled {
            out.push("localfs");
        }
        if self.oss_enabled {
            out.push("oss");
        }
        if self.s3_enabled {
            out.push("s3");
        }
        if self.r2_enabled {
            out.push("r2");
        }
        if self.minio_enabled {
            out.push("minio");
        }
        if self.webdav_enabled {
            out.push("webdav");
        }
        out
    }

    /// Go `storageService.isStorageTypeEnabled`（`service/storage_service.go:260-275`）：
    /// 未知类型一律 false。
    pub fn is_enabled(&self, ty: &str) -> bool {
        match ty {
            "localfs" => self.local_fs_enabled,
            "oss" => self.oss_enabled,
            "s3" => self.s3_enabled,
            "r2" => self.r2_enabled,
            "minio" => self.minio_enabled,
            "webdav" => self.webdav_enabled,
            _ => false,
        }
    }
}

/// 附件模拟静态访问配置（Go `internal/config/attachment_static.go`）。
///
/// ```yaml
/// attachment-static:
///   is-enable: false          # 默认 false
///   allowed-vaults:           # uid(字符串) → 允许的库名白名单
///     "1": ["obsidian"]
///   allowed-types: [".png", ".jpg"]  # 后缀白名单，比较时两侧都转小写
/// ```
///
/// 三条都是**服务端配置**，没有客户端可控的部分：`allowed_vaults` 的键是
/// URL 里的 uid **原始字符串**（Go `router_static.go:97` 用 `uidStr` 查表，
/// 不是解析后的整数），这里照抄。
///
/// Rust 侧不解析 yaml（全仓库走 `FNS_*` 环境变量），对应关系：
/// - `is-enable` → `FNS_ATTACHMENT_STATIC_IS_ENABLE`
/// - `allowed-vaults` → `FNS_ATTACHMENT_STATIC_ALLOWED_VAULTS`，两种写法：
///   JSON `{"1":["obsidian"]}` 或简写 `1=obsidian,work;2=abc`
/// - `allowed-types` → `FNS_ATTACHMENT_STATIC_ALLOWED_TYPES`（`png,jpg` 或 `.png,.jpg`）
#[derive(Clone, Debug, Default)]
pub struct AttachmentStaticConfig {
    pub is_enable: bool,
    /// 键是 uid 的**原始字符串**（与 Go `map[string][]string` 一致）。
    pub allowed_vaults: HashMap<String, Vec<String>>,
    /// 统一存成「小写 + 前导点」形式（`.png`），便于与 [`crate::attachment_static`]
    /// 里推导出的后缀直接比较。
    pub allowed_types: Vec<String>,
}

/// `allowed-vaults` 的两种写法都接受（JSON 优先，失败回落到 `uid=v1,v2;...`）。
fn parse_allowed_vaults(raw: &str) -> HashMap<String, Vec<String>> {
    let raw = raw.trim();
    let mut out = HashMap::new();
    if raw.is_empty() {
        return out;
    }
    if raw.starts_with('{') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) {
            for (uid, v) in map {
                let list: Vec<String> = match v {
                    serde_json::Value::Array(a) => a
                        .into_iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect(),
                    serde_json::Value::String(s) => s
                        .split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect(),
                    _ => Vec::new(),
                };
                out.insert(uid, list);
            }
            return out;
        }
    }
    for entry in raw.split(';') {
        let Some((uid, vaults)) = entry.split_once('=') else {
            continue;
        };
        let uid = uid.trim().to_string();
        let list: Vec<String> = vaults
            .split(',')
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .collect();
        if !uid.is_empty() && !list.is_empty() {
            out.insert(uid, list);
        }
    }
    out
}

/// `allowed-types` → 小写、带前导点；空项丢弃。
fn parse_allowed_types(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .map(|t| if t.starts_with('.') { t } else { format!(".{t}") })
        .collect()
}

/// `FNS_ANTI_WIPE_PREFIXES`：逗号分隔的受保护目录前缀，规范化后去重。
///
/// 规范化：统一 `/`、丢弃空段与 `.` 段、去掉首尾 `/`。空项被忽略。
pub fn parse_anti_wipe_prefixes(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw.split(',') {
        let unified = entry.trim().replace('\\', "/");
        let norm = unified
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect::<Vec<_>>()
            .join("/");
        if !norm.is_empty() && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// WebGUI 静态资源与页面相关配置。
///
/// 逐项对齐 Go：
/// - `server.ext-api-url`（`internal/config/server.go:30`）：注入页面 `localStorage.API_URL`；
/// - `webgui.font-set`（`internal/config/webgui.go:7`，默认空）：`/api/webgui/config` 的 `fontSet`；
/// - `app.fts-bleve-enabled`（`internal/config/app.go:82`，`*bool` 默认 **true**）：
///   `handler_admin_control.go:64-68` 在指针为 nil 时取 true；
/// - `server.webgui-port` / `server.share-port`（`internal/config/server.go:23/26`）：
///   非空时主端口**不**注册对应页面路由（`router.go:103-109`）；
/// - `oauth.enabled` / `oauth.stytch.enabled`（`internal/config/oauth.go`）：
///   `/oauth/authorize` 的开关（`router_static.go:187-190`）；
/// - `app.pull-source`（`internal/config/app.go:73`，默认 `auto`）：
///   `/api/version/probe` 的 `selectedMode`（`handler_version.go:86`）。
#[derive(Clone, Debug)]
pub struct WebUiConfig {
    pub ext_api_url: String,
    /// `server.cors-allowed-origins`（Go `internal/config/server.go`）。
    /// 为空时按 Go 语义回退到 `ext_api_url` 的 scheme://host（见 CORS 中间件）。
    pub cors_allowed_origins: Vec<String>,
    pub font_set: String,
    pub fts_bleve_enabled: bool,
    pub webgui_port: String,
    pub share_port: String,
    pub oauth_enabled: bool,
    pub stytch_enabled: bool,
    pub pull_source: String,
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            ext_api_url: String::new(),
            cors_allowed_origins: Vec::new(),
            font_set: String::new(),
            fts_bleve_enabled: true,
            webgui_port: String::new(),
            share_port: String::new(),
            oauth_enabled: false,
            stytch_enabled: false,
            pull_source: "auto".to_string(),
        }
    }
}

/// 历史版本保留数默认值（Go `config/app.go:30` `HistoryKeepVersions *int
/// yaml:"history-keep-versions" default:"100"`）。
pub const DEFAULT_HISTORY_MAX_VERSIONS: i64 = 100;

#[derive(Clone, Debug)]
pub struct Config {
    pub auth_token_key: String,
    pub machine_id: String,
    pub data_dir: PathBuf,
    /// 只读模式：影子实例专用。以 `mode=ro` 打开库且**不执行任何 schema DDL**，
    /// 保证影子/切流演练不会对生产库产生写入（包括 `CREATE TABLE IF NOT EXISTS`
    /// 的取写锁与 `journal_mode` 变更）。写路径在此模式下必须拒绝。
    pub readonly: bool,
    pub port: u16,
    pub version: String,
    /// 历史快照延迟写基准（Go `App.HistorySaveDelay` 默认 10s，另有 1-10s 随机抖动）。
    pub history_delay_ms: u64,
    /// WS 鉴权失败后关闭连接前的等待（Go 固定 `time.Sleep(2 * time.Second)`）。
    pub ws_auth_fail_delay_ms: u64,
    /// REST `POST /api/note` 的 baseHash 冲突校验开关。
    /// Go 的 REST 处理器**不做** baseHash 校验（441 码在 Go 里只有定义、无调用点），
    /// 冲突检测只存在于 WS `NoteModify`，且用的是 530。默认关闭以保证影子对拍逐字节一致。
    pub rest_basehash_conflict: bool,
    /// 历史快照随机抖动的上界（Go `(rand.Intn(100)+10)*100ms`，即 1.0–10.9 秒）。
    /// 本实现取 `[0, jitter_max]` 均匀分布，默认 10900；与 Go 的差别是下限少 1 秒，
    /// 仅影响历史记录落库时刻，不影响最终内容。测试置 0 以消除不确定性。
    pub history_jitter_max_ms: u64,
    /// 每篇笔记保留的历史版本数上限（Go `app.history-keep-versions`，`default:"100"`，
    /// `service/note_history_service.go:483` `cleanupExcessVersions`）。
    /// 默认 **100**（[`DEFAULT_HISTORY_MAX_VERSIONS`]）；显式 `0` 表示**不限**（Go 同语义：
    /// `*HistoryKeepVersions == 0` 直接跳过清理）；负数在 Go 里两个分支都不命中、
    /// `keepVersions` 保持默认 100，本实现同样回退默认 100。写入新历史版本后按
    /// `version DESC` 取前 N 个保留，其余行与 `storage/vault/u_<uid>/history/h_<id>/`
    /// 目录一并删除。
    pub history_max_versions: i64,
    /// `POST /api/note` 防清空保护（Gate #2）的受保护目录前缀，来自
    /// `FNS_ANTI_WIPE_PREFIXES`（逗号分隔，已规范化，末尾 `/` 可省略）。
    /// 为空时跳过前缀短内容覆盖保护；Gate #1（缺 `content` 字段 → HTTP 400）始终启用。
    pub anti_wipe_prefixes: Vec<String>,
    /// 登录令牌有效期（Go `security.webgui-login-token-expiry` 默认 7d）。
    pub login_token_expiry_secs: i64,
    /// JWT 自身 `exp`（Go `security.token-expiry` 默认 365d）。
    pub jwt_expiry_secs: i64,
    /// 登录令牌是否绑定客户端 IP（Go `security.webgui-login-token-bind-ip` 默认 true）。
    pub login_token_bind_ip: bool,
    /// WS 心跳间隔秒数（Go `WSPingInterval=25`）。
    pub ws_ping_interval_secs: u64,
    /// WS 等待 Pong 的容忍秒数（Go `WSPingWait=60`）。
    pub ws_ping_wait_secs: u64,
    /// 只读下行每页条数（Go `app.sync-down-chunk-num` 默认 200）。
    pub sync_down_chunk_num: usize,
    /// 串行上传同步分包数（Go `app.sync-up-chunk-num` 默认 100）。
    pub sync_up_chunk_num: usize,
    /// 注册开关（Go `internal/config/user.go:8`，零值 false）。
    pub register_is_enable: bool,
    /// 管理员 UID（Go `internal/config/user.go:11`，默认 0）。
    pub admin_uid: i64,
    /// 附件分片大小（Go `app.file-chunk-size` 默认 512KB，`ws_file.go:1447`）。
    pub file_chunk_size: i64,
    /// 上传会话超时秒数（Go `app.upload-session-timeout` 默认 20m，`ws_file.go:1355`）。
    pub upload_session_timeout_secs: u64,
    pub share_token_key: String,
    pub share_token_expiry_secs: i64,
    /// `GET /api/version` 远端版本检查总开关（`FNS_UPDATE_CHECK`，默认 `true`）。
    ///
    /// 关掉后所有版本检查字段恒为零值，且**不发任何网络请求**（也不启动后台任务）。
    pub update_check_enabled: bool,
    /// 版本检查目标仓库（`FNS_UPDATE_REPO`，默认 `FEI352/fast-note-sync-rust`）。
    pub update_repo: String,
    /// 完整版本清单地址（`FNS_UPDATE_URL`），**优先级高于 `update_repo`**。
    pub update_url: String,
    /// `/api/version/probe` 的探测地址列表（`FNS_UPDATE_PROBE_URLS`，逗号分隔，0–2 个）。
    pub update_probe_urls: Vec<String>,
    /// 更新通道：`stable` 跳过 prerelease，`beta` 全收（对齐 Go `app.pull-release-channel`，默认 `stable`）。
    /// 管理员面板字段 `pullReleaseChannel` 与这里共用真值；`Option` 仅用于区分面板是否写过。
    pub pull_release_channel: String,
    pub pull_release_channel_preset: Option<String>,
    // ---- 管理员面板可写字段（AdminConfig 往返；见 routes/admin.rs merge_admin_config） ----
    // Go 对应 storage 字段均为 *string/*int/*bool + omitempty；这里用「值 + Option
    // 包裹」保持 nil-vs-preset 区分：None=从未写入（GET 不输出该键），Some=已落盘。
    /// `softDeleteRetentionTime`（Go `app.soft-delete-retention-time`）。
    pub soft_delete_retention_time: Option<String>,
    /// `defaultApiFolder`（Go `app.default-api-folder`）。仅存取往返，无消费方（Go 同）。
    pub default_api_folder: Option<String>,
    /// `customResponseHeaders`（Go `server.custom-response-headers`）。仅往返，无消费方。
    pub custom_response_headers: Option<std::collections::BTreeMap<String, String>>,
    /// `defaultPageSize`（Go `app.default-page-size`）。当前 Rust 分页用写死常量，
    /// 本字段只往返（与 Go `SyncLogRetentionTime` 等一批字段的处置一致）。
    pub default_page_size: Option<i64>,
    /// `maxPageSize`（Go `app.max-page-size`）。仅往返。
    pub max_page_size: Option<i64>,
    /// `defaultContextTimeout`（Go `app.default-context-timeout`）。仅往返。
    pub default_context_timeout: Option<i64>,
    /// `isReturnSussess`（Go `app.is-return-sussess`，拼写照 Go）。仅往返。
    pub is_return_sussess: Option<bool>,
    /// `syncLogRetentionTime`（Go `app.sync-log-retention-time`）。仅往返。
    pub sync_log_retention_time: Option<String>,
    /// `downloadSessionTimeout`（Go `app.download-session-timeout`）。仅往返。
    pub download_session_timeout: Option<String>,
    /// `workerPoolMaxWorkers`（Go `app.worker-pool-max-workers`）。仅往返。
    pub worker_pool_max_workers: Option<i64>,
    /// `workerPoolQueueSize`（Go `app.worker-pool-queue-size`）。仅往返。
    pub worker_pool_queue_size: Option<i64>,
    /// `writeQueueCapacity`（Go `app.write-queue-capacity`）。仅往返。
    pub write_queue_capacity: Option<i64>,
    /// `writeQueueTimeout`（Go `app.write-queue-timeout`）。仅往返。
    pub write_queue_timeout: Option<String>,
    /// `writeQueueIdleTime`（Go `app.write-queue-idle-time`）。仅往返。
    pub write_queue_idle_time: Option<String>,
    /// `wsReadMaxPayloadSize`（Go `app.websocket-read-max-payload-size`）。仅往返。
    pub ws_read_max_payload_size: Option<String>,
    /// `wsWriteMaxPayloadSize`（Go `app.websocket-write-max-payload-size`）。仅往返。
    pub ws_write_max_payload_size: Option<String>,
    /// `wsParallelEnabled`（Go `app.websocket-parallel-enabled`）。Brown 模式不支持并行，
    /// 本字段只往返（与 Go 未开启并行时的语义等价）。
    pub ws_parallel_enabled: Option<bool>,
    /// `wsParallelGolimit`（Go `app.websocket-parallel-golimit`）。仅往返。
    pub ws_parallel_golimit: Option<i64>,
    /// `wsCheckUtf8Enabled`（Go `app.websocket-check-utf8-enabled`）。仅往返。
    pub ws_check_utf8_enabled: Option<bool>,
    /// `wsCompressionEnabled`（Go `app.websocket-compression-enabled`）。仅往返。
    pub ws_compression_enabled: Option<bool>,
    /// `wsCompressionLevel`（Go `app.websocket-compression-level`）。仅往返。
    pub ws_compression_level: Option<i64>,
    /// `wsCompressionThreshold`（Go `app.websocket-compression-threshold`）。仅往返。
    pub ws_compression_threshold: Option<i64>,
    /// `ftsBleveStoreRaw`（Go `app.fts-bleve-store-raw`）。仅往返。
    pub fts_bleve_store_raw: Option<bool>,
    /// `pipelineWindowUp`（Go `app.pipeline-window-up`，*int）。pv2 协商时经钳制读取。
    pub pipeline_window_up: Option<i64>,
    /// `pipelineWindowDown`（Go `app.pipeline-window-down`，*int）。pv2 协商时经钳制读取。
    pub pipeline_window_down: Option<i64>,
    /// `gitName`（Go `git.name`）。仅往返。
    pub git_name: Option<String>,
    /// `gitEmail`（Go `git.email`）。仅往返。
    pub git_email: Option<String>,
    /// `tempPath`（Go `app.temp-path`）。空 = 默认 `<data_dir>/temp`；
    /// 非空且不同于默认时 temp_dir() 遵照它（与 Go ws_file.go 读同名配置一致）。
    pub app_temp_path: String,
    /// 存储后端开关（`/api/storage*` 的 `enabled_types` 与类型校验用）。
    pub storage: StorageConfig,
    /// WebGUI 页面/静态资源相关配置（见 [`WebUiConfig`]）。
    pub webui: WebUiConfig,
    /// 附件模拟静态访问（`GET /attachments/:uid/:vault/*filepath`，见
    /// [`AttachmentStaticConfig`]）。默认全关，与 Go 的 `default:"false"` 一致。
    pub attachment_static: AttachmentStaticConfig,
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn env_i64(key: &str, default: i64) -> i64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(v.trim(), "1" | "true" | "TRUE" | "True" | "yes"),
        Err(_) => default,
    }
}

impl Config {
    pub fn from_env() -> Self {
        let data_dir = std::env::var("FNS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));
        Self {
            auth_token_key: std::env::var("FNS_AUTH_TOKEN_KEY")
                .unwrap_or_else(|_| "fast-note-sync-Auth-Token".to_string()),
            machine_id: std::env::var("FNS_MACHINE_ID")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(read_machine_id),
            readonly: env_bool("FNS_READONLY", false),
            data_dir,
            port: std::env::var("FNS_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(18092),
            version: std::env::var("FNS_VERSION").unwrap_or_else(|_| "0.1.0-rust".to_string()),
            history_delay_ms: env_u64("FNS_HISTORY_SAVE_DELAY_MS", 10_000),
            ws_auth_fail_delay_ms: env_u64("FNS_WS_AUTH_FAIL_DELAY_MS", 2_000),
            rest_basehash_conflict: std::env::var("FNS_REST_BASEHASH_CONFLICT")
                .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "True"))
                .unwrap_or(false),
            history_jitter_max_ms: env_u64("FNS_HISTORY_JITTER_MAX_MS", 10_900),
            login_token_expiry_secs: env_i64("FNS_WEBGUI_LOGIN_TOKEN_EXPIRY_SECS", 7 * 24 * 3600),
            jwt_expiry_secs: env_i64("FNS_TOKEN_EXPIRY_SECS", 365 * 24 * 3600),
            login_token_bind_ip: env_bool("FNS_WEBGUI_LOGIN_TOKEN_BIND_IP", true),
            ws_ping_interval_secs: env_u64("FNS_WS_PING_INTERVAL_SECS", 25),
            ws_ping_wait_secs: env_u64("FNS_WS_PING_WAIT_SECS", 60),
            sync_down_chunk_num: env_u64("FNS_SYNC_DOWN_CHUNK_NUM", 200) as usize,
            sync_up_chunk_num: env_u64("FNS_SYNC_UP_CHUNK_NUM", 100) as usize,
            register_is_enable: env_bool("FNS_REGISTER_IS_ENABLE", false),
            admin_uid: env_i64("FNS_ADMIN_UID", 0),
            file_chunk_size: env_i64("FNS_FILE_CHUNK_SIZE", 1024 * 512),
            // Go 的 `upload-session-timeout` 配置默认值为 "1d"（internal/config/app.go:36
        // `default:"1d"`），生产 config.yaml 实测也是 `1d`。20 分钟只是 Go 在
        // **配置解析失败**时的兜底值（ws_file.go:1275-1282），不是默认值。
        upload_session_timeout_secs: env_u64("FNS_UPLOAD_SESSION_TIMEOUT_SECS", 86400),
            share_token_key: std::env::var("FNS_SHARE_TOKEN_KEY").unwrap_or_else(|_| "fns".to_string()),
            share_token_expiry_secs: env_i64("FNS_SHARE_TOKEN_EXPIRY_SECS", 30 * 24 * 3600),
            soft_delete_retention_time: None,
            default_api_folder: None,
            custom_response_headers: None,
            default_page_size: None,
            max_page_size: None,
            default_context_timeout: None,
            is_return_sussess: None,
            sync_log_retention_time: None,
            download_session_timeout: None,
            worker_pool_max_workers: None,
            worker_pool_queue_size: None,
            write_queue_capacity: None,
            write_queue_timeout: None,
            write_queue_idle_time: None,
            ws_read_max_payload_size: None,
            ws_write_max_payload_size: None,
            ws_parallel_enabled: None,
            ws_parallel_golimit: None,
            ws_check_utf8_enabled: None,
            ws_compression_enabled: None,
            ws_compression_level: None,
            ws_compression_threshold: None,
            fts_bleve_store_raw: None,
            pipeline_window_up: None,
            pipeline_window_down: None,
            git_name: None,
            git_email: None,
            history_max_versions: env_i64("FNS_HISTORY_MAX_VERSIONS", DEFAULT_HISTORY_MAX_VERSIONS),
            anti_wipe_prefixes: parse_anti_wipe_prefixes(
                &std::env::var("FNS_ANTI_WIPE_PREFIXES").unwrap_or_default(),
            ),
            app_temp_path: String::new(),
            pull_release_channel_preset: None,
            update_check_enabled: env_bool("FNS_UPDATE_CHECK", true),
            update_repo: std::env::var("FNS_UPDATE_REPO")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| version_check::DEFAULT_UPDATE_REPO.to_string()),
            update_url: std::env::var("FNS_UPDATE_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            update_probe_urls: std::env::var("FNS_UPDATE_PROBE_URLS")
                .map(|s| {
                    s.split(',')
                        .map(|u| u.trim().to_string())
                        .filter(|u| !u.is_empty())
                        .take(2)
                        .collect()
                })
                .unwrap_or_default(),
            pull_release_channel: std::env::var("FNS_PULL_RELEASE_CHANNEL")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "stable".to_string()),
            storage: StorageConfig {
                local_fs_enabled: env_bool("FNS_STORAGE_LOCAL_FS_ENABLED", false),
                local_fs_save_path: std::env::var("FNS_STORAGE_LOCAL_FS_SAVE_PATH")
                    .unwrap_or_else(|_| "storage/uploads".to_string()),
                oss_enabled: env_bool("FNS_STORAGE_OSS_ENABLED", true),
                s3_enabled: env_bool("FNS_STORAGE_S3_ENABLED", true),
                r2_enabled: env_bool("FNS_STORAGE_R2_ENABLED", true),
                minio_enabled: env_bool("FNS_STORAGE_MINIO_ENABLED", true),
                webdav_enabled: env_bool("FNS_STORAGE_WEBDAV_ENABLED", true),
            },
            webui: WebUiConfig {
                ext_api_url: std::env::var("FNS_EXT_API_URL").unwrap_or_default(),
                cors_allowed_origins: std::env::var("FNS_CORS_ALLOWED_ORIGINS")
                    .unwrap_or_default()
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                font_set: std::env::var("FNS_WEBGUI_FONT_SET").unwrap_or_default(),
                fts_bleve_enabled: env_bool("FNS_FTS_BLEVE_ENABLED", true),
                webgui_port: std::env::var("FNS_WEBGUI_PORT").unwrap_or_default(),
                share_port: std::env::var("FNS_SHARE_PORT").unwrap_or_default(),
                oauth_enabled: env_bool("FNS_OAUTH_ENABLED", false),
                stytch_enabled: env_bool("FNS_OAUTH_STYTCH_ENABLED", false),
                pull_source: std::env::var("FNS_PULL_SOURCE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "auto".to_string()),
            },
            attachment_static: AttachmentStaticConfig {
                is_enable: env_bool("FNS_ATTACHMENT_STATIC_IS_ENABLE", false),
                allowed_vaults: parse_allowed_vaults(
                    &std::env::var("FNS_ATTACHMENT_STATIC_ALLOWED_VAULTS").unwrap_or_default(),
                ),
                allowed_types: parse_allowed_types(
                    &std::env::var("FNS_ATTACHMENT_STATIC_ALLOWED_TYPES").unwrap_or_default(),
                ),
            },
        }
    }

    /// 集成测试夹具：关闭历史延迟抖动、把延迟拉到 10 分钟（避免后台任务与断言竞争；
    /// 需要验证定时器的用例用自己的配置覆盖），绑定 IP 与 Go 生产默认一致。
    pub fn test_fixture(data_dir: std::path::PathBuf) -> Self {
        Self {
            auth_token_key: "test-auth-token-key".to_string(),
            machine_id: "test-machine".to_string(),
            readonly: false,
            data_dir,
            port: 0,
            version: "0.1.0-test".to_string(),
            history_delay_ms: 600_000,
            ws_auth_fail_delay_ms: 20,
            rest_basehash_conflict: false,
            history_jitter_max_ms: 0,
            login_token_expiry_secs: 7 * 24 * 3600,
            jwt_expiry_secs: 365 * 24 * 3600,
            login_token_bind_ip: true,
            ws_ping_interval_secs: 25,
            ws_ping_wait_secs: 60,
            sync_down_chunk_num: 2,
            sync_up_chunk_num: 2,
            register_is_enable: false,
            admin_uid: 0,
            file_chunk_size: 1024 * 512,
            upload_session_timeout_secs: 86400,
            share_token_key: "fns".to_string(),
            share_token_expiry_secs: 30 * 24 * 3600,
            soft_delete_retention_time: None,
            default_api_folder: None,
            custom_response_headers: None,
            default_page_size: None,
            max_page_size: None,
            default_context_timeout: None,
            is_return_sussess: None,
            sync_log_retention_time: None,
            download_session_timeout: None,
            worker_pool_max_workers: None,
            worker_pool_queue_size: None,
            write_queue_capacity: None,
            write_queue_timeout: None,
            write_queue_idle_time: None,
            ws_read_max_payload_size: None,
            ws_write_max_payload_size: None,
            ws_parallel_enabled: None,
            ws_parallel_golimit: None,
            ws_check_utf8_enabled: None,
            ws_compression_enabled: None,
            ws_compression_level: None,
            ws_compression_threshold: None,
            fts_bleve_store_raw: None,
            pipeline_window_up: None,
            pipeline_window_down: None,
            git_name: None,
            git_email: None,
            history_max_versions: DEFAULT_HISTORY_MAX_VERSIONS,
            anti_wipe_prefixes: Vec::new(),
            app_temp_path: String::new(),
            pull_release_channel_preset: None,
            // 测试夹具**关闭**远端版本检查：否则每个用例都会在后台真打外网。
            // 需要验证版本检查的用例自己注入假 fetcher（见 tests/version_check.rs）。
            update_check_enabled: false,
            update_repo: version_check::DEFAULT_UPDATE_REPO.to_string(),
            update_url: String::new(),
            update_probe_urls: Vec::new(),
            pull_release_channel: "stable".to_string(),
            storage: StorageConfig::default(),
            webui: WebUiConfig::default(),
            // 默认全关（Go `attachment-static.is-enable` 默认 false）：
            // 需要测这条路由的用例自己打开，避免默认把附件裸奔出去。
            attachment_static: AttachmentStaticConfig::default(),
        }
    }

    /// 与 Go `tokenManager` 一致：`secretKey + "_" + GetMachineID()`。
    pub fn jwt_key(&self) -> String {
        format!("{}_{}", self.auth_token_key, self.machine_id)
    }

    pub fn main_db_path(&self) -> PathBuf {
        self.data_dir.join("database").join("db.sqlite3")
    }

    pub fn user_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_{uid}.sqlite3"))
    }

    /// vault 表所在分库（Go `vault_repository.go` 固定库键 `user_vault_`）。
    pub fn vault_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_vault_{uid}.sqlite3"))
    }

    /// note_history 分库（Go `note_history_repository.go` 库键 `user_note_history_`）。
    pub fn history_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_note_history_{uid}.sqlite3"))
    }

    /// storage 配置分库（Go `storage_repository.go:33` 库键 `user_storage_`）。
    pub fn storage_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_storage_{uid}.sqlite3"))
    }

    /// backup 配置/历史分库（Go `backup_repository.go:25-27` 库键 `user_backup_`，
    /// 文件名规则同 `dao.go:361-364`）。
    pub fn backup_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_backup_{uid}.sqlite3"))
    }

    /// 同步日志分库（Go `sync_log_repository.go:31` 库键 `user_sync_log_`）。
    pub fn sync_log_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_sync_log_{uid}.sqlite3"))
    }

    /// note_link 分库（Go `note_link_repository.go:26` 库键 `user_note_link_`，
    /// 文件名由 `dao.go:361-364` 拼成 `<base>_<key>.sqlite3`）。
    pub fn note_link_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_note_link_{uid}.sqlite3"))
    }

    /// 全文检索分库（Rust 自建，P0-12）。
    ///
    /// **必须独立于 Go 的 `storage/vault_fts/`**：那里是 Bleve（scorch + boltdb）
    /// 的索引文件，Rust 读不了也不得覆盖（否则回滚到 Go 后检索就废了）。
    /// 这里放在 `storage/rust_fts/` 下，与 `database/`、`vault_fts/` 互不相干。
    pub fn fts_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("rust_fts")
            .join(format!("db_user_fts_{uid}.sqlite3"))
    }

    /// folder 分库（Go `folder_repository.go:21` 库键固定 `user_folder_`，
    /// 生产实测 `/data/fast-note-sync/storage/database/db_user_folder_1.sqlite3`）。
    /// 该文件在生产上**已由 Go 建好**，Rust 侧只用 `CREATE TABLE IF NOT EXISTS`
    /// 兼容打开，绝不覆盖/删除。
    pub fn folder_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_folder_{uid}.sqlite3"))
    }

    /// share 分库（Go `user_share_repository.go:26` 库键 `user_share_`）。
    pub fn share_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_share_{uid}.sqlite3"))
    }

    /// `storage/vault/u_<uid>/note/n_<note_id>`
    pub fn note_folder(&self, uid: i64, note_id: i64) -> PathBuf {
        self.data_dir
            .join("vault")
            .join(format!("u_{uid}"))
            .join("note")
            .join(format!("n_{note_id}"))
    }

    pub fn note_content_path(&self, uid: i64, note_id: i64) -> PathBuf {
        self.note_folder(uid, note_id).join("content.txt")
    }

    pub fn note_snapshot_path(&self, uid: i64, note_id: i64) -> PathBuf {
        self.note_folder(uid, note_id).join("snapshot.txt")
    }

    // ---- 附件域（P0-4/P0-5）新增 ----

    /// 附件分库（Go `file_repository.go:34` 库键 `user_file_`，文件名规则同
    /// `upgrade_note_history_rename.go:63`）：`db_user_file_<uid>.sqlite3`。
    pub fn file_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_file_{uid}.sqlite3"))
    }

    /// `storage/vault/u_<uid>/file/f_<file_id>`（Go `dao_helper.go:22-25` `GetFileFolderPath`）。
    pub fn file_folder(&self, uid: i64, file_id: i64) -> PathBuf {
        self.data_dir
            .join("vault")
            .join(format!("u_{uid}"))
            .join("file")
            .join(format!("f_{file_id}"))
    }

    /// `storage/vault/u_<uid>/file/f_<file_id>/file.dat`（Go `file_repository.go:264`）。
    pub fn file_dat_path(&self, uid: i64, file_id: i64) -> PathBuf {
        self.file_folder(uid, file_id).join("file.dat")
    }

    /// 分片上传临时目录（Go `app.temp-path` 默认 `storage/temp`，`ws_file.go:1436`）。
    pub fn temp_dir(&self) -> PathBuf {
        if self.app_temp_path.is_empty() {
            self.data_dir.join("temp")
        } else {
            PathBuf::from(&self.app_temp_path)
        }
    }

    /// 管理员热更新配置的落盘位置：`<data_dir>/config/rust-admin.json`。
    /// 与 Go 的 `config/config.yaml` 分开（Go 文件 Rust 不读），只存面板可写字段。
    pub fn admin_config_path(&self) -> PathBuf {
        self.data_dir.join("config").join("rust-admin.json")
    }

    /// 启动时在 `from_env` 之上叠加读取管理员落盘配置（真实密钥、不脱敏副本）。
    ///
    /// 规则：
    /// - 文件不存在 / 读不到 / JSON 坏 → 原样返回（绝不 panic、不阻断启动）。
    /// - `authTokenKey` / `shareTokenKey` 若为脱敏占位 `***`（旧版本落盘的脱敏值）
    ///   → 跳过，保留 env 值；非占位真实值 → 覆盖 env。
    /// - 其余字段按 `admin_config_value` 的键名读回；时长用
    ///   `parse_duration_go`（在 routes/admin.rs），大小用 `parse_size_go`。
    pub fn apply_persisted_admin_config(mut self) -> Self {
        let path = self.admin_config_path();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => return self,
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { return self };
        let Some(m) = v.as_object() else { return self };
        let gs = |k: &str| m.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let gi = |k: &str| m.get(k).and_then(|x| x.as_i64());
        let gb = |k: &str| m.get(k).and_then(|x| x.as_bool());
        if let Some(b) = gb("registerIsEnable") { self.register_is_enable = b; }
        if let Some(n) = gi("adminUid") { self.admin_uid = n; }
        if let Some(n) = gi("fileChunkSize") { if n > 0 { self.file_chunk_size = n; } }
        else if !gs("fileChunkSize").is_empty() {
            // 亦兼容 `"512kb"` 写法（value 出口是字节数字符串，这里兜底）。
            let raw = gs("fileChunkSize").trim().to_ascii_uppercase();
            let (num, mult) = if let Some(st) = raw.strip_suffix("MB") { (st, 1024*1024) }
                else if let Some(st) = raw.strip_suffix("KB") { (st, 1024) }
                else if let Some(st) = raw.strip_suffix('B') { (st, 1) } else { (&raw[..], 1) };
            if let Ok(n) = num.trim().parse::<i64>() { if n > 0 { self.file_chunk_size = n * mult; } }
        }
        if let Some(v) = crate::routes::admin::parse_duration_go(&gs("uploadSessionTimeout")) { if !gs("uploadSessionTimeout").is_empty() { self.upload_session_timeout_secs = v.max(1) as u64; } }
        if let Some(v) = crate::routes::admin::parse_duration_go(&gs("historySaveDelay")) { if !gs("historySaveDelay").is_empty() { self.history_delay_ms = (v * 1000).max(0) as u64; } }
        if let Some(n) = gi("historyKeepVersions") { self.history_max_versions = n; }
        else if let Some(v) = m.get("historyKeepVersions").and_then(|x| x.as_str()).and_then(|x| x.parse::<i64>().ok()) { self.history_max_versions = v; }
        let ak = gs("authTokenKey");
        if !ak.is_empty() && ak != "***" { self.auth_token_key = ak; }
        if let Some(v) = crate::routes::admin::parse_duration_go(&gs("tokenExpiry")) { if !gs("tokenExpiry").is_empty() { self.jwt_expiry_secs = v; } }
        let sk = gs("shareTokenKey");
        if !sk.is_empty() && sk != "***" { self.share_token_key = sk; }
        if let Some(v) = crate::routes::admin::parse_duration_go(&gs("shareTokenExpiry")) { if !gs("shareTokenExpiry").is_empty() { self.share_token_expiry_secs = v; } }
        if let Some(v) = crate::routes::admin::parse_duration_go(&gs("webguiLoginTokenExpiry")) { if !gs("webguiLoginTokenExpiry").is_empty() { self.login_token_expiry_secs = v; } }
        if let Some(b) = gb("webguiLoginTokenBindIp") { self.login_token_bind_ip = b; }
        if let Some(b) = gb("ftsBleveEnabled") { self.webui.fts_bleve_enabled = b; }
        if m.contains_key("fontSet") { self.webui.font_set = gs("fontSet"); }
        if m.contains_key("pullSource") { let v = gs("pullSource"); if !v.is_empty() { self.webui.pull_source = v; } }
        if m.contains_key("tempPath") { self.app_temp_path = gs("tempPath"); }
        macro_rules! o_str { ($field:ident, $key:literal) => { if let Some(v) = m.get($key).and_then(|x| x.as_str()) { if !v.is_empty() { self.$field = Some(v.to_string()); } } } }
        macro_rules! o_num { ($field:ident, $key:literal) => { if let Some(v) = gi($key) { self.$field = Some(v); } } }
        macro_rules! o_bool { ($field:ident, $key:literal) => { if let Some(v) = gb($key) { self.$field = Some(v); } } }
        if let Some(v) = m.get("pullReleaseChannel").and_then(|x| x.as_str()) { if !v.is_empty() { self.pull_release_channel = v.to_string(); self.pull_release_channel_preset = Some(v.to_string()); } }
        o_str!(soft_delete_retention_time, "softDeleteRetentionTime");
        o_str!(default_api_folder, "defaultApiFolder");
        if let Some(obj) = m.get("customResponseHeaders").and_then(|x| x.as_object()) {
            let mut hm = std::collections::BTreeMap::new();
            for (k, val) in obj { if let Some(sv) = val.as_str() { hm.insert(k.clone(), sv.to_string()); } }
            self.custom_response_headers = Some(hm);
        }
        o_num!(default_page_size, "defaultPageSize");
        o_num!(max_page_size, "maxPageSize");
        o_num!(default_context_timeout, "defaultContextTimeout");
        o_bool!(is_return_sussess, "isReturnSussess");
        o_str!(sync_log_retention_time, "syncLogRetentionTime");
        o_str!(download_session_timeout, "downloadSessionTimeout");
        o_num!(worker_pool_max_workers, "workerPoolMaxWorkers");
        o_num!(worker_pool_queue_size, "workerPoolQueueSize");
        o_num!(write_queue_capacity, "writeQueueCapacity");
        o_str!(write_queue_timeout, "writeQueueTimeout");
        o_str!(write_queue_idle_time, "writeQueueIdleTime");
        o_str!(ws_read_max_payload_size, "wsReadMaxPayloadSize");
        o_str!(ws_write_max_payload_size, "wsWriteMaxPayloadSize");
        o_bool!(ws_parallel_enabled, "wsParallelEnabled");
        o_num!(ws_parallel_golimit, "wsParallelGolimit");
        o_bool!(ws_check_utf8_enabled, "wsCheckUtf8Enabled");
        o_bool!(ws_compression_enabled, "wsCompressionEnabled");
        o_num!(ws_compression_level, "wsCompressionLevel");
        o_num!(ws_compression_threshold, "wsCompressionThreshold");
        o_bool!(fts_bleve_store_raw, "ftsBleveStoreRaw");
        o_num!(pipeline_window_up, "pipelineWindowUp");
        o_num!(pipeline_window_down, "pipelineWindowDown");
        o_str!(git_name, "gitName");
        o_str!(git_email, "gitEmail");
        self
    }

    /// pv2 协商用的同步分包数（Go `App.SyncChunkNums`）。
    pub fn sync_chunk_nums(&self) -> (usize, usize) {
        (self.sync_up_chunk_num, self.sync_down_chunk_num)
    }

    /// pv2 协商用的流水线窗口（Go `App.PipelineWindows`）：上行钳制 [0,32]、
    /// 下行钳制 [0,16]，负值视为 0（禁用），None 回落默认 8/4。
    pub fn pipeline_windows(&self) -> (i64, i64) {
        fn clamp(v: Option<i64>, default: i64, max: i64) -> i64 {
            match v {
                None => default,
                Some(x) if x < 0 => 0,
                Some(x) if x > max => max,
                Some(x) => x,
            }
        }
        (
            clamp(self.pipeline_window_up, 8, 32),
            clamp(self.pipeline_window_down, 4, 16),
        )
    }

    /// 上传会话超时（Go 默认 20 分钟）。
    pub fn upload_session_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.upload_session_timeout_secs.max(1))
    }

    /// setting 分库（Go `setting_repository.go` 库键 `user_setting_`，
    /// SQLite 文件名 = `db_user_setting_<uid>.sqlite3`，见 `dao.go:355`）。
    pub fn setting_db_path(&self, uid: i64) -> PathBuf {
        self.data_dir
            .join("database")
            .join(format!("db_user_setting_{uid}.sqlite3"))
    }

    /// `storage/vault/u_<uid>/setting/s_<setting_id>`（Go `dao_helper.go:19`）。
    pub fn setting_folder(&self, uid: i64, setting_id: i64) -> PathBuf {
        self.data_dir
            .join("vault")
            .join(format!("u_{uid}"))
            .join("setting")
            .join(format!("s_{setting_id}"))
    }

    /// 配置正文文件 `content.txt`（Go `SaveContentToFile(..., "content.txt", ...)`）。
    pub fn setting_content_path(&self, uid: i64, setting_id: i64) -> PathBuf {
        self.setting_folder(uid, setting_id).join("content.txt")
    }

    /// `storage/vault/u_<uid>/history/h_<history_id>`（Go `dao_helper.go:31`）。
    pub fn history_folder(&self, uid: i64, history_id: i64) -> PathBuf {
        self.data_dir
            .join("vault")
            .join(format!("u_{uid}"))
            .join("history")
            .join(format!("h_{history_id}"))
    }

    pub fn history_content_path(&self, uid: i64, history_id: i64) -> PathBuf {
        self.history_folder(uid, history_id).join("content.txt")
    }

    pub fn history_patch_path(&self, uid: i64, history_id: i64) -> PathBuf {
        self.history_folder(uid, history_id).join("diff.patch")
    }
}

/// 机器 ID 取源，对齐 Go `util.GetMachineID` 的三级链：
/// 1) machineid 库文件（Linux: `/etc/machine-id` 等三个路径）；
/// 2) 主板序列号 `/sys/class/dmi/id/board_serial`；
/// 3) 回退 `.server_uuid` 文件（存在则读，不存在则生成写回）。
/// 生产容器中前四项全不存在，实际走第 3 级，影子双跑时须经
/// `FNS_MACHINE_ID` 或 `FNS_SERVER_UUID_PATH` 注入同一来源。
fn read_machine_id() -> String {
    machine_id_from_sources(
        &[
            "/etc/machine-id",
            "/var/lib/dbus/machine-id",
            "/var/db/dbus/machine-id",
            "/sys/class/dmi/id/board_serial",
        ],
        &server_uuid_path(),
    )
}

fn server_uuid_path() -> PathBuf {
    match std::env::var("FNS_SERVER_UUID_PATH") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("config/.server_uuid"),
    }
}

fn machine_id_from_sources(files: &[&str], uuid_path: &Path) -> String {
    for p in files {
        if let Ok(s) = std::fs::read_to_string(Path::new(p)) {
            let s = s.trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    if let Ok(s) = std::fs::read_to_string(uuid_path) {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    let id = random_uuid();
    if let Some(parent) = uuid_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::write(uuid_path, &id).is_ok() {
        return id;
    }
    "unknown-machine".to_string()
}

pub fn random_uuid() -> String {
    let mut b = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut b)
        })
        .is_ok();
    if !filled {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let seed = nanos ^ ((std::process::id() as u64) << 32);
        for (i, x) in b.iter_mut().enumerate() {
            *x = ((seed >> ((i % 8) * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "fns-rust-config-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn machine_id_prefers_earlier_source() {
        let dir = tempdir("prefer");
        let first = dir.join("machine-id");
        let uuid = dir.join(".server_uuid");
        std::fs::write(&first, "from-machine-id\n").expect("write");
        std::fs::write(&uuid, "from-uuid\n").expect("write");
        let got = machine_id_from_sources(
            &[first.to_str().unwrap(), "/nonexistent/machine-id"],
            &uuid,
        );
        assert_eq!(got, "from-machine-id");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn machine_id_falls_back_to_server_uuid_file() {
        let dir = tempdir("uuid");
        let uuid = dir.join(".server_uuid");
        std::fs::write(&uuid, "  saved-uuid-123\n").expect("write");
        let got = machine_id_from_sources(&["/nonexistent/machine-id"], &uuid);
        assert_eq!(got, "saved-uuid-123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn machine_id_generates_uuid_file_when_absent() {
        let dir = tempdir("gen");
        let uuid = dir.join("config/.server_uuid");
        let got = machine_id_from_sources(&["/nonexistent/machine-id"], &uuid);
        assert_eq!(got.len(), 36);
        assert_eq!(std::fs::read_to_string(&uuid).expect("read uuid"), got);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- 附件模拟静态访问配置（Go `internal/config/attachment_static.go`）----

    #[test]
    fn allowed_vaults_accepts_json_and_shorthand() {
        let j = parse_allowed_vaults(r#"{"1":["obsidian","work"],"7":"a,b"}"#);
        assert_eq!(j.get("1"), Some(&vec!["obsidian".to_string(), "work".to_string()]));
        assert_eq!(j.get("7"), Some(&vec!["a".to_string(), "b".to_string()]));

        let s = parse_allowed_vaults("1=obsidian,work; 7 = a , b ;");
        assert_eq!(s.get("1"), Some(&vec!["obsidian".to_string(), "work".to_string()]));
        assert_eq!(s.get("7"), Some(&vec!["a".to_string(), "b".to_string()]));

        // 空配置 → 空表（handler 会因此一律 404，同 Go `:64`）
        assert!(parse_allowed_vaults("").is_empty());
        assert!(parse_allowed_vaults("garbage").is_empty());
    }

    #[test]
    fn allowed_types_normalises_case_and_dot() {
        assert_eq!(
            parse_allowed_types("PNG, .Jpg ,,webp"),
            vec![".png".to_string(), ".jpg".to_string(), ".webp".to_string()]
        );
        assert!(parse_allowed_types("").is_empty());
    }

    #[test]
    fn attachment_static_defaults_off() {
        let c = Config::test_fixture(PathBuf::from("/tmp/unused"));
        assert!(!c.attachment_static.is_enable);
        assert!(c.attachment_static.allowed_vaults.is_empty());
        assert!(c.attachment_static.allowed_types.is_empty());
    }
}
