//! SQLite 连接与 schema。
//!
//! 分库结构对齐生产：主库 `db.sqlite3`（user / auth_token），
//! 用户分库 `db_user_<uid>.sqlite3`（note 等），
//! vault 分库 `db_user_vault_<uid>.sqlite3`（vault 表，Go 侧库键固定 `user_vault_`）。
//!
//! 本文件是十路并行开发合并后的「schema 汇聚」结果，覆盖以下功能域新增的分库：
//! `attachments`（file）、`folder`、`settings-folder`（setting）、
//! `fts-links`（note_link + rust_fts）、`storage`（sync_log + storage）、`share`（user_share）。
//! 所有 schema 均为 `CREATE TABLE/INDEX IF NOT EXISTS`：生产上这些分库大多已由 Go 建好，
//! 打开时 DDL 为空操作，不做任何覆盖/改写；列名、索引名逐库与 Go 模型 / 生产实测对齐。

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use tokio::sync::Mutex;

use crate::config::Config;

/// 主库 schema。按 `evidence/schema-db.sqlite3.txt` 摘录（含 user_oidc_identity 两表），以 `IF NOT EXISTS` 形式建表，不承诺逐字一致。
const MAIN_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `user` (`uid` integer PRIMARY KEY AUTOINCREMENT,`email` varchar(255) DEFAULT "",`username` text DEFAULT "",`password` text DEFAULT "",`salt` text DEFAULT "",`token` text DEFAULT "",`avatar` text DEFAULT "",`is_deleted` integer DEFAULT 0,`updated_at` datetime DEFAULT NULL,`created_at` datetime DEFAULT NULL,`deleted_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_pre_user_email` ON `user`(`email`);

CREATE TABLE IF NOT EXISTS `schema_version` (`id` integer PRIMARY KEY AUTOINCREMENT,`version` varchar(64) NOT NULL,`description` text,`applied_at` datetime NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_schema_version_version` ON `schema_version`(`version`);

CREATE TABLE IF NOT EXISTS `auth_token` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`token_string` varchar(255) NOT NULL DEFAULT "",`scope` text NOT NULL DEFAULT "",`client_type` text NOT NULL DEFAULT "",`bound_ip` text NOT NULL DEFAULT "",`user_agent` text NOT NULL DEFAULT "",`status` integer NOT NULL DEFAULT 1,`issue_type` integer NOT NULL DEFAULT 1,`last_used_at` datetime,`expired_at` datetime,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL, `vaults` text NOT NULL DEFAULT "");
CREATE INDEX IF NOT EXISTS `idx_auth_token_token_string` ON `auth_token`(`token_string`);
CREATE INDEX IF NOT EXISTS `idx_auth_token_uid` ON `auth_token`(`uid`);

CREATE TABLE IF NOT EXISTS `auth_token_log` (`id` integer PRIMARY KEY AUTOINCREMENT DEFAULT 0,`token_id` integer DEFAULT 0,`uid` integer DEFAULT 0,`protocol` TEXT DEFAULT "",`client` TEXT DEFAULT "",`client_name` TEXT DEFAULT "",`client_version` TEXT DEFAULT "",`path` TEXT DEFAULT "",`method` TEXT DEFAULT "",`ip` TEXT DEFAULT "",`ua` TEXT DEFAULT "",`status_code` integer DEFAULT 0,`created_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_auth_token_log_uid` ON `auth_token_log`(`uid`);
CREATE INDEX IF NOT EXISTS `idx_auth_token_log_token_id` ON `auth_token_log`(`token_id`);

CREATE TABLE IF NOT EXISTS `user_oidc_identity` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL,`issuer` varchar(512) NOT NULL,`subject` varchar(512) NOT NULL,`email` varchar(255) DEFAULT "",`username` varchar(255) DEFAULT "",`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_user_oidc_identity_issuer_subject` ON `user_oidc_identity`(`issuer`,`subject`);
CREATE INDEX IF NOT EXISTS `idx_user_oidc_identity_uid` ON `user_oidc_identity`(`uid`);
"#;

/// 用户分库 schema。对齐 `evidence/schema-db_user_1.sqlite3.txt`（note 部分；vault 表不在此库，见 VAULT_SCHEMA）。
const USER_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `note` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault_id` integer NOT NULL DEFAULT 0,`action` varchar(255) DEFAULT "",`rename` integer DEFAULT 0,`fid` integer DEFAULT 0,`path` varchar(1024) DEFAULT "",`path_hash` varchar(1024) DEFAULT "",`content` text DEFAULT "",`content_hash` text DEFAULT "",`content_last_snapshot` text NOT NULL DEFAULT "",`content_last_snapshot_hash` text NOT NULL DEFAULT "",`version` integer DEFAULT 0,`client_name` text NOT NULL DEFAULT "",`size` integer DEFAULT 0,`ctime` integer DEFAULT 0,`mtime` integer DEFAULT 0,`updated_timestamp` integer DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL,`client_type` text NOT NULL DEFAULT "",`client_version` text NOT NULL DEFAULT "");
CREATE INDEX IF NOT EXISTS `idx_vault_id_path` ON `note`(`vault_id`,`path`);
CREATE INDEX IF NOT EXISTS `idx_vault_id_updated_timestamp` ON `note`(`vault_id`,`updated_timestamp`);
CREATE INDEX IF NOT EXISTS `idx_vault_id_updated_at` ON `note`(`vault_id`,`updated_at`);
CREATE INDEX IF NOT EXISTS `idx_vault_id_rename` ON `note`(`vault_id`,`rename`);
CREATE INDEX IF NOT EXISTS `idx_vault_id_action_rename` ON `note`(`vault_id`,`action`,`rename`);
CREATE INDEX IF NOT EXISTS `idx_vault_id_action_fid` ON `note`(`vault_id`,`action`,`fid`);
CREATE INDEX IF NOT EXISTS `idx_vault_id_path_hash` ON `note`(`vault_id`,`path_hash`);

"#;

/// vault 分库 schema。对齐 `evidence/schema-db_user_vault_1.sqlite3.txt`。
const VAULT_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `vault` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault` varchar(255) DEFAULT "",`note_count` integer DEFAULT 0,`note_size` integer DEFAULT 0,`file_count` integer DEFAULT 0,`file_size` integer DEFAULT 0,`is_deleted` integer DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_vault_uid` ON `vault`(`vault`);
"#;

/// note_history 分库 schema。对齐 `evidence/schema-db_user_note_history_1.sqlite3.txt`。
const HISTORY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `note_history` (`id` integer PRIMARY KEY AUTOINCREMENT,`note_id` integer NOT NULL DEFAULT 0,`vault_id` integer NOT NULL DEFAULT 0,`path` text DEFAULT "",`content` text DEFAULT "",`content_hash` varchar(255) NOT NULL DEFAULT "",`diff_patch` text DEFAULT "",`client_name` text DEFAULT "",`version` integer DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL, `client_type` text DEFAULT "", `client_version` text DEFAULT "");
CREATE INDEX IF NOT EXISTS `idx_note_history_note_id` ON `note_history`(`note_id`);
CREATE INDEX IF NOT EXISTS `idx_note_history_version` ON `note_history`(`note_id`,`version`);
CREATE INDEX IF NOT EXISTS `idx_note_history_content_hash` ON `note_history`(`note_id`,`content_hash`);
"#;

/// 附件分库 schema（file 域 / `attachments`）。
///
/// 对齐 Go `internal/model/file.gen.go`（表名 `file`，列与索引名逐字照 gorm tag）：
/// 库键 `user_file_`（`file_repository.go:34`）→ `db_user_file_<uid>.sqlite3`。
/// 生产 `db_user_file_1.sqlite3` 实测列/索引与此处一致。
const FILE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `file` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault_id` integer NOT NULL DEFAULT 0,`action` varchar(255) DEFAULT "",`fid` integer DEFAULT 0,`path` varchar(1024) DEFAULT "",`path_hash` varchar(1024) DEFAULT "",`content_hash` text DEFAULT "",`save_path` text DEFAULT "",`rename` integer DEFAULT 0,`size` integer NOT NULL DEFAULT 0,`ctime` integer NOT NULL DEFAULT 0,`mtime` integer NOT NULL DEFAULT 0,`updated_timestamp` integer NOT NULL DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_path` ON `file`(`vault_id`,`path`);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_updated_timestamp` ON `file`(`vault_id`,`updated_timestamp`);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_updated_at` ON `file`(`vault_id`,`updated_at`);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_rename` ON `file`(`vault_id`,`rename`);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_action_rename` ON `file`(`vault_id`,`action`,`rename`);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_path_hash` ON `file`(`vault_id`,`path_hash`);
CREATE INDEX IF NOT EXISTS `idx_file_vault_id_action_fid` ON `file`(`vault_id`,`action`,`fid`);
"#;

/// folder 分库 schema（`folder` 域 / P0-6/P0-7）。逐列/逐索引对齐**生产实测**
/// `db_user_folder_1.sqlite3` 的 `.schema folder`（亦见 Go
/// `internal/model/folder.gen.go:9-25`、`internal/dao/folder_repository.go:21`）。
/// 库键 `user_folder_` → `db_user_folder_<uid>.sqlite3`。该文件生产上已由 Go 建好，
/// `IF NOT EXISTS` 兼容打开，绝不覆盖/删除。
const FOLDER_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `folder` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault_id` integer NOT NULL DEFAULT 0,`action` text DEFAULT "",`path` varchar(1024) DEFAULT "",`path_hash` varchar(1024) DEFAULT "",`level` integer DEFAULT 0,`fid` integer DEFAULT 0,`ctime` integer DEFAULT 0,`mtime` integer NOT NULL DEFAULT 0,`updated_timestamp` integer NOT NULL DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_folder_vault_id_updated_timestamp` ON `folder`(`vault_id`,`updated_timestamp`);
CREATE INDEX IF NOT EXISTS `idx_folder_vault_id_level_path` ON `folder`(`vault_id`,`level`,`path`);
CREATE INDEX IF NOT EXISTS `idx_folder_vault_id_fid_path` ON `folder`(`vault_id`,`fid`,`path`);
CREATE INDEX IF NOT EXISTS `idx_folder_vault_id_path` ON `folder`(`vault_id`,`path`);
CREATE INDEX IF NOT EXISTS `idx_folder_vault_id_path_hash` ON `folder`(`vault_id`,`path_hash`);
"#;

/// setting 分库 schema（`settings-folder` 域）。对齐 Go
/// `internal/model/setting.gen.go`（`setting` 表）与 `setting_repository.go` 的库键
/// `user_setting_` → `db_user_setting_<uid>.sqlite3`。内容正文不入库，存
/// `storage/vault/u_<uid>/setting/s_<id>/content.txt`。生产实测列/索引一致。
const SETTING_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `setting` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault_id` integer NOT NULL DEFAULT 0,`action` text DEFAULT '',`path` varchar(1024) DEFAULT '',`path_hash` varchar(1024) DEFAULT '',`content` text DEFAULT '',`content_hash` text DEFAULT '',`size` integer DEFAULT 0,`ctime` integer DEFAULT 0,`mtime` integer DEFAULT 0,`updated_timestamp` integer DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL,`rename` integer DEFAULT 0);
CREATE INDEX IF NOT EXISTS `idx_setting_id_path` ON `setting`(`id`,`path`);
CREATE INDEX IF NOT EXISTS `idx_setting_id_updated_timestamp` ON `setting`(`id`,`updated_timestamp`);
CREATE INDEX IF NOT EXISTS `idx_setting_id_updated_at` ON `setting`(`id`,`updated_at`);
CREATE INDEX IF NOT EXISTS `idx_setting_id_path_hash` ON `setting`(`id`,`path_hash`);
"#;

/// note_link 分库 schema（`fts-links` 域，`db_user_note_link_<uid>.sqlite3`）。
///
/// 对齐 Go `internal/model/note_link.gen.go:9-21`（表 `note_link`）与
/// `internal/dao/note_link_repository.go:26`（库键 `user_note_link_`）。
/// 生产 `db_user_note_link_1.sqlite3` 实测列/索引与此处一致。
const NOTE_LINK_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `note_link` (`id` integer PRIMARY KEY AUTOINCREMENT,`source_note_id` integer NOT NULL DEFAULT 0,`target_path` text NOT NULL DEFAULT '',`target_path_hash` varchar(1024) NOT NULL DEFAULT '',`link_text` text DEFAULT '',`is_embed` integer DEFAULT 0,`vault_id` integer NOT NULL DEFAULT 0,`uid` integer NOT NULL DEFAULT 0,`created_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_source_note` ON `note_link`(`source_note_id`);
CREATE INDEX IF NOT EXISTS `idx_target_path_hash` ON `note_link`(`target_path_hash`,`vault_id`,`uid`);
"#;

/// 全文检索分库 schema（`fts-links` 域，P0-12，`storage/rust_fts/db_user_fts_<uid>.sqlite3`）。
///
/// **为什么单独一个库、且目录名不是 `vault_fts`**：生产上 Go 用 Bleve，索引在
/// `storage/vault_fts/u_<uid>/v_<vaultID>/`（scorch + boltdb）。Rust 读不了那个
/// 格式，只能自建索引；为了**绝不覆盖** Go 的索引（否则回滚后 Go 检索就废了），
/// 自建索引放在独立目录 `storage/rust_fts/` 下，与 Go 的 `vault_fts/` 互不相干，
/// 也与 `database/` 下的生产用户分库零交集。路径由 `Config::fts_db_path` 提供。
///
/// 表名/列名向 Go 的 `internal/model/note_fts.go:9-41` 对齐（`note_fts` /
/// `note_fts_token` / `note_fts_meta`），但为了自用多了两列：
/// - `note_fts.vault_id` / `note_fts_token.vault_id`：本库是**每用户一个**，
///   而 Go 的模型假设每 vault 一个索引，所以需要 vault 维度；
/// - `note_fts_token.field`（`'path'`/`'content'`）：Bleve 的查询语义是
///   「某个字段命中全部 token」（`note_fts_repository.go:137-150` 的
///   `Disjunction(pathQuery, contentQuery)`），不区分字段会产生假命中。
/// - `note_fts.content` 恒为空串：正文只存 `content.txt`，不重复落库。
const FTS_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `note_fts` (`note_id` integer PRIMARY KEY,`vault_id` integer NOT NULL DEFAULT 0,`path` text DEFAULT '',`content` text DEFAULT '');
CREATE TABLE IF NOT EXISTS `note_fts_token` (`id` integer PRIMARY KEY AUTOINCREMENT,`note_id` integer,`vault_id` integer NOT NULL DEFAULT 0,`token` text,`field` varchar(16) NOT NULL DEFAULT 'content');
CREATE INDEX IF NOT EXISTS `idx_fts_vault_id` ON `note_fts`(`vault_id`);
CREATE INDEX IF NOT EXISTS `idx_fts_note_id` ON `note_fts_token`(`note_id`);
CREATE INDEX IF NOT EXISTS `idx_fts_token` ON `note_fts_token`(`token`);
CREATE INDEX IF NOT EXISTS `idx_fts_token_note_id` ON `note_fts_token`(`token`,`note_id`);
CREATE INDEX IF NOT EXISTS `idx_fts_field_note_id` ON `note_fts_token`(`field`,`note_id`);
CREATE TABLE IF NOT EXISTS `note_fts_meta` (`key` text PRIMARY KEY,`value` text DEFAULT '');
"#;

/// sync_log 分库 schema（`storage` 域，`db_user_sync_log_<uid>.sqlite3`）。
///
/// 双重确认：Go 模型 `internal/model/sync_log.gen.go:12-28`（列 / 类型 / 索引 / 默认值）
/// ＋ 生产库 `db_user_sync_log_1.sqlite3` 的 `.schema` 实测，两者逐列一致。
/// 库键 `user_sync_log_` 见 `internal/dao/sync_log_repository.go:31`。
const SYNC_LOG_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `sync_log` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`vault_id` integer NOT NULL DEFAULT 0,`type` varchar(255) NOT NULL DEFAULT "",`action` varchar(255) DEFAULT "",`changed_fields` TEXT DEFAULT "",`path` text DEFAULT "",`path_hash` text DEFAULT "",`size` integer DEFAULT 0,`client_name` text DEFAULT "",`client_type` text DEFAULT "",`client_version` text DEFAULT "",`status` integer DEFAULT 1,`message` text DEFAULT "",`created_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_sync_log_uid_type_action` ON `sync_log`(`uid`,`type`,`action`);
CREATE INDEX IF NOT EXISTS `idx_sync_log_uid_created_at` ON `sync_log`(`uid`,`created_at`);
"#;

/// storage 配置分库 schema（`storage` 域，`db_user_storage_<uid>.sqlite3`）。
///
/// 双重确认：Go 模型 `internal/model/storage.gen.go` ＋ 生产库
/// `db_user_storage_1.sqlite3` 的 `.schema` 实测（含 `deleted_at` 软删除列）。
/// 库键 `user_storage_` 见 `internal/dao/storage_repository.go:33`。
const STORAGE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `storage` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`type` text DEFAULT "",`endpoint` text DEFAULT "",`region` text DEFAULT "",`account_id` text DEFAULT "",`bucket_name` text DEFAULT "",`access_key_id` text DEFAULT "",`access_key_secret` text DEFAULT "",`custom_path` text DEFAULT "",`access_url_prefix` text DEFAULT "",`user` text DEFAULT "",`password` text DEFAULT "",`is_enabled` integer NOT NULL DEFAULT 0,`is_deleted` integer NOT NULL DEFAULT 0,`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL,`deleted_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_storage_uid` ON `storage`(`uid`);
"#;

/// share 分库 schema（`share` 域，`db_user_share_<uid>.sqlite3`）。
/// 对齐 Go `internal/model/user_share.gen.go`（`user_share` 表）与
/// `user_share_repository.go:26` 库键 `user_share_`；生产实测列/索引一致。
const SHARE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `user_share` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`res_type` varchar(255) NOT NULL DEFAULT "",`res_id` integer DEFAULT 0,`res` text DEFAULT "",`status` integer DEFAULT 0,`view_count` integer DEFAULT 0,`last_viewed_at` datetime,`expires_at` datetime,`password` text DEFAULT "",`short_link` text DEFAULT "",`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_user_share_uid` ON `user_share`(`uid`);
CREATE INDEX IF NOT EXISTS `idx_user_share_res_type_id` ON `user_share`(`res_type`,`res_id`);
"#;

/// backup 分库 schema（backup 域，`db_user_backup_<uid>.sqlite3`）。
///
/// 对齐 Go `internal/dao/backup_repository.go:25-48`：库键 `user_backup_`，
/// 同一个库里 AutoMigrate 两张表；列/索引/默认值逐字照
/// `internal/model/backup_config.gen.go:13-37` 与 `backup_history.gen.go:13-32`
/// 的 gorm tag。生产库由 Go 建好，此处 `IF NOT EXISTS` 兼容打开，绝不覆盖。
const BACKUP_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `backup_config` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`vault_id` integer NOT NULL DEFAULT 0,`type` text DEFAULT '',`storage_ids` text DEFAULT '',`is_enabled` integer DEFAULT 0,`cron_strategy` text DEFAULT '',`cron_expression` text DEFAULT '',`include_vault_name` integer DEFAULT 0,`retention_days` integer DEFAULT 10,`last_run_time` datetime,`next_run_time` datetime,`last_status` integer DEFAULT 0,`last_message` text DEFAULT '',`password_mode` integer DEFAULT 0,`password_value` text DEFAULT '',`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_backup_config_uid` ON `backup_config`(`uid`);
CREATE INDEX IF NOT EXISTS `idx_backup_config_next_run_time` ON `backup_config`(`next_run_time`);
CREATE TABLE IF NOT EXISTS `backup_history` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`config_id` integer NOT NULL DEFAULT 0,`storage_id` integer NOT NULL DEFAULT 0,`type` text DEFAULT '',`start_time` datetime,`end_time` datetime,`status` integer DEFAULT 0,`file_size` integer DEFAULT 0,`file_count` integer DEFAULT 0,`message` text DEFAULT '',`file_path` text DEFAULT '',`password` text DEFAULT '',`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_backup_history_uid` ON `backup_history`(`uid`,`created_at`);
CREATE INDEX IF NOT EXISTS `idx_backup_history_config_id` ON `backup_history`(`config_id`);
"#;

/// git-sync 分库 schema（`git-sync` 域，`db_user_git_sync_<uid>.sqlite3`）。
///
/// 对齐 Go `internal/model/git_sync_config.gen.go:16-34` 与
/// `internal/model/git_sync_history.gen.go:16-26`，库键 `user_git_sync_`
/// （`internal/dao/git_sync_repository.go:25`）。生产上该文件由 Go 建好，
/// `IF NOT EXISTS` 兼容打开，绝不覆盖。两张表同库。
const GIT_SYNC_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS `git_sync_config` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`vault_id` integer NOT NULL DEFAULT 0,`repo_url` text DEFAULT '',`username` text DEFAULT '',`password` text DEFAULT '',`branch` text DEFAULT '',`is_enabled` integer DEFAULT 0,`delay` integer DEFAULT 0,`retention_days` integer DEFAULT 0,`last_sync_time` datetime DEFAULT NULL,`last_status` integer DEFAULT 0,`last_message` text DEFAULT '',`include_config` integer DEFAULT 0,`config_sync_rules` text DEFAULT '',`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_git_sync_config_uid` ON `git_sync_config`(`uid`);
CREATE TABLE IF NOT EXISTS `git_sync_history` (`id` integer PRIMARY KEY AUTOINCREMENT,`uid` integer NOT NULL DEFAULT 0,`config_id` integer NOT NULL DEFAULT 0,`start_time` datetime DEFAULT NULL,`end_time` datetime DEFAULT NULL,`status` integer DEFAULT 0,`message` text DEFAULT '',`created_at` datetime DEFAULT NULL,`updated_at` datetime DEFAULT NULL);
CREATE INDEX IF NOT EXISTS `idx_git_sync_history_uid` ON `git_sync_history`(`uid`,`created_at`);
CREATE INDEX IF NOT EXISTS `idx_git_sync_history_config_id` ON `git_sync_history`(`config_id`);
"#;

#[derive(Clone)]
pub struct Db {
    pub cfg: Arc<Config>,
    pub main: SqlitePool,
    // 基线（3 个）
    user_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    vault_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    history_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // attachments（file 域）
    file_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // folder 域
    folder_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // settings-folder 域
    setting_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // fts-links 域（note_link + 独立 rust_fts）
    note_link_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    fts_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // storage 域（sync_log + storage）
    sync_log_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    storage_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // share 域
    share_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // backup 域
    backup_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
    // git-sync 域（git_sync_config + git_sync_history）
    git_sync_pools: Arc<Mutex<HashMap<i64, SqlitePool>>>,
}

/// 打开一个 SQLite 连接池。
///
/// `readonly=true` 时：
/// - URI 带 `mode=ro`（SQLite 层强制只读，写操作直接报错）；
/// - 不设 `journal_mode`（避免改写生产库的 journal 模式）；
/// - 不创建数据库文件（`create_if_missing` 关闭）。
///
/// 非只读时保持原行为（WAL + `create_if_missing` + busy_timeout 5s）。
async fn open_pool(path: &std::path::Path, readonly: bool) -> Result<SqlitePool, sqlx::Error> {
    if !readonly {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let opts = if readonly {
        SqliteConnectOptions::from_str(&format!("sqlite://{}?mode=ro", path.display()))?
            .busy_timeout(std::time::Duration::from_secs(5))
            .read_only(true)
    } else {
        SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(5))
    };
    SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
}

impl Db {
    /// 打开主库。
    ///
    /// `readonly=true` 时（影子/只读模式）：以 `mode=ro` 打开且**不执行**任何 schema DDL，
    /// 保证影子实例不会对生产库产生任何写入（包括 `CREATE TABLE IF NOT EXISTS` 的
    /// 取写锁与 `journal_mode` 变更）。
    pub async fn init(cfg: Arc<Config>) -> Result<Self, sqlx::Error> {
        let main = open_pool(&cfg.main_db_path(), cfg.readonly).await?;
        if !cfg.readonly {
            for stmt in split_sql(MAIN_SCHEMA) {
                sqlx::query(&stmt).execute(&main).await?;
            }
        }
        Ok(Self {
            cfg,
            main,
            user_pools: Arc::new(Mutex::new(HashMap::new())),
            vault_pools: Arc::new(Mutex::new(HashMap::new())),
            history_pools: Arc::new(Mutex::new(HashMap::new())),
            file_pools: Arc::new(Mutex::new(HashMap::new())),
            folder_pools: Arc::new(Mutex::new(HashMap::new())),
            setting_pools: Arc::new(Mutex::new(HashMap::new())),
            note_link_pools: Arc::new(Mutex::new(HashMap::new())),
            fts_pools: Arc::new(Mutex::new(HashMap::new())),
            sync_log_pools: Arc::new(Mutex::new(HashMap::new())),
            storage_pools: Arc::new(Mutex::new(HashMap::new())),
            share_pools: Arc::new(Mutex::new(HashMap::new())),
            backup_pools: Arc::new(Mutex::new(HashMap::new())),
            git_sync_pools: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// 取（或惰性创建）某个 uid 的用户分库连接池。
    pub async fn user(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.user_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.user_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(USER_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.user_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 vault 分库连接池（`db_user_vault_<uid>.sqlite3`）。
    pub async fn vault(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.vault_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.vault_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(VAULT_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.vault_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 note_history 分库连接池
    /// （`db_user_note_history_<uid>.sqlite3`）。
    pub async fn history(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.history_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.history_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(HISTORY_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.history_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的附件分库连接池（`db_user_file_<uid>.sqlite3`）。
    /// `attachments` 域（file）新增。
    pub async fn file(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.file_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.file_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(FILE_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.file_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 folder 分库连接池（`db_user_folder_<uid>.sqlite3`）。
    /// `folder` 域（P0-6/P0-7）新增。只读模式同样不执行任何 DDL。
    pub async fn folder(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.folder_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.folder_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(FOLDER_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.folder_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 setting 分库连接池
    /// （`db_user_setting_<uid>.sqlite3`，Go 库键 `user_setting_`）。
    /// `settings-folder` 域新增。
    pub async fn setting(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.setting_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.setting_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(SETTING_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.setting_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 note_link 分库连接池
    /// （`db_user_note_link_<uid>.sqlite3`，Go 库键 `user_note_link_`）。
    /// `fts-links` 域新增。
    pub async fn note_link(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.note_link_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.note_link_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(NOTE_LINK_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.note_link_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的**全文检索分库**连接池
    /// （`storage/rust_fts/db_user_fts_<uid>.sqlite3`）。
    ///
    /// 单独一个库 + 独立目录，确保与 Go 的 Bleve 索引（`storage/vault_fts/`）
    /// 及生产用户分库**零交集**：不覆盖 Go 索引、不改生产库 schema。
    /// `fts-links` 域（P0-12）新增。
    pub async fn fts(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.fts_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.fts_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(FTS_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.fts_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 sync_log 分库连接池
    /// （`db_user_sync_log_<uid>.sqlite3`）。`storage` 域新增。
    pub async fn sync_log(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.sync_log_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.sync_log_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(SYNC_LOG_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.sync_log_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 storage 配置分库连接池
    /// （`db_user_storage_<uid>.sqlite3`）。`storage` 域新增。
    pub async fn storage(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.storage_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.storage_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(STORAGE_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.storage_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 share 分库连接池
    /// （`db_user_share_<uid>.sqlite3`）。`share` 域新增。
    pub async fn share(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.share_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.share_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(SHARE_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.share_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 backup 分库连接池
    /// （`db_user_backup_<uid>.sqlite3`，Go 库键 `user_backup_`，
    /// `internal/dao/backup_repository.go:25-27`）。`backup` 域新增。
    pub async fn backup(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.backup_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let pool = open_pool(&self.cfg.backup_db_path(uid), self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(BACKUP_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.backup_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }

    /// 取（或惰性创建）某个 uid 的 git-sync 分库连接池
    /// （`db_user_git_sync_<uid>.sqlite3`，Go 库键 `user_git_sync_`）。
    /// `git-sync` 域新增。只读模式同样不执行任何 DDL。
    pub async fn git_sync(&self, uid: i64) -> Result<SqlitePool, sqlx::Error> {
        {
            let guard = self.git_sync_pools.lock().await;
            if let Some(p) = guard.get(&uid) {
                return Ok(p.clone());
            }
        }
        let path = self
            .cfg
            .data_dir
            .join("database")
            .join(format!("db_user_git_sync_{uid}.sqlite3"));
        let pool = open_pool(&path, self.cfg.readonly).await?;
        if !self.cfg.readonly {
            for stmt in split_sql(GIT_SYNC_SCHEMA) {
                sqlx::query(&stmt).execute(&pool).await?;
            }
        }
        let mut guard = self.git_sync_pools.lock().await;
        guard.insert(uid, pool.clone());
        Ok(pool)
    }
}

fn split_sql(script: &str) -> Vec<String> {
    script
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
