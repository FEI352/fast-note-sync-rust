//! 进程内共享状态。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::Mutex;

use crate::config::Config;
use crate::db::Db;
use crate::sync_log::Entry;

/// 单条 WS 连接的对外元数据（对齐 Go `WSClientInfo`，`pkg/app/websocket.go:934-948`）。
///
/// `start_time` 采用 Go `timex.Time.MarshalJSON` 的格式 `"2006-01-02 15:04:05"`
///（`sources/server/pkg/timex/time.go`：`time.Time(t).Format("2006-01-02 15:04:05")`）。
#[derive(Clone, Debug)]
pub struct WsConnMeta {
    pub uid: i64,
    pub conn_id: u64,
    /// 认证时从主库 `user.username` 读取；查不到则空串（不伪造）。
    pub nickname: String,
    pub client_name: String,
    pub client_type: String,
    pub client_version: String,
    pub platform_info: BTreeMap<String, bool>,
    pub remote_addr: String,
    pub start_time: String,
    pub trace_id: String,
    pub token_id: i64,
}

struct WsConn {
    tx: UnboundedSender<String>,
    /// 踢人信号：`DELETE /api/admin/ws_client/:traceId` 触发后由 handle_socket select 接收。
    kick: UnboundedSender<()>,
    meta: WsConnMeta,
}

/// 同一用户下所有活跃 WS 连接的扇出总线。
///
/// 对齐 Go `WebsocketServer.userClients` + `BroadcastResponse`：广播目标是**同一 uid
/// 的全部连接**（跨设备），`isExcludeSelf=true` 时跳过触发写入的那条连接。Go 在持锁
/// 期间只拷贝目标列表，释放锁后才逐连接写；这里改投递到每连接的无界 mpsc，由各连接
/// 自己的 select 循环写 socket，同样是「不在全局锁内做阻塞写」。
#[derive(Default)]
pub struct WsBroadcast {
    inner: Mutex<HashMap<i64, HashMap<u64, WsConn>>>,
    next_id: AtomicU64,
}

impl WsBroadcast {
    pub fn next_conn_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub async fn register(
        &self,
        meta: WsConnMeta,
        tx: UnboundedSender<String>,
        kick: UnboundedSender<()>,
    ) {
        let uid = meta.uid;
        let conn_id = meta.conn_id;
        self.inner
            .lock()
            .await
            .entry(uid)
            .or_default()
            .insert(conn_id, WsConn { tx, kick, meta });
    }

    pub async fn unregister(&self, uid: i64, conn_id: u64) {
        let mut guard = self.inner.lock().await;
        if let Some(clients) = guard.get_mut(&uid) {
            clients.remove(&conn_id);
            if clients.is_empty() {
                guard.remove(&uid);
            }
        }
    }

    /// 当前所有活跃连接的元数据快照（`GET /api/admin/ws_clients` 用）。
    ///
    /// 对齐 Go `WSClientInfo` 字段（`pkg/app/websocket.go:934-972`）：
    /// uid/nickname/clientName/clientType/clientVersion/platformInfo/remoteAddr/startTime/traceId/tokenId。
    /// 额外保留 `connId`（Rust 侧自增连接号）用于同 uid 多连接区分，属向后兼容扩展。
    pub async fn snapshot(&self) -> Vec<WsConnMeta> {
        let guard = self.inner.lock().await;
        let mut out: Vec<WsConnMeta> = Vec::new();
        for conns in guard.values() {
            for conn in conns.values() {
                out.push(conn.meta.clone());
            }
        }
        // 稳定顺序：先 uid 再 conn_id（HashMap 迭代顺序不固定，响应需要可复现）。
        out.sort_by(|a, b| a.uid.cmp(&b.uid).then(a.conn_id.cmp(&b.conn_id)));
        out
    }

    /// 按 traceId 查找并发送踢人信号。
    ///
    /// 返回 `true` 表示找到了目标连接并已发送关闭信号；`false` 表示未找到/已断开。
    /// 对齐 Go `KickClient`（`pkg/app/websocket.go`）：找不到返回 false。
    pub async fn kick_by_trace_id(&self, trace_id: &str) -> bool {
        let guard = self.inner.lock().await;
        for conns in guard.values() {
            for conn in conns.values() {
                if conn.meta.trace_id == trace_id {
                    return conn.kick.send(()).is_ok();
                }
            }
        }
        false
    }

    /// 按 traceId 查连接元数据（测试/诊断用）。
    pub async fn get_by_trace_id(&self, trace_id: &str) -> Option<WsConnMeta> {
        let guard = self.inner.lock().await;
        for conns in guard.values() {
            for conn in conns.values() {
                if conn.meta.trace_id == trace_id {
                    return Some(conn.meta.clone());
                }
            }
        }
        None
    }

    /// 客户端 `ClientInfo` 上报后更新已注册连接的元数据（不改 tx/kick/uid/conn_id/remote_addr/start_time/trace_id/token_id）。
    pub async fn update_meta(
        &self,
        uid: i64,
        conn_id: u64,
        client_name: String,
        client_type: String,
        client_version: String,
        platform_info: BTreeMap<String, bool>,
    ) {
        let mut guard = self.inner.lock().await;
        if let Some(conns) = guard.get_mut(&uid) {
            if let Some(conn) = conns.get_mut(&conn_id) {
                if !client_name.is_empty() {
                    conn.meta.client_name = client_name;
                }
                if !client_type.is_empty() {
                    conn.meta.client_type = client_type;
                }
                if !client_version.is_empty() {
                    conn.meta.client_version = client_version;
                }
                if !platform_info.is_empty() {
                    conn.meta.platform_info = platform_info;
                }
            }
        }
    }

    /// 向 `uid` 的连接扇出一帧；`exclude` 命中的连接不接收（对应 `isExcludeSelf`）。
    pub async fn broadcast(&self, uid: i64, exclude: Option<u64>, frame: String) {
        let guard = self.inner.lock().await;
        if let Some(clients) = guard.get(&uid) {
            for (id, conn) in clients {
                if Some(*id) == exclude {
                    continue;
                }
                let _ = conn.tx.send(frame.clone());
            }
        }
    }
}

/// 供 `handle_socket` 创建连接专属广播接收端（发送端在鉴权成功后登记）。
pub fn broadcast_channel() -> (UnboundedSender<String>, UnboundedReceiver<String>) {
    mpsc::unbounded_channel()
}

pub struct AppState {
    /// 进程配置。原为 `Arc<Config>` 不可变，管理员面板写不进去（POST 返回 479），
    /// 现改为 `Arc<parking_lot::RwLock<Config>>`：管理员 `POST /api/admin/config`
    /// 写这里并落盘（见 [`AppState::apply_admin_config`] 与 `routes/admin.rs`），
    /// 所有读路径经 [`AppState::cfg`] 取只读借用。用 `parking_lot` 而非
    /// `std::sync::RwLock` 是因为后者的 read guard 不是 `Send`（跨 await 会编译不过），
    /// 前者的 guard 是 `Send`+无 poison。绑定的 port/data_dir/machine_id 等启动期
    /// 字段在运行期不改（merge 时跳过），改了也要重启才生效，与 Go 一致。
    pub cfg: Arc<parking_lot::RwLock<Config>>,
    pub db: Db,
    pub started: Instant,
    /// WS 同用户连接扇出总线（写入成功后的 `NoteSync*` 广播）。
    pub ws: WsBroadcast,
    /// 每篇笔记的历史快照调度世代号。Go 的 `NoteHistoryTask` 对同一
    /// `(uid, noteID)` 重设定时器（后写覆盖前写）；本实现用世代号达到同一效果：
    /// 新写入把世代号 +1，旧任务醒来后发现世代号已变即自行退出，**不中途 abort**，
    /// 避免打断正在进行的历史行写入。
    history_gen: Mutex<HashMap<(i64, i64), u64>>,
    /// `CountSizeSum` 的 10s 防抖世代号（键 `(uid, vault_id)`，对齐 Go
    /// `countTimers` + `time.AfterFunc` 重置语义）。
    pub count_size_gen: Mutex<HashMap<(i64, i64), u64>>,
    /// `auth_token_log` 的 30s 限流时间戳（键 `(token_id, protocol)`）。
    pub auth_log_last: Mutex<HashMap<(i64, String), Instant>>,
    /// FTS 后台全量重建的**防重入表**：键 `(uid, vault_id)` 只在重建任务运行期间存在。
    ///
    /// 为什么需要它：索引重建已经移出请求路径（见 `fts::ensure_index` /
    /// `fts::spawn_startup_index_check`），但「启动扫描 + 若干并发请求」会在
    /// 同一时刻发现同一个 vault 索引为空。若不加锁，每个触发点都会各起一个全量
    /// 重建任务（生产实测单次 19 分钟 / 423MB，重复跑会互相抢 SQLite 写锁并
    /// 把索引库写大若干倍）。这里用一张 `HashSet` 占位：**先占位再起任务，
    /// 任务结束（成功或失败）后释放**，因此同一 vault 同时最多一个重建。
    fts_building: Mutex<HashSet<(i64, i64)>>,
    /// 真实启动过的 FTS 后台重建次数（观测/测试用，不影响协议）。
    /// 与 `fts_building` 的区别：这是累计计数，只增不减。
    fts_rebuilds: AtomicU64,
    /// 同步日志写入队列（Go `syncLogService.ch`，`sync_log_service.go:99` 的有界 channel）。
    ///
    /// 写路径只做一次 `send()` 就返回 —— 与 Go 一样「不阻塞调用方」。
    /// 差异：Go 的 channel 容量 4096、满则丢弃（`sync_log_service.go:132-140`），
    /// 这里用**无界** channel（永不阻塞、永不丢弃）。对审计日志而言这是更安全的降级方向。
    sync_log_tx: UnboundedSender<Entry>,
    /// `/api/version` 的远端版本快照（Go `App.checkVersion` + `CheckVersionTask`）。
    ///
    /// 读请求只从这里取内存快照，**从不**因为一次 HTTP 请求去打外网；
    /// 刷新由独立后台任务（10 分钟一次，见 [`crate::version_check::REFRESH_INTERVAL`]）完成。
    pub version_check: Arc<crate::version_check::VersionService>,
    /// 方法级限流（Go `internal/routers/router.go:19-42` 的 `methodLimiters`）。
    ///
    /// 桶是**进程级全局**、按精确路径分（`crate::ratelimit`）；中间件从
    /// `routes::router` 里取 `state.rate_limit.clone()`，与这里共享同一份配额。
    pub rate_limit: crate::ratelimit::MethodLimiter,
}

impl AppState {
    pub fn new(cfg: Arc<Config>, db: Db) -> Self {
        let version_check = build_version_check(&cfg);
        // 生产语义：规则表逐条对齐 Go（`/api/user/login` 5/s 等）。
        Self::with_version_check_and_limiter(
            cfg,
            db,
            version_check,
            crate::ratelimit::MethodLimiter::default(),
        )
    }

    /// 注入自定义版本检查服务（集成测试用；限流器用生产默认）。
    ///
    /// 生产入口走 [`AppState::new`]；测试用这个构造注入假 fetcher，
    /// 保证用例既不依赖外网、也能确定性断言缓存行为。
    pub fn with_version_check(
        cfg: Arc<Config>,
        db: Db,
        version_check: Arc<crate::version_check::VersionService>,
    ) -> Self {
        Self::with_version_check_and_limiter(
            cfg,
            db,
            version_check,
            crate::ratelimit::MethodLimiter::default(),
        )
    }

    /// 指定限流器装配（集成测试想绕开配额时用 [`crate::ratelimit::MethodLimiter::disabled`]；
    /// 版本检查用配置派生服务）。
    pub fn with_limiter(
        cfg: Arc<Config>,
        db: Db,
        rate_limit: crate::ratelimit::MethodLimiter,
    ) -> Self {
        let version_check = build_version_check(&cfg);
        Self::with_version_check_and_limiter(cfg, db, version_check, rate_limit)
    }

    fn with_version_check_and_limiter(
        cfg: Arc<Config>,
        db: Db,
        version_check: Arc<crate::version_check::VersionService>,
        rate_limit: crate::ratelimit::MethodLimiter,
    ) -> Self {
        // 同步日志后台写队列：单 worker 串行消费，保证 FIFO（Go 的 `runBatchWorker`
        // 同样按入队顺序 flush），且写路径不承担任何 SQLite 延迟。
        let (sync_log_tx, sync_log_rx) = mpsc::unbounded_channel();
        tokio::spawn(crate::sync_log::run_worker(
            cfg.clone(),
            db.clone(),
            sync_log_rx,
        ));
        Self {
            cfg: Arc::new(parking_lot::RwLock::new((*cfg).clone())),
            db,
            started: Instant::now(),
            ws: WsBroadcast::default(),
            history_gen: Mutex::new(HashMap::new()),
            count_size_gen: Mutex::new(HashMap::new()),
            auth_log_last: Mutex::new(HashMap::new()),
            fts_building: Mutex::new(HashSet::new()),
            fts_rebuilds: AtomicU64::new(0),
            sync_log_tx,
            version_check,
            rate_limit,
        }
    }

    /// 取当前配置的只读借用。调用方必须在借用存活期内用完
    /// （不要跨 await 持有；长流程需要值时 clone 需要的字段）。
    /// 与 Go 的 `h.App.Config()` 直接读可变配置等价。
    pub fn cfg(&self) -> parking_lot::RwLockReadGuard<'_, Config> {
        self.cfg.read()
    }

    /// Owned 快照：跨 await / spawn 时用这个（`RwLockReadGuard` 非 `Send`，
    /// 不能存在于需要 `Send` 的 future 里）。Config 是小结构，clone 便宜。
    pub fn cfg_owned(&self) -> Config {
        self.cfg.read().clone()
    }

    /// 管理员配置热更新（对齐 Go `handler_admin_control.go:191-445` 的
    /// `UpdateConfig` 写后半段）：把 `next` 换进 `cfg`、落盘到
    /// `<data_dir>/config/rust-admin.json`，写回成功才算生效。
    /// 落盘失败返回 Err 且**不换 cfg**（Go `cfg.Save()` 失败同样报 479），
    /// 调用方不会误以为已生效。
    ///
    /// 落盘文件只保存管理员可写字段的 JSON（见 `routes/admin.rs` 的
    /// `admin_config_value`/`merge_admin_config`），启动时由
    /// `Config::from_env` 之后叠加读取。密钥类字段（authTokenKey 等）随面板
    /// 往返一起落盘——与 Go 明文存 config.yaml 一致，但文件权限 0600。
    pub fn apply_admin_config(&self, next: Config) -> Result<Config, String> {
        // 先落盘、后换内存：盘写失败时内存保持旧配置，与 Go Save 失败语义一致。
        let path = next.admin_config_path();
        {
            // 落盘用真实密钥副本（admin_config_value 是脱敏的 GET 形状，不能直接当存档）。
            let mut value = crate::routes::admin::admin_config_value(&next);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("authTokenKey".into(), serde_json::json!(next.auth_token_key));
                obj.insert("shareTokenKey".into(), serde_json::json!(next.share_token_key));
            }
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let text = serde_json::to_string_pretty(&value)
                .map_err(|e| format!("serialize admin config: {e}"))?;
            // 原子写：tmp + rename，避免中途崩溃留半截文件。
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, text.as_bytes())
                .map_err(|e| format!("write {}: {e}", tmp.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            std::fs::rename(&tmp, &path)
                .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
        }
        let mut guard = self.cfg.write();
        *guard = next;
        Ok(guard.clone())
    }

    /// 投递一条同步日志（不等待落库）。队列已关闭时返回 `false`。
    pub fn send_sync_log(&self, entry: Entry) -> bool {
        self.sync_log_tx.send(entry).is_ok()
    }

    pub fn uptime_secs(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// 递增并返回某篇笔记的历史任务世代号。
    pub async fn bump_history_gen(&self, uid: i64, note_id: i64) -> u64 {
        let mut guard = self.history_gen.lock().await;
        let g = guard.entry((uid, note_id)).or_insert(0);
        *g += 1;
        *g
    }

    /// 该世代号是否仍是最新一次写入。
    pub async fn is_latest_history_gen(&self, uid: i64, note_id: i64, gen: u64) -> bool {
        let guard = self.history_gen.lock().await;
        guard.get(&(uid, note_id)).copied() == Some(gen)
    }

    /// 尝试占位某个 `(uid, vault_id)` 的 FTS 后台重建。
    ///
    /// 返回 `true` 表示**本次抢到**（调用方应真正启动重建任务），`false` 表示
    /// 该 vault 已有重建在跑（调用方必须放弃启动，这就是防重入）。
    ///
    /// 占位与计数在同一把锁内完成，所以并发触发下「启动次数」与「占位成功次数」
    /// 严格一致，不会出现两个任务同时跑同一 vault。
    pub async fn begin_fts_rebuild(&self, uid: i64, vault_id: i64) -> bool {
        let mut guard = self.fts_building.lock().await;
        if !guard.insert((uid, vault_id)) {
            return false;
        }
        self.fts_rebuilds.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// 释放占位（重建任务结束时必须调用，无论成功失败）。
    pub async fn end_fts_rebuild(&self, uid: i64, vault_id: i64) {
        let mut guard = self.fts_building.lock().await;
        guard.remove(&(uid, vault_id));
    }

    /// 该 `(uid, vault_id)` 是否有后台重建正在进行。
    pub async fn fts_rebuild_in_progress(&self, uid: i64, vault_id: i64) -> bool {
        let guard = self.fts_building.lock().await;
        guard.contains(&(uid, vault_id))
    }

    /// 累计启动过的 FTS 后台重建次数（测试 / 观测用）。
    pub fn fts_rebuilds_started(&self) -> u64 {
        self.fts_rebuilds.load(Ordering::Relaxed)
    }
}

/// 组装 `/api/version` 的远端版本检查服务。
///
/// 对齐上游：检查任务是「注册即启动」的后台任务（`IsStartupRun() == true`，
/// `LoopInterval() == 10m`）。这里用 [`VersionService::spawn_periodic`] 拉起同样的节奏，
/// **不阻塞启动流程**；`FNS_UPDATE_CHECK=false` 时走 `disabled()`，恒零值且不发任何请求。
fn build_version_check(cfg: &Config) -> Arc<crate::version_check::VersionService> {
    use crate::version_check::{
        real_fetcher, FetchConfig, VersionService, DEFAULT_TTL, REFRESH_INTERVAL,
    };
    if !cfg.update_check_enabled {
        return VersionService::disabled();
    }
    let svc = VersionService::new(real_fetcher(FetchConfig::from_config(cfg)), DEFAULT_TTL);
    svc.spawn_periodic(REFRESH_INTERVAL);
    svc
}
