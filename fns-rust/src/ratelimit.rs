//! 方法级令牌桶限流：对齐 Go `internal/middleware/limiter.go` + `pkg/limiter/`。
//!
//! ## Go 侧的事实（读代码所得，不是推测）
//!
//! - `/api` 整组挂 `middleware.RateLimiter(methodLimiters)`
//!   （`internal/routers/router_api.go:25`，位于 Trace 之后、Lang 之前）。
//! - 桶的键是**请求 URI 去掉 query 后的精确路径**（`pkg/limiter/method_limiter.go:23-31`
//!   的 `MethodLimiter.Key`，`strings.Index(uri, "?")` 截断），因此只有**完全相等**的
//!   路径才会命中；`/api/user/login/`、`/api/user/login/x` 都不命中。
//! - 规则表 `internal/routers/router.go:19-42` 共 4 条：
//!
//!   | Key | FillInterval | Capacity | Quantum |
//!   |---|---|---|---|
//!   | `/auth` | 1s | 10 | 10 |
//!   | `/api/user/login` | 1s | 5 | 1 |
//!   | `/api/share/verify` | 1s | 10 | 1 |
//!   | `/api/share/note` | 1s | 10 | 1 |
//!
//!   其中 `/auth` 这条**没有任何路由**（`RequestURI` 恒以 `/api/` 开头），是 Go 侧的
//!   化石配置；本实现照样登记，只为与 Go 的规则表逐条对齐，行为上永不命中。
//! - 命中且取不到令牌 → `response.ToResponse(code.ErrorTooManyRequests)` 后 `Abort`
//!   （`internal/middleware/limiter.go:18-22`）：**HTTP 200**、`code=303`、`status=false`、
//!   `message` 取 303 码表文案，无 `data`/`details`。
//! - 桶是**进程级全局**的（`pkg/limiter` 里 `map[string]*ratelimit.Bucket` 按路径分桶，
//!   `Key()` 不含 IP/token）。即全站共享一份配额，不是「每 IP 一份」。本实现照抄——
//!   改成按 IP 限流会与生产行为分叉，不在本次对齐范围内。
//!
//! ## 令牌桶语义（`github.com/juju/ratelimit` 的惰性实现）
//!
//! 桶初始满（`availableTokens = capacity`），每过一个 `fillInterval` 补 `quantum` 个令牌，
//! 上限 `capacity`，**没有后台 goroutine**：每次取令牌时才按当前 tick（
//! `elapsed / fillInterval`）补算。
//!
//! 与 Go 一致的两处细节：
//!
//! 1. 桶满时**不推进** `latest_tick`（`adjustavailableTokens` 在满桶时直接 return），
//!    因此「满桶闲置很久 → 连续请求」会在补算时一次性回满（burst 语义）。
//! 2. 取不到 1 个完整令牌即判定被限流（`TakeAvailable(1) == 0`，含只剩 0.5 个令牌的
//!    情况——`takeAvailable` 会取走 0 个并返回 0）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::code::res_body;

/// 被限流时返回的业务码（Go `code.ErrorTooManyRequests`）。
///
/// 同时以 `code::ERR_TOO_MANY_REQUESTS` 暴露，二者必须相等（有测试钉住）。
pub const ERR_TOO_MANY_REQUESTS: i32 = crate::code::ERR_TOO_MANY_REQUESTS;

/// 一条桶规则，字段一一对应 Go `pkg/limiter.BucketRule`。
#[derive(Debug, Clone, Copy)]
pub struct BucketRule {
    /// 精确匹配的请求路径（Go `MethodLimiter.Key` 的产物）。
    pub key: &'static str,
    /// 补充间隔（Go `FillInterval`）。
    pub fill_interval: Duration,
    /// 桶容量（Go `Capacity`）。
    pub capacity: f64,
    /// 每个 `fill_interval` 补的令牌数（Go `Quantum`）。
    pub quantum: f64,
}

/// Go `internal/routers/router.go:19-42` 的规则表，逐条照抄（含永不命中的 `/auth`）。
pub const GO_METHOD_LIMITER_RULES: [BucketRule; 4] = [
    BucketRule {
        key: "/auth",
        fill_interval: Duration::from_secs(1),
        capacity: 10.0,
        quantum: 10.0,
    },
    BucketRule {
        key: "/api/user/login",
        fill_interval: Duration::from_secs(1),
        capacity: 5.0,
        quantum: 1.0,
    },
    BucketRule {
        key: "/api/share/verify",
        fill_interval: Duration::from_secs(1),
        capacity: 10.0,
        quantum: 1.0,
    },
    BucketRule {
        key: "/api/share/note",
        fill_interval: Duration::from_secs(1),
        capacity: 10.0,
        quantum: 1.0,
    },
];

/// 单个令牌桶（`juju/ratelimit` 的惰性语义）。
#[derive(Debug)]
struct Bucket {
    fill_interval: Duration,
    capacity: f64,
    quantum: f64,
    available: f64,
    /// 已经补算到的 tick（`elapsed / fill_interval`，整数）。
    latest_tick: u64,
    started: Instant,
}

impl Bucket {
    fn new(rule: &BucketRule, now: Instant) -> Self {
        Self {
            fill_interval: rule.fill_interval,
            capacity: rule.capacity,
            quantum: rule.quantum,
            // Go `NewBucketWithQuantum`：起手就是满桶。
            available: rule.capacity,
            latest_tick: 0,
            started: now,
        }
    }

    /// 当前时刻的 tick（Go `Bucket.currentTick`：`int64(now.Sub(startTime) / fillInterval)`）。
    fn current_tick(&self, now: Instant) -> u64 {
        let interval = self.fill_interval.as_nanos().max(1) as u64;
        (now.saturating_duration_since(self.started).as_nanos() as u64) / interval
    }

    /// 补算到 `tick`（Go `Bucket.adjustavailableTokens`）。
    fn adjust(&mut self, tick: u64) {
        if self.available >= self.capacity {
            // 满桶不推进 latest_tick：与 Go 相同（见模块文档第 1 点）。
            return;
        }
        if tick > self.latest_tick {
            self.available += (tick - self.latest_tick) as f64 * self.quantum;
            if self.available > self.capacity {
                self.available = self.capacity;
            }
            self.latest_tick = tick;
        }
    }

    /// `TakeAvailable(1) == 1` 的判定（Go `Bucket.TakeAvailable`）。
    fn take_one(&mut self, now: Instant) -> bool {
        self.adjust(self.current_tick(now));
        if self.available < 1.0 {
            // `takeAvailable` 会取走 min(count, available) 个并返回该值；<1 时返回 0。
            return false;
        }
        self.available -= 1.0;
        true
    }
}

/// 按路径分桶的方法级限流器（Go `MethodLimiter`）。
///
/// `Clone` 共享同一份桶（内部 `Arc`），这样 `AppState` 与中间件看到的是同一份配额。
#[derive(Clone, Debug)]
pub struct MethodLimiter {
    buckets: Arc<Mutex<HashMap<&'static str, Bucket>>>,
    /// `false` 时所有请求直接放行（仅供需要规避限流的测试装配使用）。
    enabled: bool,
}

impl Default for MethodLimiter {
    fn default() -> Self {
        Self::with_rules(&GO_METHOD_LIMITER_RULES)
    }
}

impl MethodLimiter {
    /// 用给定规则建限流器（规则顺序即 Go `AddBuckets` 的顺序；重复 key 只保留第一条，
    /// 与 Go `if _, ok := ...; !ok` 的行为一致）。
    pub fn with_rules(rules: &[BucketRule]) -> Self {
        let now = Instant::now();
        let mut map: HashMap<&'static str, Bucket> = HashMap::new();
        for rule in rules {
            map.entry(rule.key).or_insert_with(|| Bucket::new(rule, now));
        }
        Self {
            buckets: Arc::new(Mutex::new(map)),
            enabled: true,
        }
    }

    /// 关闭限流（任何路径都放行）。生产装配**不得**使用。
    pub fn disabled() -> Self {
        Self {
            buckets: Arc::new(Mutex::new(HashMap::new())),
            enabled: false,
        }
    }

    /// 请求路径是否放行。只有命中规则表且令牌耗尽时返回 `false`。
    pub fn allow(&self, path: &str) -> bool {
        if !self.enabled {
            return true;
        }
        let mut guard = self.buckets.lock().expect("ratelimit mutex poisoned");
        match guard.get_mut(path) {
            // Go：没配桶的路径完全不受限（`GetBucket` 未命中即放行）。
            None => true,
            Some(bucket) => bucket.take_one(Instant::now()),
        }
    }
}

/// 限流中间件：命中规则且取不到令牌 → HTTP 200 + `code=303`。
///
/// Go 的这层挂在 Trace 之后、Lang 之前。Rust 侧靠 `routes::router` 里 `.layer(...)` 的
/// 相对顺序保证同样的先后（见 `routes/mod.rs` 的注释），因此：
/// - 303 响应**带** trace 头（Trace 已执行）；
/// - 303 的 `message` 是**英文**（Lang 层尚未生效，码表默认语言为 en），
///   与 Go 的实测量级行为一致（Go 在这一层读的是上一个请求残留的全局 lang，
///   并发下不确定；本实现取确定的默认值，已在交付报告里记为已知的「更严格」差异）。
pub async fn rate_limit_middleware(
    State(limiter): State<MethodLimiter>,
    req: Request,
    next: Next,
) -> Response {
    // Go `MethodLimiter.Key`：RequestURI 去掉 `?` 之后的部分。axum 的 `uri().path()`
    // 已是去掉 query/fragment 的路径，等价。
    if !limiter.allow(req.uri().path()) {
        return (axum::http::StatusCode::OK, Json(res_body(ERR_TOO_MANY_REQUESTS, None, None)))
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(key: &'static str, capacity: f64, quantum: f64) -> BucketRule {
        BucketRule {
            key,
            fill_interval: Duration::from_millis(50),
            capacity,
            quantum,
        }
    }

    #[test]
    fn bucket_starts_full_and_limits_after_capacity() {
        let lim = MethodLimiter::with_rules(&[rule("/x", 3.0, 1.0)]);
        assert!(lim.allow("/x"), "1st");
        assert!(lim.allow("/x"), "2nd");
        assert!(lim.allow("/x"), "3rd");
        assert!(!lim.allow("/x"), "4th must be limited (capacity 3)");
    }

    #[test]
    fn unknown_path_is_never_limited() {
        let lim = MethodLimiter::with_rules(&[rule("/x", 1.0, 1.0)]);
        assert!(lim.allow("/x"));
        assert!(!lim.allow("/x"));
        // 未配置桶的路径完全不受限（Go `GetBucket` 未命中即放行）。
        for _ in 0..50 {
            assert!(lim.allow("/api/other"));
        }
    }

    #[test]
    fn disabled_limiter_allows_everything() {
        let lim = MethodLimiter::disabled();
        for _ in 0..50 {
            assert!(lim.allow("/api/user/login"));
        }
    }

    #[test]
    fn tokens_refill_over_time() {
        let lim = MethodLimiter::with_rules(&[rule("/x", 1.0, 1.0)]);
        assert!(lim.allow("/x"));
        assert!(!lim.allow("/x"), "empty");
        // 一个 fill_interval（50ms）后补 1 个令牌。
        std::thread::sleep(Duration::from_millis(120));
        assert!(lim.allow("/x"), "refilled after a fill interval");
    }

    #[test]
    fn refill_is_capped_at_capacity() {
        let lim = MethodLimiter::with_rules(&[rule("/x", 2.0, 1.0)]);
        assert!(lim.allow("/x"));
        assert!(lim.allow("/x"));
        assert!(!lim.allow("/x"));
        std::thread::sleep(Duration::from_millis(500)); // 10 个间隔
        // 只能补到 capacity=2，不是 10。
        assert!(lim.allow("/x"));
        assert!(lim.allow("/x"));
        assert!(!lim.allow("/x"));
    }

    #[test]
    fn clone_shares_the_same_buckets() {
        let lim = MethodLimiter::with_rules(&[rule("/x", 1.0, 1.0)]);
        let other = lim.clone();
        assert!(lim.allow("/x"));
        assert!(!other.allow("/x"), "clone 必须共享同一份配额");
    }

    #[test]
    fn go_rule_table_matches_upstream() {
        // 逐条钉住 Go `internal/routers/router.go:19-42`。
        let rules: Vec<(&str, u64, f64, f64)> = GO_METHOD_LIMITER_RULES
            .iter()
            .map(|r| (r.key, r.fill_interval.as_secs(), r.capacity, r.quantum))
            .collect();
        assert_eq!(
            rules,
            vec![
                ("/auth", 1, 10.0, 10.0),
                ("/api/user/login", 1, 5.0, 1.0),
                ("/api/share/verify", 1, 10.0, 1.0),
                ("/api/share/note", 1, 10.0, 1.0),
            ]
        );
    }

    #[test]
    fn limit_code_matches_code_table() {
        assert_eq!(ERR_TOO_MANY_REQUESTS, 303);
        assert_eq!(ERR_TOO_MANY_REQUESTS, crate::code::ERR_TOO_MANY_REQUESTS);
    }
}
