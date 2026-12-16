//! WebGUI 零散公开端点。
//!
//! 三个端点的权威来源都在 `internal/routers/router_api.go`：
//!
//! | 端点 | 注册行 | 鉴权 |
//! |---|---|---|
//! | `GET /api/webgui/config` | `:63`（`noAuthWebgui` 组） | 免登录，但 `RequireWebGUI` **第一层**：`x-client`/`?client=` 必须是 `webgui` |
//! | `GET /api/support` | `:75`（`api` 组根） | 完全公开 |
//! | `GET /api/version/probe` | `:117`（`auth` 组） | **需要登录令牌** |
//!
//! ## `/api/webgui/config` 的鉴权为何只有第一层
//!
//! `RequireWebGUI`（`internal/middleware/webgui_auth.go:22-73`）是两层的：
//! 第一层校验请求声明的 client（`:35-40`），第二层校验**服务端令牌属性**
//! （`:46-70`）。但第二层被 `if issueTypeExists` 包住（`:49`），而
//! `token_issue_type` 只由 `UserAuthToken` 中间件写入 gin context。
//! `/api/webgui/config` 挂在**免认证**的 `noAuthWebgui` 组里，没有 token 上下文，
//! 所以**只跑第一层**。
//!
//! 生产实测也印证了这一点：不带任何令牌、只带 `X-Client: webgui` 就返回 200。
//! 因此这里**不能**复用 [`crate::webgui::require_webgui`]（那个函数无条件做第二层，
//! 需要 `AuthUser`）。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::code::*;
use crate::state::AppState;
use crate::trace::TraceId;
use crate::webui_static::support_records_json;

/// 非 WebGUI 客户端文案，逐字节对齐 Go `webgui_auth.go:36-37`。
const DETAIL_CLIENT_ONLY: &str = "This action is restricted to webgui client only";

/// 单源探测超时（上游 `source_selector.go:23` `defaultProbeTimeout = 3s`）。
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// WebGUI 只为探测源预留两个槽位；配置里多余的地址忽略。
const MAX_PROBE_URLS: usize = 2;

/// Go `pkg/app/app.go:211 IsWebGUI` → `:195 GetClientType`：`x-client` 头优先，
/// 缺失回退 `?client=`，再大小写不敏感比较。
///
/// 与 `routes::register::is_webgui` / `routes::oidc::is_webgui` 逻辑相同；那两处是
/// 私有函数且不在本任务的改动范围内，这里独立实现一份。
fn is_webgui(headers: &HeaderMap, q: &HashMap<String, String>) -> bool {
    let h = headers
        .get("x-client")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let client = if h.is_empty() {
        q.get("client").cloned().unwrap_or_default()
    } else {
        h
    };
    client.eq_ignore_ascii_case("webgui")
}

/// `GET /api/webgui/config`（Go `router_api.go:63` → `handler_admin_control.go:60-73`）。
///
/// 返回 `dto.AdminWebGUIConfig`（`internal/dto/admin_dto.go:7-11`）：
/// `{fontSet, registerIsEnable, ftsBleveEnabled}`。
pub async fn webgui_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    if !is_webgui(&headers, &q) {
        return Err(FnsError::with_details(
            ERR_AUTH_TOKEN_CLIENT_RESTRICTED,
            DETAIL_CLIENT_ONLY,
        ));
    }
    let register_is_enable = is_register_enabled(&state).await;
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "fontSet": state.cfg().webui.font_set,
            "registerIsEnable": register_is_enable,
            "ftsBleveEnabled": state.cfg().webui.fts_bleve_enabled,
        })),
        None,
    )))
}

/// Go `user_service.go:449-466 IsRegisterEnabled`。
///
/// 与 `routes::register::is_register_enabled` 同逻辑（那处为私有函数）。
async fn is_register_enabled(state: &AppState) -> bool {
    if !state.cfg().register_is_enable {
        return false;
    }
    // `admin-uid == 0`：仅当库内没有未删除用户时放行（Go `GetAllUIDs` 叠
    // `is_deleted = 0`）。Go 侧查询出错时 `err == nil` 不成立 → 继续放行。
    if state.cfg().admin_uid == 0 {
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user WHERE is_deleted = 0")
            .fetch_one(&state.db.main)
            .await;
        if let Ok(n) = count {
            if n > 0 {
                return false;
            }
        }
    }
    true
}

/// `pkg/app/app.go:47-54` `SupportRecord`。
#[derive(Debug, Clone, Deserialize)]
struct SupportRecord {
    #[serde(default)]
    time: String,
    #[serde(default)]
    item: String,
    #[serde(default)]
    amount: String,
    #[serde(default)]
    unit: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    name: String,
}

/// `GET /api/support`（Go `router_api.go:75` → `handler_version.go:103-121`）。
///
/// 数据来自嵌入的 `docs/Support.{lang}.json`（Go `main.go:10` `//go:embed docs`
/// → `internal/app/app.go:414-455` `loadSupportRecords`）。
pub async fn support(
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    let lang = q
        .get("lang")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let lang = if lang.is_empty() {
        "en".to_string()
    } else {
        lang
    };

    let sort_by = q.get("sortBy").cloned().unwrap_or_default();
    let sort_order = {
        let s = q.get("sortOrder").cloned().unwrap_or_default();
        if s.is_empty() {
            "desc".to_string()
        } else {
            s
        }
    };

    let page = get_page(q.get("page"));
    let page_size = get_page_size(q.get("pageSize"));

    let raw = support_records_json(&lang).unwrap_or_else(|| "[]".to_string());
    let records: Vec<SupportRecord> = serde_json::from_str(&raw).unwrap_or_default();

    let (list, total) = page_records(records, &sort_by, &sort_order, page, page_size);

    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "list": list,
            "pager": {"page": page, "pageSize": page_size, "totalRows": total},
        })),
        None,
    )))
}

/// Go `internal/app/app.go:478-565 GetSupportRecordsPage`。
fn page_records(
    records: Vec<SupportRecord>,
    sort_by: &str,
    sort_order: &str,
    page: i64,
    page_size: i64,
) -> (Vec<Value>, i64) {
    // `amount_3m` / `amount_6m` 都按 amount 排，且**都**只保留近 3 个月
    // （Go `:495-505` 对两个值共用同一个 `threeMonthsAgo`——这是 Go 侧的已知瑕疵，
    //  `amount_6m` 实际行为等同 `amount_3m`；这里如实复刻，不做「修正」）。
    let mut filtered: Vec<SupportRecord> = if sort_by == "amount_3m" || sort_by == "amount_6m" {
        let now = chrono::Utc::now();
        let cutoff = now
            .checked_sub_months(chrono::Months::new(3))
            .unwrap_or(now);
        records
            .into_iter()
            .filter(|r| match parse_support_time(&r.time) {
                Some(t) => t > cutoff,
                None => false,
            })
            .collect()
    } else {
        records
    };

    // Go `:510-514`：`unit` 大写为 `USD` 时改写成 `$` 展示。
    for r in filtered.iter_mut() {
        if r.unit.eq_ignore_ascii_case("USD") {
            r.unit = "$".to_string();
        }
    }

    let total = filtered.len() as i64;
    if total == 0 {
        return (Vec::new(), 0);
    }

    let actual_sort_by = if sort_by == "amount_3m" || sort_by == "amount_6m" {
        "amount"
    } else {
        sort_by
    };

    if !actual_sort_by.is_empty() {
        let is_desc = sort_order.eq_ignore_ascii_case("desc");
        filtered.sort_by(|a, b| compare_records(a, b, actual_sort_by, is_desc));
    }

    let offset = (page - 1) * page_size;
    let offset = offset.max(0);
    if offset >= total {
        return (Vec::new(), total);
    }
    let end = (offset + page_size).min(total);

    let list = filtered[offset as usize..end as usize]
        .iter()
        .map(|r| {
            json!({
                "time": r.time,
                "item": r.item,
                "amount": r.amount,
                "unit": r.unit,
                "message": r.message,
                "name": r.name,
            })
        })
        .collect();
    (list, total)
}

/// Go `app.go:520-550` 的比较函数。
///
/// 逐条复刻，但把 Go 的 `if isDesc { return !less }` 换成严格反向比较：
/// Go 的 `!less` 在**相等**时返回 `true`，破坏了严格弱序（Go 的
/// `sort.SliceStable` 容忍这种不一致，会把相等元素顺序反转；Rust 的 `sort_by`
/// 在 Rust 1.81+ 对非全序比较函数会 panic）。对**不相等**的元素两者输出一致，
/// 差别只在相等元素的相对顺序，前端展示无可见差异。
fn compare_records(
    a: &SupportRecord,
    b: &SupportRecord,
    sort_by: &str,
    is_desc: bool,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match sort_by {
        "amount" => {
            let va = cny_value(&a.amount, &a.unit);
            let vb = cny_value(&b.amount, &b.unit);
            if va == vb {
                // Go `:531-533`：金额相等时**直接**返回 `a.Time > b.Time`，
                // 完全绕过 `isDesc`（即无论如何都是时间降序）。如实复刻。
                return b.time.cmp(&a.time);
            }
            let ord = va.partial_cmp(&vb).unwrap_or(Ordering::Equal);
            if is_desc {
                ord.reverse()
            } else {
                ord
            }
        }
        "name" => ordered(&a.name, &b.name, is_desc),
        "item" => ordered(&a.item, &b.item, is_desc),
        // "time" 与默认分支都按 time 字符串比较（Go `:544-546`）。
        _ => ordered(&a.time, &b.time, is_desc),
    }
}

fn ordered(a: &str, b: &str, is_desc: bool) -> std::cmp::Ordering {
    let ord = a.cmp(b);
    if is_desc {
        ord.reverse()
    } else {
        ord
    }
}

/// Go `app.go:467-474 getCNYValue`：`USD`/`$` 按 6.81 折算成人民币。
fn cny_value(amount: &str, unit: &str) -> f64 {
    let v: f64 = amount.trim().parse().unwrap_or(0.0);
    if unit.eq_ignore_ascii_case("USD") || unit == "$" {
        return v * 6.81;
    }
    v
}

/// Go 布局 `2006/01/02 15:04:05`（`app.go:501`，无时区 → 解析为 UTC）。
fn parse_support_time(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::NaiveDateTime::parse_from_str(s.trim(), "%Y/%m/%d %H:%M:%S")
        .ok()
        .map(|n| n.and_utc())
}

/// `pkg/app/pagination.go:19-25 GetPage`：`<= 0` → 1。
fn get_page(v: Option<&String>) -> i64 {
    match v.and_then(|s| s.trim().parse::<i64>().ok()) {
        Some(p) if p > 0 => p,
        _ => 1,
    }
}

/// `pkg/app/pagination.go:29-39 GetPageSize`：`<= 0` → 10，`> 100` → 100。
fn get_page_size(v: Option<&String>) -> i64 {
    match v.and_then(|s| s.trim().parse::<i64>().ok()) {
        Some(n) if n > 0 => n.min(100),
        _ => 10,
    }
}

/// `GET /api/version/probe`（上游 `router_api.go:117` → `handler_version.go:69-88`）。
///
/// **需要登录令牌**（`auth` 组，`router_api.go:96` 的 `UserAuthTokenWithConfig`）。
/// 返回 `dto.SourceProbeDTO`（`internal/dto/app_dto.go:46-51`）：
/// `{github:{ok,latencyMs}, cnb:{ok,latencyMs}, recommended, selectedMode}`。
///
/// ## 探测目标已经变成**可配置的自家渠道**
///
/// 上游实现里 `GITHUB_PROBE_URL` / `CNB_PROBE_URL` 是写死的上游仓库地址；本 fork 不再
/// 指向上游，也不再保留上游的 CNB 渠道，改为读
/// [`crate::config::Config::update_probe_urls`]
/// （`FNS_UPDATE_PROBE_URLS`，逗号分隔）：
///
/// - **0 个** → 完全不探测、一个请求也不发。两个槽位回 `{ok:false, latencyMs:0}`，
///   `recommended` 为空串（WebGUI 的前端把空串当「无推荐」，会隐藏推荐按钮，不会崩）；
/// - **1 个** → 占用 `github` 槽位；
/// - **2 个** → 依次占用 `github` / `cnb` 槽位。
///
/// DTO 的槽名保持 `github` / `cnb` 只是为了**不弄坏已发布的 WebGUI**；它们现在的语义是
/// 「第 1 个 / 第 2 个配置的更新源」，与 GitHub/CNB 本身再无耦合。
pub async fn version_probe(
    State(state): State<Arc<AppState>>,
    _auth: AuthUser,
    Extension(TraceId(_trace_id)): Extension<TraceId>,
) -> FnsResult<Json<Value>> {
    let urls: Vec<String> = state
        .cfg()
        .update_probe_urls
        .iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .take(MAX_PROBE_URLS)
        .collect();

    // 列表为空 → 不探测（不发任何请求）。
    let (github, cnb) = match urls.as_slice() {
        [] => (None, None),
        [one] => (Some(probe_one(one).await), None),
        [a, b] => {
            let (ga, ca) = tokio::join!(probe_one(a), probe_one(b));
            (Some(ga), Some(ca))
        }
        _ => unreachable!("take(MAX_PROBE_URLS) 保证不超 2 个"),
    };

    // `recommended` 只会在**确实可达**的槽位里选；一个都不达就回空串（无推荐）。
    let recommended = match (github, cnb) {
        (None, _) => "",
        (Some(g), None) => {
            if g.0 {
                "github"
            } else {
                ""
            }
        }
        (Some(g), Some(c)) => {
            if g.0 && c.0 {
                if pick_source(g, c) {
                    "github"
                } else {
                    "cnb"
                }
            } else if g.0 {
                "github"
            } else if c.0 {
                "cnb"
            } else {
                ""
            }
        }
    };

    let github = github.unwrap_or((false, 0));
    let cnb = cnb.unwrap_or((false, 0));
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "github": {"ok": github.0, "latencyMs": github.1},
            "cnb": {"ok": cnb.0, "latencyMs": cnb.1},
            "recommended": recommended,
            "selectedMode": state.cfg().webui.pull_source,
        })),
        None,
    )))
}

/// 上游 `source_selector.go:225-241 probeOne`：HEAD 请求，状态码 `< 500` 视为可达。
///
/// 返回 `(ok, latencyMs)`。上游用 `http.Client{Timeout: 3s}`，这里同。
async fn probe_one(url: &str) -> (bool, i64) {
    let client = match reqwest::Client::builder().timeout(PROBE_TIMEOUT).build() {
        Ok(c) => c,
        Err(_) => return (false, 0),
    };
    let start = Instant::now();
    match client.head(url).send().await {
        Ok(resp) => {
            let latency = start.elapsed().as_millis() as i64;
            (resp.status().as_u16() < 500, latency)
        }
        Err(_) => (false, start.elapsed().as_millis() as i64),
    }
}

/// Go `source_selector.go:196-221 pickSource` 的阈值策略：
/// 1. 仅一源可达 → 选它；
/// 2. 两源都不可达 → 默认 GitHub；
/// 3. 双可达 → 仅当慢方 ≥ 2× 快方 **且** ≥ 200ms 才切到快方，否则保持 GitHub。
fn pick_source(g: (bool, i64), c: (bool, i64)) -> bool {
    const FACTOR: f64 = 2.0;
    const FLOOR: i64 = 200;
    match (g.0, c.0) {
        (true, false) => true,
        (false, true) => false,
        (false, false) => true,
        _ => {
            let (mut fast, mut slow) = (g.1, c.1);
            let mut slow_is_github = false;
            if c.1 < g.1 {
                fast = c.1;
                slow = g.1;
                slow_is_github = true;
            }
            if slow >= FLOOR && (slow as f64) >= FACTOR * (fast as f64) {
                !slow_is_github
            } else {
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_source_thresholds() {
        // 仅一源可达
        assert!(pick_source((true, 300), (false, 0)));
        assert!(!pick_source((false, 0), (true, 300)));
        // 双不可达 → 默认 GitHub
        assert!(pick_source((false, 0), (false, 0)));
        // 双可达但差距不到阈值 → 保持 GitHub
        assert!(pick_source((true, 100), (true, 150)));
        // 双可达，CNB 快 3 倍且慢方 ≥200ms → 切 CNB
        assert!(!pick_source((true, 900), (true, 300)));
        // 双可达，GitHub 快 3 倍且慢方 ≥200ms → 保持 GitHub
        assert!(pick_source((true, 300), (true, 900)));
    }

    #[test]
    fn page_size_clamps() {
        assert_eq!(get_page_size(None), 10);
        assert_eq!(get_page_size(Some(&"0".to_string())), 10);
        assert_eq!(get_page_size(Some(&"500".to_string())), 100);
        assert_eq!(get_page_size(Some(&"7".to_string())), 7);
        assert_eq!(get_page(None), 1);
        assert_eq!(get_page(Some(&"-2".to_string())), 1);
        assert_eq!(get_page(Some(&"3".to_string())), 3);
    }

    #[test]
    fn cny_conversion() {
        assert!((cny_value("10", "USD") - 68.1).abs() < 1e-9);
        assert!((cny_value("10", "$") - 68.1).abs() < 1e-9);
        assert!((cny_value("10", "CNY") - 10.0).abs() < 1e-9);
        assert_eq!(cny_value("bad", "CNY"), 0.0);
    }

    #[test]
    fn support_sort_desc_by_amount() {
        let recs = vec![
            SupportRecord {
                time: "2026/01/01 00:00:00".into(),
                item: "a".into(),
                amount: "1".into(),
                unit: "CNY".into(),
                message: String::new(),
                name: "x".into(),
            },
            SupportRecord {
                time: "2026/01/02 00:00:00".into(),
                item: "b".into(),
                amount: "5".into(),
                unit: "CNY".into(),
                message: String::new(),
                name: "y".into(),
            },
        ];
        let (list, total) = page_records(recs, "amount", "desc", 1, 10);
        assert_eq!(total, 2);
        assert_eq!(list[0]["amount"], "5");
    }
}
