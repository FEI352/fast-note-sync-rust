//! `GET /api/sync-logs`：同步日志查询（WebGUI 专属）。
//!
//! 逐条对齐 Go：
//! - 路由 `internal/routers/router_api.go:239`（`webguiGroup`）；
//! - 处理器 `internal/routers/api_router/handler_sync_log.go:40-91`：
//!   `BindAndValid` → `GetUID` → vault 名解析 `VaultService.MustGetID` →
//!   `pkgapp.NewPager` → `SyncLogService.List` → `ToResponseList`；
//! - 分页 `pkg/app/pagination.go:17-49`：`page<=0 → 1`、`pageSize<=0 → 10`、
//!   `pageSize>100 → 100`；
//! - 列表外壳 `pkg/app/app.go:72-75` 的 `ListRes{list, pager{page,pageSize,totalRows}}`；
//! - 查询实现与「vault 过滤但 total 不变」的既有行为见 [`crate::sync_log::list`]。
//!
//! 参数（`dto.SyncLogListRequest`，`internal/dto/sync_log_dto.go:12-17`）：
//! `vault`（可选，按 vault 名过滤）、`type`（note/file/setting/folder）、
//! `action`（create/modify/soft_delete/delete/rename/restore），均无 binding 约束，
//! 因此本端点**不会**返回 305。

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::Json;
use serde_json::{json, Value};

use crate::auth::AuthUser;
use crate::code::*;
use crate::service::resolve_vault_id;
use crate::state::AppState;
use crate::webgui::require_webgui;

/// Go `pkg/app/pagination.go:8-12` 的默认配置。
const DEFAULT_PAGE_SIZE: i64 = 10;
const MAX_PAGE_SIZE: i64 = 100;

/// `GET /api/sync-logs`
pub async fn list(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;

    let log_type = q.get("type").cloned().unwrap_or_default();
    let action = q.get("action").cloned().unwrap_or_default();
    let vault = q.get("vault").cloned().unwrap_or_default();

    // Go `handler_sync_log.go:75-84`：vault 名非空时解析成 vault_id（不存在 → 420），
    // 0 表示不按 vault 过滤。
    let vault_id = if vault.is_empty() {
        0
    } else {
        resolve_vault_id(&state, auth.uid, &vault).await?
    };

    // Go `pkgapp.NewPager(c)`：page/pageSize 的夹取规则。
    let page = match q.get("page").and_then(|v| v.trim().parse::<i64>().ok()) {
        Some(p) if p > 0 => p,
        _ => 1,
    };
    let page_size = match q
        .get("pageSize")
        .and_then(|v| v.trim().parse::<i64>().ok())
    {
        Some(s) if s <= 0 => DEFAULT_PAGE_SIZE,
        Some(s) if s > MAX_PAGE_SIZE => MAX_PAGE_SIZE,
        Some(s) => s,
        None => DEFAULT_PAGE_SIZE,
    };

    let page_result = crate::sync_log::list(
        &state, auth.uid, vault_id, &log_type, &action, page, page_size,
    )
    .await?;

    // Go `ToResponseList`：`data = ListRes{list, pager}`，pager 里的 page/pageSize
    // 是**夹取后**的值，totalRows 是不含 vault 过滤的计数。
    Ok(Json(res_body(
        SUCCESS,
        Some(json!({
            "list": page_result.list,
            "pager": {
                "page": page,
                "pageSize": page_size,
                "totalRows": page_result.total_rows,
            },
        })),
        None,
    )))
}
