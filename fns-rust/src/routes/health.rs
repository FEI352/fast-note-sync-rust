//! 健康检查与版本端点。

use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};

use crate::code::{res_body, FnsError, SUCCESS};
use crate::state::AppState;

/// `GET /api/health`
///
/// 对齐 Go `HealthResponse`：data 内为 status/version/uptime/database。
/// 探活 SQL 失败时整体降级为 `code=0` 且 status="unhealthy"。
pub async fn check(State(state): State<Arc<AppState>>) -> Json<Value> {
    let db_ok = sqlx::query("SELECT 1").execute(&state.db.main).await.is_ok();
    let data = json!({
        "status": if db_ok { "healthy" } else { "unhealthy" },
        "version": state.cfg().version,
        "uptime": state.uptime_secs(),
        "database": if db_ok { "connected" } else { "error" },
    });
    if db_ok {
        Json(res_body(SUCCESS, Some(data), None))
    } else {
        Json(res_body(0, Some(data), None))
    }
}

/// `GET /api/version`。字段集对齐 Go `dto.VersionDTO`（`internal/dto/app_dto.go:8-24`，
/// 含零值键，审查C P2-3）。
///
/// 前三个字段（`version` / `gitTag` / `buildTime`）来自进程内版本信息；其余 11 个
/// 远端版本检查字段来自 [`crate::version_check::VersionService`] 的**内存快照**：
///
/// - 读路径**从不** await 网络，所以这个端点的延迟与 GitHub/CNB 的可达性无关；
/// - 后台任务每 10 分钟刷新一次（Go `CheckVersionTask.LoopInterval`），缓存 TTL 1 小时；
/// - 断网 / 超时 / 解析失败时快照退化为零值（`false` + 空串 + 空数组），
///   与改造前的返回形态逐字段一致，**不会**返回错误码。
pub async fn version(State(state): State<Arc<AppState>>) -> Result<Json<Value>, FnsError> {
    let mut data = state.version_check.snapshot().to_json();
    // 这三项来自进程内版本变量（Go `handler_version.go:39-41` 的 versionInfo），
    // 与远端拉取无关，保持原样。
    data["version"] = json!(state.cfg().version);
    data["gitTag"] = json!("");
    data["buildTime"] = json!("");
    Ok(Json(res_body(SUCCESS, Some(data), None)))
}
