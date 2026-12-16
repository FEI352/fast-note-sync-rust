//! fns-rust：Fast Note Sync 服务端（Rust 重写版）。
//!
//! 与上游 Go v3.6.1（`haierkeys/fast-note-sync-service`）对外契约对齐，提供 REST / WS / MCP /
//! Share / OAuth / 附件 / Git 同步等能力，并内嵌 WebGUI 静态资源。
//! 配置项见 [`fns_rust::config::Config`]（环境变量 `FNS_*`），默认监听 `127.0.0.1:18092`。

use std::sync::Arc;

use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::routes;
use fns_rust::state::AppState;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "fns_rust=info,tower_http=warn".into()),
        )
        .init();

    let cfg = Arc::new(Config::from_env().apply_persisted_admin_config());
    let db = Db::init(cfg.clone()).await?;
    let addr = format!("127.0.0.1:{}", cfg.port);

    tracing::info!(
        data_dir = %cfg.data_dir.display(),
        port = cfg.port,
        "fns-rust 启动"
    );

    let state = Arc::new(AppState::new(cfg, db));
    let app = routes::router(state.clone());

    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("监听 {addr}");

    // FTS 索引启动检查：**必须**在后台跑，且在 HTTP 监听已就绪之后才发起。
    // 生产首建/索引丢失时单个 vault 的全量重建实测 19 分钟（9,256 篇 / 423MB），
    // 任何同步等待都会让服务在这段时间内不可用；`spawn_startup_index_check`
    // 只起任务立即返回，检查（枚举 user × vault + COUNT）与重建均在后台。
    fns_rust::fts::spawn_startup_index_check(state.clone());

    axum::serve(listener, app).await?;
    Ok(())
}
