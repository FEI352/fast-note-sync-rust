//! MCP StreamableHTTP 的会话注册表 + SSE 监听通道。
//!
//! 对齐 Go `mcp_router/mcp.go:252`（`HandleStreamableHTTP` 同时接受 POST / GET / DELETE）
//! 与 `mark3labs/mcp-go v0.56.0` 的 `server/streamable_http.go`：
//! - `handleGet`（`streamable_http.go:739`）：为会话建立 `text/event-stream` 长连接，
//!   通过 `event: message\ndata: <json>\n\n` 推送服务端消息；连接断开即清理监听者
//!   （`defer s.server.UnregisterSession(...)`，`streamable_http.go:770-772`）；
//! - `handleDelete`（`streamable_http.go:919`）：终止会话（`Terminate`，
//!   `streamable_http.go:923`）并清理会话状态（`cleanupSessionState`，
//!   `streamable_http.go:931`），成功返回 HTTP 200（`streamable_http.go:933`）。
//!
//! 这里用 `tokio::sync::broadcast` 作为每会话的消息总线：
//! - 一个会话可有多个 GET 监听者（多设备场景，对齐 Go 的 `activeSessions` 注册）；
//! - POST 处理过程中产生的通知/服务端消息经 [`SessionHub::publish`] 扇出到所有监听者；
//! - [`SessionHub::terminate`] 移除会话并发一个特殊终止哨兵，使所有监听流优雅结束；
//! - DELETE 后会话即失效，后续 POST 沿用 `mcp.rs` 的 `-32001` 恢复语义。
//!
//! 之所以独立成模块而不塞进 `mcp.rs`：
//! 会话状态与传输细节自洽，主战场 `mcp.rs` 只加分支，冲突面最小。

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use tokio::sync::broadcast::{self, Receiver, Sender};

/// SSE 监听通道的容量；满时最旧的未读消息被丢弃（对齐 Go `writeChan := make(chan any, 16)`，
/// `streamable_http.go:786`）。
const CHANNEL_CAPACITY: usize = 16;

type HubMap = tokio::sync::Mutex<HashMap<String, SessionEntry>>;

struct SessionEntry {
    tx: Sender<String>,
    /// 该会话下当前 GET 监听者数量；归零时回收通道。
    listeners: usize,
}

pub struct SessionHub {
    inner: HubMap,
    /// 已终止会话集合（对齐 Go `InsecureStatefulSessionIdManager.terminated`，
    /// `streamable_http.go:1675`）：已终止的 id 不能再次用于 POST/GET。
    terminated: tokio::sync::Mutex<HashSet<String>>,
}

impl SessionHub {
    fn global() -> &'static SessionHub {
        static HUB: OnceLock<SessionHub> = OnceLock::new();
        HUB.get_or_init(|| SessionHub {
            inner: tokio::sync::Mutex::new(HashMap::new()),
            terminated: tokio::sync::Mutex::new(HashSet::new()),
        })
    }

    /// 登记一个新会话（由 `initialize` 调用）。
    pub async fn create(sid: &str) {
        let mut guard = Self::global().inner.lock().await;
        guard.insert(
            sid.to_string(),
            SessionEntry {
                tx: broadcast::channel(CHANNEL_CAPACITY).0,
                listeners: 0,
            },
        );
        Self::global().terminated.lock().await.remove(sid);
    }

    /// 会话是否仍然有效（未被终止、已登记）。
    pub async fn is_active(sid: &str) -> bool {
        Self::global().inner.lock().await.contains_key(sid)
    }

    /// 会话是否已终止。
    pub async fn is_terminated(sid: &str) -> bool {
        Self::global().terminated.lock().await.contains(sid)
    }

    /// 取得会话的订阅端；若会话不存在则按 Go `handleGet` 的语义新建
    /// （`streamable_http.go:757-765`：GET 不校验会话，缺省则 Generate 一个）。
    pub async fn subscribe(sid: &str) -> Receiver<String> {
        let mut guard = Self::global().inner.lock().await;
        let entry = guard.entry(sid.to_string()).or_insert_with(|| SessionEntry {
            tx: broadcast::channel(CHANNEL_CAPACITY).0,
            listeners: 0,
        });
        entry.listeners += 1;
        entry.tx.subscribe()
    }

    /// GET 断开时回收监听者计数；归零则删除会话条目（对齐 Go 的 `defer UnregisterSession`）。
    pub async fn unsubscribe(sid: &str) {
        let mut guard = Self::global().inner.lock().await;
        let remove = if let Some(entry) = guard.get_mut(sid) {
            entry.listeners = entry.listeners.saturating_sub(1);
            entry.listeners == 0
        } else {
            false
        };
        if remove {
            guard.remove(sid);
        }
    }

    /// 向会话的所有 GET 监听者推送一条 JSON-RPC 消息。返回是否投递成功。
    /// 对齐 Go `session.notificationChannel` → `writeChan`（`streamable_http.go:805-817`）。
    pub async fn publish(sid: &str, message: serde_json::Value) -> bool {
        let guard = Self::global().inner.lock().await;
        match guard.get(sid) {
            Some(entry) if entry.listeners > 0 => {
                let text = serde_json::to_string(&message).unwrap_or_else(|_| "{}".to_string());
                match entry.tx.send(text) {
                    Ok(_) => true,
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    /// 终止会话：移除会话条目、记入 terminated、关闭所有监听流（广播退出哨兵）。
    /// 对齐 Go `handleDelete`（`streamable_http.go:919-933`）：Terminate + cleanupSessionState。
    pub async fn terminate(sid: &str) {
        let mut guard = Self::global().inner.lock().await;
        if let Some(entry) = guard.remove(sid) {
            // 发一个特殊哨兵，监听流收到后主动关闭（相当于 Go 的 `session.done`）。
            let _ = entry.tx.send(Self::CLOSE_SENTINEL.to_string());
        }
        drop(guard);
        Self::global().terminated.lock().await.insert(sid.to_string());
    }

    /// 内部哨兵：客户端不应看到此消息。
    const CLOSE_SENTINEL: &'static str = "\u{0}__mcp_session_closed__\u{0}";

    pub fn is_close_sentinel(s: &str) -> bool {
        s == Self::CLOSE_SENTINEL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn subscribe_and_publish_and_terminate() {
        let sid = "mcp-session-transport-test";
        SessionHub::create(sid).await;
        assert!(SessionHub::is_active(sid).await);

        let mut rx = SessionHub::subscribe(sid).await;
        let msg = serde_json::json!({"jsonrpc":"2.0","method":"notifications/test","params":{}});
        assert!(SessionHub::publish(sid, msg.clone()).await);
        let got = rx.recv().await.expect("message");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&got).unwrap(), msg);

        SessionHub::terminate(sid).await;
        assert!(SessionHub::is_terminated(sid).await);
        assert!(!SessionHub::is_active(sid).await);
        let next = rx.recv().await.expect("sentinel");
        assert!(SessionHub::is_close_sentinel(&next));
    }

    #[tokio::test]
    async fn multiple_listeners_receive_same_message() {
        let sid = "mcp-session-transport-multi";
        SessionHub::create(sid).await;
        let mut rx1 = SessionHub::subscribe(sid).await;
        let mut rx2 = SessionHub::subscribe(sid).await;
        SessionHub::publish(sid, serde_json::json!({"n": 1})).await;
        assert_eq!(rx1.recv().await.unwrap(), rx2.recv().await.unwrap());
        SessionHub::unsubscribe(sid).await;
        SessionHub::unsubscribe(sid).await;
        SessionHub::terminate(sid).await;
    }
}
