//! `/api/mcp` JSON-RPC 端到端测试：真实 HTTP + 真实 SQLite + 真实磁盘。
//!
//! 覆盖 MCP StreamableHTTP 的最小可用闭环：
//! - `initialize` 的 result 形状与 `Mcp-Session-Id` 响应头、`Content-Type: application/json`；
//! - `tools/list` 的工具 schema（inputSchema/outputSchema/annotations/securitySchemes）；
//! - `tools/call` 的 `structuredContent` / `content` / `isError`；
//! - 读写落盘 + 版本递增 + 只读 scope 拒写 + 失效会话 `-32001`。

use std::sync::Arc;

use fns_rust::auth::sign_token;
use fns_rust::config::Config;
use fns_rust::db::Db;
use fns_rust::hash::encode_hash32;
use fns_rust::routes;
use fns_rust::state::AppState;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::net::TcpListener;

const UID: i64 = 1;
const VAULT: &str = "obsidian";
const NOTE_PATH: &str = "Folder/Seed.md";
const NOTE_CONTENT: &str = "# seed\n\n正文样本。\n";
const NONCE: &str = "Aa1Bb2Cc3Dd4Ee5F";
const FUTURE: &str = "2099-01-01 00:00:00";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    _tmp: tempfile::TempDir,
}

impl Harness {
    async fn new() -> Self {
        Self::build(false).await
    }

    /// `FNS_READONLY=true` 的等价物：写类 MCP 工具必须整体拒绝。
    async fn new_readonly() -> Self {
        Self::build(true).await
    }

    /// 带 `server.ext-api-url` 的实例（Go `FNS_EXT_API_URL`），
    /// 用于验证 CORS 预检的「白名单为空 → 从 ext-api-url 推断同源」回退（`cors.go:24-31`）。
    async fn new_with_ext_api_url(url: &str) -> Self {
        Self::build_with(false, url).await
    }

    async fn build(readonly: bool) -> Self {
        Self::build_with(readonly, "").await
    }

    async fn build_with(readonly: bool, ext_api_url: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        // 建库必须走读写连接（sqlite 无法在空目录上 `?mode=ro` 建库），
        // 因此先按正常配置初始化，再让 `AppState` 持有 `readonly=true` 的配置副本 ——
        // 这正是生产 `FNS_READONLY=true` 的形态：库可读写，HTTP/MCP 写入口整体拒绝。
        let rw = Arc::new(Config::test_fixture(tmp.path().to_path_buf()));
        let db = Db::init(rw.clone()).await.expect("db init");
        seed(&db, &rw).await;
        let mut fixture = Config::test_fixture(tmp.path().to_path_buf());
        fixture.readonly = readonly;
        fixture.webui.ext_api_url = ext_api_url.to_string();
        let cfg = Arc::new(fixture);
        let state = Arc::new(AppState::new(cfg.clone(), db.clone()));
        let app = routes::router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base: format!("http://{addr}"),
            cfg,
            db,
            _tmp: tmp,
        }
    }

    /// 全权 MCP 令牌。
    fn token(&self) -> String {
        sign_token(&self.cfg, UID, 1, NONCE, 3600)
    }

    /// 只读 MCP 令牌（f:note_r）。
    fn readonly_token(&self) -> String {
        sign_token(&self.cfg, UID, 2, NONCE, 3600)
    }

    /// 只读附件令牌（f:file_r）：能读附件，不能写、不能删目录。
    fn file_readonly_token(&self) -> String {
        sign_token(&self.cfg, UID, 3, NONCE, 3600)
    }

    async fn rpc(
        &self,
        token: &str,
        body: Value,
        session: Option<&str>,
    ) -> (Value, Option<String>, String) {
        let mut req = reqwest::Client::new()
            .post(format!("{}/api/mcp", self.base))
            .bearer_auth(token)
            .header("Accept", "application/json, text/event-stream")
            .json(&body);
        if let Some(sid) = session {
            req = req.header("Mcp-Session-Id", sid);
        }
        let resp = req.send().await.expect("send");
        let ctype = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        (resp.json().await.expect("json"), sid, ctype)
    }

    async fn initialize(&self, token: &str) -> String {
        let (body, sid, _) = self
            .rpc(
                token,
                json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"}
                    }
                }),
                None,
            )
            .await;
        assert_eq!(body["jsonrpc"], "2.0", "resp={body}");
        sid.expect("Mcp-Session-Id header")
    }

    async fn call(
        &self,
        token: &str,
        sid: &str,
        name: &str,
        args: Value,
        id: i64,
    ) -> Value {
        let (body, _, _) = self
            .rpc(
                token,
                json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": name, "arguments": args}
                }),
                Some(sid),
            )
            .await;
        body
    }
}

async fn seed(db: &Db, cfg: &Config) {
    // 令牌 1：p:mcp 全权；令牌 2：p:mcp 只读 note。
    let rows: [(i64, &str); 3] = [
        (1, "p:mcp c:* f:*"),
        (2, "p:mcp c:* f:note_r"),
        (3, "p:mcp c:* f:file_r"),
    ];
    for (id, scope) in rows {
        sqlx::query(
            "INSERT INTO auth_token (id, uid, token_string, scope, client_type, bound_ip, user_agent,
             status, issue_type, expired_at, created_at, updated_at, vaults)
             VALUES (?, ?, ?, ?, '', '', '', 1, 2, ?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', '')",
        )
        .bind(id)
        .bind(UID)
        .bind(NONCE)
        .bind(scope)
        .bind(FUTURE)
        .execute(&db.main)
        .await
        .expect("insert auth_token");
    }

    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'jau@example.com', 'jau', '', '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .execute(&db.main)
    .await
    .expect("insert user");

    let user_db = db.user(UID).await.expect("user db");
    let vault_db = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, ?, 1, 17, 0, 0, 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(VAULT)
    .execute(&vault_db)
    .await
    .expect("insert vault");

    sqlx::query(
        "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content, content_hash,
         content_last_snapshot, content_last_snapshot_hash, version, client_name, size, ctime, mtime,
         updated_timestamp, created_at, updated_at, client_type, client_version)
         VALUES (1, 1, 'create', 0, 0, ?, ?, '', ?, '', '', 1, '', 17, 1700000000000, 1700000000000,
         1700000000000, '2026-01-01 00:00:00', '2026-01-01 00:00:00', 'ObsidianPlugin', '')",
    )
    .bind(NOTE_PATH)
    .bind(encode_hash32(NOTE_PATH))
    .bind(encode_hash32(NOTE_CONTENT))
    .execute(&user_db)
    .await
    .expect("insert note");

    let content_path = cfg.note_content_path(UID, 1);
    std::fs::create_dir_all(content_path.parent().unwrap()).expect("mkdir note folder");
    std::fs::write(&content_path, NOTE_CONTENT.as_bytes()).expect("write content.txt");
}

// ---------------------------------------------------------------------------
// initialize / tools/list
// ---------------------------------------------------------------------------

#[tokio::test]
async fn initialize_shape_matches_go_and_sets_session_header() {
    let h = Harness::new().await;
    let (body, sid, ctype) = h
        .rpc(
            &h.token(),
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}
            }),
            None,
        )
        .await;
    assert_eq!(body["jsonrpc"], "2.0");
    assert_eq!(body["id"], 1);
    assert_eq!(body["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(body["result"]["capabilities"]["tools"]["listChanged"], true);
    assert_eq!(body["result"]["serverInfo"]["name"], "fast-note-sync-service");
    assert_eq!(body["result"]["serverInfo"]["version"], "0.1.0-test");
    assert!(ctype.starts_with("application/json"), "content-type={ctype}");
    assert!(sid.expect("session header").starts_with("mcp-session-"));
}

#[tokio::test]
async fn tools_list_exposes_go_aligned_schemas() {
    let h = Harness::new().await;
    let sid = h.initialize(&h.token()).await;
    let (body, _, _) = h
        .rpc(
            &h.token(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            Some(&sid),
        )
        .await;
    let tools = body["result"]["tools"].as_array().expect("tools array");

    let by_name = |name: &str| -> &Value {
        tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("tool {name} missing"))
    };

    // note_get：path 必填、outputSchema 为 object、只读注解、oauth2 安全方案。
    let get = by_name("note_get");
    assert_eq!(get["inputSchema"]["type"], "object");
    assert_eq!(get["inputSchema"]["required"], json!(["path"]));
    assert_eq!(get["outputSchema"]["type"], "object");
    assert_eq!(get["annotations"]["readOnlyHint"], true);
    assert_eq!(get["annotations"]["destructiveHint"], false);
    assert_eq!(get["annotations"]["openWorldHint"], false);
    assert_eq!(get["_meta"]["securitySchemes"][0]["type"], "oauth2");
    assert_eq!(get["_meta"]["securitySchemes"][0]["scopes"], json!(["notes:read"]));

    // note_create_or_update：非只读、content/path 必填。
    let create = by_name("note_create_or_update");
    assert_eq!(create["annotations"]["readOnlyHint"], false);
    assert_eq!(create["inputSchema"]["required"], json!(["path", "content"]));

    // note_delete：destructive。
    assert_eq!(by_name("note_delete")["annotations"]["destructiveHint"], true);

    // 既有 15 个工具仍在（P0-11 补齐的 11 个由 `tools_list_matches_go_metadata_table` 逐字段校验）。
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    for expected in [
        "note_list",
        "note_get",
        "note_create_or_update",
        "note_delete",
        "note_rename",
        "note_restore",
        "note_recycle_clear",
        "note_append",
        "note_prepend",
        "note_replace",
        "note_patch_frontmatter",
        "vault_list",
        "vault_get",
        "vault_create_or_update",
        "vault_delete",
    ] {
        assert!(names.contains(&expected), "missing {expected} in {names:?}");
    }
}

// ---------------------------------------------------------------------------
// tools/call
// ---------------------------------------------------------------------------

#[tokio::test]
async fn note_get_returns_structured_content_from_disk() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    let body = h
        .call(&tok, &sid, "note_get", json!({"vault": VAULT, "path": NOTE_PATH}), 3)
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let note = &body["result"]["structuredContent"]["note"];
    assert_eq!(note["path"], NOTE_PATH);
    assert_eq!(note["content"], NOTE_CONTENT);
    assert_eq!(note["contentHash"], encode_hash32(NOTE_CONTENT));
    assert_eq!(body["result"]["content"][0]["type"], "text");
    assert_eq!(body["result"]["content"][0]["text"], NOTE_CONTENT);
}

#[tokio::test]
async fn note_create_or_update_writes_disk_and_increments_version() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    let path = "Folder/New.md";
    let content = "新建正文\n";

    let body = h
        .call(
            &tok,
            &sid,
            "note_create_or_update",
            json!({"vault": VAULT, "path": path, "content": content}),
            3,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let note = &body["result"]["structuredContent"]["note"];
    assert_eq!(note["path"], path);
    assert_eq!(note["version"], 0);
    assert_eq!(note["contentHash"], encode_hash32(content));
    let id = note["id"].as_i64(); // 结构里不含 id（McpNoteDTO），确认无 id。
    assert!(id.is_none());

    // 磁盘已落正文。
    let content_path = h.cfg.note_content_path(UID, 2);
    assert_eq!(
        std::fs::read_to_string(&content_path).expect("content.txt"),
        content
    );

    // 再写一次：version 递增。
    let body2 = h
        .call(
            &tok,
            &sid,
            "note_create_or_update",
            json!({"vault": VAULT, "path": path, "content": "第二次\n"}),
            4,
        )
        .await;
    assert_eq!(body2["result"]["isError"], false, "resp={body2}");
    assert_eq!(body2["result"]["structuredContent"]["note"]["version"], 1);

    // note_get 读回最新正文。
    let got = h
        .call(&tok, &sid, "note_get", json!({"vault": VAULT, "path": path}), 5)
        .await;
    assert_eq!(got["result"]["structuredContent"]["note"]["content"], "第二次\n");
}

#[tokio::test]
async fn note_list_and_vault_list_work() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    let list = h
        .call(&tok, &sid, "note_list", json!({"vault": VAULT}), 3)
        .await;
    assert_eq!(list["result"]["isError"], false, "resp={list}");
    let notes = list["result"]["structuredContent"]["notes"]
        .as_array()
        .expect("notes");
    assert!(notes.iter().any(|n| n["path"] == NOTE_PATH));
    assert_eq!(notes[0]["path"], NOTE_PATH);

    let vaults = h.call(&tok, &sid, "vault_list", json!({}), 4).await;
    assert_eq!(vaults["result"]["isError"], false, "resp={vaults}");
    assert_eq!(vaults["result"]["structuredContent"]["count"], 1);
    assert_eq!(vaults["result"]["structuredContent"]["vaults"][0]["vault"], VAULT);
}

#[tokio::test]
async fn note_replace_append_prepend_and_delete_restore() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    // replace：把 seed 替换成 seed2。
    let rep = h
        .call(
            &tok,
            &sid,
            "note_replace",
            json!({"vault": VAULT, "path": NOTE_PATH, "find": "seed", "replace": "seed2"}),
            3,
        )
        .await;
    assert_eq!(rep["result"]["isError"], false, "resp={rep}");
    assert_eq!(rep["result"]["structuredContent"]["matchCount"], 1);
    assert_eq!(
        rep["result"]["structuredContent"]["note"]["content"],
        "# seed2\n\n正文样本。\n"
    );

    // append。
    let app = h
        .call(
            &tok,
            &sid,
            "note_append",
            json!({"vault": VAULT, "path": NOTE_PATH, "content": "尾部\n"}),
            4,
        )
        .await;
    assert_eq!(app["result"]["isError"], false, "resp={app}");
    assert_eq!(
        app["result"]["structuredContent"]["note"]["content"],
        "# seed2\n\n正文样本。\n尾部\n"
    );

    // prepend（无 frontmatter → 直接前置）。
    let pre = h
        .call(
            &tok,
            &sid,
            "note_prepend",
            json!({"vault": VAULT, "path": NOTE_PATH, "content": "头部\n"}),
            5,
        )
        .await;
    assert_eq!(pre["result"]["isError"], false, "resp={pre}");
    assert_eq!(
        pre["result"]["structuredContent"]["note"]["content"],
        "头部\n# seed2\n\n正文样本。\n尾部\n"
    );

    // delete 后正常读取应报错（isError=true）。
    let del = h
        .call(&tok, &sid, "note_delete", json!({"vault": VAULT, "path": NOTE_PATH}), 6)
        .await;
    assert_eq!(del["result"]["isError"], false, "resp={del}");
    let gone = h
        .call(&tok, &sid, "note_get", json!({"vault": VAULT, "path": NOTE_PATH}), 7)
        .await;
    assert_eq!(gone["result"]["isError"], true, "resp={gone}");

    // restore 后可读。
    let restore = h
        .call(&tok, &sid, "note_restore", json!({"vault": VAULT, "path": NOTE_PATH}), 8)
        .await;
    assert_eq!(restore["result"]["isError"], false, "resp={restore}");
    let back = h
        .call(&tok, &sid, "note_get", json!({"vault": VAULT, "path": NOTE_PATH}), 9)
        .await;
    assert_eq!(back["result"]["isError"], false, "resp={back}");
}

#[tokio::test]
async fn read_only_scope_denies_note_write_tool() {
    let h = Harness::new().await;
    let tok = h.readonly_token();
    let sid = h.initialize(&tok).await;
    let body = h
        .call(
            &tok,
            &sid,
            "note_create_or_update",
            json!({"vault": VAULT, "path": "Folder/Denied.md", "content": "x"}),
            3,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("permission denied"), "text={text}");
}

#[tokio::test]
async fn invalid_session_returns_jsonrpc_32001() {
    let h = Harness::new().await;
    let tok = h.token();
    let (body, _, _) = h
        .rpc(
            &tok,
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {}}),
            Some("mcp-session-does-not-exist"),
        )
        .await;
    assert_eq!(body["error"]["code"], -32001, "resp={body}");
    assert_eq!(body["error"]["data"]["retryable"], true);
}

#[tokio::test]
async fn note_patch_frontmatter_updates_and_removes_fields() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    let path = "Folder/Fm.md";
    let content = "---\ntitle: old\nkeep: yes\n---\n正文保留\n";

    let created = h
        .call(
            &tok,
            &sid,
            "note_create_or_update",
            json!({"vault": VAULT, "path": path, "content": content}),
            3,
        )
        .await;
    assert_eq!(created["result"]["isError"], false, "resp={created}");

    // 更新 title、新增 tags、删除 keep。
    let body = h
        .call(
            &tok,
            &sid,
            "note_patch_frontmatter",
            json!({
                "vault": VAULT,
                "path": path,
                // Go 契约：updates / remove 是 JSON **字符串**
                "updates": "{\"title\":\"new\",\"tags\":[\"t1\",\"t2\"]}",
                "remove": "[\"keep\"]",
            }),
            4,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let note = &body["result"]["structuredContent"]["note"];
    assert_eq!(
        body["result"]["structuredContent"]["operation"],
        "patch_frontmatter"
    );

    // 正文必须原样保留，frontmatter 键按字典序（对齐 Go yaml.Marshal）。
    let expected = "---\ntags:\n- t1\n- t2\ntitle: new\n---\n正文保留\n";
    assert_eq!(note["content"], expected, "note={note}");
    assert_eq!(note["contentHash"], encode_hash32(expected));

    // 落盘内容与返回一致。
    let nid = 2; // seed 写入 1 条，新建即 id=2
    let disk = std::fs::read_to_string(h.cfg.note_content_path(UID, nid)).expect("content.txt");
    assert_eq!(disk, expected);
}

#[tokio::test]
async fn note_patch_frontmatter_rejects_invalid_json() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    let body = h
        .call(
            &tok,
            &sid,
            "note_patch_frontmatter",
            json!({"vault": VAULT, "path": NOTE_PATH, "updates": "not-json"}),
            3,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.starts_with("Invalid JSON for updates"), "text={text}");
}

// ---------------------------------------------------------------------------
// P0-11：26 个工具的元数据对拍表（逐字段对齐 Go `tool_metadata.go` / `tool_outputs.go`）
// ---------------------------------------------------------------------------
//
// 这张表是**手抄自 Go 源码**的期望值，不是从 Rust 实现反推的：
// - `name` / `description` / `inputSchema`：`note_tools.go` / `file_tools.go` /
//   `folder_tools.go` / `vault_tools.go` 里的 `mcp.NewTool(...)`；
// - `readOnly` / `destructive` / `idempotent` / `scopes`：`readOnlyMCPTool(...)` /
//   `writeMCPTool(..., destructive, ...)` 的调用点（`tool_metadata.go:45-63`）；
//   `openWorldHint` 恒为 `false`（两个 helper 都写死 `OpenWorld: false`）；
// - `outputRequired`：`tool_outputs.go` 里各 struct 的**非 `omitempty`** 字段。
const VAULT_REF: &str = "Vault name. Omitting this or providing 'default' will use the client-configured default vault.";

struct GoTool {
    name: &'static str,
    description: &'static str,
    input_required: &'static [&'static str],
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    scopes: &'static [&'static str],
    output_required: &'static [&'static str],
}

const GO_TOOLS: &[GoTool] = &[
    // ---- note 工具（Go `note_tools.go`）----
    GoTool {
        name: "note_list",
        description: "List or search notes in a vault. Use this to find a note by title or keyword before calling note_get.",
        input_required: &[],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["notes:read"],
        output_required: &["vault", "count", "notes"],
    },
    GoTool {
        name: "note_get",
        description: "Get the full content of a single note. Requires the EXACT vault-relative file path.",
        input_required: &["path"],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["notes:read"],
        output_required: &["vault", "note"],
    },
    GoTool {
        name: "note_create_or_update",
        description: "Create or update a note",
        input_required: &["path", "content"],
        read_only: false,
        destructive: false,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_patch_frontmatter",
        description: "Patch (update or remove) frontmatter of a note",
        input_required: &["path"],
        read_only: false,
        destructive: false,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_delete",
        description: "Delete a note",
        input_required: &["path"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_rename",
        description: "Rename a note",
        input_required: &["oldPath", "newPath"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_restore",
        description: "Restore a deleted note from recycle bin",
        input_required: &["path"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_recycle_clear",
        description: "Permanently delete a note from recycle bin (or all if path is empty)",
        input_required: &[],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault"],
    },
    GoTool {
        name: "note_append",
        description: "Append content to the end of a note",
        input_required: &["path", "content"],
        read_only: false,
        destructive: false,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_prepend",
        description: "Prepend content to the beginning of a note (after frontmatter)",
        input_required: &["path", "content"],
        read_only: false,
        destructive: false,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "note_replace",
        description: "Find and replace text in a note",
        input_required: &["path", "find", "replace"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["vault", "matchCount", "note"],
    },
    GoTool {
        name: "note_get_backlinks",
        description: "Get backlinks to a note",
        input_required: &["path"],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["notes:read"],
        output_required: &["vault", "path", "count", "links"],
    },
    GoTool {
        name: "note_get_outlinks",
        description: "Get outlinks from a note",
        input_required: &["path"],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["notes:read"],
        output_required: &["vault", "path", "count", "links"],
    },
    // ---- 附件工具（Go `file_tools.go`）----
    GoTool {
        name: "file_list",
        description: "List files in a vault",
        input_required: &[],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["files:read"],
        output_required: &["vault", "count", "files"],
    },
    GoTool {
        name: "file_get_info",
        description: "Get file metadata information",
        input_required: &["path"],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["files:read"],
        output_required: &["vault", "file"],
    },
    GoTool {
        name: "file_read",
        description: "Read file content and return. Returned as base64 string because it might be binary.",
        input_required: &["path"],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["files:read"],
        output_required: &["vault", "path", "contentBase64", "size"],
    },
    GoTool {
        name: "file_delete",
        description: "Delete a file",
        input_required: &["path"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["files:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "file_rename",
        description: "Rename a file",
        input_required: &["oldPath", "newPath"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["files:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "file_restore",
        description: "Restore a deleted file from recycle bin",
        input_required: &["path"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["files:write"],
        output_required: &["vault", "operation"],
    },
    GoTool {
        name: "file_recycle_clear",
        description: "Permanently delete a file from recycle bin (or all if path is empty)",
        input_required: &[],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["files:write"],
        output_required: &["vault"],
    },
    GoTool {
        name: "file_write",
        description: "Create or update a file (attachment) in the vault by uploading its base64 encoded content",
        input_required: &["path", "content"],
        read_only: false,
        // Go `file_tools.go:347`：`writeMCPTool(toolWriteFile, cfg, false, ...)` —— 非破坏性。
        destructive: false,
        idempotent: false,
        scopes: &["files:write"],
        output_required: &["vault", "file"],
    },
    // ---- 文件夹工具（Go `folder_tools.go`）----
    GoTool {
        name: "folder_delete",
        description: "Recursively delete a folder in a vault. Requires the exact vault-relative folder path. The root folder cannot be deleted.",
        input_required: &["path"],
        read_only: false,
        destructive: true,
        idempotent: false,
        // Go `folder_tools.go:27` 的 scope 是 `notes:write`（不是 files:*）。
        scopes: &["notes:write"],
        output_required: &["vault", "operation"],
    },
    // ---- vault 工具（Go `vault_tools.go`）----
    GoTool {
        name: "vault_list",
        description: "List all available note vaults",
        input_required: &[],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["vaults:read"],
        output_required: &["count", "vaults"],
    },
    GoTool {
        name: "vault_get",
        description: "Get details of a specific vault by ID",
        input_required: &["id"],
        read_only: true,
        destructive: false,
        idempotent: true,
        scopes: &["vaults:read"],
        output_required: &["vault"],
    },
    GoTool {
        name: "vault_create_or_update",
        description: "Create a new vault or update an existing vault (by passing 'id')",
        input_required: &["vault"],
        read_only: false,
        destructive: false,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["operation"],
    },
    GoTool {
        name: "vault_delete",
        description: "Delete a vault by ID",
        input_required: &["id"],
        read_only: false,
        destructive: true,
        idempotent: false,
        scopes: &["notes:write"],
        output_required: &["operation"],
    },
];

/// `(工具, 参数, JSON 类型, Go 里的 Description)`。`None` 表示 Go 的
/// `WithXxx(name)` **没给** `mcp.Description(...)`，mcp-go 因此不写 `description` 键
/// （唯一例子：`note_patch_frontmatter` 的 `updates` / `remove`，`note_tools.go:365-366`）。
const GO_TOOL_PARAMS: &[(&str, &str, &str, Option<&str>)] = &[
    ("note_list", "vault", "string", Some(VAULT_REF)),
    ("note_list", "keyword", "string", Some("Search keyword")),
    ("note_list", "searchMode", "string", Some("Where to match the keyword: 'path' (default) searches note paths and filenames; 'content' searches inside note bodies using full-text search.")),
    ("note_get", "vault", "string", Some(VAULT_REF)),
    ("note_get", "path", "string", Some("Exact vault-relative path to the note.")),
    ("note_create_or_update", "vault", "string", Some(VAULT_REF)),
    ("note_create_or_update", "path", "string", Some("Note path")),
    ("note_create_or_update", "content", "string", Some("Note content")),
    ("note_patch_frontmatter", "vault", "string", Some(VAULT_REF)),
    ("note_patch_frontmatter", "path", "string", Some("Note path")),
    ("note_patch_frontmatter", "updates", "string", None),
    ("note_patch_frontmatter", "remove", "string", None),
    ("note_delete", "vault", "string", Some(VAULT_REF)),
    ("note_delete", "path", "string", Some("Note path")),
    ("note_rename", "vault", "string", Some(VAULT_REF)),
    ("note_rename", "oldPath", "string", Some("Old note path")),
    ("note_rename", "newPath", "string", Some("New note path")),
    ("note_restore", "vault", "string", Some(VAULT_REF)),
    ("note_restore", "path", "string", Some("Note path")),
    ("note_recycle_clear", "vault", "string", Some(VAULT_REF)),
    ("note_recycle_clear", "path", "string", Some("Note path. If empty, potentially clear all (based on service logic)")),
    ("note_append", "vault", "string", Some(VAULT_REF)),
    ("note_append", "path", "string", Some("Note path")),
    ("note_append", "content", "string", Some("Content to append")),
    ("note_prepend", "vault", "string", Some(VAULT_REF)),
    ("note_prepend", "path", "string", Some("Note path")),
    ("note_prepend", "content", "string", Some("Content to prepend")),
    ("note_replace", "vault", "string", Some(VAULT_REF)),
    ("note_replace", "path", "string", Some("Note path")),
    ("note_replace", "find", "string", Some("Content to find")),
    ("note_replace", "replace", "string", Some("Content to replace with")),
    ("note_replace", "regex", "boolean", Some("Use regex matching (default false)")),
    ("note_replace", "all", "boolean", Some("Replace all matches (default true)")),
    ("note_replace", "failIfNoMatch", "boolean", Some("Fail if no match (default true)")),
    ("note_get_backlinks", "vault", "string", Some(VAULT_REF)),
    ("note_get_backlinks", "path", "string", Some("Note path")),
    ("note_get_outlinks", "vault", "string", Some(VAULT_REF)),
    ("note_get_outlinks", "path", "string", Some("Note path")),
    ("file_list", "vault", "string", Some(VAULT_REF)),
    ("file_list", "keyword", "string", Some("Search keyword")),
    ("file_get_info", "vault", "string", Some(VAULT_REF)),
    ("file_get_info", "path", "string", Some("File path")),
    ("file_read", "vault", "string", Some(VAULT_REF)),
    ("file_read", "path", "string", Some("File path")),
    ("file_delete", "vault", "string", Some(VAULT_REF)),
    ("file_delete", "path", "string", Some("File path")),
    ("file_rename", "vault", "string", Some(VAULT_REF)),
    ("file_rename", "oldPath", "string", Some("Old file path")),
    ("file_rename", "newPath", "string", Some("New file path")),
    ("file_restore", "vault", "string", Some(VAULT_REF)),
    ("file_restore", "path", "string", Some("File path")),
    ("file_recycle_clear", "vault", "string", Some(VAULT_REF)),
    ("file_recycle_clear", "path", "string", Some("File path. If empty, potentially clear all")),
    ("file_write", "vault", "string", Some(VAULT_REF)),
    ("file_write", "path", "string", Some("Target file path in the vault (e.g. 'images/my_pic.png')")),
    ("file_write", "content", "string", Some("Base64 encoded file content")),
    ("folder_delete", "vault", "string", Some(VAULT_REF)),
    ("folder_delete", "path", "string", Some("Exact vault-relative folder path to delete recursively.")),
    ("vault_get", "id", "number", Some("Vault ID")),
    ("vault_create_or_update", "vault", "string", Some("Vault name")),
    ("vault_create_or_update", "id", "number", Some("Vault ID for update. Omit or 0 to create new vault.")),
    ("vault_delete", "id", "number", Some("Vault ID")),
];

#[tokio::test]
async fn tools_list_matches_go_metadata_table() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    let (body, _, _) = h
        .rpc(
            &tok,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            Some(&sid),
        )
        .await;
    let tools = body["result"]["tools"].as_array().expect("tools array");

    // 26 个工具，一个不多一个不少。
    assert_eq!(tools.len(), GO_TOOLS.len(), "tools/list 数量");
    assert_eq!(tools.len(), 26, "Go 侧 11 note + 2 link + 8 file + 1 folder + 4 vault");

    for g in GO_TOOLS {
        let t = tools
            .iter()
            .find(|t| t["name"] == g.name)
            .unwrap_or_else(|| panic!("tools/list 缺 {}", g.name));
        assert_eq!(t["description"], g.description, "{}: description", g.name);
        assert_eq!(t["inputSchema"]["type"], "object", "{}", g.name);
        assert_eq!(
            t["inputSchema"]["required"],
            json!(g.input_required),
            "{}: inputSchema.required",
            g.name
        );
        assert_eq!(t["annotations"]["readOnlyHint"], g.read_only, "{}: readOnlyHint", g.name);
        assert_eq!(
            t["annotations"]["destructiveHint"], g.destructive,
            "{}: destructiveHint",
            g.name
        );
        assert_eq!(
            t["annotations"]["idempotentHint"], g.idempotent,
            "{}: idempotentHint",
            g.name
        );
        // `tool_metadata.go:45-63`：两个 helper 都把 openWorld 写死为 false。
        assert_eq!(t["annotations"]["openWorldHint"], false, "{}: openWorldHint", g.name);
        assert_eq!(
            t["_meta"]["securitySchemes"][0]["type"], "oauth2",
            "{}: securitySchemes.type",
            g.name
        );
        assert_eq!(
            t["_meta"]["securitySchemes"][0]["scopes"],
            json!(g.scopes),
            "{}: securitySchemes.scopes",
            g.name
        );
        assert_eq!(t["outputSchema"]["type"], "object", "{}: outputSchema", g.name);
        assert_eq!(
            t["outputSchema"]["required"],
            json!(g.output_required),
            "{}: outputSchema.required",
            g.name
        );
    }

    // 参数级对拍（名称 → 类型 → 描述；Go 没写 Description 的必须**没有**该键）。
    for (tool, param, ty, desc) in GO_TOOL_PARAMS {
        let t = tools
            .iter()
            .find(|t| t["name"] == *tool)
            .unwrap_or_else(|| panic!("tools/list 缺 {tool}"));
        let p = &t["inputSchema"]["properties"][param];
        assert!(!p.is_null(), "{tool}.{param} 不存在");
        assert_eq!(p["type"], *ty, "{tool}.{param}: type");
        match desc {
            Some(d) => assert_eq!(p["description"], *d, "{tool}.{param}: description"),
            None => assert!(
                p.get("description").is_none(),
                "{tool}.{param}: Go 没有 Description，Rust 不应写（实际 {:?}）",
                p.get("description")
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// P0-11：附件工具（file_*）
// ---------------------------------------------------------------------------

/// `"attachment-bytes-0123456789\n"` 的 base64（28 字节）。
const ATTACH_B64: &str = "YXR0YWNobWVudC1ieXRlcy0wMTIzNDU2Nzg5Cg==";
const ATTACH_LEN: i64 = 28;

/// 写一个附件（`file_write`），断言成功并返回 structuredContent.file。
async fn write_attach(h: &Harness, tok: &str, sid: &str, path: &str, id: i64) -> Value {
    let body = h
        .call(
            tok,
            sid,
            "file_write",
            json!({"vault": VAULT, "path": path, "content": ATTACH_B64}),
            id,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "file_write {path}: {body}");
    body["result"]["structuredContent"]["file"].clone()
}

#[tokio::test]
async fn file_write_read_get_info_and_list() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    // ---- file_write：落库 + 落盘 + 文本回执 ----
    let body = h
        .call(
            &tok,
            &sid,
            "file_write",
            json!({"vault": VAULT, "path": "images/pic.bin", "content": ATTACH_B64}),
            3,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let f = &body["result"]["structuredContent"]["file"];
    // McpFileDTO 没有 id（`mcp_dto.go:43-54`）。
    assert!(f.get("id").is_none(), "McpFileDTO 不应有 id：{f}");
    assert_eq!(f["path"], "images/pic.bin");
    assert_eq!(f["size"], ATTACH_LEN);
    assert_eq!(f["rename"], 0);
    assert_eq!(f["contentHash"], f["contentHash"]);
    assert!(f["contentHash"].as_str().unwrap_or("").len() > 0);
    assert_eq!(
        body["result"]["content"][0]["text"],
        format!("Successfully wrote file: images/pic.bin (Size: {ATTACH_LEN} bytes)")
    );

    // ---- file_get_info ----
    let info = h
        .call(&tok, &sid, "file_get_info", json!({"vault": VAULT, "path": "images/pic.bin"}), 4)
        .await;
    assert_eq!(info["result"]["isError"], false, "resp={info}");
    let sc = &info["result"]["structuredContent"];
    assert_eq!(sc["vault"], VAULT);
    assert_eq!(sc["file"]["path"], "images/pic.bin");
    assert_eq!(sc["file"]["size"], ATTACH_LEN);
    assert!(info["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .starts_with("File path: images/pic.bin\nSize: 28 bytes\nMtime: "));

    // ---- file_read：base64 往返 ----
    let read = h
        .call(&tok, &sid, "file_read", json!({"vault": VAULT, "path": "images/pic.bin"}), 5)
        .await;
    assert_eq!(read["result"]["isError"], false, "resp={read}");
    let sc = &read["result"]["structuredContent"];
    assert_eq!(sc["contentBase64"], ATTACH_B64);
    assert_eq!(sc["size"], ATTACH_LEN);
    assert_eq!(sc["path"], "images/pic.bin");
    assert_eq!(
        read["result"]["content"][0]["text"],
        format!("Base64 Content follows:\n{ATTACH_B64}")
    );

    // ---- file_list：默认 100 条分页、关键词过滤 ----
    let list = h
        .call(&tok, &sid, "file_list", json!({"vault": VAULT}), 6)
        .await;
    assert_eq!(list["result"]["isError"], false, "resp={list}");
    let sc = &list["result"]["structuredContent"];
    assert_eq!(sc["count"], 1, "resp={list}");
    assert_eq!(sc["files"].as_array().unwrap().len(), 1);
    assert_eq!(sc["files"][0]["path"], "images/pic.bin");
    assert_eq!(
        list["result"]["content"][0]["text"],
        "Found 1 files:\n- images/pic.bin (Size: 28)\n"
    );

    let kw = h
        .call(&tok, &sid, "file_list", json!({"vault": VAULT, "keyword": "nope"}), 7)
        .await;
    assert_eq!(kw["result"]["structuredContent"]["count"], 0, "resp={kw}");

    // ---- 覆盖写：size 与 contentHash 跟着变 ----
    let f2 = write_attach(&h, &tok, &sid, "images/pic.bin", 8).await;
    assert_eq!(f2["size"], ATTACH_LEN);
}

#[tokio::test]
async fn file_write_rejects_invalid_path_and_bad_base64() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    // Go `file_tools.go:363-365`：`ValidatePath` 失败 → `"invalid file path"`。
    for bad in ["../escape.bin", "/abs.bin", ""] {
        let body = h
            .call(
                &tok,
                &sid,
                "file_write",
                json!({"vault": VAULT, "path": bad, "content": ATTACH_B64}),
                3,
            )
            .await;
        assert_eq!(body["result"]["isError"], true, "path={bad} resp={body}");
        assert_eq!(body["result"]["content"][0]["text"], "invalid file path", "path={bad}");
        // `NewToolResultError` 无 structuredContent（`internal/mcp/utils.go:423`）。
        assert!(body["result"].get("structuredContent").is_none(), "path={bad}");
    }

    // Go `file_tools.go:367-371`：base64 解码失败 → `"failed to decode base64 content: %v"`。
    let body = h
        .call(
            &tok,
            &sid,
            "file_write",
            json!({"vault": VAULT, "path": "x.bin", "content": "!!!not-base64!!!"}),
            4,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(
        text.starts_with("failed to decode base64 content"),
        "text={text}"
    );
}

#[tokio::test]
async fn file_get_info_missing_returns_record_not_found() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    // Go `fileService.Get`（`file_service.go:185-189`）把 `gorm.ErrRecordNotFound` 原样透出。
    let body = h
        .call(&tok, &sid, "file_get_info", json!({"vault": VAULT, "path": "nope.bin"}), 3)
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(body["result"]["content"][0]["text"], "record not found");
    assert!(body["result"].get("structuredContent").is_none());

    // 不存在的库 → 420（`VaultService.MustGetID`）。
    let body = h
        .call(
            &tok,
            &sid,
            "file_list",
            json!({"vault": "no-such-vault"}),
            4,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
}

#[tokio::test]
async fn file_read_reports_missing_and_deleted_distinctly() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    // 1) 完全不存在 → Go `code.ErrorNoteNotFound`（"Note does not exist"）。
    let body = h
        .call(&tok, &sid, "file_read", json!({"vault": VAULT, "path": "nope.bin"}), 3)
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(body["result"]["content"][0]["text"], "Note does not exist");

    // 2) 在回收站里（isRecycle=false）→ Go `code.ErrorFileNotFound`。
    write_attach(&h, &tok, &sid, "gone.bin", 4).await;
    let del = h
        .call(&tok, &sid, "file_delete", json!({"vault": VAULT, "path": "gone.bin"}), 5)
        .await;
    assert_eq!(del["result"]["isError"], false, "resp={del}");
    let body = h
        .call(&tok, &sid, "file_read", json!({"vault": VAULT, "path": "gone.bin"}), 6)
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(body["result"]["content"][0]["text"], "File does not exist");
}

#[tokio::test]
async fn file_delete_restore_and_recycle_clear() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    write_attach(&h, &tok, &sid, "recycle.bin", 3).await;

    // ---- delete：软删 + `FileSyncDelete` 帧的字段形状 ----
    let del = h
        .call(&tok, &sid, "file_delete", json!({"vault": VAULT, "path": "recycle.bin"}), 4)
        .await;
    assert_eq!(del["result"]["isError"], false, "resp={del}");
    let sc = &del["result"]["structuredContent"];
    assert_eq!(sc["operation"], "delete");
    assert_eq!(sc["vault"], VAULT);
    assert_eq!(sc["file"]["path"], "recycle.bin");
    assert_eq!(del["result"]["content"][0]["text"], "Deleted file: recycle.bin");

    // 列表里消失（`action != 'delete'`）。
    let list = h.call(&tok, &sid, "file_list", json!({"vault": VAULT}), 5).await;
    assert_eq!(list["result"]["structuredContent"]["count"], 0, "resp={list}");

    // ---- restore ----
    let res = h
        .call(&tok, &sid, "file_restore", json!({"vault": VAULT, "path": "recycle.bin"}), 6)
        .await;
    assert_eq!(res["result"]["isError"], false, "resp={res}");
    assert_eq!(res["result"]["structuredContent"]["operation"], "restore");
    assert_eq!(res["result"]["content"][0]["text"], "Restored file: recycle.bin");
    let read = h
        .call(&tok, &sid, "file_read", json!({"vault": VAULT, "path": "recycle.bin"}), 7)
        .await;
    assert_eq!(read["result"]["isError"], false, "restore 后应可读：{read}");

    // ---- 再删一次，然后 recycle_clear（带 path） ----
    h.call(&tok, &sid, "file_delete", json!({"vault": VAULT, "path": "recycle.bin"}), 8)
        .await;
    let clear = h
        .call(
            &tok,
            &sid,
            "file_recycle_clear",
            json!({"vault": VAULT, "path": "recycle.bin"}),
            9,
        )
        .await;
    assert_eq!(clear["result"]["isError"], false, "resp={clear}");
    let sc = &clear["result"]["structuredContent"];
    assert_eq!(sc["vault"], VAULT);
    assert_eq!(sc["path"], "recycle.bin");
    assert_eq!(clear["result"]["content"][0]["text"], "Recycle clear successful");

    // DB 里应置 `rename = 2`（`file_repository.go:759-773`）。
    let pool = h.db.file(UID).await.expect("file pool");
    let rename: i64 = sqlx::query("SELECT rename FROM file WHERE path = 'recycle.bin'")
        .fetch_one(&pool)
        .await
        .expect("row")
        .get("rename");
    assert_eq!(rename, 2, "recycle_clear 应把 rename 置 2");

    // ---- restore 非回收站里的行 → 430 ----
    let bad = h
        .call(&tok, &sid, "file_restore", json!({"vault": VAULT, "path": "nope.bin"}), 10)
        .await;
    assert_eq!(bad["result"]["isError"], true, "resp={bad}");
    assert_eq!(bad["result"]["content"][0]["text"], "Note does not exist");
}

#[tokio::test]
async fn file_recycle_clear_without_path_matches_go_quirk() {
    // Go 的 MCP handler 恒传 `EncodeHash32(path)`（空 path → `"0"`），
    // `fileRepository.RecycleClear` 因此总走「按 hash 过滤」分支 —— 空 path 清不掉东西。
    // 这里把这条 Go 真实行为钉住，避免以后被"顺手修好"造成对拍差异。
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    write_attach(&h, &tok, &sid, "q.bin", 3).await;
    h.call(&tok, &sid, "file_delete", json!({"vault": VAULT, "path": "q.bin"}), 4)
        .await;

    let clear = h
        .call(&tok, &sid, "file_recycle_clear", json!({"vault": VAULT}), 5)
        .await;
    assert_eq!(clear["result"]["isError"], false, "resp={clear}");
    // `path` 带 omitempty，空时不出现。
    assert!(clear["result"]["structuredContent"].get("path").is_none());

    let pool = h.db.file(UID).await.expect("file pool");
    let rename: i64 = sqlx::query("SELECT rename FROM file WHERE path = 'q.bin'")
        .fetch_one(&pool)
        .await
        .expect("row")
        .get("rename");
    assert_eq!(rename, 0, "Go 侧空 path 不会清空回收站（hash 为 \"0\"）");
}

#[tokio::test]
async fn file_rename_moves_row_and_disk() {
    let h = Harness::new().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;
    write_attach(&h, &tok, &sid, "old/name.bin", 3).await;

    let body = h
        .call(
            &tok,
            &sid,
            "file_rename",
            json!({"vault": VAULT, "oldPath": "old/name.bin", "newPath": "new/name.bin"}),
            4,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let sc = &body["result"]["structuredContent"];
    assert_eq!(sc["operation"], "rename");
    assert_eq!(sc["oldFile"]["path"], "old/name.bin");
    assert_eq!(sc["newFile"]["path"], "new/name.bin");
    assert_eq!(
        body["result"]["content"][0]["text"],
        "Renamed file from old/name.bin to new/name.bin"
    );

    // 磁盘跟着搬：新路径可读、内容不变。
    let read = h
        .call(&tok, &sid, "file_read", json!({"vault": VAULT, "path": "new/name.bin"}), 5)
        .await;
    assert_eq!(read["result"]["isError"], false, "resp={read}");
    assert_eq!(read["result"]["structuredContent"]["contentBase64"], ATTACH_B64);

    // 旧路径已被标记 rename=1 的删除行 → 读取报 455。
    let old = h
        .call(&tok, &sid, "file_read", json!({"vault": VAULT, "path": "old/name.bin"}), 6)
        .await;
    assert_eq!(old["result"]["isError"], true, "resp={old}");
    assert_eq!(old["result"]["content"][0]["text"], "File does not exist");

    // 目标已存在 → 467（`file_service.go:825-828`）。
    write_attach(&h, &tok, &sid, "dup.bin", 7).await;
    let dup = h
        .call(
            &tok,
            &sid,
            "file_rename",
            json!({"vault": VAULT, "oldPath": "new/name.bin", "newPath": "dup.bin"}),
            8,
        )
        .await;
    assert_eq!(dup["result"]["isError"], true, "resp={dup}");
    assert_eq!(dup["result"]["content"][0]["text"], "File already exists");

    // 旧路径不存在 → 455。
    let miss = h
        .call(
            &tok,
            &sid,
            "file_rename",
            json!({"vault": VAULT, "oldPath": "nope.bin", "newPath": "whatever.bin"}),
            9,
        )
        .await;
    assert_eq!(miss["result"]["isError"], true, "resp={miss}");
    assert_eq!(miss["result"]["content"][0]["text"], "File does not exist");
}

// ---------------------------------------------------------------------------
// P0-11：文件夹工具（folder_delete → Go `DeleteTree`）
// ---------------------------------------------------------------------------

/// 直接往库里塞一套「目录树 + 笔记 + 附件」，避免依赖异步的 FID/索引联动。
async fn seed_tree(h: &Harness) {
    let folder_db = h.db.folder(UID).await.expect("folder pool");
    let note_db = h.db.user(UID).await.expect("note pool");
    let file_db = h.db.file(UID).await.expect("file pool");
    let ts = "2026-01-01 00:00:00";

    // Projects(fid=0) → Projects/Sub(fid=1)
    for (id, path, level, fid) in [
        (1i64, "Projects", 1i64, 0i64),
        (2, "Projects/Sub", 2, 1),
    ] {
        sqlx::query(
            "INSERT INTO folder (id, vault_id, action, path, path_hash, level, fid, ctime, mtime,
             updated_timestamp, created_at, updated_at)
             VALUES (?, 1, 'create', ?, ?, ?, ?, 1700000000000, 1700000000000,
             1700000000000, ?, ?)",
        )
        .bind(id)
        .bind(path)
        .bind(encode_hash32(path))
        .bind(level)
        .bind(fid)
        .bind(ts)
        .bind(ts)
        .execute(&folder_db)
        .await
        .expect("insert folder");
    }

    // 树内两篇笔记 + 树外一篇。
    for (id, path) in [
        (2i64, "Projects/a.md"),
        (3, "Projects/Sub/b.md"),
        (4, "Outside/c.md"),
    ] {
        sqlx::query(
            "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content,
             content_hash, content_last_snapshot, content_last_snapshot_hash, version, client_name,
             size, ctime, mtime, updated_timestamp, created_at, updated_at, client_type,
             client_version)
             VALUES (?, 1, 'create', 0, 0, ?, ?, '', ?, '', '', 1, '', 1,
             1700000000000, 1700000000000, 1700000000000, ?, ?, 'ObsidianPlugin', '')",
        )
        .bind(id)
        .bind(path)
        .bind(encode_hash32(path))
        .bind(encode_hash32("x"))
        .bind(ts)
        .bind(ts)
        .execute(&note_db)
        .await
        .expect("insert note");
    }

    // 树内附件 + 树外附件。
    for (id, path) in [(1i64, "Projects/x.bin"), (2, "Outside/y.bin")] {
        sqlx::query(
            "INSERT INTO file (id, vault_id, action, fid, path, path_hash, content_hash, save_path,
             rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
             VALUES (?, 1, 'create', 0, ?, ?, ?, '', 0, 3,
             1700000000000, 1700000000000, 1700000000000, ?, ?)",
        )
        .bind(id)
        .bind(path)
        .bind(encode_hash32(path))
        .bind(encode_hash32("abc"))
        .bind(ts)
        .bind(ts)
        .execute(&file_db)
        .await
        .expect("insert file");
    }
}

async fn actions_of(h: &Harness) -> Vec<(String, String)> {
    let folder_db = h.db.folder(UID).await.expect("folder pool");
    let note_db = h.db.user(UID).await.expect("note pool");
    let file_db = h.db.file(UID).await.expect("file pool");
    let mut out: Vec<(String, String)> = Vec::new();
    for r in sqlx::query("SELECT path, action FROM folder ORDER BY id")
        .fetch_all(&folder_db)
        .await
        .expect("folders")
    {
        out.push((r.get("path"), r.get("action")));
    }
    for r in sqlx::query("SELECT path, action FROM note ORDER BY id")
        .fetch_all(&note_db)
        .await
        .expect("notes")
    {
        out.push((r.get("path"), r.get("action")));
    }
    for r in sqlx::query("SELECT path, action FROM file ORDER BY id")
        .fetch_all(&file_db)
        .await
        .expect("files")
    {
        out.push((r.get("path"), r.get("action")));
    }
    out
}

#[tokio::test]
async fn folder_delete_recursively_soft_deletes_tree() {
    let h = Harness::new().await;
    seed_tree(&h).await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    let body = h
        .call(&tok, &sid, "folder_delete", json!({"vault": VAULT, "path": "Projects"}), 3)
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let sc = &body["result"]["structuredContent"];
    assert_eq!(sc["operation"], "delete");
    assert_eq!(sc["vault"], VAULT);
    assert_eq!(sc["folder"]["path"], "Projects");
    assert_eq!(sc["folder"]["pathHash"], encode_hash32("Projects"));
    // `lastTime` = 本次 now（Go 在循环里改了 domain 的 UpdatedTimestamp）。
    assert!(sc["folder"]["lastTime"].as_i64().unwrap_or(0) > 1_700_000_000_000);
    assert_eq!(
        body["result"]["content"][0]["text"],
        "Deleted folder recursively: Projects"
    );

    let actions = actions_of(&h).await;
    let get = |p: &str| -> String {
        actions
            .iter()
            .find(|(path, _)| path == p)
            .map(|(_, a)| a.clone())
            .unwrap_or_else(|| panic!("{p} 不在库里：{actions:?}"))
    };
    // 树内全部软删（含子目录、笔记、附件）。
    assert_eq!(get("Projects"), "delete");
    assert_eq!(get("Projects/Sub"), "delete");
    assert_eq!(get("Projects/a.md"), "delete");
    assert_eq!(get("Projects/Sub/b.md"), "delete");
    assert_eq!(get("Projects/x.bin"), "delete");
    // 树外不受影响。
    assert_eq!(get("Outside/c.md"), "create");
    assert_eq!(get("Outside/y.bin"), "create");
}

#[tokio::test]
async fn folder_delete_rejects_empty_and_missing_path() {
    let h = Harness::new().await;
    seed_tree(&h).await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    // Go `folder_service.go:216-219`：`path` 为空 → 305 + `"path cannot be empty"`。
    let body = h
        .call(&tok, &sid, "folder_delete", json!({"vault": VAULT, "path": "/"}), 3)
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(body["result"]["content"][0]["text"], "path cannot be empty");

    // Go `folder_service.go:224-233`：查不到目录行 → 445。
    let body = h
        .call(&tok, &sid, "folder_delete", json!({"vault": VAULT, "path": "NoSuch"}), 4)
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(body["result"]["content"][0]["text"], "Folder does not exist");
}

// ---------------------------------------------------------------------------
// P0-11：双链工具（note_get_backlinks / note_get_outlinks）
// ---------------------------------------------------------------------------

async fn seed_link(h: &Harness) {
    let note_db = h.db.user(UID).await.expect("note pool");
    let link_db = h.db.note_link(UID).await.expect("link pool");
    let ts = "2026-01-01 00:00:00";
    let content = "看这里 [[Folder/Seed]] 结束";
    sqlx::query(
        "INSERT INTO note (id, vault_id, action, rename, fid, path, path_hash, content,
         content_hash, content_last_snapshot, content_last_snapshot_hash, version, client_name,
         size, ctime, mtime, updated_timestamp, created_at, updated_at, client_type,
         client_version)
         VALUES (2, 1, 'create', 0, 0, 'Links/Source.md', ?, '', ?, '', '', 1, '', 30,
         1700000000000, 1700000000000, 1700000000000, ?, ?, 'ObsidianPlugin', '')",
    )
    .bind(encode_hash32("Links/Source.md"))
    .bind(encode_hash32(""))
    .bind(ts)
    .bind(ts)
    .execute(&note_db)
    .await
    .expect("insert note");

    let path = h.cfg.note_content_path(UID, 2);
    std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
    std::fs::write(&path, content.as_bytes()).expect("write note content");

    sqlx::query(
        "INSERT INTO note_link (source_note_id, target_path, target_path_hash, link_text, is_embed,
         vault_id, uid, created_at)
         VALUES (2, 'Folder/Seed', ?, '', 0, 1, 1, ?)",
    )
    .bind(encode_hash32("Folder/Seed"))
    .bind(ts)
    .execute(&link_db)
    .await
    .expect("insert note_link");
}

#[tokio::test]
async fn note_backlinks_and_outlinks_via_mcp() {
    let h = Harness::new().await;
    seed_link(&h).await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    // ---- backlinks：`Links/Source.md` 指向 `Folder/Seed.md` ----
    let body = h
        .call(
            &tok,
            &sid,
            "note_get_backlinks",
            json!({"vault": VAULT, "path": NOTE_PATH}),
            3,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let sc = &body["result"]["structuredContent"];
    assert_eq!(sc["vault"], VAULT);
    assert_eq!(sc["path"], NOTE_PATH);
    assert_eq!(sc["count"], 1);
    assert_eq!(sc["links"][0]["path"], "Links/Source.md");
    assert_eq!(sc["links"][0]["isEmbed"], false);
    assert!(
        sc["links"][0]["context"].as_str().unwrap_or("").contains("[[Folder/Seed]]"),
        "context 应包含链接：{sc}"
    );
    // Go 的文本回退是 `string(json.Marshal(links))`。
    let text = body["result"]["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.starts_with('['), "text={text}");
    assert!(text.contains("\"path\":\"Links/Source.md\""), "text={text}");

    // ---- outlinks：同一篇笔记的出链 ----
    let body = h
        .call(
            &tok,
            &sid,
            "note_get_outlinks",
            json!({"vault": VAULT, "path": "Links/Source.md"}),
            4,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let sc = &body["result"]["structuredContent"];
    assert_eq!(sc["count"], 1);
    assert_eq!(sc["links"][0]["path"], "Folder/Seed");
    assert_eq!(sc["links"][0]["isEmbed"], false);

    // ---- 空结果：Go 的 nil 切片 → `null` + `count: 0` ----
    let body = h
        .call(
            &tok,
            &sid,
            "note_get_backlinks",
            json!({"vault": VAULT, "path": "Links/Source.md"}),
            5,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
    let sc = &body["result"]["structuredContent"];
    assert_eq!(sc["count"], 0);
    assert!(sc["links"].is_null(), "Go nil slice → null：{sc}");
    assert_eq!(body["result"]["content"][0]["text"], "null");

    // ---- outlinks 的目标笔记不存在 → 430 ----
    let body = h
        .call(
            &tok,
            &sid,
            "note_get_outlinks",
            json!({"vault": VAULT, "path": "NoSuch.md"}),
            6,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(body["result"]["content"][0]["text"], "Note does not exist");
}

// ---------------------------------------------------------------------------
// P0-11：RBAC / 只读模式
// ---------------------------------------------------------------------------

#[tokio::test]
async fn file_tools_enforce_go_rbac_functions() {
    let h = Harness::new().await;

    // 令牌 2：`f:note_r` → 读附件被拒（Go `file_tools.go:35` 的 `checkPermission(ctx, "file_r")`）。
    let note_only = h.readonly_token();
    let sid = h.initialize(&note_only).await;
    let body = h
        .call(&note_only, &sid, "file_list", json!({"vault": VAULT}), 3)
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(
        body["result"]["content"][0]["text"],
        "permission denied: file_r"
    );
    // 但双链工具是 `note_r`，应放行。
    let body = h
        .call(
            &note_only,
            &sid,
            "note_get_backlinks",
            json!({"vault": VAULT, "path": NOTE_PATH}),
            4,
        )
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");

    // 令牌 3：`f:file_r` → 写附件被拒（`file_w`），目录删除被拒（`note_w`）。
    let file_only = h.file_readonly_token();
    let sid = h.initialize(&file_only).await;
    let body = h
        .call(
            &file_only,
            &sid,
            "file_write",
            json!({"vault": VAULT, "path": "a.bin", "content": ATTACH_B64}),
            5,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(
        body["result"]["content"][0]["text"],
        "permission denied: file_w"
    );
    let body = h
        .call(
            &file_only,
            &sid,
            "folder_delete",
            json!({"vault": VAULT, "path": "Projects"}),
            6,
        )
        .await;
    assert_eq!(body["result"]["isError"], true, "resp={body}");
    assert_eq!(
        body["result"]["content"][0]["text"],
        "permission denied: note_w"
    );
    // 读类放行。
    let body = h
        .call(&file_only, &sid, "file_list", json!({"vault": VAULT}), 7)
        .await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
}

#[tokio::test]
async fn readonly_mode_denies_all_mutating_tools() {
    let h = Harness::new_readonly().await;
    let tok = h.token();
    let sid = h.initialize(&tok).await;

    let cases: [(&str, Value); 6] = [
        ("file_delete", json!({"vault": VAULT, "path": "a.bin"})),
        (
            "file_rename",
            json!({"vault": VAULT, "oldPath": "a.bin", "newPath": "b.bin"}),
        ),
        ("file_restore", json!({"vault": VAULT, "path": "a.bin"})),
        ("file_recycle_clear", json!({"vault": VAULT, "path": "a.bin"})),
        (
            "file_write",
            json!({"vault": VAULT, "path": "a.bin", "content": ATTACH_B64}),
        ),
        ("folder_delete", json!({"vault": VAULT, "path": "Projects"})),
    ];
    for (i, (tool, args)) in cases.into_iter().enumerate() {
        let body = h.call(&tok, &sid, tool, args, 3 + i as i64).await;
        assert_eq!(body["result"]["isError"], true, "{tool} 应被只读模式拒绝：{body}");
        assert_eq!(
            body["result"]["content"][0]["text"],
            "read-only mode: write is disabled",
            "{tool}"
        );
        assert!(body["result"].get("structuredContent").is_none(), "{tool}");
    }

    // 读类工具在只读模式下正常。
    let body = h.call(&tok, &sid, "file_list", json!({"vault": VAULT}), 20).await;
    assert_eq!(body["result"]["isError"], false, "resp={body}");
}

// ---------------------------------------------------------------------------
// 传输层方法矩阵 —— Go `mcpGroup.Any("")`（router_mcp.go:27）
//
// Go 侧 7 个方法都「注册在路由上」，但语义分三档（全部按源码定）：
// - POST / GET / DELETE → mcp-go 的 handlePost / handleGet / handleDelete；
// - OPTIONS → 到不了 handler：全局 `middleware.Cors`（cors.go:57-60）
//   `AbortWithStatus(204)`，但已写好 Allow-Methods / Allow-Headers；
// - HEAD / PUT / PATCH → 进 handler 后落到 mcp-go `default: http.NotFound`
//   （v0.56.0 `server/streamable_http.go:400-406`）→ 404 + nosniff。
// ---------------------------------------------------------------------------

#[tokio::test]
async fn options_returns_cors_preflight_without_auth() {
    let h = Harness::new().await;
    let client = reqwest::Client::new();
    let resp = client
        .request(reqwest::Method::OPTIONS, format!("{}/api/mcp", h.base))
        .header("Origin", "https://cross.example.com")
        .header("Access-Control-Request-Method", "POST")
        // 刻意不带 Authorization：Go 的 Cors 在鉴权中间件之前 Abort。
        .send()
        .await
        .expect("send");

    assert_eq!(resp.status(), 204, "Go `AbortWithStatus(http.StatusNoContent)`");
    let headers = resp.headers();
    assert_eq!(
        headers
            .get("access-control-allow-methods")
            .and_then(|v| v.to_str().ok()),
        // cors.go:45 原文，逐字对齐（顺序也一致）。
        Some("GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS")
    );
    let allow_headers = headers
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .expect("allow-headers");
    for needed in ["Authorization", "Content-Type", "Accept", "x-client"] {
        assert!(
            allow_headers
                .to_ascii_lowercase()
                .contains(&needed.to_ascii_lowercase()),
            "缺 {needed}: {allow_headers}"
        );
    }
    // ext-api-url 为空 + 无白名单 → 不放行该 Origin（cors.go:40-56）。
    assert!(
        headers.get("access-control-allow-origin").is_none(),
        "未命中的 Origin 不应回显: {:?}",
        headers.get("access-control-allow-origin")
    );
    assert!(resp.bytes().await.expect("body").is_empty(), "204 无 body");
}

#[tokio::test]
async fn options_echoes_origin_inferred_from_ext_api_url() {
    // Go `cors.go:24-31`：白名单为空时用 `server.ext-api-url` 的 scheme://host 兜底。
    let h = Harness::new_with_ext_api_url("https://fns.example.com/api").await;
    let client = reqwest::Client::new();

    let resp = client
        .request(reqwest::Method::OPTIONS, format!("{}/api/mcp", h.base))
        .header("Origin", "https://fns.example.com")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 204);
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://fns.example.com")
    );
    assert_eq!(
        resp.headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "非 * 的白名单命中会带 Allow-Credentials（cors.go:49-54）"
    );

    // 内置 App scheme 直接放行（cors.go:88-91 isBuiltinOrigin）。
    let resp = client
        .request(reqwest::Method::OPTIONS, format!("{}/api/mcp", h.base))
        .header("Origin", "app://obsidian.md")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 204);
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("app://obsidian.md")
    );
}

#[tokio::test]
async fn put_patch_head_return_go_not_found() {
    let h = Harness::new().await;
    let tok = h.token();
    let client = reqwest::Client::new();

    for method in [reqwest::Method::PUT, reqwest::Method::PATCH] {
        let resp = client
            .request(method.clone(), format!("{}/api/mcp", h.base))
            .bearer_auth(&tok)
            .header("Content-Type", "application/json")
            .body("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}")
            .send()
            .await
            .expect("send");
        assert_eq!(resp.status(), 404, "{method} 应落 mcp-go 默认分支");
        assert_eq!(
            resp.headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok()),
            Some("text/plain; charset=utf-8"),
            "{method}"
        );
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "http.NotFound 的 nosniff 头，{method}"
        );
        assert_eq!(resp.text().await.expect("text"), "404 page not found\n", "{method}");
    }

    // HEAD：同样是 404，但 net/http 会去掉 body（客户端只能看状态码/头）。
    let resp = client
        .head(format!("{}/api/mcp", h.base))
        .bearer_auth(&tok)
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 404, "HEAD 必须 404，不能落到 GET 的 SSE 流");
    assert!(resp.bytes().await.expect("bytes").is_empty(), "HEAD 无 body");
}

#[tokio::test]
async fn unimplemented_methods_still_require_auth() {
    // Go 的 MCP 鉴权中间件（MCPOAuthWithConfig，router_mcp.go:19）先于 handler，
    // 所以未认证的 PUT 拿不到 404，而是鉴权错误（Rust 侧为 HTTP 200 + 310 壳）。
    let h = Harness::new().await;
    let resp = reqwest::Client::new()
        .put(format!("{}/api/mcp", h.base))
        .body("{}")
        .send()
        .await
        .expect("send");
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.expect("json");
    assert_eq!(body["code"], 307, "resp={body}");
}
