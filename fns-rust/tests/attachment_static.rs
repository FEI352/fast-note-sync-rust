//! `GET /attachments/:uid/:vault/*filepath`（附件模拟静态访问入口）集成测试。
//!
//! 权威来源：Go `internal/routers/router_static.go:53-164`。每个断言标注对照行号。
//!
//! 独立测试文件（不复用其它 Harness），真实 HTTP + 真实 SQLite 分库 + 真实磁盘布局
//! （`vault/u_<uid>/file/f_<id>/file.dat`，见 `internal/dao/dao_helper.go:22-25`）。
//!
//! 覆盖：
//! - 正常取文件：200 + 字节一致 + `Content-Type`（按 **DB 行路径**后缀，不是请求后缀）
//!   + `Cache-Control` + `ETag` + `Last-Modified` + `Accept-Ranges`；
//! - `Range` → 206 + `Content-Range`；越界 → 416 + `bytes */<size>`；
//! - `If-None-Match` → 304、`If-Modified-Since` → 304；
//! - 路径穿越（含 `%2e%2e` 编码形态、裸 `..` 原始报文）→ 404 且不泄露内容；
//! - 符号链接逃逸 → 404（Go 侧无此防护，本实现加的第二道门）；
//! - 不存在 uid / vault / 文件、后缀不在白名单、未启用、白名单为空 → 404；
//! - 中文名 / 子目录 / 后缀大小写；
//! - 只读模式（`FNS_READONLY`）下照常服务。

use std::sync::Arc;

use fns_rust::config::{AttachmentStaticConfig, Config};
use fns_rust::db::Db;
use fns_rust::hash::encode_hash32;
use fns_rust::routes;
use fns_rust::state::AppState;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const UID: i64 = 1;
const VAULT: &str = "obsidian";
/// 一张最小的合法 PNG（1x1 透明），用于「字节一致」断言。
const PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, // signature
    0x00, 0x00, 0x00, 0x0d, b'I', b'H', b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, b'I', b'D', b'A',
    b'T', 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
    0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82,
];

/// `mtime` 固定值，便于断言 `Last-Modified`。
const MTIME_MS: i64 = 1_700_000_000_000;
const MTIME_HTTP: &str = "Tue, 14 Nov 2023 22:13:20 GMT";

struct Harness {
    base: String,
    cfg: Arc<Config>,
    db: Db,
    data_dir: std::path::PathBuf,
    _tmp: tempfile::TempDir,
}

impl Harness {
    /// 默认夹具：白名单 `uid=1 → ["obsidian"]`，后缀 `.png/.jpg`，与 Go 的 yaml 等价：
    /// ```yaml
    /// attachment-static:
    ///   is-enable: true
    ///   allowed-vaults: { "1": ["obsidian"] }
    ///   allowed-types: [".png", ".jpg"]
    /// ```
    async fn new() -> Self {
        Self::with(
            |mut c| {
                c.attachment_static = enabled_config();
                c
            },
            false,
        )
        .await
    }

    async fn with(patch: impl FnOnce(Config) -> Config, readonly: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().to_path_buf();
        // 1. `Db` **必须**用读写配置初始化：`readonly=true` 时 `db.rs:274-283` 不执行任何
        //    schema DDL，表都建不出来。与 `tests/file.rs::readonly_gate` 同一手法：
        //    `AppState.cfg.readonly` 只作为写路径门禁，库里仍是读写句柄。
        let base = patch(Config::test_fixture(data_dir.clone()));
        let db = Db::init(Arc::new(base.clone())).await.expect("db init");
        seed(&db).await;
        // 2. 服务用带 readonly 标记的配置。
        let mut c = base;
        c.readonly = readonly;
        let cfg = Arc::new(c);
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
            data_dir,
            _tmp: tmp,
        }
    }

    /// 直接落一行 `file` + 一个 `f_<id>/file.dat`，返回行 id。
    ///
    /// 走 DB/磁盘而不是 `POST /api/file`，这样能固定 `mtime`、也能造出
    /// 「磁盘上有文件但行已删」「行在但文件是符号链接」这类生产上会遇到的形态。
    async fn put_file(&self, db_path: &str, bytes: &[u8], action: &str) -> i64 {
        let pool = self.db.file(UID).await.expect("file db");
        let res = sqlx::query(
            "INSERT INTO file (vault_id, action, fid, path, path_hash, content_hash, save_path,
             rename, size, ctime, mtime, updated_timestamp, created_at, updated_at)
             VALUES (1, ?, 0, ?, ?, ?, '', 0, ?, ?, ?, ?, '2026-01-01 00:00:00',
             '2026-01-01 00:00:00')",
        )
        .bind(action)
        .bind(db_path)
        .bind(encode_hash32(db_path))
        .bind(fns_rust::hash::encode_hash32_bytes(bytes))
        .bind(bytes.len() as i64)
        .bind(MTIME_MS)
        .bind(MTIME_MS)
        .bind(MTIME_MS)
        .execute(&pool)
        .await
        .expect("insert file");
        let id = res.last_insert_rowid();

        let dat = self.data_dir.join("vault").join("u_1").join("file").join(format!("f_{id}")).join("file.dat");
        std::fs::create_dir_all(dat.parent().expect("parent")).expect("mkdir");
        std::fs::write(&dat, bytes).expect("write dat");
        id
    }

    async fn get(&self, path: &str) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
        self.get_with(path, &[]).await
    }

    async fn get_with(
        &self,
        path: &str,
        extra: &[(&str, &str)],
    ) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
        let mut req = reqwest::Client::new().get(format!("{}{}", self.base, path));
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.expect("send");
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let body = resp.bytes().await.expect("bytes").to_vec();
        (status, headers, body)
    }

    /// 绕开 reqwest/url 的 dot-segment 规范化，直接写原始 HTTP 报文，
    /// 用来验证「裸 `..` 路径」在服务端也被拒（url crate 会在客户端就把 `..` 抹掉）。
    async fn raw_get(&self, raw_path: &str) -> u16 {
        let addr = self.base.trim_start_matches("http://").to_string();
        let mut s = TcpStream::connect(addr.as_str()).await.expect("connect");
        let req = format!(
            "GET {raw_path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read");
        let text = String::from_utf8_lossy(&buf);
        text.split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or_else(|| panic!("bad raw response: {}", &text[..text.len().min(120)]))
    }
}

fn enabled_config() -> AttachmentStaticConfig {
    AttachmentStaticConfig {
        is_enable: true,
        allowed_vaults: [("1".to_string(), vec![VAULT.to_string()])]
            .into_iter()
            .collect(),
        allowed_types: vec![".png".to_string(), ".jpg".to_string()],
    }
}

fn header<'a>(h: &'a reqwest::header::HeaderMap, name: &str) -> String {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

async fn seed(db: &Db) {
    sqlx::query(
        "INSERT INTO user (uid, email, username, password, salt, token, avatar, is_deleted,
         updated_at, created_at) VALUES (?, 'a@example.com', 'a', '', '', '', '', 0,
         '2026-01-01 00:00:00', '2026-01-01 00:00:00')",
    )
    .bind(UID)
    .execute(&db.main)
    .await
    .expect("insert user");

    let vault_db = db.vault(UID).await.expect("vault db");
    sqlx::query(
        "INSERT INTO vault (id, vault, note_count, note_size, file_count, file_size, is_deleted,
         created_at, updated_at) VALUES (1, ?, 0, 0, 0, 0, 0, '2026-01-01 00:00:00',
         '2026-01-01 00:00:00')",
    )
    .bind(VAULT)
    .execute(&vault_db)
    .await
    .expect("insert vault");
}

// ---------------------------------------------------------------------------
// 正常路径
// ---------------------------------------------------------------------------

/// `GET /attachments/1/obsidian/photo.png` → 200 + 字节一致。
///
/// 头逐条对照 Go `router_static.go:154-163` + `http.ServeContent`：
/// - `Content-Type` 取 **DB 行** `path` 的后缀（`file_service.go:712-717`）；
/// - `Cache-Control` 逐字节同 `:156-158`；
/// - `ETag` = `content_hash`（`file_service.go:719-723`）；
/// - `Last-Modified` / `Accept-Ranges` 由 `ServeContent` 加；
/// - **没有** `Content-Disposition`（`ServeContent` 不设）。
#[tokio::test]
async fn serves_file_with_go_headers() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "create").await;

    let (status, headers, body) = h.get("/attachments/1/obsidian/photo.png").await;
    assert_eq!(status, 200, "正常取文件应 200");
    assert_eq!(body, PNG, "字节必须一致（静态流，不是 JSON 外壳）");
    assert_eq!(header(&headers, "content-type"), "image/png");
    assert_eq!(
        header(&headers, "cache-control"),
        "public, s-maxage=31536000, max-age=31536000, must-revalidate"
    );
    assert_eq!(
        header(&headers, "etag"),
        fns_rust::hash::encode_hash32_bytes(PNG)
    );
    assert_eq!(header(&headers, "last-modified"), MTIME_HTTP);
    assert_eq!(header(&headers, "accept-ranges"), "bytes");
    assert_eq!(
        header(&headers, "content-length"),
        PNG.len().to_string(),
        "hyper 应按整文件长度给出 Content-Length"
    );
    assert!(
        headers.get("content-disposition").is_none(),
        "Go 的 ServeContent 不设 Content-Disposition"
    );
}

/// 子目录 + 中文名 + 后缀大写：`filepath` 里的 `/` 由 catch-all 接住，
/// 百分号编码由 `url.PathUnescape` 解开（`router_static.go:78-88`），
/// 后缀比较两侧转小写（`:113-125`）。
#[tokio::test]
async fn serves_nested_and_percent_encoded_paths() {
    let h = Harness::new().await;
    h.put_file("sub/dir/图片 1.PNG", PNG, "create").await;

    // `%E5%9B%BE%E7%89%87%201.PNG` = "图片 1.PNG"
    let (status, headers, body) = h
        .get("/attachments/1/obsidian/sub/dir/%E5%9B%BE%E7%89%87%201.PNG")
        .await;
    assert_eq!(status, 200);
    assert_eq!(body, PNG);
    // Content-Type 按 DB 行 `path` 的后缀推导，与请求里的 `.PNG` 大小写无关。
    assert_eq!(header(&headers, "content-type"), "image/png");
}

/// `path` 不含 `/` 时的后缀模糊回落（`file_service.go:697-702`
/// `GetByPathLike` = `path LIKE '%<path>'`）：请求裸文件名也能命中 `sub/x.png`。
#[tokio::test]
async fn bare_filename_falls_back_to_path_suffix_match() {
    let h = Harness::new().await;
    h.put_file("sub/dir/photo.png", PNG, "create").await;

    let (status, _, body) = h.get("/attachments/1/obsidian/photo.png").await;
    assert_eq!(status, 200, "Go 的 GetByPathLike 回落应命中");
    assert_eq!(body, PNG);
}

// ---------------------------------------------------------------------------
// Range / 条件请求（ServeContent 语义）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn range_request_returns_partial_content() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "create").await;
    let total = PNG.len();

    let (status, headers, body) = h
        .get_with(
            "/attachments/1/obsidian/photo.png",
            &[("range", "bytes=0-7")],
        )
        .await;
    assert_eq!(status, 206);
    assert_eq!(body, &PNG[0..=7]);
    assert_eq!(
        header(&headers, "content-range"),
        format!("bytes 0-7/{total}")
    );
    assert_eq!(header(&headers, "accept-ranges"), "bytes");

    // 尾部 N 字节
    let (status, headers, body) = h
        .get_with("/attachments/1/obsidian/photo.png", &[("range", "bytes=-4")])
        .await;
    assert_eq!(status, 206);
    assert_eq!(body, &PNG[total - 4..]);
    assert_eq!(
        header(&headers, "content-range"),
        format!("bytes {}-{}/{total}", total - 4, total - 1)
    );

    // 越界 → 416 + `Content-Range: bytes */<size>`（Go `ServeContent`）
    let beyond = format!("bytes={total}-");
    let (status, headers, body) = h
        .get_with("/attachments/1/obsidian/photo.png", &[("range", beyond.as_str())])
        .await;
    assert_eq!(status, 416);
    assert!(body.is_empty());
    assert_eq!(header(&headers, "content-range"), format!("bytes */{total}"));
}

#[tokio::test]
async fn conditional_requests_return_304() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "create").await;
    let etag = fns_rust::hash::encode_hash32_bytes(PNG);

    let (status, headers, body) = h
        .get_with(
            "/attachments/1/obsidian/photo.png",
            &[("if-none-match", etag.as_str())],
        )
        .await;
    assert_eq!(status, 304);
    assert!(body.is_empty(), "304 不应有 body");
    assert_eq!(header(&headers, "etag"), etag);
    assert!(
        headers.get("content-type").is_none(),
        "Go writeNotModified 会删掉 Content-Type"
    );

    // `If-Modified-Since` 仅在没有 `If-None-Match` 时生效（checkPreconditions 顺序）
    let (status, _, _) = h
        .get_with(
            "/attachments/1/obsidian/photo.png",
            &[("if-modified-since", MTIME_HTTP)],
        )
        .await;
    assert_eq!(status, 304);
    let (status, _, body) = h
        .get_with(
            "/attachments/1/obsidian/photo.png",
            &[("if-modified-since", "Mon, 01 Jan 1990 00:00:00 GMT")],
        )
        .await;
    assert_eq!(status, 200, "旧日期应视为已修改");
    assert_eq!(body, PNG);
    // ETag 不匹配时不看 If-Modified-Since（同为已修改）
    let (status, _, _) = h
        .get_with(
            "/attachments/1/obsidian/photo.png",
            &[("if-none-match", "\"nope\""), ("if-modified-since", MTIME_HTTP)],
        )
        .await;
    assert_eq!(status, 200);
}

// ---------------------------------------------------------------------------
// 路径穿越防护
// ---------------------------------------------------------------------------

/// `%2e%2e` 解码后就是 `..`：必须拒，且不能把目标文件内容带出来。
///
/// 两条通道都要测：
/// - reqwest/url 的 **WHATWG URL 解析会把 `%2e%2e` 当 dot-segment 直接规范化掉**
///   （`%2e` 属于「double-dot path segment」定义），所以编码穿越只能用原始 TCP 报文发；
/// - `%252e%252e` 不被 URL 规范化，用 reqwest 发——服务端解两层后就是 `..`
///   （Go 侧同样解两层：net/http 一次 + handler `PathUnescape` 一次）。
#[tokio::test]
async fn rejects_percent_encoded_traversal() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "create").await;
    // 目录外的敏感文件：即便真被读到也不该出现在响应里。
    let secret = h.data_dir.join("secret.png");
    std::fs::write(&secret, b"TOP-SECRET").expect("write secret");

    for raw in [
        "/attachments/1/obsidian/%2e%2e/%2e%2e/secret.png",
        "/attachments/1/obsidian/%2E%2E/secret.png",
        "/attachments/1/obsidian/sub/%2e%2e/%2e%2e/%2e%2e/secret.png",
    ] {
        assert_eq!(h.raw_get(raw).await, 404, "{raw} 必须被拒");
    }

    // 双重编码通道（reqwest 不会把它规范化）
    let (status, _, body) = h.get("/attachments/1/obsidian/%252e%252e/secret.png").await;
    assert_eq!(status, 404, "双重编码后的 `..` 必须被拒");
    assert!(
        !body.windows(10).any(|w| w == b"TOP-SECRET"),
        "泄露了目录外内容"
    );
}

/// 裸 `..`：reqwest 会在客户端规范化，改用原始 TCP 报文直达服务端。
#[tokio::test]
async fn rejects_raw_dot_dot_path() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "create").await;
    std::fs::write(h.data_dir.join("secret.png"), b"TOP-SECRET").expect("write secret");

    assert_eq!(
        h.raw_get("/attachments/1/obsidian/../../secret.png").await,
        404
    );
    assert_eq!(
        h.raw_get("/attachments/1/obsidian/./photo.png").await,
        404,
        "`.` 段同样拒（Go 会送进 DB 查询后 404，可见行为一致）"
    );
    // 对照组：同一条原始报文通道取正常文件应 200，证明上面的 404 是防护生效，
    // 而不是这条通道本身不通。
    assert_eq!(h.raw_get("/attachments/1/obsidian/photo.png").await, 200);
}

/// 符号链接逃逸：`file.dat` 被换成指向目录外的符号链接。
///
/// **Go 侧没有这道防护**（`os.Open(savePath)` 直接跟链接走），本实现
/// canonicalize 后断言仍在 `vault/u_<uid>/file/` 之下，命中即 404。
#[tokio::test]
async fn rejects_symlink_escape() {
    let h = Harness::new().await;
    let id = h.put_file("photo.png", PNG, "create").await;
    let outside = h.data_dir.join("outside-secret.png");
    std::fs::write(&outside, b"TOP-SECRET").expect("write outside");

    let dat = h
        .data_dir
        .join("vault")
        .join("u_1")
        .join("file")
        .join(format!("f_{id}"))
        .join("file.dat");
    std::fs::remove_file(&dat).expect("rm dat");
    std::os::unix::fs::symlink(&outside, &dat).expect("symlink");

    let (status, _, body) = h.get("/attachments/1/obsidian/photo.png").await;
    assert_eq!(status, 404, "符号链接逃逸必须被拒");
    assert!(!body.windows(10).any(|w| w == b"TOP-SECRET"));
}

// ---------------------------------------------------------------------------
// 404 族（逐条对齐 Go 的失败分支）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_uid_vault_or_file_is_404() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "create").await;

    // uid 白名单里没有 2（Go `:97-101`）
    let (status, _, body) = h.get("/attachments/2/obsidian/photo.png").await;
    assert_eq!(status, 404);
    assert!(body.is_empty(), "Go 是 AbortWithStatus：空体");

    // uid 不是整数（Go `:69-73`）
    for p in [
        "/attachments/abc/obsidian/photo.png",
        "/attachments/1.5/obsidian/photo.png",
    ] {
        assert_eq!(h.get(p).await.0, 404, "{p}");
    }

    // 库名不在白名单（`:102-110`）
    assert_eq!(h.get("/attachments/1/other/photo.png").await.0, 404);

    // 白名单里有这个库，但库里没有这个文件（`:140-145`）
    assert_eq!(h.get("/attachments/1/obsidian/nope.png").await.0, 404);

    // 后缀不在白名单（`:113-125`）
    assert_eq!(h.get("/attachments/1/obsidian/photo.txt").await.0, 404);
    assert_eq!(h.get("/attachments/1/obsidian/noext").await.0, 404);

    // 空 filepath：handler 里是非空校验（`:90-94`）。注意 `catch-all` 是否匹配空尾部
    // 取决于 axum/matchit 版本，所以这里只钉真正重要的性质：**不能出文件**。
    let (status, _, body) = h.get("/attachments/1/obsidian/").await;
    assert!(
        !body.windows(PNG.len()).any(|w| w == PNG),
        "空 filepath 绝不能返回文件内容（status={status}）"
    );
}

/// 白名单内的库名在库里不存在 → `MustGetID` 报错 → 404（`file_service.go:674-677`
/// + `vault_service.go:184-202`，**不会**像写路径那样自动建库）。
#[tokio::test]
async fn whitelisted_but_missing_vault_is_404() {
    let h = Harness::with(
        |mut c| {
            let mut a = enabled_config();
            a.allowed_vaults
                .insert("1".to_string(), vec![VAULT.to_string(), "ghost".to_string()]);
            c.attachment_static = a;
            c
        },
        false,
    )
    .await;
    h.put_file("photo.png", PNG, "create").await;

    assert_eq!(h.get("/attachments/1/ghost/photo.png").await.0, 404);
}

/// 开关与白名单为空时一律 404（Go `:57-68`）。
///
/// 注意：路由本身仍注册（Go 也是无条件注册 `:53`），所以拿到的必须是
/// **404 空体**，而不是未注册路由的 200 + `code:304`。
#[tokio::test]
async fn disabled_or_empty_whitelist_is_404_not_fallback() {
    let disabled = Harness::with(|c| c, false).await;
    disabled.put_file("photo.png", PNG, "create").await;
    let (status, headers, body) = disabled.get("/attachments/1/obsidian/photo.png").await;
    assert_eq!(status, 404, "is-enable=false 必须 404");
    assert!(body.is_empty());
    assert!(
        !header(&headers, "content-type").contains("json"),
        "不能落到 NoRoute 的 JSON 信封"
    );

    // 只开开关、白名单留空
    let patches: [fn(Config) -> Config; 2] = [
        |c: Config| {
            let mut c = c;
            c.attachment_static = AttachmentStaticConfig {
                is_enable: true,
                allowed_vaults: Default::default(),
                allowed_types: vec![".png".to_string()],
            };
            c
        },
        |c: Config| {
            let mut c = c;
            c.attachment_static = AttachmentStaticConfig {
                is_enable: true,
                allowed_vaults: [("1".to_string(), vec![VAULT.to_string()])]
                    .into_iter()
                    .collect(),
                allowed_types: Vec::new(),
            };
            c
        },
    ];
    for patch in patches {
        let h = Harness::with(patch, false).await;
        h.put_file("photo.png", PNG, "create").await;
        assert_eq!(
            h.get("/attachments/1/obsidian/photo.png").await.0,
            404,
            "白名单为空必须 404（router_static.go:64-68）"
        );
    }
}

/// 回收站里的行不可见（`file_service.go:718-728`，路由从不传 `isRecycle`）。
#[tokio::test]
async fn deleted_row_is_404() {
    let h = Harness::new().await;
    h.put_file("photo.png", PNG, "delete").await;
    assert_eq!(h.get("/attachments/1/obsidian/photo.png").await.0, 404);
}

/// 行在、磁盘上没有 `file.dat` → `os.Open` 失败 → 404（Go `:147-152`）。
#[tokio::test]
async fn missing_dat_file_is_404() {
    let h = Harness::new().await;
    let id = h.put_file("photo.png", PNG, "create").await;
    std::fs::remove_file(
        h.data_dir
            .join("vault")
            .join("u_1")
            .join("file")
            .join(format!("f_{id}"))
            .join("file.dat"),
    )
    .expect("rm dat");
    assert_eq!(h.get("/attachments/1/obsidian/photo.png").await.0, 404);
}

// ---------------------------------------------------------------------------
// 只读模式
// ---------------------------------------------------------------------------

/// `FNS_READONLY=true` 下这条路由必须照常工作：它只查库 + 读盘，不写任何东西。
#[tokio::test]
async fn readonly_mode_still_serves() {
    let h = Harness::with(
        |mut c| {
            c.attachment_static = enabled_config();
            c
        },
        true,
    )
    .await;
    h.put_file("photo.png", PNG, "create").await;

    let (status, headers, body) = h.get("/attachments/1/obsidian/photo.png").await;
    assert_eq!(status, 200);
    assert_eq!(body, PNG);
    assert_eq!(header(&headers, "content-type"), "image/png");
    assert!(h.cfg.readonly, "夹具应处于只读模式");
}
