//! `/api/storage*`：存储配置（WebGUI 专属）。
//!
//! 逐条对齐 Go：
//! - 路由注册 `internal/routers/router_api.go:213-217`（`webguiGroup`，即 `RequireWebGUI` 组）；
//! - 处理器 `internal/routers/api_router/handler_storage.go`：
//!   `CreateOrUpdate`(37)、`List`(74)、`Delete`(101)、`EnabledTypes`(133)、`Validate`(158)；
//! - 服务层 `internal/service/storage_service.go`：
//!   `CreateOrUpdate`(127)、`List`(173)、`Delete`(186)、`GetEnabledTypes`(194)、
//!   `isStorageTypeEnabled`(217)、`Validate`(236)；
//! - 仓储 `internal/dao/storage_repository.go`：
//!   `Create`(124)、`Update`(152)、`List`(187)、`Delete`(203)；
//! - DTO `internal/dto/storage_dto.go:8-27`；
//! - 分库 `db_user_storage_<uid>.sqlite3`（库键 `user_storage_`，`storage_repository.go:27-29`）。
//!
//! 语义要点（照抄 Go，不做「优化」）：
//! - `List`：`WHERE uid=? AND is_deleted=0 ORDER BY id DESC`，**无分页**，空列表也输出 `data: []`；
//! - `CreateOrUpdate`：`id > 0` 走更新（先按 `id+uid+is_deleted=0` 确认归属，取不到 → 500），
//!   否则插入；成功码分别是 3 / 2；
//! - `Delete`：**软删除**（`is_deleted=1` + `deleted_at=now`），且**不检查影响行数**，
//!   删不存在的 id 也返回 4；
//! - 响应里**明文返回** `accessKeySecret` / `password`（Go 的 DTO 就是这么定义的，
//!   `storage_dto.go:19-24`）；`uid` 与 `isDeleted` 是 `json:"-"`，不出现。
//!
//! 已知偏差见各处理器的注释与交付报告（`validate` 只实现了 `localfs`）。

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Map, Value};
use sqlx::Row;

use crate::auth::AuthUser;
use crate::code::*;
use crate::i18n::ReqLang;
use crate::state::AppState;
use crate::webgui::require_webgui;

/// `storage` 表一行（DTO 形状）。
struct StorageRow {
    id: i64,
    ty: String,
    endpoint: String,
    region: String,
    account_id: String,
    bucket_name: String,
    access_key_id: String,
    access_key_secret: String,
    custom_path: String,
    access_url_prefix: String,
    user: String,
    password: String,
    is_enabled: bool,
    created_at: Option<String>,
    updated_at: Option<String>,
}

impl StorageRow {
    /// Go `StorageDTO`（`internal/dto/storage_dto.go:8-27`）的 JSON 形状。
    fn to_value(&self) -> Value {
        json!({
            "id": self.id,
            "type": self.ty,
            "endpoint": self.endpoint,
            "region": self.region,
            "accountId": self.account_id,
            "bucketName": self.bucket_name,
            "accessKeyId": self.access_key_id,
            "accessKeySecret": self.access_key_secret,
            "customPath": self.custom_path,
            "accessUrlPrefix": self.access_url_prefix,
            "user": self.user,
            "password": self.password,
            "isEnabled": self.is_enabled,
            // Go `timex.Time.MarshalJSON`：零值 → null，否则 `YYYY-MM-DD HH:MM:SS`。
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
        })
    }
}

fn row_to_storage(row: &sqlx::sqlite::SqliteRow) -> StorageRow {
    StorageRow {
        id: row.try_get("id").unwrap_or(0),
        ty: row.try_get("type").unwrap_or_default(),
        endpoint: row.try_get("endpoint").unwrap_or_default(),
        region: row.try_get("region").unwrap_or_default(),
        account_id: row.try_get("account_id").unwrap_or_default(),
        bucket_name: row.try_get("bucket_name").unwrap_or_default(),
        access_key_id: row.try_get("access_key_id").unwrap_or_default(),
        access_key_secret: row.try_get("access_key_secret").unwrap_or_default(),
        custom_path: row.try_get("custom_path").unwrap_or_default(),
        access_url_prefix: row.try_get("access_url_prefix").unwrap_or_default(),
        user: row.try_get("user").unwrap_or_default(),
        password: row.try_get("password").unwrap_or_default(),
        is_enabled: row.try_get::<i64, _>("is_enabled").unwrap_or(0) == 1,
        created_at: row.try_get("created_fmt").ok().flatten(),
        updated_at: row.try_get("updated_fmt").ok().flatten(),
    }
}

/// 表列 + 时间列格式化（Go `timex.Time` 的 `YYYY-MM-DD HH:MM:SS`）。
const SELECT_SQL: &str = "SELECT id, type, endpoint, region, account_id, bucket_name,
        access_key_id, access_key_secret, custom_path, access_url_prefix, user, password,
        is_enabled, strftime('%Y-%m-%d %H:%M:%S', created_at) AS created_fmt,
        strftime('%Y-%m-%d %H:%M:%S', updated_at) AS updated_fmt";

// ---------------------------------------------------------------------------
// 请求体解析（对齐 gin `ShouldBind`：JSON 与 form-urlencoded 都接受，键名大小写不敏感）
// ---------------------------------------------------------------------------

/// 把请求体归一化成「键全小写」的 map。
///
/// Go 用 `c.ShouldBind(obj)`（`pkg/app/form.go:72`）：`application/json` 走 encoding/json
/// （结构体无 json tag 时按字段名**大小写不敏感**匹配），其它走 form 绑定（含 query）。
/// 这里统一成小写键查找，等价覆盖两种入口。
fn body_to_map(headers: &HeaderMap, body: &[u8]) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    let ctype = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if ctype.contains("json") && !body.is_empty() {
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
            for (k, v) in map {
                out.insert(k.to_lowercase(), v);
            }
            return out;
        }
    }
    // form-urlencoded（`a=1&b=2`）：值一律按字符串存，取用时再转换。
    if let Ok(s) = std::str::from_utf8(body) {
        if !s.is_empty() && !ctype.contains("json") {
            for pair in s.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let mut it = pair.splitn(2, '=');
                let k = it.next().unwrap_or("");
                let v = it.next().unwrap_or("");
                if k.is_empty() {
                    continue;
                }
                out.insert(
                    percent_decode_plus(k).to_lowercase(),
                    Value::String(percent_decode_plus(v)),
                );
            }
        }
    }
    out
}

/// `%XX` 与 `+` 解码（与 `crate::auth` 的 query 解码同算法；此处独立实现以免动 auth.rs）。
fn percent_decode_plus(s: &str) -> String {
    let replaced = s.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 取字符串（数字/布尔也转成字符串，对齐 form 绑定的「一切都是字符串」）。
fn get_str(m: &HashMap<String, Value>, key: &str) -> String {
    match m.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "1" } else { "0" }.to_string(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// 取整数（`true` → 1，`false` → 0；字符串按十进制解析，失败为 0）。
fn get_i64(m: &HashMap<String, Value>, key: &str) -> i64 {
    match m.get(key) {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// 参数校验（Go `StoragePostRequest` 的 binding 标签）
// ---------------------------------------------------------------------------

/// `dto.StoragePostRequest` 的校验规则（`internal/dto/storage_dto.go:31-45`）：
/// - `Type`：`binding:"required,gte=1"`（字符串 → 非空）；
/// - `AccessURLPrefix`：`binding:"required,min=2,max=100"`。
///
/// 字段按结构体声明顺序校验（validator 的行为），故 `type` 的报错排在
/// `accessUrlPrefix` 之前。
fn validate_params(m: &HashMap<String, Value>, zh: bool) -> Result<(), FnsError> {
    let ty = get_str(m, "type");
    let prefix = get_str(m, "accessurlprefix");

    let mut msgs: Vec<(String, String)> = Vec::new();
    if ty.is_empty() {
        msgs.push((
            "type".to_string(),
            crate::i18n::required_message("type", zh),
        ));
    }
    let plen = prefix.chars().count();
    if prefix.is_empty() {
        msgs.push((
            "accessUrlPrefix".to_string(),
            crate::i18n::required_message("accessUrlPrefix", zh),
        ));
    } else if plen < 2 {
        // 近似文案：go-playground/universal-translator 的 `min` 译文未在本仓库留档，
        // 这里给等价语义（详见交付报告「已知偏差」）。
        msgs.push((
            "accessUrlPrefix".to_string(),
            if zh {
                "accessUrlPrefix长度至少为2个字符".to_string()
            } else {
                "accessUrlPrefix must be at least 2 characters in length".to_string()
            },
        ));
    } else if plen > 100 {
        msgs.push((
            "accessUrlPrefix".to_string(),
            if zh {
                "accessUrlPrefix长度不能超过100个字符".to_string()
            } else {
                "accessUrlPrefix must be at most 100 characters in length".to_string()
            },
        ));
    }

    if msgs.is_empty() {
        return Ok(());
    }
    // 严格对齐 `pkg/app/form.go:74-90` 的载荷形状：
    // `details` 逗号拼接、`data` 是 JSON **字符串** `[{"field":"msg"},...]`。
    let details = msgs
        .iter()
        .map(|(_, m)| m.clone())
        .collect::<Vec<_>>()
        .join(",");
    let data = serde_json::to_string(
        &msgs
            .iter()
            .map(|(f, m)| {
                let mut o = Map::new();
                o.insert(f.clone(), Value::String(m.clone()));
                Value::Object(o)
            })
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".to_string());
    Err(FnsError::res(
        ERR_INVALID_PARAMS,
        Some(details),
        Some(Value::String(data)),
    ))
}

// ---------------------------------------------------------------------------
// 处理器
// ---------------------------------------------------------------------------

/// `GET /api/storage`（`handler_storage.go:74`）。
pub async fn list(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let pool = state
        .db
        .storage(auth.uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let rows = sqlx::query(&format!(
        "{SELECT_SQL} FROM storage WHERE uid = ? AND is_deleted = 0 ORDER BY id DESC"
    ))
    .bind(auth.uid)
    .fetch_all(&pool)
    .await
    .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;

    // Go 用 `make([]*dto.StorageDTO, 0, len)`：空表输出 `data: []` 而不是缺省。
    let list: Vec<Value> = rows.iter().map(row_to_storage).map(|r| r.to_value()).collect();
    Ok(Json(res_body(
        SUCCESS,
        Some(Value::Array(list)),
        None,
    )))
}

/// `POST /api/storage`（`handler_storage.go:37`）。
pub async fn create_or_update(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    validate_params(&m, zh_fields)?;

    let ty = get_str(&m, "type");
    // Go `storage_service.go:129-132`：类型未启用 → 501。
    if !state.cfg().storage.is_enabled(&ty) {
        return Err(FnsError::new(ERR_STORAGE_TYPE_DISABLED));
    }

    let id = get_i64(&m, "id");
    let is_enabled = get_i64(&m, "isenabled") == 1;
    let pool = state
        .db
        .storage(auth.uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let (row_id, success_code) = if id > 0 {
        // 更新：先确认归属（Go `storage_repository.go:152-185` 的 `Update`：
        // 先 `First(id + uid + is_deleted=0)`，取不到 → `gorm.ErrRecordNotFound`）。
        let exists = sqlx::query(
            "SELECT id, created_at FROM storage WHERE id = ? AND uid = ? AND is_deleted = 0",
        )
        .bind(id)
        .bind(auth.uid)
        .fetch_optional(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        let Some(exists) = exists else {
            // gorm.ErrRecordNotFound → `code.ErrorStorageNotFound`（500）。
            return Err(FnsError::app(ERR_STORAGE_NOT_FOUND, ""));
        };
        let created_at: Option<String> = exists.try_get("created_at").ok().flatten();
        // Go `Save`（`storage_repository.go:174-176`）：整行覆盖（`created_at` 保留原值、`updated_at` 置 now），
        // 且不重置 `is_deleted` / `deleted_at`（模型里没有这两列的新值）。
        sqlx::query(
            "UPDATE storage SET type = ?, endpoint = ?, region = ?, account_id = ?,
             bucket_name = ?, access_key_id = ?, access_key_secret = ?, custom_path = ?,
             access_url_prefix = ?, user = ?, password = ?, is_enabled = ?, created_at = ?,
             updated_at = ? WHERE id = ?",
        )
        .bind(&ty)
        .bind(get_str(&m, "endpoint"))
        .bind(get_str(&m, "region"))
        .bind(get_str(&m, "accountid"))
        .bind(get_str(&m, "bucketname"))
        .bind(get_str(&m, "accesskeyid"))
        .bind(get_str(&m, "accesskeysecret"))
        .bind(get_str(&m, "custompath"))
        .bind(get_str(&m, "accessurlprefix"))
        .bind(get_str(&m, "user"))
        .bind(get_str(&m, "password"))
        .bind(i64::from(is_enabled))
        .bind(created_at)
        .bind(&now)
        .bind(id)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        (id, SUCCESS_UPDATE)
    } else {
        let res = sqlx::query(
            "INSERT INTO storage (uid, type, endpoint, region, account_id, bucket_name,
             access_key_id, access_key_secret, custom_path, access_url_prefix, user, password,
             is_enabled, is_deleted, created_at, updated_at, deleted_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, NULL)",
        )
        .bind(auth.uid)
        .bind(&ty)
        .bind(get_str(&m, "endpoint"))
        .bind(get_str(&m, "region"))
        .bind(get_str(&m, "accountid"))
        .bind(get_str(&m, "bucketname"))
        .bind(get_str(&m, "accesskeyid"))
        .bind(get_str(&m, "accesskeysecret"))
        .bind(get_str(&m, "custompath"))
        .bind(get_str(&m, "accessurlprefix"))
        .bind(get_str(&m, "user"))
        .bind(get_str(&m, "password"))
        .bind(i64::from(is_enabled))
        .bind(&now)
        .bind(&now)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
        (res.last_insert_rowid(), SUCCESS_CREATE)
    };

    // 回读整行构造 DTO（等价 Go 用写入模型直接返回，见 `storage_service.go:158-159`）。
    let row = sqlx::query(&format!("{SELECT_SQL} FROM storage WHERE id = ?"))
        .bind(row_id)
        .fetch_one(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(Json(res_body(
        success_code,
        Some(row_to_storage(&row).to_value()),
        None,
    )))
}

/// `DELETE /api/storage?id=`（`handler_storage.go:101`）。
pub async fn delete(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    Query(q): Query<HashMap<String, String>>,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    // `dto.StorageGetRequest.ID`：`binding:"required"`（int64 零值即缺失）→ 305。
    let id = q
        .get("id")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(0);
    if id == 0 {
        return Err(validation_error(&["id"], zh_fields));
    }
    let pool = state
        .db
        .storage(auth.uid)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    // Go `storage_repository.go:203-210`：软删除，且不检查影响行数。
    sqlx::query("UPDATE storage SET is_deleted = 1, deleted_at = ? WHERE id = ? AND uid = ?")
        .bind(&now)
        .bind(id)
        .bind(auth.uid)
        .execute(&pool)
        .await
        .map_err(|e| FnsError::with_details(ERR_DB_QUERY, e.to_string()))?;
    Ok(Json(res_body(SUCCESS_DELETE, None, None)))
}

/// `GET /api/storage/enabled_types`（`handler_storage.go:133`）。
pub async fn enabled_types(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let types = state.cfg().storage.enabled_types();
    // Go：`var types []string` 一个都没启用时仍是 nil → `data` 因 omitempty 缺省。
    if types.is_empty() {
        return Ok(Json(res_body(SUCCESS, None, None)));
    }
    Ok(Json(res_body(
        SUCCESS,
        Some(json!(types)),
        None,
    )))
}

/// `POST /api/storage/validate`（`handler_storage.go:158`）。
///
/// Go 的实现（`storage_service.go:236-274`）是「真连一次」：用 `pkg/storage.NewClient`
/// 建客户端 → 上传一个 `.fast-note-test-<8位>` 测试文件 → 删掉它，任一步失败 → 502。
///
/// **本实现只覆盖 `localfs`**（真实落盘 + 删除，语义与 Go `local_fs` 完全一致：
/// 路径 = `save-path / custom-path / fileKey`，见 `pkg/storage/local_fs/operation.go:36-40`）。
/// `oss / s3 / r2 / minio / webdav` 需要对应 SDK 客户端（Go 侧是
/// `pkg/storage/{aliyun_oss,aws_s3,cloudflare_r2,minio,webdav}` 五个包），
/// 本切片没有实现，一律返回 **502 + details 说明未实现**，绝不假装成功。
pub async fn validate(
    State(state): State<Arc<AppState>>,
    auth: AuthUser,
    Extension(ReqLang { zh_fields }): Extension<ReqLang>,
    headers: HeaderMap,
    body: Bytes,
) -> FnsResult<Json<Value>> {
    require_webgui(&state, &auth).await?;
    let m = body_to_map(&headers, &body);
    validate_params(&m, zh_fields)?;

    let ty = get_str(&m, "type");
    if !state.cfg().storage.is_enabled(&ty) {
        return Err(FnsError::new(ERR_STORAGE_TYPE_DISABLED));
    }
    if ty != "localfs" {
        return Err(FnsError::with_details(
            ERR_STORAGE_VALIDATE_FAILED,
            format!("storage type '{ty}' client is not implemented in this build"),
        ));
    }

    // localfs：等价 Go `Validate` 的 SendContent + Delete。
    let base = std::path::PathBuf::from(&*state.cfg().storage.local_fs_save_path);
    let custom = get_str(&m, "custompath");
    let dir = if custom.trim_matches('/').is_empty() {
        base
    } else {
        base.join(custom.trim_matches('/'))
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let test_file = dir.join(format!(".fast-note-test-{nanos:08x}"));
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return Err(FnsError::with_details(
            ERR_STORAGE_VALIDATE_FAILED,
            format!("mkdir {}: {e}", dir.display()),
        ));
    }
    if let Err(e) = tokio::fs::write(&test_file, b"ok").await {
        return Err(FnsError::with_details(
            ERR_STORAGE_VALIDATE_FAILED,
            format!("write {}: {e}", test_file.display()),
        ));
    }
    if let Err(e) = tokio::fs::remove_file(&test_file).await {
        return Err(FnsError::with_details(
            ERR_STORAGE_VALIDATE_FAILED,
            format!("delete {}: {e}", test_file.display()),
        ));
    }

    // Go：`code.Success.WithDetails("Validation successful")` —— 无 data，有 details。
    Ok(Json(res_body(
        SUCCESS,
        None,
        Some("Validation successful".to_string()),
    )))
}
