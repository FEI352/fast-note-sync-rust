//! 语言协商中间件。
//!
//! 顺序严格对齐 Go `internal/middleware/lang.go`：
//! 1. query `lang` 优先，其次 header `lang`；
//! 2. 归一化（小写 + `-`→`_`）后设置全局业务码文案语言；
//! 3. 把请求级字段文案语言存进 request extensions（`ReqLang`）。
//!
//! 该层必须在任何可能返回 305/307 的处理之前生效，且要覆盖 fallback（304），
//! 因此挂在 `Router::layer` 上而不是单个 handler 上。

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

use crate::i18n::{self, ReqLang};

/// 读取 `lang`：query 优先，其次 header（对齐 Go `c.GetQuery` → `c.GetHeader`）。
fn raw_lang(req: &Request) -> String {
    if let Some(q) = req.uri().query() {
        for pair in q.split('&') {
            let (k, v) = match pair.split_once('=') {
                Some(kv) => kv,
                None => continue,
            };
            if k == "lang" {
                return percent_decode(v);
            }
        }
    }
    req.headers()
        .get("lang")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// 最小 percent-decode：`lang` 只可能是 ASCII 字母数字与 `_`/`-`，只需处理 `%XX` 与 `+`。
fn percent_decode(v: &str) -> String {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

pub async fn lang_middleware(mut req: Request, next: Next) -> Response {
    let raw = raw_lang(&req);
    let lang = i18n::resolve_code_lang(&raw);
    req.extensions_mut().insert(ReqLang::from_raw(&raw));
    i18n::code_lang_scope(lang, next.run(req)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_handles_plain_and_encoded() {
        assert_eq!(percent_decode("zh-cn"), "zh-cn");
        assert_eq!(percent_decode("zh%2Dcn"), "zh-cn");
        assert_eq!(percent_decode("zh_cn"), "zh_cn");
    }
}
