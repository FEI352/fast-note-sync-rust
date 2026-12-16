//! 哈希与路径校验，逐位对齐 Go 侧 `pkg/util/hash.go` 与 `ValidatePath`。

/// Go `filepath.IsAbs` 在 Linux 上即判断是否以 `/` 开头，本模块不再需要 std::path。

/// 对齐 Go `EncodeHash32`：JS 风格 32 位字符串哈希，输入按 UTF-16 code unit 迭代，
/// 输出十进制字符串（可含负号）。
pub fn encode_hash32(content: &str) -> String {
    let mut hash: i32 = 0;
    for unit in content.encode_utf16() {
        // 与 Go 一致：hash = (hash << 5) - hash + char，i32 溢出按二进制补码回绕。
        hash = hash.wrapping_shl(5).wrapping_sub(hash).wrapping_add(unit as i32);
    }
    hash.to_string()
}

/// 对齐 Go `util.ValidatePath`（`pkg/util/path.go:66-85`）逐行：
/// 空串/NUL 拒；`url.QueryUnescape` 失败拒（非法 `%` 转义）；解码后若
/// `filepath.IsAbs`（Linux 即以 `/` 开头）拒；最后只判 `filepath.Clean`
/// 结果是否含 `..` 或以 `/` 开头。注意 Go 只解码一次、不查解码后 NUL、
/// 不逐分量拒绝 `..`（故 `a/..` 合法），此处原样复刻。
pub fn validate_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if path.contains('\0') {
        return false;
    }
    let decoded = match query_unescape(path) {
        Some(d) => d,
        None => return false,
    };
    let effective: &str = if decoded != path { &decoded } else { path };
    if effective.starts_with('/') {
        return false;
    }
    let cleaned = clean_path(effective);
    !cleaned.contains("..") && !cleaned.starts_with('/')
}

/// 对齐 Go `url.QueryUnescape`：`+` 转空格，`%XX` 解码，非法转义返回 None。
fn query_unescape(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).to_string())
}

/// 近似 `filepath.Clean`：折叠 `.`、处理重复分隔符，保留 `..` 以便上层判定。
fn clean_path(s: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(out.last(), Some(last) if *last != "..") {
                    out.pop();
                } else {
                    out.push("..");
                }
            }
            other => out.push(other),
        }
    }
    out.join("/")
}

/// 对齐 Go `util.EncodeHash32Bytes`（`pkg/util/hash.go:52-76`）：对**原始字节**做 32 位哈希。
///
/// 与 [`encode_hash32`] 是两套不同算法：那个按 UTF-16 code unit（字符串语义），
/// 这个按字节；且 >10MB 时 Go 只哈希首 5MB + 尾 5MB（`FileHashThreshold` /
/// `FileHashSliceSize`）。附件上传的 `contentHash` 走的就是本函数。
pub fn encode_hash32_bytes(data: &[u8]) -> String {
    const THRESHOLD: usize = 10 * 1024 * 1024;
    const SLICE: usize = 5 * 1024 * 1024;
    let mut hash: i32 = 0;
    let mut step = |b: u8| {
        hash = hash.wrapping_shl(5).wrapping_sub(hash).wrapping_add(b as i32);
    };
    if data.len() <= THRESHOLD {
        for b in data {
            step(*b);
        }
    } else {
        for b in &data[..SLICE] {
            step(*b);
        }
        for b in &data[data.len() - SLICE..] {
            step(*b);
        }
    }
    hash.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_go_samples() {
        // 样本取自生产库 db_user_1.note 的 path/path_hash 实际配对。
        assert_eq!(encode_hash32("PureWrite/5月21日.md"), "-1266843238");
        assert_eq!(encode_hash32("PureWrite/Untitled-2021_11_23_15_05_52.md"), "-1892939992");
        assert_eq!(encode_hash32("esay write/看图写作（每日）/圣人惠.md"), "1602760192");
        assert_eq!(encode_hash32("全记/日记/2023-03-04.md"), "2122707400");
    }

    #[test]
    fn hash_bytes_matches_go_samples() {
        // Go `EncodeHash32Bytes`：hash = (hash<<5) - hash + int32(b)，从 0 开始。
        assert_eq!(encode_hash32_bytes(b""), "0");
        assert_eq!(encode_hash32_bytes(b"abc"), "96354");
        assert_eq!(encode_hash32_bytes(&[0xffu8]), "255");
        // 字节语义 ≠ UTF-16 语义（"中" 的 UTF-8 是 3 字节，UTF-16 是 1 个 code unit）。
        assert_ne!(encode_hash32_bytes("中".as_bytes()), encode_hash32("中"));
    }

    #[test]
    fn path_validation() {
        assert!(validate_path("Folder/Note.md"));
        assert!(validate_path("Note.md"));
        assert!(!validate_path(""));
        assert!(!validate_path("/abs/path.md"));
        assert!(!validate_path("../escape.md"));
        assert!(!validate_path("a/../../b.md"));
        assert!(!validate_path("a\0b.md"));
        assert!(!validate_path("%2e%2e/escape.md"));
        // 与 Go 的三组差分输入（审查C P2-2）：解码一次、Clean 后判定。
        assert!(!validate_path("a%zzb.md"));
        assert!(validate_path("A%41%25"));
        assert!(validate_path("a/.."));
    }
}
