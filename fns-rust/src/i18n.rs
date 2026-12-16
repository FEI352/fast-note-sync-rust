//! 业务码文案表与请求语言协商。
//!
//! 逐字搬运自 Go `pkg/code/msg_en.go` 与 `pkg/code/msg_zh_cn.go`（由一次性脚本生成，
//! 禁止手改；改文案请先改 Go 侧再重新生成）。
//!
//! 语言语义严格对齐 Go `pkg/code/lang.go` + `internal/middleware/lang.go`：
//!
//! 1. 取值顺序：query `lang` 优先，其次 header `lang`；`to_lower` 后把 `-` 换成 `_`。
//! 2. **业务码文案**默认英文（`en`）：仅当归一化结果等于 `zh_cn` 时才用中文，
//!    其余（含空、`zh`、`zh_tw`）一律 `en`。Go 的 `SetGlobalDefaultLang` 在非法值时
//!    把全局重置为 `en`，故不存在跨请求残留。
//! 3. **参数校验字段文案**走 universal-translator：Go 只注册了 `en`/`zh` 两个
//!    translator，且 `GetTranslator("zh_cn")` 不命中（不做父级回退），因此只有
//!    `lang=zh` 时字段文案才是中文；`zh-cn` 时字段文案仍是英文，业务码文案却是中文。
//!    该组合已被生产实例实测确认，不得"顺手统一"。

/// 业务码文案语言。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    ZhCn,
}

impl Lang {
    pub const fn as_u8(self) -> u8 {
        match self {
            Lang::En => 0,
            Lang::ZhCn => 1,
        }
    }

    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Lang::ZhCn,
            _ => Lang::En,
        }
    }
}

tokio::task_local! {
    /// 当前请求的业务码文案语言（由语言中间件以 `.scope()` 注入）。
    ///
    /// Go 侧用的是**进程级全局变量** `pkg/code/lang.go:lng`，并发下会被其它请求覆盖，
    /// 属于实现缺陷。此处改为请求级 task-local：单请求行为与 Go 完全一致，
    /// 并发下不会互相污染（刻意修正，已在报告中记为有意差异）。
    static CODE_LANG: Lang;
}

/// 归一化语言标识：小写 + `-` 换 `_`（对齐 Go 中间件）。
pub fn normalize(raw: &str) -> String {
    raw.to_lowercase().replace('-', "_")
}

/// 把请求语言解析成业务码文案语言（非法值回落 `en`，与 Go 一致）。
pub fn resolve_code_lang(raw: &str) -> Lang {
    match normalize(raw).as_str() {
        "zh_cn" => Lang::ZhCn,
        _ => Lang::En,
    }
}

/// 在指定语言作用域内运行 future（中间件与 WS 升级后用）。
pub fn code_lang_scope<F>(lang: Lang, fut: F) -> impl std::future::Future<Output = F::Output>
where
    F: std::future::Future,
{
    CODE_LANG.scope(lang, fut)
}

/// 当前作用域的业务码文案语言（未设置时 `en`）。
pub fn code_lang() -> Lang {
    CODE_LANG
        .try_with(|l| *l)
        .unwrap_or(Lang::En)
}

/// 请求级语言标记（中间件注入）。`zh_fields` 只影响参数校验字段文案。
#[derive(Debug, Clone, Copy)]
pub struct ReqLang {
    pub zh_fields: bool,
}

impl ReqLang {
    /// `zh` 是唯一命中 translator 的标识（见模块文档）。
    pub fn from_raw(raw: &str) -> Self {
        Self {
            zh_fields: normalize(raw) == "zh",
        }
    }
}

impl Default for ReqLang {
    fn default() -> Self {
        Self { zh_fields: false }
    }
}

/// 业务码 -> 当前语言文案。
pub fn message(code: i32) -> &'static str {
    message_in(code, code_lang())
}

/// 业务码 -> 指定语言文案；缺项回落 `en`，再缺回落 `Failed`/`失败`。
pub fn message_in(code: i32, lang: Lang) -> &'static str {
    match MESSAGES.binary_search_by_key(&code, |&(c, _, _)| c) {
        Ok(i) => match lang {
            Lang::En => MESSAGES[i].1,
            Lang::ZhCn => {
                if MESSAGES[i].2.is_empty() {
                    MESSAGES[i].1
                } else {
                    MESSAGES[i].2
                }
            }
        },
        Err(_) => match lang {
            Lang::ZhCn => "失败",
            Lang::En => "Failed",
        },
    }
}

/// 参数校验单条文案。对应 go-playground/validator 的 `required` 译文。
pub fn required_message(field: &str, zh: bool) -> String {
    if zh {
        format!("{field}为必填字段")
    } else {
        format!("{field} is a required field")
    }
}

/// 参数校验失败载荷：`(data_json_string, details)`，严格对齐 Go `pkg/app/form.go`：
/// `data` 是 JSON **字符串** `[{"field":"msg"},...]`，`details` 是逗号拼接。
pub fn validation_payload(fields: &[&str], zh: bool) -> (String, String) {
    let msgs: Vec<(String, String)> = fields
        .iter()
        .map(|f| ((*f).to_string(), required_message(f, zh)))
        .collect();
    let detail = msgs
        .iter()
        .map(|(_, m)| m.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let arr: Vec<serde_json::Value> = msgs
        .iter()
        .map(|(k, m)| serde_json::json!({ k.clone(): m.clone() }))
        .collect();
    (
        serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string()),
        detail,
    )
}

/// 生成表：`(code, en, zh_cn)`，按 code 升序（`binary_search_by_key` 依赖有序）。
static MESSAGES: &[(i32, &str, &str)] = &[
    (0, "Failed", "失败"),
    (1, "Success", "成功"),
    (2, "Create Success", "创建成功"),
    (3, "Update Success", "更新成功"),
    (4, "Delete Success", "删除成功"),
    (5, "Password Update Success", "密码修改成功"),
    (6, "No Update", "无更新"),
    (300, "Server Internal Error", "服务器内部错误"),
    (301, "Database query failed", "数据库查询失败"),
    (302, "Server busy, please try again later", "服务器繁忙，请稍后重试"),
    (303, "Too Many Requests", "请求过多"),
    (304, "Not Found API", "找不到API"),
    (305, "Invalid Params", "参数验证失败"),
    (306, "Invalid Auth Token", "访问令牌效验失败"),
    (307, "Not logged in. Please log in first.", "尚未登录,请先登录"),
    (308, "Session expired, please log in again.", "登录状态失效,请重新登录"),
    (309, "Your access is missing a user token", "您的访问缺少用户令牌"),
    (310, "Auth token has expired", "安全令牌已过期"),
    (311, "Token generation failed", "安全令牌生成失败"),
    (312, "Auth token IP restricted", "安全令牌 IP 访问受限"),
    (313, "Auth token Browser (UA) restricted", "安全令牌浏览器 (UA) 访问受限"),
    (314, "Auth token Client restricted", "安全令牌客户端 (Client) 访问受限"),
    (315, "Auth token Scope restricted", "安全令牌内容权限 (Scope) 访问受限"),
    (400, "User registration failed", "用户注册失败"),
    (401, "User login failed", "用户登录失败"),
    (402, "Invalid username or password", "用户名或密码错误"),
    (403, "Username does not exist", "用户不存在"),
    (404, "Username already exists", "用户已经存在"),
    (405, "User email already exists", "用户邮箱已存在"),
    (406, "The username does not meet the rules, the username length is 3-15 digits, and can only contain letters, numbers or underscores", "用户名不符合规则,用户名长度为3-15位,只能包含字母、数字或下划线"),
    (407, "Password does not meet the rules", "密码不符合规则"),
    (408, "Current password verification error", "当前密码验证错误"),
    (409, "The two passwords entered are inconsistent", "两次输入的密码不一致"),
    (410, "User registration is closed, please contact the administrator to configure the config.user.register-is-enable option", "用户注册已关闭,请联系管理员配置 config.user.register-is-enable 选项"),
    (411, "This operation requires administrator privileges", "此操作需要管理员权限"),
    (412, "User local file system is disabled", "用户本地文件系统已禁用"),
    (413, "User update failed", "用户更新失败"),
    (414, "Cannot block an administrator", "无法拉黑管理员"),
    (420, "Note Vault does not exist", "笔记仓库不存在"),
    (421, "Note Vault already exists", "笔记仓库已经存在"),
    (422, "Invalid storage type", "存储类型无效"),
    (423, "Invalid cloud storage type", "云存储类型无效"),
    (430, "Note does not exist", "笔记不存在"),
    (431, "Note already exists", "笔记已经存在"),
    (432, "Get note failed", "获取笔记失败"),
    (433, "Note modify or create failed", "笔记修改或创建失败"),
    (434, "Modify note content failed", "修改笔记内容失败"),
    (435, "Delete note failed", "笔记删除失败"),
    (436, "Note list get failed", "笔记列表获取失败"),
    (437, "Note rename failed", "笔记重命名失败"),
    (438, "Note rename target note already exists", "笔记重命名目标笔记已经存在"),
    (439, "Sync note failed", "同步笔记失败"),
    (440, "Note update check failed", "笔记更新检查失败"),
    (441, "Destination note already exists", "目标笔记已存在"),
    (442, "No match found", "未找到匹配内容"),
    (443, "Invalid regex pattern", "无效的正则表达式"),
    (444, "Invalid path: path cannot contain '..'", "无效的路径：路径不能包含 '..'"),
    (445, "Folder does not exist", "文件夹不存在"),
    (446, "Folder already exists", "文件夹已经存在"),
    (447, "Get folder failed", "获取文件夹失败"),
    (448, "Folder modify or create failed", "文件夹修改或创建失败"),
    (449, "Delete folder failed", "文件夹删除失败"),
    (450, "Folder list get failed", "文件夹列表获取失败"),
    (451, "Folder rename failed", "文件夹重命名失败"),
    (455, "File does not exist", "附件不存在"),
    (456, "Get file failed", "获取附件失败"),
    (457, "File modify or create failed", "附件修改 or 创建失败"),
    (458, "Modify file content failed", "修改附件内容失败"),
    (459, "Delete file failed", "附件删除失败"),
    (460, "File list get failed", "附件列表获取失败"),
    (461, "Upload file failed", "上传附件失败"),
    (462, "File upload check failed", "上传附件失败检测失败"),
    (463, "Upload file session not found", "上传附件会话不存在"),
    (464, "File save failed", "文件保存失败"),
    (465, "File move failed", "文件移动失败"),
    (466, "File read failed", "文件读取失败"),
    (467, "File already exists", "文件已经存在"),
    (470, "Setting does not exist", "配置不存在"),
    (471, "Setting already exists", "配置已经存在"),
    (472, "Get setting failed", "获取配置失败"),
    (473, "Setting modify or create failed", "配置修改或创建失败"),
    (474, "Modify setting content failed", "修改配置内容失败"),
    (475, "Delete setting failed", "配置删除失败"),
    (476, "Setting list get failed", "配置列表获取失败"),
    (477, "Sync setting failed", "同步配置失败"),
    (478, "Setting update check failed", "配置更新检查失败"),
    (479, "Config save failed", "配置保存失败"),
    (480, "Share link not found", "分享链接不存在"),
    (481, "Share link has expired", "分享链接已过期"),
    (482, "Share link has been revoked", "分享链接已被撤销"),
    (483, "Password required for viewing", "需要密码才能查看"),
    (484, "Invalid share password", "分享密码错误"),
    (490, "Note modification conflict detected. Full content has been preserved and requires manual handling.", "检测到笔记修改冲突，已保留完整内容，需要手动处理"),
    (491, "History not found", "未找到历史记录"),
    (492, "Failed to restore history", "历史记录恢复失败"),
    (493, "Sync & backup task does not exist", "同步&备份任务不存在"),
    (494, "Failed to execute sync & backup task", "同步&备份任务执行失败"),
    (495, "Unknown sync & backup type", "未知的同步&备份类型"),
    (496, "Sync & backup task ID is required", "同步&备份任务 ID 是必填项"),
    (497, "Note repository ID is required", "笔记仓库 ID 是必填项"),
    (498, "Invalid storage ID list in sync & backup task settings", "同步&备份任务设置中的存储 ID 列表无效"),
    (499, "Sync & backup task is disabled", "同步&备份任务已禁用"),
    (500, "Storage configuration does not exist", "存储配置不存在"),
    (501, "This storage type has been disabled", "该存储类型已被禁用"),
    (502, "Storage connection test failed", "存储连接测试失败"),
    (510, "Git sync configuration does not exist", "Git 同步配置不存在"),
    (511, "Git sync task is already running", "Git 同步任务正在运行中"),
    (512, "Git validation failed", "Git 验证失败"),
    (520, "Cloudflared download failed", "Cloudflared 下载失败"),
    (521, "Cloudflared binary not found, please download the tunnel program first", "Cloudflared 隧道程序未找到，请先下载隧道程序"),
    (530, "Sync conflict detected, a conflict copy has been created", "检测到同步冲突，已生成冲突副本"),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// 钉住参数校验载荷的键值形状，防止无声漂移。
    ///
    /// Go 侧链路（`sources/server`）：
    /// 1. `cmd/run_server.go:409-415` 给 validator 注册了 `RegisterTagNameFunc`，
    ///    回调返回 **json tag**（`strings.SplitN(fld.Tag.Get("json"), ",", 2)[0]`）；
    /// 2. `pkg/app/form.go:82-90` 的 `BindAndValid` 用 `validationErr.Field()` 当键，
    ///    生成 `ValidError{Key, Message}`；
    /// 3. `pkg/app/form.go:58-64` 的 `MapsToString()` 把 `Maps()` 序列化成
    ///    `[{"<key>":"<msg>"}]` 的 JSON **字符串**，作为响应 `data`；`details` 是
    ///    逗号拼接的 `Message`。
    ///
    /// 所以「键到底是 `path` 还是 `Path`」不取决于本函数，而取决于调用方传进来的字段名：
    /// validator 里 `Field()` 取的是 json tag，**没有 json tag 的字段回退成 Go 结构体字段名**
    /// （`cache.go:143-148`：`if len(name) > 0 { customName = name }`）。
    /// 全仓 188 个 `binding` 字段里 181 个有 json tag，本仓库按 json tag 传字段名即与 Go 一致；
    /// 剩下 7 个的取舍见 `REMAINING-GAPS.md` 技术债 #6。
    #[test]
    fn validation_payload_shape_matches_go_form_maps() {
        // 主路径：字段名与文案按 `required` 译文拼接，data 是「对象数组的 JSON 字符串」。
        let (data, details) = validation_payload(&["path"], false);
        assert_eq!(details, "path is a required field");
        assert_eq!(data, r#"[{"path":"path is a required field"}]"#);

        // 多字段：顺序即入参顺序（Go 侧是结构体声明顺序），details 用逗号拼。
        let (data, details) = validation_payload(&["vault", "path"], false);
        assert_eq!(details, "vault is a required field,path is a required field");
        assert_eq!(
            data,
            r#"[{"vault":"vault is a required field"},{"path":"path is a required field"}]"#
        );

        // 中文表文案：`{0}为必填字段`（`translations/zh` 的 required 译文）。
        let (data, details) = validation_payload(&["vault"], true);
        assert_eq!(details, "vault为必填字段");
        assert_eq!(data, r#"[{"vault":"vault为必填字段"}]"#);
    }

    /// 键就是入参原样：本函数不做大小写转换，Go 结构体字段名能原样透传
    /// （若要复刻「无 json tag」字段的 `ID` / `Type` 形态，改调用方而不是改这里）。
    #[test]
    fn validation_payload_passes_field_name_verbatim() {
        let (data, details) = validation_payload(&["ID"], false);
        assert_eq!(details, "ID is a required field");
        assert_eq!(data, r#"[{"ID":"ID is a required field"}]"#);
    }
}
