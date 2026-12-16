//! 三方文本合并：`pkg/diff/diff.go` 的等价移植（P0-18）。
//!
//! Go 侧合并算法完全建立在 `github.com/sergi/go-diff/diffmatchpatch` 之上：
//! `DiffMain(base, pc, checklines)` → `PatchMake(base, diffs)` → `PatchApply`。
//! 本模块用 `diff_match_patch` crate（Neil Fraser dmp 的 Rust 移植，默认参数与
//! go-diff 一致：`diff_timeout=1.0s`、`patch_margin=4`、`match_maxbits=32`、
//! `match_threshold=0.5`、`patch_delete_threshold=0.5`、`edit_cost=0`）复刻同一流程，
//! 并把 `pkg/diff/diff.go` 的冲突判定（`hasConflict` 的行级分析）逐行移植过来。
//!
//! 与 Go 的**已知差异**（不影响「不丢数据」这一安全底线，仅影响极少数边界下的
//! 合并文本具体形态）：
//!
//! 1. **索引单位**：go-diff 的 patch 内部位置用**字节**计数（`len(aDiff.Text)`），
//!    Rust crate 用 **Unicode 标量**计数。两者各自内部自洽，因此 ASCII 文本结果
//!    完全相同；非 ASCII（中文笔记）下数值不同但指向同一文本位置，合并结果等价。
//! 2. **`MatchMaxBits` 截断**：go-diff 在「超长删除」（>32 字节）时按字节切分探针，
//!    crate 按标量切分（>32 字符）。仅影响 >32 字符的单块删除，且两侧都会做
//!    `PatchSplitMax` 与模糊定位，最终文本在实测场景一致。
//! 3. go-diff 对非法 UTF-8 有 `alignRuneStart/End` 兜底；Rust `&str` 本身保证
//!    UTF-8 合法，该分支不存在。
//!
//! 参考：
//! - `pkg/diff/diff.go:44` `MergeTexts`
//! - `pkg/diff/diff.go:138` `MergeTextsIgnoreConflictIgnoreDelete`
//! - `pkg/diff/diff.go:198` `hasConflict`
//! - `pkg/diff/diff.go:262` `lineChangeType` / `extractLineChangesFromDiffs`
//! - `pkg/diff/diff.go:381` `isOnlyAppendAtEnd`

use std::collections::BTreeMap;

use diff_match_patch::{Diff, Dmp};

/// 对齐 `pkg/diff/diff.go:27` `diffCheckLinesThreshold`：`base` 长度超过该值
/// （Go 用字节长度）时 `DiffMain` 传 `checklines=true`，启用行级加速。
const DIFF_CHECK_LINES_THRESHOLD: usize = 4096;

const DIFF_DELETE: i32 = -1;
const DIFF_INSERT: i32 = 1;
const DIFF_EQUAL: i32 = 0;

/// 合并结果（对齐 `pkg/diff/diff.go:11` `MergeResult`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeResult {
    pub content: String,
    pub has_conflict: bool,
    pub conflict_info: String,
}

impl MergeResult {
    fn ok(content: String) -> Self {
        Self {
            content,
            has_conflict: false,
            conflict_info: String::new(),
        }
    }

    fn conflict(info: &str) -> Self {
        Self {
            content: String::new(),
            has_conflict: true,
            conflict_info: info.to_string(),
        }
    }
}

fn should_check_lines(base: &str) -> bool {
    base.len() > DIFF_CHECK_LINES_THRESHOLD
}

/// `Diff` 未实现 `Clone`，按需重建一份等价副本。
fn clone_diffs(diffs: &[Diff]) -> Vec<Diff> {
    diffs
        .iter()
        .map(|d| Diff::new(d.operation, d.text.clone()))
        .collect()
}

/// 三方合并（对齐 `pkg/diff/diff.go:44` `MergeTexts`）。
///
/// `base` = 共同祖先，`pc1` = 客户端内容，`pc2` = 服务端内容；
/// `pc1_first` 决定 patch 应用顺序（Go `ws_note.go:326`）。
pub fn merge_texts(base: &str, pc1: &str, pc2: &str, pc1_first: bool) -> MergeResult {
    // 快速路径：两端做了完全相同的修改（避免 dmp 二次应用失败）。
    if pc1 == pc2 {
        return MergeResult::ok(pc1.to_string());
    }
    // 快速路径：一端没改，直接取另一端。
    if pc1 == base {
        return MergeResult::ok(pc2.to_string());
    }
    if pc2 == base {
        return MergeResult::ok(pc1.to_string());
    }

    let mut dmp = Dmp::new();
    let check = should_check_lines(base);

    let pc1_diffs = dmp.diff_main(base, pc1, check);
    let mut d1 = clone_diffs(&pc1_diffs);
    let mut pc1_patches = dmp.patch_make4(base, &mut d1);

    let pc2_diffs = dmp.diff_main(base, pc2, check);
    let mut d2 = clone_diffs(&pc2_diffs);
    let mut pc2_patches = dmp.patch_make4(base, &mut d2);

    if has_conflict(&pc1_diffs, &pc2_diffs) {
        return MergeResult::conflict("conflict detected");
    }

    let (step1_chars, step1_ok, merged_chars, step2_ok) = if pc1_first {
        let (t1, ok1) = dmp.patch_apply(&mut pc1_patches, base);
        let s1: String = t1.iter().collect();
        let (t2, ok2) = dmp.patch_apply(&mut pc2_patches, &s1);
        (t1, ok1, t2, ok2)
    } else {
        let (t1, ok1) = dmp.patch_apply(&mut pc2_patches, base);
        let s1: String = t1.iter().collect();
        let (t2, ok2) = dmp.patch_apply(&mut pc1_patches, &s1);
        (t1, ok1, t2, ok2)
    };
    let _ = step1_chars;

    if step1_ok.iter().any(|ok| !ok) {
        return MergeResult::conflict("patch apply failed in step 1");
    }
    if step2_ok.iter().any(|ok| !ok) {
        return MergeResult::conflict("patch apply failed in step 2");
    }

    MergeResult::ok(merged_chars.into_iter().collect())
}

/// 忽略冲突与删除的强制合并（对齐 `pkg/diff/diff.go:138`
/// `MergeTextsIgnoreConflictIgnoreDelete`）：过滤掉两端 diff 里的**删除**操作，
/// 只把两端的插入全部叠加到 `base` 上，从而保证「双方新增文本都保留」。
pub fn merge_texts_ignore_conflict_ignore_delete(
    base: &str,
    pc1: &str,
    pc2: &str,
    pc1_first: bool,
) -> Result<String, String> {
    let mut dmp = Dmp::new();
    let check = should_check_lines(base);

    let pc1_diffs: Vec<Diff> = dmp
        .diff_main(base, pc1, check)
        .into_iter()
        .filter(|d| d.operation != DIFF_DELETE)
        .collect();
    let mut d1 = clone_diffs(&pc1_diffs);
    let mut pc1_patches = dmp.patch_make4(base, &mut d1);

    let pc2_diffs: Vec<Diff> = dmp
        .diff_main(base, pc2, check)
        .into_iter()
        .filter(|d| d.operation != DIFF_DELETE)
        .collect();
    let mut d2 = clone_diffs(&pc2_diffs);
    let mut pc2_patches = dmp.patch_make4(base, &mut d2);

    let (step1_ok, merged_chars, step2_ok) = if pc1_first {
        let (t1, ok1) = dmp.patch_apply(&mut pc1_patches, base);
        let s1: String = t1.iter().collect();
        let (t2, ok2) = dmp.patch_apply(&mut pc2_patches, &s1);
        (ok1, t2, ok2)
    } else {
        let (t1, ok1) = dmp.patch_apply(&mut pc2_patches, base);
        let s1: String = t1.iter().collect();
        let (t2, ok2) = dmp.patch_apply(&mut pc1_patches, &s1);
        (ok1, t2, ok2)
    };

    if step1_ok.iter().any(|ok| !ok) {
        return Err("failed to apply patches from first step".to_string());
    }
    if step2_ok.iter().any(|ok| !ok) {
        return Err("failed to apply patches from second step".to_string());
    }
    Ok(merged_chars.into_iter().collect())
}

/// 行变更类型（对齐 `pkg/diff/diff.go:262`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineChangeType {
    Modified,
    Deleted,
    Inserted,
}

/// 某一行的变更（对齐 `pkg/diff/diff.go:270` `lineChange`）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct LineChange {
    change_type: LineChangeType,
    new_content: String,
    is_at_end: bool,
}

/// 冲突判定（对齐 `pkg/diff/diff.go:198` `hasConflict`）。
///
/// Go 用 `map[int]lineChange` 遍历，命中任一「同一行两方都动过且结果不同」即冲突；
/// 这里用 `BTreeMap`（遍历顺序无关，判定结果一致）。
fn has_conflict(pc1_diffs: &[Diff], pc2_diffs: &[Diff]) -> bool {
    let pc1_changes = extract_line_changes(pc1_diffs);
    let pc2_changes = extract_line_changes(pc2_diffs);

    // 特殊情况：两方都只是在文件末尾追加新行 → 不算冲突。
    if is_only_append_at_end(&pc1_changes) && is_only_append_at_end(&pc2_changes) {
        return false;
    }

    for (line_num, change1) in &pc1_changes {
        let Some(change2) = pc2_changes.get(line_num) else {
            continue;
        };
        // 两方都在末尾追加新行（内容以换行开头）→ 不冲突。
        if change1.change_type == LineChangeType::Inserted
            && change2.change_type == LineChangeType::Inserted
            && change1.is_at_end
            && change2.is_at_end
            && change1.new_content.starts_with('\n')
            && change2.new_content.starts_with('\n')
        {
            continue;
        }
        // 两方都删除同一行 → 不冲突。
        if change1.change_type == LineChangeType::Deleted
            && change2.change_type == LineChangeType::Deleted
        {
            continue;
        }
        // 修改/插入结果相同 → 不冲突。
        if change1.new_content == change2.new_content {
            continue;
        }
        return true;
    }
    false
}

/// 从 diff 列表提取行级变更（对齐 `pkg/diff/diff.go:293`
/// `extractLineChangesFromDiffs`）。
fn extract_line_changes(diffs: &[Diff]) -> BTreeMap<i32, LineChange> {
    let mut changes: BTreeMap<i32, LineChange> = BTreeMap::new();
    let mut line_num: i32 = 0;
    let mut total_lines: i32 = 0;

    // 先统计原文（base）总行数：等于 equal + delete 里的换行数。
    for d in diffs {
        if d.operation == DIFF_EQUAL || d.operation == DIFF_DELETE {
            total_lines += d.text.chars().filter(|c| *c == '\n').count() as i32;
        }
    }

    for (i, d) in diffs.iter().enumerate() {
        match d.operation {
            DIFF_EQUAL => {
                line_num += d.text.chars().filter(|c| *c == '\n').count() as i32;
            }
            DIFF_DELETE => {
                let start_line = line_num;
                let deleted_text = d.text.as_str();
                // 紧跟插入 → 视为「修改」，newContent 取插入内容。
                let is_modify =
                    i + 1 < diffs.len() && diffs[i + 1].operation == DIFF_INSERT;
                let new_content = if is_modify {
                    diffs[i + 1].text.clone()
                } else {
                    String::new()
                };

                let mut current_line = start_line;
                for ch in deleted_text.chars() {
                    let change = if is_modify {
                        LineChange {
                            change_type: LineChangeType::Modified,
                            new_content: new_content.clone(),
                            is_at_end: current_line >= total_lines - 1,
                        }
                    } else {
                        LineChange {
                            change_type: LineChangeType::Deleted,
                            new_content: String::new(),
                            is_at_end: current_line >= total_lines - 1,
                        }
                    };
                    changes.insert(current_line, change);
                    if ch == '\n' {
                        current_line += 1;
                        line_num += 1;
                    }
                }
                // 删除文本不以换行结尾：当前行也要记录（对齐 Go 同位置逻辑）。
                if !deleted_text.is_empty() && !deleted_text.ends_with('\n') {
                    let change = if is_modify {
                        LineChange {
                            change_type: LineChangeType::Modified,
                            new_content,
                            is_at_end: current_line >= total_lines - 1,
                        }
                    } else {
                        LineChange {
                            change_type: LineChangeType::Deleted,
                            new_content: String::new(),
                            is_at_end: current_line >= total_lines - 1,
                        }
                    };
                    changes.insert(current_line, change);
                }
            }
            DIFF_INSERT => {
                // 纯插入（前一个不是删除）。
                if i == 0 || diffs[i - 1].operation != DIFF_DELETE {
                    changes.insert(
                        line_num,
                        LineChange {
                            change_type: LineChangeType::Inserted,
                            new_content: d.text.clone(),
                            is_at_end: line_num >= total_lines,
                        },
                    );
                }
            }
            _ => {}
        }
    }

    changes
}

/// 是否「只在文件末尾追加新行」（对齐 `pkg/diff/diff.go:381` `isOnlyAppendAtEnd`）。
fn is_only_append_at_end(changes: &BTreeMap<i32, LineChange>) -> bool {
    if changes.is_empty() {
        return false;
    }
    for change in changes.values() {
        if change.change_type != LineChangeType::Inserted {
            return false;
        }
        if !change.is_at_end {
            return false;
        }
        // 插入内容必须以换行开头（= 新增一整行）；否则是「在现有行末尾追加」。
        if !change.new_content.starts_with('\n') {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 对齐 `pkg/diff/diff_test.go:109` `TestMergeTexts_BasicScenarios`。
    #[test]
    fn merge_texts_basic_scenarios() {
        struct Case {
            name: &'static str,
            base: &'static str,
            pc1: &'static str,
            pc2: &'static str,
            want_conflict: bool,
            want_contains: Option<&'static str>,
            want_not_contains: Option<&'static str>,
        }
        let cases = [
            Case {
                name: "no changes",
                base: "Hello World",
                pc1: "Hello World",
                pc2: "Hello World",
                want_conflict: false,
                want_contains: Some("Hello World"),
                want_not_contains: None,
            },
            Case {
                name: "pc1 only change",
                base: "Hello",
                pc1: "Hello World",
                pc2: "Hello",
                want_conflict: false,
                want_contains: Some("World"),
                want_not_contains: None,
            },
            Case {
                name: "pc2 only change",
                base: "Hello",
                pc1: "Hello",
                pc2: "Hello Kiro",
                want_conflict: false,
                want_contains: Some("Kiro"),
                want_not_contains: None,
            },
            Case {
                name: "both add different content",
                base: "Hello",
                pc1: "Hello World",
                pc2: "Hello Kiro",
                want_conflict: true,
                want_contains: None,
                want_not_contains: None,
            },
            Case {
                name: "pc1 delete paragraph",
                base: "Line1\nLine2\nLine3",
                pc1: "Line1\nLine3",
                pc2: "Line1\nLine2\nLine3",
                want_conflict: false,
                want_contains: None,
                want_not_contains: Some("Line2"),
            },
            Case {
                name: "delete-modify conflict",
                base: "Line1\nLine2\nLine3",
                pc1: "Line1\nLine3",
                pc2: "Line1\nLine2 Modified\nLine3",
                want_conflict: true,
                want_contains: None,
                want_not_contains: None,
            },
        ];
        for c in cases {
            let r = merge_texts(c.base, c.pc1, c.pc2, true);
            assert_eq!(r.has_conflict, c.want_conflict, "case {}", c.name);
            if !r.has_conflict {
                if let Some(w) = c.want_contains {
                    assert!(r.content.contains(w), "case {}: {:?}", c.name, r.content);
                }
                if let Some(w) = c.want_not_contains {
                    assert!(!r.content.contains(w), "case {}: {:?}", c.name, r.content);
                }
            }
        }
    }

    /// 对齐 `pkg/diff/diff_test.go:18` 的删除保留性质。
    #[test]
    fn single_side_delete_is_preserved() {
        for id in 1..50 {
            let to_delete = format!("__DELETE_ME_{id}__");
            let base = format!("prefix{to_delete}suffix");
            let pc1 = "prefixsuffix".to_string();
            let r = merge_texts(&base, &pc1, &base, true);
            assert!(!r.has_conflict);
            assert!(!r.content.contains(&to_delete), "{}", r.content);
        }
    }

    /// 对齐 `pkg/diff/merge_scenarios_test.go:14` `TestScenario_DailyNoteEditing`。
    #[test]
    fn scenario_daily_note_editing() {
        let base = "# 2024-01-10 日记\n\n## 早晨\n今天早起跑步了\n\n## 下午\n下午开会讨论项目\n\n## 晚上\n晚上看了一部电影";
        let phone = "# 2024-01-10 日记\n\n## 早晨\n今天早起跑步了，跑了5公里\n\n## 下午\n下午开会讨论项目\n\n## 晚上\n晚上看了一部电影";
        let desktop = "# 2024-01-10 日记\n\n## 早晨\n今天早起跑步了\n\n## 下午\n下午开会讨论项目，决定下周上线\n\n## 晚上\n晚上看了一部电影";
        let r = merge_texts(base, phone, desktop, true);
        assert!(!r.has_conflict, "不同段落编辑应无冲突: {:?}", r.conflict_info);
        assert!(r.content.contains("跑了5公里"), "{}", r.content);
        assert!(r.content.contains("决定下周上线"), "{}", r.content);

        // 同一段落编辑 → 冲突。
        let base2 = "# 会议记录\n\n参会人员：张三、李四\n会议内容：讨论Q1计划";
        let phone2 = "# 会议记录\n\n参会人员：张三、李四、王五\n会议内容：讨论Q1计划";
        let desktop2 = "# 会议记录\n\n参会人员：张三、李四、赵六\n会议内容：讨论Q1计划";
        assert!(merge_texts(base2, phone2, desktop2, true).has_conflict);

        // 一端删除段落，另一端修改同段落 → 冲突。
        let base3 = "# 待办事项\n\n- [ ] 买菜\n- [ ] 取快递\n- [ ] 交水电费";
        let phone3 = "# 待办事项\n\n- [ ] 买菜\n- [ ] 交水电费";
        let desktop3 = "# 待办事项\n\n- [ ] 买菜\n- [x] 取快递\n- [ ] 交水电费";
        assert!(merge_texts(base3, phone3, desktop3, true).has_conflict);
    }

    /// 对齐 `pkg/diff/merge_scenarios_test.go:155` `TestScenario_ListEditing`。
    #[test]
    fn scenario_list_editing() {
        // 两端都在列表末尾追加不同项 → 无冲突且都保留。
        let r = merge_texts(
            "- 苹果\n- 香蕉",
            "- 苹果\n- 香蕉\n- 橙子",
            "- 苹果\n- 香蕉\n- 葡萄",
            true,
        );
        assert!(!r.has_conflict, "{:?}", r.conflict_info);
        for want in ["苹果", "香蕉", "橙子", "葡萄"] {
            assert!(r.content.contains(want), "{want} 缺失: {}", r.content);
        }

        // 一端开头、一端末尾添加 → 都保留。
        let r = merge_texts(
            "- 项目B\n- 项目C",
            "- 项目A\n- 项目B\n- 项目C",
            "- 项目B\n- 项目C\n- 项目D",
            true,
        );
        assert!(!r.has_conflict, "{:?}", r.conflict_info);
        for want in ["项目A", "项目B", "项目C", "项目D"] {
            assert!(r.content.contains(want), "{want} 缺失: {}", r.content);
        }

        // 两端删除同一项 → 无冲突。
        let r = merge_texts(
            "- 保留1\n- 删除我\n- 保留2",
            "- 保留1\n- 保留2",
            "- 保留1\n- 保留2",
            true,
        );
        assert!(!r.has_conflict);
        assert_eq!(r.content, "- 保留1\n- 保留2");

        // 同一列表项不同修改 → 冲突。
        assert!(merge_texts(
            "- 任务：写文档",
            "- 任务：写文档（已完成）",
            "- 任务：写文档（进行中）",
            true
        )
        .has_conflict);
    }

    /// 对齐 `pkg/diff/merge_scenarios_test.go:496` `TestScenario_EmptyAndWhitespace`。
    #[test]
    fn scenario_empty_and_whitespace() {
        // 空 base 两端都添加不同内容 → 冲突。
        assert!(merge_texts("", "设备1添加的内容", "设备2添加的内容", true).has_conflict);
        // 一端清空、另一端修改 → 冲突。
        assert!(merge_texts("原始内容\n第二行", "", "原始内容（已修改）\n第二行", true).has_conflict);
        // 两端都清空 → 无冲突。
        let r = merge_texts("要删除的内容", "", "", true);
        assert!(!r.has_conflict);
        assert_eq!(r.content, "");
    }

    /// 对齐 `pkg/diff/merge_scenarios_test.go:113` `TestScenario_CodeSnippetEditing`。
    #[test]
    fn scenario_code_snippet_editing() {
        let base = "```go\npackage main\n\nfunc main() {\n}\n```";
        let d1 = "```go\npackage main\n\nfunc hello() {\n\tprintln(\"hello\")\n}\n\nfunc main() {\n}\n```";
        let d2 = "```go\npackage main\n\nfunc main() {\n\thello()\n}\n```";
        let r = merge_texts(base, d1, d2, true);
        assert!(!r.has_conflict, "{:?}", r.conflict_info);
        assert!(r.content.contains("func hello()"), "{}", r.content);
        assert!(r.content.contains("hello()\n}"), "{}", r.content);

        assert!(merge_texts(
            "```python\ndef calculate(x):\n    return x * 2\n```",
            "```python\ndef calculate(x):\n    return x * 3\n```",
            "```python\ndef calculate(x):\n    return x + 2\n```",
            true
        )
        .has_conflict);
    }

    /// 强制合并必须保留双方新增文本（这是「冲突时不丢数据」的最后一道防线）。
    #[test]
    fn force_merge_keeps_both_sides() {
        let base = "共同开头\n";
        let client = "共同开头\n客户端新增\n";
        let server = "共同开头\n服务端新增\n";
        let merged = merge_texts_ignore_conflict_ignore_delete(base, client, server, true)
            .expect("force merge");
        assert!(merged.contains("客户端新增"), "{merged}");
        assert!(merged.contains("服务端新增"), "{merged}");

        // pc1First 反向：两端文本都应保留，仅顺序可能不同。
        let merged2 = merge_texts_ignore_conflict_ignore_delete(base, client, server, false)
            .expect("force merge");
        assert!(merged2.contains("客户端新增"), "{merged2}");
        assert!(merged2.contains("服务端新增"), "{merged2}");
    }

    /// `pc1_first` 只影响顺序，不应影响「双方改动都在」这一结果。
    #[test]
    fn pc1_first_order_keeps_both_changes() {
        let base = "A\nB\nC\nD\nE\n";
        let client = "A\nB-client\nC\nD\nE\n";
        let server = "A\nB\nC\nD-server\nE\n";
        for first in [true, false] {
            let r = merge_texts(base, client, server, first);
            assert!(!r.has_conflict, "first={first} {:?}", r.conflict_info);
            assert!(r.content.contains("B-client"), "first={first} {}", r.content);
            assert!(r.content.contains("D-server"), "first={first} {}", r.content);
        }
    }

    /// 长 base（> 4096 字节）走 checklines 分支，结果仍应正确合并两端改动。
    #[test]
    fn large_base_uses_checklines_and_merges() {
        let mut base = String::new();
        for i in 0..500 {
            base.push_str(&format!("line {i} 内容\n"));
        }
        assert!(base.len() > DIFF_CHECK_LINES_THRESHOLD);

        // 两端都在末尾「新增一行」（插入内容以换行开头）→ Go 视为非冲突，应都保留。
        let client = format!("{base}\nclient 追加行\n");
        let server = format!("{base}\nserver 追加行\n");
        let r = merge_texts(&base, &client, &server, true);
        assert!(!r.has_conflict, "{:?}", r.conflict_info);
        assert!(r.content.contains("client 追加行"), "len={}", r.content.len());
        assert!(r.content.contains("server 追加行"), "len={}", r.content.len());

        // 对照：在最后一行末尾直接拼接（插入内容**不**以换行开头）→ Go 的
        // `isOnlyAppendAtEnd` 判定为「在现有行末尾追加」，同样位置的不同追加属于冲突。
        // 这里锁住该行为，避免后续误改成交叉合并。
        let client2 = format!("{base}client 追加");
        let server2 = format!("{base}server 追加");
        assert!(
            merge_texts(&base, &client2, &server2, true).has_conflict,
            "行尾无换行追加应判定冲突（与 Go isOnlyAppendAtEnd 一致）"
        );
    }
}
