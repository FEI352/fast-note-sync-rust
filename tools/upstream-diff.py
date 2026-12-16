#!/usr/bin/env python3
"""upstream-diff — FNS 契约提取与比对工具

上游 haierkeys/fast-note-sync-service 是 Go 实现，本仓库是 Rust 重写。
上游恢复更新时，我们要跟的是**它对外承诺的接口和行为**，不是它的 Go 代码。
本工具把「跟上游」变成一张可勾选的变更清单。

## 提取的契约维度

| 维度 | Go 来源 | Rust 来源 |
|---|---|---|
| REST 路由（方法+路径） | internal/routers/router_*.go | src/routes/mod.rs |
| DTO 字段（json tag） | internal/dto/*.go | （Rust 无集中 DTO，见下） |
| WebSocket action | internal/routers/websocket_router/action.go | src/ws.rs |
| 业务错误码 | pkg/code/*.go | src/code.rs |
| MCP 工具名 | internal/routers/mcp_router/*.go | src/mcp.rs, src/mcp_file_tools.rs |

> Rust 侧响应体是 `json!({...})` 内联构造，没有可静态提取的 DTO 类型表。
> 所以 DTO 维度只做 Go↔Go 比对（上游发版时最有用的那种），
> 以及「Go 的 json tag 是否出现在 Rust 源码里」的弱覆盖检查。

## 用法

    # 1. 提取当前 vendored 的上游快照（Go）
    ./tools/upstream-diff.py extract go sources/server -o /tmp/go.json

    # 2. 提取我们的 Rust 实现
    ./tools/upstream-diff.py extract rust fns-rust -o /tmp/rust.json

    # 3. 上下游契约 vs 我们的实现（覆盖率）
    ./tools/upstream-diff.py diff /tmp/go.json /tmp/rust.json \\
        --labels "Go 3.6.1,Rust"

    # 4. 上游两个 tag 之间变了什么（跟上游的主路径）
    ./tools/upstream-diff.py upstream --repo https://github.com/haierkeys/fast-note-sync-service.git \\
        --from 3.6.1 --to 3.7.0

    # 5. 上游有没有新版本
    ./tools/upstream-diff.py check --repo https://github.com/haierkeys/fast-note-sync-service.git \\
        --since 3.6.1

退出码：diff/check 发现差异返回 1，无差异返回 0。

## 已知的静态分析局限（读结果时必须知道）

1. **动态注册的路由抓不到**。Go 侧有 `add("/user/auth/oidc/callback/:providerID")`
   这类辅助函数注册，Rust 侧有 `nest_service`，静态扫描都会漏。
   这类差异表现为「只在某侧出现」，需要人工确认。
2. **Rust 侧没有集中 DTO**，响应体是 `json!({...})` 内联构造。
   所以 DTO 维度只在 Go↔Go 比对时可靠；`--weak-dto` 是启发式，噪声大。
3. **错误码按码值比对**，不按常量名（Go `ErrorX` vs Rust `ERR_X`）。
   名字差异属风格问题，不计入差异。
4. **静态挂载做前缀覆盖归一**（Go `StaticFS("/")` ≡ Rust `/x` + `/x/{*path}`）。
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# 通用：源码预处理
# ---------------------------------------------------------------------------


def strip_comments(src: str, line_comment: str = "//", block: tuple[str, str] | None = ("/*", "*/")) -> str:
    """去掉注释，但**保留字符串字面量**。

    URL 里含 `//`，天真的正则会把 `"https://..."` 后半截吃掉，
    导致路由/常量解析错位。这里用状态机逐字符扫描。
    去掉注释时保留换行，保证行号与原文一致，便于报错定位。
    """
    out: list[str] = []
    i, n = 0, len(src)
    in_str: str | None = None
    while i < n:
        ch = src[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:  # 转义
                out.append(src[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        # 字符串起点
        if ch in ('"', "'", "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        # 行注释
        if src.startswith(line_comment, i):
            j = src.find("\n", i)
            if j == -1:
                break
            out.append("\n")
            i = j + 1
            continue
        # 块注释
        if block and src.startswith(block[0], i):
            j = src.find(block[1], i + len(block[0]))
            if j == -1:
                break
            out.append("\n" * src.count("\n", i, j))
            i = j + len(block[1])
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Go 提取
# ---------------------------------------------------------------------------

GO_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "Any", "CONNECT", "TRACE"}


def _join_path(*parts: str) -> str:
    """把分组前缀与路由路径拼成规范化的绝对路径。"""
    p = ""
    for seg in parts:
        if not seg:
            continue
        p = p.rstrip("/") + "/" + seg.strip("/") if p else "/" + seg.strip("/")
    p = re.sub(r"/{2,}", "/", p)
    return p or "/"


# 四类路径参数，顺序**必须**如此：`{*name}` 要先于 `*name`，否则 `{*filepath}` 里的
# `*filepath` 会被单独吃掉、留下一个孤立的 `{`。
#   `{*name}`（axum catch-all）/ `{name}`（axum）/ `*name`（gin catch-all）/ `:name`（gin）
_PARAM_RE = re.compile(
    r"\{\*([A-Za-z0-9_]+)\}|\{([A-Za-z0-9_]+)\}|\*([A-Za-z0-9_]+)|:([A-Za-z0-9_]+)"
)


def norm_path(p: str) -> str:
    """把路径参数统一成 `{}`，让 Go 的 `:id` / `*filepath` 与 Rust 的
    `{id}` / `{*filepath}` 可比较（catch-all 与单段都归一为 `{}`，
    区别留给 [`path_params`]）。"""
    p = _PARAM_RE.sub("{}", p)
    p = re.sub(r"/{2,}", "/", p)
    if len(p) > 1:
        p = p.rstrip("/")
    return p or "/"


def path_params(p: str) -> list[str]:
    """参数名列表；catch-all 统一加 `*` 前缀（Go `*filepath` ≡ Rust `{*filepath}`）。

    这样「两边都是 catch-all」不算漂移，「一边 catch-all、一边单段」仍会被报出来。
    """
    out = []
    for m in _PARAM_RE.finditer(p):
        brace_star, brace_plain, gin_star, gin_plain = m.groups()
        if brace_star:
            out.append("*" + brace_star)
        elif brace_plain:
            out.append(brace_plain)
        elif gin_star:
            out.append("*" + gin_star)
        else:
            out.append(gin_plain)
    return out


def _mk_route(routes: dict, path: str, methods) -> None:
    key = norm_path(path)
    slot = routes.setdefault(key, {"methods": set(), "params": path_params(path), "raw": path})
    slot["methods"].update(methods)


def _finish_routes(routes: dict) -> dict:
    out = {}
    for k in sorted(routes):
        v = routes[k]
        out[k] = {"methods": sorted(v["methods"]), "params": v["params"], "raw": v["raw"]}
    return out


def go_routes(root: Path) -> dict:
    """解析 internal/routers/router_*.go，返回 {path: [METHOD, ...]}。

    处理三类注册：
      - `api := r.Group("/api")` 分组链（含嵌套、`Group("")` 空前缀）
      - `auth.GET("/note", handler)`
      - `r.Group("/assets", ...).StaticFS("/", ...)` 静态挂载
    """
    routes: dict = {}
    routers = root / "internal" / "routers"
    if not routers.is_dir():
        return {}

    # 分组变量 → 前缀。**必须跨文件共享**：router_mcp.go 用到的 `api`
    # 是在 router_api.go 里定义的，按文件重建前缀表会漏掉整个 MCP 路由组。
    prefix: dict[str, str] = {"r": ""}

    for gofile in sorted(routers.glob("router_*.go")):
        if gofile.name.endswith("_test.go"):
            continue
        src = strip_comments(read_text(gofile))

        # 分组定义（可多轮，支持 var 依赖前面已解析的前缀）
        for _ in range(3):
            for m in re.finditer(r"(\w+)\s*:?=\s*(\w+)\.Group\(\s*\"([^\"]*)\"", src):
                var, parent, seg = m.group(1), m.group(2), m.group(3)
                if parent in prefix or parent == "r":
                    prefix[var] = _join_path(prefix.get(parent, ""), seg)

        # 静态挂载：x.Group(...).StaticFS("path", fs)。允许 Group(...) 里再嵌套一层括号
        # （中间件调用形如 StaticCompressMiddleware(frontendFiles)）。
        for m in re.finditer(
            r"(\w+)\.Group\(((?:[^()]|\([^()]*\))*)\)\.(?:StaticFS|Static)\(\s*\"([^\"]*)\"", src
        ):
            gm = re.match(r'\s*"([^"]*)"', m.group(2))
            if not gm:
                continue
            _mk_route(
                routes,
                _join_path(prefix.get(m.group(1), ""), gm.group(1), m.group(3)),
                ["STATIC"],
            )

        # .Match([]string{http.MethodGet, ...}, "path", handler)
        for m in re.finditer(r"(\w+)\.Match\(\s*\[\]string\{([^}]*)\}\s*,\s*\"([^\"]*)\"", src):
            var, meths, path = m.group(1), m.group(2), m.group(3)
            if var not in prefix:
                continue
            found = re.findall(r"Method([A-Z][A-Za-z]*)", meths)
            if found:
                _mk_route(routes, _join_path(prefix[var], path), [x.upper() for x in found])

        # 普通路由：var.METHOD("path", ...)
        method_alt = "|".join(sorted(GO_METHODS))
        for m in re.finditer(rf"(\w+)\.({method_alt})\(\s*\"([^\"]*)\"", src):
            var, meth, path = m.group(1), m.group(2), m.group(3)
            if var not in prefix:  # 不是已知分组（可能是别的对象）
                continue
            p = _join_path(prefix[var], path)
            for one in (["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] if meth == "Any" else [meth.upper()]):
                _mk_route(routes, p, [one])

    return _finish_routes(routes)


def go_dtos(root: Path) -> dict[str, dict[str, str]]:
    """解析 internal/dto/*.go，返回 {StructName: {jsonTag: goType}}。"""
    dtos: dict[str, dict[str, str]] = {}
    d = root / "internal" / "dto"
    if not d.is_dir():
        return {}
    for gofile in sorted(d.glob("*.go")):
        if gofile.name.endswith("_test.go"):
            continue
        src = strip_comments(read_text(gofile))
        for m in re.finditer(r"type\s+(\w+)\s+struct\s*\{(.*?)\n\}", src, re.S):
            name, body = m.group(1), m.group(2)
            fields: dict[str, str] = {}
            for line in body.splitlines():
                fm = re.match(
                    r"\s*(\w+)\s+([\w\[\]\*\.]+)\s+`([^`]*)`",
                    line,
                )
                if not fm:
                    continue
                fname, ftype, tags = fm.group(1), fm.group(2), fm.group(3)
                jm = re.search(r'json:"([^",]*)', tags)
                key = jm.group(1) if jm and jm.group(1) not in ("", "-") else fname
                fields[key] = ftype
            if fields:
                dtos[name] = dict(sorted(fields.items()))
    return dict(sorted(dtos.items()))


def go_ws_actions(root: Path) -> dict[str, str]:
    """解析 websocket_router/action.go，返回 {action: "recv"|"send"}。"""
    f = root / "internal" / "routers" / "websocket_router" / "action.go"
    if not f.is_file():
        return {}
    src = strip_comments(read_text(f))
    out: dict[str, str] = {}
    for m in re.finditer(r'(\w+)\s+WebSocket(Receive|Send)Action\s*=\s*"([^"]+)"', src):
        out[m.group(3)] = "recv" if m.group(2) == "Receive" else "send"
    return dict(sorted(out.items()))


def go_error_codes(root: Path) -> dict[str, int]:
    """解析 pkg/code/*.go，返回 {CodeName: number}。"""
    d = root / "pkg" / "code"
    if not d.is_dir():
        return {}
    out: dict[str, int] = {}
    for gofile in sorted(d.glob("*.go")):
        if gofile.name.endswith("_test.go"):
            continue
        src = strip_comments(read_text(gofile))
        for m in re.finditer(r"(\w+)\s*=\s*New(?:Error|Suss)\(\s*(\d+)", src):
            out[m.group(1)] = int(m.group(2))
    return dict(sorted(out.items()))


# JSON-RPC / MCP 协议方法不是「工具」，提取时必须排除
JSONRPC_METHODS = {
    "ping", "initialize", "initialized", "shutdown", "exit",
    "tools/list", "tools/call", "tools", "notifications/initialized",
    "resources/list", "resources/read", "resources/templates/list",
    "prompts/list", "prompts/get", "completion/complete", "logging/setLevel",
}


def go_mcp_tools(root: Path) -> list[str]:
    d = root / "internal" / "routers" / "mcp_router"
    if not d.is_dir():
        return []
    names: set[str] = set()
    for gofile in sorted(d.glob("*.go")):
        if gofile.name.endswith("_test.go"):
            continue
        src = strip_comments(read_text(gofile))
        names.update(re.findall(r'mcp\.NewTool\(\s*"([^"]+)"', src))
    return sorted(n for n in names if n not in JSONRPC_METHODS)


# ---------------------------------------------------------------------------
# Rust 提取
# ---------------------------------------------------------------------------


def _split_args(s: str, start: int) -> list[str]:
    """从 s[start]（左括号）开始，按顶层逗号切分子串，返回各实参。"""
    depth = 0
    args: list[str] = []
    cur: list[str] = []
    in_str: str | None = None
    i = start
    while i < len(s):
        ch = s[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(s):
                cur.append(s[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            if depth > 1:
                cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return [a for a in args if a]
            cur.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        args.append("".join(cur).strip())
    return [a for a in args if a]


RUST_METHOD_CALLS = {
    "get": "GET",
    "post": "POST",
    "put": "PUT",
    "delete": "DELETE",
    "patch": "PATCH",
    "head": "HEAD",
    "options": "OPTIONS",
    "trace": "TRACE",
    "any": None,  # on(any) / any() 展开为全部常见方法
}
ALL_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]


def rust_routes(root: Path) -> dict:
    """解析 src 下**所有** .rs 的 `.route("path", handler)`。

    不能只读 routes/mod.rs：静态与 SPA 路由注册在 webui_static.rs，
    漏掉会把已实现的 `/webgui`、`/attachments/*` 误报成缺失。
    """
    files = sorted((root / "src").rglob("*.rs"))
    if not files:
        return {}
    src = "\n".join(strip_comments(read_text(f), line_comment="//", block=("/*", "*/")) for f in files)
    routes: dict = {}

    for m in re.finditer(r"\.route\(", src):
        args = _split_args(src, m.end() - 1)
        if len(args) < 2:
            continue
        pm = re.match(r'\s*"([^"]+)"', args[0])
        if not pm:
            continue
        path = pm.group(1)
        handler_expr = args[1]

        methods: set[str] = set()
        # get(a).post(b)
        for cm in re.finditer(r"\b(" + "|".join(RUST_METHOD_CALLS) + r")\s*\(", handler_expr):
            meth = RUST_METHOD_CALLS[cm.group(1)]
            if meth is None:
                methods.update(ALL_METHODS)
            else:
                methods.add(meth)
        # .on(MethodFilter::HEAD, ...)
        for fm in re.finditer(r"MethodFilter::(\w+)", handler_expr):
            methods.add(fm.group(1).upper())

        if not methods:
            continue
        key = path if path.startswith("/") else "/" + path
        _mk_route(routes, key, methods)

    return _finish_routes(routes)


def rust_ws_actions(root: Path) -> dict[str, str]:
    """解析 src/ws*.rs 里的 `const ACT_X: &str = "Y"`。

    Rust 侧没有 recv/send 的类型区分，这里统一记 "both"，
    比对时只看 action 名字集合的增删（方向差异在 Go↔Go 比对里体现）。
    """
    out: dict[str, str] = {}
    for f in sorted(root.glob("src/ws*.rs")):
        src = strip_comments(read_text(f))
        for m in re.finditer(r'const\s+ACT_\w+\s*:\s*&str\s*=\s*"([^"]+)"', src):
            out[m.group(1)] = "both"
    return dict(sorted(out.items()))


def rust_error_codes(root: Path) -> dict[str, int]:
    """扫描 src 下所有 .rs 的 `const X: i32 = N;`。

    不能只读 code.rs：部分码定义在使用方模块里
    （如 share 的 480–484 定义在 routes/share.rs），只读 code.rs 会误报缺失。
    """
    out: dict[str, int] = {}
    for f in sorted((root / "src").rglob("*.rs")):
        src = strip_comments(read_text(f))
        for m in re.finditer(
            r"(?:pub(?:\s*\([^)]*\))?\s+)?const\s+([A-Z][A-Z0-9_]*)\s*:\s*i32\s*=\s*(\d+)\s*;", src
        ):
            out.setdefault(m.group(1), int(m.group(2)))
    return dict(sorted(out.items()))


def rust_mcp_tools(root: Path) -> list[str]:
    """mcp.rs / mcp_file_tools.rs 里工具分发用的字符串 match 分支。"""
    names: set[str] = set()
    for name in ("mcp.rs", "mcp_file_tools.rs"):
        f = root / "src" / name
        if not f.is_file():
            continue
        src = strip_comments(read_text(f))
        # 只取「行首缩进 + "tool_name" =>」形式，避免抓到 json 键
        names.update(re.findall(r'^\s*"([a-z][a-z0-9_]+)"\s*=>', src, re.M))
    return sorted(n for n in names if n not in JSONRPC_METHODS)


# ---------------------------------------------------------------------------
# 契约组装
# ---------------------------------------------------------------------------


def extract(side: str, root: Path, rust_src: Path | None = None) -> dict:
    if side == "go":
        return {
            "side": "go",
            "source": str(root),
            "routes": go_routes(root),
            "dtos": go_dtos(root),
            "ws_actions": go_ws_actions(root),
            "error_codes": go_error_codes(root),
            "mcp_tools": go_mcp_tools(root),
        }
    if side == "rust":
        return {
            "side": "rust",
            "source": str(root),
            "routes": rust_routes(root),
            "dtos": {},
            "ws_actions": rust_ws_actions(root),
            "error_codes": rust_error_codes(root),
            "mcp_tools": rust_mcp_tools(root),
        }
    raise SystemExit(f"未知 side: {side}")


# ---------------------------------------------------------------------------
# 比对
# ---------------------------------------------------------------------------


def _rel(a: set, b: set) -> tuple[list, list]:
    return sorted(a - b), sorted(b - a)


def diff_contracts(
    a: dict, b: dict, la: str, lb: str, rust_root: Path | None = None, weak_dto: bool = False
) -> dict:
    report: dict = {"labels": [la, lb], "sections": {}}

    # ---- 路由 ----
    ra, rb = a.get("routes", {}), b.get("routes", {})

    def static_covered(path: str, other: dict) -> bool:
        """静态挂载的前缀覆盖判定。

        Go 用 `Group("/assets").StaticFS("/")` 表达「整个子树」，
        Rust 用显式的 `/assets` + `/assets/{*path}`。
        两者等价，不该报成「缺失/新增」。
        """
        for op, ent in other.items():
            if "STATIC" not in ent.get("methods", []):
                continue
            a_seg = path.strip("/").split("/")
            b_seg = op.strip("/").split("/") if op != "/" else []
            n = min(len(a_seg), len(b_seg))
            if a_seg[:n] == b_seg[:n]:
                return True
        return False

    only_a = sorted(p for p in set(ra) - set(rb) if not static_covered(p, rb))
    only_b = sorted(p for p in set(rb) - set(ra) if not static_covered(p, ra))
    method_drift = []
    param_drift = []
    for p in sorted(set(ra) & set(rb)):
        ma, mb = ra[p].get("methods", []), rb[p].get("methods", [])
        # 静态挂载（Go STATIC）与显式 GET 路由语义等价，不算漂移
        if sorted(set(ma) - {"STATIC"}) == sorted(set(mb) - {"STATIC"}):
            continue
        if ma != mb:
            method_drift.append({"path": ra[p].get("raw", p), la: ma, lb: mb})
        pa, pb = ra[p].get("params", []), rb[p].get("params", [])
        if pa != pb:
            param_drift.append({"path": ra[p].get("raw", p), la: pa, lb: pb})
    report["sections"]["routes"] = {
        f"only_in_{la}": only_a,
        f"only_in_{lb}": only_b,
        "method_drift": method_drift,
        "param_name_drift": param_drift,
        "counts": {la: len(ra), lb: len(rb)},
    }

    # ---- DTO（仅当两侧都有 DTO 表时才比；Rust 侧为空）----
    da, db = a.get("dtos", {}), b.get("dtos", {})
    dto_sec: dict = {"counts": {la: len(da), lb: len(db)}}
    if da and db:
        only_dto_a, only_dto_b = _rel(set(da), set(db))
        field_drift = []
        for s in sorted(set(da) & set(db)):
            add, rem = _rel(set(da[s]), set(db[s]))
            if add or rem:
                field_drift.append({"struct": s, f"fields_only_in_{la}": add, f"fields_only_in_{lb}": rem})
        dto_sec.update(
            {
                f"structs_only_in_{la}": only_dto_a,
                f"structs_only_in_{lb}": only_dto_b,
                "field_drift": field_drift,
            }
        )
    elif da and not db and rust_root is not None and weak_dto:
        # Go ↔ Rust：用「json tag 是否出现在 Rust 源码里」做弱覆盖检查
        blob = "\n".join(
            read_text(p) for p in sorted((rust_root / "src").rglob("*.rs"))
        )
        absent = []
        for struct, fields in da.items():
            missing = [k for k in fields if f'"{k}"' not in blob and f"{k}:" not in blob]
            if missing:
                absent.append({"struct": struct, "keys_not_found_in_rust": missing})
        dto_sec["weak_coverage"] = absent
        dto_sec["note"] = "Rust 无集中 DTO；此节仅表示 Go 的 json 键在 Rust 源码中未出现"
    report["sections"]["dtos"] = dto_sec

    # ---- WS action ----
    wa, wb = a.get("ws_actions", {}), b.get("ws_actions", {})
    only_wa, only_wb = _rel(set(wa), set(wb))
    dir_drift = [
        {"action": k, la: wa[k], lb: wb[k]}
        for k in sorted(set(wa) & set(wb))
        if wa[k] != wb[k] and "both" not in (wa[k], wb[k])
    ]
    report["sections"]["ws_actions"] = {
        f"only_in_{la}": only_wa,
        f"only_in_{lb}": only_wb,
        "direction_drift": dir_drift,
        "counts": {la: len(wa), lb: len(wb)},
    }

    # ---- 错误码（按码值比对：Go 用 ErrorX、Rust 用 ERR_X，名字风格不同但码值应一致）----
    ca, cb = a.get("error_codes", {}), b.get("error_codes", {})
    na: dict[int, list[str]] = {}
    nb: dict[int, list[str]] = {}
    for name, num in ca.items():
        na.setdefault(num, []).append(name)
    for name, num in cb.items():
        nb.setdefault(num, []).append(name)
    only_num_a = sorted(set(na) - set(nb))
    only_num_b = sorted(set(nb) - set(na))
    report["sections"]["error_codes"] = {
        f"only_in_{la}": [{"code": n, "names": na[n]} for n in only_num_a],
        f"only_in_{lb}": [{"code": n, "names": nb[n]} for n in only_num_b],
        "shared": len(set(na) & set(nb)),
        "counts": {la: len(ca), lb: len(cb)},
        "distinct_codes": {la: len(na), lb: len(nb)},
    }

    # ---- MCP 工具 ----
    ma, mb = set(a.get("mcp_tools", [])), set(b.get("mcp_tools", []))
    only_ma, only_mb = _rel(ma, mb)
    report["sections"]["mcp_tools"] = {
        f"only_in_{la}": only_ma,
        f"only_in_{lb}": only_mb,
        "counts": {la: len(ma), lb: len(mb)},
    }

    drift_keys = {
        "method_drift", "field_drift", "number_drift", "direction_drift",
        "param_name_drift", "weak_coverage",
        "structs_only_in_" + la, "structs_only_in_" + lb,
    }
    report["has_diff"] = any(
        report["sections"][sec].get(k)
        for sec in report["sections"]
        for k in report["sections"][sec]
        if k.startswith("only_in_") or k in drift_keys
    )
    return report


def render_md(report: dict) -> str:
    la, lb = report["labels"]
    L: list[str] = [f"# 契约差异：{la} → {lb}", ""]
    sec = report["sections"]

    def block(title: str, rows: list[str]) -> None:
        if rows:
            L.extend([f"## {title}", ""])
            L.extend(rows)
            L.append("")

    r = sec["routes"]
    lines = []
    if r[f"only_in_{la}"]:
        lines.append(f"- **只在 {la}（我们缺失的实现）**：{len(r[f'only_in_{la}'])} 条")
        lines.extend(f"  - `{p}`" for p in r[f"only_in_{la}"][:80])
    if r[f"only_in_{lb}"]:
        lines.append(f"- **只在 {lb}（上游新增，需要跟）**：{len(r[f'only_in_{lb}'])} 条")
        lines.extend(f"  - `{p}`" for p in r[f"only_in_{lb}"][:80])
    if r["method_drift"]:
        lines.append(f"- **方法不一致**：{len(r['method_drift'])} 条")
        for d in r["method_drift"][:40]:
            lines.append(f"  - `{d['path']}`：{la}={d[la]} {lb}={d[lb]}")
    if r.get("param_name_drift"):
        lines.append(f"- **路径参数名不一致**（不影响匹配，仅影响命名对齐）：{len(r['param_name_drift'])} 条")
        for d in r["param_name_drift"][:20]:
            lines.append(f"  - `{d['path']}`：{la}={d[la]} {lb}={d[lb]}")
    lines.append(f"- 计数：{la}={r['counts'][la]}，{lb}={r['counts'][lb]}")
    block("REST 路由", lines)

    d = sec["dtos"]
    lines = []
    if d.get("field_drift"):
        lines.append(f"- **字段变动**：{len(d['field_drift'])} 个结构体")
        for x in d["field_drift"][:40]:
            if x.get(f"fields_only_in_{la}"):
                lines.append(f"  - `{x['struct']}` 删除/改名前：{x[f'fields_only_in_{la}']}")
            if x.get(f"fields_only_in_{lb}"):
                lines.append(f"  - `{x['struct']}` 新增字段：{x[f'fields_only_in_{lb}']}")
    for k in (f"structs_only_in_{la}", f"structs_only_in_{lb}"):
        if d.get(k):
            who = la if k.endswith(la) else lb
            lines.append(f"- **只在 {who} 的结构体**：{len(d[k])} 个 — {d[k][:20]}")
    if d.get("weak_coverage"):
        lines.append(f"- 弱覆盖（Go 有该 json 键、Rust 源码里没出现）：{len(d['weak_coverage'])} 个结构体")
        for x in d["weak_coverage"][:25]:
            lines.append(f"  - `{x['struct']}`: {x['keys_not_found_in_rust']}")
    if d.get("note"):
        lines.append(f"- 说明：{d['note']}")
    if lines:
        lines.append(f"- 计数：{la}={d['counts'][la]}，{lb}={d['counts'][lb]}")
        block("DTO 字段", lines)

    w = sec["ws_actions"]
    lines = []
    for k in (f"only_in_{la}", f"only_in_{lb}"):
        if w[k]:
            who = la if k.endswith(la) else lb
            lines.append(f"- 只在 {who}：{w[k]}")
    if w["direction_drift"]:
        lines.append(f"- 方向不一致：{w['direction_drift']}")
    lines.append(f"- 计数：{la}={w['counts'][la]}，{lb}={w['counts'][lb]}")
    block("WebSocket action", lines)

    c = sec["error_codes"]
    lines = []
    for k in (f"only_in_{la}", f"only_in_{lb}"):
        if c[k]:
            who = la if k.endswith(la) else lb
            names = ", ".join(f"{x['code']}={x['names'][0]}" for x in c[k][:25])
            more = "" if len(c[k]) <= 25 else f" …共 {len(c[k])} 个"
            lines.append(f"- **只在 {who} 的码值**：{names}{more}")
    lines.append(
        f"- 共享码值 {c['shared']} 个；"
        f"{la} {c['distinct_codes'][la]} 个码 / {c['counts'][la]} 个常量，"
        f"{lb} {c['distinct_codes'][lb]} 个码 / {c['counts'][lb]} 个常量"
    )
    block("业务错误码", lines)

    m = sec["mcp_tools"]
    lines = []
    for k in (f"only_in_{la}", f"only_in_{lb}"):
        if m[k]:
            who = la if k.endswith(la) else lb
            lines.append(f"- 只在 {who}：{m[k]}")
    lines.append(f"- 计数：{la}={m['counts'][la]}，{lb}={m['counts'][lb]}")
    block("MCP 工具", lines)

    L.append("---")
    L.append("")
    L.append("**无差异**" if not report["has_diff"] else "**存在差异（见上）**")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# git 辅助：取上游某个 tag 的源码
# ---------------------------------------------------------------------------


def fetch_upstream_tag(repo: str, tag: str, dest: Path) -> Path:
    """用 `git archive` 把某个 tag 解到 dest，返回源码根（含 internal/ 的那层）。"""
    dest.mkdir(parents=True, exist_ok=True)
    cache = Path(tempfile.gettempdir()) / "fns-upstream-cache"
    cache.mkdir(parents=True, exist_ok=True)
    bare = cache / re.sub(r"[^A-Za-z0-9_.-]", "_", repo)

    if not (bare / "HEAD").exists() and not (bare / "config").exists():
        subprocess.run(["git", "clone", "--bare", "--filter=blob:none", repo, str(bare)], check=True)
    else:
        subprocess.run(["git", "--git-dir", str(bare), "fetch", "--tags", "--force", "--filter=blob:none"], check=True)

    tar = dest / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', tag)}.tar"
    with tar.open("wb") as fh:
        subprocess.run(["git", "--git-dir", str(bare), "archive", tag], stdout=fh, check=True)
    subprocess.run(["tar", "-xf", str(tar), "-C", str(dest)], check=True)
    tar.unlink(missing_ok=True)

    # 仓库根可能带一层前缀目录，找含 internal/routers 的那层
    for cand in [dest, *[p for p in dest.iterdir() if p.is_dir()]]:
        if (cand / "internal" / "routers").is_dir():
            return cand
    return dest


def list_tags(repo: str) -> list[str]:
    out = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", repo], capture_output=True, text=True, check=True
    ).stdout
    tags = []
    for line in out.splitlines():
        ref = line.split("\t")[-1]
        if ref.startswith("refs/tags/"):
            tags.append(ref[len("refs/tags/"):])
    return tags


def semver_key(t: str):
    m = re.findall(r"\d+", t)
    return tuple(int(x) for x in m) if m else (0,)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="FNS 契约提取与比对")
    sub = ap.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("extract", help="从一个源码树提取契约")
    e.add_argument("side", choices=["go", "rust"])
    e.add_argument("root", type=Path)
    e.add_argument("-o", "--out", type=Path, required=True)

    d = sub.add_parser("diff", help="比对两份契约 JSON")
    d.add_argument("a", type=Path)
    d.add_argument("b", type=Path)
    d.add_argument("--labels", default="A,B")
    d.add_argument("--format", choices=["md", "json"], default="md")
    d.add_argument("--rust-root", type=Path, default=None, help="给了就做 DTO 弱覆盖检查")
    d.add_argument("--weak-dto", action="store_true", help="启用 DTO 弱覆盖启发式（噪声较大）")
    d.add_argument("-o", "--out", type=Path, default=None)

    u = sub.add_parser("upstream", help="比对上游两个 tag")
    u.add_argument("--repo", required=True)
    u.add_argument("--from", dest="tag_from", required=True)
    u.add_argument("--to", dest="tag_to", required=True)
    u.add_argument("--format", choices=["md", "json"], default="md")
    u.add_argument("-o", "--out", type=Path, default=None)

    st = sub.add_parser("selftest", help="用已知基线自检解析器（防解析器悄悄失效）")
    st.add_argument("--go-root", type=Path, default=Path("sources/server"))
    st.add_argument("--rust-root", type=Path, default=Path("fns-rust"))

    c = sub.add_parser("check", help="上游是否有比 --since 更新的 tag")
    c.add_argument("--repo", required=True)
    c.add_argument("--since", required=True)

    args = ap.parse_args()

    if args.cmd == "extract":
        c_ = extract(args.side, args.root.resolve())
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(c_, ensure_ascii=False, indent=2), encoding="utf-8")
        print(
            f"{args.side}: routes={len(c_['routes'])} dtos={len(c_['dtos'])} "
            f"ws={len(c_['ws_actions'])} codes={len(c_['error_codes'])} mcp={len(c_['mcp_tools'])}"
        )
        return 0

    if args.cmd == "diff":
        a = json.loads(args.a.read_text(encoding="utf-8"))
        b = json.loads(args.b.read_text(encoding="utf-8"))
        labels = [x.strip() for x in args.labels.split(",")]
        if len(labels) != 2:
            raise SystemExit("--labels 需要两个，逗号分隔")
        rep = diff_contracts(
            a, b, labels[0], labels[1], rust_root=args.rust_root, weak_dto=args.weak_dto
        )
        text = json.dumps(rep, ensure_ascii=False, indent=2) if args.format == "json" else render_md(rep)
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"写入 {args.out}")
        else:
            print(text)
        return 1 if rep["has_diff"] else 0

    if args.cmd == "upstream":
        with tempfile.TemporaryDirectory(prefix="fns-upstream-") as td:
            tdp = Path(td)
            print(f"拉取 {args.tag_from} …", file=sys.stderr)
            root_a = fetch_upstream_tag(args.repo, args.tag_from, tdp / "from")
            ca = extract("go", root_a)
            shutil.rmtree(tdp / "from", ignore_errors=True)
            print(f"拉取 {args.tag_to} …", file=sys.stderr)
            root_b = fetch_upstream_tag(args.repo, args.tag_to, tdp / "to")
            cb = extract("go", root_b)
        rep = diff_contracts(ca, cb, args.tag_from, args.tag_to)
        text = json.dumps(rep, ensure_ascii=False, indent=2) if args.format == "json" else render_md(rep)
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print(f"写入 {args.out}")
        else:
            print(text)
        return 1 if rep["has_diff"] else 0

    if args.cmd == "selftest":
        go = extract("go", args.go_root.resolve())
        rs = extract("rust", args.rust_root.resolve())
        checks = [
            ("Go 路由数 >= 90", len(go["routes"]) >= 90, len(go["routes"])),
            ("Rust 路由数 >= 90", len(rs["routes"]) >= 90, len(rs["routes"])),
            ("Go MCP 工具 == 26", len(go["mcp_tools"]) == 26, len(go["mcp_tools"])),
            ("Rust MCP 工具 == 26", len(rs["mcp_tools"]) == 26, len(rs["mcp_tools"])),
            ("Rust 含 /api/note", "/api/note" in rs["routes"], "/api/note" in rs["routes"]),
            ("Rust 含 /api/notes", "/api/notes" in rs["routes"], "/api/notes" in rs["routes"]),
            ("Rust 含 /api/vault", "/api/vault" in rs["routes"], "/api/vault" in rs["routes"]),
            ("Rust 含 /api/mcp", "/api/mcp" in rs["routes"], "/api/mcp" in rs["routes"]),
            # catch-all 归一（Go `*filepath` ≡ Rust `{*filepath}`），见 norm_path 注释
            (
                "Go 含 /attachments/{}... 静态入口",
                "/attachments/{}/{}/{}" in go["routes"],
                "/attachments/{}/{}/{}" in go["routes"],
            ),
            (
                "Rust 含 /attachments/{}... 静态入口",
                "/attachments/{}/{}/{}" in rs["routes"],
                "/attachments/{}/{}/{}" in rs["routes"],
            ),
            ("Rust WS 数 >= 60", len(rs["ws_actions"]) >= 60, len(rs["ws_actions"])),
            ("Rust 错误码 >= 70", len(rs["error_codes"]) >= 70, len(rs["error_codes"])),
            ("Go DTO 数 >= 100", len(go["dtos"]) >= 100, len(go["dtos"])),
            ("Go 错误码 >= 100", len(go["error_codes"]) >= 100, len(go["error_codes"])),
        ]
        bad = 0
        for name, ok, val in checks:
            print(f"{'PASS' if ok else 'FAIL'}  {name}  (实际={val})")
            bad += 0 if ok else 1
        print(f"\n{len(checks) - bad}/{len(checks)} 通过")
        return 1 if bad else 0

    if args.cmd == "check":
        tags = list_tags(args.repo)
        newer = sorted([t for t in tags if semver_key(t) > semver_key(args.since)], key=semver_key)
        if newer:
            print(f"上游有 {len(newer)} 个更新的 tag（基线 {args.since}）：")
            for t in newer:
                print(f"  {t}")
            return 1
        print(f"上游无更新（基线 {args.since}，共 {len(tags)} 个 tag）")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
