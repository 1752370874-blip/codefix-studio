"""轻量污点分析：判断外部输入是否真的流到了危险调用。

为什么需要它：
纯模式匹配只能说"这里用了 eval"，但 `eval(constant)` 并不可怕；
而 `x = request.args["q"]; eval(x)` 才是真漏洞。这一层把"源 → 汇聚点"连起来，
既能提高真实漏洞的检出率，又能把大量"用了危险 API 但输入可信"的误报压掉。

实现边界（刻意保守）：
- 只做函数内/文件内的简单传播，不做跨函数、跨文件追踪；
- 传播最多 3 轮，避免指数爆炸；
- 汇聚点必须与污点变量出现在同一行或紧邻的语句里才报。
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from functools import lru_cache

from .model import Issue, SourceFile, make_fingerprint

_KB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ruledb", "taint.json")

_DEFAULT_KB = {
    "sources": {
        "py": ["request.args", "request.form", "request.json", "request.values", "request.data",
               "request.get_json", "request.files", "input(", "sys.argv", "os.environ"],
        "js": ["req.body", "req.query", "req.params", "req.headers", "req.cookies",
               "process.argv", "location.search", "location.hash", "document.URL",
               "event.target.value"],
        "java": ["request.getParameter", "request.getHeader", "request.getQueryString",
                 "request.getCookies"],
        "php": ["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES"],
        "go": ["r.URL.Query", "r.FormValue", "r.PostFormValue", "c.Query", "c.Param",
               "c.PostForm", "os.Args"],
    },
    "sinks": {
        "py": [
            {"name": "os.system", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "os.popen", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "subprocess.call", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "subprocess.run", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "subprocess.Popen", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "eval", "cwe": "CWE-95", "kind": "代码执行"},
            {"name": "exec", "cwe": "CWE-95", "kind": "代码执行"},
            {"name": "pickle.loads", "cwe": "CWE-502", "kind": "反序列化"},
            {"name": "yaml.load", "cwe": "CWE-502", "kind": "反序列化"},
            {"name": "cursor.execute", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": ".execute", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "open", "cwe": "CWE-22", "kind": "路径穿越"},
            {"name": "send_file", "cwe": "CWE-22", "kind": "任意文件读取"},
        ],
        "js": [
            {"name": "eval", "cwe": "CWE-95", "kind": "代码执行"},
            {"name": "Function", "cwe": "CWE-95", "kind": "代码执行"},
            {"name": "child_process.exec", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "execSync", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": ".query", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": ".raw", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "fs.readFile", "cwe": "CWE-22", "kind": "路径穿越"},
            {"name": "fs.readFileSync", "cwe": "CWE-22", "kind": "路径穿越"},
            {"name": "res.redirect", "cwe": "CWE-601", "kind": "开放重定向"},
        ],
        "java": [
            {"name": "Runtime.getRuntime().exec", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "ProcessBuilder", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "Statement.execute", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": ".executeQuery", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": ".executeUpdate", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "new File", "cwe": "CWE-22", "kind": "路径穿越"},
            {"name": "Class.forName", "cwe": "CWE-95", "kind": "任意类加载"},
        ],
        "php": [
            {"name": "system", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "exec", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "shell_exec", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "include", "cwe": "CWE-98", "kind": "任意文件包含"},
            {"name": "require", "cwe": "CWE-98", "kind": "任意文件包含"},
            {"name": "mysql_query", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "->query", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "file_get_contents", "cwe": "CWE-22", "kind": "路径穿越"},
            {"name": "header", "cwe": "CWE-601", "kind": "响应头注入"},
        ],
        "go": [
            {"name": "exec.Command", "cwe": "CWE-78", "kind": "命令注入"},
            {"name": "db.Query", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "db.Exec", "cwe": "CWE-89", "kind": "SQL 注入"},
            {"name": "os.Open", "cwe": "CWE-22", "kind": "路径穿越"},
            {"name": "template.HTML", "cwe": "CWE-79", "kind": "HTML 注入"},
        ],
    },
    "sanitizers": {
        "py": ["shlex.quote", "int(", "float(", "html.escape", "bleach.clean", "secure_filename",
               "os.path.basename", "quote(", "escape("],
        "js": ["encodeURIComponent", "parseInt", "Number(", "DOMPurify.sanitize", "escapeHtml",
               "path.basename"],
        "java": ["Integer.parseInt", "Long.parseLong", "PreparedStatement", "ESAPI.encoder",
                 "HtmlUtils.htmlEscape"],
        "php": ["intval", "htmlspecialchars", "mysqli_real_escape_string", "basename", "(int)"],
        "go": ["strconv.Atoi", "template.HTMLEscapeString", "filepath.Base", "html.EscapeString"],
    },
}

_EXT_LANG = {
    ".py": "py", ".pyi": "py",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js", ".vue": "js",
    ".java": "java", ".kt": "java",
    ".php": "php",
    ".go": "go",
}

_ASSIGN_RE = re.compile(
    r"^\s*(?:let|const|var|val|my|final|String|int|long|float|double|boolean|char)?\s*"
    r"(?P<name>\$?[A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?P<rhs>.+)$"
)


def _load_kb() -> dict:
    if os.path.isfile(_KB_PATH):
        try:
            with open(_KB_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            merged = {}
            for key in ("sources", "sinks", "sanitizers"):
                merged[key] = {**_DEFAULT_KB[key], **data.get(key, {})}
            return merged
        except (OSError, json.JSONDecodeError):
            # 知识库损坏时退回内置默认值，扫描不中断
            return _DEFAULT_KB
    return _DEFAULT_KB


@lru_cache(maxsize=1)
def _kb() -> dict:
    return _load_kb()


@dataclass
class _Sink:
    name: str
    cwe: str
    kind: str
    regex: re.Pattern[str] | None = None


_SINK_CACHE: dict[str, list[_Sink]] = {}


def _sink_regex(name: str) -> re.Pattern[str]:
    """汇聚点必须真的是一次调用，且名字要整词匹配（避免 exec 命中 execute）。"""
    body = re.escape(name) + r"\s*\("
    if name.startswith("."):
        return re.compile(body)
    return re.compile(r"(?<![\w$.])" + body)


def _sinks(lang: str) -> list[_Sink]:
    if lang not in _SINK_CACHE:
        _SINK_CACHE[lang] = [
            _Sink(**item, regex=_sink_regex(item["name"]))
            for item in _kb()["sinks"].get(lang, [])
        ]
    return _SINK_CACHE[lang]


def _contains_any(text: str, tokens: list[str]) -> str | None:
    for token in tokens:
        if token in text:
            return token
    return None


def scan_taint(sf: SourceFile) -> list[Issue]:
    lang = _EXT_LANG.get(sf.ext)
    if not lang:
        return []

    sources = _kb()["sources"].get(lang, [])
    sanitizers = _kb()["sanitizers"].get(lang, [])
    sinks = _sinks(lang)
    if not sources or not sinks:
        return []

    from .rules import opaque_lines

    opaque = opaque_lines(sf.lines, sf.ext)
    tainted: dict[str, int] = {}          # 变量名 -> 首次被污染的行
    tainted_line: dict[int, list[str]] = {}  # 行 -> 该行新增的污点变量
    issues: list[Issue] = []

    # 第 1 轮：赋值自 source 的变量
    for idx, line in enumerate(sf.lines, 1):
        if idx in opaque or line.lstrip().startswith(("#", "//", "*", "/*")):
            continue
        match = _ASSIGN_RE.match(line)
        if not match:
            continue
        rhs = match.group("rhs")
        if _contains_any(rhs, sources) and not _contains_any(rhs, sanitizers):
            name = match.group("name")
            if name not in tainted:
                tainted[name] = idx
                tainted_line.setdefault(idx, []).append(name)

    # 第 2~4 轮：传播
    for _ in range(3):
        added = False
        for idx, line in enumerate(sf.lines, 1):
            if idx in opaque:
                continue
            match = _ASSIGN_RE.match(line)
            if not match:
                continue
            name = match.group("name")
            if name in tainted:
                continue
            rhs = match.group("rhs")
            if _contains_any(rhs, sanitizers):
                continue
            for var in tainted:
                if re.search(rf"(?<![\w$]){re.escape(var)}(?![\w$])", rhs):
                    tainted[name] = idx
                    tainted_line.setdefault(idx, []).append(name)
                    added = True
                    break
        if not added:
            break

    if not tainted:
        return []

    # 检查汇聚点
    for idx, line in enumerate(sf.lines, 1):
        stripped = line.lstrip()
        if idx in opaque or stripped.startswith(("#", "//", "*", "/*")):
            continue
        for sink in sinks:
            if not sink.regex.search(line):
                continue
            if _contains_any(line, sanitizers):
                continue
            # 情况 A：同一行里既有 source 又有 sink
            direct = _contains_any(line, sources)
            # 情况 B：同行的变量是污点
            used = [
                var for var in tainted
                if tainted[var] < idx and re.search(rf"(?<![\w$]){re.escape(var)}(?![\w$])", line)
            ]
            if not direct and not used:
                continue
            origin = direct or f"{used[0]}（第 {tainted[used[0]]} 行被污染）"
            issues.append(
                Issue(
                    rule_id="TAINT001",
                    severity="critical",
                    category="security",
                    title="外部输入直通" + (" " if sink.kind[0].isascii() else "") + sink.kind,
                    path=sf.path,
                    rel_path=sf.rel_path,
                    line=idx,
                    column=1,
                    message=(
                        f"外部输入（{origin}）未经校验就进入了 `{sink.name}`，"
                        f"构成{sink.kind}风险。"
                    ),
                    snippet=line.strip()[:220],
                    confidence="likely",
                    cwe=sink.cwe,
                    fix="在进入汇聚点前做类型转换/白名单校验，或改用参数化接口（如 PreparedStatement、execFile 参数数组）。",
                    fingerprint=make_fingerprint("TAINT001", sf.rel_path, f"{sink.name}:{line.strip()}"),
                )
            )
            break
    return issues
