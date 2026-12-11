"""规则执行器：从 ruledb 取规则逐行匹配，并叠加需要上下文判断的特殊检查。

分工：
- 规则库（ruledb/*.json）负责"模式类"问题：API 误用、危险写法、密钥泄露。
- 本模块的代码检查负责"需要看上下文"的问题：密钥占位符过滤、请求超时、脚本严格模式。
- python_rules.py 负责 Python AST 语义问题。
"""
from __future__ import annotations

import fnmatch
import re

from .model import Issue, SourceFile, make_fingerprint
from .ruledb import DbRule, get_db

# ---------------------------------------------------------------- 文本工具
COMMENT_PREFIXES: dict[tuple[str, ...], tuple[str, ...]] = {
    (".py", ".pyi", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".ini", ".cfg",
     ".env", ".rb"): ("#",),
    (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".java", ".kt", ".kts", ".go",
     ".c", ".h", ".cpp", ".cc", ".hpp", ".cs", ".php", ".rs"): ("//", "/*", "*", "*/"),
    (".sql",): ("--", "/*"),
    (".html", ".htm", ".xml"): ("<!--",),
}


def comment_prefixes(ext: str) -> tuple[str, ...]:
    for exts, prefixes in COMMENT_PREFIXES.items():
        if ext in exts:
            return prefixes
    return ("#", "//", "/*", "*")


def is_comment_line(line: str, ext: str) -> bool:
    stripped = line.lstrip()
    if not stripped:
        return False
    return any(stripped.startswith(prefix) for prefix in comment_prefixes(ext))


def mask_strings(line: str) -> str:
    """把字符串字面量内容替换为空格，避免规则命中字符串里的假代码。"""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch in "\"'`":
            quote = ch
            if line[i : i + 3] in ('"""', "'''"):
                quote = line[i : i + 3]
            out.append(quote)
            i += len(quote)
            while i < n:
                if line[i] == "\\":
                    out.append("  ")
                    i += 2
                    continue
                if line.startswith(quote, i):
                    out.append(quote)
                    i += len(quote)
                    break
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_TRIPLE_QUOTES = ('"""', "'''")
_C_BLOCK_EXTS = (
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".java", ".kt", ".kts", ".go",
    ".c", ".h", ".cpp", ".cc", ".hpp", ".cs", ".php", ".rs", ".css", ".scss", ".less", ".sql",
)
_HTML_BLOCK_EXTS = (".html", ".htm", ".xml")


def _opaque_triple(lines: list[str]) -> set[int]:
    out: set[int] = set()
    quote = ""
    for idx, line in enumerate(lines, 1):
        if quote:
            out.add(idx)
            if quote in line:
                quote = ""
            continue
        for q in _TRIPLE_QUOTES:
            pos = line.find(q)
            if pos < 0:
                continue
            if q not in line[pos + 3 :]:
                quote = q
                out.add(idx)
            break
    return out


def _opaque_block(lines: list[str], opener: str, closer: str) -> set[int]:
    out: set[int] = set()
    inside = False
    for idx, line in enumerate(lines, 1):
        if inside:
            out.add(idx)
            if closer in line:
                inside = False
            continue
        pos = line.find(opener)
        if pos < 0:
            continue
        if closer not in line[pos + len(opener) :]:
            inside = True
            out.add(idx)
    return out


def opaque_lines(lines: list[str], ext: str) -> set[int]:
    """标出"落在跨行字符串 / 块注释内部"的行号（1-based）。

    逐行正则看不出 `\"\"\"...\"\"\"` 中间那几行是文档字符串，会把文档里的
    示例代码（`x == None`、`open(...)`）当成真问题报出来 —— 这是文档健全的
    项目上最容易积攒误报的地方。这里用一个极简状态机把它们圈出来。
    """
    if ext in (".py", ".pyi"):
        return _opaque_triple(lines)
    if ext in _C_BLOCK_EXTS:
        return _opaque_block(lines, "/*", "*/")
    if ext in _HTML_BLOCK_EXTS:
        return _opaque_block(lines, "<!--", "-->")
    return set()


# ---------------------------------------------------------------- 规则库执行
_LITERAL_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")

_LOOKAROUND_HEADS = ("(?=", "(?!", "(?<=", "(?<!")


def _class_end(pattern: str, i: int) -> int:
    """返回字符类 `[...]` 结束后的下标（i 指向 `[`）。"""
    n = len(pattern)
    j = i + 1
    if j < n and pattern[j] == "^":
        j += 1
    if j < n and pattern[j] == "]":  # `[]]` 里的 ] 是字面量
        j += 1
    while j < n and pattern[j] != "]":
        if pattern[j] == "\\":
            j += 1
        j += 1
    return j + 1


def _paren_pairs(pattern: str) -> dict[int, int]:
    """配对左右括号（跳过转义与字符类），返回 {左括号下标: 右括号下标}。"""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            i = _class_end(pattern, i)
            continue
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            pairs[stack.pop()] = i
        i += 1
    return pairs


def _mask_nonliteral(pattern: str) -> str:
    """把正则里"不保证以字面量形式出现在源码中"的片段抹成空格。

    四类必须抹掉，否则会提取出永远匹配不到的假提示（曾导致静默漏报）：
    1. 字符类 `[0-9A-Z]{16}` —— 里面的字母是候选集合，不是字面量；
    2. 转义序列 `\\b` `\\s` `\\d` —— `\\b` 是零宽断言，`b` 并不是要匹配的字符；
    3. 前后向断言 `(?!...)` `(?<=...)` —— 是"不能出现"的内容，正好相反；
    4. 可选/可重复分组 `(privileges\\s*)?` `(x)*` —— 可以整段不出现。

    抹成等长空格而不是删除，保持位置语义、避免拼接出新词。
    """
    out = list(pattern)
    n = len(pattern)
    pairs = _paren_pairs(pattern)

    def blank(start: int, stop: int) -> None:
        for k in range(start, min(stop, n)):
            out[k] = " "

    i = 0
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            blank(i, i + 2)
            i += 2
            continue
        if ch == "[":
            end = _class_end(pattern, i)
            blank(i, end)
            i = end
            continue
        if ch == "(" and i in pairs:
            end = pairs[i]
            quantifier = pattern[end + 1 : end + 2]
            if pattern.startswith(_LOOKAROUND_HEADS, i) or quantifier in ("?", "*"):
                blank(i, end + 1)
                i = end + 1
                continue
        i += 1
    return "".join(out)


def _literal_hint(pattern: str) -> str | None:
    """从正则里提取一个必然出现的字面量，用于快速跳过不相关的行。

    带 `|` 的模式无法保证每个分支都含该字面量，直接放弃提示。
    提取结果必须是"源码里真的会出现的字符串"，宁可返回 None（放弃加速），
    也不能返回错误提示 —— 错误提示会把真问题直接过滤掉。
    """
    if "|" in pattern:
        return None
    best = ""
    for match in _LITERAL_RE.finditer(_mask_nonliteral(pattern)):
        token = match.group(0)
        if len(token) > len(best):
            best = token
    return best.lower() if len(best) >= 3 else None


_HINT_CACHE: dict[str, str | None] = {}


def _rule_hint(rule: DbRule) -> str | None:
    key = rule.id
    if key not in _HINT_CACHE:
        _HINT_CACHE[key] = _literal_hint(rule.pattern.pattern)
    return _HINT_CACHE[key]


# 这些规则要扫的就是"文本内容"本身（密钥、遗留标记），不受文档字符串/注释屏蔽影响
# 落在 docstring / 块注释里的行默认整段跳过（文档里的示例代码不是问题），
# 但凭据类规则必须照报 —— docstring 里贴的密钥一样能用。
# 011/012 判的是"真的发请求 / 开端口"，文档里写 `http://example.com` 没有这个语义。
_TEXT_RULES = {f"GEN-SEC-{i:03d}" for i in range(1, 11)} | {"GEN-QLT-003"}


def _paths_match(rule: DbRule, rel_path: str) -> bool:
    if not rule.paths:
        return True
    return any(fnmatch.fnmatch(rel_path, pattern) for pattern in rule.paths)


def _emit(sf: SourceFile, rule: DbRule, line: int, column: int, snippet: str) -> Issue:
    return Issue(
        rule_id=rule.id,
        severity=rule.severity,
        category=rule.category,
        title=rule.title,
        path=sf.path,
        rel_path=sf.rel_path,
        line=max(1, line),
        column=max(1, column),
        message=rule.message,
        snippet=snippet.strip()[:220],
        fixable=rule.fixable,
        confidence=rule.confidence,
        cwe=rule.cwe,
        fix=rule.fix,
        refs=rule.references,
        fingerprint=make_fingerprint(rule.id, sf.rel_path, snippet),
    )


def _scan_db(sf: SourceFile) -> list[Issue]:
    db = get_db()
    rules = [r for r in db.for_ext(sf.ext) if _paths_match(r, sf.rel_path)]
    if not rules:
        return []

    line_rules = [r for r in rules if r.scope != "file"]
    file_rules = [r for r in rules if r.scope == "file"]
    issues: list[Issue] = []
    seen: set[tuple[str, int]] = set()

    opaque = opaque_lines(sf.lines, sf.ext)
    if line_rules:
        hints = {rule.id: _rule_hint(rule) for rule in line_rules}
        masked_cache: dict[int, str] = {}
        comment_cache: dict[int, bool] = {}
        for idx, raw in enumerate(sf.lines, 1):
            if not raw.strip():
                continue
            in_text = idx in opaque
            lower: str | None = None
            for rule in line_rules:
                key = (rule.id, idx)
                if key in seen:
                    continue
                if in_text and rule.id not in _TEXT_RULES:
                    continue
                hint = hints[rule.id]
                if hint is not None:
                    if lower is None:
                        lower = raw.lower()
                    if hint not in lower:
                        continue
                if rule.skip_comment:
                    flag = comment_cache.get(idx)
                    if flag is None:
                        flag = is_comment_line(raw, sf.ext)
                        comment_cache[idx] = flag
                    if flag:
                        continue
                if rule.skip_string:
                    target = masked_cache.get(idx)
                    if target is None:
                        target = mask_strings(raw)
                        masked_cache[idx] = target
                else:
                    target = raw
                match = rule.pattern.search(target)
                if not match:
                    continue
                if rule.negative and rule.negative.search(raw):
                    continue
                seen.add(key)
                issues.append(_emit(sf, rule, idx, match.start() + 1, raw))

    if file_rules:
        text = "\n".join(sf.lines)
        for rule in file_rules:
            for match in rule.pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                key = (rule.id, line)
                if key in seen:
                    continue
                snippet = sf.line(line)
                if rule.skip_comment and is_comment_line(snippet, sf.ext):
                    continue
                if rule.negative and rule.negative.search(text):
                    continue
                seen.add(key)
                issues.append(_emit(sf, rule, line, 1, snippet))

    return issues


# ---------------------------------------------------------------- 特殊检查
_SECRET_KEY_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth[_-]?token|credential)\b\s*[:=]\s*"
    r"([\"'])([^\"'\n]{6,})\2"
)

_PLACEHOLDERS = (
    "your_", "your-", "xxx", "***", "changeme", "change_me", "placeholder", "example",
    "dummy", "fake", "sample", "redacted", "<", "${", "{{", "%(", "todo", "none", "null",
    "undefined", "password", "secret", "token", "test",
)


def _looks_placeholder(value: str) -> bool:
    v = value.strip().lower()
    if len(v) < 6:
        return True
    if any(p in v for p in _PLACEHOLDERS):
        return True
    if re.fullmatch(r"[x*.\-_]+", v) or re.fullmatch(r"\d+", v):
        return True
    if re.fullmatch(r"[a-z_]+", v):  # 纯小写单词，多半是示意值
        return True
    return False


def _scan_secret_literals(sf: SourceFile) -> list[Issue]:
    if sf.ext in (".md", ".txt", ".rst", ".log"):
        return []
    issues: list[Issue] = []
    for idx, line in enumerate(sf.lines, 1):
        if is_comment_line(line, sf.ext):
            continue
        for match in _SECRET_KEY_RE.finditer(line):
            value = match.group(3)
            if _looks_placeholder(value):
                continue
            issues.append(
                Issue(
                    rule_id="GEN-SEC-000",
                    severity="blocker",
                    category="security",
                    title="硬编码密钥",
                    path=sf.path,
                    rel_path=sf.rel_path,
                    line=idx,
                    column=match.start(3) + 1,
                    message=f"`{match.group(1)}` 明文写在代码里，一旦进版本库即等于泄露。",
                    snippet=line.strip()[:220],
                    confidence="likely",
                    cwe="CWE-798",
                    fix="从环境变量或密钥管理服务读取；已泄露的必须立即吊销并轮换。",
                    fingerprint=make_fingerprint("GEN-SEC-000", sf.rel_path, line),
                )
            )
            break
    return issues


_REQUESTS_RE = re.compile(r"\b(requests|httpx)\.(get|post|put|patch|delete|head|request)\s*\(")
_TIMEOUT_RE = re.compile(r"timeout\s*=")


def _scan_missing_timeout(sf: SourceFile) -> list[Issue]:
    if sf.ext != ".py":
        return []
    issues: list[Issue] = []
    opaque = opaque_lines(sf.lines, sf.ext)
    for idx, line in enumerate(sf.lines, 1):
        if idx in opaque or is_comment_line(line, sf.ext) or not _REQUESTS_RE.search(line):
            continue
        window = " ".join(sf.lines[idx - 1 : idx + 4])
        if _TIMEOUT_RE.search(window):
            continue
        issues.append(
            Issue(
                rule_id="PY-BUG-016",
                severity="major",
                category="bug",
                title="HTTP 请求未设置超时",
                path=sf.path,
                rel_path=sf.rel_path,
                line=idx,
                column=1,
                message="没有 timeout 的同步请求可能永久挂住线程，拖垮整个服务。",
                snippet=line.strip()[:220],
                confidence="confirmed",
                cwe="CWE-400",
                fix="加 timeout=(3, 10)（连接超时, 读取超时）。",
                fingerprint=make_fingerprint("PY-BUG-016", sf.rel_path, line),
            )
        )
    return issues


_STRICT_MODE_RE = re.compile(r"set\s+(-[a-zA-Z]*e[a-zA-Z]*|-o\s+errexit)")


def _scan_shell_strict_mode(sf: SourceFile) -> list[Issue]:
    if sf.ext not in (".sh", ".bash", ".zsh") or not sf.lines:
        return []
    if not sf.lines[0].startswith("#!"):
        return []
    if _STRICT_MODE_RE.search("\n".join(sf.lines[:20])):
        return []
    return [
        Issue(
            rule_id="SH-BUG-004",
            severity="minor",
            category="bug",
            title="脚本缺少 set -e",
            path=sf.path,
            rel_path=sf.rel_path,
            line=1,
            column=1,
            message="没有 set -euo pipefail 时，中间命令失败脚本仍会继续跑完并返回成功。",
            snippet=sf.lines[0].strip(),
            confidence="likely",
            cwe="CWE-391",
            fix="在 shebang 后加 set -euo pipefail。",
            fingerprint=make_fingerprint("SH-BUG-004", sf.rel_path, sf.lines[0]),
        )
    ]


# ---------------------------------------------------------------- Java/Kotlin 字符串比较
# `if (a == b)` 本身无法用正则判断是不是 bug：int、enum、null 判断都合法。
# 这里先从文件里收集"确实是 String 类型"的标识符，再做类型感知的判断，
# 从而做到"String 比较一定报、int 比较一定不报"。
_STR_DECL_JAVA = re.compile(r"\bString\s+([A-Za-z_$][\w$]*)\s*(?=[,)=;:])")
_STR_DECL_KT = re.compile(r"\b([A-Za-z_$][\w$]*)\s*:\s*String\b")
_OPERAND = r"""(?:"[^"]*"|'[^']*'|[A-Za-z_$][\w$.]*)"""
_JAVA_CMP = re.compile(rf"({_OPERAND})\s*(==|!=)\s*({_OPERAND})")
_NULL_LIKE = {"null", "None", "nil", "undefined"}


def _string_idents(text: str) -> set[str]:
    names = set(_STR_DECL_JAVA.findall(text))
    names |= set(_STR_DECL_KT.findall(text))
    return names


def _scan_java_string_eq(sf: SourceFile) -> list[Issue]:
    if sf.ext not in (".java", ".kt", ".kts"):
        return []
    strings = _string_idents("\n".join(sf.lines))
    if not strings:
        return []
    issues: list[Issue] = []
    for idx, raw in enumerate(sf.lines, 1):
        if "==" not in raw and "!=" not in raw:
            continue
        if is_comment_line(raw, sf.ext):
            continue
        masked = mask_strings(raw)  # 保留引号，抹掉内容，避免把字符串里的 == 当代码
        for match in _JAVA_CMP.finditer(masked):
            left, op, right = match.group(1), match.group(2), match.group(3)
            if left in _NULL_LIKE or right in _NULL_LIKE:
                continue  # `x == null` 是标准写法
            left_lit = left.startswith('"')
            right_lit = right.startswith('"')
            if left.startswith("'") or right.startswith("'"):
                continue  # 单引号是 char，用 == 比较是对的
            if left_lit and right_lit:
                continue
            left_known, right_known = left in strings, right in strings
            if left_lit or right_lit:
                # 一侧是字符串字面量：Java 里能编译通过就说明另一侧也是 String
                other_known = right_known if left_lit else left_known
                confidence = "confirmed" if other_known else "likely"
                reason = "一侧是字符串字面量"
            elif left_known and right_known:
                confidence = "likely"
                reason = "两侧都是已声明的 String 变量"
            else:
                continue  # 无法确认类型，不报（宁漏不误）
            issues.append(
                Issue(
                    rule_id="JV-BUG-001",
                    severity="major",
                    category="bug",
                    title="用 == 比较字符串内容",
                    path=sf.path,
                    rel_path=sf.rel_path,
                    line=idx,
                    column=match.start() + 1,
                    message=f"{reason}，`{op}` 比较的是对象引用地址，内容相同也可能判为不等。",
                    snippet=raw.strip()[:220],
                    confidence=confidence,
                    cwe="CWE-595",
                    fix="改用 Objects.equals(a, b) 或常量.equals(变量)，并把常量放前面避免 NPE。",
                    fingerprint=make_fingerprint("JV-BUG-001", sf.rel_path, raw),
                )
            )
            break
    return issues


# ---------------------------------------------------------------- 主入口
def scan_line_rules(sf: SourceFile) -> list[Issue]:
    issues = _scan_db(sf)
    issues.extend(_scan_secret_literals(sf))
    issues.extend(_scan_missing_timeout(sf))
    issues.extend(_scan_shell_strict_mode(sf))
    issues.extend(_scan_java_string_eq(sf))

    seen: set[tuple[str, int]] = set()
    unique: list[Issue] = []
    for issue in issues:
        key = (issue.rule_id, issue.line)
        if key in seen:
            continue
        seen.add(key)
        unique.append(issue)
    return unique


EXTRA_RULES: list[dict[str, str]] = [
    {"id": "GEN-SEC-000", "severity": "blocker", "category": "security", "title": "硬编码密钥",
     "confidence": "likely", "cwe": "CWE-798", "scope": "*"},
    {"id": "PY-BUG-008", "severity": "major", "category": "bug", "title": "在 finally 中 return",
     "confidence": "confirmed", "cwe": "CWE-1041", "scope": ".py"},
    {"id": "PY-BUG-006", "severity": "minor", "category": "bug", "title": "open 未指定编码",
     "confidence": "likely", "cwe": "CWE-252", "scope": ".py"},
    {"id": "PY-BUG-016", "severity": "major", "category": "bug", "title": "HTTP 请求未设置超时",
     "confidence": "confirmed", "cwe": "CWE-400", "scope": ".py"},
    {"id": "SH-BUG-004", "severity": "minor", "category": "bug", "title": "脚本缺少 set -e",
     "confidence": "likely", "cwe": "CWE-391", "scope": "sh"},
    {"id": "SYN001", "severity": "blocker", "category": "bug", "title": "语法错误，文件无法编译",
     "confidence": "confirmed", "cwe": "", "scope": ".py"},
    {"id": "JSON-SYN-001", "severity": "blocker", "category": "bug", "title": "JSON 语法错误",
     "confidence": "confirmed", "cwe": "", "scope": ".json"},
    {"id": "JSON-BUG-001", "severity": "major", "category": "bug", "title": "同一对象里重复的键",
     "confidence": "confirmed", "cwe": "", "scope": ".json"},
    {"id": "PY001", "severity": "major", "category": "bug", "title": "裸 except",
     "confidence": "confirmed", "cwe": "CWE-391", "scope": ".py"},
    {"id": "PY101", "severity": "info", "category": "maintainability", "title": "函数过长",
     "confidence": "heuristic", "cwe": "CWE-1053", "scope": ".py"},
    {"id": "PY102", "severity": "info", "category": "maintainability", "title": "参数过多",
     "confidence": "heuristic", "cwe": "CWE-1053", "scope": ".py"},
    {"id": "PY103", "severity": "major", "category": "bug", "title": "可变默认参数",
     "confidence": "confirmed", "cwe": "CWE-1104", "scope": ".py"},
    {"id": "PY104", "severity": "info", "category": "maintainability", "title": "圈复杂度过高",
     "confidence": "heuristic", "cwe": "CWE-1053", "scope": ".py"},
    {"id": "PY105", "severity": "major", "category": "bug", "title": "异常被静默吞掉",
     "confidence": "confirmed", "cwe": "CWE-390", "scope": ".py"},
    {"id": "PY106", "severity": "minor", "category": "bug", "title": "函数外的裸 raise",
     "confidence": "likely", "cwe": "CWE-391", "scope": ".py"},
    {"id": "PY107", "severity": "info", "category": "maintainability", "title": "可能未使用的导入",
     "confidence": "heuristic", "cwe": "CWE-1043", "scope": ".py"},
    {"id": "TAINT001", "severity": "critical", "category": "security",
     "title": "外部输入直通危险调用", "confidence": "likely", "cwe": "CWE-20", "scope": "*"},
    {"id": "GEN010", "severity": "minor", "category": "style", "title": "文件末尾缺少换行",
     "confidence": "confirmed", "cwe": "", "scope": "*"},
    {"id": "GEN011", "severity": "minor", "category": "style", "title": "UTF-8 BOM",
     "confidence": "confirmed", "cwe": "", "scope": "*"},
    {"id": "GEN012", "severity": "minor", "category": "style", "title": "CRLF 换行",
     "confidence": "confirmed", "cwe": "", "scope": "*"},
    {"id": "GEN013", "severity": "minor", "category": "style", "title": "连续空行过多",
     "confidence": "confirmed", "cwe": "", "scope": "*"},
    {"id": "ST001", "severity": "info", "category": "maintainability", "title": "单文件过长",
     "confidence": "heuristic", "cwe": "CWE-1053", "scope": "*"},
    {"id": "ST002", "severity": "minor", "category": "style", "title": "单行过长",
     "confidence": "heuristic", "cwe": "CWE-1059", "scope": "*"},
    {"id": "DUP001", "severity": "info", "category": "maintainability", "title": "疑似重复代码块",
     "confidence": "heuristic", "cwe": "CWE-1041", "scope": "*"},
]


def rules_table() -> list[dict[str, str]]:
    """完整规则清单（规则库 + 代码内检查），按 ID 排序。"""
    rows = [
        {
            "id": rule.id,
            "severity": rule.severity,
            "category": rule.category,
            "title": rule.title,
            "confidence": rule.confidence,
            "cwe": rule.cwe,
            "scope": " ".join(rule.langs),
            "source": rule.source or "builtin",
        }
        for rule in get_db().rules
    ]
    for extra in EXTRA_RULES:
        rows.append({**extra, "source": "builtin"})
    return sorted(rows, key=lambda row: row["id"])
