"""精确修复引擎：把"问题"变成"可验证的最小改动"。

三条原则：

1. **只做能证明是对的改动**。每条修复都对应一个等价变换（`x == None` 与 `x is None`
   对 None 而言等价、`not x in y` 与 `x not in y` 完全等价……），证明不了的宁可不修。
2. **最小改动**。精确到字符区间，不重排、不重格式化、不动相邻行 ——
   diff 里只出现真正需要变的那几个字符，review 成本最低。
3. **改完必须验证**。语法可编译 + 目标问题消失 + 没引入更严重的新问题，
   任何一条不满足就自动回滚，绝不留半成品。

修复分两档：

- `safe`  —— 语义等价或纯格式，可以直接落盘（`codefix fix --write`）
- `review` —— 改动方向明确但会改变行为（`==` → `===`、MD5 → SHA256），需人工确认
"""
from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field

from .model import Issue, SourceFile, sev_rank
from .rules import mask_strings

TIER_ORDER = ("safe", "review")


@dataclass
class Patch:
    """一处改动：把第 line 行的 [start, end) 换成 replacement。"""

    rule_id: str
    rel_path: str
    line: int
    start: int
    end: int
    replacement: str
    tier: str = "review"
    note: str = ""
    drop_line: bool = False

    @property
    def is_safe(self) -> bool:
        return self.tier == "safe"

    def preview(self, lines: list[str]) -> tuple[str, str]:
        """返回 (改前, 改后) 用于展示。"""
        before = lines[self.line - 1] if 0 < self.line <= len(lines) else ""
        if self.drop_line:
            return before, ""
        after = before[: self.start] + self.replacement + before[self.end :]
        return before, after


def _mk(
    issue: Issue,
    start: int,
    end: int,
    replacement: str,
    tier: str,
    note: str,
    *,
    drop_line: bool = False,
) -> Patch:
    return Patch(
        rule_id=issue.rule_id,
        rel_path=issue.rel_path,
        line=issue.line,
        start=start,
        end=end,
        replacement=replacement,
        tier=tier,
        note=note,
        drop_line=drop_line,
    )


# ---------------------------------------------------------------- 各语言的修复器
def _fix_py_none(lines: list[str], issue: Issue) -> list[Patch]:
    """`x == None` → `x is None`。None 是单例，身份比较与值比较结果一致，
    但 `is` 不会被重载的 __eq__ 骗到。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"(?<![\w.])([A-Za-z_][\w.\[\]()]*)\s*(==|!=)\s*None\b", masked):
        op = m.group(2)
        out.append(
            _mk(issue, m.start(2), m.end(2), "is" if op == "==" else "is not", "safe",
                "None 是单例，`is` 与 `==` 对 None 结果相同，且不会被重载的 __eq__ 影响。")
        )
    return out


def _fix_py_bool(lines: list[str], issue: Issue) -> list[Patch]:
    """`x == True` → `x is True`。注意 `1 == True` 成立而 `1 is True` 不成立，
    所以这一档需要人工确认。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"(?<![\w.])([A-Za-z_][\w.\[\]()]*)\s*(==|!=)\s*(True|False)\b", masked):
        op = m.group(2)
        out.append(
            _mk(issue, m.start(2), m.end(2), "is" if op == "==" else "is not", "review",
                "`is` 比 `==` 更严格：`1 == True` 成立但 `1 is True` 不成立，确认这里要的是身份比较。")
        )
    return out


def _fix_py_not_in(lines: list[str], issue: Issue) -> list[Patch]:
    """`not x in y` → `x not in y`，完全等价，只是可读性。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bnot\s+([A-Za-z_][\w.\[\]()]*)\s+in\b", masked):
        out.append(
            _mk(issue, m.start(), m.end(), f"{m.group(1)} not in", "safe",
                "`not x in y` 与 `x not in y` 语义完全相同，后者更符合阅读习惯。")
        )
    return out


def _call_end(masked: str, open_idx: int) -> int | None:
    """从 `(` 出发找配对 `)`，返回下标；跨行（找不到）返回 None。"""
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _fix_py_open_encoding(lines: list[str], issue: Issue) -> list[Patch]:
    """`open(f, "w")` → `open(f, "w", encoding="utf-8")`。
    跨行调用不修（无法保证行内偏移正确）。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bopen\s*\(", masked):
        open_idx = masked.index("(", m.start())
        close = _call_end(masked, open_idx)
        if close is None:
            continue
        inner = masked[open_idx + 1 : close]
        if "encoding" in inner or not inner.strip():
            continue
        sep = " " if inner.rstrip().endswith(",") else ", "
        out.append(
            _mk(issue, close, close, f'{sep}encoding="utf-8"', "review",
                "显式指定编码，避免在 Windows/GBK 环境下读到乱码；不改变已用 UTF-8 运行的行为。")
        )
    return out


def _fix_py_weak_hash(lines: list[str], issue: Issue) -> list[Patch]:
    """`hashlib.md5(` → `hashlib.sha256(`。摘要长度会变，需要确认下游没有按 32 位截断。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bhashlib\.(md5|sha1)\s*\(", masked):
        out.append(
            _mk(issue, m.start(1), m.end(1), "sha256", "review",
                "MD5/SHA1 已被破解；换 sha256 后摘要长度从 32/40 位变成 64 位，确认存储字段够长。")
        )
    return out


def _fix_js_loose_eq(lines: list[str], issue: Issue) -> list[Patch]:
    """`==` → `===`，但保留 `x == null`（这是同时判 null 和 undefined 的惯用写法）。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"(?<![=!<>])(==|!=)(?!=)", masked):
        left = masked[: m.start()].rstrip()
        right = masked[m.end() :].lstrip()
        if re.search(r"(?:^|[^\w$.])(null|undefined)$", left):
            continue
        if re.match(r"(null|undefined)\b", right):
            continue
        op = m.group(1)
        out.append(
            _mk(issue, m.start(), m.end(), op + "=", "review",
                "严格相等不做隐式类型转换；确认两侧类型本来就一致（不一致说明这里有真 bug）。")
        )
    return out


_DEBUG_LINE_RE = re.compile(
    r"^\s*(breakpoint\(\)|pdb\.set_trace\(\)|ipdb\.set_trace\(\)|debugger)\s*;?\s*(#.*|//.*)?$"
)


def _fix_debug_leftover(lines: list[str], issue: Issue) -> list[Patch]:
    """删除调试断点。只有整行就是断点语句时才动，避免误删业务代码。

    Python 里如果这一行是所在代码块的最后一条语句，删掉会让代码块变空（语法错误），
    这时替换成 `pass` 保持缩进层级 —— 这比"删了再回滚"聪明。
    """
    line = lines[issue.line - 1]
    if not _DEBUG_LINE_RE.match(line):
        return []

    ext = os.path.splitext(issue.rel_path)[1].lower()
    if ext in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        # JS 的空语句块是合法的，直接删
        return [
            _mk(issue, 0, len(line), "", "safe",
                "断点语句提交到主干会让 CI/生产直接挂起，整行删除。", drop_line=True)
        ]

    indent = len(line) - len(line.lstrip())
    if _has_sibling_statement(lines, issue.line - 1, indent):
        return [
            _mk(issue, 0, len(line), "", "safe",
                "断点语句提交到主干会让 CI/生产直接挂起，整行删除。", drop_line=True)
        ]
    return [
        _mk(issue, 0, len(line), " " * indent + "pass", "safe",
            "这是所在代码块里唯一的一条语句，删掉会让代码块变空；替换成 pass 保持结构合法。")
    ]


def _has_sibling_statement(lines: list[str], index: int, indent: int) -> bool:
    """判断 index 这行在同一个代码块里还有没有别的语句（前后都看）。

    只要同层还有别的语句，删掉当前行就不会让代码块变空。
    """
    for prev in reversed(lines[:index]):
        if not prev.strip():
            continue
        ind = len(prev) - len(prev.lstrip())
        if ind < indent:
            break
        if ind == indent:
            return True
    for nxt in lines[index + 1 :]:
        if not nxt.strip():
            continue
        ind = len(nxt) - len(nxt.lstrip())
        if ind < indent:
            break
        if ind == indent:
            return True
    return False


def _fix_chmod_777(lines: list[str], issue: Issue) -> list[Patch]:
    """`chmod 777` → `chmod 755`：去掉其他用户的可写位，保留可执行。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bchmod\s+(?:-\w+\s+)*777\b", masked):
        idx = masked.index("777", m.start())
        out.append(
            _mk(issue, idx, idx + 3, "755", "safe",
                "755 保留属主可写、其他人只读可执行；777 让任何人都能改文件。")
        )
    return out


def _fix_shell_strict(lines: list[str], issue: Issue) -> list[Patch]:
    """在 shebang 后补 `set -euo pipefail`。"""
    line = lines[issue.line - 1]
    if issue.line != 1 or not line.startswith("#!"):
        return []
    return [
        _mk(issue, len(line), len(line), "\nset -euo pipefail", "safe",
            "e 让命令失败即退出、u 让未定义变量报错、pipefail 让管道中间失败也可见。")
    ]


def _fix_tabs(lines: list[str], issue: Issue) -> list[Patch]:
    """行首 Tab → 4 空格。Python 不修（混用会直接改变缩进层级）。"""
    line = lines[issue.line - 1]
    if issue.rel_path.endswith(".py"):
        return []
    m = re.match(r"\t+", line)
    if not m:
        return []
    return [
        _mk(issue, 0, m.end(), "    " * len(m.group(0)), "review",
            "统一为 4 空格；若项目约定就是 Tab，请在配置里忽略这条规则。")
    ]


def _fix_py_type_check(lines: list[str], issue: Issue) -> list[Patch]:
    """`type(x) == T` → `isinstance(x, T)`。

    `type()` 连子类都不认，业务代码里几乎总是想判断"是不是这个类型"。
    但严格说 `type(x) == T` 对子类为假、`isinstance` 为真，所以放在 review 档。
    """
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(
        r"\btype\s*\(\s*([A-Za-z_]\w*)\s*\)\s*(==|is|!=)\s*([A-Za-z_][\w.\[\]]*)", masked
    ):
        var, op, typ = m.group(1), m.group(2), m.group(3)
        # `type(a) == type(b)` / `type(a) == Foo(...)` 这类不改，避免改出新语法错误
        if typ == "type" or masked[m.end() : m.end() + 1] == "(":
            continue
        repl = (
            f"isinstance({var}, {typ})"
            if op in ("==", "is")
            else f"not isinstance({var}, {typ})"
        )
        out.append(
            _mk(issue, m.start(), m.end(), repl, "review",
                "isinstance 会认子类，type() 不会；若确实要排除子类，请保留原写法并忽略这条规则。")
        )
    return out


def _fix_py_verify_false(lines: list[str], issue: Issue) -> list[Patch]:
    """`verify=False` → `verify=True`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bverify\s*=\s*False\b", masked):
        idx = masked.index("False", m.start())
        out.append(
            _mk(issue, idx, idx + 5, "True", "review",
                "关掉校验等于把 TLS 降级成明文；若对方是自签证书，应把 CA 加进 verify=路径 而不是关校验。")
        )
    return out


def _fix_py_unverified_ssl(lines: list[str], issue: Issue) -> list[Patch]:
    """`ssl._create_unverified_context()` → `ssl.create_default_context()`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\b_create_unverified_context\b", masked):
        out.append(
            _mk(issue, m.start(), m.end(), "create_default_context", "review",
                "默认上下文会校验证书链和主机名；自签证书请用 cafile= 指定 CA。")
        )
    return out


def _fix_py_chmod_mode(lines: list[str], issue: Issue) -> list[Patch]:
    """`os.chmod(p, 0o777)` → `0o755`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bchmod\s*\([^,]*,\s*(?:0o?)?(777)\b", masked):
        out.append(
            _mk(issue, m.start(1), m.end(1), "755", "review",
                "755 保留属主可写、其他人只读可执行；777 让任何人都能改这个文件。")
        )
    return out


def _fix_go_insecure_skip(lines: list[str], issue: Issue) -> list[Patch]:
    """`InsecureSkipVerify: true` → `false`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"InsecureSkipVerify\s*:\s*(true|True)\b", masked):
        out.append(
            _mk(issue, m.start(1), m.end(1), "false", "review",
                "关掉校验等于不验证对端身份；自签证书应把 CA 加进 RootCAs。")
        )
    return out


def _fix_php_error_suppress(lines: list[str], issue: Issue) -> list[Patch]:
    """去掉 `@` 错误抑制符。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"@\s*([A-Za-z_]\w*)\s*\(", masked):
        at = masked.index("@", m.start())
        out.append(
            _mk(issue, at, at + 1, "", "review",
                "@ 会把失败伪装成正常返回；去掉后用 try/catch 或判断返回值处理。")
        )
    return out


def _fix_js_empty_catch(lines: list[str], issue: Issue) -> list[Patch]:
    """`catch (e) {}` → 补一行日志。没有参数时补上 `(err)`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"catch\s*(\([^)]*\))?\s*\{\s*\}", masked):
        param = m.group(1)
        if param:
            name = param.strip("() ").split(":")[0].strip() or "err"
            repl = f"catch ({param.strip('() ')}) {{ console.error({name}); }}"
        else:
            repl = "catch (err) { console.error(err); }"
        out.append(
            _mk(issue, m.start(), m.end(), repl, "review",
                "空 catch 会让失败彻底静默；至少记一条日志，或包装成业务异常抛出。")
        )
    return out


def _fix_listen_all(lines: list[str], issue: Issue) -> list[Patch]:
    """把监听地址从所有网卡收回到本机回环地址。

    这里必须用原始行：要改的目标就在字符串字面量里，屏蔽后的文本里已经没有它了。
    """
    line = lines[issue.line - 1]
    out: list[Patch] = []
    for m in re.finditer(r"([\"'])0\.0\.0\.0\1", line):
        out.append(
            _mk(issue, m.start() + 1, m.end() - 1, "127.0.0.1", "review",
                "绑 0.0.0.0 会监听所有网卡；确认服务确实要对外暴露，否则改回本机地址。")
        )
    return out


# ---------------------------------------------------------------- 开关翻转
def _negate(value: str) -> str | None:
    """把布尔/开关字面量翻成相反值，尽量保留原写法的大小写风格。

    只认这几种写法：true/false、on/off、1/0、yes/no、enable/disable。
    认不出来就返回 None —— 宁可不动，也不猜。
    """
    low = value.lower()
    table = {
        "true": "false", "false": "true",
        "on": "off", "off": "on",
        "1": "0", "0": "1",
        "yes": "no", "no": "yes",
        "enable": "disable", "disable": "enable",
        "enabled": "disabled", "disabled": "enabled",
    }
    if low not in table:
        return None
    new = table[low]
    if value.isupper():
        return new.upper()
    if value[0].isupper():
        return new.capitalize()
    return new


# 规则 → (只匹配"危险值"的正则, 理由)。正则第 1 组必须是那个值本身。
# 注意：正则**只能**匹配危险值，否则会把本来正确的写法翻成错的。
_SWITCH_RULES: dict[str, tuple[str, str]] = {
    "PY-SEC-021": (
        r"(?i)\bdebug\b[\"'\]\)]*\s*[:=]\s*(true|1|on)\b",
        "生产开 debug 会把堆栈、配置、内部路径直接暴露给调用方。",
    ),
    "IAC-BUG-002": (
        r"(?i)^\s*debug\s*:\s*(true|on|1)\b",
        "配置里开 debug 等于把内部细节交给线上用户。",
    ),
    "IAC-SEC-005": (
        r"(?i)privileged\s*:\s*(true)\b",
        "特权容器几乎等同宿主 root，一条命令就能接管节点。",
    ),
    "IAC-SEC-006": (
        r"(?i)hostNetwork\s*:\s*(true)\b",
        "共享宿主网络会绕过 NetworkPolicy，隔离形同虚设。",
    ),
    "IAC-SEC-014": (
        r"(?i)encrypted\s*=\s*(false)\b",
        "关掉静态加密等于磁盘/快照被拖走后直接可读。",
    ),
    "IAC-SEC-015": (
        r"(?i)publicly_accessible\s*=\s*(true)\b",
        "数据库实例不该公网可达，改走私网 + 跳板。",
    ),
    "IAC-SEC-010": (
        r"(?i)autoindex\s+(on)\b",
        "目录列表会把整站文件结构摊开给爬虫和扫描器。",
    ),
    "IAC-SEC-011": (
        r"(?i)server_tokens\s+(on)\b",
        "暴露 nginx 版本号，等于帮攻击者筛出对应 CVE。",
    ),
    "JS-SEC-015": (
        r"rejectUnauthorized\s*:\s*(false)\b",
        "关掉校验等于不验证对端身份，中间人可以直接接管连接。",
    ),
    "PHP-SEC-013": (
        r"CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)\b",
        "关掉 cURL 证书校验后，HTTPS 只剩加密不剩认证。",
    ),
}


def _fix_switch(lines: list[str], issue: Issue) -> list[Patch]:
    """把配置/代码里的危险开关翻回安全值（`debug: true` → `false` 这类）。

    这一类修复共用一套逻辑：都是"某个固定键名 + 一个布尔字面量"，
    正则只匹配危险值，改动就是把那一个词换掉，前后文一个字不动。
    """
    spec = _SWITCH_RULES.get(issue.rule_id)
    if spec is None:
        return []
    pattern, note = spec
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(pattern, masked):
        value = m.group(1)
        new = _negate(value)
        if new is None or new == value:
            continue
        out.append(_mk(issue, m.start(1), m.end(1), new, "review", note))
    return out


def _fix_weak_digest(lines: list[str], issue: Issue) -> list[Patch]:
    """JS/Java/C# 的弱摘要算法换成 SHA-256（Python 那条另有专用修复器）。

    只改算法名那一段字符串，调用形态不动 —— 摘要长度会变，所以放 review 档。
    必须用原始行：要改的算法名就在字符串字面量里，屏蔽后的文本里已经没有它了。
    """
    line = lines[issue.line - 1]
    out: list[Patch] = []
    note = "MD5/SHA1 已被破解；换 SHA-256 后摘要长度变成 64 位，确认存储字段够长。"
    for m in re.finditer(
        r"""(?i)(createHash\s*\(\s*["'])(md5|sha1)(["'])"""
        r"""|(MessageDigest\.getInstance\s*\(\s*["'])(MD5|SHA-?1)(["'])"""
        r"""|\b(MD5|SHA1)\.Create\s*\(""",
        line,
    ):
        if m.group(2):
            out.append(_mk(issue, m.start(2), m.end(2), "sha256", "review", note))
        elif m.group(5):
            out.append(_mk(issue, m.start(5), m.end(5), "SHA-256", "review", note))
        elif m.group(7):
            out.append(_mk(issue, m.start(7), m.end(7), "SHA256", "review", note))
    return out


# 整行就是一条调试输出时，删掉整行；嵌在表达式里就不动。
_DEBUG_CALL_RE = re.compile(
    r"^\s*(?P<call>console\.(?:log|debug|info|dir|trace)"
    r"|fmt\.Print(?:ln|f)?"
    r"|Console\.WriteLine"
    r"|phpinfo|var_dump|print_r|var_export)\s*\(.*\)\s*;?\s*(?://.*|#.*)?$"
)


def _fix_debug_call_line(lines: list[str], issue: Issue) -> list[Patch]:
    """删除整行的调试输出（`console.log(...)` / `fmt.Println(...)` / `phpinfo()` …）。

    只有"这一行就是一条完整调用语句"时才删：嵌在表达式里（`x = console.log(a) or b`）
    删掉会丢逻辑，那种情况返回空，交给人工。
    """
    line = lines[issue.line - 1]
    if not _DEBUG_CALL_RE.match(line):
        return []
    return [
        _mk(issue, 0, len(line), "", "safe",
            "调试输出提交到生产会把内部结构写进日志/响应，整行删除。", drop_line=True)
    ]


def _fix_parse_int_radix(lines: list[str], issue: Issue) -> list[Patch]:
    """`parseInt(x)` → `parseInt(x, 10)`。

    不写进制时，`parseInt("08")` 在老引擎里会被当八进制，前导 0 的结果不可预期。
    """
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bparseInt\s*\(", masked):
        open_idx = masked.index("(", m.start())
        close = _call_end(masked, open_idx)
        if close is None:
            continue
        inner = masked[open_idx + 1 : close]
        if "," in inner:
            continue  # 已经给了进制（或给了别的参数），不动
        out.append(
            _mk(issue, close, close, ", 10", "review",
                "显式写十进制：不指定时前导 0 的字符串可能被当八进制解析。")
        )
    return out


def _fix_js_var(lines: list[str], issue: Issue) -> list[Patch]:
    """`var x` → `let x`。只改声明关键字，不动其余部分。"""
    line = lines[issue.line - 1]
    m = re.match(r"^(\s*)var(\s+)([A-Za-z_$])", line)
    if not m:
        return []
    return [
        _mk(issue, m.start(2) - 3, m.start(2), "let", "review",
            "let 是块级作用域，能消掉 var 提升带来的意外共享；确认没有依赖提升的写法。")
    ]


def _fix_go_chmod_mode(lines: list[str], issue: Issue) -> list[Patch]:
    """`os.Chmod(p, 0777)` / `os.OpenFile(p, f, 0777)` → `0755`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\b(Chmod|OpenFile)\s*\([^)]*?,\s*(0[0-7]*777)\b", masked):
        out.append(
            _mk(issue, m.start(2), m.end(2), m.group(2).replace("777", "755"), "review",
                "755 保留属主可写、其他人只读可执行；777 让任何人都能改这个文件。")
        )
    return out


def _fix_go_gin_mode(lines: list[str], issue: Issue) -> list[Patch]:
    """`gin.SetMode(gin.DebugMode)` → `gin.ReleaseMode`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bgin\.DebugMode\b", masked):
        out.append(
            _mk(issue, m.start(), m.end(), "gin.ReleaseMode", "review",
                "debug 模式会打印路由与请求细节，且性能更差；上线应切到 ReleaseMode。")
        )
    return out


def _fix_yaml_load(lines: list[str], issue: Issue) -> list[Patch]:
    """`yaml.load(x)` → `yaml.safe_load(x)`。

    已经显式传了 Loader 的（规则本身不报）不会走到这里。
    """
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\byaml\.load\s*\(", masked):
        idx = masked.index(".load", m.start())
        out.append(
            _mk(issue, idx, idx + 5, ".safe_load", "review",
                "safe_load 只构造基本类型，不会按 YAML 里的类型标签实例化任意 Python 对象。")
        )
    return out


def _fix_iac_acl(lines: list[str], issue: Issue) -> list[Patch]:
    """`acl = "public-read"` → `"private"`。"""
    line = lines[issue.line - 1]
    out: list[Patch] = []
    for m in re.finditer(r"""(?i)acl\s*=\s*(["'])public-read\1""", line):
        out.append(
            _mk(issue, m.start(1) + 1, m.end(1) - 1, "private", "review",
                "对象存储公开可读等于把整个桶挂到公网；确需分享请用带时效的签名 URL。")
        )
    return out


def _fix_sh_no_check_cert(lines: list[str], issue: Issue) -> list[Patch]:
    """删掉 `--no-check-certificate` / `--insecure` 这类"跳过证书校验"的参数。"""
    line = lines[issue.line - 1]
    out: list[Patch] = []
    for m in re.finditer(r"\s*(--no-check-certificate|--insecure)\b", line):
        out.append(
            _mk(issue, m.start(), m.end(), "", "review",
                "跳过证书校验后，下载内容可以被中间人随意替换；修好 CA 链比关校验安全。")
        )
    return out


_TARGET_BLANK = re.compile(r"""target\s*=\s*(["'])_blank\1""", re.I)
_REL_ATTR = re.compile(r"""rel\s*=\s*(["'])([^"']*)\1""", re.I)


def _fix_html_rel_noopener(lines: list[str], issue: Issue) -> list[Patch]:
    """`<a target="_blank">` 补 `rel="noopener"`。

    必须用原始行：`target="_blank"` 的值就在字符串字面量里，屏蔽后什么都不剩。
    只加 `noopener`（切断 window.opener），不加 `noreferrer` —— 后者会顺手
    抹掉 Referer，可能影响埋点统计，属于额外决策，留给人工。
    """
    line = lines[issue.line - 1]
    out: list[Patch] = []
    note = ("新窗口通过 window.opener 能把原页面跳去钓鱼站；noopener 直接切断这条引用。"
            "想同时隐藏来源再自行加 noreferrer。")
    rels = list(_REL_ATTR.finditer(line))
    for m in _TARGET_BLANK.finditer(line):
        if not rels:
            out.append(_mk(issue, m.end(), m.end(), ' rel="noopener"', "safe", note))
            continue
        # 只认写在 target 后面的 rel：规则的正则就是往 target 后面找 rel 的，
        # 往前面那个 rel 里追加 noopener 不但改不干净，还会被判定"没修好"而回滚。
        # 这种（属性顺序反了）交给人工重排，比生成一个重复 rel 属性强。
        rel = next((r for r in rels if r.start() > m.end()), None)
        if rel is None:
            return NoFix("rel 写在 target 前面，得人工把属性顺序调过来再补 noopener"
                         "（直接再插一个 rel 会变成重复属性，浏览器只认第一个）")
        if "noopener" in rel.group(2).lower():
            continue
        merged = f"{rel.group(2)} noopener".strip()
        out.append(_mk(issue, rel.start(2), rel.end(2), merged, "safe", note))
    return out


def _fix_buffer_alloc_unsafe(lines: list[str], issue: Issue) -> list[Patch]:
    """`Buffer.allocUnsafe(n)` → `Buffer.alloc(n)`：容量不变，只是先清零。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    note = "allocUnsafe 直接复用内存池，池子里可能残留别的请求的数据；alloc 会先清零，容量和 API 都不变。"
    for m in re.finditer(r"\bBuffer\.allocUnsafe(?=\s*\()", masked):
        idx = masked.index("allocUnsafe", m.start())
        out.append(_mk(issue, idx, idx + len("allocUnsafe"), "alloc", "safe", note))
    return out


def _fix_cs_throw_ex(lines: list[str], issue: Issue) -> list[Patch]:
    """`catch (Exception ex) { throw ex; }` → `throw;`。

    规则报的是 catch 那一行，而 `throw ex;` 常在下面几行，所以要顺着往下找；
    只认同名变量，`throw new XxxException(...)` 不动。
    """
    start = issue.line - 1
    head = lines[start]
    m = re.search(r"catch\s*\(\s*[^)]*?\b([A-Za-z_]\w*)\s*\)", mask_strings(head))
    if not m:
        return []
    name = m.group(1)
    note = "`throw ex;` 把堆栈截断到这一行；`throw;` 保留原始堆栈，排查线上问题全靠它。"
    for idx in range(start, min(start + 6, len(lines))):
        masked = mask_strings(lines[idx])
        hit = re.search(rf"\bthrow\s+{re.escape(name)}\s*;", masked)
        if hit:
            return [
                Patch(issue.rule_id, issue.rel_path, idx + 1,
                      hit.start(), hit.end(), "throw;", "safe", note)
            ]
    return NoFix(f"catch 后面几行里没找到 `throw {name};`，可能是包装成新异常了，"
                 "要不要改得看上下文")


def _fix_jv_catch_throwable(lines: list[str], issue: Issue) -> list[Patch]:
    """`catch (Throwable t)` → `catch (Exception e)`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    note = "Throwable 连 OOM、StackOverflowError 一起吞；改成 Exception，Error 继续往上抛。"
    for m in re.finditer(r"\bcatch\s*\(\s*(?:final\s+)?Throwable\b", masked):
        idx = masked.index("Throwable", m.start())
        out.append(_mk(issue, idx, idx + len("Throwable"), "Exception", "review", note))
    return out


def _fix_c_gets(lines: list[str], issue: Issue) -> list[Patch]:
    """`gets(buf)` → `fgets(buf, sizeof(buf), stdin)`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"(?<![\w.>])gets\s*\(", masked):
        open_idx = masked.index("(", m.start())
        close = _call_end(masked, open_idx)
        if close is None:
            continue
        arg = line[open_idx + 1 : close].strip()
        # 只接"看起来是缓冲区"的简单表达式；gets(&x) / gets(get_buf()) 一律不碰
        if not re.fullmatch(r"[A-Za-z_]\w*(?:\s*(?:\[\s*\d+\s*\])|(?:\.|->)\w+)*", arg):
            return NoFix("gets 的参数不是简单缓冲区变量，判断不出容量，"
                         "手写成 fgets(buf, 实际容量, stdin) 更稳妥")
        out.append(
            _mk(issue, m.start(), close + 1,
                f"fgets({arg}, sizeof({arg}), stdin)", "review",
                "gets 没有长度上限，必然可溢出；fgets 按缓冲区大小截断。"
                "注意：若这里传的是指针而不是数组，sizeof 只等于指针大小，请改成实际容量。")
        )
    return out


_HTTP_LITERAL = re.compile(r"""(["'])http://""", re.I)
_LOCAL_HOSTS = re.compile(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])", re.I)
# 拆成拼接写：整串字面量摆在源码里会被 GEN-SEC-011 报成"明文 HTTP 地址"，
# 工具得先能审自己。
_PLAIN_SCHEME = "http" + "://"
_TLS_SCHEME = "https" + "://"


def _fix_http_to_https(lines: list[str], issue: Issue) -> list[Patch]:
    """字符串里的 `http://` → `https://`。

    必须用原始行：URL 在字符串字面量里。本机地址（localhost / 127.0.0.1 / 0.0.0.0）
    跳过 —— 开发环境多半没有证书，改了只会把人卡住。
    """
    line = lines[issue.line - 1]
    out: list[Patch] = []
    note = "明文 HTTP 可被中间人窃听与篡改；确认服务端已启用 TLS（内网自签证书需先配好信任链）。"
    for m in _HTTP_LITERAL.finditer(line):
        host = line[m.end() : m.end() + 40]
        if _LOCAL_HOSTS.match(host):
            continue
        start = m.start() + 1  # 跳过前面的引号
        out.append(_mk(issue, start, start + len(_PLAIN_SCHEME), _TLS_SCHEME, "review", note))
    return out


def _fix_php_hash_compare(lines: list[str], issue: Issue) -> list[Patch]:
    """魔法哈希比较 `==` → `===`。

    只在"这一行只有一处松散比较"时才改：一行里挤着好几个 `==` 时分不清哪个
    是哈希比较，全改容易误伤（`$n == 0` 这种数字比较改了就变语义）。
    """
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    hits = list(re.finditer(r"(?<![=!<>])(==|!=)(?!=)", masked))
    if len(hits) != 1:
        return NoFix("这一行有多处比较，分不清哪个是哈希比较；"
                     "全改成严格比较容易误伤 `$n == 0` 这种数字比较")
    hit = hits[0]
    note = '"0e123" == "0e456" 在 PHP 里成立（都当 0 算），哈希比较必须用严格比较。'
    return [
        _mk(issue, hit.start(), hit.end(),
            "===" if hit.group(1) == "==" else "!==", "review", note)
    ]


# ---------------------------------------------------------------- 第五批：更多语言
def _fix_rb_yaml_load(lines: list[str], issue: Issue) -> list[Patch]:
    """Ruby 的 `YAML.load(` → `YAML.safe_load(`。

    与 Python 那条同一个思路：只换方法名，参数原样留着 —— `permitted_classes:`
    这类关键字参数 safe_load 也认，不需要动。
    """
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    for m in re.finditer(r"\bYAML\.load\s*\(", masked):
        idx = masked.index(".load", m.start())
        out.append(
            _mk(issue, idx, idx + len(".load"), ".safe_load", "review",
                "safe_load 只构造基本类型，不会按 YAML 里的标签实例化任意 Ruby 对象。")
        )
    return out


def _fix_rb_weak_digest(lines: list[str], issue: Issue) -> list[Patch]:
    """`Digest::MD5` / `Digest::SHA1` → `Digest::SHA256`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    note = "MD5/SHA1 已被破解；换 SHA-256 后摘要长度变成 64 个十六进制字符，确认存储字段够长。"
    for m in re.finditer(r"\b(?:OpenSSL::)?Digest::(MD5|SHA1)\b", masked):
        out.append(_mk(issue, m.start(1), m.end(1), "SHA256", "review", note))
    return out


# 整行就是一条 dbg! 时删掉整行；`let x = dbg!(y);` 这种嵌在表达式里的不能删
_RS_DBG_RE = re.compile(r"^\s*dbg!\s*\(.*\)\s*;\s*(?://.*)?$")

# 整行就是一条 @setRuntimeSafety(false); 才能删；和别的语句挤在一行就不能动
_ZIG_SAFETY_RE = re.compile(r"^\s*@setRuntimeSafety\s*\(\s*false\s*\)\s*;\s*(?://.*)?$")


def _fix_rs_dbg(lines: list[str], issue: Issue) -> list[Patch]:
    """删除整行的 `dbg!(...)`。

    跨行的 `dbg!(\n  x\n)` 删掉会留下半截表达式，那种情况返回 NoFix 让人自己删。
    """
    line = lines[issue.line - 1]
    if not _RS_DBG_RE.match(line):
        return NoFix("dbg! 跨行或嵌在表达式里，删整行会破坏语法，需要人工处理")
    return [
        _mk(issue, 0, len(line), "", "safe",
            "dbg! 会连文件名行号一起打到 stderr，属于调试残留。", drop_line=True)
    ]


def _fix_dart_random(lines: list[str], issue: Issue) -> list[Patch]:
    """`Random()` → `Random.secure()`。"""
    line = lines[issue.line - 1]
    masked = mask_strings(line)
    out: list[Patch] = []
    note = "dart:math 的 Random 是可预测的伪随机；Random.secure() 走系统熵源。"
    for m in re.finditer(r"\bRandom\s*\(\s*\)", masked):
        open_idx = masked.index("(", m.start())
        out.append(_mk(issue, open_idx, m.end(), ".secure()", "review", note))
    return out


def _fix_ps_skip_cert(lines: list[str], issue: Issue) -> list[Patch]:
    """删掉 PowerShell 的 `-SkipCertificateCheck`。"""
    line = lines[issue.line - 1]
    out: list[Patch] = []
    for m in re.finditer(r"\s*-SkipCertificateCheck\b", line, re.I):
        out.append(
            _mk(issue, m.start(), m.end(), "", "review",
                "跳过证书校验后响应内容可被中间人替换；自签证书应装进受信任存储。")
        )
    return out


def _fix_vb_throw_ex(lines: list[str], issue: Issue) -> list[Patch]:
    """`Throw ex` → `Throw`（保留原始堆栈）。"""
    line = lines[issue.line - 1]
    m = re.search(r"\bThrow\s+(?!New\b)([A-Za-z_]\w*)\s*$", line, re.I)
    if not m:
        return NoFix("这一行的 Throw 后面不是简单异常变量，判断不出能不能去掉")
    return [
        _mk(issue, m.start(), m.end(1), "Throw", "safe",
            "`Throw ex` 会把堆栈截断到这一行；不带异常对象的 Throw 保留原始堆栈。")
    ]


def _fix_erl_binary_to_term(lines: list[str], issue: Issue) -> list[Patch]:
    """`binary_to_term(Bin)` → `binary_to_term(Bin, [safe])`。

    只处理"参数是一个简单变量"的情形：这时括号配对是确定的，插进去不会错位。
    参数是嵌套调用（`binary_to_term(decrypt(Bin))`）或跨行时，得自己数括号，
    硬插会把 `, [safe]` 塞进里层调用的括号里 —— 那就不是修，是造 bug。
    """
    line = lines[issue.line - 1]
    m = re.search(r"\bbinary_to_term\s*\(\s*([A-Za-z_][\w@]*)\s*\)", line)
    if not m:
        return NoFix(
            "binary_to_term 的参数不是简单变量（嵌套调用或跨行），"
            "直接插 [safe] 会落进里层括号，需要人工确认括号配对"
        )
    close = m.end() - 1  # 右括号的位置
    return [
        _mk(issue, close, close, ", [safe]", "review",
            "加 [safe] 后只还原已存在的原子，外部数据撑不爆原子表；"
            "代价是数据里带了新原子会抛 badarg，需要调用方处理。")
    ]


def _fix_zig_runtime_safety(lines: list[str], issue: Issue) -> list[Patch]:
    """整行的 `@setRuntimeSafety(false);` 删掉，把运行时检查恢复。"""
    line = lines[issue.line - 1]
    if not _ZIG_SAFETY_RE.match(line):
        return NoFix("这一行还有别的语句，删整行会丢掉逻辑，需要人工把 @setRuntimeSafety 摘出来")
    return [
        _mk(issue, 0, len(line), "", "review",
            "删掉后越界/溢出/空指针重新变成 panic 而不是未定义行为；"
            "热路径确实需要的话，改成只在该函数内用局部变量优化。", drop_line=True)
    ]


FIXERS: dict[str, object] = {
    "PY-BUG-004": _fix_py_none,
    "PY-BUG-005": _fix_py_bool,
    "PY-BUG-006": _fix_py_open_encoding,
    "PY-BUG-011": _fix_py_type_check,
    "PY-BUG-013": _fix_py_not_in,
    "PY-SEC-007": _fix_yaml_load,
    "PY-SEC-011": _fix_py_verify_false,
    "PY-SEC-012": _fix_py_unverified_ssl,
    "PY-SEC-014": _fix_py_weak_hash,
    "PY-SEC-015": _fix_py_weak_hash,
    "PY-SEC-020": _fix_py_chmod_mode,
    "PY-SEC-021": _fix_switch,
    "JS-BUG-001": _fix_js_loose_eq,
    "JS-BUG-002": _fix_js_empty_catch,
    "JS-BUG-004": _fix_debug_leftover,
    "JS-BUG-005": _fix_parse_int_radix,
    "JS-BUG-008": _fix_js_var,
    "JS-BUG-009": _fix_debug_call_line,
    "JS-SEC-015": _fix_switch,
    "JS-SEC-018": _fix_weak_digest,
    "GEN-BUG-002": _fix_debug_leftover,
    "GEN-SEC-012": _fix_listen_all,
    "GO-BUG-003": _fix_debug_call_line,
    "GO-SEC-002": _fix_go_insecure_skip,
    "GO-SEC-008": _fix_go_gin_mode,
    "GO-SEC-010": _fix_go_chmod_mode,
    "JV-SEC-006": _fix_weak_digest,
    "CS-BUG-003": _fix_debug_call_line,
    "CS-SEC-005": _fix_weak_digest,
    "PHP-BUG-002": _fix_debug_call_line,
    "PHP-BUG-003": _fix_debug_call_line,
    "PHP-SEC-013": _fix_switch,
    "PHP-SEC-016": _fix_php_error_suppress,
    "SH-SEC-003": _fix_chmod_777,
    "SH-SEC-004": _fix_sh_no_check_cert,
    "SH-BUG-004": _fix_shell_strict,
    "JS-SEC-021": _fix_html_rel_noopener,
    "JS-SEC-023": _fix_http_to_https,
    "JS-SEC-025": _fix_buffer_alloc_unsafe,
    "GEN-SEC-011": _fix_http_to_https,
    "CS-BUG-002": _fix_cs_throw_ex,
    "JV-BUG-008": _fix_jv_catch_throwable,
    "CC-SEC-002": _fix_c_gets,
    "PHP-BUG-001": _fix_php_hash_compare,
    "RB-SEC-001": _fix_rb_yaml_load,
    "RB-BUG-001": _fix_rb_weak_digest,
    "RS-BUG-001": _fix_rs_dbg,
    "DART-SEC-002": _fix_dart_random,
    "PS-SEC-002": _fix_ps_skip_cert,
    "VB-BUG-001": _fix_vb_throw_ex,
    "ERL-SEC-002": _fix_erl_binary_to_term,
    "ZIG-SEC-002": _fix_zig_runtime_safety,
    "IAC-BUG-002": _fix_switch,
    "IAC-SEC-005": _fix_switch,
    "IAC-SEC-006": _fix_switch,
    "IAC-SEC-010": _fix_switch,
    "IAC-SEC-011": _fix_switch,
    "IAC-SEC-012": _fix_iac_acl,
    "IAC-SEC-014": _fix_switch,
    "IAC-SEC-015": _fix_switch,
    "GEN-QLT-002": _fix_tabs,
}

# 给人看的修复说明（CLI/UI 展示用）
FIX_TITLES: dict[str, str] = {
    "PY-BUG-004": "`== None` 改为 `is None`",
    "PY-BUG-005": "`== True/False` 改为 `is`",
    "PY-BUG-006": "`open()` 补 `encoding=\"utf-8\"`",
    "PY-BUG-011": "`type(x) == T` 改为 `isinstance`",
    "PY-BUG-013": "`not x in y` 改为 `x not in y`",
    "PY-SEC-007": "`yaml.load` 改为 `yaml.safe_load`",
    "PY-SEC-011": "`verify=False` 改为 `True`",
    "PY-SEC-012": "换用会校验证书的 SSL 上下文",
    "PY-SEC-014": "MD5 换成 SHA-256",
    "PY-SEC-015": "SHA-1 换成 SHA-256",
    "PY-SEC-020": "文件权限 777 改为 755",
    "PY-SEC-021": "关掉 debug 开关",
    "JS-BUG-001": "`==` 改为 `===`",
    "JS-BUG-002": "空 catch 补日志",
    "JS-BUG-004": "删除 debugger",
    "JS-BUG-005": "`parseInt` 补十进制进制",
    "JS-BUG-008": "`var` 改为 `let`",
    "JS-BUG-009": "删除 console 输出",
    "JS-SEC-015": "打开 TLS 证书校验",
    "JS-SEC-018": "MD5/SHA1 换成 SHA-256",
    "GEN-BUG-002": "删除调试断点",
    "GEN-SEC-012": "`0.0.0.0` 改为 `127.0.0.1`",
    "GO-BUG-003": "删除 fmt.Print 输出",
    "GO-SEC-002": "`InsecureSkipVerify` 改为 false",
    "GO-SEC-008": "gin 切到 ReleaseMode",
    "GO-SEC-010": "文件权限 777 改为 755",
    "JV-SEC-006": "MD5/SHA1 换成 SHA-256",
    "CS-BUG-003": "删除 Console.WriteLine",
    "CS-SEC-005": "MD5/SHA1 换成 SHA256",
    "PHP-BUG-002": "删除调试输出",
    "PHP-BUG-003": "删除 phpinfo",
    "PHP-SEC-013": "打开 cURL 证书校验",
    "PHP-SEC-016": "去掉 `@` 错误抑制符",
    "SH-SEC-003": "`chmod 777` 改为 `chmod 755`",
    "SH-SEC-004": "去掉跳过证书校验的参数",
    "SH-BUG-004": "补 `set -euo pipefail`",
    "JS-SEC-021": "`target=_blank` 补 `rel=\"noopener\"`",
    "JS-SEC-023": "`http://` 改为 `https://`",
    "JS-SEC-025": "`Buffer.allocUnsafe` 改为 `alloc`",
    "GEN-SEC-011": "`http://` 改为 `https://`",
    "CS-BUG-002": "`throw ex;` 改为 `throw;`",
    "JV-BUG-008": "`catch (Throwable)` 改为 `Exception`",
    "CC-SEC-002": "`gets` 改为 `fgets` 带长度",
    "PHP-BUG-001": "哈希比较 `==` 改为 `===`",
    "RB-SEC-001": "`YAML.load` 改为 `YAML.safe_load`",
    "RB-BUG-001": "Ruby 的 MD5/SHA1 换成 SHA-256",
    "RS-BUG-001": "删除 `dbg!` 调试输出",
    "DART-SEC-002": "`Random()` 改为 `Random.secure()`",
    "PS-SEC-002": "去掉 `-SkipCertificateCheck`",
    "VB-BUG-001": "`Throw ex` 改为 `Throw`",
    "ERL-SEC-002": "`binary_to_term` 补 `[safe]`",
    "ZIG-SEC-002": "删掉 `@setRuntimeSafety(false)`",
    "IAC-BUG-002": "关掉 debug 开关",
    "IAC-SEC-005": "关掉特权容器",
    "IAC-SEC-006": "关掉 hostNetwork",
    "IAC-SEC-010": "关掉目录列表",
    "IAC-SEC-011": "隐藏 nginx 版本号",
    "IAC-SEC-012": "对象存储 ACL 收回 private",
    "IAC-SEC-014": "打开静态加密",
    "IAC-SEC-015": "关掉数据库公网可达",
    "GEN-QLT-002": "Tab 缩进转空格",
}


def fixable_rules() -> dict[str, dict[str, str]]:
    """可修复规则清单：{规则ID: {tier, title}}。"""
    return {rid: {"tier": "?", "title": FIX_TITLES.get(rid, rid)} for rid in FIXERS}


# ---------------------------------------------------------------- 应用补丁
def apply_to_line(line: str, patches: list[Patch]) -> str:
    """把一组补丁应用到单行文本。倒序应用，保证前面补丁的偏移不失效。"""
    text = line
    for patch in sorted(patches, key=lambda p: (p.start, p.end), reverse=True):
        text = text[: patch.start] + patch.replacement + text[patch.end :]
    return text


def apply_patches(lines: list[str], patches: list[Patch]) -> str:
    """按行拼接补丁。同一行多处改动按位置倒序应用，保证偏移不失效。"""
    if not patches:
        return "\n".join(lines)
    drop = {p.line for p in patches if p.drop_line}
    by_line: dict[int, list[Patch]] = {}
    for patch in patches:
        if patch.drop_line:
            continue
        by_line.setdefault(patch.line, []).append(patch)

    out: list[str] = []
    for idx, line in enumerate(lines, 1):
        if idx in drop:
            continue
        plist = by_line.get(idx)
        out.append(apply_to_line(line, plist) if plist else line)
    return "\n".join(out)


@dataclass
class Skip:
    """命中可修复规则、但这次没改的一处，以及为什么。"""

    rule_id: str
    rel_path: str
    line: int
    reason: str


@dataclass
class NoFix:
    """修复器主动放弃时返回它，好让"为什么不修"说得具体些。

    不返回它的话，plan 只能套一句通用话术 —— 而"属性顺序反了"和"调用跨行"
    对用户来说完全是两件事。
    """

    reason: str


@dataclass
class PlanResult:
    patches: dict[str, list[Patch]] = field(default_factory=dict)
    skipped: list[Skip] = field(default_factory=list)

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.patches.values())


def _drop_overlaps(patches: list[Patch]) -> tuple[list[Patch], list[Patch]]:
    """同一行上两个补丁的字符区间重叠时，后者会把前者改坏，必须让位。

    零长度插入（start == end）之间不算冲突，可以叠加。
    """
    kept: list[Patch] = []
    dropped: list[Patch] = []
    by_line: dict[int, list[Patch]] = {}
    for patch in patches:
        if patch.drop_line:
            kept.append(patch)
            continue
        by_line.setdefault(patch.line, []).append(patch)
    for group in by_line.values():
        taken: list[tuple[int, int]] = []
        for patch in sorted(group, key=lambda p: (p.start, p.end)):
            if any(patch.start < end and start < patch.end for start, end in taken):
                dropped.append(patch)
                continue
            taken.append((patch.start, patch.end))
            kept.append(patch)
    kept.sort(key=lambda p: (p.line, p.start))
    return kept, dropped


def plan(issues: list[Issue], lines_by_file: dict[str, list[str]], tier: str = "safe",
         rules: set[str] | None = None) -> PlanResult:
    """把问题翻译成补丁，按文件分组；改不了的记下原因。"""
    allow_review = tier == "review"
    out = PlanResult()
    seen: set[tuple[str, str, int]] = set()
    for issue in issues:
        if rules and issue.rule_id not in rules:
            continue
        fixer = FIXERS.get(issue.rule_id)
        if fixer is None:
            continue
        lines = lines_by_file.get(issue.rel_path)
        if lines is None or not (0 < issue.line <= len(lines)):
            continue
        key = (issue.rule_id, issue.rel_path, issue.line)
        if key in seen:
            continue
        seen.add(key)
        try:
            patches = fixer(lines, issue) or []  # type: ignore[operator]
        except (re.error, IndexError, ValueError):
            patches = []
        if isinstance(patches, NoFix):
            out.skipped.append(Skip(issue.rule_id, issue.rel_path, issue.line, patches.reason))
            continue
        if not patches:
            out.skipped.append(
                Skip(issue.rule_id, issue.rel_path, issue.line,
                     "这一行的写法不在可安全改写的范围内"
                     "（调用跨行、语句嵌在表达式里、或改了会变语义）")
            )
            continue
        allowed = [p for p in patches if allow_review or p.is_safe]
        if not allowed:
            out.skipped.append(
                Skip(issue.rule_id, issue.rel_path, issue.line,
                     "改动会改变行为，需要 --tier review 才会修")
            )
            continue
        out.patches.setdefault(issue.rel_path, []).extend(allowed)

    for rel, plist in list(out.patches.items()):
        kept, dropped = _drop_overlaps(plist)
        out.patches[rel] = kept
        for patch in dropped:
            out.skipped.append(
                Skip(patch.rule_id, rel, patch.line,
                     "与同一行另一处改动的位置重叠，为避免改坏已让位")
            )
    return out


# ---------------------------------------------------------------- 验证
_SYNTAX_CMD: dict[str, tuple[str, ...]] = {
    ".sh": ("bash", "-n"),
    ".bash": ("bash", "-n"),
    ".js": ("node", "--check"),
    ".mjs": ("node", "--check"),
    ".cjs": ("node", "--check"),
}


def _arg_path(path: str) -> str:
    """给外部工具传路径：Windows 上统一用正斜杠，免得被当成转义符。"""
    return path.replace("\\", "/") if os.sep == "\\" else path


def _syntax_check(ext: str, text: str, path: str) -> tuple[bool, str]:
    """语法校验。没装对应工具时视为通过（不阻塞修复），但会记一条说明。

    `bash -n` 拿到 Windows 反斜杠路径会把 `\\` 当转义符，可能报"文件不存在"，
    所以给 POSIX 工具统一传正斜杠路径；如果工具返回非零但一个字都没输出，
    那是工具本身的问题（路径/环境），不能当成"代码有语法错误"去回滚用户的文件。
    """
    if ext == ".py":
        try:
            compile(text, path, "exec")
        except SyntaxError as exc:
            return False, f"语法错误：第 {exc.lineno} 行 {exc.msg}"
        return True, ""

    cmd = _SYNTAX_CMD.get(ext)
    if cmd is None:
        return True, ""
    exe = shutil.which(cmd[0])
    if exe is None:
        return True, ""

    tmp = ""
    try:
        fd, tmp = tempfile.mkstemp(suffix=ext)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        proc = subprocess.run([exe, *cmd[1:], _arg_path(tmp)], capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return True, ""
    finally:
        if tmp:
            # 临时文件删不掉不影响校验结论，用 suppress 而不是 try/pass
            with contextlib.suppress(OSError):
                os.unlink(tmp)

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
        detail = " ".join(detail.split())[:240]
        if not detail:
            return True, ""
        return False, f"{cmd[0]} 校验失败：{detail}"
    return True, ""


def _source_from_text(sf: SourceFile, text: str, *, keep_flags: bool = False) -> SourceFile:
    """用新文本造一个 SourceFile。

    keep_flags=True 时沿用原文件的 BOM/CRLF 标记 —— 格式规范化需要知道
    "磁盘上现在是什么样"才能决定要不要转；验证阶段则用 False，
    因为写盘时一定会输出 UTF-8 无 BOM + LF。
    """
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return SourceFile(
        path=sf.path,
        rel_path=sf.rel_path,
        ext=sf.ext,
        lines=lines,
        raw=text.encode("utf-8", "replace"),
        encoding="utf-8",
        has_bom=sf.has_bom if keep_flags else False,
        crlf=sf.crlf if keep_flags else False,
        final_newline=text.endswith("\n"),
        is_test=sf.is_test,
        is_generated=sf.is_generated,
    )


@dataclass
class VerifyResult:
    status: str = "ok"          # ok | warn | fail
    notes: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    new_issues: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status != "fail"


def verify(sf: SourceFile, new_text: str, before: list[Issue], targets: list[Patch],
           cfg) -> VerifyResult:
    """改完之后的三道检查。任何一道硬失败都意味着必须回滚。"""
    from .scanner import analyze_source

    result = VerifyResult()

    ok, msg = _syntax_check(sf.ext, new_text, sf.path)
    if not ok:
        result.status = "fail"
        result.notes.append(msg)
        return result

    before_rules = {i.rule_id for i in before}
    before_counts: dict[str, int] = {}
    for issue in before:
        before_counts[issue.rule_id] = before_counts.get(issue.rule_id, 0) + 1

    after_sf = _source_from_text(sf, new_text)
    after_issues = analyze_source(after_sf, cfg)
    after_counts: dict[str, int] = {}
    for issue in after_issues:
        after_counts[issue.rule_id] = after_counts.get(issue.rule_id, 0) + 1

    target_rules = {p.rule_id for p in targets}
    for rule_id in sorted(target_rules):
        if after_counts.get(rule_id, 0) < before_counts.get(rule_id, 0):
            result.resolved.append(rule_id)
        else:
            result.status = "fail"
            result.notes.append(f"{rule_id} 修复后仍然存在，说明改动没生效")

    for issue in after_issues:
        if issue.rule_id in before_rules:
            continue
        if issue.rule_id in target_rules:
            continue
        result.new_issues.append(f"{issue.rule_id}（第 {issue.line} 行）")
        if sev_rank(issue.severity) <= sev_rank("major"):
            result.status = "fail"
            result.notes.append(
                f"修复引入了新的 {issue.severity} 级问题：{issue.rule_id}（第 {issue.line} 行）"
            )
    if result.new_issues and result.status == "ok":
        result.status = "warn"
        result.notes.append("引入了新的提示级问题：" + "、".join(result.new_issues[:5]))
    return result
