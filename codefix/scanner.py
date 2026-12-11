"""目录遍历、文件读取、结构性检查与扫描调度。"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .model import (
    Issue,
    ScanResult,
    SourceFile,
    confidence_rank,
    file_ext,
    make_fingerprint,
    severity_at_least,
)
from .python_rules import scan_python_ast
from .rules import scan_line_rules
from .ruledb import DATA_EXTS, get_db
from .taint import scan_taint

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "venv", ".venv", "env", ".env.d", "site-packages", "dist", "build",
    "target", "out", "bin", "obj", "coverage", ".next", ".nuxt", ".output",
    ".idea", ".vscode", ".gradle", ".terraform", "Pods", "DerivedData",
    ".codefix-backup", ".venv-win",
    # 浏览器用户数据目录。里面的 js/json 是扩展的压缩产物和缓存，
    # 不是你的代码 —— 扫出来一堆 minified 行，问题数直接飙到几千，
    # 而且单行几 MB 会把修复预览的响应体撑爆。
    "edge-profile", "chrome-profile", "browser-profile", "User Data", "WidevineCdm",
}

DEFAULT_EXCLUDE_FILES = (
    "*.min.js", "*.min.css", "*.map", "*.lock", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum",
    "*.pb.go", "*_pb2.py", "*_pb2_grpc.py", "*.generated.*", "*.bundle.js",
)

BASE_EXTS = (
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue",
    ".go", ".java", ".kt", ".rb", ".php", ".rs", ".c", ".h", ".cpp", ".cc", ".cs",
    ".swift", ".dart", ".scala", ".lua", ".pl", ".pm", ".sol", ".r", ".vb", ".ex", ".exs",
    ".groovy", ".gvy", ".gradle", ".jl", ".hs", ".lhs", ".clj", ".cljs", ".cljc",
    ".erl", ".hrl", ".fs", ".fsx", ".fsi", ".zig", ".pas", ".dpr", ".lpr", ".ml", ".mli",
    ".sql", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".env",
    ".json", ".css", ".scss", ".less", ".xml", ".md", ".markdown", ".mdx",
)

def _supported_exts() -> tuple[str, ...]:
    """扫描范围 = 规则库声明的语言扩展名 ∪ 常用配置文件后缀。"""
    base = set(BASE_EXTS)
    for ext in get_db().by_ext:
        if ext != "*":
            base.add(ext)
    return tuple(sorted(base))


MAX_FILE_BYTES = 2 * 1024 * 1024

# 单行超过这个长度就认定是压缩/生成代码，整文件跳过。
# 正常的代码一行几百字符就到头了；一行五千字符以上的只可能是 minified 产物
# 或者被塞成一行的数据文件。它们既没法按行定位问题，也会让修复预览的
# 响应体暴涨（一行两百万字符，前后对比就是四兆）。
MAX_LINE_CHARS = 5000
TEST_PATTERNS = (
    "test_*.py", "*_test.py", "conftest.py", "tests/*", "test/*", "*_test.go",
    "*.test.js", "*.test.ts", "*.spec.js", "*.spec.ts", "*.spec.tsx", "__tests__/*",
)


CONFIG_NAME = ".codefix.json"


@dataclass
class ScanConfig:
    root: str
    paths: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    exts: tuple[str, ...] = field(default_factory=lambda: DEFAULT_EXTS)
    max_line_length: int = 120
    max_file_lines: int = 800
    min_severity: str = "info"
    jobs: int = 8
    diff_rev: str | None = None
    baseline: set[str] = field(default_factory=set)
    ignore_rules: set[str] = field(default_factory=set)
    duplication: bool = True
    follow_symlinks: bool = False
    fail_on: str = "critical"
    min_confidence: str = "heuristic"
    progress_cb: object = None
    # 直接给一批已经读好的文件（拖放上传、IDE 插件等场景），跳过目录遍历。
    # 浏览器拖放拿不到真实路径，只能把内容传过来，所以这条路径必须不落盘。
    preloaded: list[SourceFile] | None = None

    def is_excluded(self, rel: str, name: str) -> bool:
        for pattern in self.excludes:
            if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(name, pattern):
                return True
            if pattern.endswith("/") and rel.startswith(pattern):
                return True
        for pattern in DEFAULT_EXCLUDE_FILES:
            if fnmatch.fnmatch(name, pattern):
                return True
        return False


def load_config(root: str, explicit: str | None = None) -> dict[str, Any]:
    """读项目根目录的 `.codefix.json`。

    配置坏了就当没有（返回空字典），不阻塞扫描 —— 一个手滑的逗号不该让整个工具罢工。
    """
    candidates = [explicit] if explicit else [os.path.join(root, CONFIG_NAME)]
    for path in candidates:
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, json.JSONDecodeError):
                return {}
            if isinstance(data, dict):
                return data
    return {}


def project_config(root: str) -> dict[str, Any]:
    """把 `.codefix.json` 翻译成可以直接喂给 `ScanConfig` 的默认值。

    命令行和桌面端必须走同一套口径 —— 之前服务端自己构造 `ScanConfig`、不读配置，
    结果界面上排除掉的目录，在「一键修复」时又会被改到，这比不修还糟。
    """
    conf = load_config(root)
    return {
        "excludes": list(conf.get("exclude") or []),
        "exts": tuple(conf["exts"]) if conf.get("exts") else None,
        "max_line_length": int(conf.get("maxLineLength") or 120),
        "max_file_lines": int(conf.get("maxFileLines") or 800),
        "min_severity": conf.get("minSeverity") or "info",
        "min_confidence": conf.get("minConfidence") or "heuristic",
        "jobs": int(conf.get("jobs") or 8),
        "ignore_rules": set(conf.get("ignoreRules") or []),
        "duplication": bool(conf.get("duplication", True)),
    }


# ---------------------------------------------------------------- 读取
def _decode(raw: bytes) -> tuple[str, str]:
    for enc in ("utf-8", "gb18030"):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace"), "utf-8?"


def _make_source(rel_path: str, raw: bytes, path: str = "") -> SourceFile | None:
    """从原始字节构造 SourceFile。

    拆出来是为了让「从磁盘读」和「从内存来」共用同一套 BOM / 编码 / 换行 / 测试文件
    判定 —— 两条路径如果各写一份，拖放上传的结果迟早跟命令行对不上。
    """
    if b"\x00" in raw[:4096]:
        return None

    has_bom = raw.startswith(b"\xef\xbb\xbf")
    body = raw[3:] if has_bom else raw
    text, encoding = _decode(body)
    crlf = "\r\n" in text
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    final_newline = normalized.endswith("\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    # 压缩/生成代码：一行几千字符，按行审查没有意义
    if lines and max(len(line) for line in lines) > MAX_LINE_CHARS:
        return None

    lower = rel_path.lower()
    is_test = any(fnmatch.fnmatch(lower, p) or fnmatch.fnmatch(os.path.basename(lower), p) for p in TEST_PATTERNS)
    head = "\n".join(lines[:3]).lower()
    is_generated = "@generated" in head or "do not edit" in head or "auto-generated" in head

    return SourceFile(
        path=path or rel_path,
        rel_path=rel_path,
        ext=file_ext(rel_path),
        lines=lines,
        raw=raw,
        encoding=encoding,
        has_bom=has_bom,
        crlf=crlf,
        final_newline=final_newline,
        is_test=is_test,
        is_generated=is_generated,
    )


def excluded_filename(rel_path: str) -> bool:
    """按文件名模式排除（`*.min.js`、`package-lock.json` 之类）。

    磁盘扫描在 `collect_files` 里做这件事，拖放上传不走目录遍历，
    得单独调一次 —— 否则同一个目录「扫磁盘」和「拖进来」的文件数对不上。
    """
    name = os.path.basename(rel_path.replace("\\", "/"))
    return any(fnmatch.fnmatch(name, pattern) for pattern in DEFAULT_EXCLUDE_FILES)


def source_from_text(rel_path: str, text: str) -> SourceFile | None:
    """把上传来的文本变成 SourceFile。

    先 encode 回 UTF-8 再走 `_make_source`，这样 BOM 检测仍然有效 ——
    前端 `file.text()` 会把 BOM 解成开头的 U+FEFF 字符，编码回去正好还原成
    EF BB BF，跟读磁盘的判断完全一致。
    """
    rel_path = rel_path.replace("\\", "/")
    if excluded_filename(rel_path):
        return None
    raw = text.encode("utf-8", "surrogatepass")
    if len(raw) > MAX_FILE_BYTES:
        return None
    return _make_source(rel_path, raw)


def read_source(path: str, root: str) -> SourceFile | None:
    try:
        size = os.path.getsize(path)
        if size == 0 or size > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None

    rel = os.path.relpath(path, root).replace("\\", "/")
    if rel.startswith(".."):
        rel = os.path.abspath(path).replace("\\", "/")
    return _make_source(rel, raw, path=path)


def collect_files(cfg: ScanConfig) -> tuple[list[str], list[tuple[str, str]]]:
    targets = cfg.paths or [cfg.root]
    files: list[str] = []
    skipped: list[tuple[str, str]] = []

    for target in targets:
        abs_target = target if os.path.isabs(target) else os.path.join(cfg.root, target)
        if os.path.isfile(abs_target):
            files.append(abs_target)
            continue
        if not os.path.isdir(abs_target):
            skipped.append((target, "路径不存在"))
            continue
        for dirpath, dirnames, filenames in os.walk(abs_target, followlinks=cfg.follow_symlinks):
            dirnames[:] = sorted(d for d in dirnames if d not in DEFAULT_EXCLUDE_DIRS)
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, cfg.root).replace("\\", "/")
                if cfg.is_excluded(rel, name):
                    skipped.append((rel, "命中排除规则"))
                    continue
                ext = file_ext(name)
                if ext not in cfg.exts:
                    continue
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    skipped.append((rel, "文件过大"))
                    continue
                files.append(full)
    return files, skipped


# ---------------------------------------------------------------- 行内抑制
_CODEX_IGNORE_RULES = re.compile(r"codefix:\s*ignore\s*=\s*([A-Za-z0-9_,.\-\s]+)")
_CODEX_IGNORE_LINE = re.compile(r"codefix:\s*ignore\b(?!-file)")
_CODEX_IGNORE_FILE = re.compile(r"codefix:\s*ignore-file\b")
_NOQA_RULES = re.compile(r"noqa\s*:\s*([A-Za-z0-9_,.\-\s]+)")
_NOQA_ANY = re.compile(r"\bnoqa\b")


@dataclass
class Suppressions:
    file_level: bool = False
    all_lines: set[int] = field(default_factory=set)
    rules_by_line: dict[int, set[str]] = field(default_factory=dict)

    def suppressed(self, line: int, rule_id: str) -> bool:
        if self.file_level or line in self.all_lines:
            return True
        return rule_id in self.rules_by_line.get(line, ())


def parse_suppressions(lines: list[str]) -> Suppressions:
    """支持 `# codefix: ignore`、`# codefix: ignore=PY009,JS003`、`# noqa`、`# codefix: ignore-file`。"""
    sup = Suppressions()
    for idx, line in enumerate(lines, 1):
        if _CODEX_IGNORE_FILE.search(line):
            sup.file_level = True
            continue
        matched = False
        for pattern in (_CODEX_IGNORE_RULES, _NOQA_RULES):
            m = pattern.search(line)
            if m:
                sup.rules_by_line.setdefault(idx, set()).update(
                    token.strip() for token in m.group(1).replace(",", " ").split() if token.strip()
                )
                matched = True
        if matched:
            continue
        if _CODEX_IGNORE_LINE.search(line) or _NOQA_ANY.search(line):
            sup.all_lines.add(idx)
    return sup


# ---------------------------------------------------------------- 结构性检查
def _mk(sf: SourceFile, rule_id: str, sev: str, cat: str, title: str, line: int, msg: str,
        fixable: bool = False, snippet: str = "", confidence: str = "confirmed") -> Issue:
    text = snippet or sf.line(line).strip()[:200]
    return Issue(
        rule_id=rule_id, severity=sev, category=cat, title=title,
        path=sf.path, rel_path=sf.rel_path, line=max(1, line), column=1,
        message=msg, snippet=text, fixable=fixable, confidence=confidence,
        fingerprint=make_fingerprint(rule_id, sf.rel_path, text),
    )


# ---------------------------------------------------------------- JSON：真解析
def _strip_jsonc(text: str) -> str:
    """剥掉 `//` 与 `/* */` 注释。

    tsconfig.json、.vscode/settings.json 这类文件允许注释，拿严格 JSON 去判会误报一片。
    剥完注释、去掉尾随逗号还能解析，就说明文件本身没坏，只是用了 JSONC 方言 —— 放过。
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_TRAILING_COMMA_RE = re.compile(r",(\s*[}\]])")


def _json_checks(sf: SourceFile) -> list[Issue]:
    """JSON 只有两件事能用"规范"判定：能不能解析、同一对象里有没有重复键。

    两条都不靠正则猜，直接交给 `json` 模块 —— 这是唯一能保证零误判的做法。
    """
    issues: list[Issue] = []
    text = "\n".join(sf.lines)
    if not text.strip():
        return issues

    dups: list[str] = []

    def hook(pairs):
        seen: set[str] = set()
        for key, _ in pairs:
            if key in seen:
                dups.append(key)
            seen.add(key)
        return dict(pairs)

    try:
        json.loads(text, object_pairs_hook=hook)
    except json.JSONDecodeError as exc:
        relaxed = _TRAILING_COMMA_RE.sub(r"\1", _strip_jsonc(text))
        # 剥完注释只剩空白 —— 是个只有注释的配置文件，不是坏文件
        if not relaxed.strip():
            return issues
        try:
            json.loads(relaxed)
        except Exception:
            issues.append(_mk(
                sf, "JSON-SYN-001", "blocker", "bug", "JSON 语法错误", exc.lineno,
                f"{exc.msg}（第 {exc.lineno} 行第 {exc.colno} 列）。"
                "该文件无法被 JSON.parse / json.load 加载，依赖它的构建、配置读取都会失败。",
            ))
        return issues

    for key in dict.fromkeys(dups):
        pat = re.compile(r'"' + re.escape(key) + r'"\s*:')
        hits = [i for i, line in enumerate(sf.lines, 1) if pat.search(line)]
        line = hits[1] if len(hits) > 1 else (hits[0] if hits else 1)
        issues.append(_mk(
            sf, "JSON-BUG-001", "major", "bug", "同一对象里重复的键", line,
            f'键 "{key}" 在同一个对象里定义了多次。JSON 规范要求键唯一，'
            "不同解析器取值不同（多数取最后一个），排查时会出现「明明配了却不生效」。",
        ))
    return issues


def structural_checks(sf: SourceFile, cfg: ScanConfig) -> list[Issue]:
    issues: list[Issue] = []

    # 文件末尾换行只对手写的源码有意义。数据格式基本由工具生成（package-lock、
    # dist-info 元数据、IDE 状态文件），报"缺末尾换行"纯属噪音，一报就是上千条。
    if not sf.final_newline and sf.ext not in DATA_EXTS:
        issues.append(_mk(sf, "GEN010", "minor", "style", "文件末尾缺少换行", sf.line_count,
                          "POSIX 约定文件以换行结尾，缺少时 diff 会出现「\\ No newline at end of file」。", fixable=True))
    if sf.has_bom:
        issues.append(_mk(sf, "GEN011", "minor", "style", "UTF-8 BOM", 1,
                          "BOM 会让部分解释器/构建工具首行解析出错，保存为无 BOM 的 UTF-8。", fixable=True))
    if sf.crlf:
        issues.append(_mk(sf, "GEN012", "minor", "style", "CRLF 换行", 1,
                          "Windows 换行在跨平台仓库里会造成整文件 diff，统一为 LF。", fixable=True))

    # 数据/文档格式不按代码的行长与文件长来要求：README 里的表格行、
    # 压缩过的 JSON 都天然超长，报出来只是噪音。
    if sf.line_count > cfg.max_file_lines and sf.ext not in DATA_EXTS:
        issues.append(_mk(sf, "ST001", "info", "maintainability", "单文件过长", 1,
                          f"文件有 {sf.line_count} 行（建议 ≤ {cfg.max_file_lines}）。按职责拆模块，降低合并冲突概率。"))

    blank_run = 0
    for idx, line in enumerate(sf.lines, 1):
        if not line.strip():
            blank_run += 1
            if blank_run == 4:
                issues.append(_mk(sf, "GEN013", "minor", "style", "连续空行过多", idx,
                                  "连续 3 行以上空行没有信息量，压缩为 1-2 行。", fixable=True))
            continue
        blank_run = 0

        if len(line) > cfg.max_line_length and sf.ext not in DATA_EXTS and sf.ext != ".svg":
            stripped = line.strip()
            if " " in stripped or "\t" in stripped:
                issues.append(_mk(sf, "ST002", "minor", "style", "单行过长", idx,
                                  f"该行 {len(line)} 字符（上限 {cfg.max_line_length}）。按参数或链式调用折行。",
                                  confidence="likely"))

    if sf.ext == ".json":
        issues.extend(_json_checks(sf))

    return issues


# ---------------------------------------------------------------- 重复代码
_DUP_WINDOW = 6


def _normalize_for_dup(line: str) -> str:
    s = re.sub(r"\s+", " ", line.strip())
    return s


def find_duplicates(files: list[SourceFile], limit: int = 20) -> list[Issue]:
    buckets: dict[str, list[tuple[SourceFile, int]]] = {}
    for sf in files:
        if sf.line_count < _DUP_WINDOW * 2:
            continue
        norm = [_normalize_for_dup(l) for l in sf.lines]
        for i in range(len(norm) - _DUP_WINDOW + 1):
            window = norm[i : i + _DUP_WINDOW]
            if sum(1 for w in window if w and not w.startswith(("//", "#", "*", "/*"))) < _DUP_WINDOW - 1:
                continue
            key = hashlib.sha1("\n".join(window).encode("utf-8", "replace")).hexdigest()
            buckets.setdefault(key, []).append((sf, i + 1))

    issues: list[Issue] = []
    reported: set[tuple[str, int]] = set()
    for key, hits in buckets.items():
        if len(hits) < 2:
            continue
        # 同一文件内连续窗口只报一次
        distinct_files = {sf.rel_path for sf, _ in hits}
        first_sf, first_line = hits[0]
        if len(distinct_files) < 2 and len(hits) < 2:
            continue
        marker = (first_sf.rel_path, first_line // _DUP_WINDOW)
        if marker in reported:
            continue
        reported.add(marker)
        others = ", ".join(
            f"{sf.rel_path}:{line}" for sf, line in hits[1:4]
        )
        issues.append(
            _mk(first_sf, "DUP001", "info", "maintainability", "疑似重复代码块", first_line,
                f"这段 {_DUP_WINDOW} 行代码在 {len(hits)} 处出现（另见 {others}）。抽成公共函数或模块。",
                confidence="low")
        )
        if len(issues) >= limit:
            break
    return issues


# ---------------------------------------------------------------- git diff
def changed_lines(root: str, rev: str) -> dict[str, set[int]] | None:
    """返回 {相对路径: 新增行号集合}；失败返回 None。"""
    try:
        proc = subprocess.run(
            ["git", "-C", root, "diff", "--unified=0", "--no-color", rev],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None

    result: dict[str, set[int]] = {}
    current: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            current = None if path == "/dev/null" else re.sub(r"^b/", "", path)
            if current:
                result.setdefault(current, set())
        elif line.startswith("@@") and current:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2) or 1)
                result[current].update(range(start, start + count))
    return result


def _dedupe(issues: list[Issue]) -> list[Issue]:
    """同一行同一规则只留一条。

    同一行既有「外部输入直通汇聚点」(TAINT001) 又有「用了危险 API」时，
    保留前者：它带数据流证据，比纯模式匹配更有说服力，也避免一条代码报两次。
    """
    seen: set[tuple[str, int]] = set()
    taint_lines = {issue.line for issue in issues if issue.rule_id == "TAINT001"}
    out: list[Issue] = []
    for issue in issues:
        key = (issue.rule_id, issue.line)
        if key in seen:
            continue
        if issue.rule_id != "TAINT001" and issue.line in taint_lines and issue.category == "security":
            continue
        seen.add(key)
        out.append(issue)
    return out


# ---------------------------------------------------------------- 主流程
def analyze_source(sf: SourceFile, cfg: ScanConfig) -> list[Issue]:
    """对单个文件跑完整检测管线。修复后的复验也走这条路径，保证口径一致。"""
    out = structural_checks(sf, cfg)
    out.extend(scan_line_rules(sf))
    if sf.ext == ".py":
        out.extend(scan_python_ast(sf))
    out.extend(scan_taint(sf))
    return _dedupe(out)


def scan(cfg: ScanConfig) -> ScanResult:
    started = time.perf_counter()

    diff_filter: dict[str, set[int]] | None = None
    sources: list[SourceFile] = []

    if cfg.preloaded is not None:
        # 文件已经读好了（拖放上传），没有目录可遍历，也没有相对路径要算
        skipped: list[tuple[str, str]] = []
        sources = list(cfg.preloaded)
    else:
        files_paths, skipped = collect_files(cfg)

        if cfg.diff_rev:
            diff_filter = changed_lines(cfg.root, cfg.diff_rev)
            if diff_filter is None:
                skipped.append((cfg.diff_rev, "git diff 执行失败，已回退为全量扫描"))
            else:
                files_paths = [p for p in files_paths
                               if os.path.relpath(p, cfg.root).replace("\\", "/") in diff_filter]

        for path in files_paths:
            sf = read_source(path, cfg.root)
            if sf is None:
                skipped.append((os.path.relpath(path, cfg.root).replace("\\", "/"), "无法读取/二进制/空文件/压缩代码"))
                continue
            sources.append(sf)

    def analyze(sf: SourceFile) -> list[Issue]:
        return analyze_source(sf, cfg)

    issues: list[Issue] = []
    total = len(sources)
    done = 0
    if cfg.jobs > 1 and total > 1:
        with ThreadPoolExecutor(max_workers=min(cfg.jobs, 16)) as pool:
            for batch in pool.map(analyze, sources):
                issues.extend(batch)
                done += 1
                if cfg.progress_cb:
                    cfg.progress_cb(done, total)
    else:
        for sf in sources:
            issues.extend(analyze(sf))
            done += 1
            if cfg.progress_cb:
                cfg.progress_cb(done, total)

    if cfg.duplication and len(sources) > 1:
        issues.extend(find_duplicates([s for s in sources if not s.is_test and not s.is_generated]))

    # 过滤：行内抑制 / 忽略规则 / 最低级别 / 最低置信度 / 生成文件 / 基线 / diff 范围
    suppressions = {sf.rel_path: parse_suppressions(sf.lines) for sf in sources}
    filtered: list[Issue] = []
    for issue in issues:
        if issue.rule_id in cfg.ignore_rules:
            continue
        sup = suppressions.get(issue.rel_path)
        if sup is not None and sup.suppressed(issue.line, issue.rule_id):
            continue
        if not severity_at_least(issue.severity, cfg.min_severity):
            continue
        if confidence_rank(issue.confidence) > confidence_rank(cfg.min_confidence):
            continue
        if issue.fingerprint and issue.fingerprint in cfg.baseline:
            continue
        if diff_filter is not None:
            allowed = diff_filter.get(issue.rel_path)
            if not allowed or issue.line not in allowed:
                continue
        filtered.append(issue)

    label = ", ".join(cfg.paths) if cfg.paths else (os.path.basename(cfg.root.rstrip(os.sep)) or cfg.root)
    result = ScanResult(root=cfg.root, label=label, files=sources, issues=filtered, skipped=skipped)
    result.duration_ms = round((time.perf_counter() - started) * 1000, 1)
    return result


DEFAULT_EXTS = _supported_exts()
