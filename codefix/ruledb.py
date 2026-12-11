"""规则库：从 ruledb/*.json 加载、校验、编译。

设计目标：
1. 规则是**数据**不是代码 —— 用户/团队可以直接往 JSON 里加规则，不用改引擎。
2. 每条规则带置信度与 CWE 编号，UI 上分层展示，避免"什么都报"。
3. 加载即校验：正则编译失败、ID 重复、字段缺失会在启动时直接报错，不会静默失效。
"""
from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

def _res_dir() -> str:
    """资源根目录。

    PyInstaller 打包后所有 data 文件被解到 `sys._MEIPASS`，此时 `__file__` 指向
    临时解包目录里的模块，不能用它推项目根；源码运行时才用 `__file__` 往上两级。
    """
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return str(base)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


RULE_DB_DIR = os.path.join(_res_dir(), "ruledb")

# 语言标识 -> 文件扩展名
LANG_EXTS: dict[str, tuple[str, ...]] = {
    "py": (".py", ".pyi"),
    "js": (".js", ".jsx", ".mjs", ".cjs"),
    "ts": (".ts", ".tsx"),
    "vue": (".vue", ".svelte"),
    "java": (".java",),
    "kt": (".kt", ".kts"),
    "go": (".go",),
    "php": (".php",),
    "rb": (".rb",),
    "cs": (".cs",),
    "swift": (".swift",),
    "dart": (".dart",),
    "scala": (".scala", ".sc"),
    "lua": (".lua",),
    "pl": (".pl", ".pm"),
    "sol": (".sol",),
    "r": (".r",),
    "vb": (".vb",),
    "ex": (".ex", ".exs"),
    "groovy": (".groovy", ".gvy", ".gradle"),
    "jl": (".jl",),
    "hs": (".hs", ".lhs"),
    "clj": (".clj", ".cljs", ".cljc"),
    "erl": (".erl", ".hrl"),
    "fs": (".fs", ".fsx", ".fsi"),
    "zig": (".zig",),
    "pas": (".pas", ".dpr", ".lpr"),
    "ml": (".ml", ".mli"),
    "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh"),
    "rs": (".rs",),
    "sh": (".sh", ".bash", ".zsh", ".ksh"),
    "ps1": (".ps1", ".psm1"),
    "sql": (".sql",),
    "yml": (".yml", ".yaml"),
    "docker": ("Dockerfile", ".dockerfile"),
    "html": (".html", ".htm", ".vue"),
    "css": (".css", ".scss", ".less"),
    # .gradle 是 Groovy DSL 构建脚本，不是 XML —— 归到 groovy 才对。
    "xml": (".xml", ".pom"),
    "tf": (".tf",),
    "nginx": (".conf",),
    "json": (".json",),
    "md": (".md", ".markdown", ".mdx"),
    "generic": ("*",),
}

FLAG_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}

# 数据 / 文档 / 样式格式。这些文件里没有"代码语义"，给代码写的通用规则
# （`http://` 一律建议改 https、硬编码密钥）套上去几乎全是误报：
# `"url": "http://10.0.0.5/api"` 是正常配置，`AKIAIOSFODNN7EXAMPLE` 是官方文档示例 key。
# 所以这些扩展名默认**不加载**通配规则，只跑自己声明的规则；
# 确实也适用于它们的通配规则，在规则里写 dataOk=True 显式放行。
DATA_EXTS = frozenset({
    ".json", ".css", ".scss", ".less",
    ".xml", ".md", ".markdown", ".mdx",
})

SEVERITY_ORDER = ("blocker", "critical", "major", "minor", "info")
CONFIDENCE_ORDER = ("confirmed", "likely", "heuristic")


@dataclass(frozen=True)
class DbRule:
    id: str
    title: str
    severity: str
    category: str
    confidence: str
    cwe: str
    langs: tuple[str, ...]
    exts: tuple[str, ...]
    pattern: re.Pattern[str]
    negative: re.Pattern[str] | None
    message: str
    fix: str
    scope: str = "line"
    skip_comment: bool = False
    skip_string: bool = False
    tests: bool = True
    paths: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    group: str = ""
    fixable: bool = False
    source: str = ""
    data_ok: bool = False

    @property
    def is_security(self) -> bool:
        return self.category == "security"


@dataclass
class RuleDb:
    rules: list[DbRule] = field(default_factory=list)
    by_ext: dict[str, list[DbRule]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    version: str = ""

    def __len__(self) -> int:
        return len(self.rules)

    def for_ext(self, ext: str, filename: str = "") -> list[DbRule]:
        """取某扩展名可用的规则：专属规则 + 通配规则（`*`）。

        Dockerfile 没有扩展名，`file_ext()` 会返回字面量 `"Dockerfile"`，
        它和普通扩展名一样作为 `by_ext` 的 key 使用，无需特判。

        数据/文档格式（`DATA_EXTS`）只拿标了 `dataOk` 的通配规则 —— 见 `DATA_EXTS` 的注释。
        """
        base = self.by_ext.get(ext, [])
        extra = self.by_ext.get("*", [])
        if ext in DATA_EXTS:
            extra = [r for r in extra if r.data_ok]
        if not base:
            return extra
        return base + extra

    def stats(self, extra: Iterable[Any] = ()) -> dict[str, Any]:
        """规则库统计。

        `extra` 传内置检查（`EXTRA_RULES`）时，分布与 CWE 计数都会把它们算进去 ——
        否则界面上「共 324 条」和「确定 213 + 很可能 58 + 启发式 31 = 302」对不上。
        `total` 仍然只算库规则（调用方要用它减出内置检查的条数），另给 `totalAll`。
        """
        extra = list(extra)

        def field(rule: Any, name: str) -> Any:
            if isinstance(rule, dict):
                return rule.get(name)
            return getattr(rule, name, None)

        by_lang: dict[str, int] = {}
        by_cat: dict[str, int] = {}
        by_sev: dict[str, int] = {}
        by_conf: dict[str, int] = {}
        cwes: set[str] = set()
        for rule in list(self.rules) + extra:
            for lang in field(rule, "langs") or ():
                by_lang[lang] = by_lang.get(lang, 0) + 1
            cat = field(rule, "category")
            if cat:
                by_cat[cat] = by_cat.get(cat, 0) + 1
            sev = field(rule, "severity")
            if sev:
                by_sev[sev] = by_sev.get(sev, 0) + 1
            conf = field(rule, "confidence")
            if conf:
                by_conf[conf] = by_conf.get(conf, 0) + 1
            cwe = field(rule, "cwe")
            if cwe:
                cwes.add(cwe)
        return {
            "total": len(self.rules),
            "totalAll": len(self.rules) + len(extra),
            "byLang": by_lang,
            "byCategory": by_cat,
            "bySeverity": by_sev,
            "byConfidence": by_conf,
            "cweCount": len(cwes),
            "files": len({r.source for r in self.rules}),
        }


def _compile(pattern: str, flags: str) -> re.Pattern[str]:
    f = 0
    for ch in flags or "":
        f |= FLAG_MAP.get(ch, 0)
    return re.compile(pattern, f)


def _exts_for(langs: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    for lang in langs:
        out.extend(LANG_EXTS.get(lang, ()))
    return tuple(dict.fromkeys(out))


def _rule_from_dict(raw: dict[str, Any], source: str) -> DbRule:
    rule_id = str(raw["id"])
    langs = tuple(raw.get("langs") or ("generic",))
    exts = _exts_for(langs)
    return DbRule(
        id=rule_id,
        title=str(raw.get("title", rule_id)),
        severity=str(raw.get("sev", "major")),
        category=str(raw.get("cat", "bug")),
        confidence=str(raw.get("conf", "likely")),
        cwe=str(raw.get("cwe", "")),
        langs=langs,
        exts=exts,
        pattern=_compile(raw["pat"], raw.get("flags", "")),
        negative=_compile(raw["neg"], raw.get("negFlags", "")) if raw.get("neg") else None,
        message=str(raw.get("msg", "")),
        fix=str(raw.get("fix", "")),
        scope=str(raw.get("scope", "line")),
        skip_comment=bool(raw.get("skipComment", True)),
        skip_string=bool(raw.get("skipString", False)),
        tests=bool(raw.get("tests", True)),
        paths=tuple(raw.get("paths", ())),
        references=tuple(raw.get("refs", ())),
        group=str(raw.get("group", "")),
        fixable=bool(raw.get("fixable", False)),
        source=source,
        data_ok=bool(raw.get("dataOk", False)),
    )


def load_db(db_dir: str | None = None, *, strict: bool = True) -> RuleDb:
    directory = db_dir or RULE_DB_DIR
    db = RuleDb()
    seen: dict[str, str] = {}

    if not os.path.isdir(directory):
        db.errors.append(f"规则库目录不存在：{directory}")
        return db

    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            db.errors.append(f"{name}: 解析失败 {exc}")
            continue

        db.version = db.version or str(payload.get("version", ""))
        for raw in payload.get("rules", []):
            try:
                rule = _rule_from_dict(raw, name)
            except (KeyError, re.error, TypeError, ValueError) as exc:
                db.errors.append(f"{name}: 规则 {raw.get('id', '?')} 无效 —— {exc}")
                continue
            if rule.id in seen:
                db.errors.append(f"{name}: 规则 ID 重复 {rule.id}（已在 {seen[rule.id]}）")
                continue
            seen[rule.id] = name
            db.rules.append(rule)

    for rule in db.rules:
        if not rule.exts:
            db.by_ext.setdefault("*", []).append(rule)
            continue
        for ext in rule.exts:
            db.by_ext.setdefault(ext, []).append(rule)

    if strict and db.errors:
        raise ValueError("规则库校验失败：\n" + "\n".join(db.errors[:20]))
    return db


@lru_cache(maxsize=1)
def get_db() -> RuleDb:
    return load_db()


def reload_db() -> RuleDb:
    get_db.cache_clear()
    return get_db()
