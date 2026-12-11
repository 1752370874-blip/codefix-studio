"""核心数据模型：问题、规则、文件、扫描结果。"""
from __future__ import annotations

import hashlib
import math
import os
import re
from dataclasses import dataclass, field
from typing import Any

SEVERITIES: tuple[str, ...] = ("blocker", "critical", "major", "minor", "info")

SEV_WEIGHT: dict[str, float] = {
    "blocker": 40.0,
    "critical": 20.0,
    "major": 8.0,
    "minor": 2.0,
    "info": 0.5,
}

SEV_LABEL: dict[str, str] = {
    "blocker": "阻断",
    "critical": "严重",
    "major": "重要",
    "minor": "次要",
    "info": "提示",
}

SEV_COLOR: dict[str, str] = {
    "blocker": "\033[97;41m",
    "critical": "\033[91m",
    "major": "\033[93m",
    "minor": "\033[96m",
    "info": "\033[90m",
}

CATEGORY_LABEL: dict[str, str] = {
    "security": "安全",
    "bug": "缺陷",
    "style": "规范",
    "perf": "性能",
    "maintainability": "可维护性",
    "config": "工程",
}


CONFIDENCE_ORDER: tuple[str, ...] = ("confirmed", "likely", "heuristic")

CONFIDENCE_LABEL: dict[str, str] = {
    "confirmed": "确定",
    "likely": "很可能",
    "heuristic": "启发式",
}


def confidence_rank(value: str) -> int:
    try:
        return CONFIDENCE_ORDER.index(value)
    except ValueError:
        return len(CONFIDENCE_ORDER)


def sev_rank(sev: str) -> int:
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return len(SEVERITIES)


@dataclass(slots=True)
class Rule:
    """一条可声明的行级规则。"""

    id: str
    severity: str
    category: str
    title: str
    pattern: re.Pattern[str]
    message: str
    exts: tuple[str, ...] | None = None
    fixable: bool = False
    skip_comment_lines: bool = False
    skip_string_literals: bool = False
    confidence: str = "high"
    docs: str = ""

    def applies_to(self, ext: str) -> bool:
        return self.exts is None or ext in self.exts


@dataclass(slots=True)
class Issue:
    rule_id: str
    severity: str
    category: str
    title: str
    path: str
    rel_path: str
    line: int
    column: int
    message: str
    snippet: str = ""
    fixable: bool = False
    confidence: str = "confirmed"
    cwe: str = ""
    fix: str = ""
    refs: tuple[str, ...] = ()
    # 用于基线比对：规则 + 文件 + 归一化代码片段
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "severity": self.severity,
            "severityLabel": SEV_LABEL.get(self.severity, self.severity),
            "category": self.category,
            "categoryLabel": CATEGORY_LABEL.get(self.category, self.category),
            "title": self.title,
            "file": self.rel_path,
            "line": self.line,
            "column": self.column,
            "message": self.message,
            "snippet": self.snippet,
            "fixable": self.fixable,
            "confidence": self.confidence,
            "confidenceLabel": CONFIDENCE_LABEL.get(self.confidence, self.confidence),
            "cwe": self.cwe,
            "fix": self.fix,
            "refs": list(self.refs),
            "fingerprint": self.fingerprint,
        }


def make_fingerprint(rule_id: str, rel_path: str, snippet: str) -> str:
    norm = re.sub(r"\s+", " ", (snippet or "").strip())
    raw = f"{rule_id}|{rel_path}|{norm}".encode("utf-8", "replace")
    return hashlib.sha256(raw).hexdigest()[:16]


@dataclass(slots=True)
class SourceFile:
    path: str
    rel_path: str
    ext: str
    lines: list[str]
    raw: bytes
    encoding: str = "utf-8"
    has_bom: bool = False
    crlf: bool = False
    final_newline: bool = True
    is_test: bool = False
    is_generated: bool = False

    @property
    def line_count(self) -> int:
        return len(self.lines)

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    def line(self, number: int) -> str:
        if 1 <= number <= len(self.lines):
            return self.lines[number - 1]
        return ""


@dataclass
class ScanResult:
    root: str
    label: str = ""
    files: list[SourceFile] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    duration_ms: float = 0.0

    @property
    def total_lines(self) -> int:
        return sum(f.line_count for f in self.files)

    def count_by(self, key: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for i in self.issues:
            k = getattr(i, key)
            out[k] = out.get(k, 0) + 1
        return out

    def sorted_issues(self) -> list[Issue]:
        return sorted(
            self.issues,
            key=lambda i: (sev_rank(i.severity), i.rel_path, i.line, i.rule_id),
        )

    def score(self) -> tuple[int, str]:
        """按问题密度折算 0-100 分。

        同类问题数量做对数衰减（同一规则刷 100 条不应比 10 条严重 10 倍），
        代码量做 +1 kloc 平滑，避免小项目被单个问题打到 0 分。
        """
        kloc = self.total_lines / 1000.0
        counts: dict[str, int] = {}
        for issue in self.issues:
            counts[issue.severity] = counts.get(issue.severity, 0) + 1
        penalty = 0.0
        for sev, weight in SEV_WEIGHT.items():
            n = counts.get(sev, 0)
            if n:
                penalty += weight * (1 + math.log2(n))
        density = penalty / (kloc + 1.0)
        score = round(100.0 / (1.0 + density / 40.0))
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 60:
            grade = "D"
        else:
            grade = "F"
        return score, grade


def severity_at_least(sev: str, threshold: str) -> bool:
    return sev_rank(sev) <= sev_rank(threshold)


def parse_severity(value: str) -> str:
    v = (value or "").strip().lower()
    aliases = {
        "block": "blocker",
        "fatal": "blocker",
        "error": "critical",
        "warn": "major",
        "warning": "major",
        "note": "info",
    }
    v = aliases.get(v, v)
    if v not in SEVERITIES:
        raise ValueError(f"未知严重级别: {value}（可选 {', '.join(SEVERITIES)}）")
    return v


_DOCKERFILE_HINTS = ("dockerfile", "containerfile")


def file_ext(path: str) -> str:
    """取文件类型标识：Dockerfile 没有扩展名，单独给一个 key。"""
    name = os.path.basename(path)
    lower = name.lower()
    if lower in _DOCKERFILE_HINTS or lower.startswith("dockerfile."):
        return "Dockerfile"
    return os.path.splitext(name)[1].lower()


def detect_language(ext: str) -> str:
    return {
        ".py": "Python",
        ".js": "JavaScript",
        ".jsx": "JavaScript",
        ".mjs": "JavaScript",
        ".cjs": "JavaScript",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".go": "Go",
        ".java": "Java",
        ".kt": "Kotlin",
        ".rb": "Ruby",
        ".php": "PHP",
        ".rs": "Rust",
        ".c": "C",
        ".h": "C",
        ".cpp": "C++",
        ".cc": "C++",
        ".cs": "C#",
        ".sql": "SQL",
        ".sh": "Shell",
        ".yml": "YAML",
        ".yaml": "YAML",
        ".json": "JSON",
        ".toml": "TOML",
        ".vue": "Vue",
        ".html": "HTML",
        ".css": "CSS",
        ".scss": "SCSS",
    }.get(ext, "Dockerfile" if ext == "Dockerfile" else (ext.lstrip(".").upper() or "Unknown"))
