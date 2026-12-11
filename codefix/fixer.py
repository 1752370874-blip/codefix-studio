"""修复落盘层：编排「生成补丁 → 应用 → 验证 → 备份 → 写入」。

精确修复的逻辑在 `autofix.py`，这里只负责文件层面的收尾：
统一换行/编码、算 diff、备份、验证不过就回滚。
"""
from __future__ import annotations

import contextlib
import difflib
import json
import re
import os
import shutil
from dataclasses import dataclass, field
from datetime import datetime

from . import autofix
from .autofix import Patch, Skip
from .model import ScanResult, SourceFile
from .scanner import ScanConfig

# 兼容旧调用：格式类修复的展示名
FIX_LABELS = {
    "GEN-QLT-001": "清理行尾空白",
    "GEN010": "补齐文件末尾换行",
    "GEN011": "移除 UTF-8 BOM",
    "GEN012": "CRLF 转 LF",
    "GEN013": "压缩连续空行",
}


@dataclass
class FileFix:
    rel_path: str
    abs_path: str
    applied: list[str] = field(default_factory=list)
    format_applied: list[str] = field(default_factory=list)
    patches: list[Patch] = field(default_factory=list)
    diff: str = ""
    error: str = ""
    verify_status: str = ""
    verify_notes: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    reverted: bool = False

    @property
    def changed(self) -> bool:
        if self.reverted:
            return False
        return bool(self.applied or self.patches or self.format_applied)

    @property
    def patch_count(self) -> int:
        return len(self.patches)


@dataclass
class FixReport:
    files: list[FileFix] = field(default_factory=list)
    dry_run: bool = True
    backup_dir: str = ""
    tier: str = "safe"
    reverted: list[str] = field(default_factory=list)
    skipped: list[Skip] = field(default_factory=list)

    @property
    def changed_files(self) -> list[FileFix]:
        return [f for f in self.files if f.changed]

    @property
    def total_fixes(self) -> int:
        return sum(f.patch_count for f in self.files)

    @property
    def total_format(self) -> int:
        return sum(len(f.format_applied) for f in self.files)

    @property
    def total_patches(self) -> int:
        return sum(f.patch_count for f in self.files)


def _collapse_blank_lines(lines: list[str]) -> list[str]:
    out: list[str] = []
    run = 0
    for line in lines:
        if line.strip():
            run = 0
            out.append(line)
            continue
        run += 1
        if run <= 2:
            out.append(line)
    return out


def fix_source(sf: SourceFile) -> tuple[str, list[str]]:
    """纯格式规范化（语义绝对等价）。返回 (修复后文本, 应用的修复项)。"""
    applied: list[str] = []
    lines = list(sf.lines)

    stripped = [line.rstrip() for line in lines]
    if stripped != lines:
        applied.append("GEN-QLT-001")
        lines = stripped

    collapsed = _collapse_blank_lines(lines)
    if collapsed != lines:
        applied.append("GEN013")
        lines = collapsed

    if sf.crlf:
        applied.append("GEN012")
    if sf.has_bom:
        applied.append("GEN011")
    if not sf.final_newline:
        applied.append("GEN010")

    text = "\n".join(lines)
    if not text.endswith("\n"):
        text += "\n"
    return text, applied


def _unified_diff(rel: str, before: str, after: str) -> str:
    diff = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{rel}",
        tofile=f"b/{rel}",
        n=3,
    )
    return "".join(diff)


def _backup_rel(rel: str) -> str:
    """把 rel_path 转成可安全拼进备份目录的相对路径。

    扫描根之外的绝对路径（含 Windows 盘符冒号）不能直接 join，
    否则会拼出非法路径 —— 退化成只保留文件名。
    """
    if os.path.isabs(rel) or re.match(r"^[A-Za-z]:", rel):
        return os.path.basename(rel.replace("\\", "/"))
    return rel.replace("/", os.sep).lstrip("\\/")


def _unique_stamp(root: str, stamp: str) -> str:
    """同一秒内连跑两次时，批次号会撞车，撞了就加序号 —— 否则两次备份混进一个目录，
    undo 只能整批回滚，分不清哪次是哪次。"""
    base = os.path.join(root, ".codefix-backup")
    if not os.path.isdir(os.path.join(base, stamp)):
        return stamp
    for n in range(2, 100):
        candidate = f"{stamp}-{n}"
        if not os.path.isdir(os.path.join(base, candidate)):
            return candidate
    return f"{stamp}-{os.getpid()}"


def apply_fixes(
    result: ScanResult,
    cfg: ScanConfig,
    dry_run: bool = True,
    tier: str = "safe",
    rules: set[str] | None = None,
    verify_changes: bool = True,
) -> FixReport:
    """按补丁修复并验证。

    tier: `safe` 只做语义等价/格式类；`review` 额外包含会改变行为的修复。
    rules: 限定只修某几条规则（此时不做格式规范化）。
    """
    report = FixReport(dry_run=dry_run, tier=tier)
    stamp = _unique_stamp(cfg.root, datetime.now().strftime("%Y%m%d-%H%M%S"))
    backup_root = os.path.join(cfg.root, ".codefix-backup", stamp)
    report.backup_dir = backup_root

    by_rel = {sf.rel_path: sf for sf in result.files}
    lines_by_file = {sf.rel_path: sf.lines for sf in result.files}
    plan_result = autofix.plan(result.issues, lines_by_file, tier=tier, rules=rules)
    patch_plan = plan_result.patches
    report.skipped = plan_result.skipped

    apply_format = rules is None
    format_targets = {i.rel_path for i in result.issues if i.fixable} if apply_format else set()
    targets = set(patch_plan) | format_targets

    written: dict[str, str] = {}
    for rel in sorted(targets):
        sf = by_rel.get(rel)
        if sf is None:
            continue
        patches = patch_plan.get(rel, [])
        item = FileFix(rel_path=rel, abs_path=sf.path, patches=patches)
        try:
            text = autofix.apply_patches(sf.lines, patches) if patches else sf.text
            # apply_patches 按行拼接，天然丢末尾换行；补回来，否则会被误判成 GEN010
            if patches and sf.final_newline and not text.endswith("\n"):
                text += "\n"
            if apply_format:
                normalized, fmt_applied = fix_source(autofix._source_from_text(sf, text, keep_flags=True))
                item.format_applied = fmt_applied
                text = normalized
            if not patches and not item.format_applied:
                continue

            if verify_changes:
                before_issues = [i for i in result.issues if i.rel_path == rel]
                verdict = autofix.verify(sf, text, before_issues, patches, cfg)
                item.verify_status = verdict.status
                item.verify_notes = verdict.notes
                item.resolved = verdict.resolved
                if not verdict.ok:
                    # 验证没过就整文件回滚，一个字都不写
                    item.reverted = True
                    report.reverted.append(rel)
                    report.files.append(item)
                    continue

            original = "\n".join(sf.lines) + ("\n" if sf.final_newline else "")
            item.diff = _unified_diff(rel, original, text)
            item.applied = sorted({p.rule_id for p in patches})
            if not dry_run:
                backup_path = os.path.join(backup_root, _backup_rel(rel))
                os.makedirs(os.path.dirname(backup_path), exist_ok=True)
                shutil.copy2(sf.path, backup_path)
                written[rel] = sf.path
                with open(sf.path, "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
        except OSError as exc:
            item.error = str(exc)
        report.files.append(item)

    if not dry_run and written:
        _write_manifest(backup_root, written)
    if not dry_run and not report.changed_files and os.path.isdir(backup_root):
        shutil.rmtree(backup_root, ignore_errors=True)
    return report


MANIFEST = ".manifest.json"


def _write_manifest(backup_root: str, written: dict[str, str]) -> None:
    """记录"备份文件 → 原始绝对路径"，undo 才能还原到正确位置。

    清单写不进去不该让整次修复失败 —— 只是 undo 会退化，所以这里吞掉 OSError。
    """
    with contextlib.suppress(OSError):
        os.makedirs(backup_root, exist_ok=True)
        with open(os.path.join(backup_root, MANIFEST), "w", encoding="utf-8") as fh:
            json.dump({"files": written}, fh, ensure_ascii=False, indent=1)


def list_backups(root: str) -> list[str]:
    base = os.path.join(root, ".codefix-backup")
    if not os.path.isdir(base):
        return []
    return sorted(
        name for name in os.listdir(base)
        if os.path.isdir(os.path.join(base, name))
    )


def _read_manifest(backup_root: str) -> dict[str, str]:
    """读清单：备份文件 → 原始绝对路径。读不出来返回空（退化成按目录还原）。"""
    path = os.path.join(backup_root, MANIFEST)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            mapping = json.load(fh).get("files", {})
    except (OSError, json.JSONDecodeError):
        return {}
    return mapping if isinstance(mapping, dict) else {}


def backup_info(root: str) -> list[dict]:
    """列出所有备份批次，新的在前。给 `undo --list` 和 UI 用。"""
    out: list[dict] = []
    for stamp in reversed(list_backups(root)):
        backup_root = os.path.join(root, ".codefix-backup", stamp)
        mapping = _read_manifest(backup_root)
        if mapping:
            files = sorted(mapping)
        else:
            files = sorted(
                os.path.relpath(os.path.join(dirpath, name), backup_root).replace(os.sep, "/")
                for dirpath, _, names in os.walk(backup_root)
                for name in names
                if name != MANIFEST
            )
        out.append({"stamp": stamp, "files": files, "count": len(files)})
    return out


def undo_stamp(root: str, stamp: str) -> list[str]:
    """回滚指定批次，返回还原的文件列表。批次目录还原完就删掉。"""
    backup_root = os.path.join(root, ".codefix-backup", stamp)
    if not os.path.isdir(backup_root):
        raise ValueError(f"备份批次不存在：{stamp}")
    restored: list[str] = []

    mapping = _read_manifest(backup_root)
    if mapping:
        for rel, target in mapping.items():
            src_path = os.path.join(backup_root, _backup_rel(rel))
            if os.path.isfile(src_path) and os.path.isdir(os.path.dirname(target)):
                shutil.copy2(src_path, target)
                restored.append(rel)
    else:
        # 没有清单时按目录结构还原（老版本备份）
        for dirpath, _, names in os.walk(backup_root):
            for name in names:
                if name == MANIFEST:
                    continue
                src_path = os.path.join(dirpath, name)
                rel = os.path.relpath(src_path, backup_root).replace(os.sep, "/")
                target = os.path.join(root, rel.replace("/", os.sep))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy2(src_path, target)
                restored.append(rel)

    if restored:
        shutil.rmtree(backup_root, ignore_errors=True)
    return restored


def undo_last(root: str) -> tuple[str, list[str]]:
    """把最近一次修复回滚掉。返回 (备份批次, 还原的文件列表)。"""
    stamps = list_backups(root)
    if not stamps:
        return "", []
    stamp = stamps[-1]
    return stamp, undo_stamp(root, stamp)


def rescan_after_fix(cfg: ScanConfig) -> ScanResult:
    from .scanner import scan

    return scan(cfg)
