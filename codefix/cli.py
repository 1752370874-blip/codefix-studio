"""命令行入口：scan / fix / prompt / rules / init。"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any

from . import __version__
from . import autofix
from .fixer import FIX_LABELS, apply_fixes
from .model import SEVERITIES, ScanResult, parse_severity, severity_at_least
from .report import render_html, render_json, render_markdown, render_prompt, render_text
from .rules import EXTRA_RULES, rules_table
from .scanner import CONFIG_NAME, DEFAULT_EXTS, ScanConfig, load_config, scan

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _load_config(root: str, explicit: str | None) -> dict[str, Any]:
    # 统一走 scanner.load_config，和桌面端同一个实现 —— 两边各写一份迟早会分叉
    return load_config(root, explicit)


def _build_config(args: argparse.Namespace) -> ScanConfig:
    paths = list(getattr(args, "paths", []) or [])
    root_arg = getattr(args, "root", None)
    if root_arg:
        root = os.path.abspath(root_arg)
    elif len(paths) == 1 and os.path.isdir(paths[0]):
        # 只给了一个目录：把它当作扫描根，这样报告里的路径才是相对的，
        # 备份目录也不会拼到仓库外面去
        root = os.path.abspath(paths[0])
        paths = []
    else:
        root = os.path.abspath(os.getcwd())
    conf = _load_config(root, getattr(args, "config", None))

    exts = getattr(args, "ext", None) or conf.get("exts") or list(DEFAULT_EXTS)
    exts = tuple(e if e.startswith(".") else "." + e for e in exts)

    excludes = list(conf.get("exclude", [])) + list(getattr(args, "exclude", None) or [])
    ignore_rules = set(conf.get("ignoreRules", [])) | set(getattr(args, "ignore", None) or [])

    baseline: set[str] = set()
    baseline_path = getattr(args, "baseline", None) or conf.get("baseline")
    if baseline_path and os.path.isfile(baseline_path):
        try:
            with open(baseline_path, "r", encoding="utf-8") as fh:
                baseline = set(json.load(fh).get("fingerprints", []))
        except (OSError, json.JSONDecodeError):
            say(f"[warn] 基线文件无法解析：{baseline_path}", err=True)

    min_severity = getattr(args, "min_severity", None) or conf.get("minSeverity") or "info"
    diff_rev = None
    if getattr(args, "staged", False):
        diff_rev = "--cached"
    elif getattr(args, "diff", None):
        diff_rev = args.diff

    return ScanConfig(
        root=root,
        paths=paths,
        excludes=excludes,
        exts=exts,
        max_line_length=int(getattr(args, "max_line", None) or conf.get("maxLineLength") or 120),
        max_file_lines=int(conf.get("maxFileLines") or 800),
        min_severity=parse_severity(min_severity),
        min_confidence=getattr(args, "min_confidence", None) or conf.get("minConfidence") or "heuristic",
        jobs=int(getattr(args, "jobs", None) or conf.get("jobs") or 8),
        diff_rev=diff_rev,
        baseline=baseline,
        ignore_rules=ignore_rules,
        duplication=not getattr(args, "no_dup", False) and conf.get("duplication", True),
        fail_on=parse_severity(getattr(args, "fail_on", None) or conf.get("failOn") or "critical"),
    )


def say(message: str = "", err: bool = False) -> None:
    """统一的标准输出入口（CLI 直接写流，不走 logging）。"""
    stream = sys.stderr if err else sys.stdout
    stream.write(message + "\n")


def _emit(text: str, out_path: str | None) -> None:
    if out_path:
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text if text.endswith("\n") else text + "\n")
        say(f"已写入 {out_path}")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _pick_format(args: argparse.Namespace) -> str:
    fmt = getattr(args, "format", None)
    if fmt:
        return fmt
    out = getattr(args, "output", None)
    if out:
        ext = os.path.splitext(out)[1].lower()
        return {".md": "md", ".json": "json", ".html": "html", ".htm": "html"}.get(ext, "text")
    return "text"


# ---------------------------------------------------------------- 子命令
def _check_targets(result: ScanResult) -> int | None:
    """扫描目标全都不存在时报错，避免「0 文件 = 100 分」的假绿灯。"""
    missing = [path for path, reason in result.skipped if reason == "路径不存在"]
    if missing:
        say(f"[error] 路径不存在：{', '.join(missing)}", err=True)
        return EXIT_USAGE
    if not result.files:
        say("[warn] 没有找到可扫描的源码文件，检查路径、--ext 或 --exclude 是否正确", err=True)
    return None


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = _build_config(args)
    result = scan(cfg)
    target_error = _check_targets(result)
    if target_error is not None:
        return target_error
    fmt = _pick_format(args)
    out = getattr(args, "output", None)

    if fmt == "json":
        payload = render_json(result)
    elif fmt == "md":
        payload = render_markdown(result, title=f"代码审查报告 · {os.path.basename(cfg.root) or cfg.root}")
    elif fmt == "html":
        payload = render_html(result, title=f"代码审查报告 · {os.path.basename(cfg.root) or cfg.root}")
    else:
        use_color = sys.stdout.isatty() and not getattr(args, "no_color", False)
        payload = render_text(result, use_color=use_color)

    _emit(payload, out)

    if getattr(args, "update_baseline", False):
        baseline_path = args.baseline or os.path.join(cfg.root, ".codefix-baseline.json")
        data = {
            "generatedAt": None,
            "fingerprints": sorted(i.fingerprint for i in result.issues if i.fingerprint),
        }
        with open(baseline_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        say(f"基线已更新：{baseline_path}（{len(data['fingerprints'])} 条）")

    fail_on = parse_severity(cfg.fail_on)
    blocking = [i for i in result.issues if severity_at_least(i.severity, fail_on)]
    if blocking and not getattr(args, "no_fail", False):
        say(
            f"[fail] {len(blocking)} 个问题达到 --fail-on={fail_on} 阈值",
            err=True,
        )
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_fix(args: argparse.Namespace) -> int:
    from .autofix import FIX_TITLES

    if getattr(args, "restage", False) and not args.write:
        say("[error] --restage 要和 --write 一起用（没有落盘就没有可暂存的东西）", err=True)
        return EXIT_USAGE

    cfg = _build_config(args)
    before = scan(cfg)
    rules = set(args.rule) if args.rule else None
    report = apply_fixes(
        before,
        cfg,
        dry_run=not args.write,
        tier=args.tier,
        rules=rules,
        verify_changes=not args.no_verify,
    )

    if not report.changed_files and not report.reverted:
        if getattr(args, "check", False):
            say("没有可自动修复的问题。")
        else:
            say("没有可自动修复的问题（其余需要人工判断，可用 `codefix prompt` 生成任务书）。")
        _print_skipped(report)
        return EXIT_OK

    tier_note = "语义等价 / 格式类" if args.tier == "safe" else "含改变行为，需逐条确认"
    headline = "修复结果" if args.write else "修复方案"
    if report.changed_files:
        say(f"\n{headline}（{tier_note}）：{len(report.changed_files)} 个文件 / "
            f"{report.total_patches} 处规则修复 + {report.total_format} 处格式规范化")

    if getattr(args, "brief", False):
        # 钩子/CI 场景只要"哪些文件、各几处"，逐条补丁和 diff 会把日志淹掉
        for item in report.changed_files:
            parts = []
            if item.patch_count:
                parts.append(f"{item.patch_count} 处规则修复")
            if item.format_applied:
                parts.append(f"{len(item.format_applied)} 处格式")
            mark = {"ok": "✓", "warn": "✓", "fail": "✗"}.get(item.verify_status, "")
            say(f"  {mark} {item.rel_path}（{' + '.join(parts) or '无改动'}）")
    else:
        for item in report.changed_files:
            say(f"\n  {item.rel_path}")
            lines = _lines_of(before, item.rel_path)
            by_line: dict[int, list] = {}
            for patch in item.patches:
                by_line.setdefault(patch.line, []).append(patch)
            for line_no in sorted(by_line):
                group = by_line[line_no]
                before_line = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
                if any(p.drop_line for p in group):
                    after_line = ""
                else:
                    after_line = autofix.apply_to_line(before_line, group)
                say(f"    第 {line_no} 行")
                say(f"      - {before_line.strip()[:120]}")
                if any(p.drop_line for p in group):
                    say("      + （整行删除）")
                else:
                    for chunk in after_line.split("\n"):
                        say(f"      + {chunk.strip()[:120]}")
                for patch in group:
                    tag = "安全" if patch.is_safe else "待确认"
                    say(f"      · [{tag}] {patch.rule_id}  {FIX_TITLES.get(patch.rule_id, '')}")
                    if patch.note:
                        say(f"        理由：{patch.note}")
            if item.format_applied:
                labels = "、".join(FIX_LABELS.get(k, k) for k in item.format_applied)
                say(f"    [安全] 格式规范化：{labels}")
            if item.verify_status:
                mark = {"ok": "通过", "warn": "通过（有提示）", "fail": "未通过"}[item.verify_status]
                detail = f"（{'；'.join(item.verify_notes)}）" if item.verify_notes else ""
                say(f"    验证：{mark}{detail}")
            if item.diff:
                say(item.diff)
            if item.error:
                say(f"    [error] {item.error}")

    if report.reverted:
        say("\n以下文件验证未通过，已整文件回滚（未写入任何改动）：")
        for rel in report.reverted:
            say(f"  · {rel}")

    if report.skipped:
        _print_skipped(report)

    if not args.write:
        if getattr(args, "check", False):
            if report.total_patches:
                say(f"\n[check] 存在 {report.total_patches} 处可自动修复的问题，退出码 1。")
                return EXIT_FINDINGS
            say("\n[check] 没有可自动修复的问题，退出码 0。")
            return EXIT_OK
        say("\n以上为预览（dry-run）。确认无误后加 --write 落盘，原文件会备份到 .codefix-backup/。")
        return EXIT_OK

    after = scan(cfg)
    if getattr(args, "brief", False):
        # 钩子里跑的时候只要一行结论；备份目录、撤销姿势留给人工排查时再问
        if report.changed_files:
            say(f"[autofix] 已修好 {len(report.changed_files)} 个文件，"
                f"问题数 {len(before.issues)} → {len(after.issues)}"
                f"（备份 {os.path.basename(report.backup_dir)}，要回退用 codefix undo）")
        else:
            # 有补丁但验证没过 → 全被回滚了。别谎报"修好了 0 个文件"
            say(f"[autofix] {len(report.reverted)} 个文件修复后验证未通过，已保持原样"
                "（不加 --no-verify 也能提交，但建议先看 codefix fix --staged 的逐条方案）")
    else:
        say(f"\n已修复。问题数 {len(before.issues)} → {len(after.issues)}，"
            f"健康分 {before.score()[0]} → {after.score()[0]}")
        say(f"备份目录：{report.backup_dir}")

    if getattr(args, "restage", False):
        targets = [item.abs_path for item in report.changed_files]
        if not targets:
            pass  # 没有落盘改动，别打"已重新暂存 0 个文件"
        else:
            ok, err = _git_add(cfg.root, targets)
            if ok:
                say(f"已重新暂存 {len(targets)} 个文件（只 git add 改过的这几个）")
            else:
                say(f"[warn] 重新暂存失败：{err}（改动已写入工作区，手动 git add 即可）", err=True)

    if not getattr(args, "brief", False):
        say("改错了可以回退：codefix undo（--list 看所有批次，--stamp <ID> 指定批次）")
    return EXIT_OK


def _git_add(root: str, paths: list[str]) -> tuple[bool, str]:
    """把 codefix 改过的文件重新暂存。

    只 add 传进来的这几个路径 —— 绝不用 `git add -u`，那会把用户其他没暂存的
    改动一起塞进这次提交里。
    """
    if not paths:
        return True, ""
    rels = [os.path.relpath(path, root) for path in paths]
    try:
        proc = subprocess.run(
            ["git", "add", "--", *rels],
            cwd=root, capture_output=True, text=True, timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip() or "git add 返回非零"
    return True, ""


def cmd_install_hook(args: argparse.Namespace) -> int:
    from .hooks import HookError, install, status, uninstall

    root = os.path.abspath(args.root or os.getcwd())

    if getattr(args, "status", False):
        info = status(root)
        if not info["git"]:
            say(f"{root} 不是 git 仓库（或没装 git）。")
            return EXIT_USAGE
        if not info["installed"]:
            say(f"未安装 pre-commit 钩子。安装：codefix install-hook --root \"{root}\"")
            return EXIT_OK
        if not info["managed"]:
            # 有钩子但不是我们的 —— 别让用户以为 codefix 已经在拦了
            say(f"{info['path']} 有 pre-commit 钩子，但不是 codefix 装的。")
            say("装 codefix 的话会先把它备份成 pre-commit.codefix-legacy，再串起来跑。")
            return EXIT_OK
        mode = f"，模式 {info['mode']}" if info["mode"] else ""
        gate = f"，闸门 {info['gate']}" if info.get("gate") else ""
        say(f"已安装：{info['path']}（codefix 装的{mode}{gate}）")
        if info["legacy"]:
            say("另有 pre-commit.codefix-legacy，钩子会先跑它。")
        if info["managed"] and not info.get("excluded"):
            say("[warn] .codefix-backup/ 没在 .git/info/exclude 里，autofix 的备份可能被提交。"
                "重跑一次 install-hook 会自动补上。", err=True)
        return EXIT_OK

    if getattr(args, "uninstall", False):
        try:
            info = uninstall(root)
        except HookError as exc:
            say(f"[error] {exc}", err=True)
            return EXIT_USAGE
        if not info["removed"] and not info["restored"]:
            say("没有装 codefix 的 pre-commit 钩子，什么都没做。")
            return EXIT_OK
        if info["removed"]:
            say(f"已移除 {info['path']}")
        if info["restored"]:
            say("已把原来的 pre-commit 钩子还原回去。")
        if info.get("exclude_cleaned"):
            say("已从 .git/info/exclude 里摘掉 .codefix-backup/。")
        return EXIT_OK

    mode = "autofix" if getattr(args, "autofix", False) else "check"
    try:
        info = install(
            root,
            mode=mode,
            gate=getattr(args, "gate", None) or "",
            force=getattr(args, "force", False),
        )
    except HookError as exc:
        say(f"[error] {exc}", err=True)
        return EXIT_USAGE

    say(f"已安装 pre-commit 钩子：{info['path']}")
    say(f"  模式：{'自动修复并重新暂存（autofix）' if mode == 'autofix' else '只检查并拦下（check）'}")
    if info["gate"]:
        say(f"  额外闸门：暂存区里出现 {info['gate']} 及以上（置信度「确定」）就拦")
    say(f"  解释器：{info['python']}")
    say(f"  入口：{info['entry']}")
    if info["exclude"]:
        say("  已把 .codefix-backup/ 写进 .git/info/exclude（只影响本机，不动 .gitignore）")
    if info["chained"]:
        say(f"  原有钩子已备份为 {info['backup']}，新钩子会先跑它再跑 codefix。")
    say("")
    say("试一下：改一个文件 → git add → git commit")
    say("不想被拦：git commit --no-verify")
    say("撤销安装：codefix install-hook --uninstall")
    return EXIT_OK


def _print_skipped(report) -> None:
    """把"命中可修复规则但这次没动"的条目按原因归组输出。"""
    if not report.skipped:
        return
    say(f"\n另有 {len(report.skipped)} 处命中可修复规则，但这次没动：")
    grouped: dict[str, dict[str, int]] = {}
    for skip in report.skipped:
        bucket = grouped.setdefault(skip.reason, {})
        bucket[skip.rule_id] = bucket.get(skip.rule_id, 0) + 1
    for reason, rules in grouped.items():
        detail = "、".join(f"{rid}（{n} 处）" for rid, n in sorted(rules.items()))
        say(f"  · {detail}")
        say(f"    原因：{reason}")


def cmd_undo(args: argparse.Namespace) -> int:
    from .fixer import backup_info, undo_last, undo_stamp

    # 和 fix 一致：可以给位置参数目录，也可以 --root
    paths = list(getattr(args, "paths", []) or [])
    if args.root:
        root = os.path.abspath(args.root)
    elif paths and os.path.isdir(paths[0]):
        root = os.path.abspath(paths[0])
    else:
        root = os.path.abspath(os.getcwd())

    batches = backup_info(root)
    if not batches:
        say(f"没有可回滚的修复记录（{os.path.join(root, '.codefix-backup')} 不存在）。")
        return EXIT_USAGE

    if getattr(args, "list", False):
        say(f"\n共 {len(batches)} 个备份批次（新的在前）：")
        for item in batches:
            files = "、".join(item["files"][:6])
            more = f" 等 {item['count']} 个" if item["count"] > 6 else ""
            say(f"  · {item['stamp']}  {item['count']} 个文件  {files}{more}")
        say("\n回滚某个批次：codefix undo --stamp <批次号> [目录]")
        return EXIT_OK

    stamp = getattr(args, "stamp", None)
    if stamp:
        known = {item["stamp"] for item in batches}
        if stamp in known and stamp != batches[0]["stamp"]:
            # 备份是整文件快照，回滚旧批次会把这些文件连同之后的改动一起覆盖掉
            say(f"[warn] {stamp} 不是最近一批（最近是 {batches[0]['stamp']}），"
                "回滚会用该批备份覆盖当前文件，之后的改动也会一并丢掉。", err=True)
        try:
            restored = undo_stamp(root, stamp)
        except ValueError as exc:
            say(f"[error] {exc}")
            say("用 codefix undo --list 看有哪些批次。")
            return EXIT_USAGE
        if not restored:
            say(f"备份批次 {stamp} 里没有可还原的文件。")
            return EXIT_USAGE
        say(f"已回滚 {stamp} 这批修复，还原 {len(restored)} 个文件：")
        for rel in restored:
            say(f"  · {rel}")
        return EXIT_OK

    stamp, restored = undo_last(root)
    if not restored:
        say(f"备份批次 {stamp} 里没有可还原的文件。")
        return EXIT_USAGE
    say(f"已回滚 {stamp} 这批修复，还原 {len(restored)} 个文件：")
    for rel in restored:
        say(f"  · {rel}")
    if len(batches) > 1:
        say(f"（还有 {len(batches) - 1} 个更早的批次，用 --list 查看）")
    return EXIT_OK


def _lines_of(result, rel_path: str) -> list[str]:
    for sf in result.files:
        if sf.rel_path == rel_path:
            return sf.lines
    return []


def cmd_prompt(args: argparse.Namespace) -> int:
    cfg = _build_config(args)
    result = scan(cfg)
    text = render_prompt(result, max_issues=args.max_issues)
    out = args.output or os.path.join(cfg.root, "codefix-prompt.md")
    _emit(text, out)
    say(f"把 {out} 交给 AI 编码助手即可按清单修复。")
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    rows = rules_table()
    if args.json:
        say(json.dumps(rows, ensure_ascii=False, indent=2))
        return EXIT_OK

    from .model import CATEGORY_LABEL, CONFIDENCE_LABEL, SEV_LABEL
    from .ruledb import get_db

    stats = get_db().stats(extra=EXTRA_RULES)
    builtin = len(rows) - stats["total"]
    say(
        f"\n规则库 v{get_db().version or '1.0'} ｜ 库规则 {stats['total']} 条"
        f" + 内置检查 {builtin} 条 = 共 {len(rows)} 条 ｜ {stats['cweCount']} 个 CWE 分类"
    )
    conf = "  ".join(f"{CONFIDENCE_LABEL.get(k, k)} {v}" for k, v in stats["byConfidence"].items())
    say(f"置信度分布：{conf}\n")
    say(f"  {'ID':<14}{'级别':<6}{'类别':<10}{'置信度':<8}{'CWE':<12}标题")
    say("  " + "─" * 86)
    for row in rows:
        say(
            f"  {row['id']:<14}"
            f"{SEV_LABEL.get(row['severity'], row['severity']):<6}"
            f"{CATEGORY_LABEL.get(row['category'], row['category']):<10}"
            f"{CONFIDENCE_LABEL.get(row['confidence'], row['confidence']):<8}"
            f"{row['cwe'] or '-':<12}"
            f"{row['title']}"
        )
    say()
    return EXIT_OK


def cmd_init(args: argparse.Namespace) -> int:
    root = os.path.abspath(args.root or os.getcwd())
    path = os.path.join(root, CONFIG_NAME)
    if os.path.exists(path) and not args.force:
        say(f"{path} 已存在，加 --force 覆盖。")
        return EXIT_OK
    sample = {
        "exts": list(DEFAULT_EXTS),
        "exclude": ["*.min.js", "migrations/*", "tests/fixtures/*"],
        "ignoreRules": ["PY107"],
        "maxLineLength": 120,
        "maxFileLines": 800,
        "minSeverity": "info",
        "failOn": "critical",
        "duplication": True,
        "jobs": 8,
        "baseline": ".codefix-baseline.json",
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sample, fh, ensure_ascii=False, indent=2)
    say(f"已生成配置模板：{path}")
    return EXIT_OK


# ---------------------------------------------------------------- 参数
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codefix",
        description="CodeFix —— 代码审查与自动修复小助手",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""常用示例：
  codefix scan                       审查当前目录
  codefix scan src --format html -o report.html
  codefix scan --staged              只审查暂存区改动
  codefix scan --diff origin/main    只审查分支相对 main 的新增行
  codefix fix --dry-run              预览可自动修复项
  codefix fix --write                落盘修复（自动备份）
  codefix prompt -o fix-task.md      生成 AI 修复任务书
""",
    )
    parser.add_argument("--version", action="version", version=f"codefix {__version__}")
    sub = parser.add_subparsers(dest="command")

    def common(p: argparse.ArgumentParser, with_scan_opts: bool = True) -> None:
        p.add_argument("paths", nargs="*", help="要扫描的文件或目录（默认整仓）")
        p.add_argument("--root", default=None, help="项目根目录（默认当前目录）")
        p.add_argument("--config", default=None, help=f"配置文件路径（默认 <root>/{CONFIG_NAME}）")
        p.add_argument("--jobs", type=int, default=None, help="并发线程数")
        if not with_scan_opts:
            return
        p.add_argument("--exclude", action="append", metavar="GLOB", help="额外排除，可多次指定")
        p.add_argument("--ext", action="append", metavar="EXT", help="只扫描这些扩展名，可多次指定")
        p.add_argument("--ignore", action="append", metavar="RULE", help="忽略指定规则 ID")
        p.add_argument("--min-severity", default=None, choices=list(SEVERITIES), help="最低报告级别")
        p.add_argument("--min-confidence", default=None, choices=["confirmed", "likely", "heuristic"],
                       help="最低置信度（默认 heuristic，即全部报告）")
        p.add_argument("--max-line", type=int, default=None, help="单行长度上限（默认 120）")
        p.add_argument("--no-dup", action="store_true", help="跳过重复代码检测")
        p.add_argument("--baseline", default=None, help="基线文件，忽略其中已登记的问题")
        p.add_argument("--staged", action="store_true", help="只审查 git 暂存区改动")
        p.add_argument("--diff", default=None, metavar="REV", help="只审查与某版本对比的新增行")

    p_scan = sub.add_parser("scan", help="扫描并输出报告")
    common(p_scan)
    p_scan.add_argument("-f", "--format", choices=["text", "md", "json", "html"], default=None)
    p_scan.add_argument("-o", "--output", default=None, help="报告输出路径")
    p_scan.add_argument("--fail-on", default=None, choices=list(SEVERITIES),
                        help="达到该级别则以退出码 1 结束（默认 critical）")
    p_scan.add_argument("--no-fail", action="store_true", help="无论问题多少都返回 0")
    p_scan.add_argument("--no-color", action="store_true")
    p_scan.add_argument("--update-baseline", action="store_true", help="把当前问题写为基线")
    p_scan.set_defaults(func=cmd_scan)

    p_fix = sub.add_parser("fix", help="精确修复（生成补丁 + 自动验证）")
    common(p_fix)
    p_fix.add_argument("--write", action="store_true", help="真正写盘（默认 dry-run 预览）")
    p_fix.add_argument(
        "--tier",
        choices=("safe", "review"),
        default="safe",
        help="safe=只做语义等价/格式类（默认）；review=额外包含会改变行为的修复",
    )
    p_fix.add_argument(
        "--rule",
        action="append",
        metavar="RULE_ID",
        help="只修指定规则，可重复（此时不做格式规范化）",
    )
    p_fix.add_argument("--no-verify", action="store_true", help="跳过修复后的语法/复扫验证")
    p_fix.add_argument(
        "--restage",
        action="store_true",
        help="落盘后只把改过的文件重新 git add（配合 --staged 用，pre-commit 场景）",
    )
    p_fix.add_argument(
        "--brief",
        action="store_true",
        help="只列文件与处数，不打印逐条补丁和 diff（钩子/CI 日志用）",
    )
    p_fix.add_argument(
        "--check",
        action="store_true",
        help="只检查不写盘：存在可自动修复的问题时退出码 1（可挂 CI）",
    )
    p_fix.set_defaults(func=cmd_fix)

    p_undo = sub.add_parser("undo", help="回滚修复（默认最近一次）")
    common(p_undo)
    p_undo.add_argument("--list", action="store_true", help="列出所有备份批次")
    p_undo.add_argument("--stamp", default=None, metavar="ID", help="回滚指定批次")
    p_undo.set_defaults(func=cmd_undo)

    p_prompt = sub.add_parser("prompt", help="生成给 AI 的修复任务书")
    common(p_prompt)
    p_prompt.add_argument("-o", "--output", default=None)
    p_prompt.add_argument("--max-issues", type=int, default=40)
    p_prompt.set_defaults(func=cmd_prompt)

    p_rules = sub.add_parser("rules", help="列出全部规则")
    p_rules.add_argument("--json", action="store_true")
    p_rules.set_defaults(func=cmd_rules)

    p_init = sub.add_parser("init", help="生成配置模板")
    p_init.add_argument("--root", default=None)
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=cmd_init)

    p_hook = sub.add_parser("install-hook", help="安装/卸载 git pre-commit 钩子")
    p_hook.add_argument("--root", default=None, help="仓库根目录（默认当前目录）")
    p_hook.add_argument(
        "--autofix",
        action="store_true",
        help="钩子里直接自动修复并重新暂存（默认只检查并拦下）",
    )
    p_hook.add_argument(
        "--gate",
        default=None,
        choices=list(SEVERITIES),
        help="额外闸门：暂存区出现该级别及以上（且置信度「确定」）的问题也拦下",
    )
    p_hook.add_argument("--uninstall", action="store_true", help="卸载钩子")
    p_hook.add_argument("--status", action="store_true", help="只看当前钩子状态")
    p_hook.add_argument("--force", action="store_true", help="覆盖上次遗留的备份文件")
    p_hook.set_defaults(func=cmd_install_hook)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK
    try:
        return int(args.func(args))
    except ValueError as exc:
        say(f"[error] {exc}", err=True)
        return EXIT_USAGE
    except KeyboardInterrupt:
        say("\n已中断", err=True)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
