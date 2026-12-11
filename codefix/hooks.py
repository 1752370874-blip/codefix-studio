"""Git pre-commit 钩子：把"暂存区里有可自动修复的问题"挡在提交之前。

钩子的职责刻意做得很窄：

- 只看**暂存区**（`--staged`），不看整个工作区 —— 别人的历史债不该拦住你的提交；
- 只拦**能自动修复**的问题，不拦"需要人判断"的 —— 否则钩子天天误伤，最后人人 `--no-verify`；
- 不联网、不写工作区（除非显式选了 `--autofix`）、不需要额外依赖。

钩子脚本本身是个 20 行的 sh 脚本，里面记着装它时的 Python 解释器和 `codefix.py`
绝对路径。所以它跟着当前虚拟环境走，换了环境重跑一次 `install-hook` 就行。
"""
from __future__ import annotations

import os
import subprocess
import sys

HOOK_NAME = "pre-commit"
LEGACY_NAME = "pre-commit.codefix-legacy"
MARKER = "# codefix-managed-hook"
# 模式不能靠"脚本里有没有 --write --restage"猜 —— check 模式的提示文案里也带着这串。
# 干脆写一行机器可读的标记，status 直接读它。
MODE_MARK = "# codefix-mode:"
GATE_MARK = "# codefix-gate:"

# 修复前会把原文件备份到仓库里的 .codefix-backup/。这玩意儿绝不能进版本库：
# 一次 autofix 提交就能把备份连带提交上去。用 .git/info/exclude 而不是
# .gitignore —— 只影响本机，不打扰团队、也不改用户已跟踪的文件。
BACKUP_DIR = ".codefix-backup/"
EXCLUDE_MARK = "# codefix: 自动修复的备份目录，别提交（install-hook 加的）"

MODES = ("check", "autofix")


class HookError(RuntimeError):
    """装钩子失败（不是 git 仓库、目录不可写……）。"""


def is_git_repo(root: str) -> bool:
    return git_hooks_dir(root) is not None


def is_managed(path: str) -> bool:
    """这个钩子是不是我们装的（只读开头一小段，别把大文件读进内存）。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return MARKER in fh.read(4096)
    except OSError:
        return False


def read_marks(path: str) -> dict:
    """读钩子脚本头部那几行机器可读标记：{mode, gate}。"""
    marks: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096)
    except OSError:
        return marks
    for line in head.splitlines():
        for key, prefix in (("mode", MODE_MARK), ("gate", GATE_MARK)):
            if line.startswith(prefix):
                marks[key] = line[len(prefix):].strip()
    return marks


def _git_path(root: str, name: str) -> str | None:
    """`git rev-parse --git-path <name>` —— worktree / 自定义 gitdir 也能算对。"""
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--git-path", name],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    rel = proc.stdout.strip()
    if not rel:
        return None
    # git 输出的是 `a/b` 形式的相对路径，统一成本机风格，日志里看着才不别扭
    return os.path.normpath(rel if os.path.isabs(rel) else os.path.join(root, rel))


def _fallback_hooks_dir(root: str) -> str | None:
    """git 命令行调不动时的兜底：直接看 `.git` 在哪。

    真踩到过：从守护进程里 `git` 会静默失败（退出码非 0、一句话都不说），
    这时候再"没装钩子"就纯属误报了。兜底不看 core.hooksPath —— 那种情况
    说明 git 本来就能跑，轮不到兜底。
    """
    dot_git = os.path.join(root, ".git")
    if os.path.isdir(dot_git):
        return os.path.join(dot_git, "hooks")
    if os.path.isfile(dot_git):
        # worktree / submodule：`.git` 是个文本文件，内容形如 "gitdir: ../../.git/worktrees/x"
        try:
            with open(dot_git, "r", encoding="utf-8", errors="replace") as fh:
                line = fh.readline().strip()
        except OSError:
            return None
        if line.lower().startswith("gitdir:"):
            target = line.split(":", 1)[1].strip()
            if not os.path.isabs(target):
                target = os.path.join(root, target)
            return os.path.join(os.path.normpath(target), "hooks")
    return None


def git_hooks_dir(root: str) -> str | None:
    """钩子目录：优先问 git，问不出来就看文件系统。"""
    return _git_path(root, "hooks") or _fallback_hooks_dir(root)


def _exclude_path(root: str) -> str:
    """`.git/info/exclude` 的绝对路径；git 调不动时按钩子目录反推。"""
    found = _git_path(root, "info/exclude")
    if found:
        return found
    hooks_dir = git_hooks_dir(root)
    if not hooks_dir:
        return ""
    return os.path.join(os.path.dirname(hooks_dir), "info", "exclude")


def add_exclude(root: str) -> str:
    """把备份目录写进 .git/info/exclude，返回该文件路径（失败返回空串）。

    幂等：已经有这一行就什么都不做，不会重复追加。
    """
    path = _exclude_path(root)
    if not path:
        return ""
    try:
        existing = ""
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                existing = fh.read()
        if BACKUP_DIR in {line.strip() for line in existing.splitlines()}:
            return path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8", newline="\n") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write(f"{EXCLUDE_MARK}\n{BACKUP_DIR}\n")
    except OSError:
        return ""
    return path


def remove_exclude(root: str) -> bool:
    """卸载时把我们加的那两行摘掉，别给用户留垃圾。"""
    path = _exclude_path(root)
    if not path or not os.path.exists(path):
        return False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        kept = [line for line in lines if line.strip() not in (EXCLUDE_MARK, BACKUP_DIR)]
        if len(kept) == len(lines):
            return False
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("".join(f"{line}\n" for line in kept))
    except OSError:
        return False
    return True


def entry_script() -> str:
    """找到 codefix.py 的绝对路径 —— 钩子运行时 cwd 是仓库根，不能靠相对路径。"""
    return os.path.abspath(os.path.join(os.path.dirname(os.path.dirname(__file__)), "codefix.py"))


def _sh_quote(text: str) -> str:
    """塞进 sh 脚本的字符串一律单引号包裹，内部的单引号按 POSIX 方式转义。"""
    return "'" + text.replace("'", "'\\''") + "'"


def render_script(python: str, entry: str, mode: str = "check", gate: str = "") -> str:
    """生成钩子脚本内容。纯函数，方便测试。"""
    if mode not in MODES:
        raise HookError(f"未知模式：{mode}")
    py = _sh_quote(python)
    cf = _sh_quote(entry)

    lines = [
        "#!/bin/sh",
        f"{MARKER}  —— 由 `codefix install-hook` 生成，别手改；卸载：`codefix install-hook --uninstall`",
        f"{MODE_MARK} {mode}",
    ]
    if gate:
        lines.append(f"{GATE_MARK} {gate}")
    lines += [
        "set -u",
        "",
        f"PY={py}",
        f"CF={cf}",
        "",
        'if [ ! -f "$CF" ]; then',
        '  echo "[codefix] 找不到 $CF，跳过检查（不阻塞本次提交）" >&2',
        "  exit 0",
        "fi",
        'if [ ! -x "$PY" ] && ! command -v "$PY" >/dev/null 2>&1; then',
        "  for candidate in python3 python; do",
        '    if command -v "$candidate" >/dev/null 2>&1; then PY="$candidate"; break; fi',
        "  done",
        "fi",
        "",
        "# 如果原来就有别的 pre-commit，先跑它；它失败就别继续了",
        'LEGACY="$(dirname "$0")/' + LEGACY_NAME + '"',
        'if [ -x "$LEGACY" ]; then',
        '  "$LEGACY" "$@" || exit $?',
        "fi",
        "",
    ]

    if mode == "autofix":
        lines += [
            'echo "[codefix] 自动修复暂存区里的问题……"',
            '"$PY" "$CF" fix --staged --write --restage --brief',
            "status=$?",
            "if [ $status -ne 0 ]; then",
            '  echo "[codefix] 修复失败，提交已拦下。手动看方案：\\"$PY\\" \\"$CF\\" fix --staged" >&2',
            "  exit $status",
            "fi",
            "",
        ]
    else:
        lines += [
            '"$PY" "$CF" fix --staged --check --brief',
            "status=$?",
            "if [ $status -eq 1 ]; then",
            '  echo "" >&2',
            '  echo "提交被拦下：暂存区里有可以自动修复的问题（只查暂存的新增行）。" >&2',
            '  echo "  看逐条方案：\\"$PY\\" \\"$CF\\" fix --staged" >&2',
            '  echo "  直接修好并重新暂存：\\"$PY\\" \\"$CF\\" fix --staged --write --restage" >&2',
            '  echo "  确实要跳过：git commit --no-verify" >&2',
            '  echo "" >&2',
            "  exit 1",
            "fi",
            "if [ $status -ne 0 ]; then",
            "  exit $status",
            "fi",
            "",
        ]

    if gate:
        lines += [
            f"# 额外闸门：暂存区里有 {gate} 及以上、且置信度为「确定」的问题就拦",
            f'"$PY" "$CF" scan --staged --fail-on {gate} --min-confidence confirmed',
            "if [ $? -ne 0 ]; then",
            f'  echo "[codefix] 暂存区里有 {gate} 及以上级别的问题，提交已拦下。" >&2',
            "  exit 1",
            "fi",
            "",
        ]

    lines.append("exit 0")
    return "\n".join(lines) + "\n"


def install(
    root: str,
    *,
    mode: str = "check",
    gate: str = "",
    python: str = "",
    entry: str = "",
    force: bool = False,
) -> dict:
    """装钩子。返回 {path, mode, gate, chained, backup} 供 CLI 展示。"""
    hooks_dir = git_hooks_dir(root)
    if hooks_dir is None:
        raise HookError(f"{root} 不是 git 仓库（或没装 git），无法安装 pre-commit 钩子")

    os.makedirs(hooks_dir, exist_ok=True)
    hook_path = os.path.join(hooks_dir, HOOK_NAME)
    legacy_path = os.path.join(hooks_dir, LEGACY_NAME)

    backup = ""
    chained = False
    if os.path.exists(hook_path) and not is_managed(hook_path):
        # 已有别人的钩子：先备份，再决定是链接还是覆盖
        if os.path.exists(legacy_path) and not force:
            raise HookError(
                f"{legacy_path} 已存在（上一次装的遗留），确认后加 --force 覆盖"
            )
        if os.path.exists(legacy_path):
            os.remove(legacy_path)
        os.replace(hook_path, legacy_path)
        backup = legacy_path
        chained = True

    script = render_script(python or sys.executable, entry or entry_script(), mode, gate)
    with open(hook_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(script)
    try:
        os.chmod(hook_path, 0o755)
    except OSError:  # codefix: ignore=PY105  Windows 上只是改只读位，git 用 sh 执行钩子不依赖它
        pass

    return {
        "path": hook_path,
        "mode": mode,
        "gate": gate,
        "chained": chained,
        "backup": backup,
        "python": python or sys.executable,
        "entry": entry or entry_script(),
        "exclude": add_exclude(root),
    }


def uninstall(root: str) -> dict:
    """卸载钩子；如果当初链了旧钩子，把它还原回去。"""
    hooks_dir = git_hooks_dir(root)
    if hooks_dir is None:
        raise HookError(f"{root} 不是 git 仓库")
    hook_path = os.path.join(hooks_dir, HOOK_NAME)
    legacy_path = os.path.join(hooks_dir, LEGACY_NAME)

    removed = False
    restored = False
    if os.path.exists(hook_path) and is_managed(hook_path):
        os.remove(hook_path)
        removed = True
    if os.path.exists(legacy_path):
        os.replace(legacy_path, hook_path)
        restored = True
    return {
        "path": hook_path,
        "removed": removed,
        "restored": restored,
        "exclude_cleaned": remove_exclude(root),
    }


def status(root: str) -> dict:
    """当前钩子状态，给 `install-hook --status` 用。"""
    hooks_dir = git_hooks_dir(root)
    if hooks_dir is None:
        return {"git": False, "installed": False, "path": "", "legacy": False, "mode": ""}
    hook_path = os.path.join(hooks_dir, HOOK_NAME)
    legacy_path = os.path.join(hooks_dir, LEGACY_NAME)
    installed = os.path.exists(hook_path)
    marks = read_marks(hook_path) if installed and is_managed(hook_path) else {}
    exclude = _exclude_path(root)
    excluded = False
    if exclude and os.path.exists(exclude):
        try:
            with open(exclude, "r", encoding="utf-8", errors="replace") as fh:
                excluded = BACKUP_DIR in {line.strip() for line in fh.read().splitlines()}
        except OSError:
            excluded = False
    return {
        "git": True,
        "installed": installed,
        "managed": installed and is_managed(hook_path),
        "path": hook_path,
        "legacy": os.path.exists(legacy_path),
        "mode": marks.get("mode", ""),
        "gate": marks.get("gate", ""),
        "excluded": excluded,
    }
