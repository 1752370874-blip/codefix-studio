"""Python 语义级检查（基于 ast，比正则准得多）。"""
from __future__ import annotations

import ast
import re
from typing import Iterable

from .model import Issue, SourceFile, make_fingerprint

MAX_FUNCTION_LINES = 60
MAX_PARAMS = 6
MAX_COMPLEXITY = 12


def _issue(
    sf: SourceFile,
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    line: int,
    column: int,
    message: str,
    fixable: bool = False,
    confidence: str = "confirmed",
) -> Issue:
    snippet = sf.line(line).strip()[:200]
    return Issue(
        rule_id=rule_id,
        severity=severity,
        category=category,
        title=title,
        path=sf.path,
        rel_path=sf.rel_path,
        line=max(1, line),
        column=max(1, column),
        message=message,
        snippet=snippet,
        fixable=fixable,
        confidence=confidence,
        fingerprint=make_fingerprint(rule_id, sf.rel_path, snippet),
    )


def _complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += len(child.values) - 1
        elif isinstance(child, ast.comprehension):
            score += 1 + len(child.ifs)
        elif isinstance(child, ast.Match):
            score += len(child.cases)
    return score


def _iter_functions(tree: ast.AST) -> Iterable[ast.AST]:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def scan_python_ast(sf: SourceFile) -> list[Issue]:
    issues: list[Issue] = []
    source = sf.text
    try:
        tree = ast.parse(source, filename=sf.path)
    except SyntaxError as exc:
        issues.append(
            _issue(
                sf,
                "SYN001",
                "blocker",
                "bug",
                "语法错误，文件无法编译",
                exc.lineno or 1,
                exc.offset or 1,
                f"{exc.msg}。该文件当前无法被解释器/打包工具加载，必须优先修复。",
            )
        )
        return issues

    for node in _iter_functions(tree):
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        length = end - node.lineno + 1
        if length > MAX_FUNCTION_LINES:
            issues.append(
                _issue(
                    sf,
                    "PY101",
                    "info",
                    "maintainability",
                    "函数过长",
                    node.lineno,
                    node.col_offset + 1,
                    f"`{node.name}` 有 {length} 行（建议 ≤ {MAX_FUNCTION_LINES}）。拆成若干职责单一的小函数，才好写测试。",
                )
            )

        args = node.args
        total = len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs)
        if total > MAX_PARAMS:
            issues.append(
                _issue(
                    sf,
                    "PY102",
                    "info",
                    "maintainability",
                    "参数过多",
                    node.lineno,
                    node.col_offset + 1,
                    f"`{node.name}` 有 {total} 个参数（建议 ≤ {MAX_PARAMS}）。考虑用 dataclass/TypedDict 收拢参数。",
                )
            )

        for default in list(args.defaults) + [d for d in args.kw_defaults if d is not None]:
            if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                issues.append(
                    _issue(
                        sf,
                        "PY103",
                        "major",
                        "bug",
                        "可变默认参数",
                        default.lineno,
                        default.col_offset + 1,
                        f"`{node.name}` 用了可变对象做默认值，多次调用会共享同一个实例（经典坑）。改为 None 占位后在函数体内初始化。",
                    )
                )

        cx = _complexity(node)
        if cx > MAX_COMPLEXITY:
            issues.append(
                _issue(
                    sf,
                    "PY104",
                    "info",
                    "maintainability",
                    "圈复杂度过高",
                    node.lineno,
                    node.col_offset + 1,
                    f"`{node.name}` 圈复杂度约 {cx}（建议 ≤ {MAX_COMPLEXITY}），分支太多难以覆盖测试。",
                    confidence="likely",
                )
            )

    handler_ranges: list[tuple[int, int]] = [
        (node.lineno, getattr(node, "end_lineno", node.lineno) or node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.ExceptHandler)
    ]

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                issues.append(
                    _issue(
                        sf,
                        "PY001",
                        "major",
                        "bug",
                        "裸 except",
                        node.lineno,
                        node.col_offset + 1,
                        "裸 except 会连 KeyboardInterrupt/SystemExit 一起吞掉，且掩盖真实异常。"
                        "改为捕获具体异常类型，并在 handler 里记录日志。",
                    )
                )
            elif len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                issues.append(
                    _issue(
                        sf,
                        "PY105",
                        "major",
                        "bug",
                        "异常被静默吞掉",
                        node.lineno,
                        node.col_offset + 1,
                        "捕获后直接 pass，出错时不留任何痕迹，线上问题会变成查不到。至少 logger.exception(...) 或重新抛出。",
                    )
                )
        elif isinstance(node, ast.Raise) and node.exc is None and node.cause is None:
            in_handler = any(start <= node.lineno <= end for start, end in handler_ranges)
            if not in_handler:
                issues.append(
                    _issue(
                        sf,
                        "PY106",
                        "minor",
                        "bug",
                        "函数外的裸 raise",
                        node.lineno,
                        node.col_offset + 1,
                        "不在 except 块内的裸 raise 会抛 RuntimeError: No active exception to re-raise。",
                        confidence="likely",
                    )
                )

    issues.extend(_finally_control_flow(sf, tree))
    issues.extend(_open_without_encoding(sf, tree))
    issues.extend(_unused_imports(sf, tree))
    return issues


def _open_without_encoding(sf: SourceFile, tree: ast.AST) -> list[Issue]:
    """`open(...)` 没给 encoding，且是文本模式。

    正则做不准：`open(os.path.join(a, b), "w", encoding="utf-8")` 里，
    `[^)]*` 到第一个 `)` 就停了，看不到后面的 encoding，于是把正确代码报成问题。
    只有解析成调用才知道关键字参数到底有没有。
    """
    issues: list[Issue] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not _is_builtin_open(node.func):
            continue
        if any(kw.arg == "encoding" for kw in node.keywords):
            continue
        mode = _const_str(node.args[1]) if len(node.args) > 1 else None
        if mode is None and len(node.args) > 1:
            continue  # mode 是变量，判断不了，宁可不报
        if mode and "b" in mode:
            continue  # 二进制模式本来就不该传 encoding
        issues.append(
            _issue(
                sf,
                "PY-BUG-006",
                "minor",
                "bug",
                "open 未指定编码",
                node.lineno,
                node.col_offset + 1,
                "未指定 encoding 时用系统默认编码，Windows 上会出现乱码或 "
                "UnicodeDecodeError，同一份文件在不同机器上行为不一致。",
                fixable=True,
                confidence="likely",
            )
        )
    return issues


def _is_builtin_open(func: ast.AST) -> bool:
    """只认内置 open 与 io.open，排除 os.open（fd 版，没有 encoding 参数）。"""
    if isinstance(func, ast.Name):
        return func.id == "open"
    if isinstance(func, ast.Attribute):
        return func.attr == "open" and isinstance(func.value, ast.Name) and func.value.id == "io"
    return False


def _const_str(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _finally_control_flow(sf: SourceFile, tree: ast.AST) -> list[Issue]:
    """finally 里出现 return/break/continue 会吞掉异常与返回值。

    这件事正则做不了 —— 看到 `finally:` 就报等于把每个正确的 finally 都误报一遍，
    必须看 finalbody 里到底有没有控制流语句（只查本层，嵌套函数不算）。
    """
    issues: list[Issue] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try) or not node.finalbody:
            continue
        for stmt in node.finalbody:
            for inner in _walk_shallow(stmt):
                if isinstance(inner, (ast.Return, ast.Break, ast.Continue)):
                    kind = {"Return": "return", "Break": "break", "Continue": "continue"}[
                        type(inner).__name__
                    ]
                    issues.append(
                        _issue(
                            sf,
                            "PY-BUG-008",
                            "major",
                            "bug",
                            "在 finally 中 return",
                            inner.lineno,
                            inner.col_offset + 1,
                            f"finally 里的 {kind} 会丢弃 try 块正在抛出的异常，"
                            f"也会覆盖已有的返回值，调用方永远看不到真实失败。",
                        )
                    )
                    break
    return issues


def _walk_shallow(node: ast.AST) -> Iterable[ast.AST]:
    """遍历语句树（含自身），但不进入嵌套的函数/类定义。"""
    yield node
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield child
        yield from _walk_shallow(child)


def _unused_imports(sf: SourceFile, tree: ast.AST) -> list[Issue]:
    """粗粒度未使用导入检测：名字在全文中除导入行外是否出现过。"""
    issues: list[Issue] = []
    if sf.is_test:
        return issues
    imported: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                imported[name] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                imported[alias.asname or alias.name] = node.lineno

    if not imported:
        return issues

    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            base = node
            while isinstance(base, ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name):
                used.add(base.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for token in re.findall(r"[A-Za-z_]\w*", node.value):
                used.add(token)

    for name, line in imported.items():
        if name in used or name == "*":
            continue
        if name in ("annotations",):
            continue
        issues.append(
            _issue(
                sf,
                "PY107",
                "info",
                "maintainability",
                "可能未使用的导入",
                line,
                1,
                f"导入的 `{name}` 在文件中没有被引用，删除可减少加载开销与阅读噪音（若用于副作用请加 noqa）。",
                confidence="heuristic",
            )
        )
    return issues
