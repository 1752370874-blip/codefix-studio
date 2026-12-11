"""把 tools/rules_*.py 编译成 ruledb/*.json，并做完整性校验。

用法：python tools/build_ruledb.py
"""
from __future__ import annotations

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

from rules_js import RULES as JS  # noqa: E402
from rules_more import RULES as MORE  # noqa: E402
from rules_other import RULES as OTHER  # noqa: E402
from rules_python import RULES as PY  # noqa: E402
from rules_systems import RULES as SYS  # noqa: E402
from rules_data import RULES as DATA  # noqa: E402
from rules_wave6 import RULES as W6  # noqa: E402

GROUPS = {
    "python": (PY, "Python"),
    "javascript": (JS, "JavaScript / TypeScript / Vue"),
    "jvm_go_php_cs": (OTHER, "Java / Kotlin / Go / PHP / C#"),
    "systems": (SYS, "C / C++ / Shell / SQL / IaC / 通用"),
    "modern": (MORE, "Ruby / Rust / Swift / Dart / Scala / Lua / PowerShell / Perl / Solidity / R / VB.NET / Elixir"),
    "polyglot": (W6, "Groovy / Julia / Haskell / Clojure / Erlang / F# / Zig / Pascal / OCaml"),
    "data": (DATA, "JSON / CSS / XML / Markdown"),
}

REQUIRED = ("id", "sev", "cat", "conf", "langs", "title", "pat", "msg", "fix")
VALID_SEV = {"blocker", "critical", "major", "minor", "info"}
VALID_CAT = {"security", "bug", "style", "perf", "maintainability", "config"}
VALID_CONF = {"confirmed", "likely", "heuristic"}

# 加载器默认跳过整行注释（`# ...` / `// ...`），避免"注释里提到 eval 就被报"这类误报。
# 下面这些规则必须反过来：它们要匹配的内容本身就出现在注释里，或者注释里出现也算真问题。
#
# 凭据类（001-010）必须扫注释 —— 注释里贴的密钥照样会被人复制去用。
# 但 011（明文 http 地址）和 012（监听 0.0.0.0）判的是"代码里真的发起请求 / 开端口"，
# 注释里写 `# 不要用 http://example.com` 没有这个语义，扫注释只会制造噪音。
COMMENT_SCAN = {f"GEN-SEC-{i:03d}" for i in range(1, 11)} | {"GEN-QLT-003"}


def validate(rules: list[dict], source: str) -> list[str]:
    errors: list[str] = []
    for rule in rules:
        rid = rule.get("id", "?")
        for key in REQUIRED:
            if not rule.get(key):
                errors.append(f"{source}/{rid}: 缺少字段 {key}")
        if rule.get("sev") not in VALID_SEV:
            errors.append(f"{source}/{rid}: 非法 sev {rule.get('sev')}")
        if rule.get("cat") not in VALID_CAT:
            errors.append(f"{source}/{rid}: 非法 cat {rule.get('cat')}")
        if rule.get("conf") not in VALID_CONF:
            errors.append(f"{source}/{rid}: 非法 conf {rule.get('conf')}")
        flags = 0
        for ch in rule.get("flags", ""):
            flags |= {"i": re.I, "m": re.M, "s": re.S, "x": re.X}.get(ch, 0)
        try:
            re.compile(rule["pat"], flags)
        except re.error as exc:
            errors.append(f"{source}/{rid}: 正则无效 —— {exc}")
        if rule.get("neg"):
            try:
                re.compile(rule["neg"])
            except re.error as exc:
                errors.append(f"{source}/{rid}: neg 正则无效 —— {exc}")
    return errors


def main() -> int:
    out_dir = os.path.join(ROOT, "ruledb")
    os.makedirs(out_dir, exist_ok=True)

    all_ids: dict[str, str] = {}
    all_errors: list[str] = []
    total = 0

    for name, (rules, label) in GROUPS.items():
        errors = validate(rules, name)
        all_errors.extend(errors)
        for rule in rules:
            if rule["id"] in all_ids:
                all_errors.append(f"ID 重复：{rule['id']}（{name} 与 {all_ids[rule['id']]}）")
            all_ids[rule["id"]] = name
            if rule["id"] in COMMENT_SCAN:
                rule.setdefault("skipComment", False)
        payload = {
            "version": "1.0.0",
            "title": label,
            "count": len(rules),
            "rules": rules,
        }
        path = os.path.join(out_dir, f"{name}.json")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=1)
        total += len(rules)
        print(f"  {path}  {len(rules)} 条")

    if all_errors:
        print("\n校验失败：")
        for err in all_errors:
            print("  -", err)
        return 1

    print(f"\n共 {total} 条规则，写入 {len(GROUPS)} 个文件。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
