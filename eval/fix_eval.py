"""量化"修得准不准"：既要修对该修的，也要不动不该动的。

判定口径（按规则计）：
  应修（fixed）     —— 用例声明"必须修好"的规则
  不应修（unchanged）—— 用例声明"看起来像问题但不能动"的规则
  修好 = 应用补丁后该规则消失，且文件语法仍然合法
  误修 = 该修却没修好，或者不该动却动了

  修复率 recall    = 修好 / 应修
  修复准确率 precision = 修好 / (修好 + 误修)

运行：python eval/fix_eval.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "eval"))

from codefix.autofix import FIXERS  # noqa: E402
from codefix.fixer import apply_fixes  # noqa: E402
from codefix.scanner import ScanConfig, scan  # noqa: E402
from fix_corpus import CASES  # noqa: E402

THRESHOLD = 0.9


def run_case(case: dict) -> dict:
    workdir = tempfile.mkdtemp(prefix="codefix-fixeval-")
    try:
        path = os.path.join(workdir, case["name"])
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(case["code"])
        cfg = ScanConfig(root=workdir, paths=[], jobs=1, duplication=False)

        before = scan(cfg)
        before_rules = {i.rule_id for i in before.issues}
        report = apply_fixes(before, cfg, dry_run=False, tier="review")
        after = scan(cfg)
        after_rules = {i.rule_id for i in after.issues}

        fixed_rules = {r for r in case.get("fixed", []) if r in before_rules}
        gone = fixed_rules - after_rules
        missed = sorted(fixed_rules & after_rules)

        # 不该动的：修复前就不该消失，修复后更不能消失
        keep_rules = {r for r in case.get("unchanged", []) if r in before_rules}
        over_fixed = sorted(keep_rules - after_rules)
        not_reported = sorted(set(case.get("unchanged", [])) - before_rules)

        new_rules = sorted(after_rules - before_rules)

        second = apply_fixes(scan(cfg), cfg, dry_run=True, tier="review")
        return {
            "name": case["name"],
            "note": case.get("note", ""),
            "expect": len(fixed_rules),
            "fixed": len(gone),
            "keep": len(keep_rules),
            "kept": len(keep_rules) - len(over_fixed),
            "missed": missed,
            "over_fixed": over_fixed,
            "not_reported": not_reported,
            "new": new_rules,
            "reverted": len(report.reverted),
            "idempotent": second.total_patches == 0,
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main() -> int:
    rows = [run_case(c) for c in CASES]
    total_expect = sum(r["expect"] for r in rows)
    total_fixed = sum(r["fixed"] for r in rows)
    total_missed = sum(len(r["missed"]) for r in rows)
    total_over = sum(len(r["over_fixed"]) for r in rows)
    total_keep = sum(r["keep"] for r in rows)
    total_kept = sum(r["kept"] for r in rows)
    total_reverted = sum(r["reverted"] for r in rows)
    new_cases = [r for r in rows if r["new"]]
    not_idem = [r for r in rows if not r["idempotent"]]

    recall = total_fixed / total_expect if total_expect else 1.0
    denom = total_fixed + total_missed + total_over
    precision = total_fixed / denom if denom else 1.0

    print(f"\n修复语料 {len(rows)} 个用例，应修 {total_expect} 处\n")
    print(f"  {'用例':<22}{'应修':>5}{'修好':>5}{'漏修':>5}{'应留':>5}{'误修':>5}  说明")
    print("  " + "─" * 86)
    for r in rows:
        flag = "" if not (r["missed"] or r["over_fixed"] or r["new"] or r["reverted"]) else "  ←"
        print(f"  {r['name']:<22}{r['expect']:>5}{r['fixed']:>5}"
              f"{len(r['missed']):>5}{r['keep']:>5}{len(r['over_fixed']):>5}  {r['note']}{flag}")
        if r["missed"]:
            print(f"      漏修：{', '.join(r['missed'])}")
        if r["over_fixed"]:
            print(f"      误修：{', '.join(r['over_fixed'])}")
        if r["not_reported"]:
            print(f"      语料自身未触发：{', '.join(r['not_reported'])}")
        if r["new"]:
            print(f"      引入新问题：{', '.join(r['new'])}")

    print("\n" + "═" * 86)
    print(f"  修复率 recall     = {recall:.1%}   （{total_fixed}/{total_expect}）")
    print(f"  该留的留住了     = {total_kept}/{total_keep}   （规则命中但刻意不改）")
    print(f"  修复准确率 precision = {precision:.1%}   （{total_fixed}/{denom}，漏修 {total_missed} / 误修 {total_over}）")
    print(f"  验证回滚         = {total_reverted} 个文件")
    print(f"  引入新问题       = {len(new_cases)} 个用例")
    print(f"  幂等             = {'全部通过' if not not_idem else '、'.join(r['name'] for r in not_idem)}")
    print("═" * 86 + "\n")

    ok = recall >= THRESHOLD and precision >= THRESHOLD and not new_cases and not not_idem
    print("达标" if ok else "未达标（要求修复率与准确率均 ≥ 90%、零新问题、全部幂等）")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
