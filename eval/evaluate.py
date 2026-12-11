"""用标注语料量化检出力（recall）与误报率（precision）。

判定口径（按规则计，而不是按行计，避免"同一行报三次"把指标刷高）：
  TP = 该文件期望出现的规则里，实际报出来的
  FN = 期望出现但没报的（漏报）
  FP = 报了但不在期望列表里的（误报）
  precision = TP / (TP + FP)      recall = TP / (TP + FN)

运行：python eval/evaluate.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "eval"))

from codefix.scanner import ScanConfig, scan  # noqa: E402
from corpus import CASES  # noqa: E402

ALLOW_ALWAYS = {"ST002", "DUP001", "PY101", "PY102", "PY104", "PY107", "PY106", "ST001", "GEN-QLT-003"}


def run_case(case: dict) -> dict:
    workdir = tempfile.mkdtemp(prefix="codefix-eval-")
    try:
        path = os.path.join(workdir, case["name"])
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(case["code"])
        cfg = ScanConfig(root=workdir, paths=[], jobs=1, duplication=False)
        result = scan(cfg)
        reported = {issue.rule_id for issue in result.issues}
        expected = set(case["expect"])
        allow = set(case.get("allow", [])) | ALLOW_ALWAYS
        hits = expected & reported
        return {
            "name": case["name"],
            "note": case.get("note", ""),
            "expected": expected,
            "reported": reported,
            "tp": len(hits),
            "fn": sorted(expected - reported),
            "fp": sorted(reported - expected - allow),
            "issues": [(i.rule_id, i.line, i.title) for i in result.issues],
        }
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main() -> int:
    rows = [run_case(case) for case in CASES]
    tp = sum(r["tp"] for r in rows)
    fn = sum(len(r["fn"]) for r in rows)
    fp = sum(len(r["fp"]) for r in rows)
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    print(f"\n标注用例 {len(rows)} 个（其中安全用例 {sum(1 for r in rows if not r['expected'])} 个）\n")
    print(f"  {'用例':<24}{'期望':>5}{'命中':>5}{'漏报':>5}{'误报':>5}  说明")
    print("  " + "─" * 84)
    for r in rows:
        flag = "" if not r["fn"] and not r["fp"] else "  ←"
        print(
            f"  {r['name']:<24}{len(r['expected']):>5}{r['tp']:>5}"
            f"{len(r['fn']):>5}{len(r['fp']):>5}  {r['note']}{flag}"
        )
        if r["fn"]:
            print(f"      漏报：{', '.join(r['fn'])}")
        if r["fp"]:
            print(f"      误报：{', '.join(r['fp'])}")

    print("\n" + "═" * 88)
    print(f"  检出力 recall    = {recall:.1%}   （{tp}/{tp + fn}，漏报 {fn} 条）")
    print(f"  准确率 precision = {precision:.1%}   （{tp}/{tp + fp}，误报 {fp} 条）")
    print(f"  F1              = {f1:.3f}")
    print("═" * 88 + "\n")

    failed = [r for r in rows if r["fn"] or r["fp"]]
    if failed:
        print("需要改进的用例：")
        for r in failed:
            print(f"  - {r['name']}：漏 {len(r['fn'])} / 误 {len(r['fp'])}")
        print()

    threshold = 0.9
    ok = recall >= threshold and precision >= threshold
    print("达标" if ok else f"未达标（要求 recall 与 precision 均 ≥ {threshold:.0%}）")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
