"""本地 HTTP 服务：给桌面窗口提供扫描 API（只监听 127.0.0.1，不联网）。

端点：
  GET  /                     单页界面
  GET  /api/info             版本、规则库统计
  POST /api/scan             启动扫描任务 -> {jobId}
  GET  /api/job/<id>         任务状态与进度
  GET  /api/job/<id>/result  扫描结果
  POST /api/fix              自动修复（dryRun 预览 / write 落盘）
  GET  /api/snippet          取某行附近源码
  POST /api/pick-dir         调系统目录选择框
  POST /api/export           导出 HTML / Markdown 报告
  GET  /api/hook             看 git pre-commit 钩子状态
  POST /api/hook             安装 / 卸载钩子
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

if __package__ in (None, ""):  # 直接 `python studio/server.py` 时也能 import 到 codefix
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from codefix import __version__
from codefix.autofix import FIX_TITLES
from codefix.fixer import FIX_LABELS, apply_fixes
from codefix.model import SEV_LABEL, parse_severity
from codefix.report import render_html, render_markdown
from codefix.ruledb import get_db
from codefix.rules import EXTRA_RULES
from codefix.scanner import (DEFAULT_EXCLUDE_DIRS, _supported_exts, ScanConfig,
                              project_config, scan,
                              source_from_text)

def _res_dir() -> str:
    """资源根目录：打包后是 `sys._MEIPASS`，源码运行时是项目根。"""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return str(base)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


UI_DIR = os.path.join(_res_dir(), "studio", "ui")

JOBS: dict[str, dict] = {}
JOBS_LOCK = threading.Lock()


def _new_job(kind: str) -> str:
    job_id = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "kind": kind,
            "status": "running",
            "done": 0,
            "total": 0,
            "startedAt": time.time(),
            "error": "",
            "result": None,
        }
    return job_id


def _update(job_id: str, **fields) -> None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job:
            job.update(fields)


def _serialize(result) -> dict:
    score, grade = result.score()
    return {
        "label": result.label,
        "root": result.root,
        "score": score,
        "grade": grade,
        "durationMs": result.duration_ms,
        "fileCount": len(result.files),
        "lineCount": result.total_lines,
        "issues": [issue.to_dict() for issue in result.sorted_issues()],
        "files": [
            {"path": f.rel_path, "lines": f.line_count}
            for f in result.files
        ],
        "skipped": [{"path": p, "reason": r} for p, r in result.skipped[:50]],
        "stats": {
            "bySeverity": result.count_by("severity"),
            "byCategory": result.count_by("category"),
            "byConfidence": result.count_by("confidence"),
            "ruleHits": len({i.rule_id for i in result.issues}),
        },
    }


def _scan_config(root: str, **overrides) -> ScanConfig:
    """桌面端的扫描配置：项目 `.codefix.json` 打底，调用方参数覆盖。

    以前这里直接 `ScanConfig(root=..., jobs=8)`，完全不读配置文件 ——
    界面上排除掉的目录，在「一键修复」时照样会被改到，这比不修更糟。
    """
    base = project_config(root)
    opts: dict = {
        "paths": [],
        "excludes": list(base["excludes"]),
        "max_line_length": base["max_line_length"],
        "max_file_lines": base["max_file_lines"],
        "min_severity": parse_severity(base["min_severity"]),
        "min_confidence": base["min_confidence"],
        "jobs": base["jobs"],
        "ignore_rules": set(base["ignore_rules"]),
        "duplication": base["duplication"],
    }
    if base["exts"]:
        opts["exts"] = base["exts"]
    for key, value in overrides.items():
        if value is None:
            continue
        if key in ("excludes", "ignore_rules"):   # 这两个是累加，不是覆盖
            opts[key] = opts[key] + list(value) if key == "excludes" else opts[key] | set(value)
        else:
            opts[key] = value
    return ScanConfig(root=root, **opts)


def _run_scan(job_id: str, options: dict) -> None:
    try:
        root = os.path.abspath(options.get("path") or os.getcwd())
        if not os.path.isdir(root):
            raise ValueError(f"目录不存在：{root}")

        def progress(done: int, total: int) -> None:
            _update(job_id, done=done, total=total)

        cfg = _scan_config(
            root,
            excludes=options.get("exclude") or [],
            min_severity=parse_severity(options["minSeverity"]) if options.get("minSeverity") else None,
            min_confidence=options.get("minConfidence") or None,
            max_line_length=int(options["maxLineLength"]) if options.get("maxLineLength") else None,
            duplication=bool(options["duplication"]) if "duplication" in options else None,
            ignore_rules=options.get("ignoreRules") or [],
            diff_rev=options.get("diff") or None,
            jobs=int(options["jobs"]) if options.get("jobs") else None,
            progress_cb=progress,
        )
        result = scan(cfg)
        _update(job_id, status="done", result=_serialize(result), finishedAt=time.time())
    except Exception as exc:  # noqa: BLE001 - 任务线程必须兜住所有异常
        _update(job_id, status="error", error=str(exc), trace=traceback.format_exc()[-1200:])


# 拖放上传的硬上限。浏览器拿不到真实路径，只能把内容整包传过来，
# 所以必须自己兜住 —— 拖一个 node_modules 进来会直接把内存打满。
INLINE_MAX_FILES = 4000
INLINE_MAX_CHARS = 40 * 1024 * 1024


def _run_scan_inline(job_id: str, options: dict) -> None:
    """扫描一批「只有内容、没有真实路径」的文件（拖放上传）。

    浏览器出于安全不暴露拖入文件的绝对路径（Chromium 早就删了 `File.path`），
    前端只能把内容读出来传过来。所以这条路径不落盘、也不能就地修复 ——
    结果带 `readonly` 标记，界面据此隐藏修复按钮，避免「点了修复却什么也没发生」。
    """
    try:
        items = options.get("files")
        if not isinstance(items, list) or not items:
            raise ValueError("没有收到文件")
        if len(items) > INLINE_MAX_FILES:
            raise ValueError(f"一次最多 {INLINE_MAX_FILES} 个文件，请改用「选择目录」")

        sources = []
        skipped: list[tuple[str, str]] = []
        total = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            rel = str(item.get("path") or "").replace("\\", "/").lstrip("/")
            text = item.get("text")
            if not rel or not isinstance(text, str):
                continue
            total += len(text)
            if total > INLINE_MAX_CHARS:
                raise ValueError("文件总大小超过 40 MB，请改用「选择目录」")
            sf = source_from_text(rel, text)
            if sf is None:
                skipped.append((rel, "无法读取/二进制/空文件/压缩代码"))
                continue
            sources.append(sf)

        if not sources:
            raise ValueError("没有可扫描的文本文件")

        cfg = ScanConfig(
            root="（拖入的文件）",
            preloaded=sources,
            min_severity=parse_severity(options["minSeverity"]) if options.get("minSeverity") else "info",
            min_confidence=options.get("minConfidence") or "heuristic",
            duplication=bool(options.get("duplication", True)),
            jobs=min(8, len(sources)),
        )
        result = scan(cfg)
        payload = _serialize(result)
        payload["readonly"] = True
        payload["label"] = f"拖入的 {len(sources)} 个文件"
        if skipped:
            payload["skipped"] = [list(s) for s in skipped] + list(payload.get("skipped") or [])
        _update(job_id, status="done", result=payload, finishedAt=time.time())
    except Exception as exc:  # noqa: BLE001 - 任务线程必须兜住所有异常
        _update(job_id, status="error", error=str(exc), trace=traceback.format_exc()[-1200:])


def _run_fix(job_id: str, options: dict) -> None:
    try:
        root = os.path.abspath(options.get("path") or os.getcwd())
        write = bool(options.get("write"))
        tier = options.get("tier") if options.get("tier") in ("safe", "review") else "safe"
        cfg = _scan_config(root)
        before = scan(cfg)
        report = apply_fixes(before, cfg, dry_run=not write, tier=tier)
        after = scan(cfg) if write else None

        lines_by_file = {sf.rel_path: sf.lines for sf in before.files}
        _update(
            job_id,
            status="done",
            result={
                "written": write,
                "tier": tier,
                "backupDir": report.backup_dir if write else "",
                "totalFixes": report.total_patches,
                "totalFormat": report.total_format,
                "reverted": report.reverted,
                "skipped": [
                    {"rule": s.rule_id, "file": s.rel_path, "line": s.line, "reason": s.reason}
                    for s in report.skipped[:SKIP_MAX]
                ],
                "skippedTotal": len(report.skipped),
                "canUndo": bool(
                    write and report.changed_files
                    and os.path.isdir(os.path.join(report.backup_dir))
                ),
                "before": {"issues": len(before.issues), "score": before.score()[0]},
                "after": (
                    {"issues": len(after.issues), "score": after.score()[0]} if after else None
                ),
                "files": [
                    {
                        "path": item.rel_path,
                        "verify": item.verify_status,
                        "verifyNotes": item.verify_notes,
                        "resolved": item.resolved,
                        "reverted": item.reverted,
                        "diff": _clip_diff(item.diff),
                        "error": item.error,
                        "format": [FIX_LABELS.get(k, k) for k in item.format_applied],
                        "patches": [
                            _patch_dict(p, lines_by_file.get(item.rel_path, []))
                            for p in item.patches
                        ],
                    }
                    for item in report.files
                    if item.patches or item.format_applied
                ],
            },
            finishedAt=time.time(),
        )
    except Exception as exc:  # noqa: BLE001
        _update(job_id, status="error", error=str(exc), trace=traceback.format_exc()[-1200:])


# 修复预览里单行前后对比的截取半径。改动点前后各留这么多字符，
# 够看清上下文，又不至于把一整行 minified 代码塞进 JSON。
CLIP_CTX = 160
# 每个文件的 diff 最多给这么多行 / 字符，超出部分标注省略
DIFF_MAX_LINES = 150
DIFF_MAX_CHARS = 20000
# 「命中但没改」的清单最多回传这么多条
SKIP_MAX = 400


def _clip(text: str, start: int, end: int) -> str:
    """把一行裁成「改动点前后各 CLIP_CTX 个字符」，两头加省略号。

    压缩过的文件一行能有两百万字符，整行塞进 JSON 会让响应体涨到几十 MB ——
    浏览器拉不动，界面上表现成一句没头没脑的「修复失败：Failed to fetch」。
    """
    if len(text) <= end + CLIP_CTX and start <= CLIP_CTX:
        return text
    lo = max(0, start - CLIP_CTX)
    hi = min(len(text), max(end, start) + CLIP_CTX)
    out = text[lo:hi]
    if lo > 0:
        out = "…" + out
    if hi < len(text):
        out = out + "…"
    return out


def _clip_diff(diff: str) -> str:
    """diff 只回传前若干行/字符，够确认改了什么就行。"""
    if not diff:
        return ""
    lines = diff.split("\n")
    truncated = len(lines) > DIFF_MAX_LINES
    text = "\n".join(lines[:DIFF_MAX_LINES])
    if len(text) > DIFF_MAX_CHARS:
        text = text[:DIFF_MAX_CHARS]
        truncated = True
    if truncated:
        text += f"\n…（diff 共 {len(lines)} 行，这里只显示开头一部分）"
    return text


def _patch_dict(patch, lines: list[str]) -> dict:
    before = lines[patch.line - 1] if 0 < patch.line <= len(lines) else ""
    if patch.drop_line:
        after = ""
    else:
        after = before[: patch.start] + patch.replacement + before[patch.end :]
    return {
        "rule": patch.rule_id,
        "line": patch.line,
        "tier": patch.tier,
        "title": FIX_TITLES.get(patch.rule_id, ""),
        "note": patch.note,
        "dropLine": patch.drop_line,
        "before": _clip(before, patch.start, patch.end),
        "after": "" if patch.drop_line else _clip(
            after, patch.start, patch.start + len(patch.replacement)
        ),
    }


def pick_directory() -> str:
    """调用 Windows 原生目录选择框（PowerShell + WinForms）。"""
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$d = New-Object System.Windows.Forms.FolderBrowserDialog;"
        "$d.Description = '选择要审查的项目目录';"
        "if ($d.ShowDialog() -eq 'OK') { Write-Output $d.SelectedPath }"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-STA", "-Command", script],
            capture_output=True, text=True, timeout=180,
        )
        return (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


class Handler(BaseHTTPRequestHandler):
    server_version = f"CodeFix/{__version__}"

    def log_message(self, fmt: str, *args) -> None:  # 静默访问日志
        return

    # ------------------------------------------------------------ 基础
    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):  # codefix: ignore  客户端提前断开
            pass

    def _json(self, payload: dict | list, code: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8")

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def _static(self, path: str) -> None:
        rel = path.lstrip("/") or "index.html"
        full = os.path.normpath(os.path.join(UI_DIR, rel))
        if not full.startswith(UI_DIR) or not os.path.isfile(full):
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
        }.get(os.path.splitext(full)[1].lower(), "application/octet-stream")
        with open(full, "rb") as fh:
            self._send(200, fh.read(), ctype)

    # ------------------------------------------------------------ 路由
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/info":
            db = get_db()
            self._json(
                {
                    "version": __version__,
                    "ruleDb": db.stats(extra=EXTRA_RULES),
                    "ruleVersion": db.version,
                    "cwd": os.getcwd(),
                    "languages": sorted({lang for rule in db.rules for lang in rule.langs}),
                    # 拖放时前端要靠它筛掉图片/二进制，否则一个仓库几十 MB 全传过来
                    "exts": list(_supported_exts()),
                    # 前端遍历目录时也要跳过这些目录。清单只在服务端维护一份 ——
                    # 两边各写一份的话，拖放会去读 .venv 里的几万个 .py，
                    # 几秒钟就撞上体积上限，用户只看到一句「拖进去就失败」。
                    "excludeDirs": sorted(DEFAULT_EXCLUDE_DIRS),
                }
            )
            return

        if path.startswith("/api/job/"):
            parts = path.strip("/").split("/")
            job = JOBS.get(parts[2]) if len(parts) > 2 else None
            if not job:
                self._json({"error": "任务不存在"}, 404)
                return
            if len(parts) > 3 and parts[3] == "result":
                self._json(job.get("result") or {})
                return
            self._json({k: v for k, v in job.items() if k != "result"})
            return

        if path == "/api/hook":
            from codefix.hooks import status as hook_status

            root = os.path.abspath((query.get("path") or [os.getcwd()])[0])
            self._json(self._hook_view(root, hook_status(root)))
            return

        if path == "/api/snippet":
            file_path = (query.get("file") or [""])[0]
            try:
                line = int((query.get("line") or ["1"])[0])
            except ValueError:
                line = 1
            ctx = int((query.get("ctx") or ["12"])[0])
            self._json(self._snippet(file_path, line, ctx))
            return

        self._static(path)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        options = self._body()

        if path == "/api/scan":
            job_id = _new_job("scan")
            threading.Thread(target=_run_scan, args=(job_id, options), daemon=True).start()
            self._json({"jobId": job_id})
            return

        if path == "/api/scan-inline":
            job_id = _new_job("scan")
            threading.Thread(target=_run_scan_inline, args=(job_id, options), daemon=True).start()
            self._json({"jobId": job_id})
            return

        if path == "/api/fix":
            job_id = _new_job("fix")
            threading.Thread(target=_run_fix, args=(job_id, options), daemon=True).start()
            self._json({"jobId": job_id})
            return

        if path == "/api/pick-dir":
            self._json({"path": pick_directory()})
            return

        if path == "/api/undo":
            from codefix.fixer import list_backups, undo_last

            root = os.path.abspath(options.get("path") or os.getcwd())
            if not list_backups(root):
                self._json({"error": "没有可回滚的修复记录"}, 400)
                return
            try:
                stamp, restored = undo_last(root)
            except OSError as exc:
                self._json({"error": f"撤销失败：{exc}"}, 500)
                return
            self._json({"stamp": stamp, "restored": restored})
            return

        if path == "/api/hook":
            from codefix.hooks import HookError, install, status as hook_status, uninstall

            root = os.path.abspath(options.get("path") or os.getcwd())
            action = options.get("action") or "status"
            try:
                if action == "install":
                    info = install(
                        root,
                        mode=options.get("mode") or "check",
                        gate=options.get("gate") or "",
                    )
                    self._json(self._hook_view(root, hook_status(root), extra={
                        "chained": info["chained"],
                        "backup": info["backup"],
                    }))
                    return
                if action == "uninstall":
                    info = uninstall(root)
                    self._json(self._hook_view(root, hook_status(root), extra={
                        "removed": info["removed"],
                        "restored": info["restored"],
                    }))
                    return
            except HookError as exc:
                self._json({"error": str(exc)}, 400)
                return
            self._json(self._hook_view(root, hook_status(root)))
            return

        if path == "/api/export":
            self._json(self._export(options))
            return

        self._json({"error": "未知接口"}, 404)

    def _hook_view(self, root: str, info: dict, extra: dict | None = None) -> dict:
        """把 hooks.status() 的结果翻译成界面能直接用的形状。"""
        view = {
            "path": root,
            "git": info.get("git", False),
            "installed": info.get("installed", False),
            "managed": info.get("managed", False),
            "mode": info.get("mode", ""),
            "gate": info.get("gate", ""),
            "legacy": info.get("legacy", False),
            "excluded": info.get("excluded", False),
            "hookPath": info.get("path", ""),
        }
        if extra:
            view.update(extra)
        return view

    # ------------------------------------------------------------ 功能
    def _snippet(self, file_path: str, line: int, ctx: int) -> dict:
        if not file_path or not os.path.isfile(file_path):
            return {"error": "文件不存在", "lines": []}
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                all_lines = fh.read().replace("\r\n", "\n").split("\n")
        except OSError as exc:
            return {"error": str(exc), "lines": []}
        start = max(1, line - ctx)
        end = min(len(all_lines), line + ctx)
        return {
            "start": start,
            "end": end,
            "line": line,
            "lines": [
                {"no": no, "text": all_lines[no - 1][:400]} for no in range(start, end + 1)
            ],
        }

    def _export(self, options: dict) -> dict:
        path = os.path.abspath(options.get("path") or os.getcwd())
        fmt = options.get("format") or "html"
        job_result = options.get("result")
        if not job_result:
            return {"error": "没有可导出的结果"}
        cfg = _scan_config(path)
        result = scan(cfg)
        out_dir = options.get("outDir") or os.path.join(path, "codefix-reports")
        os.makedirs(out_dir, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        if fmt == "md":
            target = os.path.join(out_dir, f"codefix-{stamp}.md")
            text = render_markdown(result, title=f"代码审查报告 · {result.label}")
        else:
            target = os.path.join(out_dir, f"codefix-{stamp}.html")
            text = render_html(result, title=f"代码审查报告 · {result.label}")
        with open(target, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        return {"path": target, "format": fmt}


def serve(port: int = 0) -> tuple[ThreadingHTTPServer, int]:
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, httpd.server_address[1]


if __name__ == "__main__":
    server, actual = serve(8765)
    print(f"CodeFix Studio 已启动：http://127.0.0.1:{actual}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()
