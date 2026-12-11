"""报告渲染：终端、Markdown、JSON、HTML 单页看板，以及给 AI 的修复任务书。"""
from __future__ import annotations

import html
import json
from datetime import datetime

from .model import (
    CATEGORY_LABEL,
    SEV_COLOR,
    SEV_LABEL,
    SEVERITIES,
    Issue,
    ScanResult,
    detect_language,
)
from .rules import EXTRA_RULES
from .ruledb import get_db

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"


def _fmt_int(n: int) -> str:
    return f"{n:,}"


# ---------------------------------------------------------------- 终端
def render_text(result: ScanResult, use_color: bool = True, max_per_sev: int = 200) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if use_color else text

    score, grade = result.score()
    counts = result.count_by("severity")
    issues = result.sorted_issues()

    grade_color = GREEN if grade in ("A", "B") else (YELLOW if grade in ("C", "D") else RED)
    lines: list[str] = []
    lines.append("")
    lines.append(c(BOLD, "  CodeFix 代码审查报告"))
    lines.append(c(DIM, "  " + "─" * 58))
    lines.append(
        f"  目录 {c(DIM, result.label or result.root)}   "
        f"文件 {_fmt_int(len(result.files))} 个 / {_fmt_int(result.total_lines)} 行   "
        f"用时 {result.duration_ms:.0f}ms"
    )

    sev_summary = "  ".join(
        f"{c(SEV_COLOR[s], SEV_LABEL[s])} {counts.get(s, 0)}" for s in SEVERITIES
    )
    lines.append(f"  问题 {c(BOLD, str(len(issues)))} 个   {sev_summary}")
    lines.append(f"  健康分 {c(grade_color, f'{score} 分 ({grade})')}")
    lines.append("")

    if not result.files:
        lines.append(c(YELLOW, "  没有扫描到文件（检查路径 / --ext / --exclude）。"))
        lines.append("")
        return "\n".join(lines)

    if not issues:
        lines.append(c(GREEN, "  未发现问题，可以合并。"))
        lines.append("")
        return "\n".join(lines)

    current_file = ""
    shown = 0
    for issue in issues:
        if shown >= max_per_sev:
            lines.append(c(DIM, f"  ... 还有 {len(issues) - shown} 条问题，用 --format md/json 查看完整列表"))
            break
        if issue.rel_path != current_file:
            current_file = issue.rel_path
            lines.append("")
            lines.append(f"  {c(BOLD, current_file)}")
        badge = c(SEV_COLOR.get(issue.severity, ""), f" {SEV_LABEL.get(issue.severity, issue.severity)} ")
        loc = c(CYAN, f"{issue.line}:{issue.column}")
        lines.append(f"    {badge} {loc:<8} {c(DIM, issue.rule_id)} {issue.title}")
        lines.append(f"           {issue.message}")
        if issue.snippet:
            snippet = issue.snippet if len(issue.snippet) <= 96 else issue.snippet[:93] + "..."
            lines.append(c(DIM, f"           │ {snippet}"))
        shown += 1

    lines.append("")
    lines.append(c(DIM, "  提示：codefix fix --dry-run 可预览可自动修复项；codefix prompt 生成 AI 修复任务书"))
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------- Markdown
def render_markdown(result: ScanResult, title: str = "代码审查报告") -> str:
    score, grade = result.score()
    counts = result.count_by("severity")
    cats = result.count_by("category")

    out: list[str] = []
    out.append(f"# {title}")
    out.append("")
    out.append(f"> 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ｜ 目录：`{result.root}`")
    out.append("")
    out.append("## 总览")
    out.append("")
    out.append("| 指标 | 数值 |")
    out.append("| --- | --- |")
    out.append(f"| 健康分 | **{score} / 100（{grade}）** |")
    out.append(f"| 文件数 | {len(result.files)} |")
    out.append(f"| 代码行数 | {_fmt_int(result.total_lines)} |")
    out.append(f"| 问题总数 | {len(result.issues)} |")
    out.append(f"| 扫描耗时 | {result.duration_ms:.0f} ms |")
    out.append("")
    out.append("| 级别 | 数量 |")
    out.append("| --- | --- |")
    for sev in SEVERITIES:
        out.append(f"| {SEV_LABEL[sev]}（{sev}） | {counts.get(sev, 0)} |")
    out.append("")
    out.append("| 类别 | 数量 |")
    out.append("| --- | --- |")
    for cat, num in sorted(cats.items(), key=lambda kv: -kv[1]):
        out.append(f"| {CATEGORY_LABEL.get(cat, cat)} | {num} |")
    out.append("")

    out.append("## 问题明细")
    out.append("")
    current_file = None
    for issue in result.sorted_issues():
        if issue.rel_path != current_file:
            current_file = issue.rel_path
            out.append(f"### `{current_file}`")
            out.append("")
            out.append("| 级别 | 位置 | 规则 | 问题 | 说明 | 可自动修复 |")
            out.append("| --- | --- | --- | --- | --- | --- |")
        loc = f"{issue.line}:{issue.column}"
        msg = issue.message.replace("|", "\\|")
        out.append(
            f"| {SEV_LABEL[issue.severity]} | {loc} | `{issue.rule_id}` | {issue.title} | {msg} | "
            f"{'是' if issue.fixable else '否'} |"
        )
    out.append("")

    if result.skipped:
        out.append("## 跳过的文件")
        out.append("")
        for rel, reason in result.skipped[:50]:
            out.append(f"- `{rel}` — {reason}")
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- JSON
def render_json(result: ScanResult) -> str:
    score, grade = result.score()
    payload = {
        "generatedAt": datetime.now().isoformat(timespec="seconds"),
        "root": result.root,
        "score": score,
        "grade": grade,
        "stats": {
            "files": len(result.files),
            "lines": result.total_lines,
            "issues": len(result.issues),
            "bySeverity": result.count_by("severity"),
            "byCategory": result.count_by("category"),
            "durationMs": result.duration_ms,
        },
        "issues": [i.to_dict() for i in result.sorted_issues()],
        "files": [
            {
                "path": f.rel_path,
                "language": detect_language(f.ext),
                "lines": f.line_count,
                "issues": sum(1 for i in result.issues if i.rel_path == f.rel_path),
            }
            for f in result.files
        ],
        "skipped": [{"path": p, "reason": r} for p, r in result.skipped],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------- AI 任务书
def render_prompt(result: ScanResult, max_issues: int = 40, context: int = 4) -> str:
    """把问题清单转成可直接喂给 AI 编码助手的修复任务书。"""
    issues = result.sorted_issues()
    score, grade = result.score()
    out: list[str] = []
    out.append("# 代码修复任务书")
    out.append("")
    out.append(f"审查范围：`{result.label or result.root}`")
    out.append(f"当前健康分：{score} 分（{grade}），共 {len(issues)} 个待处理问题。")
    out.append("")
    out.append("## 你的任务")
    out.append("")
    out.append("逐条修复下面列出的问题，遵守这些约束：")
    out.append("")
    out.append("1. **只改必要的地方**，不要顺手重构、不要改公共接口签名、不要动无关格式。")
    out.append("2. **保持行为等价**（安全类问题除外，安全修复以消除漏洞为准）。")
    out.append("3. 每修完一个文件，运行该仓库已有的测试/构建命令验证；失败就回退该文件重新分析。")
    out.append("4. 修复时优先复用项目已有的工具函数、日志封装、错误处理约定。")
    out.append("5. 输出时按「文件 → 问题 → 修改前/修改后」的结构说明，不要贴整文件。")
    out.append("")
    out.append("## 问题清单")
    out.append("")
    current = None
    for idx, issue in enumerate(issues[:max_issues], 1):
        if issue.rel_path != current:
            current = issue.rel_path
            out.append("")
            out.append(f"### 文件：`{current}`")
            out.append("")
        out.append(
            f"**{idx}. [{SEV_LABEL[issue.severity]}] {issue.title}** — `{issue.rule_id}` "
            f"第 {issue.line} 行"
        )
        out.append("")
        out.append(f"- 问题：{issue.message}")
        if issue.snippet:
            out.append(f"- 命中代码：`{issue.snippet[:160]}`")
        out.append("")
    if len(issues) > max_issues:
        out.append(f"> 另有 {len(issues) - max_issues} 条问题未列出，可调大 --max-issues。")
        out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------- HTML
_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root{
  --bg:#f6f7f9; --panel:#ffffff; --ink:#111827; --muted:#6b7280; --line:#e5e7eb;
  --blocker:#b91c1c; --critical:#dc2626; --major:#d97706; --minor:#0284c7; --info:#6b7280;
  --accent:#2563eb; --code-bg:#f3f4f6;
}
@media (prefers-color-scheme: dark){
  :root{ --bg:#0f1115; --panel:#171a21; --ink:#e5e7eb; --muted:#9ca3af; --line:#262b35;
         --code-bg:#0b0d11; --blocker:#f87171; --critical:#fb7185; --major:#fbbf24;
         --minor:#38bdf8; --info:#94a3b8; --accent:#60a5fa; }
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
  font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:32px 24px 64px}
header{display:flex;align-items:flex-start;justify-content:space-between;gap:24px;flex-wrap:wrap;margin-bottom:24px}
h1{font-size:22px;margin:0 0 6px;letter-spacing:-.01em}
.sub{color:var(--muted);font-size:12.5px}
.score{display:flex;align-items:center;gap:14px;background:var(--panel);border:1px solid var(--line);
  border-radius:14px;padding:14px 20px}
.score .num{font-size:34px;font-weight:700;line-height:1;font-variant-numeric:tabular-nums}
.score .grade{font-size:12px;color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .k{font-size:12px;color:var(--muted)}
.card .v{font-size:22px;font-weight:650;font-variant-numeric:tabular-nums;margin-top:2px}
.bars{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:20px}
.bar-row{display:flex;align-items:center;gap:10px;margin:7px 0;font-size:12.5px}
.bar-row .lbl{width:64px;color:var(--muted);flex:none}
.bar{height:8px;border-radius:4px;flex:none;min-width:2px}
.bar-row .n{color:var(--muted);font-variant-numeric:tabular-nums}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:22px 0 12px}
.chip{border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:999px;
  padding:5px 12px;font-size:12.5px;cursor:pointer;user-select:none}
.chip[aria-pressed="true"]{border-color:var(--accent);color:var(--accent);font-weight:600}
input[type=search]{flex:1;min-width:180px;background:var(--panel);border:1px solid var(--line);
  color:var(--ink);border-radius:999px;padding:7px 14px;font-size:13px;outline:none}
input[type=search]:focus{border-color:var(--accent)}
.file{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin-bottom:12px;overflow:hidden}
.file>summary{cursor:pointer;padding:12px 16px;display:flex;gap:10px;align-items:center;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;list-style:none}
.file>summary::-webkit-details-marker{display:none}
.file>summary .cnt{margin-left:auto;color:var(--muted);font-size:12px}
.issue{display:flex;gap:12px;padding:12px 16px;border-top:1px solid var(--line);align-items:flex-start}
.tag{flex:none;font-size:11px;font-weight:600;padding:2px 8px;border-radius:6px;color:#fff;margin-top:2px}
.t-blocker{background:var(--blocker)} .t-critical{background:var(--critical)}
.t-major{background:var(--major)} .t-minor{background:var(--minor)} .t-info{background:var(--info)}
.body{min-width:0;flex:1}
.title{font-weight:600;font-size:13.5px}
.title .rule{font-family:ui-monospace,monospace;font-size:11.5px;color:var(--muted);font-weight:400;margin-left:6px}
.msg{color:var(--muted);font-size:12.5px;margin-top:3px}
.loc{font-family:ui-monospace,monospace;font-size:12px;color:var(--accent);flex:none;margin-top:2px}
pre{margin:8px 0 0;background:var(--code-bg);border-radius:8px;padding:9px 11px;overflow:auto;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;line-height:1.5}
.fixable{font-size:11px;color:var(--accent);border:1px solid var(--accent);
  border-radius:5px;padding:0 5px;margin-left:6px}
footer{margin-top:32px;color:var(--muted);font-size:12px;text-align:center}
.empty{background:var(--panel);border:1px dashed var(--line);border-radius:12px;
  padding:40px;text-align:center;color:var(--muted)}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>__TITLE__</h1>
      <div class="sub">__SUBTITLE__</div>
    </div>
    <div class="score">
      <div class="num" style="color:__SCORE_COLOR__">__SCORE__</div>
      <div><div style="font-weight:600">健康分</div><div class="grade">等级 __GRADE__</div></div>
    </div>
  </header>

  <div class="cards">__CARDS__</div>
  <div class="bars">__BARS__</div>

  <div class="toolbar">
    __CHIPS__
    <input type="search" id="q" placeholder="搜索文件名 / 规则 / 问题描述…">
  </div>
  <div id="list">__FILES__</div>
  <footer>CodeFix · 规则集 __RULE_COUNT__ 条 · 生成于 __TIME__</footer>
</div>
<script>
const state = new Set(__ACTIVE__);
function apply(){
  const q = document.getElementById('q').value.trim().toLowerCase();
  document.querySelectorAll('.file').forEach(f=>{
    let visible = 0;
    f.querySelectorAll('.issue').forEach(it=>{
      const sev = it.dataset.sev;
      const hay = (it.dataset.hay||'');
      const okSev = state.has(sev);
      const okQ = !q || hay.includes(q) || f.dataset.path.includes(q);
      const show = okSev && okQ;
      it.style.display = show ? '' : 'none';
      if(show) visible++;
    });
    f.style.display = visible ? '' : 'none';
    const cnt = f.querySelector('.cnt');
    if(cnt) cnt.textContent = visible + ' 条';
  });
}
document.querySelectorAll('.chip').forEach(c=>{
  c.addEventListener('click',()=>{
    const sev = c.dataset.sev;
    if(state.has(sev)) state.delete(sev); else state.add(sev);
    c.setAttribute('aria-pressed', state.has(sev) ? 'true':'false');
    apply();
  });
});
document.getElementById('q').addEventListener('input', apply);
apply();
</script>
</body>
</html>
"""


def render_html(result: ScanResult, title: str = "代码审查报告") -> str:
    score, grade = result.score()
    counts = result.count_by("severity")
    cats = result.count_by("category")
    issues = result.sorted_issues()

    if score >= 85:
        score_color = "#15803d"
    elif score >= 70:
        score_color = "#b45309"
    else:
        score_color = "#b91c1c"

    cards = [
        ("文件数", f"{len(result.files):,}"),
        ("代码行数", f"{result.total_lines:,}"),
        ("问题总数", f"{len(issues):,}"),
        ("可自动修复", f"{sum(1 for i in issues if i.fixable):,}"),
        ("扫描耗时", f"{result.duration_ms:.0f} ms"),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="k">{html.escape(k)}</div><div class="v">{html.escape(v)}</div></div>'
        for k, v in cards
    )

    total = max(1, len(issues))
    bar_rows = []
    for sev in SEVERITIES:
        n = counts.get(sev, 0)
        pct = max(1.5, n / total * 100) if n else 0
        bar_rows.append(
            f'<div class="bar-row"><span class="lbl">{SEV_LABEL[sev]}</span>'
            f'<span class="bar" style="width:{pct * 3.2:.0f}px;background:var(--{sev})"></span>'
            f'<span class="n">{n}</span></div>'
        )
    if cats:
        cat_line = " ｜ ".join(
            f"{CATEGORY_LABEL.get(c, c)} {n}" for c, n in sorted(cats.items(), key=lambda kv: -kv[1])
        )
        bar_rows.append(f'<div class="bar-row" style="margin-top:10px"><span class="lbl">类别</span>'
                        f'<span class="n" style="color:var(--muted)">{html.escape(cat_line)}</span></div>')

    chips = "".join(
        f'<button class="chip" data-sev="{sev}" aria-pressed="true">{SEV_LABEL[sev]} {counts.get(sev, 0)}</button>'
        for sev in SEVERITIES
    )

    grouped: dict[str, list[Issue]] = {}
    for issue in issues:
        grouped.setdefault(issue.rel_path, []).append(issue)

    file_blocks = []
    for path, items in grouped.items():
        rows = []
        for it in items:
            hay = f"{it.title} {it.message} {it.rule_id} {it.snippet}".lower()
            snippet = (
                f"<pre>{html.escape(it.snippet)}</pre>" if it.snippet else ""
            )
            fixable = '<span class="fixable">可自动修复</span>' if it.fixable else ""
            rows.append(
                f'<div class="issue" data-sev="{it.severity}" data-hay="{html.escape(hay, quote=True)}">'
                f'<span class="tag t-{it.severity}">{SEV_LABEL[it.severity]}</span>'
                f'<div class="body"><div class="title">{html.escape(it.title)}'
                f'<span class="rule">{it.rule_id}</span>{fixable}</div>'
                f'<div class="msg">{html.escape(it.message)}</div>{snippet}</div>'
                f'<div class="loc">{it.line}:{it.column}</div></div>'
            )
        file_blocks.append(
            f'<details class="file" data-path="{html.escape(path.lower(), quote=True)}" open>'
            f'<summary><span>{html.escape(path)}</span>'
            f'<span class="cnt">{len(items)} 条</span></summary>{"".join(rows)}</details>'
        )

    if not issues:
        file_blocks.append('<div class="empty">未发现问题，代码状态良好。</div>')

    subtitle = f"{result.label or result.root} ｜ {len(result.files)} 个文件 ｜ 用时 {result.duration_ms:.0f} ms"

    return (
        _HTML_TEMPLATE.replace("__TITLE__", html.escape(title))
        .replace("__SUBTITLE__", html.escape(subtitle))
        .replace("__SCORE__", str(score))
        .replace("__SCORE_COLOR__", score_color)
        .replace("__GRADE__", grade)
        .replace("__CARDS__", cards_html)
        .replace("__BARS__", "".join(bar_rows))
        .replace("__CHIPS__", chips)
        .replace("__FILES__", "".join(file_blocks))
        .replace("__ACTIVE__", json.dumps(list(SEVERITIES)))
        .replace("__RULE_COUNT__", str(len(get_db()) + len(EXTRA_RULES)))
        .replace("__TIME__", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )
