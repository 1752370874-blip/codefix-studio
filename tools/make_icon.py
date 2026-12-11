"""生成应用图标（assets/codefix.ico + studio/ui/icon.png）。

为什么不直接 `img.save("x.ico", sizes=[...])`：Pillow 的 ICO 写出只接受**一张**
底图，然后自己按 `sizes` 逐级缩放。16×16 和 256×256 用同一个版式缩放，小尺寸
必然糊成一坨。这里改成每个尺寸单独渲染、单独降采样，再手写 ICO 容器装起来。

小尺寸（16/24/32）用另一套版式：笔画加粗、去掉 `</>` 里的斜杠、只留两个尖括号。
不这么做的话，36/512 的环线在 16px 上只剩 1.1px，渲染出来是个灰点。

渲染走 Edge 无头模式。SVG 交给浏览器画，圆角、渐变、抗锯齿都不用自己实现；
窗口尺寸 = 目标尺寸的 4 倍，再用 LANCZOS 降采样 —— 比直接按目标尺寸渲染干净。
"""
from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys


HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(HERE, "assets")
ICO = os.path.join(ASSETS, "codefix.ico")
PNG_UI = os.path.join(HERE, "studio", "ui", "icon.png")

EDGE_CANDIDATES = [
    r"C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    r"C:/Program Files/Microsoft/Edge/Application/msedge.exe",
    r"C:/Program Files/Google/Chrome/Application/chrome.exe",
    r"C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
]

# (尺寸, 版式)。48 是分水岭：再小就放不下斜杠了；16px 连尖括号都放不下。
SIZES = [(16, "micro"), (24, "simple"), (32, "simple"),
         (48, "full"), (64, "full"), (128, "full"), (256, "full")]

# 主图渲染尺寸。所有小尺寸都由它逐级折半降采样得到。
MASTER = 1024

_DEFS = """<defs>
<linearGradient id="bg" x1="0.1" y1="0" x2="0.75" y2="1">
  <stop offset="0" stop-color="#818cf8"/>
  <stop offset="0.45" stop-color="#5b5bd6"/>
  <stop offset="1" stop-color="#312e81"/>
</linearGradient>
<radialGradient id="glow" cx="0.3" cy="0.18" r="0.62">
  <stop offset="0" stop-color="#ffffff" stop-opacity="0.30"/>
  <stop offset="1" stop-color="#ffffff" stop-opacity="0"/>
</radialGradient>
<linearGradient id="ring" x1="0" y1="0" x2="0.35" y2="1">
  <stop offset="0" stop-color="#ffffff"/>
  <stop offset="1" stop-color="#c7d2fe"/>
</linearGradient>
<clipPath id="clip"><rect x="8" y="8" width="496" height="496" rx="112"/></clipPath>
</defs>"""

_BASE = """<g clip-path="url(#clip)">
<rect x="8" y="8" width="496" height="496" fill="url(#bg)"/>
<rect x="8" y="8" width="496" height="496" fill="url(#glow)"/>
</g>"""


def _svg(mode: str) -> str:
    """三套版式，按最终尺寸选：

    - `full`（≥48px）：完整 `</>`，笔画 20
    - `simple`（24/32px）：只有 `<>`，笔画加粗到 28
    - `micro`（16px）：连字形都不要。512 坐标系里 24px 的字间隙缩到 16px 只剩
      0.75 个像素，两个尖括号必定糊成一团青色 —— 不如留一个干净的放大镜。

    高光用 radialGradient 而不是叠一块半透明白矩形 —— 矩形会在 1/2 高度处留下
    一条硬边接缝，512px 下肉眼可见，缩到 256 更明显。
    """
    if mode == "full":
        ring = ('<circle cx="222" cy="222" r="96" fill="none" '
                'stroke="url(#ring)" stroke-width="36"/>')
        handle = ('<line x1="296" y1="296" x2="392" y2="392" '
                  'stroke="url(#ring)" stroke-width="44" stroke-linecap="round"/>')
        # 字形整体 160..286，中心 223 ≈ 镜心 222；左右留白 16/14 基本对称。
        # 斜杠和右尖括号之间留 26 的空隙，否则 20 的笔画会让它们粘在一起。
        glyph = ('<g fill="none" stroke="#67e8f9" stroke-width="20" '
                 'stroke-linecap="round" stroke-linejoin="round">'
                 '<path d="M186 182 L160 222 L186 262"/>'
                 '<path d="M212 264 L234 180"/>'
                 '<path d="M260 182 L286 222 L260 262"/></g>')
    elif mode == "simple":
        ring = ('<circle cx="216" cy="216" r="100" fill="none" '
                'stroke="url(#ring)" stroke-width="44"/>')
        handle = ('<line x1="290" y1="290" x2="390" y2="390" '
                  'stroke="url(#ring)" stroke-width="56" stroke-linecap="round"/>')
        glyph = ('<g fill="none" stroke="#67e8f9" stroke-width="28" '
                 'stroke-linecap="round" stroke-linejoin="round">'
                 '<path d="M188 188 L162 222 L188 256"/>'
                 '<path d="M256 188 L282 222 L256 256"/></g>')
    else:  # micro
        ring = ('<circle cx="216" cy="216" r="100" fill="none" '
                'stroke="url(#ring)" stroke-width="48"/>')
        handle = ('<line x1="292" y1="292" x2="392" y2="392" '
                  'stroke="url(#ring)" stroke-width="60" stroke-linecap="round"/>')
        glyph = ""
    # 手柄先画，环压在上面 —— 否则手柄根部会从环里戳出来一截
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" '
        'viewBox="0 0 512 512">' + _DEFS + _BASE + handle + ring + glyph + '</svg>'
    )


def _find_browser() -> str:
    for path in EDGE_CANDIDATES:
        if os.path.isfile(path):
            return path
    raise SystemExit("找不到 Edge 或 Chrome，无法渲染图标。已尝试：\n  "
                     + "\n  ".join(EDGE_CANDIDATES))


def _wait_file(path: str, timeout: float = 15.0) -> bool:
    """等文件写完。

    Edge 无头模式的 `--screenshot` 是**异步落盘**的：进程 exit 0 时文件还没出现，
    大约 0.5s 后才写到磁盘。按 exit code 判成功会全部误判成失败（第一版就栽在这）。
    光等"存在"也不够 —— 可能正写到一半，所以还要等大小连续两次不变。
    """
    import time

    deadline = time.time() + timeout
    last = -1
    while time.time() < deadline:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = -1
        if size > 0 and size == last:
            return True
        last = size
        time.sleep(0.15)
    return False


def _render(browser: str, svg: str, name: str, work: str) -> str:
    """渲染一张 MASTER 尺寸的 PNG，返回路径。

    窗口尺寸固定，不按目标尺寸渲染 —— Edge 对 `--window-size` 有最小值限制，
    传 96×96 这类小尺寸时它会按最小窗口渲染、再裁到 96×96，拿到的是图标
    左上角的放大局部（第一版就是这么错的：16px 那帧碰巧正常，其余全是残片）。
    所有尺寸统一从一张大图降采样，行为才可预测。
    """
    html = os.path.join(work, f"{name}.html")
    out = os.path.join(work, f"{name}.png")
    if os.path.exists(out):
        os.remove(out)
    # 显式写死宽高，别指望 `width="100%"` 跟着窗口走
    body = svg.replace('width="100%" height="100%"', f'width="{MASTER}" height="{MASTER}"', 1)
    with open(html, "w", encoding="utf-8") as fh:
        fh.write('<!DOCTYPE html><meta charset="utf-8">'
                 '<style>html,body{margin:0;padding:0;background:transparent;'
                 'overflow:hidden}svg{display:block}</style>' + body)
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--hide-scrollbars",
        "--no-first-run",
        "--no-default-browser-check",
        "--force-device-scale-factor=1",
        f"--user-data-dir={os.path.join(work, 'profile')}",
        f"--window-size={MASTER},{MASTER}",
        "--default-background-color=00000000",   # 圆角外要透明，不能填白
        "--virtual-time-budget=2000",
        f"--screenshot={out}",
        "file:///" + html.replace("\\", "/").lstrip("/"),
    ]
    proc = subprocess.run(cmd, capture_output=True, timeout=120)
    if not _wait_file(out):
        raise SystemExit(
            f"Edge 渲染 {name} 失败：15s 内没有生成截图（exit={proc.returncode}）\n"
            + proc.stderr.decode("utf-8", "replace")[-800:]
        )
    return out


def _chain(img: "object", size: int) -> "object":
    """把 MASTER 逐级折半降到 size，返回尺寸恰好为 size 的图。

    一次性 1024→16 用 LANCZOS 会糊掉细节（采样窗跨了 64 倍），逐级折半等价于
    mipmap，小尺寸下笔画边缘明显更干净。非 2 的幂的尺寸从上一级再缩一次。
    """
    from PIL import Image

    cur = img
    while cur.size[0] // 2 >= size:
        half = cur.size[0] // 2
        cur = cur.resize((half, half), Image.LANCZOS)
    if cur.size[0] != size:
        cur = cur.resize((size, size), Image.LANCZOS)
    return cur


def _ico(images: list[tuple[int, bytes]], path: str) -> None:
    """手写 ICO 容器。每帧是 PNG 压缩数据（Vista 起原生支持）。

    Pillow 的 `save(sizes=...)` 只会拿一张底图逐级缩放，没法给 16px 用另一套版式，
    所以这里自己拼结构：6 字节头 + 每帧 16 字节目录项 + 各帧数据。
    """
    count = len(images)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    entries = bytearray()
    for size, data in images:
        entries += struct.pack(
            "<BBBBHHII",
            size if size < 256 else 0,   # 256 在 ICO 里记作 0
            size if size < 256 else 0,
            0, 0, 1, 32, len(data), offset,
        )
        offset += len(data)
    with open(path, "wb") as fh:
        fh.write(header + bytes(entries) + b"".join(d for _, d in images))


def _wizard(icon) -> None:
    """生成安装向导用的侧边图和小图（Inno Setup 的 WizardImageFile）。

    侧边图要满幅渐变，不能沿用图标的圆角底板 —— 圆角贴到向导左边缘会露出
    一圈白边。图标单独贴上去，位置靠上，给下面留白。
    """
    from PIL import Image, ImageDraw, ImageFilter

    w, h = 164, 314
    top, bottom = (49, 46, 129), (99, 102, 241)     # #312e81 → #6366f1
    bg = Image.new("RGB", (w, h))
    px = bg.load()
    for y in range(h):
        for x in range(w):
            # 对角线渐变，比纯竖直的更有层次
            t = (x / w * 0.35 + y / h * 0.65)
            px[x, y] = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    # 右下角加一点亮，避免整块死板。必须模糊 —— 直接 composite 一个实心椭圆，
    # 边界是一圈硬边，看起来像贴了张圆形贴纸。
    glow = Image.new("L", (w, h), 0)
    ImageDraw.Draw(glow).ellipse((w - 90, h - 130, w + 60, h + 20), fill=70)
    glow = glow.filter(ImageFilter.GaussianBlur(34))
    bg = Image.composite(Image.new("RGB", (w, h), (199, 210, 254)), bg, glow)

    plate = icon.resize((120, 120), Image.LANCZOS)
    bg = bg.convert("RGBA")
    bg.alpha_composite(plate, ((w - 120) // 2, 58))
    bg.convert("RGB").save(os.path.join(HERE, "installer", "wizard-large.png"), "PNG")

    small = icon.resize((55, 55), Image.LANCZOS)
    small.save(os.path.join(HERE, "installer", "wizard-small.png"), "PNG")


def main() -> int:
    from PIL import Image

    browser = _find_browser()
    os.makedirs(ASSETS, exist_ok=True)
    # 工作目录放在项目内而不是系统临时目录：部分受限环境下浏览器往 %TEMP%
    # 写文件会被拦，表现同样是"exit 0 但没有截图"，很难跟异步落盘区分开。
    work = os.path.join(ASSETS, "_build")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    frames: list[tuple[int, bytes]] = []
    try:
        masters: dict[str, object] = {}
        for mode in ("micro", "simple", "full"):
            raw = _render(browser, _svg(mode), mode, work)
            img = Image.open(raw).convert("RGBA")
            if img.size != (MASTER, MASTER):
                raise SystemExit(f"主图尺寸不对：{img.size}，期望 {(MASTER, MASTER)}")
            masters[mode] = img
            print(f"  主图 {MASTER}px  {mode}", flush=True)

        for size, mode in SIZES:
            img = _chain(masters[mode], size)
            png = os.path.join(work, f"s{size}.png")
            img.save(png, "PNG", optimize=True)
            with open(png, "rb") as fh:
                frames.append((size, fh.read()))
            if size == 256:
                img.save(os.path.join(ASSETS, "icon-256.png"), "PNG", optimize=True)
            print(f"  {size:>3}px  {mode}", flush=True)
        _ico(frames, ICO)
        shutil.copyfile(os.path.join(ASSETS, "icon-256.png"), PNG_UI)
        _wizard(Image.open(os.path.join(ASSETS, "icon-256.png")).convert("RGBA"))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print(f"\n{ICO}  ({os.path.getsize(ICO) / 1024:.1f} KB, {len(frames)} 帧)")
    print(f"{PNG_UI}  (界面 favicon / 任务栏图标)")
    print(f"{os.path.join(HERE, 'installer', 'wizard-large.png')}  (安装向导侧边图)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
