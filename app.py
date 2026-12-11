#!/usr/bin/env python3
"""CodeFix Studio —— 离线代码审查桌面应用。

启动流程：
1. 在本机 127.0.0.1 上起一个只服务本窗口的 HTTP 服务；
2. 用系统自带的 Edge/Chrome 以「应用模式」打开界面（没有地址栏，看起来就是桌面程序）；
3. 窗口关闭后自动停掉服务。

用法：
  python app.py                 打开桌面窗口
  python app.py --path D:\\code  指定默认目录
  python app.py --serve         只起服务（浏览器手动访问，便于调试）
"""
from __future__ import annotations

import argparse
import os
import shutil
import socket
import subprocess
import sys
import time
import traceback
import webbrowser
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from studio.server import serve  # noqa: E402

APP_TITLE = "CodeFix Studio"


def find_browser() -> str | None:
    """找一个 Chromium 内核浏览器，用来做无地址栏的应用窗口。"""
    candidates = [
        os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%LocalAppData%\Microsoft\Edge\Application\msedge.exe"),
        os.path.expandvars(r"%ProgramFiles%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe"),
        os.path.expandvars(r"%LocalAppData%\Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    for name in ("msedge", "chrome", "chromium"):
        found = shutil.which(name)
        if found:
            return found
    return None


def profile_dir() -> str:
    base = os.path.expandvars(r"%LocalAppData%\CodeFixStudio")
    path = os.path.join(base, "window-profile")
    os.makedirs(path, exist_ok=True)
    return path


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        return sock.connect_ex(("127.0.0.1", port)) != 0


def fatal(message: str) -> None:
    """打包成无控制台 exe 后，`print` 出去的报错用户看不见 —— 双击完毫无反应最糟糕。

    Windows 上弹个原生对话框；其他平台/异常时退回 stderr。
    """
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, message, APP_TITLE, 0x10)
    except Exception:  # codefix: ignore  非 Windows 或 ctypes 不可用时走 stderr
        print(message, file=sys.stderr)


def main() -> int:
    try:
        return _run()
    except Exception:
        fatal(f"{APP_TITLE} 启动失败：\n\n{traceback.format_exc()}")
        return 1


def _drop_target(raw: str) -> str:
    """把「拖到图标上」传进来的参数规范成要审查的目录。

    Windows 把拖放的路径作为第一个位置参数传进来（不带 `--path`）。
    拖的是文件时取它所在目录 —— 用户想审的显然是那个文件所属的项目，
    而不是让程序报「不是目录」然后什么都不做。
    """
    path = os.path.abspath(raw)
    if os.path.isfile(path):
        return os.path.dirname(path)
    return path


def _run() -> int:
    parser = argparse.ArgumentParser(description="CodeFix Studio 桌面应用")
    parser.add_argument("--path", default="", help="启动时默认审查的目录")
    # 把文件夹/文件拖到 exe 或桌面快捷方式上时，系统会把它作为位置参数传进来。
    # 这条路径能拿到**真实路径**，所以拖到图标上是可以就地修复的。
    parser.add_argument("target", nargs="?", default="",
                        help="要审查的目录（拖到图标上时由系统传入）")
    parser.add_argument("--port", type=int, default=0, help="固定端口（默认随机空闲端口）")
    parser.add_argument("--serve", action="store_true", help="只起服务，不打开窗口")
    args = parser.parse_args()

    start_path = args.path or (args.target and _drop_target(args.target)) or ""

    port = args.port
    if port and not port_free(port):
        print(f"[warn] 端口 {port} 已被占用，改用随机端口", file=sys.stderr)
        port = 0

    httpd, actual = serve(port)
    url = f"http://127.0.0.1:{actual}/"
    if start_path:
        # 必须转义：路径里带空格（`D:\My Code`）时，裸拼进 URL 会被浏览器
        # 当成参数分隔符，前端只能拿到空格前那一截。
        url += "?path=" + quote(start_path.replace("\\", "/"))

    print(f"{APP_TITLE} 已启动：{url}")
    print("关闭窗口即可退出（Ctrl+C 也可以）")

    if args.serve:
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            httpd.shutdown()
            return 0

    browser = find_browser()
    if not browser:
        print("[warn] 没找到 Edge/Chrome，改用默认浏览器打开", file=sys.stderr)
        webbrowser.open(url)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            httpd.shutdown()
            return 0

    proc = subprocess.Popen(
        [
            browser,
            f"--app={url}",
            f"--user-data-dir={profile_dir()}",
            "--window-size=1440,920",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-features=Translate,MediaRouter",
            "--disable-background-networking",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        time.sleep(2.5)
        if proc.poll() is not None:
            # 浏览器把请求转交给已有实例后自己退出了，服务继续跑着
            print("窗口已交由浏览器实例托管，服务保持运行中…")
            while True:
                time.sleep(1)
        proc.wait()
    except KeyboardInterrupt:  # codefix: ignore  Ctrl+C 退出是正常路径
        pass
    finally:
        try:
            httpd.shutdown()
        except Exception:  # codefix: ignore  退出阶段吞掉异常是刻意行为
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
