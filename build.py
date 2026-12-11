"""把 CodeFix Studio 打包成单文件 exe（Windows）。

用法：
    python build.py               打包，输出 dist/CodeFix.exe
    python build.py --onedir      打成目录版（启动更快，但要整个文件夹一起发）
    python build.py --installer   打完包顺带编译 dist/CodeFix-Setup.exe

打包后不再需要目标机器装 Python —— 但**仍然需要 Edge 或 Chrome**：
窗口是用浏览器「应用模式」开的，不用它就得自己写 GUI 框架，没必要。

`ruledb/*.json` 和 `studio/ui/*` 必须显式 add-data：它们是运行时才读的文件，
PyInstaller 只跟 import，不会自动带上。资源根目录由 `_res_dir()` 处理
（打包后是 `sys._MEIPASS`，源码运行时是项目根）。
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NAME = "CodeFix"
ICON = os.path.join(HERE, "assets", "codefix.ico")


def _version() -> str:
    """从 `codefix/__init__.py` 里读版本号。

    不用 `exec` 去跑那一行 —— 为了读一个字符串常量而执行代码，正是本仓库
    PY-SEC-004 要报的东西（自扫描会直接把它标成「严重」）。
    """
    path = os.path.join(HERE, "codefix", "__init__.py")
    with open(path, encoding="utf-8") as fh:
        found = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', fh.read(), re.M)
    if not found:
        raise SystemExit(f"{path} 里找不到 __version__")
    return found.group(1)


def _version_file(work: str, ver: str) -> str:
    """生成 PyInstaller 的版本资源文件。

    没有它，exe 的「属性 → 详细信息」里产品名、版本、版权全是空的，
    任务管理器里也只显示文件名；安装包和「应用和功能」列表都靠这些字段。
    版本号必须写成 4 段整数元组，字符串直接填进去 PyInstaller 会报错。
    """
    quad = tuple(int(p) if p.isdigit() else 0 for p in ver.split("."))
    quad = (quad + (0, 0, 0, 0))[:4]
    tup = ", ".join(str(n) for n in quad)
    path = os.path.join(work, "version.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers=({tup}), prodvers=({tup}),
                    mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1,
                    subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('080404B0', [
        StringStruct('CompanyName', 'CodeFix'),
        StringStruct('FileDescription', 'CodeFix Studio - 离线代码审查与修复'),
        StringStruct('FileVersion', '{ver}'),
        StringStruct('InternalName', '{NAME}'),
        StringStruct('OriginalFilename', '{NAME}.exe'),
        StringStruct('ProductName', 'CodeFix Studio'),
        StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [2052, 1200])])
  ]
)
""")
    return path


def main() -> int:
    onedir = "--onedir" in sys.argv
    want_installer = "--installer" in sys.argv
    ver = _version()
    dist = os.path.join(HERE, "dist")
    build = os.path.join(HERE, "build")
    # 只清工作目录。dist 交给 PyInstaller 的 --noconfirm 覆盖：
    # 上一次的 exe 还在运行时会占住文件，先删 dist 会让整个打包直接失败。
    shutil.rmtree(build, ignore_errors=True)
    os.makedirs(build, exist_ok=True)

    sep = os.pathsep  # Windows 是 ';'，其他平台是 ':'
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onedir" if onedir else "--onefile",
        "--windowed",                       # 不弹控制台黑窗
        "--name", NAME,
        "--distpath", dist,
        "--workpath", build,
        "--specpath", build,
        # 运行时读取的资源，必须显式声明
        "--add-data", f"{os.path.join(HERE, 'ruledb')}{sep}ruledb",
        "--add-data", f"{os.path.join(HERE, 'studio', 'ui')}{sep}studio/ui",
        # studio 是命名空间包（没有 __init__.py），显式告诉打包器要收进来
        "--hidden-import", "studio.server",
        # 用不到 tkinter，排掉能省几 MB
        "--exclude-module", "tkinter",
        "--exclude-module", "unittest",
    ]
    if os.path.isfile(ICON):
        cmd += ["--icon", ICON]
    else:
        print(f"警告：找不到图标 {ICON}，将使用 PyInstaller 默认图标。"
              f"先跑 python tools/make_icon.py 生成。")
    cmd += ["--version-file", _version_file(build, ver)]
    cmd.append(os.path.join(HERE, "app.py"))
    print(" ".join(cmd), "\n")
    result = subprocess.run(cmd, cwd=HERE)
    if result.returncode != 0:
        print("\n打包失败。")
        return result.returncode

    target = os.path.join(dist, NAME if onedir else f"{NAME}.exe")
    if os.path.isdir(target):
        size = sum(
            os.path.getsize(os.path.join(root, f))
            for root, _, files in os.walk(target)
            for f in files
        )
    else:
        size = os.path.getsize(target)
    print(f"\n完成：{target}  ({size / 1024 / 1024:.1f} MB)")

    if want_installer:
        return _installer(ver)
    return 0


def _installer(ver: str) -> int:
    """调用 Inno Setup 编译安装包。"""
    iscc = os.path.join(
        os.environ.get("LOCALAPPDATA", ""), "Programs", "Inno Setup 6", "ISCC.exe"
    )
    if not os.path.isfile(iscc):
        iscc = r"C:/Program Files (x86)/Inno Setup 6/ISCC.exe"
    if not os.path.isfile(iscc):
        print("\n找不到 Inno Setup 的 ISCC.exe，跳过安装包。"
              "\n装一个：https://jrsoftware.org/isdl.php")
        return 1
    script = os.path.join(HERE, "installer.iss")
    print(f"\n编译安装包：{script}")
    result = subprocess.run(
        [iscc, f"/DAppVersion={ver}", script], cwd=HERE
    )
    if result.returncode != 0:
        print("\n安装包编译失败。")
        return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
