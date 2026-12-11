#!/usr/bin/env python3
"""CodeFix 入口脚本：python codefix.py scan ."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from codefix.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
