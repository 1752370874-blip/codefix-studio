"""CodeFix —— 零依赖的代码审查与自动修复引擎。"""

__version__ = "1.0.0"

from .model import Issue, ScanResult, SourceFile  # noqa: F401
from .scanner import ScanConfig, scan  # noqa: F401

__all__ = ["Issue", "ScanResult", "SourceFile", "ScanConfig", "scan", "__version__"]
