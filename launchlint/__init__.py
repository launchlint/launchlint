"""LaunchLint — pre-launch security auditor for AI-built (vibe-coded) web apps.

Public entry point: ``launchlint.scan(path) -> ScanResult``.
"""

from .models import Finding, ScanResult, Severity
from .engine import scan

__all__ = ["Finding", "ScanResult", "Severity", "scan", "__version__"]
__version__ = "0.9.0"
