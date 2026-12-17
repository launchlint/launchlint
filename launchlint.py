#!/usr/bin/env python3
"""LaunchLint CLI entry point (no install required, stdlib only).

    ./launchlint.py scan ./my-app --format md -o report.md

Python 3.10+. No dependencies, no telemetry, no network unless --online.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from launchlint.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
