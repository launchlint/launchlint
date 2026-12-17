"""Core data model for LaunchLint.

Everything the engine produces is a Finding. A Finding is deliberately
verbose: the paid product sells not "you have a problem" but "here is the
line, why it matters, and the patch you can paste".
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from typing import Any


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @classmethod
    def coerce(cls, value: "str | Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        return cls(str(value).lower())


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


@dataclass
class Finding:
    """One issue found in the scanned tree."""

    rule_id: str
    title: str
    severity: Severity
    file: str
    line: int
    evidence: str
    impact: str
    fix: str
    docs: str = ""
    cwe: str = ""
    confidence: str = "high"  # high | medium | low
    fix_path: str = ""  # suggested file to create/patch, if any

    def key(self) -> tuple[str, str, int]:
        return (self.rule_id, self.file, self.line)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ProjectInfo:
    """What kind of codebase we are looking at."""

    root: str = ""
    frameworks: list[str] = field(default_factory=list)
    has_supabase: bool = False
    has_next: bool = False
    has_git: bool = False
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped_large: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    project: ProjectInfo = field(default_factory=ProjectInfo)
    duration_ms: int = 0
    rules_run: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    online: bool = False

    # ---------------------------------------------------------------- helpers
    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id),
        )

    def score(self) -> int:
        """0-100 launch-readiness score.

        Deliberately simple and explainable: each severity has a fixed
        penalty, capped so that a wall of low findings cannot outrank one
        critical RLS hole.
        """
        penalty = {
            Severity.CRITICAL: 25,
            Severity.HIGH: 10,
            Severity.MEDIUM: 4,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        total = sum(penalty[f.severity] for f in self.findings)
        return max(0, 100 - min(100, total))

    def verdict(self) -> str:
        counts = self.counts()
        if counts["critical"]:
            return "DO NOT LAUNCH"
        if counts["high"]:
            return "FIX BEFORE LAUNCH"
        if counts["medium"]:
            return "LAUNCHABLE WITH CAVEATS"
        return "CLEAR"

    def at_or_above(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.sorted_findings() if f.severity.rank >= threshold.rank]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "launchlint",
            "verdict": self.verdict(),
            "score": self.score(),
            "counts": self.counts(),
            "project": self.project.to_dict(),
            "duration_ms": self.duration_ms,
            "rules_run": self.rules_run,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
