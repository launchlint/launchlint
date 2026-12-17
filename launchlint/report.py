"""Output formats: console text, Markdown, JSON, SARIF 2.1.0.

The Markdown report is the actual deliverable a customer pays for, so it is
written to be read by a founder, not by a scanner: verdict first, then the
three things to fix before launch, then every finding with a patch.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from .models import ScanResult, Severity

SEVERITY_LABEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}

ANSI = {
    Severity.CRITICAL: "\033[97;41m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[90m",
}
RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"

DISCLAIMER = (
    "LaunchLint is an automated self-check, not a penetration test, not a security "
    "certification, and not a guarantee. It reads the files you point it at; anything "
    "living only in a hosted dashboard (Supabase table policies, Stripe webhook secrets, "
    "DNS) is outside its reach unless the schema is committed."
)


# --------------------------------------------------------------------- text
def render_text(result: ScanResult, color: bool = True) -> str:
    def paint(text: str, severity: Severity) -> str:
        return f"{ANSI[severity]}{text}{RESET}" if color else text

    lines: list[str] = []
    counts = result.counts()
    lines.append("")
    lines.append(f"  LaunchLint · {result.project.files_scanned} files · {result.duration_ms} ms")
    if result.project.frameworks:
        lines.append(f"  stack: {', '.join(result.project.frameworks)}")
    lines.append("")
    verdict_color = (
        Severity.CRITICAL if counts["critical"] else
        Severity.HIGH if counts["high"] else
        Severity.MEDIUM if counts["medium"] else Severity.INFO
    )
    score = result.score()
    lines.append(f"  {paint(f' {result.verdict()} ', verdict_color)}  score {score}/100")
    lines.append(
        "  "
        + "  ".join(
            f"{paint(SEVERITY_LABEL[s], s)} {counts[s.value]}"
            for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
        )
    )
    lines.append("")

    for finding in result.sorted_findings():
        if finding.severity == Severity.INFO:
            continue
        head = f"  {paint(SEVERITY_LABEL[finding.severity].ljust(8), finding.severity)} {finding.title}"
        lines.append(head)
        location = f"{finding.file}:{finding.line}"
        lines.append(f"           {DIM if color else ''}{location}{RESET if color else ''}  [{finding.rule_id}]")
        if finding.evidence:
            lines.append(f"           {finding.evidence}")
        lines.append("")

    infos = [f for f in result.findings if f.severity == Severity.INFO]
    if infos:
        lines.append(f"  {len(infos)} informational note(s) — run with --format md to read them.")
        lines.append("")

    if result.errors:
        lines.append("  Scan notes:")
        for error in result.errors:
            lines.append(f"   - {error}")
        lines.append("")

    if not result.findings:
        lines.append("  No findings. That is not proof of safety — see the disclaimer.")
        lines.append("")

    return "\n".join(lines)


# ----------------------------------------------------------------- markdown
def render_markdown(result: ScanResult, target: str = "") -> str:
    counts = result.counts()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out: list[str] = []
    out.append("# LaunchLint report")
    out.append("")
    out.append(f"- **Target**: `{target or result.project.root}`")
    out.append(f"- **Scanned**: {now} · {result.project.files_scanned} files · {result.duration_ms} ms")
    if result.project.frameworks:
        out.append(f"- **Detected stack**: {', '.join(result.project.frameworks)}")
    out.append(f"- **Verdict**: **{result.verdict()}** · launch-readiness {result.score()}/100")
    out.append("")
    out.append("| Severity | Count |")
    out.append("| --- | --- |")
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        out.append(f"| {SEVERITY_LABEL[severity]} | {counts[severity.value]} |")
    out.append("")

    critical_and_high = [f for f in result.sorted_findings() if f.severity.rank >= Severity.HIGH.rank]
    if critical_and_high:
        out.append("## Fix these first")
        out.append("")
        for index, finding in enumerate(critical_and_high[:5], start=1):
            out.append(
                f"{index}. **{SEVERITY_LABEL[finding.severity]}** — {finding.title} "
                f"(`{finding.file}:{finding.line}`)"
            )
        out.append("")
    elif not result.findings:
        out.append("## Result")
        out.append("")
        out.append("No issues matched the rules that ran. Keep the disclaimer in mind: this is a self-check.")
        out.append("")

    out.append("## Findings")
    out.append("")
    if not result.findings:
        out.append("_None._")
        out.append("")
    for finding in result.sorted_findings():
        out.append(f"### {SEVERITY_LABEL[finding.severity]} · {finding.title}")
        out.append("")
        out.append(f"- **Rule**: `{finding.rule_id}`" + (f" · **CWE**: {finding.cwe}" if finding.cwe else ""))
        out.append(f"- **Where**: `{finding.file}:{finding.line}`")
        if finding.confidence != "high":
            out.append(f"- **Confidence**: {finding.confidence}")
        out.append("")
        out.append(f"**Evidence**  \n`{finding.evidence}`")
        out.append("")
        out.append(f"**Why it matters**  \n{finding.impact}")
        out.append("")
        out.append("**Fix**")
        out.append("")
        out.append("```")
        out.append(finding.fix)
        out.append("```")
        if finding.docs:
            out.append("")
            out.append(f"Rule reference: {finding.docs}")
        out.append("")

    if result.errors:
        out.append("## Scan notes")
        out.append("")
        for error in result.errors:
            out.append(f"- {error}")
        out.append("")

    out.append("---")
    out.append("")
    out.append(f"_{DISCLAIMER}_")
    out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------- json
def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


# -------------------------------------------------------------------- sarif
def render_sarif(result: ScanResult, target: str = "") -> str:
    rules_meta: dict[str, dict] = {}
    results: list[dict] = []

    for finding in result.sorted_findings():
        rule = rules_meta.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id.replace("-", ""),
                "shortDescription": {"text": finding.title},
                "helpUri": finding.docs or "https://launchlint.dev/rules",
                "properties": {
                    "tags": ["security", "launch-readiness"],
                    **({"cwe": finding.cwe} if finding.cwe else {}),
                },
            },
        )
        del rule
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": {
                    Severity.CRITICAL: "error",
                    Severity.HIGH: "error",
                    Severity.MEDIUM: "warning",
                    Severity.LOW: "note",
                    Severity.INFO: "note",
                }[finding.severity],
                "message": {"text": f"{finding.title}. {finding.impact}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
                "properties": {"severity": finding.severity.value, "confidence": finding.confidence},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LaunchLint",
                        "informationUri": "https://launchlint.dev",
                        "rules": list(rules_meta.values()),
                    }
                },
                "automationDetails": {"id": f"launchlint/{target or result.project.root}"},
                "properties": {
                    "verdict": result.verdict(),
                    "score": result.score(),
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
