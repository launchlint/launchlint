"""Rule set: dependency risk.

Two modes:

* offline (default) — a curated snapshot of advisories that hit AI-built
  Next.js/Supabase stacks hardest. It is small on purpose: every entry is one
  we can point at a CVE for. No snapshot is a substitute for the live feed.
* online (``--online``) — queries the OSV.dev batch API for the exact versions
  in package.json. This is the authoritative answer and is what the paid
  report uses.

We also flag unpinned versions and a missing lockfile, because "it worked on my
machine in March" is how a working app becomes a vulnerable one.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

from ..models import Finding, Severity
from ..walker import SourceFile

DOCS = "https://launchlint.dev/rules/dependencies"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"


@dataclass(frozen=True)
class Advisory:
    package: str
    cve: str
    summary: str
    fixed: str
    range_start: str = "0.0.0"
    severity: Severity = Severity.HIGH
    fix_hint: str = ""


# Curated offline snapshot (last reviewed 2026-12-17). Entries were chosen
# because they are common in AI-generated Next.js/Supabase projects and are
# fixable with a version bump.
ADVISORIES: tuple[Advisory, ...] = (
    Advisory(
        "next", "CVE-2025-29927",
        "Middleware authorization bypass via x-middleware-subrequest header",
        fixed="15.2.3", range_start="15.0.0", severity=Severity.CRITICAL,
        fix_hint="Upgrade to next@15.2.3+ (or 14.2.25 / 13.5.9) and confirm middleware still runs.",
    ),
    Advisory(
        "next", "CVE-2025-29927",
        "Middleware authorization bypass via x-middleware-subrequest header",
        fixed="14.2.25", range_start="14.0.0", severity=Severity.CRITICAL,
        fix_hint="Upgrade to next@14.2.25+.",
    ),
    Advisory(
        "next", "CVE-2025-29927",
        "Middleware authorization bypass via x-middleware-subrequest header",
        fixed="13.5.9", range_start="13.0.0", severity=Severity.CRITICAL,
        fix_hint="Upgrade to next@13.5.9+.",
    ),
    Advisory(
        "lodash", "CVE-2021-23337", "Command injection in template",
        fixed="4.17.21", severity=Severity.HIGH, fix_hint="Upgrade to lodash@4.17.21+.",
    ),
    Advisory(
        "axios", "CVE-2025-27152", "SSRF / credential leak on absolute URLs",
        fixed="1.8.2", range_start="0.0.0", severity=Severity.HIGH,
        fix_hint="Upgrade to axios@1.8.2+.",
    ),
    Advisory(
        "express", "CVE-2024-29041", "Open redirect in res.location",
        fixed="4.19.2", range_start="4.0.0", severity=Severity.MEDIUM,
        fix_hint="Upgrade to express@4.19.2+.",
    ),
    Advisory(
        "jsonwebtoken", "CVE-2022-23529", "verify() accepts attacker-controlled key material",
        fixed="9.0.0", severity=Severity.CRITICAL,
        fix_hint="Upgrade to jsonwebtoken@9+ and always pass algorithms: ['HS256'].",
    ),
    Advisory(
        "node-fetch", "CVE-2022-0235", "Exposure of sensitive headers on redirect",
        fixed="2.6.7", range_start="2.0.0", severity=Severity.MEDIUM,
        fix_hint="Upgrade to node-fetch@2.6.7+ or use the built-in fetch.",
    ),
    Advisory(
        "minimist", "CVE-2021-44906", "Prototype pollution",
        fixed="1.2.6", severity=Severity.HIGH, fix_hint="Upgrade to minimist@1.2.6+.",
    ),
    Advisory(
        "micromatch", "CVE-2024-4067", "ReDoS",
        fixed="4.0.8", severity=Severity.MEDIUM, fix_hint="Upgrade to micromatch@4.0.8+.",
    ),
    Advisory(
        "braces", "CVE-2024-4068", "Uncontrolled resource consumption",
        fixed="3.0.3", severity=Severity.MEDIUM, fix_hint="Upgrade to braces@3.0.3+.",
    ),
    Advisory(
        "cookie", "CVE-2024-47764", "Cookie name/path injection",
        fixed="0.7.0", severity=Severity.MEDIUM, fix_hint="Upgrade to cookie@0.7.0+.",
    ),
    Advisory(
        "body-parser", "CVE-2024-45590", "DoS via URL-encoded body",
        fixed="1.20.3", severity=Severity.MEDIUM, fix_hint="Upgrade to body-parser@1.20.3+.",
    ),
    Advisory(
        "esbuild", "CVE-2024-27980", "Dev server request forgery",
        fixed="0.24.3", severity=Severity.MEDIUM, fix_hint="Upgrade to esbuild@0.24.3+.",
    ),
    Advisory(
        "form-data", "CVE-2025-7783", "Unsafe random boundary",
        fixed="4.0.4", range_start="4.0.0", severity=Severity.HIGH,
        fix_hint="Upgrade to form-data@4.0.4+.",
    ),
    Advisory(
        "vm2", "CVE-2023-37466", "Sandbox escape (package discontinued)",
        fixed="99.0.0", severity=Severity.CRITICAL,
        fix_hint="vm2 is discontinued and unfixable. Move to `node:vm` with a child process, or `isolated-vm`.",
    ),
)

PACKAGE_JSON = re.compile(r"(?:^|/)package\.json$")
LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock")


def parse_version(value: str) -> tuple[int, ...] | None:
    match = re.match(r"^\D*(\d+)(?:\.(\d+))?(?:\.(\d+))?", value.strip())
    if not match:
        return None
    parts = [int(p) if p else 0 for p in match.groups()]
    return tuple(parts)


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    length = max(len(a), len(b))
    a = a + (0,) * (length - len(a))
    b = b + (0,) * (length - len(b))
    return (a > b) - (a < b)


def _declared_version(spec: str) -> tuple[str, bool]:
    """Return (concrete_version, is_pinned) for a package.json semver spec."""
    spec = spec.strip()
    pinned = bool(re.match(r"^\d+\.\d+\.\d+", spec))
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", spec)
    if not match:
        return "0.0.0", False
    parts = [int(p) if p else 0 for p in match.groups()]
    return ".".join(str(p) for p in parts), pinned


def scan(files: list[SourceFile], online: bool = False) -> tuple[list[Finding], list[str], dict[str, str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    deps: dict[str, str] = {}
    pinned: dict[str, bool] = {}
    locations: dict[str, tuple[str, int]] = {}

    package_json = None
    for src in files:
        if PACKAGE_JSON.search(src.path) and src.path.count("/") == 0:
            package_json = src
            break
    if package_json is None:
        for src in files:
            if PACKAGE_JSON.search(src.path):
                package_json = src
                break

    if package_json is not None:
        try:
            data = json.loads(package_json.text)
        except json.JSONDecodeError:
            data = {}
            errors.append(f"package.json is not valid JSON: {package_json.path}")
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, spec in (data.get(section) or {}).items():
                if not isinstance(spec, str):
                    continue
                version, is_pinned = _declared_version(spec)
                deps[name] = version
                pinned[name] = is_pinned
                locations[name] = (package_json.path, _line_of_dep(package_json.text, name))
                if spec.strip() in ("*", "latest", "") or spec.strip().startswith("https://"):
                    findings.append(
                        Finding(
                            rule_id="LL-DEP-002",
                            title=f"Unpinned dependency `{name}`",
                            severity=Severity.LOW,
                            file=package_json.path,
                            line=locations[name][1],
                            evidence=f"\"{name}\": \"{spec}\"",
                            impact=(
                                "An unpinned or URL dependency resolves to whatever is newest at install "
                                "time. Today's working build and next month's can be different code."
                            ),
                            fix=f"Pin a range (`\"{name}\": \"^{version or '1.0.0'}\"`) and commit the lockfile.",
                            docs=DOCS,
                            confidence="high",
                        )
                    )

        has_lock = any(src.name in LOCKFILES for src in files)
        if not has_lock:
            findings.append(
                Finding(
                    rule_id="LL-DEP-003",
                    title="No lockfile committed",
                    severity=Severity.MEDIUM,
                    file=package_json.path,
                    line=1,
                    evidence="package.json exists but package-lock.json / pnpm-lock.yaml / yarn.lock does not",
                    impact=(
                        "Without a lockfile, a deploy (or a CVE fix) installs different transitive "
                        "versions than you tested. It is also impossible to scan what actually runs."
                    ),
                    fix="Run `npm install` and commit package-lock.json (or use pnpm and commit pnpm-lock.yaml).",
                    docs=DOCS,
                )
            )

    # ------------------------------------------------------------- offline db
    for advisory in ADVISORIES:
        if advisory.package not in deps:
            continue
        version = deps[advisory.package]
        v = parse_version(version)
        start = parse_version(advisory.range_start)
        fixed = parse_version(advisory.fixed)
        if not v or not start or not fixed:
            continue
        if _cmp(v, start) >= 0 and _cmp(v, fixed) < 0:
            path, line = locations[advisory.package]
            findings.append(
                Finding(
                    rule_id="LL-DEP-001",
                    title=f"Vulnerable dependency: {advisory.package}@{version} ({advisory.cve})",
                    severity=advisory.severity,
                    file=path,
                    line=line,
                    evidence=f"{advisory.package} {version} < {advisory.fixed}",
                    impact=advisory.summary + " This version is inside the affected range.",
                    fix=(advisory.fix_hint or f"Upgrade to {advisory.package}@{advisory.fixed}+.")
                    + f"\n   npm install {advisory.package}@{advisory.fixed}\n   npm audit --omit=dev",
                    docs=DOCS,
                    cwe="CWE-1104",
                )
            )

    # -------------------------------------------------------------- OSV live
    if online and deps:
        osv_findings, osv_errors = _query_osv(deps, locations)
        errors.extend(osv_errors)
        seen = {(f.rule_id, f.title) for f in findings}
        for finding in osv_findings:
            if (finding.rule_id, finding.title) not in seen:
                findings.append(finding)

    return findings, errors, deps


def _line_of_dep(text: str, name: str) -> int:
    for index, line in enumerate(text.splitlines(), start=1):
        if re.search(rf"\"{re.escape(name)}\"\s*:", line):
            return index
    return 1


def _query_osv(
    deps: dict[str, str], locations: dict[str, tuple[str, int]]
) -> tuple[list[Finding], list[str]]:
    names = list(deps.keys())
    payload = {
        "queries": [
            {"package": {"name": name, "ecosystem": "npm"}, "version": deps[name]}
            for name in names
        ]
    }
    request = urllib.request.Request(
        OSV_BATCH,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "launchlint/0.9"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            body = json.loads(response.read().decode())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return [], [f"OSV query failed (offline snapshot used): {exc}"]

    findings: list[Finding] = []
    results = body.get("results") or []
    for name, result in zip(names, results):
        for vuln in (result or {}).get("vulns") or []:
            aliases = vuln.get("aliases") or []
            cve = next((a for a in aliases if a.startswith("CVE-")), vuln.get("id", "OSV"))
            summary = (vuln.get("summary") or vuln.get("details", ""))[:200]
            severity_raw = ((vuln.get("database_specific") or {}).get("severity") or "").upper()
            severity = {
                "CRITICAL": Severity.CRITICAL,
                "HIGH": Severity.HIGH,
                "MODERATE": Severity.MEDIUM,
                "MEDIUM": Severity.MEDIUM,
                "LOW": Severity.LOW,
            }.get(severity_raw, Severity.HIGH)
            fixed = _fixed_version(vuln, name, deps[name])
            path, line = locations.get(name, ("package.json", 1))
            findings.append(
                Finding(
                    rule_id="LL-DEP-001",
                    title=f"Vulnerable dependency: {name}@{deps[name]} ({cve})",
                    severity=severity,
                    file=path,
                    line=line,
                    evidence=f"OSV {vuln.get('id')} · affected {deps[name]}",
                    impact=" ".join(summary.split()) or "Known vulnerability in a declared dependency.",
                    fix=(f"Upgrade to {name}@{fixed}." if fixed else f"Upgrade {name} to a patched release.")
                    + f"\n   npm install {name}@{fixed or 'latest'}\n   npm audit --omit=dev",
                    docs=f"https://osv.dev/vulnerability/{vuln.get('id', '')}",
                    cwe="CWE-1104",
                )
            )
    return findings, []


def _fixed_version(vuln: dict, name: str, current: str) -> str:
    for affected in vuln.get("affected") or []:
        if (affected.get("package") or {}).get("name") != name:
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                if "fixed" in event:
                    return str(event["fixed"])
    return ""
