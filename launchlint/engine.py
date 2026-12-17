"""Scan orchestration.

The engine is intentionally boring: walk once, hand the same file list to every
rule, merge, dedupe, sort. Any rule that raises is recorded as a scan error and
does not take the run down — a paid audit that crashes on one malformed file is
worse than one that reports the other 99 findings and says what it skipped.
"""

from __future__ import annotations

import json
import os
import time

from .models import Finding, ProjectInfo, ScanResult
from .rules import RULES
from .walker import MAX_FILE_BYTES, iter_files

FRAMEWORK_MARKERS = {
    "next": "Next.js",
    "react": "React",
    "@supabase/supabase-js": "Supabase",
    "express": "Express",
    "nuxt": "Nuxt",
    "svelte": "SvelteKit",
    "astro": "Astro",
    "@clerk/nextjs": "Clerk",
    "prisma": "Prisma",
    "@prisma/client": "Prisma",
    "drizzle-orm": "Drizzle",
    "firebase": "Firebase",
    "stripe": "Stripe",
    "@polar-sh/sdk": "Polar",
}


def _detect_project(files, root: str) -> ProjectInfo:
    info = ProjectInfo(root=root, has_git=os.path.isdir(os.path.join(root, ".git")))
    for src in files:
        if src.path == "package.json":
            try:
                data = json.loads(src.text)
            except json.JSONDecodeError:
                continue
            deps = {}
            for section in ("dependencies", "devDependencies"):
                deps.update(data.get(section) or {})
            info.frameworks = sorted(
                {label for name, label in FRAMEWORK_MARKERS.items() if name in deps}
            )
            info.has_next = "next" in deps
            info.has_supabase = "@supabase/supabase-js" in deps or "@supabase/ssr" in deps
            break
    if any(src.path.startswith("supabase/") for src in files):
        info.has_supabase = True
    if any(src.path in ("next.config.js", "next.config.mjs", "next.config.ts") for src in files):
        info.has_next = True
    info.files_scanned = len(files)
    info.bytes_scanned = sum(len(src.text.encode("utf-8", errors="ignore")) for src in files)
    return info


def scan(
    path: str,
    rules: list[str] | None = None,
    online: bool = False,
    ignore: list[str] | None = None,
) -> ScanResult:
    started = time.time()
    result = ScanResult(online=online)

    if not os.path.isdir(path):
        result.errors.append(f"Not a directory: {path}")
        return result

    files = list(iter_files(path))
    result.project = _detect_project(files, path)

    ignore = ignore or []
    if ignore:
        files = [f for f in files if not any(part in f.path for part in ignore)]

    selected = RULES
    if rules:
        wanted = {r.lower() for r in rules}
        selected = tuple(rule for rule in RULES if rule.key in wanted)
        unknown = wanted - {rule.key for rule in RULES}
        for key in sorted(unknown):
            result.errors.append(f"Unknown rule set: {key}")

    context = {
        "has_supabase": result.project.has_supabase,
        "has_next": result.project.has_next,
        "online": online,
    }

    seen: set[tuple[str, str, int]] = set()
    seen_content: set[tuple[str, str, str]] = set()
    for rule in selected:
        result.rules_run.append(rule.key)
        try:
            findings, errors = rule.run(files, context)
        except Exception as exc:  # noqa: BLE001 - a rule must never kill the run
            result.errors.append(f"{rule.key}: {type(exc).__name__}: {exc}")
            continue
        for error in errors or []:
            result.errors.append(f"{rule.key}: {error}")
        for finding in findings or []:
            if not isinstance(finding, Finding):
                continue
            if finding.key() in seen:
                continue
            # The same issue reported twice under two paths (schema.sql copied
            # into migrations/) is noise, not a second finding.
            content_key = (finding.rule_id, finding.title, finding.evidence)
            if content_key in seen_content:
                continue
            seen.add(finding.key())
            seen_content.add(content_key)
            result.findings.append(finding)

    result.duration_ms = int((time.time() - started) * 1000)
    return result
