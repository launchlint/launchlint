"""Rule set: environment files and client-exposed configuration.

Why this rule exists
--------------------
Next.js inlines every `NEXT_PUBLIC_*` variable into the JavaScript bundle at
build time. A generator that names a variable `NEXT_PUBLIC_SUPABASE_SERVICE_KEY`
has published the database master key to every visitor, and it looks completely
normal in the dashboard. Separately, `.env` files land in git constantly
because `.gitignore` was created before the first `supabase init`.

We treat "an env file exists in the tree" as a finding, not as a style issue:
if it is in the working tree of a repo that gets pushed, it is one `git add -A`
away from being public.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..walker import SourceFile

DOCS = "https://launchlint.dev/rules/env"

SECRET_NAME = re.compile(
    r"(SECRET|PRIVATE|SERVICE_ROLE|SERVICE_KEY|ADMIN_KEY|API_KEY|ACCESS_TOKEN|"
    r"REFRESH_TOKEN|PASSWORD|PASSWD|CREDENTIAL|SIGNING|JWT_SECRET)",
    re.IGNORECASE,
)
# Names that are meant to be public despite matching nothing above.
PUBLIC_SAFE = re.compile(r"(ANON_KEY|PUBLISHABLE|PUBLIC_KEY|SITE_URL|APP_URL|PLAID_PUBLIC)", re.IGNORECASE)

PLACEHOLDER = re.compile(
    r"(your|example|changeme|change-me|xxx|placeholder|dummy|todo|\*\*\*|test_|_here|<|\$\{)",
    re.IGNORECASE,
)

ENV_LINE = re.compile(r"^\s*(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>.*)$")

# Values that are fine to publish in an example file: local development
# defaults and obvious non-secrets.
BENIGN_VALUE = re.compile(
    r"(?:localhost|127\.0\.0\.1|postgres:postgres@|docker|dev-secret|local-|http://localhost)",
    re.IGNORECASE,
)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value.split(" #")[0].strip()


def scan(files: list[SourceFile]) -> list[Finding]:
    findings: list[Finding] = []
    gitignore = _gitignore(files)

    for src in files:
        if not src.is_env:
            continue
        is_example = src.name in (".env.example", ".env.sample", ".env.template")
        lines = src.text.splitlines()
        real_values: list[tuple[int, str]] = []
        key_names: list[tuple[int, str]] = []

        for index, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = ENV_LINE.match(line)
            if not match:
                continue
            key = match.group("key")
            value = _unquote(match.group("value"))
            key_names.append((index, key))
            if not value or PLACEHOLDER.search(value):
                continue
            if len(value) < 8:
                continue
            if BENIGN_VALUE.search(value):
                continue
            real_values.append((index, key))

        if is_example:
            if real_values:
                findings.append(
                    Finding(
                        rule_id="LL-ENV-003",
                        title="`.env.example` contains what looks like a real value",
                        severity=Severity.HIGH,
                        file=src.path,
                        line=real_values[0][0],
                        evidence=f"{real_values[0][1]} = <{len(real_values)} non-placeholder value(s)>",
                        impact=(
                            "Example files are committed on purpose. A real key here is a real leak, "
                            "and it is the file most likely to be copied between projects."
                        ),
                        fix="Replace every value with a placeholder such as `your-key-here` and rotate "
                        "any value that was already pushed.",
                        docs=DOCS,
                        cwe="CWE-798",
                    )
                )
            continue

        # A real env file (not .example) in the working tree.
        covered = _gitignore_covers(gitignore, src.name)
        severity = Severity.INFO if covered else Severity.CRITICAL
        findings.append(
            Finding(
                rule_id="LL-ENV-001",
                title=(
                    f"Env file `{src.name}` is ignored by git" if covered
                    else f"Env file `{src.name}` is not covered by .gitignore"
                ),
                severity=severity,
                file=src.path,
                line=1,
                evidence=f"{len(key_names)} keys, {len(real_values)} non-placeholder values",
                impact=(
                    "Ignored locally, so this one is only a reminder: keep it that way and never pass "
                    "it through a chat, screenshot or AI prompt."
                    if covered else
                    "One `git add -A` publishes every key in this file. Most leaks of this type are "
                    "found by scrapers within hours, and a Supabase service key or Stripe live key "
                    "costs money immediately."
                ),
                fix=(
                    "Add to `.gitignore` and untrack it:\n"
                    "   .env\n   .env*.local\n"
                    "   git rm --cached .env\n"
                    "If it was ever pushed, rotate the keys — deleting the commit does not remove them "
                    "from clones, forks or caches."
                ),
                docs=DOCS,
                cwe="CWE-538",
            )
        )

        for line_no, key in key_names:
            if key.startswith("NEXT_PUBLIC_") and SECRET_NAME.search(key) and not PUBLIC_SAFE.search(key):
                findings.append(
                    Finding(
                        rule_id="LL-ENV-002",
                        title=f"Secret-shaped value is exposed to the browser via `{key}`",
                        severity=Severity.CRITICAL,
                        file=src.path,
                        line=line_no,
                        evidence=f"{key} — NEXT_PUBLIC_ variables are inlined into client JS",
                        impact=(
                            "Everything prefixed NEXT_PUBLIC_ is compiled into the JavaScript that "
                            "visitors download. Naming a service key this way publishes it on your "
                            "landing page."
                        ),
                        fix=(
                            "Rename it without the prefix and read it only on the server:\n"
                            f"   {key.replace('NEXT_PUBLIC_', '', 1)}=...   # server-only\n"
                            "For Supabase, the browser may only ever hold the anon key "
                            "(`NEXT_PUBLIC_SUPABASE_ANON_KEY`)."
                        ),
                        docs=DOCS,
                        cwe="CWE-200",
                    )
                )

    # Client components reading secret-shaped env vars.
    for src in files:
        if "'use client'" not in src.text and '"use client"' not in src.text:
            continue
        for match in re.finditer(r"process\.env\.(?P<key>[A-Z0-9_]+)", src.text):
            key = match.group("key")
            if not key.startswith("NEXT_PUBLIC_") and SECRET_NAME.search(key):
                findings.append(
                    Finding(
                        rule_id="LL-ENV-004",
                        title=f"Client component reads server-only env `{key}`",
                        severity=Severity.MEDIUM,
                        file=src.path,
                        line=src.text.count("\n", 0, match.start()) + 1,
                        evidence=f"process.env.{key} inside a 'use client' file",
                        impact=(
                            "This evaluates to `undefined` in the browser, so the feature silently "
                            "breaks in production — or, if someone 'fixes' it by adding the prefix, "
                            "it becomes public."
                        ),
                        fix="Move the call to a server component / route handler and pass only the "
                        "result to the client, or rename to a NEXT_PUBLIC_ variable if the value is "
                        "genuinely public.",
                        docs=DOCS,
                        cwe="CWE-200",
                        confidence="medium",
                    )
                )
    return findings


def _gitignore(files: list[SourceFile]) -> list[str]:
    for src in files:
        if src.name == ".gitignore":
            return [line.strip() for line in src.text.splitlines()]
    return []


def _gitignore_covers(patterns: list[str], name: str) -> bool:
    if not patterns:
        return False
    for pattern in patterns:
        if not pattern or pattern.startswith("#"):
            continue
        cleaned = pattern.lstrip("!").strip()
        if cleaned in (name, "/" + name):
            return True
        if cleaned in (".env", ".env*", ".env.*", "*.env"):
            return True
        import fnmatch

        if fnmatch.fnmatch(name, cleaned):
            return True
    return False
