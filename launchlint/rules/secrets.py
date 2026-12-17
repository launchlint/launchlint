"""Rule set: hardcoded credentials and secret material.

Why this rule exists
--------------------
The single most common way an AI-built app leaks everything is a key pasted
into a file that ships to the browser or to a public repo. Supabase's
service_role key is the worst case: it bypasses Row Level Security entirely,
so one leaked string is the whole database.

Detection is pattern + entropy, with a placeholder allowlist so that
``process.env.STRIPE_SECRET_KEY`` and ``sk_test_your_key_here`` do not
produce noise. Every hit is redacted in the report.
"""

from __future__ import annotations

import base64
import json
import math
import re
from typing import Iterable

from ..models import Finding, Severity
from ..walker import SourceFile

RULE = "LL-SEC-001"
DOCS = "https://launchlint.dev/rules/secrets"

# (regex, provider label, severity, entropy_floor)
PATTERNS: list[tuple[re.Pattern[str], str, Severity, float]] = [
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), "Anthropic API key", Severity.CRITICAL, 3.0),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}"), "OpenAI API key", Severity.CRITICAL, 3.0),
    (re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{16,}"), "Stripe live secret key", Severity.CRITICAL, 3.0),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id", Severity.CRITICAL, 2.0),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token", Severity.CRITICAL, 3.0),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{50,}\b"), "GitHub fine-grained token", Severity.CRITICAL, 3.0),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key", Severity.HIGH, 2.5),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"), "Slack token", Severity.HIGH, 2.5),
    (re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b"), "SendGrid API key", Severity.HIGH, 2.5),
    (re.compile(r"\bre_[A-Za-z0-9]{20,}_[A-Za-z0-9]{20,}\b"), "Resend API key", Severity.HIGH, 2.5),
    (re.compile(r"\bpcsk_[A-Za-z0-9_]{20,}"), "Paddle API key", Severity.HIGH, 2.5),
    (re.compile(r"\bpolar_(?:oat|pat)_[A-Za-z0-9_\-]{20,}"), "Polar access token", Severity.HIGH, 2.5),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "Private key block", Severity.CRITICAL, 0.0),
    (re.compile(r"\bpostgres(?:ql)?://[^\s:@\"']+:[^\s@\"']+@[^\s\"']+"), "Database URL with password", Severity.CRITICAL, 0.0),
]

# Values that look like secrets but are placeholders / references.
PLACEHOLDER_HINTS = (
    "your_", "your-", "xxx", "changeme", "change_me", "replace", "example",
    "placeholder", "dummy", "todo", "redacted", "****", "<", ">", "${",
    "process.env", "import.meta.env", "os.environ", "getenv", "env(", "env[",
)

GENERIC_ASSIGN = re.compile(
    r"""(?P<name>[A-Za-z0-9_.]{0,40}?(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|pwd)[A-Za-z0-9_]{0,20})"""
    r"""\s*[:=]\s*"""
    r"""(?P<quote>["'`])(?P<value>[^"'`\n]{12,200})(?P=quote)""",
    re.IGNORECASE,
)

SKIP_FILE_PARTS = (
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb",
    ".min.js", ".min.css", "poetry.lock", "Pipfile.lock",
)

# Test fixtures and docs legitimately contain fake keys; downgrade there.
TESTS_HINT = re.compile(r"(^|/)(tests?|__tests__|__fixtures__|fixtures|examples?|docs?)/", re.IGNORECASE)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(hint in lowered for hint in PLACEHOLDER_HINTS)


def redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 12:
        return value[:2] + "*" * max(0, len(value) - 2)
    return f"{value[:6]}…{value[-4:]} ({len(value)} chars)"


# ---------------------------------------------------------------- JWT / keys
def decode_jwt_payload(token: str) -> dict | None:
    """Return the payload of a JWT without verifying it. Never raises."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        payload = parts[1]
        padding = "=" * (-len(payload) % 4)
        raw = base64.urlsafe_b64decode(payload + padding)
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except Exception:  # noqa: BLE001 - never fail a scan on a malformed token
        return None
    return None


JWT_CANDIDATE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{10,}")


def find_supabase_service_role(text: str) -> Iterable[tuple[int, str]]:
    for match in JWT_CANDIDATE.finditer(text):
        token = match.group(0)
        payload = decode_jwt_payload(token)
        if not payload:
            continue
        if payload.get("role") == "service_role":
            yield match.start(), token


def scan(files: list[SourceFile]) -> list[Finding]:
    findings: list[Finding] = []
    for src in files:
        if any(part in src.path for part in SKIP_FILE_PARTS):
            continue
        in_tests = bool(TESTS_HINT.search(src.path))
        findings.extend(_scan_service_role(src, in_tests))
        findings.extend(_scan_patterns(src, in_tests))
        findings.extend(_scan_generic(src, in_tests))
    return findings


def _scan_service_role(src: SourceFile, in_tests: bool) -> list[Finding]:
    out: list[Finding] = []
    for index, token in find_supabase_service_role(src.text):
        line = src.line_of(index)
        out.append(
            Finding(
                rule_id=RULE,
                title="Supabase service_role key in source (RLS bypass)",
                severity=Severity.HIGH if in_tests else Severity.CRITICAL,
                file=src.path,
                line=line,
                evidence=f"JWT payload contains \"role\": \"service_role\" → {redact(token)}",
                impact=(
                    "A service_role key ignores every Row Level Security policy. Anyone who "
                    "reads this string (public repo, browser bundle, screenshot, support ticket) "
                    "can read, edit and delete every row in your database."
                ),
                fix=(
                    "1) Rotate it now: Supabase Dashboard → Project Settings → API → JWT Settings → "
                    "Roll the service_role key.\n"
                    "2) Remove it from this file and load it from the server environment only:\n"
                    "   const admin = createClient(process.env.SUPABASE_URL!, "
                    "process.env.SUPABASE_SERVICE_ROLE_KEY!, { auth: { persistSession: false } });\n"
                    "3) In the client, use only the anon/publishable key and rely on RLS policies."
                ),
                docs=DOCS,
                cwe="CWE-798",
            )
        )
    return out


LOCAL_HOST = re.compile(r"(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])", re.IGNORECASE)


def _is_local_db_url(value: str) -> bool:
    return bool(LOCAL_HOST.search(value)) or "postgres:postgres@" in value


def _scan_patterns(src: SourceFile, in_tests: bool) -> list[Finding]:
    out: list[Finding] = []
    for pattern, label, severity, floor in PATTERNS:
        for match in pattern.finditer(src.text):
            value = match.group(0)
            if looks_like_placeholder(value):
                continue
            if floor and shannon_entropy(value) < floor:
                continue
            local_db = label.startswith("Database URL") and _is_local_db_url(value)
            line = src.line_of(match.start())
            out.append(
                Finding(
                    rule_id=RULE,
                    title=(
                        "Local default database URL in source"
                        if local_db else f"Hardcoded {label}"
                    ),
                    severity=(
                        Severity.LOW if local_db
                        else Severity.MEDIUM if in_tests
                        else severity
                    ),
                    file=src.path,
                    line=line,
                    evidence=redact(value),
                    impact=(
                        "This is the docker-compose default (postgres/postgres on localhost). Not a "
                        "secret, but it is exactly the string people copy into production."
                        if local_db else
                        f"{label} committed in the repository. If this file is ever pushed to a "
                        "public repo, bundled into client JS, or included in a support bundle, the "
                        "credential is usable by anyone who finds it."
                    ),
                    fix=(
                        "Keep it in `.env.local` and use a real secret wherever the app is deployed."
                        if local_db else
                        "Move it to an environment variable and read it on the server only:\n"
                        f"   const value = process.env.{label.upper().replace(' ', '_')};\n"
                        "Add the variable in your host's dashboard (Vercel → Settings → Environment "
                        "Variables), never in a NEXT_PUBLIC_ variable, then rotate the old key."
                    ),
                    docs=DOCS,
                    cwe="CWE-798",
                )
            )
            if len(out) >= 40:
                return out
    return out


def _scan_generic(src: SourceFile, in_tests: bool) -> list[Finding]:
    out: list[Finding] = []
    for match in GENERIC_ASSIGN.finditer(src.text):
        value = match.group("value")
        if looks_like_placeholder(value):
            continue
        # URLs, file paths and template strings are not credentials.
        lowered = value.lower()
        if any(lowered.startswith(p) for p in ("http://", "https://", "/", "./", "../", "data:")):
            continue
        if shannon_entropy(value) < 3.2:
            continue
        if len(set(value)) < 8:
            continue
        # Enum members, constants and self-references are not credentials.
        name = match.group("name")
        if value == name or re.fullmatch(r"[A-Z][A-Z0-9_]*", value):
            continue
        line = src.line_of(match.start("value"))
        out.append(
            Finding(
                rule_id="LL-SEC-002",
                title=f"Possible hardcoded credential in `{name}`",
                severity=Severity.LOW if in_tests else Severity.HIGH,
                file=src.path,
                line=line,
                evidence=f"{name} = {redact(value)}",
                impact=(
                    "A high-entropy literal assigned to a secret-shaped name. This is either a real "
                    "credential or a config value that should not be in source control. Both are "
                    "worth fixing before a launch."
                ),
                fix=(
                    "Load it from the environment instead:\n"
                    f"   const {name} = process.env.{name.upper()};\n"
                    "and add the real value in your hosting provider's env settings."
                ),
                docs=DOCS,
                cwe="CWE-798",
                confidence="medium",
            )
        )
        if len(out) >= 25:
            return out
    return out
