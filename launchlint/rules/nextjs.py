"""Rule set: Next.js server surface (API routes, route handlers, server actions).

Why this rule exists
--------------------
AI generators happily write `app/api/admin/users/route.ts` that calls the
service-role client and returns everything, with no session check, because the
preview only ever runs while the author is logged in. In production that URL is
public and unauthenticated. The same generator writes raw SQL with a template
literal and `dangerouslySetInnerHTML` around model output.

These are heuristic but high-signal: we look for *absence* of any auth call in
a file that clearly mutates data or sits under an admin-ish path.
"""

from __future__ import annotations

import re

from ..models import Finding, Severity
from ..walker import SourceFile

DOCS = "https://launchlint.dev/rules/nextjs"

ROUTE_FILE = re.compile(
    r"(?:^|/)(?:src/)?app/.*/route\.(?:ts|tsx|js|jsx|mjs)$|(?:^|/)pages/api/.*\.(?:ts|tsx|js|jsx)$"
)
MIDDLEWARE_FILE = re.compile(r"(?:^|/)(?:src/)?middleware\.(?:ts|js)$")

METHOD_EXPORT = re.compile(
    r"export\s+(?:async\s+)?(?:function|const|let|var)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
)
SERVER_ACTION_FILE = re.compile(r"""['"]use server['"]""")
CLIENT_DIRECTIVE = re.compile(r"""['"]use client['"]""")

AUTH_SIGNALS = (
    "getServerSession",
    "auth()",
    "requireAuth",
    "requireUser",
    "requireSession",
    "withAuth",
    "withUser",
    "getUser(",
    "auth.getUser",
    "getSession(",
    "verifyToken",
    "verifyJwt",
    "jwtVerify",
    "clerkClient",
    "currentUser(",
    "createServerClient",
    "getToken(",
    "isAuthenticated",
    "checkAuth",
    "ensureUser",
    "supabase.auth",
    "next-auth",
    "await auth",
    "constructEvent",
    "verifyWebhook",
    "webhookSignature",
    "svix",
)

# `getSession()` alone in a route handler is a cookie read; it is a weak signal
# but still better than nothing, so we track it separately.
STRONG_AUTH = tuple(s for s in AUTH_SIGNALS if s not in ("getSession(", "supabase.auth"))

ADMINISH = re.compile(
    r"(?:^|/)(?:admin|internal|private|staff|backoffice|dashboard|manage|debug|billing|users?)(?:/|\.)",
    re.IGNORECASE,
)

# Endpoints that are supposed to be open. We still list them, but at LOW, so a
# 40-route app does not drown in "public newsletter route has no auth".
PUBLIC_HINTS = re.compile(
    r"(?:^|/)(?:auth|login|logout|signup|sign-in|sign-up|register|callback|webhook|webhooks|"
    r"newsletter|subscribe|waitlist|contact|lead|leads|feedback|public|health|ping|og|sitemap)(?:/|\.)",
    re.IGNORECASE,
)

SQL_TEMPLATE = re.compile(
    r"(?:query|execute|raw|sql|rpc)\s*\(\s*`[^`]*\$\{", re.IGNORECASE | re.DOTALL
)
SQL_CONCAT = re.compile(
    r"(?:query|execute|raw)\s*\(\s*['\"][^'\"]*(?:select|insert|update|delete)\b[^'\"]*['\"]\s*\+",
    re.IGNORECASE,
)
JWT_DECODE = re.compile(r"\b(?:jwt|jsonwebtoken)\.decode\s*\(", re.IGNORECASE)
DANGEROUS_HTML = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!['\"`])")
CORS_STAR = re.compile(
    r"['\"]Access-Control-Allow-Origin['\"]\s*,\s*['\"]\*['\"]|"
    r"Access-Control-Allow-Origin\s*:\s*['\"]\*['\"]",
    re.IGNORECASE,
)


def _line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def scan(files: list[SourceFile], has_next: bool) -> list[Finding]:
    findings: list[Finding] = []
    if not has_next:
        return findings

    middleware_protects = _middleware_matcher(files)

    for src in files:
        if not ROUTE_FILE.search(src.path):
            continue
        findings.extend(_check_route(src, middleware_protects))

    for src in files:
        findings.extend(_check_dangerous_patterns(src))

    return findings


def _middleware_matcher(files: list[SourceFile]) -> bool:
    for src in files:
        if MIDDLEWARE_FILE.search(src.path) and len(src.text) > 80:
            return True
    return False


def _check_route(src: SourceFile, middleware: bool) -> list[Finding]:
    out: list[Finding] = []
    methods = [m.group(1) for m in METHOD_EXPORT.finditer(src.text)]
    if not methods:
        return out

    text = src.text
    has_strong = any(signal in text for signal in STRONG_AUTH)
    has_any = has_strong or any(signal in text for signal in AUTH_SIGNALS)
    mutating = [m for m in methods if m in ("POST", "PUT", "PATCH", "DELETE")]
    adminish = bool(ADMINISH.search(src.path))

    if has_strong:
        return out

    if adminish:
        out.append(
            Finding(
                rule_id="LL-NXT-001",
                title="Admin-style endpoint has no session check",
                severity=Severity.CRITICAL,
                file=src.path,
                line=_line_at(text, METHOD_EXPORT.search(text).start()),
                evidence=f"exports {', '.join(methods)} with no auth call "
                f"({'getSession() only' if has_any else 'none'})",
                impact=(
                    "Any visitor who guesses or finds this URL can call it. If it uses a "
                    "service-role Supabase client, that means full read/write on the database "
                    "without logging in."
                ),
                fix=(
                    "Guard every method at the top of the handler:\n"
                    "   import { createClient } from '@/lib/supabase/server'\n\n"
                    "   export async function GET() {\n"
                    "     const supabase = await createClient()\n"
                    "     const { data: { user } } = await supabase.auth.getUser()\n"
                    "     if (!user) return Response.json({ error: 'unauthorized' }, { status: 401 })\n"
                    "     const { data: profile } = await supabase.from('profiles')\n"
                    "       .select('role').eq('id', user.id).single()\n"
                    "     if (profile?.role !== 'admin') {\n"
                    "       return Response.json({ error: 'forbidden' }, { status: 403 })\n"
                    "     }\n"
                    "     // ...handler body\n"
                    "   }\n"
                    "Check the role server-side — hiding the button in the UI is not authorization."
                ),
                docs=DOCS,
                cwe="CWE-306",
            )
        )
        return out

    if mutating:
        public_ish = bool(PUBLIC_HINTS.search(src.path))
        out.append(
            Finding(
                rule_id="LL-NXT-002",
                title=(
                    f"Public-looking endpoint ({', '.join(mutating)}) has no auth check — confirm this is intended"
                    if public_ish else
                    f"State-changing endpoint ({', '.join(mutating)}) without an auth check"
                ),
                severity=(
                    Severity.LOW if public_ish
                    else Severity.HIGH if not middleware
                    else Severity.MEDIUM
                ),
                file=src.path,
                line=_line_at(text, METHOD_EXPORT.search(text).start()),
                evidence=f"exports {', '.join(methods)}; no session/user lookup found",
                impact=(
                    "Writes protected only by the UI. Anyone can POST to this route directly and "
                    "create/update/delete data" + (
                        ". The path looks intentionally public (signup, newsletter, webhook), so "
                        "treat this as a reminder: rate-limit it and validate every field."
                        if public_ish else
                        ". A middleware file exists, so this may already be covered — verify its "
                        "matcher includes this path."
                        if middleware else "."
                    )
                ),
                fix=(
                    "Add a session check before touching data:\n"
                    "   const supabase = await createClient()\n"
                    "   const { data: { user } } = await supabase.auth.getUser()\n"
                    "   if (!user) return new Response('unauthorized', { status: 401 })\n"
                    "If the route is meant to be public (webhook), verify the provider signature "
                    "instead (e.g. Stripe: `stripe.webhooks.constructEvent(body, sig, secret)`)."
                ),
                docs=DOCS,
                cwe="CWE-306",
            )
        )
    return out


def _check_dangerous_patterns(src: SourceFile) -> list[Finding]:
    out: list[Finding] = []
    text = src.text

    for match in SQL_TEMPLATE.finditer(text):
        out.append(
            Finding(
                rule_id="LL-SQL-001",
                title="SQL built from a template literal (injection risk)",
                severity=Severity.HIGH,
                file=src.path,
                line=_line_at(text, match.start()),
                evidence=" ".join(match.group(0).split())[:140],
                impact=(
                    "Interpolated values become SQL. A user id of `1 or 1=1` or a crafted string can "
                    "read other users' rows, and with the service role, the whole database."
                ),
                fix=(
                    "Use parameters instead of string building:\n"
                    "   const { data } = await supabase.from('orders').select('*')\n"
                    "     .eq('user_id', userId)                 // built-in query builder\n"
                    "   // or, for raw SQL:\n"
                    "   await sql`select * from orders where user_id = ${userId}`  // tagged template\n"
                    "Never concatenate user input into a query string."
                ),
                docs=DOCS,
                cwe="CWE-89",
            )
        )

    if SQL_CONCAT.search(text):
        match = SQL_CONCAT.search(text)
        out.append(
            Finding(
                rule_id="LL-SQL-001",
                title="SQL built by string concatenation (injection risk)",
                severity=Severity.HIGH,
                file=src.path,
                line=_line_at(text, match.start()),
                evidence=" ".join(match.group(0).split())[:140],
                impact="User-controlled input concatenated into SQL lets an attacker change the query.",
                fix="Switch to parameterized queries (`$1` / query builder / tagged template).",
                docs=DOCS,
                cwe="CWE-89",
            )
        )

    for match in JWT_DECODE.finditer(text):
        snippet = text[match.start(): match.start() + 120]
        if "verify" in snippet:
            continue
        out.append(
            Finding(
                rule_id="LL-AUTH-001",
                title="JWT decoded without signature verification",
                severity=Severity.CRITICAL,
                file=src.path,
                line=_line_at(text, match.start()),
                evidence=" ".join(snippet.split())[:120],
                impact=(
                    "`decode()` only base64-decodes. Anyone can hand you a token claiming to be "
                    "another user (or an admin) and this code will believe it."
                ),
                fix=(
                    "Verify the signature and expiry:\n"
                    "   const payload = await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET!))\n"
                    "   // or let your auth library do it:\n"
                    "   const { data: { user } } = await supabase.auth.getUser(token)\n"
                    "Never trust a decoded payload you did not verify."
                ),
                docs=DOCS,
                cwe="CWE-347",
            )
        )

    for match in DANGEROUS_HTML.finditer(text):
        out.append(
            Finding(
                rule_id="LL-XSS-001",
                title="dangerouslySetInnerHTML with a non-literal value",
                severity=Severity.MEDIUM,
                file=src.path,
                line=_line_at(text, match.start()),
                evidence=" ".join(text[match.start(): match.start() + 100].split()),
                impact=(
                    "If the value contains model output, user content or a markdown render without "
                    "sanitising, a crafted string runs script in your users' sessions."
                ),
                fix=(
                    "Sanitise before rendering:\n"
                    "   import DOMPurify from 'isomorphic-dompurify'\n"
                    "   <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />"
                ),
                docs=DOCS,
                cwe="CWE-79",
            )
        )

    for match in CORS_STAR.finditer(text):
        out.append(
            Finding(
                rule_id="LL-CFG-001",
                title="Access-Control-Allow-Origin: * on a server route",
                severity=Severity.MEDIUM,
                file=src.path,
                line=_line_at(text, match.start()),
                evidence=" ".join(text[match.start(): match.start() + 80].split()),
                impact=(
                    "Any website can call this endpoint from a visitor's browser. Fine for a public "
                    "read API, dangerous for anything authenticated or rate-limited."
                ),
                fix=(
                    "Allowlist your own origin:\n"
                    "   const origin = req.headers.get('origin') ?? ''\n"
                    "   const ok = origin === process.env.APP_URL\n"
                    "   headers.set('Access-Control-Allow-Origin', ok ? origin : 'null')"
                ),
                docs=DOCS,
                cwe="CWE-942",
            )
        )
    return out
