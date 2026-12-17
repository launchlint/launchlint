"""Rule set: Supabase Row Level Security.

Why this rule exists
--------------------
Supabase ships a Postgres database with an HTTP API in front of it. The anon
key is public by design — it is embedded in every browser bundle. What stops
the whole internet from reading your tables is RLS, and RLS is off by default
for tables created through the SQL editor. AI code generators create tables
with `create table` and very often forget the `alter table ... enable row level
security` line, so the app "works" while every row is world-readable.

We parse the migrations that exist in the repo and cross-reference them with
client-side `.from('table')` calls, because "RLS off" only matters for tables
the browser can actually reach.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Finding, Severity
from ..walker import SourceFile

RULE_RLS = "LL-SB-001"
RULE_POLICY = "LL-SB-002"
RULE_CLIENT = "LL-SB-003"
DOCS = "https://launchlint.dev/rules/supabase-rls"

SQL_EXT = re.compile(r"\.sql$", re.IGNORECASE)

CREATE_TABLE = re.compile(
    r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?P<name>[a-zA-Z0-9_\".]+)",
    re.IGNORECASE,
)
ENABLE_RLS = re.compile(
    r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?P<name>[a-zA-Z0-9_\".]+)"
    r"\s+enable\s+row\s+level\s+security",
    re.IGNORECASE,
)
POLICY = re.compile(
    r"create\s+policy\s+(?:if\s+not\s+exists\s+)?(?:\"[^\"]+\"|[a-zA-Z0-9_]+)?\s*"
    r"on\s+(?P<table>[a-zA-Z0-9_\".]+)(?P<body>[^;]*);",
    re.IGNORECASE | re.DOTALL,
)
PERMISSIVE = re.compile(r"\busing\s*\(\s*true\s*\)", re.IGNORECASE)
PERMISSIVE_CHECK = re.compile(r"\bwith\s+check\s*\(\s*true\s*\)", re.IGNORECASE)
POLICY_CMD = re.compile(r"\bfor\s+(all|select|insert|update|delete)\b", re.IGNORECASE)

CLIENT_FROM = re.compile(r"\.from\(\s*['\"`](?P<table>[a-zA-Z0-9_]+)['\"`]\s*\)")

# Table names that are usually meant to be world-readable (a catalogue).
# Readable-by-everyone there is a design decision, not a leak — MEDIUM, with
# wording that says so.
PUBLIC_TABLE = re.compile(
    r"^(?:products?|prices?|plans?|categories|tags?|posts?|articles?|courses?|lessons?|"
    r"faqs?|reviews?|listings?|events?|.*_public|public_.*)$",
    re.IGNORECASE,
)


def _normalize(raw: str) -> str:
    name = raw.strip().strip('"')
    if "." in name:
        schema, _, table = name.rpartition(".")
        schema = schema.strip('"')
        if schema and schema not in ("public", "auth", "storage"):
            return ""
        name = table.strip('"')
    return name


@dataclass
class TableState:
    name: str
    file: str
    line: int
    rls: bool = False


def _line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def scan(files: list[SourceFile], has_supabase: bool) -> list[Finding]:
    findings: list[Finding] = []
    sql_files = [f for f in files if SQL_EXT.search(f.path)]
    tables: dict[str, TableState] = {}
    policy_warnings: list[Finding] = []

    for src in sql_files:
        for match in CREATE_TABLE.finditer(src.text):
            name = _normalize(match.group("name"))
            if not name:
                continue
            # PostgreSQL: `create table x (...)` can be followed by `create table if not exists`
            tables.setdefault(
                name,
                TableState(name=name, file=src.path, line=_line_at(src.text, match.start())),
            )
        for match in ENABLE_RLS.finditer(src.text):
            name = _normalize(match.group("name"))
            if name in tables:
                tables[name].rls = True
            else:
                tables[name] = TableState(
                    name=name, file=src.path, line=_line_at(src.text, match.start()), rls=True
                )

        for match in POLICY.finditer(src.text):
            name = _normalize(match.group("table"))
            body = match.group("body")
            line = _line_at(src.text, match.start())
            cmd_match = POLICY_CMD.search(body)
            cmd = (cmd_match.group(1).lower() if cmd_match else "all")
            open_read = PERMISSIVE.search(body) is not None
            open_write = PERMISSIVE_CHECK.search(body) is not None or (
                open_read and cmd in ("all", "insert", "update", "delete")
            )
            if open_write:
                policy_warnings.append(
                    Finding(
                        rule_id=RULE_POLICY,
                        title=f"Policy on `{name}` allows any visitor to write",
                        severity=Severity.CRITICAL,
                        file=src.path,
                        line=line,
                        evidence=_compact(body),
                        impact=(
                            f"The policy is `{cmd.upper()}` with `true` as its condition. With the "
                            "public anon key, any visitor (or bot) can insert, update or delete rows "
                            f"in `{name}` using your own API."
                        ),
                        fix=(
                            "Scope the policy to the authenticated owner:\n"
                            f"   create policy \"{name}_owner_rw\" on public.{name}\n"
                            "     for all to authenticated\n"
                            "     using (auth.uid() = user_id)\n"
                            "     with check (auth.uid() = user_id);\n"
                            "Add a `user_id uuid not null default auth.uid() references auth.users` "
                            "column if the table has none."
                        ),
                        docs=DOCS,
                        cwe="CWE-284",
                    )
                )
            elif open_read and cmd in ("select", "all"):
                catalogue = bool(PUBLIC_TABLE.match(name))
                policy_warnings.append(
                    Finding(
                        rule_id=RULE_POLICY,
                        title=f"Policy on `{name}` is readable by everyone",
                        severity=Severity.MEDIUM if catalogue else Severity.HIGH,
                        file=src.path,
                        line=line,
                        evidence=_compact(body),
                        impact=(
                            f"`using (true)` means every row of `{name}` is returned to anyone holding "
                            "the public anon key. "
                            + (
                                "For a catalogue table that is usually what you want — just check it "
                                "holds no cost, margin or unpublished rows."
                                if catalogue else
                                "That is correct for a public catalogue and wrong for anything with "
                                "user data, emails, invoices or tokens."
                            )
                        ),
                        fix=(
                            "If the table holds user data, replace the condition:\n"
                            f"   drop policy on public.{name};\n"
                            f"   create policy \"{name}_owner_read\" on public.{name}\n"
                            "     for select to authenticated using (auth.uid() = user_id);"
                        ),
                        docs=DOCS,
                        cwe="CWE-284",
                    )
                )

    # A table reachable from the browser with RLS off is the actual danger.
    client_tables: dict[str, tuple[str, int]] = {}
    for src in files:
        if SQL_EXT.search(src.path):
            continue
        if "'use client'" not in src.text and '"use client"' not in src.text:
            continue
        for match in CLIENT_FROM.finditer(src.text):
            table = match.group("table")
            client_tables.setdefault(table, (src.path, _line_at(src.text, match.start())))

    if not has_supabase:
        # Plain Postgres (Drizzle, Prisma, node-postgres): the browser never holds a
        # database key, so RLS is not the auth boundary and "RLS is off" is not a bug.
        unguarded = [name for name, state in tables.items() if not state.rls]
        if unguarded or policy_warnings:
            findings.append(
                Finding(
                    rule_id="LL-SB-001",
                    title=(
                        "Postgres tables without RLS — informational, this project does not use "
                        "the Supabase client"
                    ),
                    severity=Severity.INFO,
                    file=sql_files[0].path if sql_files else "supabase/",
                    line=1,
                    evidence=(
                        f"{len(unguarded)} table(s) without RLS"
                        + (f", {len(policy_warnings)} permissive polic(ies)" if policy_warnings else "")
                    ),
                    impact=(
                        "With Drizzle/Prisma/psql the database is reached from server code only, so "
                        "access control lives in your API routes, not in RLS. Nothing to fix here — "
                        "listed so the count is not a surprise if this app later exposes PostgREST or "
                        "moves to Supabase."
                    ),
                    fix=(
                        "Keep authorizing every query server-side (e.g. `where eq(users.id, userId)`). "
                        "If you ever expose Supabase/PostgREST to the browser, enable RLS first."
                    ),
                    docs=DOCS,
                    confidence="high",
                )
            )
        return findings

    for name, state in sorted(tables.items()):
        if state.rls:
            continue
        reachable = client_tables.get(name)
        severity = Severity.CRITICAL if reachable else Severity.HIGH
        where = ""
        if reachable:
            where = f" Browser code queries it at {reachable[0]}:{reachable[1]}."
        findings.append(
            Finding(
                rule_id=RULE_CLIENT if reachable else RULE_RLS,
                title=f"Row Level Security is not enabled on `{name}`",
                severity=severity,
                file=state.file,
                line=state.line,
                evidence=f"create table {name} … without a matching `enable row level security`",
                impact=(
                    "RLS off means the anon key (which ships in your browser bundle) can read and "
                    f"write `{name}` through Supabase's REST API, even if your UI never shows it.{where}"
                ),
                fix=(
                    "Add a migration and apply it (Supabase SQL editor or `supabase db push`):\n"
                    f"   alter table public.{name} enable row level security;\n"
                    f"   create policy \"{name}_owner_rw\" on public.{name}\n"
                    "     for all to authenticated\n"
                    "     using (auth.uid() = user_id)\n"
                    "     with check (auth.uid() = user_id);\n"
                    "Then verify with the anon key: `curl \"$SUPABASE_URL/rest/v1/"
                    f"{name}?select=*\" -H \"apikey: $ANON_KEY\"` — it must return `[]` or 401."
                ),
                docs=DOCS,
                cwe="CWE-284",
            )
        )

    findings.extend(policy_warnings)

    if has_supabase and not sql_files:
        findings.append(
            Finding(
                rule_id=RULE_RLS,
                title="Supabase project has no migrations in the repo — table policies unverifiable",
                severity=Severity.INFO,
                file="supabase/",
                line=1,
                evidence="No .sql files found although @supabase/supabase-js is a dependency",
                impact=(
                    "The scanner cannot prove that RLS is on. Tables created through the dashboard "
                    "or the SQL editor live only in the remote project, which is exactly where RLS "
                    "gets forgotten."
                ),
                fix=(
                    "Pull the schema once so the policy state is reviewable:\n"
                    "   npx supabase link --project-ref <ref>\n"
                    "   npx supabase db pull\n"
                    "Then re-run LaunchLint. For every table it reports, run\n"
                    "   select relname, relrowsecurity from pg_class where relkind = 'r';"
                ),
                docs=DOCS,
                confidence="medium",
            )
        )

    return findings


def _compact(body: str) -> str:
    return " ".join(body.split())[:180]
