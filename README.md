# LaunchLint

**Pre-launch security audit for apps built with AI (Lovable, Bolt, Replit, Cursor, v0, Supabase).**
One command reads your repository and tells you what an attacker would find in the first ten minutes — with the patch to paste.

```
$ launchlint scan . --format md -o report.md

  LaunchLint · 53 files · 118 ms
  stack: Next.js, Stripe, Supabase

   DO NOT LAUNCH   score 18/100
  CRITICAL 3  HIGH 4  MEDIUM 2  LOW 1  INFO 0
```

> LaunchLint is a self-check, **not** a penetration test or a security certification. See [Scope and honesty](#scope-and-honesty).
>
> Landing page: https://launchlint.pages.dev/ (mirror: https://launchlint.github.io/launchlint/) · Source: https://github.com/launchlint/launchlint

---

## Why this exists

AI builders generate working software faster than anyone reviewed it. The same four mistakes show up in almost every AI-built app that takes money:

| # | What is wrong | What it costs |
|---|---|---|
| 1 | Supabase **RLS off** on a table the browser can reach | the whole table is world-readable through the public anon key |
| 2 | **service_role** key or Stripe live key in source / `NEXT_PUBLIC_` | full database or live payments, from one string |
| 3 | `/api/admin/*` handler with **no session check** | the admin panel, for anyone who guesses the URL |
| 4 | **Vulnerable Next.js** and friends | middleware auth bypass (CVE-2025-29927) and similar |

LaunchLint checks exactly these, plus the SQL/XSS/JWT mistakes that ride along, and writes the fix next to the finding.

## Install and run

Zero dependencies, Python 3.10+, no install step:

```bash
git clone https://github.com/launchlint/launchlint.git   # or copy the folder
python3 launchlint.py scan /path/to/your/app
```

Common invocations:

```bash
# human-readable summary with colour
python3 launchlint.py scan .

# a report you can send to a client or paste into a ticket
python3 launchlint.py scan . --format md -o launchlint-report.md

# CI gate: fail the build on critical/high, with live CVE data
python3 launchlint.py scan . --online --fail-on high

# SARIF for GitHub code scanning
python3 launchlint.py scan . --format sarif -o launchlint.sarif

# only the fast rules, skip dependency checks
python3 launchlint.py scan . --rules secrets,supabase,nextjs

# list rule sets
python3 launchlint.py rules
```

Exit codes: `0` under threshold, `2` findings at/above `--fail-on`, `3` usage error.

## What it checks

| Rule | Severity | What it catches |
|---|---|---|
| `LL-SEC-001` | critical | OpenAI/Anthropic/Stripe/AWS/GitHub/Google/Slack/Resend keys, private key blocks, DB URLs with passwords, **and any JWT whose payload says `"role": "service_role"`** (decoded, not pattern-matched) |
| `LL-SEC-002` | high | high-entropy literals assigned to secret-shaped names (entropy + allowlist, so `process.env.X` and `sk_test_***` stay quiet) |
| `LL-ENV-001` | critical | a real `.env` in the tree that `.gitignore` does not cover |
| `LL-ENV-002` | critical | `NEXT_PUBLIC_*SERVICE_ROLE*` / `*SECRET*` — variables Next.js inlines into client JS |
| `LL-ENV-003` | high | `.env.example` holding something that is not a placeholder |
| `LL-ENV-004` | medium | a `'use client'` file reading a server-only env var (silently `undefined` in production) |
| `LL-SB-001` | high | table created in a SQL migration with no `enable row level security` |
| `LL-SB-002` | critical/high | `using (true)` / `with check (true)` policies — write-open is critical, read-open is high (medium for catalogue tables such as `products`) |
| `LL-SB-003` | critical | **RLS off on a table a client component actually queries** (the cross-reference that matters) |
| `LL-NXT-001` | critical | admin-ish route handler (`admin`, `billing`, `users`, `internal`…) exporting any method without a session check |
| `LL-NXT-002` | high | state-changing handler with no auth — downgraded to low for `webhook`, `newsletter`, `auth`, `callback` paths, and to medium when a `middleware.ts` exists |
| `LL-AUTH-001` | critical | `jwt.decode()` without verification |
| `LL-SQL-001` | high | SQL built from a template literal or string concatenation |
| `LL-XSS-001` | medium | `dangerouslySetInnerHTML` with a non-literal value |
| `LL-CFG-001` | medium | `Access-Control-Allow-Origin: *` on a server route |
| `LL-DEP-001` | critical→medium | known-vulnerable dependency: curated offline snapshot **plus live OSV.dev** (`--online`) |
| `LL-DEP-002` / `003` | low / medium | unpinned versions, no committed lockfile |

Rules run on their own: `--rules secrets,supabase`.

## Design decisions worth knowing

- **Read-only.** It never executes your project, never installs packages, and sends nothing anywhere unless you pass `--online` (which posts package names and versions to `api.osv.dev` — no code, no paths).
- **A rule that crashes is reported, not hidden.** `Scan notes` lists what failed; a report that silently skipped a rule is worse than one that admits it.
- **Duplicates are collapsed.** A `schema.sql` copied into `supabase/migrations/` produces one finding, not two.
- **No RLS noise on plain Postgres.** If the project does not use the Supabase client (Drizzle/Prisma/psql), RLS is not the auth boundary, so those findings become a single informational note instead of five high-severity false alarms.
- **The report names the file and the line**, and every fix is a code block you can paste. That is the product; "you have 12 issues" is not.
- **Secrets are redacted** in output (`sk-liv…H8jK (56 chars)`), so a report can be pasted into a chat or a ticket without leaking the key it warns about.

## In CI

`.github/workflows/launchlint.yml` (also see `action.yml`):

```yaml
name: launchlint
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: python3 launchlint.py scan . --online --fail-on high --format md -o launchlint-report.md
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: launchlint-report, path: launchlint-report.md }
```

For GitHub code scanning, add `--format sarif -o launchlint.sarif` and upload with `github/codeql-action/upload-sarif`.

## Validation

Run against real public repositories on 2026-12-17 (shallow clones, no writes):

| Repository | Files | Verdict | Notable result |
|---|---|---|---|
| `leerob/next-saas-starter` (Drizzle + Stripe) | 53 | CLEAR 99/100 | no false criticals; one low note about the docker-compose DB URL |
| `vercel/nextjs-subscription-payments` (Supabase + Stripe) | 75 | DO NOT LAUNCH | real: `next@14.2.3` (CVE-2025-29927 middleware auth bypass); 2 medium catalogue policies |
| `fixtures/vulnerable-saas` (regression fixture) | 10 | DO NOT LAUNCH 0/100 | 11 critical, 5 high — every rule fires |
| `fixtures/clean-saas` (regression fixture) | 10 | CLEAR 100/100 | no critical/high |

`python3 -m unittest discover -s tests` — 35 tests, including "a signature-verified Stripe webhook must not be reported" and "an anon JWT must not be reported as a service key".

## Scope and honesty

LaunchLint reads files. It cannot see:

- policies that exist only in the hosted Supabase dashboard (unless the schema is committed — run `supabase db link && supabase db pull` first, and the scanner will say so);
- Stripe/DNS/provider settings, server configuration, runtime behaviour, business-logic authorization;
- anything behind authentication, or in a private repo you did not point it at.

It is **not** a penetration test, not a SOC 2 / EAA / ISO certificate, and not a guarantee. A clean report means "the four mistakes that sink most AI launches were not found in these files".

Handling of scanned code: nothing is uploaded; `--online` sends only `{package, version}` pairs to OSV.

## Licence

Code in this folder: MIT for the `launchlint` engine (personal and commercial use), see `LICENSE`. Rule reports generated for a client are the client's.
