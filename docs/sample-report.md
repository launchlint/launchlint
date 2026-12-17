# LaunchLint report

- **Target**: `invoice-pilot (demo app)`
- **Scanned**: 2026-12-17 16:31 UTC · 10 files · 7 ms
- **Detected stack**: Next.js, Stripe, Supabase
- **Verdict**: **DO NOT LAUNCH** · launch-readiness 0/100

| Severity | Count |
| --- | --- |
| CRITICAL | 11 |
| HIGH | 5 |
| MEDIUM | 2 |
| LOW | 0 |
| INFO | 0 |

## Fix these first

1. **CRITICAL** — Env file `.env` is not covered by .gitignore (`.env:1`)
2. **CRITICAL** — Secret-shaped value is exposed to the browser via `NEXT_PUBLIC_SUPABASE_SERVICE_KEY` (`.env:4`)
3. **CRITICAL** — Supabase service_role key in source (RLS bypass) (`.env:4`)
4. **CRITICAL** — Hardcoded Stripe live secret key (`.env:5`)
5. **CRITICAL** — Hardcoded OpenAI API key (`.env:6`)

## Findings

### CRITICAL · Env file `.env` is not covered by .gitignore

- **Rule**: `LL-ENV-001` · **CWE**: CWE-538
- **Where**: `.env:1`

**Evidence**  
`5 keys, 4 non-placeholder values`

**Why it matters**  
One `git add -A` publishes every key in this file. Most leaks of this type are found by scrapers within hours, and a Supabase service key or Stripe live key costs money immediately.

**Fix**

```
Add to `.gitignore` and untrack it:
   .env
   .env*.local
   git rm --cached .env
If it was ever pushed, rotate the keys — deleting the commit does not remove them from clones, forks or caches.
```

Rule reference: https://launchlint.dev/rules/env

### CRITICAL · Secret-shaped value is exposed to the browser via `NEXT_PUBLIC_SUPABASE_SERVICE_KEY`

- **Rule**: `LL-ENV-002` · **CWE**: CWE-200
- **Where**: `.env:4`

**Evidence**  
`NEXT_PUBLIC_SUPABASE_SERVICE_KEY — NEXT_PUBLIC_ variables are inlined into client JS`

**Why it matters**  
Everything prefixed NEXT_PUBLIC_ is compiled into the JavaScript that visitors download. Naming a service key this way publishes it on your landing page.

**Fix**

```
Rename it without the prefix and read it only on the server:
   SUPABASE_SERVICE_KEY=...   # server-only
For Supabase, the browser may only ever hold the anon key (`NEXT_PUBLIC_SUPABASE_ANON_KEY`).
```

Rule reference: https://launchlint.dev/rules/env

### CRITICAL · Supabase service_role key in source (RLS bypass)

- **Rule**: `LL-SEC-001` · **CWE**: CWE-798
- **Where**: `.env:4`

**Evidence**  
`JWT payload contains "role": "service_role" → eyJhbG…M3nO (207 chars)`

**Why it matters**  
A service_role key ignores every Row Level Security policy. Anyone who reads this string (public repo, browser bundle, screenshot, support ticket) can read, edit and delete every row in your database.

**Fix**

```
1) Rotate it now: Supabase Dashboard → Project Settings → API → JWT Settings → Roll the service_role key.
2) Remove it from this file and load it from the server environment only:
   const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, { auth: { persistSession: false } });
3) In the client, use only the anon/publishable key and rely on RLS policies.
```

Rule reference: https://launchlint.dev/rules/secrets

### CRITICAL · Hardcoded Stripe live secret key

- **Rule**: `LL-SEC-001` · **CWE**: CWE-798
- **Where**: `.env:5`

**Evidence**  
`sk_liv…H8jK (56 chars)`

**Why it matters**  
Stripe live secret key committed in the repository. If this file is ever pushed to a public repo, bundled into client JS, or included in a support bundle, the credential is usable by anyone who finds it.

**Fix**

```
Move it to an environment variable and read it on the server only:
   const value = process.env.STRIPE_LIVE_SECRET_KEY;
Add the variable in your host's dashboard (Vercel → Settings → Environment Variables), never in a NEXT_PUBLIC_ variable, then rotate the old key.
```

Rule reference: https://launchlint.dev/rules/secrets

### CRITICAL · Hardcoded OpenAI API key

- **Rule**: `LL-SEC-001` · **CWE**: CWE-798
- **Where**: `.env:6`

**Evidence**  
`sk-pro…S9tU (52 chars)`

**Why it matters**  
OpenAI API key committed in the repository. If this file is ever pushed to a public repo, bundled into client JS, or included in a support bundle, the credential is usable by anyone who finds it.

**Fix**

```
Move it to an environment variable and read it on the server only:
   const value = process.env.OPENAI_API_KEY;
Add the variable in your host's dashboard (Vercel → Settings → Environment Variables), never in a NEXT_PUBLIC_ variable, then rotate the old key.
```

Rule reference: https://launchlint.dev/rules/secrets

### CRITICAL · Admin-style endpoint has no session check

- **Rule**: `LL-NXT-001` · **CWE**: CWE-306
- **Where**: `app/api/admin/users/route.ts:4`

**Evidence**  
`exports GET, DELETE with no auth call (none)`

**Why it matters**  
Any visitor who guesses or finds this URL can call it. If it uses a service-role Supabase client, that means full read/write on the database without logging in.

**Fix**

```
Guard every method at the top of the handler:
   import { createClient } from '@/lib/supabase/server'

   export async function GET() {
     const supabase = await createClient()
     const { data: { user } } = await supabase.auth.getUser()
     if (!user) return Response.json({ error: 'unauthorized' }, { status: 401 })
     const { data: profile } = await supabase.from('profiles')
       .select('role').eq('id', user.id).single()
     if (profile?.role !== 'admin') {
       return Response.json({ error: 'forbidden' }, { status: 403 })
     }
     // ...handler body
   }
Check the role server-side — hiding the button in the UI is not authorization.
```

Rule reference: https://launchlint.dev/rules/nextjs

### CRITICAL · JWT decoded without signature verification

- **Rule**: `LL-AUTH-001` · **CWE**: CWE-347
- **Where**: `lib/db.ts:11`

**Evidence**  
`jwt.decode(token) return decoded as { sub: string } }`

**Why it matters**  
`decode()` only base64-decodes. Anyone can hand you a token claiming to be another user (or an admin) and this code will believe it.

**Fix**

```
Verify the signature and expiry:
   const payload = await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET!))
   // or let your auth library do it:
   const { data: { user } } = await supabase.auth.getUser(token)
Never trust a decoded payload you did not verify.
```

Rule reference: https://launchlint.dev/rules/nextjs

### CRITICAL · Vulnerable dependency: next@14.2.3 (CVE-2025-29927)

- **Rule**: `LL-DEP-001` · **CWE**: CWE-1104
- **Where**: `package.json:9`

**Evidence**  
`next 14.2.3 < 14.2.25`

**Why it matters**  
Middleware authorization bypass via x-middleware-subrequest header This version is inside the affected range.

**Fix**

```
Upgrade to next@14.2.25+.
   npm install next@14.2.25
   npm audit --omit=dev
```

Rule reference: https://launchlint.dev/rules/dependencies

### CRITICAL · Vulnerable dependency: jsonwebtoken@8.5.1 (CVE-2022-23529)

- **Rule**: `LL-DEP-001` · **CWE**: CWE-1104
- **Where**: `package.json:11`

**Evidence**  
`jsonwebtoken 8.5.1 < 9.0.0`

**Why it matters**  
verify() accepts attacker-controlled key material This version is inside the affected range.

**Fix**

```
Upgrade to jsonwebtoken@9+ and always pass algorithms: ['HS256'].
   npm install jsonwebtoken@9.0.0
   npm audit --omit=dev
```

Rule reference: https://launchlint.dev/rules/dependencies

### CRITICAL · Row Level Security is not enabled on `invoices`

- **Rule**: `LL-SB-003` · **CWE**: CWE-284
- **Where**: `supabase/migrations/0001_init.sql:8`

**Evidence**  
`create table invoices … without a matching `enable row level security``

**Why it matters**  
RLS off means the anon key (which ships in your browser bundle) can read and write `invoices` through Supabase's REST API, even if your UI never shows it. Browser code queries it at app/dashboard/page.tsx:17.

**Fix**

```
Add a migration and apply it (Supabase SQL editor or `supabase db push`):
   alter table public.invoices enable row level security;
   create policy "invoices_owner_rw" on public.invoices
     for all to authenticated
     using (auth.uid() = user_id)
     with check (auth.uid() = user_id);
Then verify with the anon key: `curl "$SUPABASE_URL/rest/v1/invoices?select=*" -H "apikey: $ANON_KEY"` — it must return `[]` or 401.
```

Rule reference: https://launchlint.dev/rules/supabase-rls

### CRITICAL · Policy on `invoices` allows any visitor to write

- **Rule**: `LL-SB-002` · **CWE**: CWE-284
- **Where**: `supabase/migrations/0001_init.sql:22`

**Evidence**  
`for all using (true) with check (true)`

**Why it matters**  
The policy is `ALL` with `true` as its condition. With the public anon key, any visitor (or bot) can insert, update or delete rows in `invoices` using your own API.

**Fix**

```
Scope the policy to the authenticated owner:
   create policy "invoices_owner_rw" on public.invoices
     for all to authenticated
     using (auth.uid() = user_id)
     with check (auth.uid() = user_id);
Add a `user_id uuid not null default auth.uid() references auth.users` column if the table has none.
```

Rule reference: https://launchlint.dev/rules/supabase-rls

### HIGH · State-changing endpoint (POST) without an auth check

- **Rule**: `LL-NXT-002` · **CWE**: CWE-306
- **Where**: `app/api/invoices/route.ts:4`

**Evidence**  
`exports POST; no session/user lookup found`

**Why it matters**  
Writes protected only by the UI. Anyone can POST to this route directly and create/update/delete data.

**Fix**

```
Add a session check before touching data:
   const supabase = await createClient()
   const { data: { user } } = await supabase.auth.getUser()
   if (!user) return new Response('unauthorized', { status: 401 })
If the route is meant to be public (webhook), verify the provider signature instead (e.g. Stripe: `stripe.webhooks.constructEvent(body, sig, secret)`).
```

Rule reference: https://launchlint.dev/rules/nextjs

### HIGH · SQL built from a template literal (injection risk)

- **Rule**: `LL-SQL-001` · **CWE**: CWE-89
- **Where**: `lib/search.ts:2`

**Evidence**  
`query(`select * from invoices where email like '%${`

**Why it matters**  
Interpolated values become SQL. A user id of `1 or 1=1` or a crafted string can read other users' rows, and with the service role, the whole database.

**Fix**

```
Use parameters instead of string building:
   const { data } = await supabase.from('orders').select('*')
     .eq('user_id', userId)                 // built-in query builder
   // or, for raw SQL:
   await sql`select * from orders where user_id = ${userId}`  // tagged template
Never concatenate user input into a query string.
```

Rule reference: https://launchlint.dev/rules/nextjs

### HIGH · SQL built by string concatenation (injection risk)

- **Rule**: `LL-SQL-001` · **CWE**: CWE-89
- **Where**: `lib/search.ts:7`

**Evidence**  
`query('select * from invoices where id = ' +`

**Why it matters**  
User-controlled input concatenated into SQL lets an attacker change the query.

**Fix**

```
Switch to parameterized queries (`$1` / query builder / tagged template).
```

Rule reference: https://launchlint.dev/rules/nextjs

### HIGH · Vulnerable dependency: lodash@4.17.20 (CVE-2021-23337)

- **Rule**: `LL-DEP-001` · **CWE**: CWE-1104
- **Where**: `package.json:12`

**Evidence**  
`lodash 4.17.20 < 4.17.21`

**Why it matters**  
Command injection in template This version is inside the affected range.

**Fix**

```
Upgrade to lodash@4.17.21+.
   npm install lodash@4.17.21
   npm audit --omit=dev
```

Rule reference: https://launchlint.dev/rules/dependencies

### HIGH · Policy on `profiles` is readable by everyone

- **Rule**: `LL-SB-002` · **CWE**: CWE-284
- **Where**: `supabase/migrations/0001_init.sql:17`

**Evidence**  
`for select using (true)`

**Why it matters**  
`using (true)` means every row of `profiles` is returned to anyone holding the public anon key. That is correct for a public catalogue and wrong for anything with user data, emails, invoices or tokens.

**Fix**

```
If the table holds user data, replace the condition:
   drop policy on public.profiles;
   create policy "profiles_owner_read" on public.profiles
     for select to authenticated using (auth.uid() = user_id);
```

Rule reference: https://launchlint.dev/rules/supabase-rls

### MEDIUM · dangerouslySetInnerHTML with a non-literal value

- **Rule**: `LL-XSS-001` · **CWE**: CWE-79
- **Where**: `app/dashboard/page.tsx:25`

**Evidence**  
`dangerouslySetInnerHTML={{ __html: html }} /> <ul>{rows.map((r) => <li key={r.id}>{r.amount_ce`

**Why it matters**  
If the value contains model output, user content or a markdown render without sanitising, a crafted string runs script in your users' sessions.

**Fix**

```
Sanitise before rendering:
   import DOMPurify from 'isomorphic-dompurify'
   <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
```

Rule reference: https://launchlint.dev/rules/nextjs

### MEDIUM · No lockfile committed

- **Rule**: `LL-DEP-003`
- **Where**: `package.json:1`

**Evidence**  
`package.json exists but package-lock.json / pnpm-lock.yaml / yarn.lock does not`

**Why it matters**  
Without a lockfile, a deploy (or a CVE fix) installs different transitive versions than you tested. It is also impossible to scan what actually runs.

**Fix**

```
Run `npm install` and commit package-lock.json (or use pnpm and commit pnpm-lock.yaml).
```

Rule reference: https://launchlint.dev/rules/dependencies

---

_LaunchLint is an automated self-check, not a penetration test, not a security certification, and not a guarantee. It reads the files you point it at; anything living only in a hosted dashboard (Supabase table policies, Stripe webhook secrets, DNS) is outside its reach unless the schema is committed._
