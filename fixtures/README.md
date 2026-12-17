# Test fixtures

Two synthetic Next.js + Supabase apps used as the regression baseline.

| Fixture | Expected verdict | Purpose |
|---|---|---|
| `vulnerable-saas/` | DO NOT LAUNCH (11 critical / 5 high) | every rule must fire at least once |
| `clean-saas/` | CLEAR (1 info) | no false positives on a correctly built app |

**The credentials in these files are fake.** They match real formats on purpose (Stripe
`sk_live_…`, OpenAI `sk-proj-…`, a Supabase JWT whose payload says `"role": "service_role"`)
so the pattern and JWT-decode paths are exercised. None of them are valid keys and none were
ever live. If a secret scanner flags this directory, add it to that scanner's ignore list —
`launchlint` itself redacts every hit it reports.

Run them:

```bash
python3 launchlint.py scan fixtures/vulnerable-saas
python3 launchlint.py scan fixtures/clean-saas
```
