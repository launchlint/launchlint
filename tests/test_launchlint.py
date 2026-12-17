"""Test suite for LaunchLint (stdlib unittest, no external deps).

    python3 -m unittest discover -s tests -v

The two fixture apps are the regression baseline:
  fixtures/vulnerable-saas  → must keep producing the same critical set
  fixtures/clean-saas       → must stay free of critical/high findings
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from launchlint.engine import scan  # noqa: E402
from launchlint.models import Severity  # noqa: E402
from launchlint.report import render_json, render_markdown, render_sarif  # noqa: E402
from launchlint.rules import secrets  # noqa: E402
from launchlint.rules.deps import _cmp, parse_version  # noqa: E402
from launchlint.walker import iter_files  # noqa: E402

VULNERABLE = os.path.join(ROOT, "fixtures", "vulnerable-saas")
CLEAN = os.path.join(ROOT, "fixtures", "clean-saas")


def _b64(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def make_service_jwt(role: str = "service_role") -> str:
    header = _b64({"alg": "HS256", "typ": "JWT"})
    payload = _b64({"iss": "supabase", "ref": "test", "role": role, "iat": 1766000000})
    return f"{header}.{payload}.signaturepart1234567890"


class TestVulnerableFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(VULNERABLE)
        cls.rule_ids = {f.rule_id for f in cls.result.findings}

    def test_verdict_blocks_launch(self):
        self.assertEqual(self.result.verdict(), "DO NOT LAUNCH")
        self.assertEqual(self.result.score(), 0)

    def test_detects_exposed_service_role_key(self):
        titles = [f.title for f in self.result.findings if f.rule_id == "LL-SEC-001"]
        self.assertTrue(any("service_role" in t for t in titles), titles)

    def test_detects_stripe_and_openai_keys(self):
        titles = " ".join(f.title for f in self.result.findings)
        self.assertIn("Stripe live secret key", titles)
        self.assertIn("OpenAI API key", titles)

    def test_detects_env_not_ignored(self):
        findings = [f for f in self.result.findings if f.rule_id == "LL-ENV-001"]
        self.assertTrue(findings)
        self.assertEqual(findings[0].severity, Severity.CRITICAL)

    def test_detects_next_public_secret(self):
        findings = [f for f in self.result.findings if f.rule_id == "LL-ENV-002"]
        self.assertTrue(findings)
        self.assertIn("NEXT_PUBLIC_SUPABASE_SERVICE_KEY", findings[0].title)

    def test_detects_rls_gap_reachable_from_client(self):
        findings = [f for f in self.result.findings if f.rule_id == "LL-SB-003"]
        self.assertTrue(findings, "invoices is queried from a client component with RLS off")
        self.assertIn("invoices", findings[0].title)

    def test_detects_permissive_write_policy(self):
        findings = [f for f in self.result.findings if f.rule_id == "LL-SB-002"]
        self.assertTrue(any("write" in f.title for f in findings))

    def test_detects_unauthenticated_admin_route(self):
        findings = [f for f in self.result.findings if f.rule_id == "LL-NXT-001"]
        self.assertTrue(findings)
        self.assertIn("admin", findings[0].file)

    def test_does_not_flag_verified_webhook(self):
        flagged = [f for f in self.result.findings if "webhooks/stripe" in f.file]
        self.assertEqual(flagged, [], "signature-verified webhooks must not be reported")

    def test_detects_jwt_decode_and_sql_injection(self):
        self.assertIn("LL-AUTH-001", self.rule_ids)
        self.assertIn("LL-SQL-001", self.rule_ids)

    def test_detects_vulnerable_dependencies_offline(self):
        dep_findings = [f for f in self.result.findings if f.rule_id == "LL-DEP-001"]
        packages = " ".join(f.title for f in dep_findings)
        self.assertIn("next@14.2.3", packages)
        self.assertIn("lodash", packages)

    def test_reports_missing_lockfile(self):
        self.assertIn("LL-DEP-003", self.rule_ids)

    def test_scan_errors_are_surfaced_not_hidden(self):
        self.assertEqual([e for e in self.result.errors if "Traceback" in e], [])


class TestCleanFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(CLEAN)

    def test_no_critical_or_high(self):
        blocking = self.result.at_or_above(Severity.HIGH)
        self.assertEqual([f.title for f in blocking], [])

    def test_verdict_is_clear(self):
        self.assertIn(self.result.verdict(), ("CLEAR", "LAUNCHABLE WITH CAVEATS"))

    def test_ignored_env_file_is_informational_only(self):
        env_findings = [f for f in self.result.findings if f.rule_id == "LL-ENV-001"]
        self.assertTrue(env_findings)
        self.assertEqual(env_findings[0].severity, Severity.INFO)

    def test_scoped_policies_are_not_flagged(self):
        policy = [f for f in self.result.findings if f.rule_id == "LL-SB-002"]
        self.assertEqual(policy, [])

    def test_example_env_with_placeholders_is_not_flagged(self):
        example = [f for f in self.result.findings if f.rule_id == "LL-ENV-003"]
        self.assertEqual(example, [])


class TestSecretRules(unittest.TestCase):
    def test_service_role_detected_anon_not(self):
        service = make_service_jwt("service_role")
        anon = make_service_jwt("anon")
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.ts"), "w") as fh:
                fh.write(f"const a = '{anon}'\nconst b = '{service}'\n")
            files = list(iter_files(tmp))
            findings = secrets.scan(files)
        self.assertEqual(len(findings), 1)
        self.assertIn("service_role", findings[0].title)

    def test_placeholder_values_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "app.ts")
            with open(path, "w") as fh:
                fh.write('const apiKey = "your-key-here"\n')
            findings = secrets.scan(list(iter_files(tmp)))
        self.assertEqual(findings, [])

    def test_secret_is_redacted_in_evidence(self):
        token = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0kL1m"
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "x.ts"), "w") as fh:
                fh.write(f"const k = '{token}'\n")
            findings = secrets.scan(list(iter_files(tmp)))
        self.assertTrue(findings)
        self.assertNotIn(token, findings[0].evidence)


class TestSupabaseRules(unittest.TestCase):
    def _run(self, sql: str):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "supabase", "migrations"))
            with open(os.path.join(tmp, "supabase", "migrations", "001.sql"), "w") as fh:
                fh.write(sql)
            return scan(tmp)

    def test_table_without_rls_is_high(self):
        result = self._run("create table public.notes (id int);\n")
        ids = {f.rule_id for f in result.findings}
        self.assertIn("LL-SB-001", ids)

    def test_quoted_names_and_schema_are_normalized(self):
        sql = (
            'create table "public"."notes" (id int);\n'
            'alter table "public"."notes" enable row level security;\n'
        )
        result = self._run(sql)
        self.assertNotIn("LL-SB-001", {f.rule_id for f in result.findings})

    def test_policy_with_true_check_is_critical(self):
        sql = (
            "create table public.notes (id int);\n"
            "alter table public.notes enable row level security;\n"
            "create policy p on public.notes for insert with check (true);\n"
        )
        result = self._run(sql)
        critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
        self.assertTrue(critical)


class TestNextRouteSeverity(unittest.TestCase):
    def _scan_route(self, route_path: str) -> dict[str, Severity]:
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "package.json"), "w") as fh:
                fh.write('{"dependencies": {"next": "15.2.4"}}')
            full = os.path.join(tmp, route_path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as fh:
                fh.write("export async function POST(req: Request) { return Response.json({ ok: true }) }\n")
            result = scan(tmp)
        return {f.file: f.severity for f in result.findings}

    def test_public_form_route_is_low_not_high(self):
        severities = self._scan_route("app/api/newsletter/route.ts")
        self.assertEqual(severities.get("app/api/newsletter/route.ts"), Severity.LOW)

    def test_admin_route_is_critical(self):
        severities = self._scan_route("app/api/admin/export/route.ts")
        self.assertEqual(severities.get("app/api/admin/export/route.ts"), Severity.CRITICAL)


class TestSemver(unittest.TestCase):
    def test_compare(self):
        self.assertEqual(_cmp(parse_version("14.2.3"), parse_version("14.2.25")), -1)
        self.assertEqual(_cmp(parse_version("15.2.3"), parse_version("15.2.3")), 0)
        self.assertEqual(_cmp(parse_version("15.10.0"), parse_version("15.9.9")), 1)

    def test_prerelease_tail_is_ignored(self):
        self.assertEqual(parse_version("14.2.3-canary.1"), (14, 2, 3))


class TestReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan(VULNERABLE)

    def test_json_roundtrip(self):
        data = json.loads(render_json(self.result))
        self.assertEqual(data["verdict"], "DO NOT LAUNCH")
        self.assertEqual(len(data["findings"]), len(self.result.findings))

    def test_sarif_is_valid_2_1_0(self):
        data = json.loads(render_sarif(self.result))
        self.assertEqual(data["version"], "2.1.0")
        self.assertTrue(data["runs"][0]["results"])
        level = data["runs"][0]["results"][0]["level"]
        self.assertIn(level, ("error", "warning", "note"))

    def test_markdown_has_fix_first_and_disclaimer(self):
        md = render_markdown(self.result)
        self.assertIn("## Fix these first", md)
        self.assertIn("not a penetration test", md)
        self.assertIn("**Fix**", md)


class TestCli(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "launchlint.py"), *args],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )

    def test_exit_two_on_blocking_findings(self):
        proc = self._run("scan", VULNERABLE, "--fail-on", "high", "--no-color")
        self.assertEqual(proc.returncode, 2)

    def test_exit_zero_when_fail_on_none(self):
        proc = self._run("scan", VULNERABLE, "--fail-on", "none", "--no-color")
        self.assertEqual(proc.returncode, 0)

    def test_quiet_prints_one_line(self):
        proc = self._run("scan", VULNERABLE, "--quiet", "--fail-on", "none")
        self.assertEqual(len(proc.stdout.strip().splitlines()), 1)

    def test_rules_command_lists_sets(self):
        proc = self._run("rules")
        self.assertEqual(proc.returncode, 0)
        for key in ("secrets", "supabase", "nextjs", "env", "deps"):
            self.assertIn(key, proc.stdout)


if __name__ == "__main__":
    unittest.main()
