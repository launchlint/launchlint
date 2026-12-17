"""Rule registry.

Each rule module exposes ``scan(files, ...)`` and one or more stable rule IDs.
Adding a rule means adding a module and one entry here; the CLI, the report and
the SARIF export pick it up automatically.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ..walker import SourceFile
from . import deps, envfiles, nextjs, secrets, supabase


@dataclass
class RuleModule:
    key: str
    title: str
    ids: tuple[str, ...]
    run: Callable[..., tuple[list, list] | list]


def _wrap_secrets(files, ctx):
    return secrets.scan(files), []


def _wrap_env(files, ctx):
    return envfiles.scan(files), []


def _wrap_supabase(files, ctx):
    return supabase.scan(files, has_supabase=ctx.get("has_supabase", False)), []


def _wrap_next(files, ctx):
    return nextjs.scan(files, has_next=ctx.get("has_next", False)), []


def _wrap_deps(files, ctx):
    findings, errors, _deps = deps.scan(files, online=ctx.get("online", False))
    return findings, errors


RULES: tuple[RuleModule, ...] = (
    RuleModule(
        key="secrets",
        title="Hardcoded secrets, keys and service_role tokens",
        ids=("LL-SEC-001", "LL-SEC-002"),
        run=_wrap_secrets,
    ),
    RuleModule(
        key="supabase",
        title="Supabase Row Level Security and policies",
        ids=("LL-SB-001", "LL-SB-002", "LL-SB-003"),
        run=_wrap_supabase,
    ),
    RuleModule(
        key="nextjs",
        title="Next.js routes, server actions, SQL and XSS",
        ids=(
            "LL-NXT-001", "LL-NXT-002", "LL-SQL-001",
            "LL-AUTH-001", "LL-XSS-001", "LL-CFG-001",
        ),
        run=_wrap_next,
    ),
    RuleModule(
        key="env",
        title="Env files and client-exposed variables",
        ids=("LL-ENV-001", "LL-ENV-002", "LL-ENV-003", "LL-ENV-004"),
        run=_wrap_env,
    ),
    RuleModule(
        key="deps",
        title="Vulnerable and unpinned dependencies",
        ids=("LL-DEP-001", "LL-DEP-002", "LL-DEP-003"),
        run=_wrap_deps,
    ),
)


def by_key(key: str) -> RuleModule | None:
    for rule in RULES:
        if rule.key == key:
            return rule
    return None
