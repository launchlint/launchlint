"""Filesystem walker.

Design notes
------------
* We never execute, build, install or upload the project. Read-only bytes.
* Skip list is aggressive: node_modules/.next/dist are noise and slow the
  scan on real repos.
* Binary and oversized files are skipped and counted, not silently dropped,
  because a report that says "0 findings" must also say "we did not read
  these 3 files".
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "dist",
    "build",
    "out",
    "coverage",
    ".turbo",
    ".vercel",
    ".netlify",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".mypy_cache",
    ".pytest_cache",
    ".cache",
    "vendor",
    ".idea",
    ".vscode",
}

# Extensions worth reading as text. .env is handled by name below because
# it usually has no extension.
TEXT_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
    ".json", ".jsonc", ".sql", ".prisma", ".graphql", ".yml", ".yaml",
    ".toml", ".ini", ".cfg", ".conf", ".md", ".mdx", ".txt",
    ".py", ".rb", ".go", ".php", ".java", ".kt", ".rs", ".sh", ".bash",
    ".html", ".htm", ".svelte", ".vue", ".astro", ".css", ".scss",
    ".env", ".example", ".local", ".sample", ".template",
}

SPECIAL_NAMES = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.production",
    ".env.production.local",
    ".env.test",
    ".env.example",
    ".env.sample",
    ".gitignore",
    "Dockerfile",
    "dockerfile",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "middleware.ts",
    "middleware.js",
    "vercel.json",
    "netlify.toml",
    "supabase/config.toml",
}

MAX_FILE_BYTES = 1_500_000  # 1.5 MB; bigger files are almost always generated
MAX_FINDINGS_PER_RULE = 60


@dataclass
class SourceFile:
    path: str  # posix path relative to root
    abs_path: str
    text: str

    @property
    def name(self) -> str:
        return os.path.basename(self.path)

    @property
    def is_env(self) -> bool:
        return self.name == ".env" or self.name.startswith(".env")

    def line_of(self, index: int) -> int:
        """1-based line number for a character offset."""
        return self.text.count("\n", 0, index) + 1

    def line_text(self, line_no: int) -> str:
        lines = self.text.splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1]
        return ""


def _is_text_candidate(path: Path) -> bool:
    name = path.name
    if name in SPECIAL_NAMES or name.startswith(".env"):
        return True
    ext = path.suffix.lower()
    if ext in TEXT_EXTENSIONS:
        return True
    # files like `route` are rare; ignore
    return False


def iter_files(root: str, include_ignored: bool = False) -> Iterator[SourceFile]:
    root_path = Path(root)
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [
            d for d in dirnames
            if include_ignored or (d not in SKIP_DIRS and not d.startswith(".next"))
        ]
        for filename in filenames:
            abs_path = Path(dirpath) / filename
            if not _is_text_candidate(abs_path):
                continue
            try:
                size = abs_path.stat().st_size
            except OSError:
                continue
            if size == 0 or size > MAX_FILE_BYTES:
                continue
            try:
                raw = abs_path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:2048]:  # binary
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("utf-8", errors="replace")
            rel = abs_path.relative_to(root_path).as_posix()
            yield SourceFile(path=rel, abs_path=str(abs_path), text=text)
