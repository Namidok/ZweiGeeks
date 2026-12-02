"""Language adapters: one per supported language, in a fixed order.

The order matters where results are combined: audit steps, findings (and
so their SEC-001/QA-002 ids) and deterministic fixes follow it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .base import AuditContext, LanguageAdapter, NamesResult, Step, StepResult, new_finding
from .cpp import CppAdapter
from .csharp import CSharpAdapter
from .go import GoAdapter
from .java import JavaAdapter
from .javascript import JavaScriptAdapter
from .php import PhpAdapter
from .python import PythonAdapter
from .ruby import RubyAdapter
from .rust import RustAdapter

ADAPTERS: list[LanguageAdapter] = [
    PythonAdapter(),
    PhpAdapter(),
    JavaScriptAdapter(),
    GoAdapter(),
    RustAdapter(),
    JavaAdapter(),
    RubyAdapter(),
    CppAdapter(),
    CSharpAdapter(),
]

# Never scanned when guessing the stack from file extensions.
EXCLUDE_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "__pycache__",
    ".pytest_cache", "dist", "build", ".idea", ".vscode",
}

__all__ = [
    "ADAPTERS", "AuditContext", "LanguageAdapter", "NamesResult", "Step", "StepResult",
    "by_name", "detect", "for_file", "new_finding",
]


def detect(repo_path: str) -> list[LanguageAdapter]:
    """The languages in a repo, in registry order. Marker files at the top
    level win; without any, a scan of file extensions decides."""
    root = Path(repo_path)
    if not root.is_dir():
        return []
    found = [a for a in ADAPTERS if a.detect(repo_path)]
    if found:
        return found
    hits: set[str] = set()
    for p in root.rglob("*"):
        if any(part in EXCLUDE_DIRS for part in p.parts):
            continue
        adapter = for_file(p.name)
        if adapter:
            hits.add(adapter.name)
        if len(hits) >= len(ADAPTERS):
            break
    return [a for a in ADAPTERS if a.name in hits]


def for_file(path: Optional[str]) -> Optional[LanguageAdapter]:
    """The adapter whose source files include this one (by extension)."""
    if not path:
        return None
    return next((a for a in ADAPTERS if a.owns(path)), None)


def by_name(name: str) -> Optional[LanguageAdapter]:
    return next((a for a in ADAPTERS if a.name == name), None)
