"""How much of each detected language an audit actually checked.

Per language, six things can cover it: static analysis, a dependency
audit, the repo's own tests (what the audit ran), and the syntax, symbols
and build/import gates an LLM edit must pass (what the Fixer can check).

- FULL: all six (a dependency audit counts as covered when the language
  has no dependency manifest to check).
- PARTIAL: some, and the report lists what's missing and why.
- LLM-ONLY: no static analysis, dependency audit or tests ran: whatever
  was found about this language came from the model's review alone.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Optional

from ..schemas import LanguageCoverage
from ..tools.project import project_files
from . import universal
from .base import DEPS, STATIC, TESTS, AuditContext, LanguageAdapter

CAPABILITIES = (STATIC, DEPS, TESTS, "syntax", "symbols", "build")
LABELS = {
    STATIC: "static analysis", DEPS: "dependency audit", TESTS: "tests",
    "syntax": "syntax gate", "symbols": "symbols gate", "build": "build/import gate",
}
# Files that declare a language's dependencies: without any, there's nothing to audit.
MANIFESTS = {
    "python": ("requirements*.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "Pipfile.lock",
               "poetry.lock", "uv.lock", "pdm.lock"),
    "php": ("composer.json", "composer.lock"),
    "node": ("package.json",),
    "go": ("go.mod",),
    "rust": ("Cargo.toml",),
    "java": ("pom.xml", "build.gradle", "build.gradle.kts"),
    "ruby": ("Gemfile", "*.gemspec"),
    "cpp": ("conanfile.txt", "conanfile.py", "conan.lock", "vcpkg.json"),
    "csharp": ("*.csproj", "packages.lock.json"),
}
BUILD_HINTS = {
    "python": "the import check is off (FIXER_IMPORT_CHECK=0)",
    "php": "PHP has no build step to check",
    "node": "plain JavaScript has no build step; TypeScript needs tsconfig.json and tsc",
    "go": "needs go and a go.mod",
    "rust": "needs cargo and a Cargo.toml",
    "java": "needs mvn/gradle (or a wrapper script) and a pom.xml/build.gradle",
    "ruby": "needs ruby (and FIXER_IMPORT_CHECK on)",
    "cpp": "only CMake projects get one (make builds inside the source tree)",
    "csharp": "needs dotnet",
}


def _has_manifest(repo_path: str, language: str) -> bool:
    for f in project_files(repo_path):
        name = Path(f).name
        if any(fnmatch.fnmatch(name, p) for p in MANIFESTS.get(language, ())) \
                and universal.declares_dependencies(Path(repo_path) / f):
            return True
    return False


def _reasons(ctx: AuditContext, language: str, capability: str, step_capability: dict[str, str]) -> list[str]:
    reasons = []
    for skip in ctx.skips:
        if skip["language"] not in (language, None):
            continue
        tool_cap = DEPS if skip["tool"] == "dependency audit" else step_capability.get(skip["tool"])
        if tool_cap == capability:
            reasons.append(f"{skip['tool']}: {skip['reason']}")
    return list(dict.fromkeys(reasons))


def compute(detected: list[LanguageAdapter], ctx: AuditContext) -> list[LanguageCoverage]:
    result = []
    for adapter in detected:
        steps = adapter.audit_steps(ctx.repo_path) + universal.steps([adapter])
        step_capability = {s.tool: s.capability for s in steps}
        ran = ctx.ran.get(adapter.name, {})
        gates = adapter.gate_support(ctx.repo_path)
        checks: dict[str, Optional[str]] = {}
        missing: list[str] = []
        for cap in (STATIC, DEPS, TESTS):
            tools = ran.get(cap) or []
            if tools:
                checks[cap] = ", ".join(tools)
            elif cap == DEPS and not _has_manifest(ctx.repo_path, adapter.name):
                checks[cap] = "n/a (no dependency manifest)"
            else:
                checks[cap] = None
                why = _reasons(ctx, adapter.name, cap, step_capability) or ["nothing ran"]
                missing.append(f"{LABELS[cap]}: " + "; ".join(why))
        for cap in ("syntax", "symbols", "build"):
            checks[cap] = gates.get(cap)
            if not checks[cap]:
                hint = BUILD_HINTS.get(adapter.name, "") if cap == "build" else "no parser for this language"
                missing.append(f"{LABELS[cap]}: none ({hint})")
        if not missing:
            level = "FULL"
        elif not any(ran.get(cap) for cap in (STATIC, DEPS, TESTS)):
            level = "LLM-ONLY"
        else:
            level = "PARTIAL"
        result.append(LanguageCoverage(
            language=adapter.name, name=adapter.display_name, level=level, checks=checks, missing=missing,
        ))
    return result
