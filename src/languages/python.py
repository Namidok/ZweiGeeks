"""Python: bandit, pip-audit, ruff, the repo's pytest suite and the API
route heuristic for the audit; ruff's safe fixes and requirement pin bumps
as deterministic fixes; ast syntax and definition gates, ruff F821 for
undefined names and an import check for LLM edits.

This is the logic that used to live in if-branches in agents/auditor.py and
agents/fixer.py, moved here unchanged (tests/test_python_php_regression.py
holds it to the findings and gate decisions recorded before the move).
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional

from .. import config
from ..schemas import Category, Finding, FixAttempt, Severity
from ..tools import api_checks, quality, security
from ..tools.project import project_python, tool_path
from .base import DEPS, STATIC, TESTS, AuditContext, LanguageAdapter, NamesResult, Step, StepResult, new_finding

# Canned resolutions for bandit findings, so they're reliable and free.
_BANDIT_RESOLUTIONS = {
    "hardcoded_password_string": "Move the secret into an environment variable or secrets manager; never hardcode credentials in source.",
    "hardcoded_sql_expressions": "Use parameterized queries / prepared statements instead of building SQL with string formatting.",
    "subprocess_popen_with_shell_equals_true": "Avoid shell=True; pass the command as a list of arguments instead.",
    "request_with_no_cert_validation": "Remove verify=False and let TLS certificates be validated normally.",
}

# bandit rates hard-coded passwords LOW; for a real repo they aren't.
_SECRET_RULES = {"b105", "b106", "b107"}


def normalise_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# --- audit steps ---------------------------------------------------------------------


def _bandit(ctx: AuditContext) -> StepResult:
    issues, raw = security.run_bandit(ctx.repo_path)
    sev_map = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
    found = []
    for issue in issues:
        test_id = (issue.get("test_id") or "").lower()
        test_name_key = (issue.get("test_name") or "").lower()
        resolution = (
            _BANDIT_RESOLUTIONS.get(test_name_key)
            or _BANDIT_RESOLUTIONS.get(test_id)
            or f"Review and remediate per Bandit's guidance for {issue.get('test_id', 'this check')}."
        )
        severity = sev_map.get(issue.get("issue_severity", "LOW"), Severity.LOW)
        if test_id in _SECRET_RULES and severity == Severity.LOW:
            severity = Severity.MEDIUM  # a committed credential is never "low"
        found.append(new_finding(
            Category.SECURITY, severity, issue.get("issue_text", ""),
            file=issue.get("filename"), line=issue.get("line_number"),
            source_tool="bandit", title=issue.get("test_name", "Bandit finding"),
            rule=issue.get("test_id"), resolution=resolution,
        ))
    # Files bandit failed to scan must not read as "0 issues": bandit
    # 1.7.x crashes on every file under Python 3.14 and still exits 0.
    try:
        errors = json.loads(raw).get("errors") or []
    except (ValueError, AttributeError):
        errors = []
    if errors:
        found.append(new_finding(
            Category.SECURITY, Severity.MEDIUM,
            f"bandit failed to scan {len(errors)} file(s), so their security "
            f"issues are unknown: " + ", ".join(e.get("filename", "?") for e in errors[:5]),
            source_tool="bandit", title="bandit couldn't scan some files", rule="scan-error",
            resolution="Upgrade bandit (1.9+ supports Python 3.14) and re-run the audit.",
        ))
    ran = raw not in ("bandit not installed", "bandit timed out")
    return StepResult(found, done={"count": len(issues), "errors": len(errors)}, raw=raw,
                      ran=ran, skip_reason=None if ran else raw)


def _pip_audit(ctx: AuditContext) -> StepResult:
    from ..agents import deterministic  # the agents import this package; import late

    deps, raw = security.run_pip_audit(ctx.repo_path)
    try:
        requirements = (Path(ctx.repo_path) / deterministic.REQUIREMENTS).read_text()
    except OSError:
        requirements = ""
    found = []
    count = 0
    for dep in deps:
        pin = deterministic.find_pin(requirements, dep.get("name", "")) if dep.get("name") else None
        for vuln in dep.get("vulns") or []:
            count += 1
            for advisory in [vuln.get("id"), *(vuln.get("aliases") or [])]:
                if advisory and dep.get("name"):
                    ctx.reported_advisories.add((normalise_package(dep["name"]), advisory))
            fix_versions = vuln.get("fix_versions") or []
            resolution = (
                f"Upgrade {dep.get('name', 'this package')} to "
                f"{' or '.join(fix_versions)} or later."
                if fix_versions
                else (
                    f"Review advisory {vuln.get('id', '')} for "
                    f"{dep.get('name', 'this package')}; no fixed version is "
                    f"published yet."
                )
            )
            found.append(new_finding(
                Category.SECURITY, Severity.HIGH,
                vuln.get("description")
                or f"Known vulnerability {vuln.get('id', '')} in "
                f"{dep.get('name', '')} {dep.get('version', '')}.",
                source_tool="pip-audit",
                rule=f"{dep.get('name', '')}:{vuln.get('id', '')}",
                file=deterministic.REQUIREMENTS if requirements else None,
                line=pin[0] if pin else None,
                # A version bump (or an added minimum for a sub-dependency)
                # fixes it without the LLM (see agents/deterministic.py).
                autofix={
                    "tool": "pin", "package": dep.get("name"), "version": dep.get("version"),
                    "fix_versions": fix_versions,
                } if requirements and fix_versions else None,
                title=f"{dep.get('name', 'dependency')} {dep.get('version', '')}: "
                f"{vuln.get('id', 'vulnerability')}",
                resolution=resolution,
            ))
    # pip-audit reads requirements.txt only; pyproject.toml, poetry.lock and
    # friends are left to the universal dependency scan (osv-scanner).
    if not requirements:
        why = f"no {deterministic.REQUIREMENTS} (pip-audit reads only that file)"
    else:
        try:
            json.loads(raw)
            why = None
        except (ValueError, TypeError):
            why = f"pip-audit didn't run: {((raw or '').strip().splitlines() or ['no output'])[0][:160]}"
    if why is None:
        ctx.manifests_checked.add(deterministic.REQUIREMENTS)
    return StepResult(found, done={"count": count}, raw=raw, ran=why is None, skip_reason=why)


def _ruff(ctx: AuditContext) -> StepResult:
    issues, raw = quality.run_ruff(ctx.repo_path)
    found = [
        new_finding(
            Category.QUALITY, Severity.LOW, issue.get("message", ""),
            file=issue.get("filename"),
            line=(issue.get("location") or {}).get("row"),
            source_tool="ruff", title=issue.get("code", "Ruff finding"),
            rule=issue.get("code"),
            # ruff --fix applies only fixes it marks safe.
            autofix={"tool": "ruff"} if (issue.get("fix") or {}).get("applicability") == "safe" else None,
            resolution=(
                f"Run `ruff check --fix` to auto-fix where possible, or address "
                f"rule {issue.get('code', '')} manually."
            ),
        )
        for issue in issues
    ]
    ran = raw not in ("ruff not installed", "ruff timed out")
    return StepResult(found, raw=raw, ran=ran, skip_reason=None if ran else raw)


def _pytest(ctx: AuditContext) -> StepResult:
    from ..tools import sandbox, test_gate

    if sandbox.active():
        summary, raw = sandbox.run_python_tests(ctx.repo_path, PythonAdapter().test_command(ctx.repo_path))
    else:
        summary, raw = quality.run_tests_with_coverage(ctx.repo_path)
    found = []
    # None means the suite couldn't be run (e.g. no pytest in the
    # project's environment) - that's not evidence of failing tests.
    if summary.get("passed") is False:
        found.append(new_finding(
            Category.TESTING, Severity.MEDIUM,
            "The existing test suite did not pass (or no tests were collected).",
            source_tool="pytest", title="Test suite not passing",
            resolution=(
                "Install the repo's own dependencies and re-run pytest inside the "
                "correct environment; add tests if none exist yet."
            ),
        ))
    ran = summary.get("passed") is not None
    if ran:
        test_gate.record(ctx.repo_path, "python", bool(summary.get("passed")))
    return StepResult(
        found, done={"passed": summary.get("passed"), "skipped": summary.get("skipped")}, raw=raw,
        ran=ran, skip_reason=None if ran else (summary.get("skipped") or "the test suite couldn't be run"),
    )


def _api_routes(ctx: AuditContext) -> StepResult:
    found = []
    for issue in api_checks.scan_routes(ctx.repo_path):
        if issue["issue"] == "mutating_route_no_validation":
            resolution = "Add a request body validation model (e.g. a Pydantic model) to this route."
        else:
            resolution = "Add an auth/dependency check (e.g. Depends(get_current_user)) before this route mutates state."
        found.append(new_finding(
            Category.API, Severity.MEDIUM, issue["detail"],
            file=issue["file"], line=issue.get("line"),
            source_tool="api-routes", title=issue["issue"], rule=issue["issue"],
            resolution=resolution,
        ))
    return StepResult(found)


# --- gates ---------------------------------------------------------------------------


def python_syntax_regression(rel_path: Optional[str], original: str, new_content: str) -> Optional[str]:
    """A Python file that parsed before must still parse after the edit."""
    if not rel_path or not rel_path.endswith(".py"):
        return None
    try:
        ast.parse(original)
    except SyntaxError:
        return None  # already broken; not this edit's doing
    try:
        ast.parse(new_content)
    except SyntaxError as exc:
        return f"line {exc.lineno}: {exc.msg}"
    return None


def _defined_names(source: str) -> set[str]:
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
    return names


def removed_definitions(rel_path: Optional[str], original: str, new_content: str) -> list[str]:
    """Functions/classes the edit deleted. A targeted fix never needs to
    remove one; when a model does, it's usually lost code past the edit."""
    if not rel_path or not rel_path.endswith(".py"):
        return []
    try:
        return sorted(_defined_names(original) - _defined_names(new_content))
    except SyntaxError:
        return []


def _ruff_undefined_names(source: str, rel_path: str) -> Optional[list[str]]:
    ruff = tool_path("ruff")
    try:
        proc = subprocess.run(
            [ruff, "check", "--isolated", "--no-cache", "--select", "F821",
             "--output-format", "json", "--stdin-filename", rel_path, "-"],
            input=source, capture_output=True, text=True, timeout=30,
        )
        items = json.loads(proc.stdout or "[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    names = []
    for item in items:
        m = re.search(r"`([^`]+)`", item.get("message", ""))
        if m:
            names.append(m.group(1))
    return names


def new_undefined_names(rel_path: Optional[str], original: str, new_content: str) -> list[str]:
    """Names the edit uses that exist nowhere (e.g. `sql.escape(...)` with no
    `sql` imported). These parse and import fine and only crash when the
    line runs, so the syntax and import checks can't see them."""
    if not rel_path or not rel_path.endswith(".py"):
        return []
    before = _ruff_undefined_names(original, rel_path)
    after = _ruff_undefined_names(new_content, rel_path)
    if before is None or after is None:
        return []
    return sorted(set(after) - set(before))


def add_stdlib_imports(source: str, names: list[str]) -> Optional[str]:
    """`source` with `import <name>` added for each name, if every name is a
    standard-library module the code uses as a module (`os.getenv`); else
    None. The import goes after the existing top-of-file imports."""
    stdlib = getattr(sys, "stdlib_module_names", frozenset())
    if not names or any(n not in stdlib or not re.search(rf"\b{re.escape(n)}\.\w", source) for n in names):
        return None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    insert_at = 0  # line index after which to insert
    for node in tree.body:
        is_docstring = (
            node is tree.body[0] and isinstance(node, ast.Expr)
            and isinstance(getattr(node, "value", None), ast.Constant) and isinstance(node.value.value, str)
        )
        if isinstance(node, (ast.Import, ast.ImportFrom)) or is_docstring:
            insert_at = node.end_lineno
        else:
            break
    lines = source.split("\n")
    new = [f"import {n}" for n in sorted(names)]
    return "\n".join(lines[:insert_at] + new + lines[insert_at:])


def _module_name(rel_path: str) -> Optional[str]:
    parts = list(Path(rel_path).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or not all(part.isidentifier() for part in parts):
        return None
    return ".".join(parts)


def import_check(repo_path: str, rel_path: Optional[str]) -> Optional[tuple[bool, str]]:
    """Imports the module with the project's own interpreter (or ours, if
    the repo has no virtualenv). Returns (ok, last error line), or None when
    the check can't run for this file."""
    if not config.FIXER_IMPORT_CHECK or not rel_path or not rel_path.endswith(".py"):
        return None
    name = _module_name(rel_path)
    if not name:
        return None
    python = project_python(repo_path) or sys.executable
    cmd = [python, "-c", f"import importlib; importlib.import_module({name!r})"]
    from ..tools import sandbox

    try:
        if sandbox.active():
            proc = sandbox.run_repo_code(cmd, repo_path, language="python", timeout=config.FIXER_IMPORT_TIMEOUT_SECONDS,
                                         env={"PYTHONDONTWRITEBYTECODE": "1"})
            if sandbox.could_not_start(proc):
                return None
        else:
            proc = subprocess.run(
                cmd, cwd=repo_path, capture_output=True, text=True,
                timeout=config.FIXER_IMPORT_TIMEOUT_SECONDS,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = [line for line in proc.stderr.strip().splitlines() if line.strip()]
    return proc.returncode == 0, (lines[-1] if lines else "")


# --- the adapter ---------------------------------------------------------------------


class PythonAdapter(LanguageAdapter):
    name = "python"
    display_name = "Python"
    markers = ("requirements.txt", "pyproject.toml", "setup.py", "Pipfile")
    source_extensions = frozenset({".py"})
    syntax_reason = "python_syntax_error"
    build_reason = "breaks_import"
    autofix_tools = frozenset({"pin", "ruff"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [
            Step("bandit", STATIC, _bandit),
            Step("pip-audit", DEPS, _pip_audit),
            Step("ruff", STATIC, _ruff),
            Step("pytest", TESTS, _pytest),
            Step("api-routes", STATIC, _api_routes),
        ]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        python = project_python(repo_path)
        if python and not quality._has_modules(python, "pytest"):
            return None
        return [python or sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]

    def deterministic_fixes(self, repo_path, findings, on_event=None) -> list[tuple[Finding, FixAttempt]]:
        from ..agents import deterministic

        results = deterministic.bump_pins(repo_path, [f for f in findings if f.autofix.get("tool") == "pin"], on_event)
        results += deterministic.ruff_fix(repo_path, [f for f in findings if f.autofix.get("tool") == "ruff"], on_event)
        return results

    def syntax_gate(self, path: str, old: str, new: str) -> Optional[str]:
        return python_syntax_regression(path, old, new)

    def symbols_gate(self, path: str, old: str, new: str) -> Optional[str]:
        removed = removed_definitions(path, old, new)
        return ", ".join(removed) if removed else None

    def names_gate(self, repo_path: str, path: str, old: str, new: str) -> NamesResult:
        undefined = new_undefined_names(path, old, new)
        if undefined:
            # Small models use `os.getenv(...)` and forget `import os`. If every
            # missing name is a standard-library module used as one, add the
            # import(s) and check again rather than throw the fix away.
            repaired = add_stdlib_imports(new, undefined)
            if repaired is not None and not new_undefined_names(path, old, repaired):
                return NamesResult(content=repaired, added=undefined)
        return NamesResult(content=new, undefined=undefined)

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        return import_check(repo_path, path)

    def build_rejection(self, detail: str) -> str:
        return f"Rejected and rolled back: the module stopped importing after the edit ({detail})."

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        return {
            "syntax": "ast", "symbols": "ast",
            "build": "import check" if config.FIXER_IMPORT_CHECK else None,
        }
