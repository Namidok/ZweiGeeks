"""JavaScript / TypeScript (stack id "node", as before the adapters).

Audit: ESLint (`-f json`, the repo's own config), `tsc --noEmit` when there
is a tsconfig.json, the package.json "test" script. Deterministic fix:
`eslint --fix` for messages ESLint can fix itself. Gates: tree-sitter syntax
and symbols, plus `node --check` for plain JavaScript; `tsc --noEmit` as the
build check in TypeScript projects.

ESLint and tsc are taken from the repo's node_modules/.bin first, then PATH.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from ..schemas import Category, Finding, FixAttempt, Severity
from ..tools import external, sandbox
from ..tools.project import project_files, relative_to_repo
from . import treesitter
from .base import (
    STATIC, AuditContext, LanguageAdapter, Step, StepResult, missing_tool, new_finding, run_build, tests_step,
)

LINT_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
_PLAIN_JS = {".js", ".mjs", ".cjs"}
ESLINT_CONFIGS = (
    "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", "eslint.config.mts",
    ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml",
)
_SECURITY_RULES = {"no-eval", "no-implied-eval", "no-new-func", "no-script-url"}
# npm init's placeholder test script: there are no tests behind it.
_NPM_PLACEHOLDER = 'echo "Error: no test specified" && exit 1'
_TSC_LINE = re.compile(r"^(?P<file>.+?)\((?P<line>\d+),(?P<col>\d+)\): error (?P<code>TS\d+): (?P<msg>.+)$")


def _package_json(repo_path: str) -> dict:
    try:
        data = json.loads((Path(repo_path) / "package.json").read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def has_eslint_config(repo_path: str) -> bool:
    root = Path(repo_path)
    return any((root / name).is_file() for name in ESLINT_CONFIGS) or "eslintConfig" in _package_json(repo_path)


def eslint_findings(data: list, repo_path: str) -> list[Finding]:
    found = []
    for entry in data or []:
        rel = relative_to_repo(entry.get("filePath"), repo_path)
        for m in entry.get("messages") or []:
            rule = m.get("ruleId")
            if m.get("fatal") or not rule:
                found.append(new_finding(
                    Category.QUALITY, Severity.MEDIUM, m.get("message", "ESLint couldn't parse this file"),
                    file=rel, line=m.get("line"), source_tool="eslint", title="ESLint parse error",
                    rule="parse-error", resolution="Fix the syntax error so the file parses.",
                ))
                continue
            security = rule in _SECURITY_RULES
            found.append(new_finding(
                Category.SECURITY if security else Category.QUALITY,
                Severity.MEDIUM if security or m.get("severity") == 2 else Severity.LOW,
                m.get("message", rule), file=rel, line=m.get("line"), source_tool="eslint", title=rule, rule=rule,
                autofix={"tool": "eslint"} if m.get("fix") else None,
                resolution=f"Change the code so ESLint rule {rule} passes (`eslint --fix` handles it when it can).",
            ))
    return found


def tsc_findings(output: str, repo_path: str) -> list[Finding]:
    found = []
    for line in output.splitlines():
        m = _TSC_LINE.match(line.strip())
        if m:
            found.append(new_finding(
                Category.QUALITY, Severity.MEDIUM, m["msg"], file=relative_to_repo(m["file"], repo_path),
                line=int(m["line"]), source_tool="tsc", title=f"Type error {m['code']}", rule=m["code"],
                resolution="Fix the type error; `tsc --noEmit` must pass.",
            ))
    return found


def _lint_files(repo_path: str) -> list[str]:
    return project_files(repo_path, LINT_EXTENSIONS)


def _run_eslint(repo_path: str, files: list[str], fix: bool = False) -> tuple[Optional[list], str]:
    # With --fix in the sandbox, the fixed files are copied back into the repo.
    cmd = [external.which("eslint", repo_path) or "eslint", "-f", "json", "--no-error-on-unmatched-pattern"]
    if fix:
        cmd.append("--fix")
    try:
        # ESLint executes the repo's eslint.config.js: that's the repo's code.
        proc = sandbox.run_repo_code([*cmd, *external.as_paths(files)], repo_path, language="node", timeout=600,
                                     write_back=files if fix else None, write_back_suffixes=frozenset(LINT_EXTENSIONS))
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"eslint didn't run: {exc}"
    if sandbox.could_not_start(proc):
        return None, f"eslint couldn't start (exit {proc.returncode}): {external.first_line(proc.stderr)}"
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None, f"eslint failed: {external.first_line(proc.stderr or proc.stdout)}"
    return (data if isinstance(data, list) else None), proc.stdout


def _eslint_unavailable(ctx: AuditContext) -> Optional[str]:
    return (
        missing_tool("eslint", "npm install --save-dev eslint", ctx.repo_path)
        or (None if has_eslint_config(ctx.repo_path) else "no ESLint config in the repo (eslint.config.js)")
        or (None if _lint_files(ctx.repo_path) else "no JavaScript/TypeScript files")
    )


def _eslint(ctx: AuditContext) -> StepResult:
    data, raw = _run_eslint(ctx.repo_path, _lint_files(ctx.repo_path))
    if data is None:
        return StepResult(ran=False, raw=raw, skip_reason=raw)
    return StepResult(eslint_findings(data, ctx.repo_path), raw=raw)


def _tsc_unavailable(ctx: AuditContext) -> Optional[str]:
    if not (Path(ctx.repo_path) / "tsconfig.json").is_file():
        return "no tsconfig.json"
    return missing_tool("tsc", "npm install --save-dev typescript", ctx.repo_path)


def _tsc_cmd(repo_path: str) -> list[str]:
    return [external.which("tsc", repo_path) or "tsc", "--noEmit", "--pretty", "false", "-p", "."]


def _tsc(ctx: AuditContext) -> StepResult:
    try:
        # tsc may come from the repo's own node_modules/.bin: the repo's code.
        proc = sandbox.run_repo_code(_tsc_cmd(ctx.repo_path), ctx.repo_path, language="node", timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"tsc didn't run: {exc}")
    if sandbox.could_not_start(proc):
        return StepResult(ran=False, skip_reason=f"tsc couldn't start (exit {proc.returncode})")
    output = proc.stdout + proc.stderr
    found = tsc_findings(output, ctx.repo_path)
    if proc.returncode != 0 and not found:
        return StepResult(ran=False, raw=output, skip_reason=f"tsc failed: {external.first_line(output)}")
    return StepResult(found, raw=output)


def node_check_error(content: str, suffix: str) -> Optional[str]:
    """`node --check` on the content, as a file with this suffix (.js/.mjs/.cjs);
    None if it passes or node isn't installed."""
    node = external.which("node")
    if not node:
        return None
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / f"check{suffix}"
        path.write_text(content)
        try:
            proc = external.run([node, "--check", str(path)], timeout=60)
        except (OSError, subprocess.SubprocessError):
            return None
    if proc.returncode == 0:
        return None
    lines = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip()]
    return next((ln for ln in lines if "Error" in ln), lines[-1] if lines else "node --check failed")


class JavaScriptAdapter(LanguageAdapter):
    name = "node"
    display_name = "JavaScript/TypeScript"
    markers = ("package.json",)
    source_extensions = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
    autofix_tools = frozenset({"eslint"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [
            Step("eslint", STATIC, _eslint, _eslint_unavailable),
            Step("tsc", STATIC, _tsc, _tsc_unavailable),
            tests_step(self, "npm test"),
        ]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        script = (_package_json(repo_path).get("scripts") or {}).get("test")
        if not script or script.strip() == _NPM_PLACEHOLDER or not external.which("npm"):
            return None
        return [external.which("npm") or "npm", "test", "--silent"]

    def test_skip_reason(self, repo_path: str) -> str:
        script = (_package_json(repo_path).get("scripts") or {}).get("test")
        if not script or script.strip() == _NPM_PLACEHOLDER:
            return "package.json has no \"test\" script"
        return "npm not installed"

    def deterministic_fixes(self, repo_path, findings, on_event=None) -> list[tuple[Finding, FixAttempt]]:
        from ..agents.deterministic import settle, skipped

        # Only the project's own source files: finding paths come from tool
        # output, which the repo's ESLint config can influence.
        lintable = set(_lint_files(repo_path))
        files = sorted({f.file for f in findings if f.file in lintable})
        if not files:
            return [(f, skipped(f, "not_a_source_file", "not one of the project's JS/TS files")) for f in findings]
        data, why = _run_eslint(repo_path, files, fix=True)
        if data is None:
            return [(f, skipped(f, "eslint_failed", why)) for f in findings]
        return settle(repo_path, findings, eslint_findings(data, repo_path), "eslint --fix", on_event)

    def syntax_gate(self, path: str, old: str, new: str) -> Optional[str]:
        generic = treesitter.syntax_regression(path, old, new)
        if generic:
            return generic
        suffix = Path(path).suffix.lower()
        if suffix in _PLAIN_JS:
            new_error = node_check_error(new, suffix)
            if new_error and not node_check_error(old, suffix):
                return f"`node --check` fails: {new_error}"
        return None

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        if not (Path(repo_path) / "tsconfig.json").is_file() or not external.which("tsc", repo_path):
            return None
        return run_build(_tsc_cmd(repo_path), repo_path, self.name)

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        if support["syntax"] and external.which("node"):
            support["syntax"] += " + node --check"
        tsc = (Path(repo_path) / "tsconfig.json").is_file() and external.which("tsc", repo_path)
        support["build"] = "tsc --noEmit" if tsc else None
        return support

