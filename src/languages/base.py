"""What every language adapter provides, and the shared plumbing the
Auditor and the Fixer use to drive them.

An adapter answers, for one language: is it in this repo, which files are
its source, which checks can audit it (static analysis, dependency audit,
tests), what the deterministic fixer can do on its own, and which gates an
LLM edit to one of its files must pass before it is kept (syntax, no deleted
functions/classes/methods, the project still builds or imports).

Every external tool is optional. A check whose tool isn't installed is
skipped with a reason, recorded on the audit context (and from there in the
report), never reported as "0 findings".
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .. import config
from ..schemas import Category, Finding, FixAttempt, Severity
from ..tools import external, sandbox
from . import treesitter

EventCallback = Optional[Callable[[str, dict], None]]

# A quoted string literal, for "is this name in code or only in a message".
STRING_LITERAL = re.compile(r"'(?:[^'\\]|\\.)*'" + r'|"(?:[^"\\]|\\.)*"')

# What an audit can cover per language (the coverage report counts these).
STATIC, DEPS, TESTS = "static", "deps", "tests"


def new_finding(
    category: Category,
    severity: Severity,
    detail: str,
    *,
    file: Optional[str] = None,
    line: Optional[int] = None,
    title: Optional[str] = None,
    source_tool: str = "tool",
    resolution: Optional[str] = None,
    rule: Optional[str] = None,
    autofix: Optional[dict] = None,
) -> Finding:
    """A Finding without an id yet: the Auditor's collector numbers it
    (SEC-001, QA-002, ...) in the order findings come in."""
    return Finding(
        id="", category=category, severity=severity, file=file, line=line,
        title=(title or detail[:60]), detail=detail, resolution=resolution,
        source_tool=source_tool, rule=rule, autofix=autofix,
    )


class AuditContext:
    """State one audit shares with every adapter: where to send events,
    raw tool output, and what ran or was skipped (for the coverage report)."""

    def __init__(self, repo_path: str, on_event: EventCallback = None):
        self.repo_path = repo_path
        self.on_event = on_event
        self.raw_outputs: dict[str, str] = {}
        # {"tool", "language", "reason"} for every check that didn't run.
        self.skips: list[dict] = []
        # language -> capability -> tools that actually ran it.
        self.ran: dict[str, dict[str, list[str]]] = {}
        # (normalised package name, advisory id or alias) already reported by
        # a language's own dependency tool; the universal scan skips these.
        self.reported_advisories: set[tuple[str, str]] = set()
        # Manifests/lockfiles some dependency tool actually checked.
        self.manifests_checked: set[str] = set()
        # Whether any step started code the repo controls (tests, builds,
        # linters that load repo config) - whether it succeeded or not.
        self.executed_repo_code = False

    def emit(self, event: str, payload: dict) -> None:
        if self.on_event:
            self.on_event(event, payload)

    def skip(self, tool: str, reason: str, language: Optional[str] = None, *, emit: bool = True) -> None:
        self.skips.append({"tool": tool, "language": language, "reason": reason})
        if emit:
            self.emit("tool_skip", {"tool": tool, "tools": [tool], "language": language, "reason": reason})

    def mark_ran(self, language: str, capability: str, tool: str) -> None:
        tools = self.ran.setdefault(language, {}).setdefault(capability, [])
        if tool not in tools:
            tools.append(tool)


@dataclass
class StepResult:
    findings: list[Finding] = field(default_factory=list)
    # Extra tool_done payload; default {"count": len(findings)}.
    done: Optional[dict] = None
    raw: Optional[str] = None
    # False when the tool started but couldn't do its job (e.g. no pytest
    # in the project's environment): the capability isn't counted as covered.
    ran: bool = True
    skip_reason: Optional[str] = None


def _always_available(ctx: "AuditContext") -> Optional[str]:
    return None


@dataclass
class Step:
    """One audit check: `tool` names it in events and the report,
    `capability` is what it covers (static, deps, tests)."""

    tool: str
    capability: str
    run: Callable[[AuditContext], StepResult]
    # Why the step can't run (tool not installed, nothing to check), or None.
    unavailable: Callable[[AuditContext], Optional[str]] = _always_available


@dataclass
class NamesResult:
    """A names gate's verdict on an edit: possibly repaired content (e.g. a
    missing stdlib import added) and the names that are still undefined."""

    content: str
    added: list[str] = field(default_factory=list)
    undefined: list[str] = field(default_factory=list)


def missing_tool(name: str, how: str, repo_path: Optional[str] = None) -> Optional[str]:
    """None when the tool is installed, else the skip reason."""
    return None if external.which(name, repo_path) else f"{name} not installed ({how})"


def tail(text: str, lines: int = 40) -> str:
    return "\n".join((text or "").strip().splitlines()[-lines:])


def run_build(cmd: list[str], repo_path: str, language: str, env: Optional[dict] = None) -> Optional[tuple[bool, str]]:
    """Runs a build/compile command of the repo: (ok, first error line), or
    None when it couldn't run at all."""
    try:
        proc = sandbox.run_repo_code(cmd, repo_path, language=language, timeout=config.BUILD_TIMEOUT_SECONDS, env=env)
    except subprocess.TimeoutExpired:
        return False, f"timed out after {config.BUILD_TIMEOUT_SECONDS}s"
    except (OSError, subprocess.SubprocessError):
        return None
    if sandbox.could_not_start(proc):
        return None
    if proc.returncode == 0:
        return True, ""
    lines = [ln.strip() for ln in (proc.stderr + "\n" + proc.stdout).splitlines()]
    errors = [ln for ln in lines if re.search(r"\berror\b", ln, re.IGNORECASE)]
    return False, (errors or [ln for ln in lines if ln] or ["failed"])[0][:300]


def tests_step(adapter: "LanguageAdapter", tool: str) -> Step:
    """The audit step that runs the repo's own test suite (adapter.test_command)."""

    def unavailable(ctx: AuditContext) -> Optional[str]:
        if adapter.test_command(ctx.repo_path):
            return None
        return adapter.test_skip_reason(ctx.repo_path)

    def run(ctx: AuditContext) -> StepResult:
        cmd = adapter.test_command(ctx.repo_path) or []
        try:
            proc = sandbox.run_repo_code(cmd, ctx.repo_path, language=adapter.name,
                                         timeout=config.TEST_TIMEOUT_SECONDS)
            passed, raw = proc.returncode == 0, proc.stdout + "\n" + proc.stderr
        except subprocess.TimeoutExpired:
            proc, passed, raw = None, False, f"timed out after {config.TEST_TIMEOUT_SECONDS}s"
        except (OSError, subprocess.SubprocessError) as exc:
            return StepResult(ran=False, done={"passed": None}, skip_reason=f"`{' '.join(cmd)}` didn't run: {exc}")
        if proc is not None and sandbox.could_not_start(proc):
            return StepResult(ran=False, done={"passed": None}, raw=tail(raw),
                              skip_reason=f"`{cmd[0]}` couldn't start (exit {proc.returncode}): {external.first_line(raw)}")
        from ..tools import test_gate
        test_gate.record(ctx.repo_path, adapter.name, passed)
        found = [] if passed else [new_finding(
            Category.TESTING, Severity.MEDIUM,
            f"`{' '.join(cmd)}` failed. Last output:\n{tail(raw, 15)}",
            source_tool=tool, title="Test suite not passing",
            resolution="Install the project's dependencies, run the suite locally and fix what fails; "
            "the next audit re-runs it.",
        )]
        return StepResult(found, done={"passed": passed}, raw=tail(raw, 200))

    return Step(tool, TESTS, run, unavailable)


class LanguageAdapter:
    """Base class. Subclasses set the class attributes and override what
    their language supports; everything has a safe default."""

    name: str = ""                 # stack id, e.g. "python", "node"
    display_name: str = ""         # for messages, e.g. "Python"
    markers: tuple[str, ...] = ()  # top-level files (globs allowed) that mean "this language"
    source_extensions: frozenset[str] = frozenset()
    # Rejection codes, per language so existing run logs stay comparable.
    syntax_reason: str = "syntax_error"
    build_reason: str = "breaks_build"
    # Deterministic fixers this adapter owns, by Finding.autofix["tool"].
    autofix_tools: frozenset[str] = frozenset()

    # --- detection --------------------------------------------------------

    def detect(self, repo_path: str) -> bool:
        """True when one of the language's marker files is at the repo's top level."""
        root = Path(repo_path)
        if not root.is_dir():
            return False
        names = [p.name for p in root.iterdir()]
        return any(fnmatch.fnmatch(n, pattern) for pattern in self.markers for n in names)

    def owns(self, path: Optional[str]) -> bool:
        return bool(path) and Path(path).suffix.lower() in self.source_extensions

    # --- audit --------------------------------------------------------------

    def hygiene_checks(self, repo_path: str) -> list[Finding]:
        """Deterministic file-level facts, reported with the repo-hygiene checks."""
        return []

    def audit_steps(self, repo_path: str) -> list[Step]:
        """The checks the Auditor runs for this language, in order."""
        return []

    def _run_capability(self, repo_path: str, capability: str, ctx: Optional[AuditContext]) -> list[Finding]:
        ctx = ctx or AuditContext(repo_path)
        found: list[Finding] = []
        for step in self.audit_steps(repo_path):
            if step.capability == capability and step.unavailable(ctx) is None:
                found += step.run(ctx).findings
        return found

    def static_checks(self, repo_path: str, ctx: Optional[AuditContext] = None) -> list[Finding]:
        return self._run_capability(repo_path, STATIC, ctx)

    def dependency_audit(self, repo_path: str, ctx: Optional[AuditContext] = None) -> list[Finding]:
        return self._run_capability(repo_path, DEPS, ctx)

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        """The command that runs the repo's own tests, or None when there's
        no runnable suite (or its tool isn't installed)."""
        return None

    def test_skip_reason(self, repo_path: str) -> str:
        """Why test_command is None, for the report."""
        return f"no way to run {self.display_name} tests here"

    # --- deterministic fixes ------------------------------------------------

    def deterministic_fixes(
        self, repo_path: str, findings: list[Finding], on_event: EventCallback = None,
    ) -> list[tuple[Finding, FixAttempt]]:
        """Fixes that need no model, for findings whose autofix tool this
        adapter owns. Returns (finding, attempt) pairs, applied or not."""
        return []

    # --- gates for an LLM edit to one of this language's files -------------

    def syntax_gate(self, path: str, old: str, new: str) -> Optional[str]:
        """Why the edit breaks syntax that was fine before, or None. Default:
        the tree-sitter grammar may not find more errors than before."""
        return treesitter.syntax_regression(path, old, new)

    def symbols_gate(self, path: str, old: str, new: str) -> Optional[str]:
        """The functions/classes/methods the edit deletes (comma-separated),
        or None. A targeted fix never needs to delete one. Default: from the
        tree-sitter grammar."""
        removed = treesitter.removed_symbols(path, old, new)
        return ", ".join(removed) if removed else None

    def names_gate(self, repo_path: str, path: str, old: str, new: str) -> NamesResult:
        """Names the edit uses that are defined nowhere in the file."""
        return NamesResult(content=new)

    def calls_gate(self, repo_path: str, path: str, old: str, new: str) -> list[str]:
        """Functions the edit calls that exist nowhere in the repo or the language."""
        return []

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        """(ok, last error line) for "does the project still build / does
        this module still import", or None when that can't be checked."""
        return None

    def build_or_import_check(self, repo_path: str, path: str) -> Optional[str]:
        """The build/import error, or None when it passes or can't be checked."""
        result = self.check_build(repo_path, path)
        if result and not result[0]:
            return result[1] or "failed"
        return None

    def build_rejection(self, detail: str) -> str:
        return f"Rejected and rolled back: the project stopped building after the edit ({detail})."

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        """What checks an edit to this language's files: {"syntax", "symbols",
        "build"} -> the tool doing it, or None when nothing does."""
        ts = "tree-sitter" if self._has_grammar() else None
        return {"syntax": ts, "symbols": ts, "build": None}

    def _has_grammar(self) -> bool:
        return any(treesitter.available(treesitter.grammar_for(f"x{ext}")) for ext in self.source_extensions)
