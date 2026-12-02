"""Ruby.

Audit: RuboCop (`--format json`, the repo's own .rubocop.yml), the test
suite (`bundle exec rspec` with a spec/ folder, else `rake test` with a
Rakefile). Deterministic fix: `rubocop -a` (RuboCop's safe corrections
only). Gates: tree-sitter syntax and symbols plus `ruby -c`, and a load
check - the edited file is required with the project's Ruby, like Python's
import check (FIXER_IMPORT_CHECK=0 turns both off).
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Optional

from .. import config
from ..schemas import Category, Finding, FixAttempt, Severity
from ..tools import external, sandbox
from ..tools.project import project_files, relative_to_repo
from . import treesitter
from .base import STATIC, AuditContext, LanguageAdapter, Step, StepResult, missing_tool, new_finding, run_build, tests_step

_SEVERITY = {"fatal": Severity.HIGH, "error": Severity.MEDIUM, "warning": Severity.LOW}


def rubocop_findings(data: dict, repo_path: str) -> list[Finding]:
    found = []
    for entry in (data or {}).get("files") or []:
        rel = relative_to_repo(entry.get("path"), repo_path)
        for o in entry.get("offenses") or []:
            cop = o.get("cop_name", "rubocop")
            security = cop.startswith("Security/")
            found.append(new_finding(
                Category.SECURITY if security else Category.QUALITY,
                Severity.MEDIUM if security else _SEVERITY.get(o.get("severity"), Severity.LOW),
                o.get("message", cop), file=rel, line=(o.get("location") or {}).get("line"),
                source_tool="rubocop", title=cop, rule=cop,
                autofix={"tool": "rubocop"} if o.get("correctable") else None,
                resolution=f"Change the code so {cop} passes (`rubocop -a` handles the safe cases).",
            ))
    return found


def _rubocop_cmd(repo_path: str) -> list[str]:
    return [external.which("rubocop") or "rubocop", "--format", "json", "--force-exclusion"]


def _run_rubocop(repo_path: str, files: list[str], fix: bool = False) -> tuple[Optional[dict], str]:
    cmd = _rubocop_cmd(repo_path) + (["--autocorrect"] if fix else [])
    try:
        # .rubocop.yml can `require:` plugins from the repo: the repo's code.
        proc = sandbox.run_repo_code([*cmd, *external.as_paths(files)], repo_path, language="ruby", timeout=600,
                                     write_back=files if fix else None, write_back_suffixes=frozenset({".rb"}))
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"rubocop didn't run: {exc}"
    # 0: no offenses, 1: offenses; 2: rubocop itself failed.
    try:
        data = json.loads(proc.stdout) if proc.returncode in (0, 1) else None
    except ValueError:
        data = None
    if not isinstance(data, dict):
        return None, f"rubocop failed: {external.first_line(proc.stderr or proc.stdout)}"
    return data, proc.stdout


def _rubocop(ctx: AuditContext) -> StepResult:
    data, raw = _run_rubocop(ctx.repo_path, project_files(ctx.repo_path, {".rb"}))
    if data is None:
        return StepResult(ran=False, raw=raw, skip_reason=raw)
    return StepResult(rubocop_findings(data, ctx.repo_path), raw=raw)


def ruby_syntax_error(content: str) -> Optional[str]:
    """`ruby -c` on content (from stdin); None if it passes or ruby isn't installed."""
    ruby = external.which("ruby")
    if not ruby:
        return None
    try:
        proc = external.run([ruby, "-c"], input=content, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return None if proc.returncode == 0 else external.first_line(proc.stderr or proc.stdout)


def _gemfile_mentions(repo_path: str, gem: str) -> bool:
    for name in ("Gemfile.lock", "Gemfile"):
        try:
            text = (Path(repo_path) / name).read_text(errors="ignore")
        except OSError:
            continue
        if re.search(rf"""(^|\s|['"]){re.escape(gem)}(['"]|\s|\(|$)""", text, re.MULTILINE):
            return True
    return False


class RubyAdapter(LanguageAdapter):
    name = "ruby"
    display_name = "Ruby"
    markers = ("Gemfile", "*.gemspec")
    source_extensions = frozenset({".rb"})
    build_reason = "breaks_load"
    autofix_tools = frozenset({"rubocop"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [
            Step("rubocop", STATIC, _rubocop, lambda ctx: missing_tool("rubocop", "gem install rubocop")
                 or (None if project_files(ctx.repo_path, {".rb"}) else "no Ruby files")),
            tests_step(self, "ruby tests"),
        ]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        root = Path(repo_path)
        bundle = external.which("bundle") if (root / "Gemfile").is_file() else None
        if (root / "spec").is_dir() and _gemfile_mentions(repo_path, "rspec"):
            return [bundle, "exec", "rspec"] if bundle else None
        if (root / "Rakefile").is_file():
            if bundle:
                return [bundle, "exec", "rake", "test"]
            rake = external.which("rake")
            return [rake, "test"] if rake else None
        return None

    def test_skip_reason(self, repo_path: str) -> str:
        root = Path(repo_path)
        if not (root / "spec").is_dir() and not (root / "Rakefile").is_file():
            return "no spec/ folder (rspec) or Rakefile (rake test)"
        return "bundle/rake not installed"

    def deterministic_fixes(self, repo_path, findings, on_event=None) -> list[tuple[Finding, FixAttempt]]:
        from ..agents.deterministic import settle, skipped

        # Only the project's own Ruby files: finding paths come from tool output.
        rubies = set(project_files(repo_path, {".rb"}))
        files = sorted({f.file for f in findings if f.file in rubies})
        if not files:
            return [(f, skipped(f, "not_a_source_file", "not one of the project's Ruby files")) for f in findings]
        # --autocorrect applies RuboCop's safe corrections only (never -A).
        data, why = _run_rubocop(repo_path, files, fix=True)
        if data is None:
            return [(f, skipped(f, "rubocop_failed", why)) for f in findings]
        # The fixing run reports what it corrected as well: re-check for what's left.
        data, why = _run_rubocop(repo_path, files)
        if data is None:
            return [(f, skipped(f, "rubocop_failed", why)) for f in findings]
        return settle(repo_path, findings, rubocop_findings(data, repo_path), "rubocop -a", on_event)

    def syntax_gate(self, path: str, old: str, new: str) -> Optional[str]:
        generic = treesitter.syntax_regression(path, old, new)
        if generic:
            return generic
        new_error = ruby_syntax_error(new)
        if new_error and not ruby_syntax_error(old):
            return f"`ruby -c` fails: {new_error}"
        return None

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        ruby = external.which("ruby")
        if not config.FIXER_IMPORT_CHECK or not ruby or not path.endswith(".rb"):
            return None
        cmd = [ruby, "-Ilib", "-e", "require File.expand_path(ARGV[0])", path]
        return run_build(cmd, repo_path, self.name)

    def build_rejection(self, detail: str) -> str:
        return f"Rejected and rolled back: the file stopped loading after the edit ({detail})."

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        ruby = external.which("ruby")
        if support["syntax"] and ruby:
            support["syntax"] += " + ruby -c"
        support["build"] = "ruby load check" if ruby and config.FIXER_IMPORT_CHECK else None
        return support
