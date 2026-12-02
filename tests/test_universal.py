"""The baseline every language gets (src/languages/universal.py): semgrep,
osv-scanner and gitleaks. Every tool is faked (conftest.fake_tools); the
semgrep fixture is real output of semgrep 1.187.0 on ZweiGeeks' own ruleset,
the osv-scanner and gitleaks ones follow their documented JSON formats."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

from conftest import TOOL_OUTPUT, fake_tools, git, ollama_reply, proc, write

from src.agents import auditor
from src.languages import AuditContext, by_name, universal
from src.schemas import AuditReport, Category, Severity


def run_steps(repo, ctx=None, detected=()):
    ctx = ctx or AuditContext(str(repo))
    out = {}
    for step in universal.steps(list(detected)):
        why = step.unavailable(ctx)
        out[step.tool] = ("skipped", why) if why else ("ran", step.run(ctx))
    return ctx, out


def mixed_repo(git_repo):
    write(git_repo, "a.js", "x\n" * 10)
    write(git_repo, "b.go", "package main\n" * 20)
    write(git_repo, "e.c", "int x;\n" * 5)
    write(git_repo, "web/package-lock.json", "{}")
    write(git_repo, "requirements.txt", "PyYAML==5.3\n")
    git(git_repo, "add", "-A")
    git(git_repo, "commit", "-q", "-m", "init")
    return git_repo


def fixable(findings):
    return AuditReport(findings=[f.model_copy(update={"id": "SEC-001"}) for f in findings]).fixable_findings("low")


# --- nothing installed ------------------------------------------------------------------


def test_missing_tools_are_skipped_with_a_reason_never_clean(git_repo):
    write(git_repo, "app.js", "x()\n")
    write(git_repo, "package.json", '{"dependencies": {"lodash": "^4.17.21"}}')
    ctx, out = run_steps(git_repo)
    assert {tool: state for tool, (state, _) in out.items()} == {
        "semgrep": "skipped", "osv-scanner": "skipped", "gitleaks": "skipped",
    }
    assert "not installed" in out["semgrep"][1]
    assert ctx.ran == {}
    # package.json has no lockfile: its dependencies are reported as unchecked.
    assert any(s["tool"] == "dependency audit" and "package.json" in s["reason"] for s in ctx.skips)


def test_a_package_json_without_dependencies_has_nothing_unchecked(git_repo):
    write(git_repo, "package.json", '{"name": "x", "scripts": {"test": "node --test"}}')
    ctx, _ = run_steps(git_repo)
    assert not [s for s in ctx.skips if s["tool"] == "dependency audit"]


def test_audit_emits_tool_skip_events_for_missing_universal_tools(git_repo, monkeypatch):
    write(git_repo, "app.js", "x()\n")
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    events = []
    auditor.run_audit(str(git_repo), on_event=lambda e, p: events.append((e, p)))
    skipped = {p["tool"] for e, p in events if e == "tool_skip"}
    assert {"semgrep", "osv-scanner", "gitleaks"} <= skipped


# --- semgrep ---------------------------------------------------------------------------------


def test_semgrep_output_becomes_findings(git_repo, monkeypatch):
    repo = mixed_repo(git_repo)
    calls = fake_tools(monkeypatch, {"semgrep": proc((TOOL_OUTPUT / "semgrep.json").read_text())})

    ctx, out = run_steps(repo, detected=[by_name("node"), by_name("go")])
    state, result = out["semgrep"]

    assert state == "ran"
    shape = [(f.rule, f.file, f.line, f.severity, f.category) for f in result.findings]
    assert ("js-child-process-shell-concat", "a.js", 2, Severity.HIGH, Category.SECURITY) in shape
    assert ("go-tls-insecure-skip-verify", "b.go", 14, Severity.HIGH, Category.SECURITY) in shape
    assert ("c-strcpy", "e.c", 3, Severity.MEDIUM, Category.SECURITY) in shape
    assert all(f.source_tool == "semgrep" for f in result.findings)
    cmd = calls[0]
    # The local ruleset (offline), no metrics, and only the project's own source files.
    assert cmd[cmd.index("--config") + 1].endswith("src/rules/semgrep.yml")
    assert cmd[cmd.index("--metrics") + 1] == "off"
    # A file named like a flag stays a file: relative names get "./".
    assert sorted(cmd[-3:]) == ["./a.js", "./b.go", "./e.c"]
    assert ctx.ran["node"]["static"] == ["semgrep"] and ctx.ran["go"]["static"] == ["semgrep"]


def test_semgrep_config_can_be_overridden(git_repo, monkeypatch):
    repo = mixed_repo(git_repo)
    monkeypatch.setattr(universal.config, "SEMGREP_CONFIG", "p/default")
    calls = fake_tools(monkeypatch, {"semgrep": proc('{"results": [], "errors": []}')})
    run_steps(repo)
    assert calls[0][calls[0].index("--config") + 1] == "p/default"


def test_semgrep_garbage_output_is_a_skip_not_clean(git_repo, monkeypatch):
    repo = mixed_repo(git_repo)
    fake_tools(monkeypatch, {"semgrep": proc("", "Fatal error: invalid rule", returncode=2)})
    _, out = run_steps(repo)
    result = out["semgrep"][1]
    assert result.ran is False and "invalid rule" in result.skip_reason


def test_files_semgrep_could_not_parse_are_reported(git_repo, monkeypatch):
    repo = mixed_repo(git_repo)
    data = {"results": [], "errors": [{"type": "Syntax error", "path": "a.js", "level": "warn"}]}
    fake_tools(monkeypatch, {"semgrep": proc(json.dumps(data))})
    ctx, out = run_steps(repo)
    assert out["semgrep"][1].ran is True
    assert any(s["tool"] == "semgrep" and "a.js" in s["reason"] for s in ctx.skips)


# --- osv-scanner -------------------------------------------------------------------------------


def test_osv_scanner_findings_skip_what_pip_audit_already_reported(git_repo, monkeypatch):
    repo = mixed_repo(git_repo)
    data = (TOOL_OUTPUT / "osv-scanner.json").read_text().replace("/repo/", f"{repo}/")
    calls = fake_tools(monkeypatch, {"osv-scanner": proc(data, returncode=1)})
    ctx = AuditContext(str(repo))
    ctx.reported_advisories.add(("pyyaml", "GHSA-8q59-q68h-6hv4"))  # pip-audit's id for it

    ctx, out = run_steps(repo, ctx)
    findings = out["osv-scanner"][1].findings

    assert [(f.rule, f.file, f.severity) for f in findings] == [
        ("lodash:GHSA-35jh-r3h4-6jhm", "web/package-lock.json", Severity.HIGH),
        ("lodash:GHSA-p6mc-m468-83gw", "web/package-lock.json", Severity.HIGH),
    ]
    assert "4.17.21" in findings[0].resolution
    # Lockfiles anywhere in the project, not only at the top.
    assert "web/package-lock.json" in calls[0] and "requirements.txt" in calls[0]
    assert ctx.ran["node"]["deps"] == ["osv-scanner"]
    # Not something the LLM Fixer edits: lockfiles are regenerated.
    assert fixable(findings) == []


def test_osv_scanner_errors_are_skips(git_repo, monkeypatch):
    repo = mixed_repo(git_repo)
    fake_tools(monkeypatch, {"osv-scanner": proc("", "unknown flag: -L", returncode=127)})
    ctx, out = run_steps(repo)
    assert out["osv-scanner"][1].ran is False and "unknown flag" in out["osv-scanner"][1].skip_reason
    assert "node" not in ctx.ran


def test_a_manifest_without_a_lockfile_is_reported_as_unchecked(git_repo, monkeypatch):
    write(git_repo, "pyproject.toml", "[project]\nname = 'x'\ndependencies = ['flask']\n")
    write(git_repo, "web/package-lock.json", "{}")
    git(git_repo, "add", "-A")
    fake_tools(monkeypatch, {"osv-scanner": proc('{"results": []}')})
    ctx, _ = run_steps(git_repo)
    unchecked = [s for s in ctx.skips if s["tool"] == "dependency audit"]
    assert [s["language"] for s in unchecked] == ["python"]
    assert "pyproject.toml" in unchecked[0]["reason"]


# --- gitleaks ----------------------------------------------------------------------------------


def _gitleaks_writes_report(cmd, cwd):
    Path(cmd[cmd.index("--report-path") + 1]).write_text((TOOL_OUTPUT / "gitleaks.json").read_text())
    return proc()


def test_gitleaks_findings_are_deduplicated_and_redacted(git_repo, monkeypatch):
    write(git_repo, "config/settings.js", "a\nb\nconst key = 'x';\n")
    git(git_repo, "add", "-A")
    calls = fake_tools(monkeypatch, {"gitleaks": _gitleaks_writes_report})

    ctx, out = run_steps(git_repo)
    result = out["gitleaks"][1]

    assert [(f.file, f.line, f.rule) for f in result.findings] == [
        ("config/settings.js", 3, "aws-access-token"),
        ("old/keys.txt", None, "generic-api-key"),  # gone from the tree, still in history
    ]
    assert "history keeps it" in result.findings[1].detail
    assert "REDACTED" not in result.raw and "--redact" in calls[0]
    assert ctx.ran["*"]["secrets"] == ["gitleaks"]
    assert fixable(result.findings) == []


def test_gitleaks_without_a_report_is_a_skip(git_repo, monkeypatch):
    fake_tools(monkeypatch, {"gitleaks": proc("", "fatal: not a git repository", returncode=1)})
    _, out = run_steps(git_repo)
    assert out["gitleaks"][1].ran is False and "not a git repository" in out["gitleaks"][1].skip_reason


# --- the LLM review reads every adapter's files --------------------------------------------


def test_review_list_comes_from_the_adapters(tmp_path):
    exts = auditor.review_extensions()
    assert {".py", ".php", ".js", ".ts", ".tsx", ".go", ".rs", ".java", ".rb", ".c", ".cpp", ".cs", ".html"} <= exts
    for name in ("a.rs", "b.cs", "c.cpp", "d.md"):
        write(tmp_path, name, "x\n")
    found = {p.name for p in auditor._discover_source_files(str(tmp_path), 30, 12000)}
    assert found == {"a.rs", "b.cs", "c.cpp"}
