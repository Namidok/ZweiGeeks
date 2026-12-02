"""Honest coverage reporting (src/languages/coverage.py): per detected
language FULL / PARTIAL / LLM-ONLY with what's missing and why, and every
skipped check, in the report, the PDF, the run summary and the job API."""

from __future__ import annotations

import shutil
import time
from unittest import mock

import pytest
from conftest import fake_tools, git, ollama_reply, proc, write
from fastapi.testclient import TestClient

from src import server
from src.agents import auditor
from src.report import _coverage_section, generate_pdf_report
from src.runlog import RunLog, format_summary
from src.schemas import AuditReport, LanguageCoverage


def audit(repo, monkeypatch):
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    return auditor.run_audit(str(repo))


def by_language(report):
    return {c.language: c for c in report.coverage}


def test_python_with_its_own_tools_is_full(vuln_repo, monkeypatch):
    monkeypatch.setattr(auditor.security, "run_pip_audit", lambda repo: ([], '{"dependencies": []}'))
    monkeypatch.setattr(auditor.quality, "run_tests_with_coverage", lambda repo: ({"passed": True}, "1 passed"))
    python = by_language(audit(vuln_repo, monkeypatch))["python"]
    assert python.level == "FULL", python.missing
    assert python.checks["static"].startswith("bandit, ruff")
    assert (python.checks["deps"], python.checks["tests"], python.checks["build"]) == ("pip-audit", "pytest", "import check")


def test_python_without_requirements_or_tests_is_partial_and_says_why(git_repo, monkeypatch):
    write(git_repo, "pyproject.toml", "[project]\nname='x'\ndependencies=['flask']\n")
    write(git_repo, "app.py", "x = 1\n")
    git(git_repo, "add", "-A")
    monkeypatch.setattr(auditor.security, "run_pip_audit", lambda repo: ([], "ERROR: no such file"))
    monkeypatch.setattr(auditor.quality, "run_tests_with_coverage",
                        lambda repo: ({"passed": None, "skipped": "pytest isn't installed in the project's environment"}, ""))
    python = by_language(audit(git_repo, monkeypatch))["python"]
    assert python.level == "PARTIAL"
    missing = " | ".join(python.missing)
    assert "dependency audit" in missing and "pip-audit reads only" in missing and "osv-scanner not installed" in missing
    assert "pyproject.toml: dependencies not checked" in missing
    assert "tests: pytest: pytest isn't installed" in missing


def test_a_language_only_the_model_reviewed_is_llm_only(git_repo, monkeypatch):
    # Same answer whether or not this machine has `php` (CI's runner does).
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None if name == "php" else real_which(name, *a, **k))
    write(git_repo, "composer.json", "{}")
    write(git_repo, "index.php", "<?php echo 1;\n")
    git(git_repo, "add", "-A")
    php = by_language(audit(git_repo, monkeypatch))["php"]
    assert php.level == "LLM-ONLY"
    assert php.checks["syntax"] == "tree-sitter" and php.checks["symbols"] == "tree-sitter"
    assert any(m.startswith("static analysis: semgrep: semgrep not installed") for m in php.missing)
    assert any(m.startswith("build/import gate: none (PHP has no build step") for m in php.missing)


def test_a_go_repo_with_every_tool_is_full(git_repo, monkeypatch):
    write(git_repo, "go.mod", "module m\n")
    write(git_repo, "main.go", "package main\n")
    git(git_repo, "add", "-A")
    fake_tools(monkeypatch, {"go": proc("ok"), "gofmt": proc(""), "govulncheck": proc('{"config": {}}')})
    go_cov = by_language(audit(git_repo, monkeypatch))["go"]
    assert go_cov.level == "FULL", go_cov.missing
    assert go_cov.checks == {"static": "go vet, gofmt", "deps": "govulncheck", "tests": "go test",
                             "syntax": "tree-sitter", "symbols": "tree-sitter", "build": "go build"}


def test_no_manifest_means_no_dependencies_to_audit(git_repo, monkeypatch):
    write(git_repo, "main.c", "int main(void) { return 0; }\n")
    git(git_repo, "add", "-A")
    cpp = by_language(audit(git_repo, monkeypatch))["cpp"]
    assert cpp.checks["deps"] == "n/a (no dependency manifest)"
    assert cpp.level == "LLM-ONLY"  # no cppcheck, semgrep or tests here


def test_every_skipped_check_is_listed(git_repo, monkeypatch):
    write(git_repo, "app.js", "x()\n")
    git(git_repo, "add", "-A")
    report = audit(git_repo, monkeypatch)
    tools = {s["tool"] for s in report.tool_skips}
    assert {"eslint", "tsc", "npm test", "semgrep", "osv-scanner", "gitleaks"} <= tools
    assert all(s["reason"] for s in report.tool_skips)


# --- where it's shown -----------------------------------------------------------------------

COVERAGE = [
    LanguageCoverage(language="node", name="JavaScript/TypeScript", level="PARTIAL",
                     checks={"static": "eslint", "deps": None, "tests": "npm test", "syntax": "tree-sitter",
                             "symbols": "tree-sitter", "build": None},
                     missing=["dependency audit: osv-scanner: osv-scanner not installed"]),
]
SKIPS = [{"tool": "osv-scanner", "language": None, "reason": "osv-scanner not installed"}]


def test_coverage_section_of_the_pdf():
    story = _coverage_section(COVERAGE, SKIPS)
    table = next(f for f in story if hasattr(f, "_cellvalues"))
    row = [cell.text for cell in table._cellvalues[1]]
    assert row[0] == "JavaScript/TypeScript" and "PARTIAL" in row[1]
    assert row[2] == "eslint" and "none" in row[3]
    lists = [f for f in story if hasattr(f, "_flowables")]
    listed = " ".join(item._flowables[0].text for lst in lists for item in lst._flowables)
    assert "osv-scanner not installed" in listed


def test_a_real_pdf_with_coverage_builds(tmp_path):
    generate_pdf_report(AuditReport(coverage=COVERAGE, tool_skips=SKIPS, warnings=["ran on the host"]),
                        str(tmp_path), output_path=str(tmp_path / "r.pdf"))
    assert (tmp_path / "r.pdf").read_bytes().startswith(b"%PDF")


def test_coverage_is_in_the_run_log_and_summary(tmp_path):
    log = RunLog(str(tmp_path), "audit", reports_dir=str(tmp_path / "logs"))
    report = AuditReport(coverage=COVERAGE, tool_skips=SKIPS)
    log.audit(1, report)
    summary = log.summary(report, "audit_only")
    assert '"coverage"' in log.path.read_text()
    text = format_summary(summary)
    assert "JavaScript/TypeScript" in text and "PARTIAL" in text
    assert "missing dependency audit" in text and "osv-scanner: osv-scanner not installed" in text


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server, "_ollama_reachable", lambda: True)
    server.JOBS.clear()
    with TestClient(server.app) as c:
        yield c
    server.JOBS.clear()


def test_the_job_api_hands_the_ui_coverage_skips_and_warnings(client, monkeypatch, git_repo):
    write(git_repo, "app.py", "x = 1\n")
    git(git_repo, "add", "-A")
    git(git_repo, "commit", "-q", "-m", "init")
    report = AuditReport(coverage=COVERAGE, tool_skips=SKIPS, warnings=["ran on the host"])
    monkeypatch.setattr(server, "run_audit_only", lambda repo_path, on_event=None: {"report": report, "pdf_path": None})

    job_id = client.post("/api/jobs", json={"repo_path": str(git_repo), "mode": "audit"}).json()["job_id"]
    deadline = time.monotonic() + 5
    while (body := client.get(f"/api/jobs/{job_id}").json())["status"] == "running" and time.monotonic() < deadline:
        time.sleep(0.02)

    result = body["result"]
    assert result["coverage"][0]["level"] == "PARTIAL"
    assert result["tool_skips"] == SKIPS and result["warnings"] == ["ran on the host"]
