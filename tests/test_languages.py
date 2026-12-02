"""The language adapter registry and the adapter interface (src/languages/)."""

from __future__ import annotations

from unittest import mock

import pytest
from conftest import ollama_reply, write

from src import languages
from src.agents import auditor
from src.languages import AuditContext
from src.languages.php import PhpAdapter
from src.languages.python import PythonAdapter


def test_registry_order_starts_with_python_then_php():
    assert [a.name for a in languages.ADAPTERS][:2] == ["python", "php"]


@pytest.mark.parametrize("path, expected", [
    ("app.py", "python"), ("pkg/mod.py", "python"), ("index.php", "php"), ("web/app.ts", "node"),
    ("README.md", None), ("page.html", None), (None, None),
])
def test_for_file_picks_the_adapter_by_extension(path, expected):
    adapter = languages.for_file(path)
    assert (adapter.name if adapter else None) == expected


def test_markers_win_over_the_extension_scan(tmp_path):
    write(tmp_path, "pyproject.toml", "")
    write(tmp_path, "deep/index.php", "<?php")
    assert [a.name for a in languages.detect(str(tmp_path))] == ["python"]


def test_the_extension_scan_finds_every_language_present(tmp_path):
    write(tmp_path, "a/x.py", "")
    write(tmp_path, "b/y.php", "<?php")
    assert [a.name for a in languages.detect(str(tmp_path))] == ["python", "php"]


def test_static_checks_and_dependency_audit_return_findings(tmp_path, monkeypatch):
    write(tmp_path, "requirements.txt", "flask==1.0\n")
    monkeypatch.setattr(auditor.security, "run_bandit", lambda repo: ([{
        "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true", "issue_severity": "HIGH",
        "issue_text": "shell=True", "filename": "app.py", "line_number": 3,
    }], "{}"))
    monkeypatch.setattr(auditor.quality, "run_ruff", lambda repo: ([], "[]"))
    monkeypatch.setattr(auditor.api_checks, "scan_routes", lambda repo: [])
    monkeypatch.setattr(auditor.security, "run_pip_audit", lambda repo: (
        [{"name": "flask", "version": "1.0", "vulns": [{"id": "PYSEC-1", "aliases": ["CVE-1"], "fix_versions": ["2.2.5"]}]}],
        '{"dependencies": []}',
    ))
    adapter = PythonAdapter()
    ctx = AuditContext(str(tmp_path))

    static = adapter.static_checks(str(tmp_path), ctx)
    deps = adapter.dependency_audit(str(tmp_path), ctx)

    assert [(f.source_tool, f.rule) for f in static] == [("bandit", "B602")]
    assert [(f.source_tool, f.rule, f.line) for f in deps] == [("pip-audit", "flask:PYSEC-1", 1)]
    # The universal dependency scan won't report the same advisory again.
    assert {("flask", "PYSEC-1"), ("flask", "CVE-1")} <= ctx.reported_advisories


def test_pip_audit_without_requirements_is_recorded_as_not_checked(tmp_path, monkeypatch):
    write(tmp_path, "pyproject.toml", "[project]\nname='x'\n")
    write(tmp_path, "app.py", "x = 1\n")
    monkeypatch.setattr(auditor.security, "run_pip_audit", lambda repo: ([], "ERROR: no such file"))
    monkeypatch.setattr(auditor.quality, "run_tests_with_coverage",
                        lambda repo: ({"passed": None, "skipped": "no pytest"}, ""))
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    events = []

    auditor.run_audit(str(tmp_path), on_event=lambda e, p: events.append((e, p)))

    skipped = {p["tool"]: p["reason"] for e, p in events if e == "tool_skip"}
    assert "pip-audit reads only" in skipped["pip-audit"]
    assert skipped["pytest"] == "no pytest"


def test_php_hygiene_check_reports_broken_includes(tmp_path):
    write(tmp_path, "index.php", "<?php require 'missing.php';")
    (finding,) = PhpAdapter().hygiene_checks(str(tmp_path))
    assert (finding.source_tool, finding.file, finding.line) == ("repo-hygiene", "index.php", 1)


def test_base_adapter_defaults_are_safe(tmp_path):
    base = languages.LanguageAdapter()
    assert base.test_command(str(tmp_path)) is None
    assert base.syntax_gate("x", "a", "b") is None and base.symbols_gate("x", "a", "b") is None
    assert base.build_or_import_check(str(tmp_path), "x") is None
    assert base.deterministic_fixes(str(tmp_path), []) == []
