"""Regression guard for the language-adapter refactor: the Python and PHP
paths must produce the same findings and the same gate decisions as before
it. The expected values at the bottom of this file were recorded on main
(ab1c490), before src/languages/ existed, by running exactly these
scenarios.

The new optional tools (semgrep, osv-scanner, gitleaks, ...) are absent in
the suite (see conftest), which is the configuration this compares: with
none of them installed, nothing about a Python or PHP repo may change.
"""

from __future__ import annotations

import json
import shutil
from unittest import mock

import pytest
from conftest import git, ollama_reply, write

from src.agents import auditor, fixer
from src.schemas import Category, Finding, Severity

LLM_ITEMS = [{
    "category": "security", "severity": "high", "line": 31,
    "title": "SQL built with an f-string", "detail": "name is interpolated into the query.",
    "resolution": "Use a parameterised query.",
}]

PIP_AUDIT = ([
    {"name": "PyYAML", "version": "5.3", "vulns": [
        {"id": "PYSEC-2020-176", "fix_versions": ["5.4"], "description": "yaml.load RCE"},
        {"id": "GHSA-8q59-q68h-6hv4", "fix_versions": ["5.4.1"]},
    ]},
    {"name": "requests", "version": "2.19.1", "vulns": [{"id": "PYSEC-2018-28", "fix_versions": ["2.20.0"]}]},
    {"name": "urllib3", "version": "1.23", "vulns": [{"id": "PYSEC-2019-133", "fix_versions": []}]},
], "{}")


def _chat_for_audit(model, messages, options=None, timeout=None):
    if messages[0]["content"] == auditor.IMPROVEMENT_SYSTEM_PROMPT:
        return ollama_reply('["Add CI"]')
    if "File: app.py" in messages[1]["content"] or "File: index.php" in messages[1]["content"]:
        return ollama_reply(json.dumps(LLM_ITEMS))
    return ollama_reply("[]")


def _shape(findings: list[Finding]) -> list[tuple]:
    return [
        (f.id, f.source_tool, f.rule, f.file, f.line, f.severity.value, f.category.value, f.title,
         bool(f.autofix), f.fingerprint)
        for f in findings
    ]


@pytest.fixture
def no_php(monkeypatch):
    """CI has no `php`; make every machine take the same (tree-sitter) path."""
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None if name == "php" else real_which(name, *a, **k))


def python_audit(vuln_repo, monkeypatch):
    monkeypatch.setattr(auditor.security, "run_pip_audit", lambda repo: PIP_AUDIT)
    monkeypatch.setattr(auditor.quality, "run_tests_with_coverage",
                        lambda repo: ({"returncode": 1, "passed": False}, "1 failed"))
    monkeypatch.setattr(auditor, "chat", mock.Mock(side_effect=_chat_for_audit))
    events = []
    report = auditor.run_audit(str(vuln_repo), on_event=lambda e, p: events.append((e, p)))
    tool_events = [
        (e, p.get("tool")) for e, p in events
        if e in ("tool_start", "tool_done") and p.get("tool") in
        ("repo-hygiene", "bandit", "pip-audit", "ruff", "pytest", "api-routes", "ui-templates")
    ]
    return report, tool_events


def test_python_audit_findings_are_unchanged(vuln_repo, monkeypatch):
    report, tool_events = python_audit(vuln_repo, monkeypatch)

    assert _shape(report.findings) == PYTHON_FINDINGS
    assert [f.id for f in report.fixable_findings("low")] == PYTHON_FIXABLE
    assert [f.id for f in report.blocking_findings()] == PYTHON_BLOCKING
    assert tool_events == PYTHON_TOOL_EVENTS
    assert report.improvements == ["Add CI"]


def php_repo(git_repo):
    write(git_repo, "composer.json", "{}")
    write(git_repo, "index.php", "<?php\nrequire_once 'includes/nav.php';\necho '<img src=\"a.png\">';\n")
    write(git_repo, "debug.php", "<?php phpinfo();\n")
    write(git_repo, "config.php.bak", "old")
    write(git_repo, ".env", "SECRET=1\n")
    git(git_repo, "add", "-A")
    git(git_repo, "commit", "-q", "-m", "php app")
    return git_repo


def php_audit(git_repo, monkeypatch):
    repo = php_repo(git_repo)
    monkeypatch.setattr(auditor, "chat", mock.Mock(side_effect=_chat_for_audit))
    return auditor.run_audit(str(repo))


def test_php_audit_findings_are_unchanged(git_repo, monkeypatch):
    report = php_audit(git_repo, monkeypatch)

    assert _shape(report.findings) == PHP_FINDINGS
    assert [f.id for f in report.fixable_findings("low")] == PHP_FIXABLE


# --- gate decisions for Python and PHP edits ------------------------------------------

PY_FILE = (
    "import ast\n"
    "\n"
    "def handler(request):\n"
    "    data = request.args['q']\n"
    "    result = eval(data)\n"
    "    return result\n"
    "\n"
    "\n"
    "def embed(text):\n"
    "    return [text]\n"
)
PHP_FILE = (
    "<?php\n"
    "function render($messages) {\n"
    "    $out = [];\n"
    "    foreach ($messages as $m) {\n"
    "        $out[] = $m;\n"
    "    }\n"
    "    echo $_GET['q'];\n"
    "    return $out;\n"
    "}\n"
)


def _edit(search: str, replace: str) -> str:
    return f"<<<<<<< SEARCH\n{search}\n=======\n{replace}\n>>>>>>> REPLACE"


GATE_CASES = {
    # name: (file, content, finding line, edit)
    "py_ok": ("handler.py", PY_FILE, 5, _edit("    result = eval(data)", "    result = ast.literal_eval(data)")),
    "py_syntax": ("handler.py", PY_FILE, 5, _edit("    result = eval(data)", "    result = ast.literal_eval(data")),
    "py_removed_def": ("handler.py", PY_FILE, 5, _edit(
        "    return result\n\n\ndef embed(text):\n    return [text]", "    return result")),
    "py_commented": ("handler.py", PY_FILE, 5, _edit(
        "    data = request.args['q']\n    result = eval(data)",
        "    data = request.args['q']\n    # result = eval(data)\n    result = None")),
    "py_undefined": ("handler.py", PY_FILE, 5, _edit("    result = eval(data)", "    result = sql.escape(data)")),
    "py_stdlib_repair": ("handler.py", PY_FILE, 5, _edit(
        "    result = eval(data)", "    result = ast.literal_eval(os.path.basename(data))")),
    "py_breaks_import": ("handler.py", PY_FILE, 5, _edit("import ast", "import ast\nraise ValueError('boom')")),
    "php_ok": ("index.php", PHP_FILE, 7, _edit("    echo $_GET['q'];", "    echo htmlspecialchars($_GET['q']);")),
    "php_syntax": ("index.php", PHP_FILE, 7, _edit("    echo $_GET['q'];", "    echo htmlspecialchars($_GET['q']")),
    "php_data_flow": ("index.php", PHP_FILE, 7, _edit(
        "    foreach ($messages as $m) {\n        $out[] = $m;\n    }\n    echo $_GET['q'];",
        "    echo htmlspecialchars($_GET['q']);")),
    "php_undefined_fn": ("index.php", PHP_FILE, 7, _edit(
        "    echo $_GET['q'];", "    echo sanitize_everything($_GET['q']);")),
}

APPROVE = '{"resolved": true, "preserves_behavior": true, "reason": "ok"}'


def gate_decision(name, tmp_path, monkeypatch):
    rel, content, line, edit = GATE_CASES[name]
    write(tmp_path, rel, content)

    def _chat(model, messages, options=None, timeout=None):
        if messages[0]["content"] == fixer.VERIFY_SYSTEM_PROMPT:
            return ollama_reply(APPROVE)
        return ollama_reply(edit)

    monkeypatch.setattr(fixer, "chat", mock.Mock(side_effect=_chat))
    finding = Finding(id="SEC-001", category=Category.SECURITY, severity=Severity.HIGH, file=rel, line=line,
                      title="Unsafe input handling", detail="Request input reaches a dangerous sink.",
                      source_tool="llm-review")
    attempt = fixer.apply_fix(str(tmp_path), finding)
    return attempt.patch_applied, attempt.reason, attempt.notes


@pytest.mark.parametrize("name", sorted(GATE_CASES))
def test_gate_decisions_are_unchanged(name, tmp_path, monkeypatch, no_php):
    assert gate_decision(name, tmp_path, monkeypatch) == GATE_EXPECTED[name]


# --- recorded on main (ab1c490) -------------------------------------------------------
# RECORDED-BELOW
PYTHON_FINDINGS = [('SEC-001', 'bandit', 'B404', 'app.py', 8, 'low', 'security', 'blacklist', False, '0bd8547ce3b47167'),
 ('SEC-002',
  'bandit',
  'B105',
  'app.py',
  13,
  'medium',
  'security',
  'hardcoded_password_string',
  False,
  'cf7470865e599b24'),
 ('SEC-003', 'bandit', 'B506', 'app.py', 18, 'medium', 'security', 'yaml_load', False, '0eee943e30082e5e'),
 ('SEC-004',
  'bandit',
  'B602',
  'app.py',
  22,
  'high',
  'security',
  'subprocess_popen_with_shell_equals_true',
  False,
  'ddb4c9d8b294b038'),
 ('SEC-005',
  'bandit',
  'B501',
  'app.py',
  26,
  'high',
  'security',
  'request_with_no_cert_validation',
  False,
  '41a92a37baa5ccec'),
 ('SEC-006',
  'bandit',
  'B608',
  'app.py',
  31,
  'medium',
  'security',
  'hardcoded_sql_expressions',
  False,
  '9f5cf6526ef6e81d'),
 ('SEC-007',
  'pip-audit',
  'PyYAML:PYSEC-2020-176',
  'requirements.txt',
  1,
  'high',
  'security',
  'PyYAML 5.3: PYSEC-2020-176',
  True,
  '4d3818d83e1b8a6e'),
 ('SEC-008',
  'pip-audit',
  'PyYAML:GHSA-8q59-q68h-6hv4',
  'requirements.txt',
  1,
  'high',
  'security',
  'PyYAML 5.3: GHSA-8q59-q68h-6hv4',
  True,
  '76e5f54605033259'),
 ('SEC-009',
  'pip-audit',
  'requests:PYSEC-2018-28',
  'requirements.txt',
  2,
  'high',
  'security',
  'requests 2.19.1: PYSEC-2018-28',
  True,
  '4f564453fd271ecf'),
 ('SEC-010',
  'pip-audit',
  'urllib3:PYSEC-2019-133',
  'requirements.txt',
  None,
  'high',
  'security',
  'urllib3 1.23: PYSEC-2019-133',
  False,
  '17135b850eef4087'),
 ('QA-001', 'ruff', 'F401', 'helpers.py', 4, 'low', 'quality', 'F401', True, 'ca14eb2d73a3ee75'),
 ('QA-002', 'ruff', 'F401', 'helpers.py', 6, 'low', 'quality', 'F401', True, '13e4cc019de535d4'),
 ('QA-003', 'ruff', 'F541', 'helpers.py', 10, 'low', 'quality', 'F541', True, 'dd684e5de30c9365'),
 ('QA-004', 'ruff', 'E711', 'helpers.py', 11, 'low', 'quality', 'E711', False, '867ef6777663d503'),
 ('TEST-001',
  'pytest',
  None,
  None,
  None,
  'medium',
  'testing',
  'Test suite not passing',
  False,
  'e25a1a4a7ac18bed'),
 ('SEC-011',
  'llm-review',
  None,
  'app.py',
  31,
  'high',
  'security',
  'SQL built with an f-string',
  False,
  '3f9405d1c62f4dfb')]
PYTHON_FIXABLE = ['SEC-004',
 'SEC-005',
 'SEC-011',
 'SEC-002',
 'SEC-003',
 'SEC-006',
 'SEC-001',
 'QA-001',
 'QA-002',
 'QA-003',
 'QA-004']
PYTHON_BLOCKING = ['SEC-004', 'SEC-005', 'SEC-011']
PYTHON_TOOL_EVENTS = [('tool_start', 'repo-hygiene'),
 ('tool_done', 'repo-hygiene'),
 ('tool_start', 'bandit'),
 ('tool_done', 'bandit'),
 ('tool_start', 'pip-audit'),
 ('tool_done', 'pip-audit'),
 ('tool_start', 'ruff'),
 ('tool_done', 'ruff'),
 ('tool_start', 'pytest'),
 ('tool_done', 'pytest'),
 ('tool_start', 'api-routes'),
 ('tool_done', 'api-routes'),
 ('tool_start', 'ui-templates'),
 ('tool_done', 'ui-templates')]
PHP_FINDINGS = [('SEC-001',
  'repo-hygiene',
  None,
  '.env',
  None,
  'critical',
  'security',
  'Secret-looking file committed: .env',
  False,
  '5ee1d77d3cc92749'),
 ('QA-001',
  'repo-hygiene',
  None,
  'config.php.bak',
  None,
  'low',
  'quality',
  'Stray/backup file committed: config.php.bak',
  False,
  '68f414421397b413'),
 ('SEC-002',
  'repo-hygiene',
  None,
  'debug.php',
  None,
  'high',
  'security',
  'Debug script committed: debug.php',
  False,
  '6f581b0ad76bdd82'),
 ('QA-002',
  'repo-hygiene',
  None,
  'index.php',
  2,
  'critical',
  'quality',
  'Broken require/include target',
  False,
  '41775610de991617'),
 ('UI-001',
  'ui-templates',
  'img_missing_alt',
  'index.php',
  3,
  'low',
  'ui',
  'img_missing_alt',
  False,
  'af75d7e1a195e686'),
 ('UI-002',
  'ui-templates',
  'missing_viewport_meta',
  'index.php',
  None,
  'low',
  'ui',
  'missing_viewport_meta',
  False,
  '561c796e010562dc'),
 ('SEC-003',
  'llm-review',
  None,
  'index.php',
  31,
  'high',
  'security',
  'SQL built with an f-string',
  False,
  '43323da16efba110')]
PHP_FIXABLE = ['SEC-003', 'UI-002', 'UI-001']
GATE_EXPECTED = {'php_data_flow': (False,
                   'breaks_behavior',
                   'Rejected: edit removed `$out[] = $m;`, but $out is still used and nothing else fills it '
                   'that way any more.'),
 'php_ok': (True, None, 'Edited by fixer agent (1 edit block(s)) and verified: ok'),
 'php_syntax': (False,
                'php_syntax_error',
                'Rejected: edit breaks PHP syntax - PHP parser finds 2 syntax error(s), the original had 0'),
 'php_undefined_fn': (False,
                      'undefined_function',
                      "Rejected: edit calls function(s) that don't exist anywhere in the repo or PHP: "
                      'sanitize_everything - this would fatal-error at runtime.'),
 'py_breaks_import': (False,
                      'breaks_import',
                      'Rejected and rolled back: the module stopped importing after the edit (ValueError: '
                      'boom).'),
 'py_commented': (False,
                  'commented_out_code',
                  "Rejected: edit disables working code instead of fixing it (commented out: 'result = "
                  "eval(data)')."),
 'py_ok': (True, None, 'Edited by fixer agent (1 edit block(s)) and verified: ok'),
 'py_removed_def': (False,
                    'removed_definition',
                    'Rejected: edit deletes existing code (embed) instead of fixing it.'),
 'py_stdlib_repair': (True,
                      None,
                      'Edited by fixer agent (1 edit block(s)), added import os and verified: ok'),
 'py_syntax': (False,
               'python_syntax_error',
               "Rejected: edit breaks Python syntax - line 5: '(' was never closed"),
 'py_undefined': (False,
                  'undefined_name',
                  "Rejected: edit uses name(s) that aren't defined or imported anywhere in the file: sql - "
                  'this would crash when the line runs.')}
