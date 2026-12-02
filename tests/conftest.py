"""Shared fixtures. Nothing in this suite talks to a real Ollama server or
kills a real process: the client is replaced with a stub that fails loudly,
and auto-restart is switched off unless a test opts back in with mocks.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from src import config, ollama_client
from src.tools import external, sandbox, test_gate


class _NoRealOllama:
    def __init__(self, *args, **kwargs):
        pass

    def chat(self, *args, **kwargs):
        raise RuntimeError("test tried to call a real Ollama server - mock chat() instead")


@pytest.fixture(autouse=True)
def _isolate_from_ollama(monkeypatch, tmp_path_factory):
    monkeypatch.setattr(ollama_client.ollama, "Client", _NoRealOllama)
    monkeypatch.setattr(config, "OLLAMA_AUTO_RESTART_ON_TIMEOUT", False)
    # Off unless a test opts in (it runs the audited repo's suite after
    # every edit); the sandbox likewise, and its Docker probe is forgotten.
    monkeypatch.setattr(config, "FIXER_TEST_GATE", False)
    monkeypatch.setattr(config, "SANDBOX", False)
    monkeypatch.setenv("ZWEIGEEKS_CACHE_DIR", str(tmp_path_factory.mktemp("cache")))
    sandbox.reset()
    test_gate.forget()


def _unmocked_external_run(cmd, *args, **kwargs):
    raise RuntimeError(f"test ran an external tool without mocking it: {cmd[:3]}")


@pytest.fixture(autouse=True)
def _no_external_tools(monkeypatch):
    """The optional tools (semgrep, osv-scanner, gitleaks, eslint, go, ...)
    are "not installed" for every test, whatever this machine has, so
    results never depend on it; a test that wants one mocks external.which
    and external.run. Running one unmocked fails loudly."""
    monkeypatch.setattr(external, "which", lambda name, repo_path=None: None)
    monkeypatch.setattr(external, "run", _unmocked_external_run)


@pytest.fixture(autouse=True)
def _isolate_reports(monkeypatch, tmp_path_factory):
    """Run logs and PDFs go to a temp dir, never the real audit_results/."""
    monkeypatch.setattr(config, "REPORTS_DIR", str(tmp_path_factory.mktemp("reports")))


def ollama_reply(content: str, done_reason: str = "stop") -> dict:
    """The dict shape ollama.Client.chat() returns."""
    return {"message": {"role": "assistant", "content": content}, "done_reason": done_reason}


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def git_repo(tmp_path):
    """An empty git repo with a local identity, so commits work on CI runners
    that have no global git config.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "ZweiGeeks Tests")
    git(repo, "config", "user.email", "tests@example.invalid")
    git(repo, "config", "commit.gpgsign", "false")
    return repo


def write(repo: Path, rel: str, content: str = "") -> Path:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


FIXTURES = Path(__file__).parent / "fixtures"

# Fixtures are code for the agents (and benchmark cases with their own test
# files, run by bench/ against a copy), never part of this suite.
collect_ignore_glob = ["fixtures/*"]


@pytest.fixture
def vuln_repo(git_repo):
    """tests/fixtures/vuln_py committed into a throwaway git repo (the fixture
    is plain files in ZweiGeeks itself - no nested .git)."""
    shutil.copytree(FIXTURES / "vuln_py", git_repo, dirs_exist_ok=True)
    git(git_repo, "add", "-A")
    git(git_repo, "commit", "-q", "-m", "fixture")
    return git_repo


TOOL_OUTPUT = FIXTURES / "tool_output"


def proc(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def fake_tools(monkeypatch, outputs: dict) -> list:
    """Pretends the named external tools are installed. `outputs` maps a
    tool name to a CompletedProcess (see proc()) or to a function
    (cmd, cwd) -> CompletedProcess. Returns the list of commands run."""
    calls: list = []

    def _which(name, repo_path=None):
        return f"/opt/fake/bin/{name}" if name in outputs else None

    def _run(cmd, cwd=None, timeout=300, input=None, env=None):
        calls.append(list(cmd))
        tool = Path(cmd[0]).name
        if tool not in outputs:
            raise RuntimeError(f"test ran {tool} without faking it")
        out = outputs[tool]
        return out(cmd, cwd) if callable(out) else out

    monkeypatch.setattr(external, "which", _which)
    monkeypatch.setattr(external, "run", _run)
    return calls
