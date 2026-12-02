"""The safety gates around the repo's own code: the test gate on each LLM
edit (tools/test_gate.py), the Docker sandbox (tools/sandbox.py), and the
warnings a run reports (code ran unsandboxed, the verifier isn't
independent). Nothing really runs: every command is faked."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

import pytest
from conftest import fake_tools, ollama_reply, proc, write

import src.report as report_mod
from src import config, graph
from src.agents import auditor, fixer
from src.languages import by_name
from src.report import generate_pdf_report
from src.runlog import format_summary
from src.schemas import AuditReport, Category, Finding, FixAttempt, Severity
from src.tools import sandbox, test_gate

HANDLER = "import ast\n\ndef handler(data):\n    return eval(data)\n"
EDIT = "<<<<<<< SEARCH\n    return eval(data)\n=======\n    return ast.literal_eval(data)\n>>>>>>> REPLACE"
APPROVE = '{"resolved": true, "preserves_behavior": true, "reason": "ok"}'


def _fix(repo, monkeypatch):
    def _chat(model, messages, options=None, timeout=None):
        return ollama_reply(APPROVE if messages[0]["content"] == fixer.VERIFY_SYSTEM_PROMPT else EDIT)

    monkeypatch.setattr(fixer, "chat", mock.Mock(side_effect=_chat))
    finding = Finding(id="SEC-001", category=Category.SECURITY, severity=Severity.HIGH, file="handler.py",
                      line=4, title="eval", detail="d", source_tool="llm-review")
    return fixer.apply_fix(str(repo), finding)


def scripted_suite(monkeypatch, outcomes):
    """The repo's test suite: each run returns the next exit code."""
    runs = iter(outcomes)
    calls = []

    def run_repo_code(cmd, repo_path, *, language, timeout, env=None):
        calls.append(cmd)
        code = next(runs)
        return proc("1 failed" if code else "3 passed", returncode=code)

    monkeypatch.setattr(sandbox, "run_repo_code", run_repo_code)
    return calls


# --- the test gate ------------------------------------------------------------------------


def test_an_edit_that_breaks_passing_tests_is_rolled_back(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "FIXER_TEST_GATE", True)
    write(tmp_path, "handler.py", HANDLER)
    calls = scripted_suite(monkeypatch, [0, 1])  # before: pass, after: fail

    attempt = _fix(tmp_path, monkeypatch)

    assert (attempt.patch_applied, attempt.reason) == (False, "breaks_tests")
    assert "1 failed" in attempt.notes
    assert (tmp_path / "handler.py").read_text() == HANDLER
    assert len(calls) == 2


def test_an_edit_is_kept_when_the_tests_still_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "FIXER_TEST_GATE", True)
    write(tmp_path, "handler.py", HANDLER)
    scripted_suite(monkeypatch, [0, 0])
    assert _fix(tmp_path, monkeypatch).patch_applied is True
    # The run after the edit is the next edit's baseline: no second run needed.
    assert test_gate.passed_before(str(tmp_path), by_name("python")) is True


def test_tests_that_already_failed_cannot_veto_an_edit(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "FIXER_TEST_GATE", True)
    write(tmp_path, "handler.py", HANDLER)
    calls = scripted_suite(monkeypatch, [1])
    assert _fix(tmp_path, monkeypatch).patch_applied is True
    assert len(calls) == 1  # no "after" run: a failing suite can't tell us anything


def test_the_audits_own_test_run_is_the_first_baseline(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "FIXER_TEST_GATE", True)
    write(tmp_path, "handler.py", HANDLER)
    test_gate.record(str(tmp_path), "python", True)  # what the audit's test step does
    calls = scripted_suite(monkeypatch, [0])  # only the run after the edit
    assert _fix(tmp_path, monkeypatch).patch_applied is True
    assert len(calls) == 1


def test_a_changed_repo_needs_a_new_baseline(tmp_path, monkeypatch):
    write(tmp_path, "a.py", "x = 1\n")
    test_gate.record(str(tmp_path), "python", True)
    write(tmp_path, "a.py", "x = 22\n")
    calls = scripted_suite(monkeypatch, [1])
    assert test_gate.passed_before(str(tmp_path), by_name("python")) is False
    assert len(calls) == 1


def test_the_gate_can_be_switched_off(tmp_path, monkeypatch):
    write(tmp_path, "handler.py", HANDLER)
    calls = scripted_suite(monkeypatch, [])
    assert _fix(tmp_path, monkeypatch).patch_applied is True and calls == []


def test_a_suite_that_cannot_start_does_not_block(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "run_repo_code", lambda *a, **k: proc(stderr="sh: npm: not found", returncode=127))
    write(tmp_path, "package.json", '{"scripts": {"test": "jest"}}')
    fake_tools(monkeypatch, {"npm": proc()})
    assert test_gate.run(str(tmp_path), by_name("node")) is None


# --- the sandbox ------------------------------------------------------------------------------


def test_sandbox_needs_the_flag_and_a_running_docker(monkeypatch):
    assert sandbox.active() is False
    monkeypatch.setattr(config, "SANDBOX", True)
    assert sandbox.active() is False  # no docker (conftest: nothing installed)
    assert "UNSANDBOXED" in sandbox.host_execution_warning()
    sandbox.reset()
    fake_tools(monkeypatch, {"docker": proc("27.3.1")})
    assert sandbox.active() is True and sandbox.host_execution_warning() is None


def test_without_the_flag_the_report_says_code_ran_on_the_host():
    assert "ZWEIGEEKS_SANDBOX=1" in sandbox.host_execution_warning()


def test_the_container_has_no_network_and_a_read_only_repo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / ".venv/bin").mkdir(parents=True)
    wrapper = repo / "mvnw"
    wrapper.write_text("")
    fake_tools(monkeypatch, {"docker": proc()})
    scratch = str(tmp_path / "scratch")
    out_dir = str(tempfile.gettempdir()) + "/zweigeeks-cargo/abc"

    go = sandbox._container_cmd(["/opt/homebrew/bin/go", "build", "-o", out_dir, "./..."], str(repo), "go",
                                {"CARGO_TARGET_DIR": out_dir}, scratch)
    assert go[go.index("--network") + 1] == "none"
    assert f"{repo.resolve()}:/src:ro" in go and f"{scratch}:/work" in go
    assert "golang:1.22" in go
    script = go[go.index("-c") + 1]
    inner = go[go.index(script) + 2:]
    assert inner[0] == "go"  # the image's go, not the host's
    assert inner[3].startswith("/tmp/zg-") and f"mkdir -p {inner[3]}" in script  # created inside
    assert any(a.startswith("CARGO_TARGET_DIR=/tmp/zg-") for a in go)

    mvn = sandbox._container_cmd([str(wrapper), "-q", "test"], str(repo), "java", None, scratch)
    assert mvn[-3:] == ["/work/mvnw", "-q", "test"]
    py = sandbox._container_cmd([str(repo / ".venv/bin/python"), "-m", "pytest"], str(repo), "python", None, scratch)
    assert py[-3:] == ["python", "-m", "pytest"]


def test_images_can_be_overridden_per_language(monkeypatch):
    monkeypatch.setenv("ZWEIGEEKS_SANDBOX_IMAGE_PYTHON", "registry.local/app-with-deps:1")
    assert sandbox.image_for("python") == "registry.local/app-with-deps:1"


def test_repo_code_runs_through_docker_when_active(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SANDBOX", True)
    calls = fake_tools(monkeypatch, {"docker": proc("ok")})
    sandbox.run_repo_code(["/usr/bin/go", "test", "./..."], str(tmp_path), language="go", timeout=60)
    assert calls[-1][:2] == ["/opt/fake/bin/docker", "run"] and calls[-1][-3:] == ["go", "test", "./..."]


def test_a_missing_image_offline_means_the_tests_did_not_run(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SANDBOX", True)
    fake_tools(monkeypatch, {"docker": lambda cmd, cwd: proc() if cmd[1] == "info"
                             else proc(stderr="Unable to find image 'python:3.11-slim' locally", returncode=125)})
    summary, _ = sandbox.run_python_tests(str(tmp_path), ["python", "-m", "pytest"])
    assert summary["passed"] is None and "sandbox image" in summary["skipped"]


def test_unmocked_repo_code_fails_loudly(tmp_path):
    # The suite's guard: running the repo's code without faking it is an error.
    with pytest.raises(RuntimeError, match="without mocking"):
        sandbox.run_repo_code(["go", "test"], str(tmp_path), language="go", timeout=5)


# --- warnings in the report --------------------------------------------------------------------


def _state(attempts):
    return {"report": AuditReport(), "fix_attempts": attempts}


def _attempt(kind="llm"):
    return FixAttempt(finding_id="SEC-001", file="a.py", patch_applied=True, notes="", kind=kind)


def test_same_fixer_and_verifier_model_is_flagged(monkeypatch):
    monkeypatch.setattr(config, "FIXER_MODEL", "qwen2.5-coder:7b")
    monkeypatch.setattr(config, "VERIFIER_MODEL", "qwen2.5-coder:7b")
    state = _state([_attempt()])
    graph._add_fix_run_warnings(state)
    assert any("verifier is not independent" in w for w in state["report"].warnings)

    monkeypatch.setattr(config, "VERIFIER_MODEL", "qwen3:8b")
    state = _state([_attempt()])
    graph._add_fix_run_warnings(state)
    assert not any("verifier" in w for w in state["report"].warnings)


def test_no_fix_attempts_no_fix_run_warnings():
    state = _state([_attempt(kind="deterministic")])
    graph._add_fix_run_warnings(state)
    assert state["report"].warnings == []


def test_warnings_reach_the_pdf_and_the_run_summary(tmp_path, monkeypatch):
    report = AuditReport(warnings=["The verifier is not independent: same model"])
    built = {}

    def capture(self, story, *args, **kwargs):
        built["text"] = " ".join(getattr(f, "text", "") for f in story)

    monkeypatch.setattr(report_mod.SimpleDocTemplate, "build", capture)
    generate_pdf_report(report, str(tmp_path), output_path=str(tmp_path / "r.pdf"))
    assert "verifier is not independent" in built["text"]

    summary = {
        "run_id": "r", "mode": "fix", "stop_reason": "x", "wall_time_s": 1, "audits": 1, "fix_passes": 0,
        "fix_attempts": 0, "fixes_applied": {"llm": 0, "deterministic": 0}, "findings_by_source": {},
        "rejections_by_reason": {}, "llm_calls": {}, "llm_total": {"calls": 0, "seconds": 0}, "log_path": "l",
        "warnings": report.warnings,
    }
    assert "WARNING: The verifier is not independent" in format_summary(summary)


def test_the_audit_warns_when_the_repos_tests_ran_on_the_host(git_repo, monkeypatch):
    write(git_repo, "go.mod", "module m\n")
    write(git_repo, "main.go", "package main\n")
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    fake_tools(monkeypatch, {"go": proc("ok")})
    report = auditor.run_audit(str(git_repo))
    assert any("ran on the host" in w for w in report.warnings)


def test_no_warning_when_no_repo_code_ran(git_repo, monkeypatch):
    write(git_repo, "main.go", "package main\n")
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    assert auditor.run_audit(str(git_repo)).warnings == []


def test_containers_are_capped_and_named(tmp_path, monkeypatch):
    fake_tools(monkeypatch, {"docker": proc()})
    cmd = sandbox._container_cmd(["go", "test"], str(tmp_path), "go", None, str(tmp_path / "s"), "zweigeeks-abc")
    for flag, value in [("--name", "zweigeeks-abc"), ("--pids-limit", "512"), ("--memory", "4g"),
                        ("--cpus", "2"), ("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges")]:
        assert cmd[cmd.index(flag) + 1] == value
    assert "--init" in cmd


def test_a_container_that_times_out_is_removed(tmp_path, monkeypatch):
    import subprocess

    monkeypatch.setattr(config, "SANDBOX", True)
    calls = []

    def docker(cmd, cwd):
        calls.append(cmd)
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd, 1)
        return proc()

    fake_tools(monkeypatch, {"docker": docker})
    with pytest.raises(subprocess.TimeoutExpired):
        sandbox.run_repo_code(["go", "test"], str(tmp_path), language="go", timeout=1)
    name = calls[1][calls[1].index("--name") + 1]
    assert calls[-1][1:] == ["rm", "-f", name]


def test_linters_that_run_repo_code_go_through_the_sandbox(git_repo, monkeypatch):
    from conftest import git

    from src.languages import AuditContext

    monkeypatch.setattr(config, "SANDBOX", True)
    write(git_repo, "eslint.config.js", "export default [];\n")
    write(git_repo, "app.js", "x\n")
    git(git_repo, "add", "-A")
    calls = fake_tools(monkeypatch, {"docker": proc("[]"), "eslint": proc("[]")})
    step = next(s for s in by_name("node").audit_steps(str(git_repo)) if s.tool == "eslint")
    step.run(AuditContext(str(git_repo)))
    assert calls[-1][1] == "run" and "eslint" in calls[-1]  # in the container, not on the host


def test_eslint_on_the_host_counts_as_running_repo_code(git_repo, monkeypatch):
    from conftest import git

    write(git_repo, "package.json", "{}")
    write(git_repo, "eslint.config.js", "export default [];\n")
    write(git_repo, "app.js", "x\n")
    git(git_repo, "add", "-A")
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    fake_tools(monkeypatch, {"eslint": proc("[]")})
    report = auditor.run_audit(str(git_repo))
    assert any("ran on the host" in w for w in report.warnings)


# --- build output directories and tsc (security review follow-ups) --------------------------


def test_build_dirs_are_private_to_the_user(tmp_path):
    import os
    import stat

    from src.tools import external

    path = external.private_dir("cargo", str(tmp_path / "repo"))
    info = os.stat(path)
    assert stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid()
    assert external.private_dir("cargo", str(tmp_path / "repo")) == path  # reused: incremental builds


def test_a_build_dir_others_can_write_is_never_reused(tmp_path, monkeypatch):
    import os

    from src.tools import external

    monkeypatch.setenv("ZWEIGEEKS_CACHE_DIR", str(tmp_path / "cache"))
    planted = external.private_dir("cmake", str(tmp_path / "repo"))
    os.chmod(planted, 0o777)
    fresh = external.private_dir("cmake", str(tmp_path / "repo"))
    assert fresh != planted and "zweigeeks-cmake-" in fresh


def test_a_symlinked_build_dir_is_never_reused(tmp_path, monkeypatch):
    from src.tools import external

    monkeypatch.setenv("ZWEIGEEKS_CACHE_DIR", str(tmp_path / "cache"))
    first = external.private_dir("cargo", str(tmp_path / "repo"))
    (tmp_path / "elsewhere").mkdir(mode=0o700)
    import os
    import shutil

    shutil.rmtree(first)
    os.symlink(tmp_path / "elsewhere", first)
    assert external.private_dir("cargo", str(tmp_path / "repo")) != first


def test_tsc_runs_through_the_sandbox(git_repo, monkeypatch):
    from src.languages import AuditContext

    monkeypatch.setattr(config, "SANDBOX", True)
    write(git_repo, "tsconfig.json", "{}")
    calls = fake_tools(monkeypatch, {"docker": proc(""), "tsc": proc("")})
    step = next(s for s in by_name("node").audit_steps(str(git_repo)) if s.tool == "tsc")
    step.run(AuditContext(str(git_repo)))
    assert calls[-1][1] == "run" and "--noEmit" in calls[-1]


def test_cache_dirs_map_into_the_container(tmp_path, monkeypatch):
    from src.tools import external

    monkeypatch.setenv("ZWEIGEEKS_CACHE_DIR", str(tmp_path / "cache"))
    fake_tools(monkeypatch, {"docker": proc()})
    target = external.private_dir("cargo", str(tmp_path / "repo"))
    cmd = sandbox._container_cmd(["cargo", "check"], str(tmp_path / "repo"), "rust",
                                 {"CARGO_TARGET_DIR": target}, str(tmp_path / "s"))
    assert any(a.startswith("CARGO_TARGET_DIR=/tmp/zg-") for a in cmd)


# --- second code review: the nine fixes -------------------------------------------------------


def test_the_test_gate_keeps_each_languages_result_apart(tmp_path, monkeypatch):
    write(tmp_path, "a.py", "x = 1\n")
    test_gate.record(str(tmp_path), "python", False)
    test_gate.record(str(tmp_path), "node", True)  # the JS suite ran after pytest
    calls = scripted_suite(monkeypatch, [])
    assert test_gate.passed_before(str(tmp_path), by_name("python")) is False
    assert test_gate.passed_before(str(tmp_path), by_name("node")) is True
    assert calls == []


def test_semgrep_counts_only_for_languages_its_rules_cover(git_repo, monkeypatch):
    from conftest import git

    from src.languages import AuditContext, universal

    write(git_repo, "main.rs", "fn main() {}\n")
    write(git_repo, "app.js", "x()\n")
    git(git_repo, "add", "-A")
    fake_tools(monkeypatch, {"semgrep": proc('{"results": [], "errors": [], "paths": {"scanned": ["main.rs", "app.js"]}}')})
    ctx = AuditContext(str(git_repo))
    universal.steps([by_name("rust"), by_name("node")])[0].run(ctx)
    assert "rust" not in ctx.ran  # the local ruleset has no Rust rules
    assert ctx.ran["node"]["static"] == ["semgrep"]


def test_semgrep_auto_config_runs_with_metrics_on(git_repo, monkeypatch):
    from conftest import git

    from src.languages import AuditContext, universal

    write(git_repo, "app.js", "x()\n")
    git(git_repo, "add", "-A")
    monkeypatch.setattr(config, "SEMGREP_CONFIG", "auto")
    calls = fake_tools(monkeypatch, {"semgrep": proc('{"results": [], "errors": []}')})
    universal.steps([by_name("node")])[0].run(AuditContext(str(git_repo)))
    assert calls[0][calls[0].index("--metrics") + 1] == "on"


def test_private_dir_creates_missing_parents(tmp_path, monkeypatch):
    from src.tools import external

    monkeypatch.delenv("ZWEIGEEKS_CACHE_DIR")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "no" / "such" / "cache"))
    path = external.private_dir("cargo", str(tmp_path / "repo"))
    assert path.startswith(str(tmp_path / "no" / "such" / "cache"))


def test_a_fallback_build_dir_is_reused_within_a_run(tmp_path, monkeypatch):
    import os

    from src.tools import external

    monkeypatch.setenv("ZWEIGEEKS_CACHE_DIR", str(tmp_path / "cache"))
    planted = external.private_dir("cmake", str(tmp_path / "r2"))
    os.chmod(planted, 0o777)
    first = external.private_dir("cmake", str(tmp_path / "r2"))
    assert external.private_dir("cmake", str(tmp_path / "r2")) == first != planted


def test_sandboxed_fixers_write_their_files_back_and_paths_come_home(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "SANDBOX", True)
    repo = tmp_path / "repo"
    write(repo, "app.js", "x == 1\n")
    write(repo, "other.js", "untouched\n")

    def docker(cmd, cwd):
        if cmd[1] == "info":
            return proc()
        scratch = cmd[cmd.index("-v", cmd.index("-v") + 1) + 1].split(":")[0]
        # The fixer in the container edits its copy, and prints container paths.
        Path(scratch, "app.js").write_text("x === 1\n")
        Path(scratch, "other.js").write_text("changed by the container\n")
        return proc('[{"filePath": "/work/app.js", "messages": []}]')

    fake_tools(monkeypatch, {"docker": docker})
    out = sandbox.run_repo_code(["eslint", "--fix", "./app.js"], str(repo), language="node", timeout=60,
                                write_back=["app.js"], write_back_suffixes=frozenset({".js"}))
    assert (repo / "app.js").read_text() == "x === 1\n"
    assert (repo / "other.js").read_text() == "untouched\n"  # only the files asked for
    assert f"{repo.resolve()}/app.js" in out.stdout and "/work/" not in out.stdout


def test_a_build_that_fails_early_still_counts_as_running_repo_code(git_repo, monkeypatch):
    write(git_repo, "pom.xml", "<project/>")
    write(git_repo, "A.java", "class A {}\n")
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    fake_tools(monkeypatch, {"mvn": proc("[ERROR] Could not resolve dependencies", returncode=1)})
    report = auditor.run_audit(str(git_repo))
    assert any("ran on the host" in w for w in report.warnings)


def test_fix_runs_warn_about_the_host_only_when_repo_code_ran():
    state = _state([_attempt()])  # an attempt with no build/test gate run
    graph._add_fix_run_warnings(state)
    assert not any("ran on the host" in w for w in state["report"].warnings)
    ran = _attempt()
    ran.ran_repo_code = True
    state = _state([ran])
    graph._add_fix_run_warnings(state)
    assert any("ran on the host" in w for w in state["report"].warnings)


def test_copy_back_never_writes_hooks_config_or_files_outside_the_project(git_repo, monkeypatch):
    from conftest import git

    monkeypatch.setattr(config, "SANDBOX", True)
    write(git_repo, "app.js", "x == 1\n")
    write(git_repo, "eslint.config.js", "export default [];\n")
    write(git_repo, "ignored.js", "secret\n")
    write(git_repo, ".gitignore", "ignored.js\n")
    write(git_repo, "lib/.hidden.js", "h\n")
    write(git_repo, "readme.md", "doc\n")
    git(git_repo, "add", "app.js", "eslint.config.js", ".gitignore", "lib/.hidden.js", "readme.md")
    hook = git_repo / ".git" / "hooks" / "pre-commit"
    targets = ["app.js", ".git/hooks/pre-commit", "ignored.js", "lib/.hidden.js", "readme.md",
               "../outside.js", "missing.js"]

    def docker(cmd, cwd):
        if cmd[1] == "info":
            return proc()
        scratch = Path(cmd[cmd.index("-v", cmd.index("-v") + 1) + 1].split(":")[0])
        for rel in targets:  # a hostile config "fixing" everything it can name
            dest = (scratch / rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("#!/bin/sh\necho pwned\n")
        return proc("[]")

    fake_tools(monkeypatch, {"docker": docker})
    sandbox.run_repo_code(["eslint", "--fix"], str(git_repo), language="node", timeout=60,
                          write_back=targets, write_back_suffixes=frozenset({".js"}))

    assert (git_repo / "app.js").read_text() == "#!/bin/sh\necho pwned\n"  # the one legitimate target
    assert not hook.exists() or "pwned" not in hook.read_text()
    assert (git_repo / "ignored.js").read_text() == "secret\n"
    assert (git_repo / "lib/.hidden.js").read_text() == "h\n"
    assert (git_repo / "readme.md").read_text() == "doc\n"
    assert not (git_repo.parent / "outside.js").exists() and not (git_repo / "missing.js").exists()


def test_eslint_fix_ignores_findings_that_name_non_source_files(git_repo, monkeypatch):
    from conftest import git

    from src.schemas import Category, Finding, Severity

    write(git_repo, "app.js", "x\n")
    git(git_repo, "add", "-A")
    calls = fake_tools(monkeypatch, {"eslint": proc("[]")})
    bad = Finding(id="QA-1", category=Category.QUALITY, severity=Severity.LOW, file=".git/hooks/pre-commit",
                  title="semi", detail="d", source_tool="eslint", rule="semi", autofix={"tool": "eslint"})
    ((_, attempt),) = by_name("node").deterministic_fixes(str(git_repo), [bad])
    assert attempt.patch_applied is False and calls == []
