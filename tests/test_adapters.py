"""The language adapters' own tools (src/languages/*.py): each parser on a
fixture of the tool's output (tests/fixtures/tool_output, see its README
for which are real captures), each step with the tool faked or missing,
test commands, build checks, deterministic fixes and extra syntax gates.
No tool runs: conftest.fake_tools stands in for all of them."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest
from conftest import TOOL_OUTPUT, fake_tools, git, ollama_reply, proc, write

from src import languages
from src.agents import auditor, deterministic
from src.fingerprint import assign_fingerprints
from src.languages import AuditContext, by_name, cpp, csharp, go, java, javascript, ruby, rust
from src.schemas import AuditReport, Category, Severity


def fixture(name: str, repo: Path | str = "/repo") -> str:
    return (TOOL_OUTPUT / name).read_text().replace("/repo/", f"{repo}/")


def step(adapter_name: str, tool: str):
    return next(s for s in by_name(adapter_name).audit_steps("/repo") if s.tool == tool)


def shape(findings):
    return [(f.source_tool, f.rule, f.file, f.line, f.severity, f.category) for f in findings]


# --- detection --------------------------------------------------------------------------


@pytest.mark.parametrize("marker, name", [
    ("go.mod", "go"), ("Cargo.toml", "rust"), ("pom.xml", "java"), ("build.gradle.kts", "java"),
    ("Gemfile", "ruby"), ("shop.gemspec", "ruby"), ("CMakeLists.txt", "cpp"), ("Shop.csproj", "csharp"),
    ("Shop.sln", "csharp"), ("package.json", "node"),
])
def test_each_language_is_detected_by_its_marker(tmp_path, marker, name):
    write(tmp_path, marker, "")
    assert [a.name for a in languages.detect(str(tmp_path))] == [name]


@pytest.mark.parametrize("file, name", [
    ("x.go", "go"), ("x.rs", "rust"), ("X.java", "java"), ("x.rb", "ruby"), ("x.c", "cpp"),
    ("x.hpp", "cpp"), ("X.cs", "csharp"), ("x.mjs", "node"),
])
def test_each_language_is_found_by_extension_without_markers(tmp_path, file, name):
    write(tmp_path, f"src/{file}", "")
    assert [a.name for a in languages.detect(str(tmp_path))] == [name]


# --- JavaScript / TypeScript ------------------------------------------------------------------


def test_eslint_json_becomes_findings():
    data = json.loads(fixture("eslint.json"))
    assert shape(javascript.eslint_findings(data, "/repo")) == [
        ("eslint", "no-unused-vars", "app.js", 1, Severity.MEDIUM, Category.QUALITY),
        ("eslint", "eqeqeq", "app.js", 2, Severity.LOW, Category.QUALITY),
        ("eslint", "no-eval", "app.js", 3, Severity.MEDIUM, Category.SECURITY),
    ]


def test_tsc_errors_become_findings():
    found = javascript.tsc_findings(fixture("tsc.txt"), "/repo")
    assert [(f.rule, f.file, f.line) for f in found] == [
        ("TS2322", "src/cart.ts", 12), ("TS2339", "src/api/users.ts", 40),
    ]


def test_eslint_is_skipped_without_a_config_or_without_eslint(tmp_path, monkeypatch):
    write(tmp_path, "app.js", "x\n")
    ctx = AuditContext(str(tmp_path))
    assert "eslint not installed" in step("node", "eslint").unavailable(ctx)
    fake_tools(monkeypatch, {"eslint": proc("[]")})
    assert "no ESLint config" in step("node", "eslint").unavailable(ctx)
    write(tmp_path, "eslint.config.js", "export default [];\n")
    assert step("node", "eslint").unavailable(ctx) is None


def test_eslint_step_runs_on_project_files_only(git_repo, monkeypatch):
    write(git_repo, "eslint.config.js", "export default [];\n")
    write(git_repo, "app.js", "const unused = 1;\n")
    write(git_repo, "node_modules/lib/x.js", "junk\n")
    git(git_repo, "add", "-A")
    calls = fake_tools(monkeypatch, {"eslint": proc(fixture("eslint.json", git_repo), returncode=1)})
    result = step("node", "eslint").run(AuditContext(str(git_repo)))
    assert len(result.findings) == 3
    assert sorted(a for a in calls[0] if a.endswith(".js")) == ["./app.js", "./eslint.config.js"]


def test_npm_test_needs_a_real_test_script(tmp_path, monkeypatch):
    adapter = by_name("node")
    fake_tools(monkeypatch, {"npm": proc()})
    write(tmp_path, "package.json", json.dumps({"scripts": {"test": 'echo "Error: no test specified" && exit 1'}}))
    assert adapter.test_command(str(tmp_path)) is None
    assert "no \"test\" script" in adapter.test_skip_reason(str(tmp_path))
    write(tmp_path, "package.json", json.dumps({"scripts": {"test": "node --test"}}))
    assert adapter.test_command(str(tmp_path))[1:] == ["test", "--silent"]


def test_eslint_fix_is_settled_by_rerunning(git_repo, monkeypatch):
    write(git_repo, "eslint.config.js", "export default [];\n")
    write(git_repo, "app.js", "const unused = 1;\nexport function same(a, b) { return a == b; }\n")
    git(git_repo, "add", "-A")
    leftover = [{"filePath": f"{git_repo}/app.js", "messages": [
        {"ruleId": "no-unused-vars", "severity": 2, "message": "unused", "line": 1},
    ]}]
    fixable = [{"filePath": f"{git_repo}/app.js", "messages": [
        {"ruleId": "eqeqeq", "severity": 1, "message": "==", "line": 2, "fix": {"range": [0, 1], "text": "==="}},
    ]}]
    findings = javascript.eslint_findings(leftover, str(git_repo)) + javascript.eslint_findings(fixable, str(git_repo))
    assign_fingerprints(findings, str(git_repo))
    calls = fake_tools(monkeypatch, {"eslint": proc(json.dumps(leftover), returncode=1)})

    results = by_name("node").deterministic_fixes(str(git_repo), findings)

    assert "--fix" in calls[0]
    assert [(f.rule, a.patch_applied) for f, a in results] == [("no-unused-vars", False), ("eqeqeq", True)]


def test_node_check_backs_up_the_tree_sitter_gate(monkeypatch):
    def node(cmd, cwd):
        return proc(stderr="SyntaxError: Unexpected token", returncode=1) if "broken" in Path(cmd[-1]).read_text() \
            else proc()
    fake_tools(monkeypatch, {"node": node})
    adapter = by_name("node")
    # Valid to tree-sitter, rejected by node (a stand-in for what the grammar misses).
    assert "node --check" in adapter.syntax_gate("a.js", "let a = 1;\n", "let a = 1; // broken\n")
    assert adapter.syntax_gate("a.js", "let a = 1; // broken\n", "let a = 2; // broken\n") is None  # already failing


def test_typescript_build_gate_uses_tsc_only_with_a_tsconfig(tmp_path, monkeypatch):
    calls = fake_tools(monkeypatch, {"tsc": proc("src/a.ts(1,1): error TS1005: ';' expected.", returncode=2)})
    adapter = by_name("node")
    assert adapter.check_build(str(tmp_path), "a.ts") is None
    write(tmp_path, "tsconfig.json", "{}")
    ok, why = adapter.check_build(str(tmp_path), "a.ts")
    assert ok is False and "TS1005" in why
    assert calls[-1][1:3] == ["--noEmit", "--pretty"]


# --- Go ----------------------------------------------------------------------------------------


def test_go_vet_output_becomes_findings():
    found = go.vet_findings(fixture("go-vet.txt"), "/repo")
    assert [(f.file, f.line, f.rule) for f in found] == [
        ("billing/invoice.go", 14, "go-vet"), ("billing/invoice.go", 22, "go-vet"), ("main.go", 9, "go-vet"),
    ]


def test_gofmt_lists_files_and_fixes_them_without_the_model(git_repo, monkeypatch):
    write(git_repo, "main.go", "package main\nfunc main(){}\n")
    git(git_repo, "add", "-A")
    found = go.gofmt_findings("main.go\n", str(git_repo))
    assert [(f.file, f.autofix) for f in found] == [("main.go", {"tool": "gofmt"})]
    assert AuditReport(findings=[f.model_copy(update={"id": "QA-1"}) for f in found]).fixable_findings("low") == []
    calls = fake_tools(monkeypatch, {"gofmt": proc("")})  # -w, then -l lists nothing left
    (result,) = by_name("go").deterministic_fixes(str(git_repo), found)
    assert result[1].patch_applied is True
    assert calls[0][1] == "-w" and calls[1][1] == "-l"


def test_govulncheck_reports_each_advisory_once_at_its_strongest_level(tmp_path):
    write(tmp_path, "i18n/pick.go", "package i18n\n")
    write(tmp_path, "go.mod", "module example.com/shop\n")
    found, reported = go.govulncheck_findings(fixture("govulncheck.json", tmp_path), str(tmp_path))
    assert [(f.rule, f.file, f.line, f.severity) for f in found] == [
        ("golang.org/x/text:GO-2022-1059", "i18n/pick.go", 11, Severity.HIGH),   # called from our code
        ("golang.org/x/text:GO-2021-0113", "go.mod", None, Severity.MEDIUM),     # only imported
    ]
    assert "v0.3.8" in found[0].resolution
    # osv-scanner (go.mod) won't report them again.
    assert ("golang-org/x/text", "CVE-2022-32149") in reported


def test_go_build_check_writes_its_binary_outside_the_repo(tmp_path, monkeypatch):
    write(tmp_path, "go.mod", "module m\n")
    calls = fake_tools(monkeypatch, {"go": proc(stderr="./main.go:3:2: undefined: x", returncode=1)})
    ok, why = by_name("go").check_build(str(tmp_path), "main.go")
    assert ok is False and "undefined: x" in why
    out = calls[0][calls[0].index("-o") + 1]
    assert not out.startswith(str(tmp_path)) and calls[0][-1] == "./..."


def test_go_tools_missing_are_skips(tmp_path):
    ctx = AuditContext(str(tmp_path))
    assert "go not installed" in step("go", "go vet").unavailable(ctx)
    assert "govulncheck not installed" in step("go", "govulncheck").unavailable(ctx)
    assert by_name("go").test_command(str(tmp_path)) is None


# --- Rust --------------------------------------------------------------------------------------


def test_clippy_messages_for_the_repos_own_files(tmp_path):
    write(tmp_path, "src/main.rs", "fn main() {}\n")
    write(tmp_path, "src/cart.rs", "\n" * 30)
    found = rust.clippy_findings(fixture("clippy.jsonl", tmp_path), str(tmp_path))
    assert [(f.rule, f.file, f.line, f.severity) for f in found] == [
        ("unused_variables", "src/main.rs", 6, Severity.LOW),
        ("clippy::if_same_then_else", "src/cart.rs", 12, Severity.LOW),
        ("E0425", "src/cart.rs", 20, Severity.HIGH),
    ]  # the dependency's warning and the summary line without a span are left out


def test_cargo_builds_outside_the_repo(tmp_path, monkeypatch):
    write(tmp_path, "Cargo.toml", "[package]\nname='x'\n")
    fake_tools(monkeypatch, {"cargo": proc()})
    seen = {}
    real = rust.run_build

    def spy(cmd, repo, language, env=None):
        seen["env"] = env
        return real(cmd, repo, language, env=env)

    monkeypatch.setattr(rust, "run_build", spy)
    assert by_name("rust").check_build(str(tmp_path), "src/main.rs") == (True, "")
    assert not seen["env"]["CARGO_TARGET_DIR"].startswith(str(tmp_path))


def test_missing_clippy_component_is_a_skip(tmp_path, monkeypatch):
    fake_tools(monkeypatch, {"cargo": proc(stderr="error: no such command: `clippy`", returncode=101)})
    result = step("rust", "clippy").run(AuditContext(str(tmp_path)))
    assert result.ran is False and "rustup component add clippy" in result.skip_reason


# --- Java --------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["maven-compile.txt", "gradle-compile.txt"])
def test_compiler_output_becomes_findings(name):
    found = java.compiler_findings(fixture(name), "/repo")
    assert ("javac", "javac-error", "src/main/java/shop/Cart.java", 12, Severity.HIGH, Category.QUALITY) in shape(found)


def test_maven_wrapper_is_preferred_and_gradle_falls_back_to_path(tmp_path, monkeypatch):
    fake_tools(monkeypatch, {"mvn": proc(), "gradle": proc()})
    write(tmp_path, "pom.xml", "<project/>")
    assert java.commands(str(tmp_path))["compile"][1:] == ["-q", "-B", "compile"]
    wrapper = write(tmp_path, "mvnw", "#!/bin/sh\n")
    wrapper.chmod(0o755)
    assert java.commands(str(tmp_path))["test"][0] == str(wrapper)
    (tmp_path / "pom.xml").unlink()
    write(tmp_path, "build.gradle", "")
    assert java.commands(str(tmp_path))["compile"][-1] == "compileJava"


def test_a_build_that_fails_before_compiling_checked_nothing(tmp_path, monkeypatch):
    write(tmp_path, "pom.xml", "<project/>")
    fake_tools(monkeypatch, {"mvn": proc("[ERROR] Could not resolve dependencies for project shop", returncode=1)})
    result = step("java", "javac").run(AuditContext(str(tmp_path)))
    assert result.ran is False and "Could not resolve dependencies" in result.skip_reason


# --- Ruby --------------------------------------------------------------------------------------


def test_rubocop_json_becomes_findings():
    found = ruby.rubocop_findings(json.loads(fixture("rubocop.json")), "/repo")
    assert [(f.rule, f.file, f.line, f.severity, f.category, bool(f.autofix)) for f in found] == [
        ("Style/StringLiterals", "app/models/cart.rb", 3, Severity.LOW, Category.QUALITY, True),
        ("Lint/UselessAssignment", "app/models/cart.rb", 7, Severity.LOW, Category.QUALITY, False),
        ("Security/Eval", "app/helpers/run.rb", 2, Severity.MEDIUM, Category.SECURITY, False),
    ]


def test_rubocop_crash_is_a_skip(git_repo, monkeypatch):
    write(git_repo, "a.rb", "x = 1\n")
    git(git_repo, "add", "-A")
    fake_tools(monkeypatch, {"rubocop": proc("", "Error: invalid .rubocop.yml", returncode=2)})
    result = step("ruby", "rubocop").run(AuditContext(str(git_repo)))
    assert result.ran is False and "invalid .rubocop.yml" in result.skip_reason


@pytest.mark.parametrize("files, gemfile, expected", [
    ({"spec/a_spec.rb": ""}, "gem 'rspec'\n", ["exec", "rspec"]),
    ({"Rakefile": ""}, "gem 'minitest'\n", ["exec", "rake", "test"]),
    ({"lib/a.rb": ""}, "gem 'rspec'\n", None),
])
def test_ruby_test_command(tmp_path, monkeypatch, files, gemfile, expected):
    fake_tools(monkeypatch, {"bundle": proc()})
    write(tmp_path, "Gemfile", gemfile)
    for name, text in files.items():
        write(tmp_path, name, text)
    cmd = by_name("ruby").test_command(str(tmp_path))
    assert (cmd[1:] if cmd else None) == expected


def test_ruby_dash_c_backs_up_the_syntax_gate(monkeypatch):
    fake_tools(monkeypatch, {"ruby": proc()})

    def ruby_c(cmd, cwd=None, timeout=300, input=None, env=None):
        broken = "BROKEN" in (input or "")
        return proc(stderr="-:1: syntax error, unexpected end-of-input", returncode=1) if broken else proc()

    monkeypatch.setattr(ruby.external, "run", ruby_c)
    adapter = by_name("ruby")
    assert "ruby -c" in adapter.syntax_gate("a.rb", "x = 1\n", "x = 1 # BROKEN\n")
    assert adapter.syntax_gate("a.rb", "x = 1\n", "x = 2\n") is None


# --- C / C++ -----------------------------------------------------------------------------------


def test_cppcheck_xml_becomes_findings():
    found = cpp.cppcheck_findings(fixture("cppcheck.xml"), "/repo")
    assert shape(found) == [
        ("cppcheck", "arrayIndexOutOfBounds", "src/parse.c", 14, Severity.HIGH, Category.SECURITY),
        ("cppcheck", "unusedVariable", "src/util.cpp", 5, Severity.LOW, Category.QUALITY),
    ]  # cppcheck's notes about itself (missing system headers, checkers) are left out


def test_cpp_build_gate_only_for_cmake_and_out_of_tree(tmp_path, monkeypatch):
    calls = fake_tools(monkeypatch, {"cmake": proc(), "sh": proc()})
    adapter = by_name("cpp")
    write(tmp_path, "Makefile", "all:\n\tcc main.c\n")
    assert adapter.check_build(str(tmp_path), "main.c") is None
    assert adapter.gate_support(str(tmp_path))["build"] is None
    write(tmp_path, "CMakeLists.txt", "project(x)\n")
    assert adapter.check_build(str(tmp_path), "main.c") == (True, "")
    # Configure and build in one command (one container in the sandbox), by tool name.
    (cmd,) = calls
    assert cmd[:2] == ["sh", "-c"] and 'cmake -S . -B "$1"' in cmd[2] and 'cmake --build "$1"' in cmd[2]
    assert not cmd[-1].startswith(str(tmp_path))


def test_ctest_runs_only_when_cmake_declares_tests(tmp_path, monkeypatch):
    fake_tools(monkeypatch, {"cmake": proc(), "ctest": proc()})
    write(tmp_path, "CMakeLists.txt", "project(x)\n")
    assert by_name("cpp").test_command(str(tmp_path)) is None
    write(tmp_path, "CMakeLists.txt", "project(x)\nenable_testing()\nadd_test(NAME t COMMAND t)\n")
    cmd = by_name("cpp").test_command(str(tmp_path))
    assert "ctest --test-dir" in cmd[2] and "/opt/fake" not in cmd[2]  # tool names, not host paths
    assert not cmd[-1].startswith(str(tmp_path))  # the build dir: outside the repo, passed as $1


# --- C# ----------------------------------------------------------------------------------------


def test_dotnet_build_output_becomes_findings_once_each():
    found = csharp.build_findings(fixture("dotnet-build.txt"), "/repo")
    assert shape(found) == [
        ("dotnet build", "CS0103", "src/Api/Users.cs", 12, Severity.HIGH, Category.QUALITY),
        ("dotnet build", "CA2100", "src/Api/Data.cs", 30, Severity.MEDIUM, Category.SECURITY),
        ("dotnet build", "CS0168", "src/Api/Data.cs", 8, Severity.LOW, Category.QUALITY),
    ]


def test_dotnet_picks_the_solution_when_there_is_one(tmp_path, monkeypatch):
    fake_tools(monkeypatch, {"dotnet": proc()})
    write(tmp_path, "Shop.sln", "")
    write(tmp_path, "Shop.csproj", "")
    assert csharp.build_cmd(str(tmp_path))[1:3] == ["build", "Shop.sln"]
    assert by_name("csharp").test_command(str(tmp_path))[1:3] == ["test", "Shop.sln"]


# --- tests and the audit end to end -------------------------------------------------------


def test_a_failing_suite_is_one_testing_finding(tmp_path, monkeypatch):
    write(tmp_path, "go.mod", "module m\n")
    fake_tools(monkeypatch, {"go": proc("--- FAIL: TestTotal (0.00s)\nFAIL\tm\t0.01s", returncode=1)})
    result = step("go", "go test").run(AuditContext(str(tmp_path)))
    (finding,) = result.findings
    assert (finding.source_tool, finding.category, finding.file) == ("go test", Category.TESTING, None)
    assert "TestTotal" in finding.detail and result.done == {"passed": False}


def test_go_repo_audit_end_to_end(git_repo, monkeypatch):
    write(git_repo, "go.mod", "module example.com/shop\n")
    write(git_repo, "main.go", "package main\n\nfunc main() {\n}\n")
    git(git_repo, "add", "-A")

    def go_tool(cmd, cwd):
        if cmd[1] == "vet":
            return proc(stderr="./main.go:3:1: something odd", returncode=1)
        return proc("ok  \texample.com/shop\t0.01s")  # go test

    fake_tools(monkeypatch, {"go": go_tool, "gofmt": proc("")})
    monkeypatch.setattr(auditor, "chat", mock.Mock(return_value=ollama_reply("[]")))
    events = []

    report = auditor.run_audit(str(git_repo), on_event=lambda e, p: events.append((e, p)))

    assert [(f.source_tool, f.file, f.line) for f in report.findings] == [("go vet", "main.go", 3)]
    started = [p["tool"] for e, p in events if e == "tool_start"]
    assert started[:4] == ["repo-hygiene", "go vet", "gofmt", "go test"]
    skipped = {p["tool"]: p["reason"] for e, p in events if e == "tool_skip"}
    assert "govulncheck not installed" in skipped["govulncheck"]


def test_deterministic_run_routes_findings_to_their_adapter(git_repo, monkeypatch):
    write(git_repo, "main.go", "package main\nfunc main(){}\n")
    git(git_repo, "add", "-A")
    (f,) = go.gofmt_findings("main.go\n", str(git_repo))
    f.id = "QA-001"
    fake_tools(monkeypatch, {"gofmt": proc("")})
    results = deterministic.run(str(git_repo), AuditReport(findings=[f]))
    assert [(a.kind, a.patch_applied) for _, a in results] == [("deterministic", True)] and f.fixed
