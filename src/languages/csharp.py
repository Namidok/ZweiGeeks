"""C# (.NET).

Audit: `dotnet build`, with the compiler's and analyzers' errors and
warnings as findings, and `dotnet test`. Gates: tree-sitter syntax and
symbols, `dotnet build` as the build check (it writes the usual bin/ and
obj/ folders).
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Optional

from .. import config
from ..schemas import Category, Finding, Severity
from ..tools import external, sandbox
from ..tools.project import relative_to_repo
from .base import STATIC, AuditContext, LanguageAdapter, Step, StepResult, new_finding, run_build, tail, tests_step

# src/Api/Users.cs(12,17): error CS0103: The name 'x' does not exist in the current context [/abs/Api.csproj]
_DIAGNOSTIC = re.compile(
    r"^(?P<file>[^(]+\.cs)\((?P<line>\d+),(?P<col>\d+)\): (?P<level>error|warning) (?P<code>[A-Z]+\d+): "
    r"(?P<msg>.+?)(?: \[[^\]]+\])?$"
)


def _target(repo_path: str) -> list[str]:
    """The solution or project to build when there is more than one candidate at the top."""
    root = Path(repo_path)
    slns = sorted(p.name for p in root.glob("*.sln")) + sorted(p.name for p in root.glob("*.slnx"))
    if slns:
        return [slns[0]]
    projects = sorted(p.name for p in root.glob("*.csproj"))
    return [projects[0]] if len(projects) > 1 else []


def build_cmd(repo_path: str) -> Optional[list[str]]:
    dotnet = external.which("dotnet")
    return [dotnet, "build", *_target(repo_path), "-nologo", "-v", "q"] if dotnet else None


def build_findings(output: str, repo_path: str) -> list[Finding]:
    found, seen = [], set()
    for line in output.splitlines():
        m = _DIAGNOSTIC.match(line.strip())
        if not m:
            continue
        key = (m["file"], m["line"], m["code"])
        if key in seen:
            continue  # dotnet prints each diagnostic again in its summary
        seen.add(key)
        error = m["level"] == "error"
        # CA2xxx/CA3xxx/CA5xxx are .NET's security analyzers.
        security = re.match(r"CA[235]\d{3}$", m["code"]) is not None
        found.append(new_finding(
            Category.SECURITY if security else Category.QUALITY,
            Severity.HIGH if error else (Severity.MEDIUM if security else Severity.LOW), m["msg"].strip(),
            file=relative_to_repo(m["file"].strip(), repo_path), line=int(m["line"]), source_tool="dotnet build",
            title=m["code"], rule=m["code"],
            resolution="Fix the compile error; `dotnet build` must pass." if error
            else f"Address {m['code']} (see the .NET docs for that diagnostic).",
        ))
    return found


def _build(ctx: AuditContext) -> StepResult:
    cmd = build_cmd(ctx.repo_path)
    try:
        proc = sandbox.run_repo_code(cmd, ctx.repo_path, language="csharp", timeout=config.BUILD_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"dotnet build didn't run: {exc}")
    output = proc.stdout + "\n" + proc.stderr
    found = build_findings(output, ctx.repo_path)
    if proc.returncode != 0 and not found:
        return StepResult(ran=False, raw=tail(output),
                          skip_reason=f"dotnet build failed before compiling: {external.first_line(output)}")
    return StepResult(found, raw=tail(output, 200))


def why_not(repo_path: str) -> Optional[str]:
    if not external.which("dotnet"):
        return "dotnet not installed (https://dot.net)"
    return None


class CSharpAdapter(LanguageAdapter):
    name = "csharp"
    display_name = "C#"
    markers = ("*.csproj", "*.sln", "*.slnx")
    source_extensions = frozenset({".cs"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [Step("dotnet build", STATIC, _build, lambda ctx: why_not(ctx.repo_path)),
                tests_step(self, "dotnet test")]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        dotnet = external.which("dotnet")
        return [dotnet, "test", *_target(repo_path), "-nologo"] if dotnet else None

    def test_skip_reason(self, repo_path: str) -> str:
        return why_not(repo_path) or "no test project"

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        cmd = build_cmd(repo_path)
        return run_build(cmd, repo_path, self.name) if cmd else None

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        support["build"] = "dotnet build" if external.which("dotnet") else None
        return support
