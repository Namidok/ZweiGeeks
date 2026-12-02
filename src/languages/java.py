"""Java (Maven or Gradle).

Audit: the project's compile (`mvn compile` / `gradle compileJava`, the
wrapper scripts first), with javac's errors and warnings as findings, and
its test task. Gates: tree-sitter syntax and symbols, the same compile as
the build check. Both write their usual target/ or build/ output.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Optional

from .. import config
from ..schemas import Category, Finding, Severity
from ..tools import external, sandbox
from ..tools.project import relative_to_repo
from .base import STATIC, AuditContext, LanguageAdapter, Step, StepResult, new_finding, run_build, tests_step, tail

# [ERROR] /abs/src/main/java/A.java:[12,5] cannot find symbol      (Maven)
_MAVEN = re.compile(r"^\[(?P<level>ERROR|WARNING)\]\s+(?P<file>\S+\.java):\[(?P<line>\d+)(?:,\d+)?\]\s*(?P<msg>.+)$")
# /abs/src/main/java/A.java:12: error: cannot find symbol         (javac, Gradle)
_JAVAC = re.compile(r"^(?P<file>\S+\.java):(?P<line>\d+): (?P<level>error|warning): (?P<msg>.+)$")


def build_tool(repo_path: str) -> Optional[str]:
    root = Path(repo_path)
    if (root / "pom.xml").is_file():
        return "maven"
    if any((root / n).is_file() for n in ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")):
        return "gradle"
    return None


def _wrapper(repo_path: str, script: str, tool: str) -> Optional[str]:
    path = Path(repo_path) / script
    if path.is_file() and os.access(path, os.X_OK):
        return str(path)
    return external.which(tool)


def commands(repo_path: str) -> Optional[dict[str, list[str]]]:
    """{"compile": [...], "test": [...]} for the repo's build tool, or None."""
    kind = build_tool(repo_path)
    if kind == "maven":
        mvn = _wrapper(repo_path, "mvnw", "mvn")
        return {"compile": [mvn, "-q", "-B", "compile"], "test": [mvn, "-q", "-B", "test"]} if mvn else None
    if kind == "gradle":
        gradle = _wrapper(repo_path, "gradlew", "gradle")
        return ({"compile": [gradle, "-q", "--console=plain", "compileJava"],
                 "test": [gradle, "-q", "--console=plain", "test"]} if gradle else None)
    return None


def compiler_findings(output: str, repo_path: str) -> list[Finding]:
    found, seen = [], set()
    for line in output.splitlines():
        m = _MAVEN.match(line.strip()) or _JAVAC.match(line.strip())
        if not m:
            continue
        level = m["level"].lower()
        key = (m["file"], m["line"], m["msg"])
        if key in seen:
            continue
        seen.add(key)
        error = level == "error"
        found.append(new_finding(
            Category.QUALITY, Severity.HIGH if error else Severity.LOW, m["msg"].strip(),
            file=relative_to_repo(m["file"], repo_path), line=int(m["line"]), source_tool="javac",
            title="Doesn't compile" if error else "Compiler warning", rule=f"javac-{level}",
            resolution="Fix the compile error; the build must pass." if error else "Address the compiler warning.",
        ))
    return found


def _compile(ctx: AuditContext) -> StepResult:
    cmd = (commands(ctx.repo_path) or {}).get("compile")
    try:
        proc = sandbox.run_repo_code(cmd, ctx.repo_path, language="java", timeout=config.BUILD_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"`{' '.join(cmd)}` didn't run: {exc}")
    output = proc.stdout + "\n" + proc.stderr
    found = compiler_findings(output, ctx.repo_path)
    if proc.returncode != 0 and not found:
        # The build failed before javac said anything about a file (missing
        # dependency, no network for Maven, ...): nothing was checked.
        return StepResult(ran=False, raw=tail(output),
                          skip_reason=f"the build failed before compiling: {external.first_line(output)}")
    return StepResult(found, raw=tail(output, 200))


def why_not(repo_path: str) -> Optional[str]:
    kind = build_tool(repo_path)
    if not kind:
        return "no pom.xml or build.gradle at the top of the repo"
    if not commands(repo_path):
        return f"{'mvn' if kind == 'maven' else 'gradle'} not installed (and no wrapper script in the repo)"
    return None


class JavaAdapter(LanguageAdapter):
    name = "java"
    display_name = "Java"
    markers = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    source_extensions = frozenset({".java"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [Step("javac", STATIC, _compile, lambda ctx: why_not(ctx.repo_path)), tests_step(self, "java tests")]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        return (commands(repo_path) or {}).get("test")

    def test_skip_reason(self, repo_path: str) -> str:
        return why_not(repo_path) or "no test task"

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        cmd = (commands(repo_path) or {}).get("compile")
        return run_build(cmd, repo_path, self.name) if cmd else None

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        kind = build_tool(repo_path) if commands(repo_path) else None
        support["build"] = {"maven": "mvn compile", "gradle": "gradle compileJava"}.get(kind or "")
        return support
