"""C and C++.

Audit: cppcheck (its XML report: cppcheck has no JSON output). Gates:
tree-sitter syntax and symbols; a compile check only when the build system
is CMake, built out of tree in a scratch directory so nothing lands in the
repo. A Makefile project gets no build gate: `make` builds in the source
tree. Tests: `ctest` when the CMake project declares tests.
"""

from __future__ import annotations

import hashlib
import shlex
import subprocess
import tempfile
import xml.etree.ElementTree as ET  # nosec B405 - parses cppcheck's own report, written just now
from pathlib import Path
from typing import Optional

from ..schemas import Category, Finding, Severity
from ..tools import external
from ..tools.project import project_files, relative_to_repo
from .base import STATIC, AuditContext, LanguageAdapter, Step, StepResult, missing_tool, new_finding, run_build, tests_step

SOURCE = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}
# cppcheck's notes about itself, not about the code.
_IGNORED_IDS = {
    "missingInclude", "missingIncludeSystem", "checkersReport", "toomanyconfigs", "unmatchedSuppression",
    "normalCheckLevelMaxBranches", "noValidConfiguration", "unknownMacro",
}
_SEVERITY = {
    "error": Severity.HIGH, "warning": Severity.MEDIUM,
    "style": Severity.LOW, "performance": Severity.LOW, "portability": Severity.LOW,
}
# Memory-safety weaknesses: buffer overflows, use after free, NULL dereference, ...
_SECURITY_CWES = {"119", "120", "121", "122", "125", "131", "415", "416", "476", "787", "788"}


def cppcheck_findings(xml_text: str, repo_path: str) -> list[Finding]:
    # The report is cppcheck's own output: it writes the XML (no DTD) and
    # escapes any text it quotes from the repo, and the stdlib parser never
    # fetches external entities - so the audited repo can't inject markup.
    root = ET.fromstring(xml_text)  # nosec B314
    found = []
    for error in root.iter("error"):
        eid, severity = error.get("id", ""), error.get("severity", "")
        if eid in _IGNORED_IDS or severity not in _SEVERITY:
            continue
        location = error.find("location")
        if location is None:
            continue
        rel = relative_to_repo(location.get("file"), repo_path)
        security = error.get("cwe") in _SECURITY_CWES
        found.append(new_finding(
            Category.SECURITY if security else Category.QUALITY, _SEVERITY[severity],
            error.get("verbose") or error.get("msg") or eid, file=rel, line=int(location.get("line") or 0) or None,
            source_tool="cppcheck", title=error.get("msg", eid)[:80], rule=eid,
            resolution=f"Fix what cppcheck reports ({eid}); re-run cppcheck to confirm.",
        ))
    return found


def _cppcheck(ctx: AuditContext) -> StepResult:
    files = project_files(ctx.repo_path, SOURCE)
    cmd = [external.which("cppcheck") or "cppcheck", "--enable=warning,style,performance,portability",
           "--inline-suppr", "--quiet", "--xml", "--xml-version=2", *external.as_paths(files)]
    try:
        proc = external.run(cmd, cwd=ctx.repo_path, timeout=1200)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"cppcheck didn't run: {exc}")
    try:
        found = cppcheck_findings(proc.stderr, ctx.repo_path)  # cppcheck writes its XML to stderr
    except ET.ParseError:
        return StepResult(ran=False, raw=proc.stderr,
                          skip_reason=f"cppcheck failed: {external.first_line(proc.stderr or proc.stdout)}")
    return StepResult(found, raw=proc.stderr)


def _build_dir(repo_path: str) -> str:
    key = hashlib.sha1(str(Path(repo_path).resolve()).encode(), usedforsecurity=False).hexdigest()[:12]
    return str(Path(tempfile.gettempdir()) / "zweigeeks-cmake" / key)


def _cmake(repo_path: str) -> Optional[str]:
    return external.which("cmake") if (Path(repo_path) / "CMakeLists.txt").is_file() else None


def _declares_tests(repo_path: str) -> bool:
    try:
        text = (Path(repo_path) / "CMakeLists.txt").read_text(errors="ignore")
    except OSError:
        return False
    return "enable_testing" in text or "add_test" in text


class CppAdapter(LanguageAdapter):
    name = "cpp"
    display_name = "C/C++"
    markers = ("CMakeLists.txt", "meson.build", "configure.ac")
    source_extensions = frozenset(SOURCE)

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [
            Step("cppcheck", STATIC, _cppcheck, lambda ctx: missing_tool("cppcheck", "brew install cppcheck")
                 or (None if project_files(ctx.repo_path, SOURCE) else "no C/C++ files")),
            tests_step(self, "ctest"),
        ]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        cmake, ctest = _cmake(repo_path), external.which("ctest")
        if not cmake or not ctest or not _declares_tests(repo_path):
            return None
        build = shlex.quote(_build_dir(repo_path))
        return ["sh", "-c", f"{shlex.quote(cmake)} -S . -B {build} >/dev/null && "
                f"{shlex.quote(cmake)} --build {build} && {shlex.quote(ctest)} --test-dir {build} --output-on-failure"]

    def test_skip_reason(self, repo_path: str) -> str:
        if not (Path(repo_path) / "CMakeLists.txt").is_file():
            return "tests only run for CMake projects"
        if not _declares_tests(repo_path):
            return "CMakeLists.txt declares no tests"
        return "cmake/ctest not installed"

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        cmake = _cmake(repo_path)
        if not cmake:
            return None
        build = _build_dir(repo_path)
        configured = run_build([cmake, "-S", ".", "-B", build], repo_path, self.name)
        if not configured or not configured[0]:
            return configured
        return run_build([cmake, "--build", build], repo_path, self.name)

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        support["build"] = "cmake --build (out of tree)" if _cmake(repo_path) else None
        return support
