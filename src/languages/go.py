"""Go.

Audit: `go vet ./...`, `gofmt -l` (unformatted files, fixed by `gofmt -w`
without the model), `govulncheck -json ./...` (known vulnerabilities in
modules the code actually reaches), `go test ./...`. Gates: tree-sitter
syntax and symbols, `go build ./...` as the build check.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from ..schemas import Category, Finding, FixAttempt, Severity
from ..tools import external
from ..tools.project import project_files, relative_to_repo
from .base import (
    DEPS, STATIC, AuditContext, LanguageAdapter, Step, StepResult, missing_tool, new_finding, run_build, tests_step,
)
from .python import normalise_package

_HOW = "https://go.dev/doc/install"
_VET_LINE = re.compile(r"^(?:vet: )?(?P<file>[^\s:][^:]*\.go):(?P<line>\d+):(?:(?P<col>\d+):)?\s*(?P<msg>.+)$")


def vet_findings(output: str, repo_path: str) -> list[Finding]:
    found, seen = [], set()
    for line in output.splitlines():
        m = _VET_LINE.match(line.strip())
        if not m:
            continue
        key = (m["file"], m["line"], m["msg"])
        if key in seen:
            continue
        seen.add(key)
        found.append(new_finding(
            Category.QUALITY, Severity.MEDIUM, m["msg"], file=relative_to_repo(m["file"].removeprefix("./"), repo_path),
            line=int(m["line"]), source_tool="go vet", title=m["msg"][:60], rule="go-vet",
            resolution="Fix what go vet reports; `go vet ./...` must pass.",
        ))
    return found


def gofmt_findings(output: str, repo_path: str) -> list[Finding]:
    return [
        new_finding(
            Category.QUALITY, Severity.LOW, f"{rel} isn't formatted with gofmt.",
            file=relative_to_repo(rel.removeprefix("./"), repo_path), source_tool="gofmt", title="Not gofmt-formatted",
            rule="gofmt", autofix={"tool": "gofmt"}, resolution="Run `gofmt -w` on the file.",
        )
        for rel in (line.strip() for line in output.splitlines()) if rel.endswith(".go")
    ]


def _json_stream(text: str) -> list[dict]:
    """govulncheck -json prints a stream of JSON objects, not one array."""
    decoder, items, i = json.JSONDecoder(), [], 0
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return items
        obj, i = decoder.raw_decode(text, i)
        items.append(obj)


def govulncheck_findings(text: str, repo_path: str) -> tuple[list[Finding], set[tuple[str, str]]]:
    """(findings, (module, advisory id/alias) reported). One finding per
    advisory: HIGH when the code calls the vulnerable function, MEDIUM when
    it only imports the package or requires the module."""
    osv: dict[str, dict] = {}
    best: dict[str, dict] = {}
    for item in _json_stream(text):
        if "osv" in item and isinstance(item["osv"], dict):
            osv[item["osv"].get("id", "")] = item["osv"]
        finding = item.get("finding")
        if not isinstance(finding, dict):
            continue
        trace = finding.get("trace") or []
        level = 2 if trace and trace[0].get("function") else (1 if trace and trace[0].get("package") else 0)
        current = best.get(finding.get("osv", ""))
        if current is None or level > current["level"]:
            best[finding.get("osv", "")] = {"level": level, "finding": finding}
    found, reported = [], set()
    for vuln_id, entry in best.items():
        finding, level = entry["finding"], entry["level"]
        trace = finding.get("trace") or []
        module = (trace[0].get("module") if trace else None) or "?"
        version = (trace[0].get("version") if trace else None) or ""
        # The user's code that reaches it: the last frame with a position in the repo.
        where = None
        for frame in reversed(trace):
            pos = frame.get("position") or {}
            rel = relative_to_repo(pos.get("filename"), repo_path) if pos.get("filename") else None
            if rel and not Path(rel).is_absolute() and (Path(repo_path) / rel).is_file():
                where = (rel, pos.get("line"))
                break
        info = osv.get(vuln_id) or {}
        for advisory in [vuln_id, *(info.get("aliases") or [])]:
            reported.add((normalise_package(module), advisory))
        fixed = finding.get("fixed_version")
        how = {2: "calls the vulnerable code", 1: "imports the vulnerable package", 0: "requires the module"}[level]
        found.append(new_finding(
            Category.SECURITY, Severity.HIGH if level == 2 else Severity.MEDIUM,
            f"{info.get('summary') or vuln_id} The code {how}.",
            file=where[0] if where else ("go.mod" if (Path(repo_path) / "go.mod").is_file() else None),
            line=where[1] if where else None, source_tool="govulncheck", rule=f"{module}:{vuln_id}",
            title=f"{module} {version}: {vuln_id}",
            resolution=(f"Upgrade {module} to {fixed} or later (`go get {module}@{fixed}`, then `go mod tidy`)."
                        if fixed else f"Review {vuln_id}; no fixed version of {module} is published yet."),
        ))
    return found, reported


def _go() -> str:
    return external.which("go") or "go"


def _vet(ctx: AuditContext) -> StepResult:
    try:
        proc = external.run([_go(), "vet", "./..."], cwd=ctx.repo_path, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"go vet didn't run: {exc}")
    output = proc.stderr + proc.stdout
    found = vet_findings(output, ctx.repo_path)
    if proc.returncode != 0 and not found:
        return StepResult(ran=False, raw=output, skip_reason=f"go vet failed: {external.first_line(output)}")
    return StepResult(found, raw=output)


def _gofmt_files(repo_path: str) -> list[str]:
    return project_files(repo_path, {".go"})


def _gofmt(ctx: AuditContext) -> StepResult:
    files = _gofmt_files(ctx.repo_path)
    try:
        proc = external.run([external.which("gofmt") or "gofmt", "-l", *external.as_paths(files)],
                            cwd=ctx.repo_path, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"gofmt didn't run: {exc}")
    return StepResult(gofmt_findings(proc.stdout, ctx.repo_path), raw=proc.stdout + proc.stderr)


def _govulncheck(ctx: AuditContext) -> StepResult:
    try:
        proc = external.run([external.which("govulncheck") or "govulncheck", "-json", "./..."],
                            cwd=ctx.repo_path, timeout=900)
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"govulncheck didn't run: {exc}")
    try:
        found, reported = govulncheck_findings(proc.stdout, ctx.repo_path)
    except ValueError:
        return StepResult(ran=False, raw=proc.stdout + proc.stderr,
                          skip_reason=f"govulncheck failed: {external.first_line(proc.stderr or proc.stdout)}")
    if proc.returncode != 0 and not proc.stdout.strip():
        return StepResult(ran=False, raw=proc.stderr,
                          skip_reason=f"govulncheck failed: {external.first_line(proc.stderr)}")
    ctx.reported_advisories |= reported
    ctx.manifests_checked.add("go.mod")
    return StepResult(found, raw=proc.stdout)


class GoAdapter(LanguageAdapter):
    name = "go"
    display_name = "Go"
    markers = ("go.mod",)
    source_extensions = frozenset({".go"})
    autofix_tools = frozenset({"gofmt"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [
            Step("go vet", STATIC, _vet, lambda ctx: missing_tool("go", _HOW)),
            Step("gofmt", STATIC, _gofmt, lambda ctx: missing_tool("gofmt", _HOW)
                 or (None if _gofmt_files(ctx.repo_path) else "no Go files")),
            Step("govulncheck", DEPS, _govulncheck,
                 lambda ctx: missing_tool("govulncheck", "go install golang.org/x/vuln/cmd/govulncheck@latest")),
            tests_step(self, "go test"),
        ]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        go = external.which("go")
        return [go, "test", "./..."] if go and (Path(repo_path) / "go.mod").is_file() else None

    def test_skip_reason(self, repo_path: str) -> str:
        return "go not installed" if not external.which("go") else "no go.mod at the top of the repo"

    def deterministic_fixes(self, repo_path, findings, on_event=None) -> list[tuple[Finding, FixAttempt]]:
        from ..agents.deterministic import settle, skipped

        files = sorted({f.file for f in findings if f.file})
        gofmt = external.which("gofmt") or "gofmt"
        try:
            external.run([gofmt, "-w", *external.as_paths(files)], cwd=repo_path, timeout=300)
            proc = external.run([gofmt, "-l", *external.as_paths(files)], cwd=repo_path, timeout=300)
        except (OSError, subprocess.SubprocessError) as exc:
            return [(f, skipped(f, "gofmt_failed", f"gofmt didn't run: {exc}")) for f in findings]
        return settle(repo_path, findings, gofmt_findings(proc.stdout, repo_path), "gofmt", on_event)

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        go = external.which("go")
        if not go or not (Path(repo_path) / "go.mod").is_file():
            return None
        # -o into a scratch dir: a main package's binary never lands in the repo.
        with tempfile.TemporaryDirectory() as out:
            return run_build([go, "build", "-o", out, "./..."], repo_path, self.name)

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        support["build"] = "go build" if external.which("go") and (Path(repo_path) / "go.mod").is_file() else None
        return support
