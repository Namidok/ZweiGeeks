"""The baseline every language gets, whichever adapters apply:

- semgrep with ZweiGeeks' local ruleset (src/rules/semgrep.yml, works
  offline) or SEMGREP_CONFIG, over every source file of every adapter;
- osv-scanner over the lockfiles/manifests it can read, for every
  ecosystem (this is also what covers poetry.lock/uv.lock, which pip-audit
  doesn't read); advisories pip-audit already reported are not repeated;
- gitleaks over the git history, for committed secrets (redacted: the
  secret itself never reaches the report).

Each is optional: not installed means skipped with a reason, never "clean".
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from .. import config
from ..schemas import Category, Severity
from ..tools import external
from ..tools.project import project_files, relative_to_repo
from .base import DEPS, STATIC, AuditContext, LanguageAdapter, Step, StepResult, new_finding
from .python import normalise_package

RULES = Path(__file__).resolve().parents[1] / "rules" / "semgrep.yml"
# Semgrep's language ids for each adapter.
SEMGREP_LANGUAGES = {
    "python": {"python"}, "php": {"php"}, "node": {"javascript", "typescript", "js", "ts"},
    "go": {"go", "golang"}, "rust": {"rust"}, "java": {"java"}, "ruby": {"ruby"},
    "cpp": {"c", "cpp", "c++"}, "csharp": {"csharp", "c#"},
}
_SEMGREP_BATCH = 200

# Lockfiles osv-scanner reads, and the language each belongs to.
LOCKFILES = {
    "requirements.txt": "python", "poetry.lock": "python", "Pipfile.lock": "python", "pdm.lock": "python",
    "uv.lock": "python",
    "package-lock.json": "node", "yarn.lock": "node", "pnpm-lock.yaml": "node", "bun.lock": "node",
    "go.mod": "go",
    "Cargo.lock": "rust",
    "pom.xml": "java", "gradle.lockfile": "java", "buildscript-gradle.lockfile": "java",
    "Gemfile.lock": "ruby",
    "composer.lock": "php",
    "packages.lock.json": "csharp",
    "conan.lock": "cpp",
}
# Manifests osv-scanner can't resolve on their own: without one of these
# lockfiles next to them their dependencies go unchecked, and the report says so.
NEEDS_LOCKFILE = {
    "pyproject.toml": ("python", ("poetry.lock", "uv.lock", "pdm.lock", "requirements.txt")),
    "Pipfile": ("python", ("Pipfile.lock",)),
    "package.json": ("node", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock")),
    "Cargo.toml": ("rust", ("Cargo.lock",)),
    "build.gradle": ("java", ("gradle.lockfile",)),
    "build.gradle.kts": ("java", ("gradle.lockfile",)),
    "Gemfile": ("ruby", ("Gemfile.lock",)),
    "composer.json": ("php", ("composer.lock",)),
}


def steps(detected: list[LanguageAdapter]) -> list[Step]:
    return [
        Step("semgrep", STATIC, lambda ctx: _semgrep(ctx, detected), _semgrep_unavailable),
        Step("osv-scanner", DEPS, _osv, _osv_unavailable),
        Step("gitleaks", "secrets", _gitleaks, lambda ctx: _missing("gitleaks", "brew install gitleaks")),
    ]


def _missing(tool: str, how: str) -> Optional[str]:
    return None if external.which(tool) else f"{tool} not installed ({how})"


# --- semgrep -------------------------------------------------------------------------


def _semgrep_files(repo_path: str) -> list[str]:
    from . import ADAPTERS

    extensions = set().union(*(a.source_extensions for a in ADAPTERS))
    return project_files(repo_path, extensions)


def _semgrep_unavailable(ctx: AuditContext) -> Optional[str]:
    missing = _missing("semgrep", "pipx install semgrep, or brew install semgrep")
    if missing:
        return missing
    if not _semgrep_files(ctx.repo_path):
        return "no source files to scan"
    return None


_SEMGREP_SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW}


def semgrep_findings(data: dict, repo_path: str) -> list:
    found = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        # A local config's rule ids come prefixed with its path: keep the id.
        rule = str(r.get("check_id", "semgrep")).split(".")[-1]
        meta = extra.get("metadata") or {}
        category = Category.SECURITY if str(meta.get("category", "")).lower() == "security" else Category.QUALITY
        message = extra.get("message") or rule
        found.append(new_finding(
            category, _SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM), message,
            file=relative_to_repo(r.get("path"), repo_path), line=(r.get("start") or {}).get("line"),
            source_tool="semgrep", title=rule, rule=rule,
            resolution=f"Rewrite the flagged code so it no longer does what rule {rule} describes; "
            "don't silence the rule.",
        ))
    return found


def ruleset_languages(path: Path) -> Optional[set[str]]:
    """The languages a local rules file has rules for (its `languages: [...]`
    lines); None when it can't be read."""
    try:
        text = path.read_text()
    except OSError:
        return None
    found: set[str] = set()
    for match in re.finditer(r"^\s*languages:\s*\[([^\]]*)\]", text, re.MULTILINE):
        found |= {lang.strip().strip("'\"").lower() for lang in match.group(1).split(",") if lang.strip()}
    return found


def _covered_by(adapter: LanguageAdapter, rules: str, scanned: set[str]) -> bool:
    """Did semgrep check this language? With a local rules file: only if it
    has rules for it. With a registry config: if it scanned the language's files."""
    local = Path(rules)
    if local.is_file():
        langs = ruleset_languages(local)
        return bool(langs is not None and langs & SEMGREP_LANGUAGES.get(adapter.name, set()))
    return any(adapter.owns(path) for path in scanned)


def _semgrep(ctx: AuditContext, detected: list[LanguageAdapter]) -> StepResult:
    files = _semgrep_files(ctx.repo_path)
    rules = config.SEMGREP_CONFIG or str(RULES)
    # Semgrep refuses `--config auto` with metrics off: auto needs them on.
    metrics = "on" if rules == "auto" else "off"
    results, errors, raws, scanned = [], [], [], set()
    for start in range(0, len(files), _SEMGREP_BATCH):
        cmd = [external.which("semgrep") or "semgrep", "scan", "--config", rules, "--json", "--metrics", metrics,
               "--disable-version-check", "--quiet", *external.as_paths(files[start:start + _SEMGREP_BATCH])]
        try:
            proc = external.run(cmd, cwd=ctx.repo_path, timeout=900)
        except (OSError, subprocess.SubprocessError) as exc:
            return StepResult(ran=False, skip_reason=f"semgrep didn't run: {exc}")
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            return StepResult(ran=False, raw=proc.stdout + proc.stderr,
                              skip_reason=f"semgrep failed: {external.first_line(proc.stderr or proc.stdout)}")
        results += data.get("results") or []
        errors += data.get("errors") or []
        scanned |= {str(p) for p in (data.get("paths") or {}).get("scanned") or []}
        raws.append(proc.stdout)
    found = semgrep_findings({"results": results}, ctx.repo_path)
    if errors:
        # Files semgrep couldn't parse weren't checked: say so, don't imply clean.
        paths = sorted({str(e.get("path") or "?") for e in errors})
        ctx.skip("semgrep", f"couldn't analyse {len(paths)} file(s): {', '.join(paths[:5])}")
    for adapter in detected:
        if _covered_by(adapter, rules, scanned):
            ctx.mark_ran(adapter.name, STATIC, "semgrep")
    return StepResult(found, done={"count": len(found), "errors": len(errors)}, raw="\n".join(raws))


# --- osv-scanner ---------------------------------------------------------------------


def lockfiles(repo_path: str) -> list[str]:
    return [f for f in project_files(repo_path) if Path(f).name in LOCKFILES]


def _osv_unavailable(ctx: AuditContext) -> Optional[str]:
    why = _missing("osv-scanner", "brew install osv-scanner, or "
                   "go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest")
    if not why and not lockfiles(ctx.repo_path):
        why = "no lockfile or manifest osv-scanner can read"
    if why:
        _note_unchecked_manifests(ctx, covered=set())
    return why


def declares_dependencies(path: Path) -> bool:
    """Whether a manifest lists any dependency (a package.json with none has nothing to audit)."""
    if path.name != "package.json":
        return True
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return True
    keys = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    return isinstance(data, dict) and any(data.get(k) for k in keys)


def _note_unchecked_manifests(ctx: AuditContext, covered: set[str]) -> None:
    """Manifests whose dependencies nothing checked, recorded as skips."""
    files = project_files(ctx.repo_path)
    present = covered | ctx.manifests_checked
    for f in files:
        name = Path(f).name
        if name in NEEDS_LOCKFILE and declares_dependencies(Path(ctx.repo_path) / f):
            language, locks = NEEDS_LOCKFILE[name]
            if not any(lock in present for lock in locks):
                ctx.skip("dependency audit", f"{f}: dependencies not checked - needs {' or '.join(locks)}",
                         language, emit=False)


def _severity(score: object) -> Severity:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return Severity.HIGH  # unknown: treated like pip-audit's advisories
    if value >= 9:
        return Severity.CRITICAL
    if value >= 7:
        return Severity.HIGH
    if value >= 4:
        return Severity.MEDIUM
    return Severity.LOW


def _fixed_versions(vulns: list[dict], package: str) -> list[str]:
    fixed: list[str] = []
    for v in vulns:
        for affected in v.get("affected") or []:
            if (affected.get("package") or {}).get("name", package) != package:
                continue
            for rng in affected.get("ranges") or []:
                for event in rng.get("events") or []:
                    if event.get("fixed") and event["fixed"] not in fixed:
                        fixed.append(event["fixed"])
    return fixed


def osv_findings(data: dict, repo_path: str, already: set[tuple[str, str]]) -> tuple[list, set[str]]:
    """(findings, lockfiles scanned) from osv-scanner's JSON. Advisories in
    `already` ((normalised package, id or alias), from pip-audit) are skipped."""
    found, scanned = [], set()
    for result in data.get("results") or []:
        source = relative_to_repo((result.get("source") or {}).get("path"), repo_path)
        if source:
            scanned.add(source)
        for pkg in result.get("packages") or []:
            info = pkg.get("package") or {}
            name, version = info.get("name", "?"), info.get("version", "")
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            groups = pkg.get("groups") or [{"ids": [i]} for i in vulns]
            for group in groups:
                ids = list(group.get("ids") or [])
                aliases = set(ids) | set(group.get("aliases") or [])
                for i in ids:
                    aliases |= set((vulns.get(i) or {}).get("aliases") or [])
                if not ids or any((normalise_package(name), a) in already for a in aliases):
                    continue
                primary = ids[0]
                vuln = vulns.get(primary) or {}
                fixed = _fixed_versions([vulns[i] for i in ids if i in vulns], name)
                lock = Path(source).name if source else "the lockfile"
                found.append(new_finding(
                    Category.SECURITY, _severity(group.get("max_severity")),
                    vuln.get("summary") or (vuln.get("details") or "")[:300]
                    or f"Known vulnerability {primary} in {name} {version}.",
                    file=source, source_tool="osv-scanner", rule=f"{name}:{primary}",
                    title=f"{name} {version}: {primary}",
                    resolution=(
                        f"Upgrade {name} to {' or '.join(fixed)} or later and regenerate {lock}."
                        if fixed else f"Review advisory {primary} for {name}; no fixed version is published yet."
                    ),
                ))
    return found, scanned


def _osv(ctx: AuditContext) -> StepResult:
    files = lockfiles(ctx.repo_path)
    cmd = [external.which("osv-scanner") or "osv-scanner", "scan", "source", "--format", "json"]
    if config.OSV_SCANNER_OFFLINE:
        cmd.append("--offline-vulnerabilities")
    for f in files:
        cmd += ["-L", f]
    try:
        proc = external.run(cmd, cwd=ctx.repo_path, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        _note_unchecked_manifests(ctx, covered=set())
        return StepResult(ran=False, skip_reason=f"osv-scanner didn't run: {exc}")
    # Exit 0: nothing found, 1: vulnerabilities found; anything else is an error.
    data = None
    if proc.returncode in (0, 1):
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            data = None
    if not isinstance(data, dict):
        _note_unchecked_manifests(ctx, covered=set())
        return StepResult(ran=False, raw=proc.stdout + proc.stderr,
                          skip_reason=f"osv-scanner failed (exit {proc.returncode}): "
                          f"{external.first_line(proc.stderr or proc.stdout)}")
    found, scanned = osv_findings(data, ctx.repo_path, ctx.reported_advisories)
    names = {Path(f).name for f in scanned | set(files)}
    for name in names:
        ctx.manifests_checked.add(name)
        ctx.mark_ran(LOCKFILES.get(name, "*"), DEPS, "osv-scanner")
    _note_unchecked_manifests(ctx, covered=names)
    return StepResult(found, raw=proc.stdout)


# --- gitleaks ------------------------------------------------------------------------


def gitleaks_findings(items: list[dict], repo_path: str) -> list:
    found, seen = [], set()
    for item in items or []:
        file, rule, line = item.get("File"), item.get("RuleID", "secret"), item.get("StartLine")
        if (file, rule, line) in seen:
            continue  # the same secret, reported again for another commit
        seen.add((file, rule, line))
        rel = relative_to_repo(file, repo_path)
        still_there = bool(rel) and (Path(repo_path) / rel).is_file()
        commit = (item.get("Commit") or "")[:10]
        where = f" (commit {commit})" if commit else ""
        found.append(new_finding(
            Category.SECURITY, Severity.HIGH,
            f"{item.get('Description') or 'A secret'} committed to git{where}"
            + ("" if still_there else "; the file has since changed or been removed, but history keeps it")
            + ". The value is redacted here.",
            file=rel, line=line if still_there else None, source_tool="gitleaks", rule=rule,
            title=f"Committed secret: {rule}",
            resolution=(
                "Rotate this credential now: anyone with a clone has it. Then remove it from the code "
                "(read it from the environment or a secrets manager) and purge it from history with "
                "git filter-repo or BFG."
            ),
        ))
    return found


def _gitleaks(ctx: AuditContext) -> StepResult:
    with tempfile.TemporaryDirectory() as scratch:
        report = os.path.join(scratch, "gitleaks.json")
        cmd = [external.which("gitleaks") or "gitleaks", "detect", "--source", ctx.repo_path,
               "--report-format", "json", "--report-path", report, "--redact", "--no-banner", "--exit-code", "0"]
        try:
            proc = external.run(cmd, cwd=ctx.repo_path, timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            return StepResult(ran=False, skip_reason=f"gitleaks didn't run: {exc}")
        try:
            items = json.loads(Path(report).read_text() or "[]")
        except (OSError, ValueError):
            return StepResult(ran=False, raw=proc.stdout + proc.stderr,
                              skip_reason=f"gitleaks failed (exit {proc.returncode}): "
                              f"{external.first_line(proc.stderr or proc.stdout)}")
    found = gitleaks_findings(items if isinstance(items, list) else [], ctx.repo_path)
    ctx.mark_ran("*", "secrets", "gitleaks")
    # Never keep the raw report: even redacted, it maps where the secrets are.
    return StepResult(found, raw=f"{len(found)} finding(s)")
