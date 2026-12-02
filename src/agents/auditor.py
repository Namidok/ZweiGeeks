"""The Auditor.

v2 design, after v1 produced near-empty results on a PHP repo: v1 only ran
Python-specific tools and only ever showed the LLM a JSON dump of tool
output - it never read an actual source file. Neither problem is fixable
by using a "smarter" model; both are architecture bugs.

v2 does three kinds of work, in order of how much we trust them:

1. Deterministic repo-hygiene checks (repo_hygiene.py) - no LLM involved.
   git ls-files + .gitignore cross-referencing + include/require resolution.
   These are facts, not opinions, and they catch the highest-severity stuff
   (secrets committed to git, an app that can't even boot).
2. Language-specific static tools, from the language adapters in
   src/languages/ (bandit/ruff/pytest/api-routes for Python, ...), only run
   for languages actually present in the repo. Their output is mapped
   straight into Finding objects - no LLM synthesis step, so there's nothing
   for the model to hallucinate or mangle. A tool that isn't installed is
   skipped with a reason, never reported as "0 findings".
3. A real per-file LLM review: walk actual source files and ask the model
   to read and reason about each one, the way a human reviewer would. This
   is the only part that needs the LLM, and it's the only part capable of
   catching things like XSS, missing CSRF, or a debug endpoint that leaks a
   secret - none of which a static tool or a JSON-summarization pass can see.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Callable, Optional

from .. import config, languages
from ..fingerprint import assign_fingerprints
from ..languages import AuditContext, Step, coverage, universal
from ..ollama_client import OllamaTimeout, chat, extract_content, llm_role
from ..schemas import AuditReport, Category, Finding, Severity
from ..tools import project, repo_hygiene, sandbox, ui_checks

# The language adapters call these modules; tests patch them through the
# auditor (auditor.security.run_bandit, ...), which patches the module itself.
from ..tools import api_checks, quality, security  # noqa: F401  isort: skip

EventCallback = Optional[Callable[[str, dict], None]]

# Markup the LLM review reads besides every adapter's source files.
MARKUP_EXTENSIONS = frozenset({".html"})


def review_extensions() -> set[str]:
    """What the per-file LLM review reads: every language adapter's source
    extensions, plus HTML templates."""
    return set(MARKUP_EXTENSIONS).union(*(a.source_extensions for a in languages.ADAPTERS))


EXCLUDE_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "__pycache__",
    ".pytest_cache", "dist", "build", "logs", ".idea", ".vscode",
}
HOT_NAME_HINTS = (
    "auth", "login", "session", "api", "config", "admin", "user",
    "payment", "upload", "debug", "secret", "token",
)

FILE_REVIEW_SYSTEM_PROMPT = """You are a senior security and code reviewer auditing ONE \
file from a larger repository. Actually read and reason about the code - don't just \
pattern-match keywords. Flag concrete issues: hardcoded secrets, injection risks \
(SQL/command/XSS), missing input validation, missing auth/CSRF checks around \
state-changing logic, unsafe file handling, inconsistent output escaping, logging of \
sensitive data, and any other real bug you can see with evidence in this file.

Only report things you can see evidence for IN THIS FILE - don't guess about other files \
you haven't seen. Every finding must point at a line whose code is wrong as written. Do \
NOT report hypotheticals ("if the X class uses SQL...", "could be a risk if...") or \
issues you say the file doesn't show. A test or evaluation script reading its own data \
files is not an attack surface. If there's nothing worth flagging, return an empty array.

Output ONLY a JSON array, nothing else:
[{"category": "security|api|ui|testing|quality", "severity": "critical|high|medium|low|info", \
"line": 12, "title": "short title", "detail": "1-3 sentences, specific to this file", \
"resolution": "1-2 sentences: the concrete fix"}]
"""

# Part of the review cache key: editing the review prompt invalidates the cache.
_REVIEW_PROMPT_VERSION = hashlib.sha256(FILE_REVIEW_SYSTEM_PROMPT.encode()).hexdigest()[:12]

IMPROVEMENT_SYSTEM_PROMPT = """You are a principal engineer giving high-level improvement \
suggestions for a repository, based on a summary of issues already found by a security/quality \
audit. These are NOT individual bug fixes - give 3 to 6 broader, strategic suggestions \
(architecture, testing strategy, tooling, process) that would meaningfully raise the quality of \
this codebase going forward. One sentence each.

Output ONLY a JSON array of strings, nothing else: ["suggestion one", "suggestion two"]
"""

_SEVERITY_PREFIX = {
    Category.SECURITY: "SEC",
    Category.API: "API",
    Category.UI: "UI",
    Category.TESTING: "TEST",
    Category.QUALITY: "QA",
}


def _emit(cb: EventCallback, event: str, payload: dict) -> None:
    if cb:
        cb(event, payload)


class _FindingCollector:
    """Assigns stable per-category IDs (SEC-001, QA-002, ...) as findings
    come in from whichever source found them.
    """

    def __init__(self) -> None:
        self._counters: dict[str, int] = {}
        self.findings: list[Finding] = []

    def add(
        self,
        category: Category,
        severity: Severity,
        detail: str,
        *,
        file: Optional[str] = None,
        line: Optional[int] = None,
        title: Optional[str] = None,
        source_tool: str = "tool",
        resolution: Optional[str] = None,
        rule: Optional[str] = None,
        autofix: Optional[dict] = None,
    ) -> None:
        prefix = _SEVERITY_PREFIX[category]
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        self.findings.append(
            Finding(
                id=f"{prefix}-{self._counters[prefix]:03d}",
                category=category,
                severity=severity,
                file=file,
                line=line,
                title=(title or detail[:60]),
                detail=detail,
                resolution=resolution,
                source_tool=source_tool,
                rule=rule,
                autofix=autofix,
            )
        )

    def adopt(self, finding: Finding) -> None:
        """Numbers a finding an adapter built (see languages.new_finding)."""
        prefix = _SEVERITY_PREFIX[finding.category]
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        finding.id = f"{prefix}-{self._counters[prefix]:03d}"
        self.findings.append(finding)


def _discover_source_files(
    repo_path: str, max_files: int, max_chars: int, exclude: frozenset[str] = frozenset()
) -> list[Path]:
    root = Path(repo_path)
    candidates: list[Path] = []
    # Only the project's own files: nothing git ignores (virtualenvs, caches).
    for rel in project.project_files(repo_path, review_extensions()):
        p = root / rel
        if rel in exclude:
            continue
        if any(part in EXCLUDE_DIRS for part in Path(rel).parts):
            continue
        try:
            if p.stat().st_size > max_chars * 3:
                continue
        except OSError:
            continue
        candidates.append(p)

    def priority(p: Path) -> tuple:
        hot = any(hint in p.name.lower() for hint in HOT_NAME_HINTS)
        return (0 if hot else 1, str(p))

    candidates.sort(key=priority)
    return candidates[:max_files]


def _review_file_with_llm(
    model: str, file_path: Path, repo_root: Path, max_chars: int, num_ctx: int
) -> Optional[list[dict]]:
    """Returns the model's findings for one file ([] means reviewed, nothing
    found), or None if the model replied but its output couldn't be parsed.
    Ollama errors - OllamaTimeout included - propagate so the caller can
    count them: a failed review must never look like a clean one.
    """
    try:
        content = file_path.read_text(errors="ignore")
    except OSError:
        return []
    if not content.strip():
        return []
    content = content[:max_chars]
    rel = str(file_path.relative_to(repo_root))

    with llm_role("auditor"):
        response = chat(
            model=model,
            messages=[
                {"role": "system", "content": FILE_REVIEW_SYSTEM_PROMPT},
                {"role": "user", "content": f"File: {rel}\n\n{content}"},
            ],
            options={"num_ctx": num_ctx},
        )

    text = extract_content(response)
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]

    try:
        items = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("["), text.rfind("]")
        if start == -1 or end == -1:
            return None
        try:
            items = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            return None

    if not isinstance(items, list):
        return None
    for item in items:
        if isinstance(item, dict):
            item["file"] = rel
    return items


def _review_cache_path(file_path: Path, repo_root: Path, model: str) -> Optional[Path]:
    """Where the review of this exact file content by this model and prompt is
    cached. Keyed by content, so an edited file is always reviewed again."""
    if not config.REVIEW_CACHE:
        return None
    try:
        content = file_path.read_bytes()
    except OSError:
        return None
    key = hashlib.sha256(b"\0".join([
        str(file_path.relative_to(repo_root)).encode(), hashlib.sha256(content).digest(),
        model.encode(), _REVIEW_PROMPT_VERSION.encode(), str(config.AUDIT_MAX_FILE_CHARS).encode(),
    ])).hexdigest()
    root = Path(config.REVIEW_CACHE_DIR or Path(config.REPORTS_DIR) / ".review_cache")
    return root / key[:2] / f"{key}.json"


def _cached_review(file_path: Path, repo_root: Path, model: str) -> Optional[list[dict]]:
    path = _review_cache_path(file_path, repo_root, model)
    if path and path.is_file():
        try:
            return json.loads(path.read_text())
        except (OSError, ValueError):
            return None
    return None


def _store_review(file_path: Path, repo_root: Path, model: str, items: list[dict]) -> None:
    path = _review_cache_path(file_path, repo_root, model)
    if path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(items))


def run_audit(repo_path: str, on_event: EventCallback = None, improvements: bool = True) -> AuditReport:
    """`improvements=False` skips the summarising model call (re-audits in
    the fix loop reuse the first audit's suggestions)."""
    collector = _FindingCollector()
    ctx = AuditContext(repo_path, on_event)

    detected = languages.detect(repo_path)
    stack = [a.name for a in detected]
    _emit(on_event, "stack_detected", {"stack": sorted(stack)})

    # --- 1. deterministic repo hygiene (no LLM) ---
    _emit(on_event, "tool_start", {"tool": "repo-hygiene"})
    secret_hits = repo_hygiene.find_tracked_secrets(repo_path)
    for h in secret_hits:
        collector.add(
            Category.SECURITY, Severity.CRITICAL, h["detail"],
            file=h["file"], source_tool="repo-hygiene",
            title=f"Secret-looking file committed: {h['file']}",
            resolution=(
                "Rotate every credential in this file immediately. Remove it from git "
                "tracking (`git rm --cached <file>`) and purge it from history (git "
                "filter-repo or BFG) - a later commit alone leaves it recoverable. "
                "Confirm the pattern is in .gitignore before committing again."
            ),
        )
    stray_hits = repo_hygiene.find_stray_files(repo_path)
    for h in stray_hits:
        collector.add(
            Category.QUALITY, Severity.LOW, h["detail"],
            file=h["file"], source_tool="repo-hygiene",
            title=f"Stray/backup file committed: {h['file']}",
            resolution=(
                "Delete this file from the repo and rely on git history instead of "
                "in-tree backups. Add its extension to .gitignore to stop it recurring."
            ),
        )
    debug_hits = repo_hygiene.find_debug_scripts(repo_path)
    for h in debug_hits:
        collector.add(
            Category.SECURITY, Severity.HIGH if h["kind"] == "debug" else Severity.MEDIUM,
            h["detail"], file=h["file"], source_tool="repo-hygiene",
            title=f"{h['kind'].capitalize()} script committed: {h['file']}",
            resolution=(
                "Delete this file (git history keeps it if you ever need it again). If "
                "it's genuinely needed, move it outside the web root or behind an admin "
                "auth check - don't patch around what it prints."
            ),
        )
    for adapter in detected:
        for finding in adapter.hygiene_checks(repo_path):
            collector.adopt(finding)
    _emit(
        on_event, "tool_done",
        {"tool": "repo-hygiene", "count": len(secret_hits) + len(stray_hits) + len(debug_hits)},
    )

    # --- 2. each detected language's own tools, mapped straight to Findings ---
    for adapter in detected:
        _run_steps(adapter.audit_steps(repo_path), adapter.name, ctx, collector)

    _emit(on_event, "tool_start", {"tool": "ui-templates"})
    ui_issues = ui_checks.scan_templates(repo_path)
    _UI_RESOLUTIONS = {
        "img_missing_alt": "Add a descriptive alt attribute (or alt=\"\" if purely decorative).",
        "missing_viewport_meta": "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"> to the page head.",
        "excess_inline_styles": "Move inline style= attributes into a stylesheet for maintainability.",
    }
    for issue in ui_issues:
        collector.add(
            Category.UI, Severity.LOW, issue["detail"],
            file=issue["file"], line=issue.get("line"),
            source_tool="ui-templates", title=issue["issue"], rule=issue["issue"],
            resolution=_UI_RESOLUTIONS.get(issue["issue"], "Review and address per the finding above."),
        )
    _emit(on_event, "tool_done", {"tool": "ui-templates", "count": len(ui_issues)})

    # --- 2b. the baseline every language gets: semgrep, osv-scanner, gitleaks ---
    _run_steps(universal.steps(detected), None, ctx, collector)

    # --- 3. deep per-file LLM review - the only part that reads real code ---
    # Debug/test scripts are already reported for deletion above. Skipping
    # them here keeps the LLM from raising findings the Fixer would then try
    # to "patch", and frees their AUDIT_MAX_FILES slots for real app code.
    flagged_scripts = frozenset(h["file"] for h in debug_hits)
    if flagged_scripts:
        _emit(
            on_event, "file_review_skip",
            {"files": sorted(flagged_scripts), "reason": "flagged for deletion as debug/test scripts"},
        )
    files = _discover_source_files(
        repo_path, config.AUDIT_MAX_FILES, config.AUDIT_MAX_FILE_CHARS, exclude=flagged_scripts,
    )
    _emit(on_event, "file_review_start", {"candidates": len(files)})
    # Timeouts and Ollama errors (unreachable server, missing model, ...)
    # both count toward the circuit breaker: either way nothing is being
    # reviewed, and grinding on just produces a misleadingly empty report.
    consecutive_failures = 0
    files_reviewed = 0
    files_failed = 0
    files_errored = 0
    last_error_timed_out = False
    incomplete_reason: Optional[str] = None
    cache_hits = 0
    speculative = 0
    for f in files:
        rel = str(f.relative_to(repo_path))
        items = _cached_review(f, Path(repo_path), config.AUDITOR_MODEL)
        _emit(on_event, "file_review_file", {"file": rel, "cached": items is not None})
        if items is not None:
            cache_hits += 1
            files_reviewed += 1
            speculative += _collect_llm_items(collector, items)
            continue
        try:
            items = _review_file_with_llm(
                config.AUDITOR_MODEL, f, Path(repo_path),
                config.AUDIT_MAX_FILE_CHARS, config.OLLAMA_NUM_CTX,
            )
            if items is not None:
                _store_review(f, Path(repo_path), config.AUDITOR_MODEL, items)
        except Exception as exc:  # noqa: BLE001 - counted below; one file's failure shouldn't kill the audit
            consecutive_failures += 1
            files_failed += 1
            files_errored += 1
            timed_out = last_error_timed_out = isinstance(exc, OllamaTimeout)
            _emit(
                on_event, "file_review_timeout" if timed_out else "file_review_failed",
                {"file": rel, "consecutive": consecutive_failures, "error": str(exc)},
            )
            if consecutive_failures >= config.OLLAMA_MAX_CONSECUTIVE_TIMEOUTS:
                incomplete_reason = "ollama_wedged" if timed_out else "ollama_error"
                _emit(
                    on_event, "audit_aborted",
                    {"reason": incomplete_reason, "files_reviewed": files_reviewed, "detail": str(exc)},
                )
                break
            continue
        consecutive_failures = 0
        if items is None:
            # Ollama answered, so it isn't a server problem - but this file
            # wasn't actually reviewed either.
            files_failed += 1
            _emit(on_event, "file_review_unparseable", {"file": rel})
            continue
        files_reviewed += 1
        speculative += _collect_llm_items(collector, items)
    if files and files_reviewed == 0 and incomplete_reason is None:
        if files_errored == files_failed:
            # Every file hit an Ollama error - name that, not just "nothing reviewed".
            incomplete_reason = "ollama_wedged" if last_error_timed_out else "ollama_error"
        else:
            incomplete_reason = "no_files_reviewed"
        _emit(on_event, "audit_aborted", {"reason": incomplete_reason, "files_reviewed": 0})
    _emit(on_event, "file_review_done", {"files_reviewed": files_reviewed, "files_failed": files_failed})

    # --- 4. improvements pass: one cheap summarizing call, not per-file ---
    suggestions: list[str] = []
    if improvements:
        _emit(on_event, "improvements_start", {})
        suggestions = _generate_improvements(collector.findings, sorted(stack))
        _emit(on_event, "improvements_done", {"count": len(suggestions)})

    assign_fingerprints(collector.findings, repo_path)
    warnings = []
    if _ran_repo_code(ctx):
        warning = sandbox.host_execution_warning()
        if warning:
            warnings.append(warning)
    return AuditReport(
        coverage=coverage.compute(detected, ctx),
        tool_skips=ctx.skips,
        warnings=warnings,
        findings=collector.findings,
        raw_tool_output=ctx.raw_outputs,
        improvements=suggestions,
        review_cache_hits=cache_hits,
        speculative_dropped=speculative,
        audit_incomplete=incomplete_reason is not None,
        incomplete_reason=incomplete_reason,
    )


# Static steps that execute code the repo controls: build scripts and
# plugins (javac via Maven/Gradle, dotnet build, cargo's build.rs and proc
# macros), ESLint's config file, RuboCop plugins, and ESLint and tsc
# themselves when they come from the repo's node_modules/.bin.
_REPO_CODE_STEPS = {"javac", "dotnet build", "clippy", "eslint", "tsc", "rubocop"}


def _ran_repo_code(ctx: AuditContext) -> bool:
    return ctx.executed_repo_code


def _run_steps(steps: list[Step], language: Optional[str], ctx: AuditContext, collector: _FindingCollector) -> None:
    """Runs audit steps in order: a step whose tool isn't installed (or has
    nothing to check) is skipped with its reason; one that ran counts toward
    its language's coverage (universal steps, language None, record their
    own coverage)."""
    for step in steps:
        why_not = step.unavailable(ctx)
        if why_not:
            ctx.skip(step.tool, why_not, language)
            continue
        ctx.emit("tool_start", {"tool": step.tool})
        if step.capability == "tests" or step.tool in _REPO_CODE_STEPS:
            # It runs the repo's code whether or not it gets far enough to count.
            ctx.executed_repo_code = True
        result = step.run(ctx)
        if result.raw is not None:
            ctx.raw_outputs[step.tool] = result.raw
        for finding in result.findings:
            collector.adopt(finding)
        ctx.emit("tool_done", {"tool": step.tool, **(result.done or {"count": len(result.findings)})})
        if result.ran:
            if language:
                ctx.mark_ran(language, step.capability, step.tool)
        else:
            ctx.skip(step.tool, result.skip_reason or "didn't run", language)


# A 7B reviewer often files a finding and then says, in the same breath,
# that the file shows no sign of it. Those are dropped, not sent to the Fixer.
_SPECULATIVE = re.compile(
    r"\b(does not|doesn't|do not|don't) (show|contain|appear to|include|use)\b"
    r"|\bno (evidence|sign)\b|\bnot (shown|visible) in\b"
    r"|\bif the `?\w+`? (class|function|method|module|code|library) (uses|handles|outputs|calls|executes|is)\b",
    re.IGNORECASE,
)


def _speculative(item: dict) -> bool:
    return bool(_SPECULATIVE.search(f"{item.get('title', '')} {item.get('detail', '')}"))


def _collect_llm_items(collector: _FindingCollector, items: list[dict]) -> int:
    """Adds the review's findings; returns how many speculative ones it dropped."""
    dropped = 0
    for item in items:
        if not isinstance(item, dict) or _speculative(item):
            dropped += isinstance(item, dict)
            continue
        try:
            collector.add(
                Category(item.get("category", "quality")),
                Severity(item.get("severity", "low")),
                item.get("detail", ""),
                file=item.get("file"), line=item.get("line"),
                source_tool="llm-review", title=item.get("title", "Finding"),
                resolution=item.get("resolution"),
            )
        except (ValueError, TypeError, AttributeError):
            continue
    return dropped


def _generate_improvements(findings: list[Finding], stack: list[str]) -> list[str]:
    if not findings:
        return []

    category_counts: dict[str, int] = {}
    for f in findings:
        category_counts[f.category.value] = category_counts.get(f.category.value, 0) + 1

    summary = {
        "stack": stack,
        "total_findings": len(findings),
        "counts_by_category": category_counts,
        "sample_titles": [f.title for f in findings[:15]],
    }

    try:
        with llm_role("auditor"):
            response = chat(
                model=config.AUDITOR_MODEL,
                messages=[
                    {"role": "system", "content": IMPROVEMENT_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(summary, default=str)},
                ],
                options={"num_ctx": config.OLLAMA_NUM_CTX},
            )
    except Exception:  # noqa: BLE001 - improvements are a nice-to-have, never fatal (OllamaTimeout included)
        return []

    text = extract_content(response)
    if text.startswith("```"):
        text = text.strip("`")
        if text.startswith("json"):
            text = text[4:]
    try:
        items = json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("["), text.rfind("]")
        try:
            items = json.loads(text[start : end + 1]) if start != -1 and end != -1 else []
        except json.JSONDecodeError:
            items = []

    return [str(i) for i in items if isinstance(i, str)] if isinstance(items, list) else []