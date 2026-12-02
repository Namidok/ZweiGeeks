"""The Fixer: takes one finding at a time and asks the LLM for a TARGETED
edit - search/replace blocks for just the lines that need to change - not
a rewrite of the whole file.

v1 asked for the full new file. On a local 7B model that went wrong in the
ways that matter most: the model re-typed hundreds of lines it wasn't asked
to touch and silently dropped or "simplified" some of them (deleting the
loop that sent the user's question to the AI, weakening a placeholder
check), and files over the context budget couldn't be fixed at all. With
edit blocks, every line outside a block is preserved byte-for-byte by
construction, and a large file can be fixed from a window around the
finding. Every edit is still validated (syntax, exposure, data-flow,
placeholder checks, then an LLM verifier) before it touches disk.
"""

from __future__ import annotations

import difflib
import json
import re
import time
from pathlib import Path
from typing import Callable, Optional

from .. import config, languages
from ..languages import php as php_lang
from ..languages import python as python_lang
from ..languages.base import STRING_LITERAL
from ..ollama_client import OllamaTimeout, chat, extract_content, llm_role, was_truncated
from ..schemas import Finding, FixAttempt
from ..tools import test_gate

EventCallback = Optional[Callable[[str, dict], None]]

FIX_SYSTEM_PROMPT = """You are a careful senior engineer fixing ONE specific issue \
in ONE file. You will be given the issue and the file content with line numbers.

Rules:
- Fix the ROOT CAUSE of the described issue, not a symptom. If the file exposes \
secrets, credentials, or debug information, remove that output entirely - escaping \
or reformatting it is not a fix.
- Change as few lines as possible. Do not refactor, rename, reformat, or "improve" \
anything else.
- Never remove or weaken existing checks, validation, or functionality. Code that \
builds data used later in the file must keep doing so.

Output ONLY one or more edit blocks in exactly this format - no explanation, no \
markdown fence:
<<<<<<< SEARCH
existing lines to replace, copied exactly from the file WITHOUT the line numbers
=======
the new lines
>>>>>>> REPLACE

Each SEARCH must be consecutive lines copied exactly from the file - including any \
comment or blank lines between them - and must match exactly one place. Include a \
couple of surrounding lines if needed to make it unique. To delete lines, leave the \
part after ======= empty.

Never "fix" something by commenting out or deleting working code. If your fix uses a \
module the file doesn't import yet, add the import in its own edit block.

If the issue is not real in this file (the code shown doesn't actually have it), reply \
with exactly one line instead of edit blocks:
NO_FIX_NEEDED: <one sentence saying why>
"""


VERIFY_SYSTEM_PROMPT = """You are a strict code reviewer checking a proposed fix \
for ONE specific issue. You will be given the issue and a unified diff of the change \
(and the full file after the change, when it fits).

Answer two questions:
1. resolved: is the issue described genuinely gone after this change? A change that \
only reformats, renames, or touches unrelated lines is NOT a fix.
2. preserves_behavior: apart from fixing the issue, does the file still do everything \
it did before? Look at every removed or changed line: if it built data that is still \
used, performed a check or validation, or was part of a feature, and the new code no \
longer does that, answer false. Commenting out or deleting a working line (an import, \
a call, a sys.path change, a return) instead of changing it is NOT preserving behavior: \
answer false. Removing or redacting the sensitive output, logging, or data that the \
issue itself is about IS the fix - that alone never makes this false.

Output ONLY a JSON object, no markdown fence, no commentary:
{"resolved": true or false, "preserves_behavior": true or false, "reason": "one short sentence"}
"""


def _emit(cb: EventCallback, event: str, payload: dict) -> None:
    if cb:
        cb(event, payload)


def _match_formatting(original: str, new: str) -> str:
    """Models emit LF and drop the trailing newline (extract_content strips
    it too). Put back the original file's line endings and final newline so
    the diff shows only the real change, not every line of a CRLF file.
    """
    new = new.replace("\r\n", "\n")
    if "\r\n" in original:
        new = new.replace("\n", "\r\n")
    newline = "\r\n" if "\r\n" in original else "\n"
    if original.endswith(("\n", "\r\n")) and not new.endswith(newline):
        new += newline
    return new


# Findings about leaking secrets/credentials/debug info. For these, a fix
# that leaves the offending output in place is checked deterministically
# rather than trusting the LLM verifier (which, on a 7B model, has approved
# exactly that kind of non-fix).
_EXPOSURE_HINTS = (
    "secret", "credential", "password", "api key", "api_key", "expos", "leak",
    "disclos", "debug", "sensitive",
)
_SECRET_NAMES = r"client_secret|secret_key|api_?key|passw(?:or)?d|private_?key|access_?token|db_pass"
_SECRET_NAME = re.compile(_SECRET_NAMES, re.IGNORECASE)
# A secret name used as an array key or env/constant lookup - $cfg['api_key'],
# getenv('OPENAI_API_KEY') - i.e. the value is being read, not just named.
# Deliberately not any function argument: die('Set GOOGLE_CLIENT_SECRET...')
# names the secret in a message without reading it.
_SECRET_ACCESS = re.compile(
    rf"""\[\s*['"][^'"]*(?:{_SECRET_NAMES})[^'"]*['"]\s*\]"""
    rf"""|\b(?:getenv|env|constant)\s*\(\s*['"][^'"]*(?:{_SECRET_NAMES})[^'"]*['"]\s*\)""",
    re.IGNORECASE,
)
_OUTPUT_CALL = re.compile(
    r"\b(echo|print|printf|print_r|var_dump|var_export|die|exit)\b", re.IGNORECASE,
)


def _reads_secret(line: str) -> bool:
    """True if the line reads a secret-looking value in code - a variable,
    constant, array key, or getenv() argument - as opposed to merely naming
    one in message text ("Add OPENAI_API_KEY to the server...").
    """
    code_only = STRING_LITERAL.sub("''", line)
    return bool(_SECRET_NAME.search(code_only) or _SECRET_ACCESS.search(line))


def _outputs_secret(line: str) -> bool:
    return bool(_OUTPUT_CALL.search(line)) and _reads_secret(line)


def _is_exposure_finding(finding: Finding) -> bool:
    text = f"{finding.title} {finding.detail}".lower()
    return any(hint in text for hint in _EXPOSURE_HINTS)


def _exposure_still_present(finding: Finding, original: str, new_content: str) -> Optional[str]:
    """For exposure-type findings only: the fix must change the line the
    finding pointed at, and must not keep any line that outputs a
    secret-looking value. Returns why the rewrite fails, or None.
    """
    if not _is_exposure_finding(finding):
        return None
    new_lines = {line.strip() for line in new_content.splitlines()}
    original_lines = original.splitlines()

    # Only hold the fix to the flagged line when that line itself reads a
    # secret - LLM line numbers are approximate, and a generic line like
    # `exit;` or an unrelated echo survives any correct rewrite.
    if finding.line and 1 <= finding.line <= len(original_lines):
        flagged = original_lines[finding.line - 1].strip()
        if _reads_secret(flagged) and flagged in new_lines:
            return f"line {finding.line} flagged by the finding is unchanged: {flagged[:100]}"

    for line in original_lines:
        stripped = line.strip()
        if _outputs_secret(stripped) and stripped in new_lines:
            return f"still outputs a secret-looking value: {stripped[:100]}"
    return None


def _verify_fix(finding: Finding, original: str, new_content: str) -> tuple[bool, str]:
    """Second LLM pass: does the edit resolve this finding without breaking
    anything else? Raises OllamaTimeout; any other failure counts as not
    verified. Returns (ok, reason).
    """
    diff = "".join(difflib.unified_diff(
        original.splitlines(keepends=True), new_content.splitlines(keepends=True),
        fromfile=f"a/{finding.file}", tofile=f"b/{finding.file}", n=8,
    ))
    user_msg = (
        f"Issue: {finding.title}\n"
        f"Detail: {finding.detail}\n"
        f"File: {finding.file}\n\n"
        f"--- DIFF ---\n{diff}"
    )
    if len(new_content) <= config.FIXER_MAX_FILE_CHARS:
        user_msg += f"\n\n--- FILE AFTER CHANGE ---\n{new_content}"
    with llm_role("verifier"):
        response = chat(
            model=config.VERIFIER_MODEL,
            messages=[
                {"role": "system", "content": VERIFY_SYSTEM_PROMPT},
                {"role": "user", "content": user_msg},
            ],
            options={"num_ctx": config.OLLAMA_NUM_CTX},
        )
    text = extract_content(response)
    match = re.search(r"\{.*\}", text, re.DOTALL)
    try:
        verdict = json.loads(match.group(0) if match else text)
    except json.JSONDecodeError:
        return False, f"verifier returned unparseable output: {text[:200]!r}"
    reason = str(verdict.get("reason", ""))
    if not verdict.get("resolved"):
        return False, f"doesn't resolve the issue ({reason})"
    if verdict.get("preserves_behavior") is False:
        if _is_exposure_finding(finding):
            # For exposure fixes the 7B verifier reliably misreads "the log no
            # longer contains session data" as broken behavior - but that IS
            # the fix. The deterministic data-flow, placeholder, undefined-
            # function and syntax checks already ran, so don't let this veto.
            return True, f"{reason} (behavior flag overridden: removing the exposure is the fix)"
        return False, f"breaks existing behavior ({reason})"
    return True, reason


# --- targeted edits -------------------------------------------------------

_EDIT_BLOCK = re.compile(
    r"^<{5,}[ \t]*SEARCH[ \t]*\n(.*?)^={5,}[ \t]*\n(.*?)^>{5,}[ \t]*REPLACE", re.DOTALL | re.MULTILINE,
)
_LINE_NUMBER_PREFIX = re.compile(r"^\s*\d+\| ?")
_WINDOW_LINES = 60


def _numbered_view(lines: list[str], finding_line: Optional[int]) -> Optional[str]:
    """File content with line numbers for the fixer prompt. Files over the
    char budget get a window around the finding instead (None if there's no
    line to center it on).
    """
    start, end = 0, len(lines)
    if len("\n".join(lines)) > config.FIXER_MAX_FILE_CHARS:
        if not finding_line:
            return None
        window = _WINDOW_LINES
        while True:
            start = max(0, finding_line - 1 - window)
            end = min(len(lines), finding_line + window)
            if len("\n".join(lines[start:end])) <= config.FIXER_MAX_FILE_CHARS or window <= 10:
                break
            window -= 10
    width = len(str(end))
    view = "\n".join(f"{i + 1:>{width}}| {lines[i]}" for i in range(start, end))
    if (start, end) != (0, len(lines)):
        view = f"(showing lines {start + 1}-{end} of {len(lines)})\n{view}"
    return view


def _strip_line_numbers(block: str) -> str:
    """7B models sometimes copy the '  12| ' prefixes from the prompt into
    their edit blocks - strip them when every non-blank line has one.
    """
    lines = block.split("\n")
    non_blank = [line for line in lines if line.strip()]
    if non_blank and all(_LINE_NUMBER_PREFIX.match(line) for line in non_blank):
        return "\n".join(_LINE_NUMBER_PREFIX.sub("", line, count=1) for line in lines)
    return block


def _parse_edits(text: str) -> list[tuple[str, str]]:
    edits = []
    for search, replace in _EDIT_BLOCK.findall(text):
        search = _strip_line_numbers(search.removesuffix("\n"))
        replace = _strip_line_numbers(replace.removesuffix("\n"))
        edits.append((search, replace))
    return edits


def _find_block(lines: list[str], wanted: list[str], normalize) -> list[int]:
    size = len(wanted)
    target = [normalize(line) for line in wanted]
    return [
        i for i in range(len(lines) - size + 1)
        if [normalize(line) for line in lines[i : i + size]] == target
    ]


def _leading_ws(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _collapse_ws(line: str) -> str:
    """Whitespace-insensitive form of a line: runs of whitespace become one
    space, and the edges are trimmed. `shell = True` == `shell=True` is NOT
    treated as equal (that would make spaces around operators ambiguous with
    tokens), but `shell  =  True` == `shell = True` is."""
    return re.sub(r"\s+", " ", line).strip()


def _nearest(hits: list[int], line: Optional[int]) -> int:
    """The hit closest to the finding's line (1-based), else the first."""
    if not line:
        return hits[0]
    return min(hits, key=lambda i: abs(i + 1 - line))


def _apply_edits(
    text: str, edits: list[tuple[str, str]], near_line: Optional[int] = None,
) -> tuple[Optional[str], str]:
    """Applies edits in order. Matching is on whole lines (a SEARCH of
    `echo $x;` must not match inside `    echo $x;` mid-line), in three tiers:
    exact; ignoring surrounding whitespace (small models often get
    indentation slightly off - the replacement is then re-indented to match
    the file); and ignoring runs of whitespace inside lines. When a SEARCH
    matches several places, the one nearest `near_line` (the finding's line)
    is edited; with no line to go by, it's rejected as ambiguous. Returns
    (new_text, "") or (None, why it failed).
    """
    lines = text.split("\n")
    for n, (search, replace) in enumerate(edits, 1):
        if not search.strip():
            return None, f"edit {n} has an empty SEARCH"
        wanted = search.split("\n")
        new_lines = replace.split("\n") if replace else []
        hits = _find_block(lines, wanted, lambda line: line)
        if not hits:
            hits = _find_block(lines, wanted, str.strip) or _find_block(lines, wanted, _collapse_ws)
            if hits:
                i = _nearest(hits, near_line) if len(hits) == 1 or near_line else hits[0]
                file_indent, search_indent = _leading_ws(lines[i]), _leading_ws(wanted[0])
                first_new = next((line for line in new_lines if line.strip()), "")
                # Re-indent only when REPLACE is off by the same amount as
                # SEARCH; if the model already indented REPLACE correctly, keep it.
                if (
                    file_indent.startswith(search_indent)
                    and file_indent != search_indent
                    and _leading_ws(first_new) == search_indent
                ):
                    extra = file_indent[len(search_indent):]
                    new_lines = [extra + line if line.strip() else line for line in new_lines]
        if not hits:
            return None, f"edit {n}'s SEARCH text isn't in the file"
        if len(hits) > 1 and not near_line:
            return None, f"edit {n}'s SEARCH text matches {len(hits)} places"
        i = _nearest(hits, near_line)
        lines[i : i + len(wanted)] = new_lines
    return "\n".join(lines), ""


# --- deterministic checks for logic regressions ---------------------------

_ASSIGNMENT = re.compile(r"^\s*\$(\w+)\s*((?:\[[^\]]*\])*)\s*(\.=|\+=|-=|=)(?!=)")
_PLACEHOLDER = re.compile(r"YOUR_|_HERE\b|CHANGE_?ME|PLACEHOLDER|REPLACE_?ME", re.IGNORECASE)
_LITERAL_COMPARISON = re.compile(r"""(?:===?|!==?)\s*(['"])(.*?)\1|(['"])(.*?)\3\s*(?:===?|!==?)""")


# Language-specific helpers now live in src/languages/; these names stay for
# callers (and tests) that reach them through the Fixer.
def _php_builtins() -> frozenset[str]:
    return php_lang.php_builtins()


def _undefined_functions(repo_path: str, file_name: str, original: str, new_content: str) -> list[str]:
    return php_lang.undefined_functions(repo_path, file_name, original, new_content, builtins=_php_builtins())


def _import_check(repo_path: str, rel_path: Optional[str]) -> Optional[tuple[bool, str]]:
    return python_lang.import_check(repo_path, rel_path)


def _removed_lines(original: str, new_content: str) -> list[str]:
    a, b = original.split("\n"), new_content.split("\n")
    removed = []
    for tag, i1, i2, _, _ in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            removed.extend(a[i1:i2])
    return removed


def _assignment_key(line: str) -> Optional[tuple[str, str]]:
    """('messages', '[]=') for `$messages[] = ...` - the variable plus the
    kind of write, so replacing `$x = a` with `$x = b` isn't a removal but
    dropping the only `$x[] = ...` is.
    """
    m = _ASSIGNMENT.match(line)
    if not m:
        return None
    index = m.group(2)
    kind = "[]" if index == "[]" else ("[k]" if index else "")
    return m.group(1), kind + m.group(3)


def _dropped_data_flow(original: str, new_content: str) -> Optional[str]:
    """Catches an edit that deletes the code filling a variable the rest of
    the file still uses - e.g. removing the loop that appends the user's
    question to $messages while $messages is still sent to the API.
    """
    remaining = {k for line in new_content.split("\n") if (k := _assignment_key(line))}
    for line in _removed_lines(original, new_content):
        key = _assignment_key(line)
        if not key or key in remaining:
            continue
        var = key[0]
        if re.search(rf"\${var}\b", new_content):
            return (
                f"removed `{line.strip()[:90]}`, but ${var} is still used and "
                f"nothing else fills it that way any more"
            )
    return None


def _dropped_placeholder_check(original: str, new_content: str) -> Optional[str]:
    """Catches an edit that deletes a comparison against a placeholder such
    as 'YOUR_GOOGLE_CLIENT_ID_HERE' - after which unconfigured credentials
    silently pass as configured.
    """
    for line in _removed_lines(original, new_content):
        for m in _LITERAL_COMPARISON.finditer(line):
            literal = m.group(2) or m.group(4)
            if literal and _PLACEHOLDER.search(literal) and literal not in new_content:
                return (
                    f"removed the check against placeholder '{literal}' - unconfigured "
                    f"credentials would now pass as configured"
                )
    return None


_DISMISS_MARKER = re.compile(r"^\s*NO_FIX_NEEDED\s*:?\s*(.*)$", re.IGNORECASE | re.MULTILINE)
_DISMISS_PHRASES = re.compile(
    r"\bno (code )?changes? (are |is )?(needed|required|necessary)\b"
    r"|\bno (fix|edit)s? (is |are )?(needed|required|necessary)\b"
    r"|\bnothing (needs|to) (to be )?(fix|change)",
    re.IGNORECASE,
)


_STATIC_TOOLS = {"bandit", "ruff", "semgrep", "eslint", "tsc", "go vet", "clippy", "javac", "rubocop",
                 "cppcheck", "dotnet build"}


def _line_still_there(text: str, finding: Finding) -> bool:
    return bool(finding.line_text) and any(line.strip() == finding.line_text for line in text.split("\n"))


def _dismissal(reply: str) -> Optional[str]:
    """The model's reason when it says the issue isn't real, else None."""
    m = _DISMISS_MARKER.search(reply)
    if m:
        return (m.group(1).strip() or "the model says the issue isn't present")[:240]
    text = " ".join(reply.split())
    if _DISMISS_PHRASES.search(text):
        return text[:240]
    return None


_COMMENT = re.compile(r"^\s*(#|//|--|/\*|\*|;)\s?")


def _commented_out_code(original: str, new_content: str) -> list[str]:
    """Working lines the edit turned into comments: `x()` -> `# x()`. That
    switches code off rather than fixing it (one real case: commenting out a
    script's sys.path.insert broke every import after it)."""
    new_comments = {
        _COMMENT.sub("", line, count=1).strip()
        for line in new_content.split("\n") if _COMMENT.match(line)
    }
    hits = []
    for line in _removed_lines(original, new_content):
        code = line.strip()
        if code and not _COMMENT.match(line) and len(code) > 3 and code in new_comments:
            hits.append(code)
    return hits


def _reject(on_event: EventCallback, finding: Finding, reason: str, notes: str, timed_out: bool = False) -> FixAttempt:
    _emit(on_event, "fix_rejected", {"finding_id": finding.id, "reason": reason})
    return FixAttempt(
        finding_id=finding.id, file=finding.file, patch_applied=False,
        timed_out=timed_out, notes=notes, reason=reason,
    )


def apply_fix(
    repo_path: str,
    finding: Finding,
    on_event: EventCallback = None,
    previous: Optional[dict] = None,
    attempt_number: int = 0,
) -> FixAttempt:
    """Asks the model for a targeted edit, runs it through the gates, and
    writes it if everything passes. The returned attempt carries the
    rejection reason, the time taken and the full conversation (for the run
    log).

    `previous` ({"reason", "notes"}) is the last rejection of this same
    finding: it goes into the prompt, and `attempt_number` shifts the
    sampling seed, so a retry isn't a byte-identical repeat of a request the
    model already answered wrongly.
    """
    started = time.monotonic()
    transcript: list[dict] = []
    attempt = _apply_fix(repo_path, finding, on_event, transcript, previous, attempt_number)
    attempt.duration_s = round(time.monotonic() - started, 2)
    attempt.transcript = transcript
    return attempt


def _apply_fix(
    repo_path: str, finding: Finding, on_event: EventCallback, transcript: list[dict],
    previous: Optional[dict], attempt_number: int,
) -> FixAttempt:
    if not finding.file:
        return FixAttempt(
            finding_id=finding.id,
            file=None,
            patch_applied=False,
            notes="Finding has no associated file; skipped (needs manual review).",
            reason="no_file",
        )

    target = Path(repo_path) / finding.file
    if not target.exists():
        return FixAttempt(
            finding_id=finding.id,
            file=finding.file,
            patch_applied=False,
            notes=f"File {finding.file} not found on disk; skipped.",
            reason="file_missing",
        )

    _emit(on_event, "fix_start", {"finding_id": finding.id, "file": finding.file})

    # Decode bytes directly: read_text() would translate CRLF to LF and hide
    # the file's real line endings from _match_formatting. Edits are made on
    # an LF copy and the original endings restored afterwards.
    original = target.read_bytes().decode("utf-8", errors="ignore")
    original_lf = original.replace("\r\n", "\n")

    view = _numbered_view(original_lf.split("\n"), finding.line)
    if view is None:
        return FixAttempt(
            finding_id=finding.id,
            file=finding.file,
            patch_applied=False,
            notes=(
                f"File is over FIXER_MAX_FILE_CHARS ({config.FIXER_MAX_FILE_CHARS}) and the "
                "finding has no line number to focus on; skipped."
            ),
            reason="file_too_large",
        )

    user_msg = (
        f"Issue: {finding.title}\n"
        f"Category: {finding.category.value}, Severity: {finding.severity.value}\n"
        f"Detail: {finding.detail}\n"
        + (f"Suggested fix: {finding.resolution}\n" if finding.resolution else "")
        + f"File: {finding.file}"
        + (f" (near line {finding.line})" if finding.line else "")
        + f"\n\n--- FILE CONTENT ---\n{view}"
    )
    if previous:
        user_msg += (
            f"\n\nYour previous edit for this issue was rejected because: {previous.get('notes')} "
            f"({previous.get('reason')}). Make a different edit that avoids that problem: keep it "
            "as small as possible, copy SEARCH lines exactly from the file, and only use names "
            "that are already defined or imported."
        )

    messages = transcript
    messages += [
        {"role": "system", "content": FIX_SYSTEM_PROMPT},
        {"role": "user", "content": user_msg},
    ]
    # One retry with feedback when the edit can't be applied: small models
    # often skip a comment or blank line inside SEARCH, and told exactly why
    # it failed they usually get it right the second time.
    for attempt in (1, 2):
        try:
            with llm_role("fixer"):
                response = chat(
                    model=config.FIXER_MODEL,
                    messages=list(messages),
                    options={
                        "num_ctx": config.OLLAMA_NUM_CTX,
                        "num_predict": config.FIXER_NUM_PREDICT,
                        # Fixer calls only: audits and the verifier keep the fixed seed.
                        "seed": config.OLLAMA_SEED + attempt_number,
                    },
                    timeout=config.FIXER_TIMEOUT_SECONDS,
                )
        except OllamaTimeout as exc:
            return _reject(
                on_event, finding, "timeout",
                f"Ollama didn't finish fixing {finding.file} within {config.FIXER_TIMEOUT_SECONDS}s. "
                f"Either the model is too slow for this file (raise FIXER_TIMEOUT_SECONDS) or the "
                f"runner is wedged (check `ollama ps` for a model stuck on 'Stopping...'). ({exc})",
                timed_out=True,
            )
        except Exception as exc:  # noqa: BLE001 - one finding's failure shouldn't kill the whole fix pass
            return _reject(
                on_event, finding, "ollama_unreachable",
                f"Could not reach Ollama at {config.OLLAMA_HOST} with model "
                f"'{config.FIXER_MODEL}'. Is `ollama serve` running and have you "
                f"run `ollama pull {config.FIXER_MODEL}`? ({exc})",
            )

        if was_truncated(response):
            # Hit FIXER_NUM_PREDICT - almost always a repetition loop. Applying
            # whichever blocks happened to complete could leave a half-fix.
            return _reject(
                on_event, finding, "truncated",
                f"Rejected: the model's reply hit the {config.FIXER_NUM_PREDICT}-token cap "
                "(usually a repetition loop), so its edits may be incomplete.",
            )
        reply = extract_content(response)
        messages.append({"role": "assistant", "content": reply})
        edits = _parse_edits(reply)
        if not edits:
            dismissal = _dismissal(reply)
            if (dismissal and finding.source_tool in _STATIC_TOOLS and finding.severity.value != "low"
                    and _line_still_there(original_lf, finding)):
                # A static tool's finding is a fact about this exact line; the
                # model saying "nothing to fix" doesn't make it go away.
                return _reject(
                    on_event, finding, "dismissal_refused",
                    f"The model said no fix was needed ({dismissal[:120]}), but {finding.source_tool} "
                    f"still flags this exact line ({finding.rule}): {finding.line_text!r}. It must be changed.",
                )
            if dismissal:
                # The model looked and says there's nothing to fix: most likely a
                # false positive from the review. Retrying won't change that.
                _emit(on_event, "fix_dismissed", {"finding_id": finding.id, "reason": dismissal})
                return FixAttempt(
                    finding_id=finding.id, file=finding.file, patch_applied=False, reason="dismissed",
                    notes=f"JAX found nothing to fix here (likely a false positive): {dismissal}",
                )
        if edits:
            new_lf, why = _apply_edits(original_lf, edits, near_line=finding.line)
            reason = "edit_mismatch"
        else:
            new_lf, why = None, f"the reply had no usable SEARCH/REPLACE edit blocks: {reply[:200]!r}"
            reason = "no_edits"
        if new_lf is not None:
            break
        if attempt == 2:
            return _reject(on_event, finding, reason, f"Rejected after a retry: {why}.")
        _emit(on_event, "fix_retry", {"finding_id": finding.id, "reason": why})
        messages += [
            {"role": "user", "content": (
                f"That edit couldn't be applied: {why}. Send the edit blocks again. Each "
                "SEARCH must be consecutive lines copied exactly from the file - including "
                "any comment and blank lines between them - without the line numbers."
            )},
        ]

    new_content = _match_formatting(original, new_lf)
    if new_content == original:
        return _reject(on_event, finding, "no_change", "Rejected: the edits don't change the file.")

    adapter = languages.for_file(finding.file)

    syntax_error = adapter.syntax_gate(finding.file, original_lf, new_lf) if adapter else None
    if syntax_error:
        return _reject(
            on_event, finding, adapter.syntax_reason,
            f"Rejected: edit breaks {adapter.display_name} syntax - {syntax_error}",
        )

    removed = adapter.symbols_gate(finding.file, original_lf, new_lf) if adapter else None
    if removed:
        return _reject(
            on_event, finding, "removed_definition",
            f"Rejected: edit deletes existing code ({removed}) instead of fixing it.",
        )

    commented = [] if _is_exposure_finding(finding) else _commented_out_code(original_lf, new_lf)
    if commented:
        return _reject(
            on_event, finding, "commented_out_code",
            f"Rejected: edit disables working code instead of fixing it (commented out: "
            f"{commented[0][:80]!r}).",
        )

    added_imports: list[str] = []
    if adapter:
        names = adapter.names_gate(repo_path, finding.file, original_lf, new_lf)
        if names.added:
            added_imports = names.added
            new_lf = names.content
            new_content = _match_formatting(original, new_lf)
        if names.undefined:
            return _reject(
                on_event, finding, "undefined_name",
                f"Rejected: edit uses name(s) that aren't defined or imported anywhere in the file: "
                f"{', '.join(names.undefined)} - this would crash when the line runs.",
            )

    exposure = _exposure_still_present(finding, original, new_content)
    if exposure:
        return _reject(
            on_event, finding, "exposure_still_present",
            f"Rejected: edit doesn't remove the exposure - {exposure}",
        )

    regression = _dropped_data_flow(original_lf, new_lf) or _dropped_placeholder_check(original_lf, new_lf)
    if regression:
        return _reject(on_event, finding, "breaks_behavior", f"Rejected: edit {regression}.")

    undefined = adapter.calls_gate(repo_path, finding.file, original_lf, new_lf) if adapter else []
    if undefined:
        return _reject(
            on_event, finding, "undefined_function",
            f"Rejected: edit calls function(s) that don't exist anywhere in the repo or "
            f"{adapter.display_name}: {', '.join(undefined)} - this would fatal-error at runtime.",
        )

    _emit(on_event, "fix_verify_start", {"finding_id": finding.id})
    try:
        ok, reason = _verify_fix(finding, original_lf, new_lf)
    except OllamaTimeout as exc:
        return _reject(
            on_event, finding, "verify_timeout",
            f"Rejected: couldn't verify the edit - Ollama timed out. ({exc})", timed_out=True,
        )
    except Exception as exc:  # noqa: BLE001 - an unverified edit is never written
        return _reject(
            on_event, finding, "verify_failed",
            f"Rejected: verification call failed, so the edit wasn't written. ({exc})",
        )
    transcript.append({"role": "verifier", "content": f"{'approved' if ok else 'rejected'}: {reason}"})
    if not ok:
        return _reject(on_event, finding, "not_verified", f"Rejected by verifier: {reason}")

    # Does the project build / the module import today? Checked before
    # writing, so code that was already broken (or needs config we don't
    # have) doesn't block fixes.
    before = adapter.check_build(repo_path, finding.file) if adapter else None
    # Did the repo's own tests pass before the edit? (Remembered from the
    # audit or the last accepted edit when nothing changed since.)
    tests_before = test_gate.passed_before(repo_path, adapter) if adapter and config.FIXER_TEST_GATE else None
    original_bytes = target.read_bytes()

    # newline="" so write_text doesn't translate the line endings we just restored.
    target.write_text(new_content, newline="")

    ran_code = before is not None or tests_before is not None
    if before and before[0]:
        after = adapter.check_build(repo_path, finding.file)
        if after and not after[0]:
            target.write_bytes(original_bytes)
            attempt = _reject(on_event, finding, adapter.build_reason, adapter.build_rejection(after[1]))
            attempt.ran_repo_code = True
            return attempt

    if tests_before:
        _emit(on_event, "fix_test_gate", {"finding_id": finding.id})
        tests_after = test_gate.run(repo_path, adapter)
        if tests_after and not tests_after[0]:
            target.write_bytes(original_bytes)
            test_gate.record(repo_path, adapter.name, True)  # back to the content that passed
            attempt = _reject(
                on_event, finding, "breaks_tests",
                f"Rejected and rolled back: the repo's tests passed before the edit and fail after it "
                f"({tests_after[1]}).",
            )
            attempt.ran_repo_code = True
            return attempt

    _emit(on_event, "fix_applied", {"finding_id": finding.id, "file": finding.file})
    return FixAttempt(
        finding_id=finding.id,
        file=finding.file,
        patch_applied=True,
        ran_repo_code=ran_code,
        notes=(
            f"Edited by fixer agent ({len(edits)} edit block(s))"
            + (f", added import {', '.join(added_imports)}" if added_imports else "")
            + f" and verified: {reason}"
        ),
    )
