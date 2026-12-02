"""The repo's own tests as a gate on each LLM edit: if they passed before
the edit and fail after it, the edit is rolled back.

Whether they passed "before" is remembered per language and repo state
(the project files' names, sizes and modification times) - a Python edit is
judged by the Python suite, never by the JavaScript one - so a pass of several edits
runs the suite about once per edit, not twice: the audit's own test run, or
the run after the last accepted edit, is the baseline for the next one.
"""

from __future__ import annotations

import hashlib
import subprocess
import threading
from pathlib import Path
from typing import Optional

from .. import config
from . import sandbox
from .project import project_files

_lock = threading.Lock()
_known: dict[tuple[str, str], tuple[str, bool]] = {}


def _key(repo_path: str, language: str) -> tuple[str, str]:
    return str(Path(repo_path).resolve()), language


def state(repo_path: str) -> str:
    h = hashlib.sha1(usedforsecurity=False)
    root = Path(repo_path)
    for rel in project_files(repo_path):
        try:
            st = (root / rel).stat()
        except OSError:
            continue
        h.update(f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
    return h.hexdigest()


def record(repo_path: str, language: str, passed: bool) -> None:
    """Remembers how this language's suite did on the repo as it is now."""
    with _lock:
        _known[_key(repo_path, language)] = (state(repo_path), passed)


def forget() -> None:
    with _lock:
        _known.clear()


def run(repo_path: str, adapter) -> Optional[tuple[bool, str]]:
    """Runs the adapter's test command: (passed, a line of output to show),
    or None when there's no suite to run or it couldn't start."""
    cmd = adapter.test_command(repo_path)
    if not cmd:
        return None
    try:
        proc = sandbox.run_repo_code(cmd, repo_path, language=adapter.name, timeout=config.TEST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return False, f"the tests timed out after {config.TEST_TIMEOUT_SECONDS}s"
    except (OSError, subprocess.SubprocessError):
        return None
    if sandbox.could_not_start(proc):
        return None
    output = proc.stdout + "\n" + proc.stderr
    passed = proc.returncode == 0
    record(repo_path, adapter.name, passed)
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    failing = [ln for ln in lines if "fail" in ln.lower() or "error" in ln.lower()]
    return passed, (failing or lines or [""])[-1][:240]


def passed_before(repo_path: str, adapter) -> Optional[bool]:
    """Did the suite pass on the repo as it is now? From memory when the
    files haven't changed since the last run, else by running it."""
    with _lock:
        known = _known.get(_key(repo_path, adapter.name))
    if known and known[0] == state(repo_path):
        return known[1]
    result = run(repo_path, adapter)
    return result[0] if result else None
