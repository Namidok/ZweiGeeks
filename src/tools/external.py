"""The one door to optional external tools (semgrep, osv-scanner, gitleaks,
eslint, go, cargo, ...).

Every adapter finds and runs them through `which` and `run`, so a missing
tool is a clean "not installed" (skipped with a reason, never a crash or a
false "clean"), and the test suite can replace both functions: it does, and
any call it didn't mock fails loudly (tests/conftest.py).
"""

from __future__ import annotations

import atexit
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Optional


def which(name: str, repo_path: Optional[str] = None) -> Optional[str]:
    """Path of a CLI tool, or None. With repo_path, a project-local copy
    (node_modules/.bin, as npm installs eslint/tsc) is preferred."""
    if repo_path:
        local = Path(repo_path) / "node_modules" / ".bin" / name
        if local.is_file() and os.access(local, os.X_OK):
            return str(local)
    return shutil.which(name)


def run(
    cmd: list[str],
    cwd: Optional[str] = None,
    timeout: float = 300,
    input: Optional[str] = None,
    env: Optional[dict] = None,
) -> subprocess.CompletedProcess:
    """subprocess.run with captured text output. Raises what subprocess.run
    raises (FileNotFoundError, TimeoutExpired); callers turn those into skips."""
    return subprocess.run(
        cmd, cwd=cwd, timeout=timeout, input=input, capture_output=True, text=True,
        env={**os.environ, **env} if env else None,
    )


def as_paths(files: list[str]) -> list[str]:
    """Repo-relative file names made safe to pass on a command line: a file
    called `--config=x` in the audited repo must stay a file, not become a
    flag, so relative names get a `./` prefix."""
    return [f if f.startswith(("/", "./")) else f"./{f}" for f in files]


def cache_root() -> Path:
    """Where build output that's worth keeping between runs goes (cargo's
    target dir, CMake build trees): ZWEIGEEKS_CACHE_DIR, else the user's cache."""
    if os.environ.get("ZWEIGEEKS_CACHE_DIR"):
        return Path(os.environ["ZWEIGEEKS_CACHE_DIR"])
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "zweigeeks"


def private_dir(kind: str, repo_path: str) -> str:
    """A build directory for this repo that only the current user can write:
    created 0700, and reused only if it's a real directory (not a symlink)
    owned by this user and writable by nobody else. Otherwise a fresh private
    temp dir - never a shared, predictable path another user could plant."""
    key = hashlib.sha1(str(Path(repo_path).resolve()).encode(), usedforsecurity=False).hexdigest()[:12]
    path = cache_root() / kind / key
    try:
        # ~/.cache itself may not exist yet (a fresh macOS account).
        cache_root().parent.mkdir(parents=True, exist_ok=True)
        for d in (cache_root(), cache_root() / kind, path):
            d.mkdir(mode=0o700, exist_ok=True)
            info = os.lstat(d)
            if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
                raise PermissionError(f"{d} is not a private directory")
            if hasattr(os, "getuid") and info.st_uid != os.getuid():
                raise PermissionError(f"{d} belongs to another user")
        return str(path)
    except OSError:
        # Reused for the rest of this process (so builds stay incremental) and
        # removed when it exits, instead of a new build tree per call.
        if (kind, key) not in _fallback_dirs:
            _fallback_dirs[(kind, key)] = tempfile.mkdtemp(prefix=f"zweigeeks-{kind}-")
        return _fallback_dirs[(kind, key)]


_fallback_dirs: dict[tuple[str, str], str] = {}


@atexit.register
def _remove_fallback_dirs() -> None:
    for d in _fallback_dirs.values():
        shutil.rmtree(d, ignore_errors=True)


def first_line(text: Optional[str], limit: int = 200) -> str:
    """The first non-blank line of a tool's output, for skip reasons."""
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:limit]
    return "no output"
