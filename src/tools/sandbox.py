"""Running the audited repo's own code: its tests, its build, an import check.

That code is the repo's, not ZweiGeeks', so everything that executes it
goes through run_repo_code(). Today it runs on the host (see the report's
warning about that).
"""

from __future__ import annotations

import subprocess
from typing import Optional

from . import external


def run_repo_code(
    cmd: list[str], repo_path: str, *, language: str, timeout: float, env: Optional[dict] = None,
) -> subprocess.CompletedProcess:
    """Runs one of the repo's commands (tests, build) in the repo. Raises
    FileNotFoundError / subprocess.TimeoutExpired like subprocess.run."""
    return external.run(cmd, cwd=repo_path, timeout=timeout, env=env)
