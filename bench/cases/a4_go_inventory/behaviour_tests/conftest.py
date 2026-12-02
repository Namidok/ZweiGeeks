"""Runs Go tests against a copy of the case's repo. The bench puts the repo
on PYTHONPATH; the Go test file goes into a scratch copy, never the repo."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(os.environ.get("PYTHONPATH", ".").split(os.pathsep)[0]).resolve()


@pytest.fixture
def go_test(tmp_path):
    go = shutil.which("go")
    if go is None:
        pytest.skip("go is not installed")

    # -vet=off: `go test` runs some vet checks itself, and the planted printf
    # bug would fail every test before it ran; go vet reports it separately.
    def run(test_source: str, name: str) -> subprocess.CompletedProcess:
        copy = tmp_path / "repo"
        shutil.copytree(REPO, copy)
        (copy / "zz_case_test.go").write_text(test_source)
        env = {**os.environ, "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod"}
        return subprocess.run([go, "test", "-vet=off", "-run", f"^{name}$", "-count=1", "."], cwd=copy,
                              capture_output=True, text=True, timeout=300, env=env)

    return run
