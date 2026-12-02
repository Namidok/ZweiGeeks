"""Runs JavaScript against the case's repo with node. The bench puts the
repo on PYTHONPATH; the tests never write into it."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(os.environ.get("PYTHONPATH", ".").split(os.pathsep)[0]).resolve()


@pytest.fixture
def js():
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")

    def run(body: str):
        """Runs `body` with `orders` bound to the module; it must
        console.log(JSON.stringify(result)) once at the end."""
        script = f"const orders = require({json.dumps(str(REPO / 'src' / 'orders.js'))});\n{body}"
        out = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        return json.loads(out.stdout.strip().splitlines()[-1])

    return run
