"""Running the audited repo's own code: its tests, its build, an import check.

That code is the repo's, not ZweiGeeks', so everything that executes it
goes through run_repo_code(). With ZWEIGEEKS_SANDBOX=1 and Docker running,
each command runs in a throwaway container: no network, the repo mounted
read-only and copied into a writable scratch directory, the host user's
uid. Otherwise it runs on the host, and the report says so. Linters that load
repo-controlled code (ESLint's config, cargo's build.rs and proc macros,
RuboCop plugins) go through here too.

The container is capped (memory, CPUs, processes), drops every Linux
capability, and is removed by name if a command times out.

The container image has to have the toolchain *and* the project's
dependencies, since nothing can be downloaded inside: the defaults are the
official language images; point ZWEIGEEKS_SANDBOX_IMAGE_<LANGUAGE> (e.g.
ZWEIGEEKS_SANDBOX_IMAGE_PYTHON) at your own image with dependencies baked in.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Optional

from .. import config
from . import external

DEFAULT_IMAGES = {
    "python": "python:3.11-slim",
    "node": "node:22-slim",
    "go": "golang:1.22",
    "rust": "rust:1",
    "java": "maven:3-eclipse-temurin-21",
    "ruby": "ruby:3.3",
    "cpp": "gcc:14",
    "csharp": "mcr.microsoft.com/dotnet/sdk:8.0",
    "php": "php:8.3-cli",
}

_docker_ok: Optional[bool] = None


def image_for(language: str) -> Optional[str]:
    return os.environ.get(f"ZWEIGEEKS_SANDBOX_IMAGE_{language.upper()}") or DEFAULT_IMAGES.get(language)


def requested() -> bool:
    return config.SANDBOX


def docker_available() -> bool:
    """Docker installed and its daemon answering (checked once per process)."""
    global _docker_ok
    if _docker_ok is None:
        docker = external.which("docker")
        try:
            _docker_ok = bool(docker) and external.run(
                [docker, "info", "--format", "{{.ServerVersion}}"], timeout=20,
            ).returncode == 0
        except (OSError, subprocess.SubprocessError):
            _docker_ok = False
    return _docker_ok


def reset() -> None:
    global _docker_ok
    _docker_ok = None


def active() -> bool:
    return requested() and docker_available()


def could_not_start(proc: subprocess.CompletedProcess) -> bool:
    """The command never ran: not found (127), not executable (126), or a
    Docker error (125, e.g. the image isn't available offline)."""
    if proc.returncode in (125, 126, 127):
        return True
    return "No module named pytest" in (proc.stderr or "")


def _container_cmd(
    cmd: list[str], repo_path: str, language: str, env: Optional[dict], scratch: str, name: str = "zweigeeks-sandbox",
) -> list[str]:
    repo = str(Path(repo_path).resolve())
    scratch_roots = [str(Path(tempfile.gettempdir()).resolve()), str(external.cache_root().resolve())]
    made: list[str] = []

    def inside(arg: str) -> str:
        resolved = str(Path(arg).resolve()) if os.path.isabs(arg) else arg
        if resolved == repo:
            return "/work"
        if resolved.startswith(repo + os.sep):
            return "/work/" + resolved[len(repo) + 1:]
        if os.path.isabs(arg) and any(resolved.startswith(root + os.sep) for root in scratch_roots):
            # A scratch path of ours (build output dir): a fresh one inside.
            mapped = "/tmp/zg-" + hashlib.sha1(resolved.encode(), usedforsecurity=False).hexdigest()[:10]
            made.append(mapped)
            return mapped
        return arg

    head = cmd[0]
    if os.path.isabs(head) and not str(Path(head).resolve()).startswith(repo + os.sep):
        head = Path(head).name  # a host tool: use the image's own (`go`, not /opt/homebrew/bin/go)
    elif Path(head).name.startswith("python"):
        head = "python"  # a host virtualenv's interpreter can't run in a Linux container
    else:
        head = inside(head)
    inner = [head, *(inside(a) for a in cmd[1:])]
    env_args = []
    for key, value in (env or {}).items():
        env_args += ["-e", f"{key}={inside(value)}"]
    setup = "cp -a /src/. /work/" + "".join(f" && mkdir -p {d}" for d in made)
    user = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    limits = [
        "--init", "--pids-limit", "512", "--memory", os.environ.get("ZWEIGEEKS_SANDBOX_MEMORY", "4g"),
        "--cpus", os.environ.get("ZWEIGEEKS_SANDBOX_CPUS", "2"),
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
    ]
    return [
        external.which("docker") or "docker", "run", "--rm", "--name", name, "--network", "none", *limits,
        "-v", f"{repo}:/src:ro", "-v", f"{scratch}:/work", "-w", "/work", "-e", "HOME=/tmp",
        *user, *env_args, image_for(language) or DEFAULT_IMAGES["python"],
        "sh", "-c", f'{setup} && exec "$@"', "sh", *inner,
    ]


def run_repo_code(
    cmd: list[str], repo_path: str, *, language: str, timeout: float, env: Optional[dict] = None,
    write_back: Optional[list[str]] = None, write_back_suffixes: frozenset = frozenset(),
) -> subprocess.CompletedProcess:
    """Runs one of the repo's commands (tests, build, import check): in a
    container when the sandbox is active, else in the repo on the host.
    Raises FileNotFoundError / subprocess.TimeoutExpired like subprocess.run.

    `write_back`: repo-relative source files the command is meant to change
    (a linter's own fixer). In the container they're edited in a throwaway
    copy, so those are copied back afterwards - but only the ones that pass
    safe_to_write_back(): the list comes from findings, and in the sandbox
    those come from tools running the repo's own code."""
    if not active():
        return external.run(cmd, cwd=repo_path, timeout=timeout, env=env)
    scratch = tempfile.mkdtemp(prefix="zweigeeks-sandbox-")
    name = f"zweigeeks-{uuid.uuid4().hex[:12]}"
    try:
        proc = external.run(_container_cmd(cmd, repo_path, language, env, scratch, name), timeout=timeout)
        _copy_back(scratch, repo_path, write_back or [], write_back_suffixes)
        return _host_paths(proc, repo_path)
    except subprocess.TimeoutExpired:
        # Killing `docker run` doesn't stop the container: remove it by name.
        try:
            external.run([external.which("docker") or "docker", "rm", "-f", name], timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
        raise
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def safe_to_write_back(repo_path: str, rel: str, suffixes: frozenset, project: set) -> bool:
    """May the container's version of `rel` replace the repo's? Only an
    existing source file of the project (as git lists it: never .git/ or an
    ignored file), with one of the linter's extensions, with no dot-directory
    or dotfile in its path (no hooks, no config), and not a symlink."""
    path = Path(rel)
    if path.is_absolute() or ".." in path.parts or any(part.startswith(".") for part in path.parts):
        return False
    if rel not in project or path.suffix.lower() not in suffixes:
        return False
    dest = Path(repo_path) / rel
    return dest.is_file() and not dest.is_symlink()


def _copy_back(scratch: str, repo_path: str, files: list[str], suffixes: frozenset) -> None:
    """Copies the named files from the container's copy back into the repo,
    if safe_to_write_back() allows it; never from a symlink in the copy."""
    if not files:
        return
    from .project import project_files

    project = set(project_files(repo_path))
    root, repo = Path(scratch).resolve(), Path(repo_path).resolve()
    for rel in files:
        if not safe_to_write_back(repo_path, rel, suffixes, project):
            continue
        src, dest = Path(scratch) / rel, repo / rel
        if src.is_symlink() or not src.is_file() or root not in src.resolve().parents:
            continue
        if repo not in dest.resolve().parents:
            continue
        new = src.read_bytes()
        if not dest.is_file() or dest.read_bytes() != new:
            dest.write_bytes(new)


def _host_paths(proc: subprocess.CompletedProcess, repo_path: str) -> subprocess.CompletedProcess:
    """Tools in the container print /work/<file>: put the repo's path back."""
    repo = str(Path(repo_path).resolve())
    proc.stdout = (proc.stdout or "").replace("/work/", repo + "/")
    proc.stderr = (proc.stderr or "").replace("/work/", repo + "/")
    return proc


def run_python_tests(repo_path: str, cmd: Optional[list[str]]) -> tuple[dict, str]:
    """The Python audit's test step inside the sandbox, in the shape
    quality.run_tests_with_coverage returns."""
    if not cmd:
        return {"returncode": -1, "passed": None, "skipped": "pytest isn't installed in the project's environment"}, ""
    try:
        proc = run_repo_code(cmd, repo_path, language="python", timeout=config.TEST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return {"returncode": -1, "passed": False}, "pytest timed out"
    except (OSError, subprocess.SubprocessError) as exc:
        return {"returncode": -1, "passed": None, "skipped": f"couldn't start the sandbox: {exc}"}, ""
    raw = proc.stdout + "\n" + proc.stderr
    if could_not_start(proc):
        return ({"returncode": proc.returncode, "passed": None,
                 "skipped": "pytest isn't available in the sandbox image (set ZWEIGEEKS_SANDBOX_IMAGE_PYTHON)"}, raw)
    return {"returncode": proc.returncode, "passed": "failed" not in raw.lower() and proc.returncode == 0}, raw


def host_execution_warning() -> Optional[str]:
    """What the report says when the repo's own code ran outside a sandbox."""
    if active():
        return None
    if requested():
        return ("ZWEIGEEKS_SANDBOX=1 is set, but Docker isn't available, so the repo's tests and builds "
                "ran UNSANDBOXED on the host, with your user's permissions and network access.")
    return ("The repo's tests and builds ran on the host, not in a sandbox: they can do anything your user "
            "account can. Set ZWEIGEEKS_SANDBOX=1 (with Docker running) to run them in a container with no "
            "network and a read-only copy of the repo.")
