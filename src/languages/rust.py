"""Rust.

Audit: `cargo clippy --message-format=json` (rustc and clippy diagnostics
for the repo's own files), `cargo test`. Gates: tree-sitter syntax and
symbols, `cargo check` as the build check. Cargo's build output goes to a
scratch target directory, never into the repo.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from ..schemas import Category, Finding, Severity
from ..tools import external, sandbox
from ..tools.project import relative_to_repo
from .base import STATIC, AuditContext, LanguageAdapter, Step, StepResult, missing_tool, new_finding, run_build, tests_step

_HOW = "https://rustup.rs"


def target_env(repo_path: str) -> dict:
    """CARGO_TARGET_DIR outside the repo (kept between runs, so checks are incremental)."""
    key = hashlib.sha1(str(Path(repo_path).resolve()).encode(), usedforsecurity=False).hexdigest()[:12]
    return {"CARGO_TARGET_DIR": str(Path(tempfile.gettempdir()) / "zweigeeks-cargo" / key)}


def clippy_findings(output: str, repo_path: str) -> list[Finding]:
    found, seen = [], set()
    for line in output.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if item.get("reason") != "compiler-message":
            continue
        msg = item.get("message") or {}
        level = msg.get("level")
        if level not in ("warning", "error"):
            continue
        span = next((s for s in msg.get("spans") or [] if s.get("is_primary")), None)
        if not span:
            continue
        rel = relative_to_repo(span.get("file_name"), repo_path)
        if not rel or Path(rel).is_absolute() or not (Path(repo_path) / rel).is_file():
            continue  # a dependency's code (~/.cargo/registry), not the repo's
        code = (msg.get("code") or {}).get("code") or level
        key = (rel, span.get("line_start"), code, msg.get("message"))
        if key in seen:
            continue
        seen.add(key)
        found.append(new_finding(
            Category.QUALITY, Severity.HIGH if level == "error" else Severity.LOW, msg.get("message", code),
            file=rel, line=span.get("line_start"), source_tool="clippy", title=code, rule=code,
            resolution=("Fix the compile error; `cargo check` must pass." if level == "error"
                        else f"Change the code so `{code}` no longer fires (`cargo clippy --fix` can help)."),
        ))
    return found


def _cargo() -> str:
    return external.which("cargo") or "cargo"


def _clippy(ctx: AuditContext) -> StepResult:
    try:
        # Compiling runs the repo's build.rs and proc macros: the repo's code.
        proc = sandbox.run_repo_code([_cargo(), "clippy", "--message-format=json", "--quiet"], ctx.repo_path,
                                     language="rust", timeout=1800, env=target_env(ctx.repo_path))
    except (OSError, subprocess.SubprocessError) as exc:
        return StepResult(ran=False, skip_reason=f"cargo clippy didn't run: {exc}")
    if sandbox.could_not_start(proc):
        return StepResult(ran=False, skip_reason=f"cargo couldn't start (exit {proc.returncode})")
    found = clippy_findings(proc.stdout, ctx.repo_path)
    if "no such command" in proc.stderr and "clippy" in proc.stderr:
        return StepResult(ran=False, raw=proc.stderr, skip_reason="clippy not installed (rustup component add clippy)")
    if proc.returncode != 0 and not found:
        return StepResult(ran=False, raw=proc.stderr,
                          skip_reason=f"cargo clippy failed: {external.first_line(proc.stderr)}")
    return StepResult(found, raw=proc.stdout)


class RustAdapter(LanguageAdapter):
    name = "rust"
    display_name = "Rust"
    markers = ("Cargo.toml",)
    source_extensions = frozenset({".rs"})

    def audit_steps(self, repo_path: str) -> list[Step]:
        return [
            Step("clippy", STATIC, _clippy, lambda ctx: missing_tool("cargo", _HOW)),
            tests_step(self, "cargo test"),
        ]

    def test_command(self, repo_path: str) -> Optional[list[str]]:
        cargo = external.which("cargo")
        return [cargo, "test", "--quiet"] if cargo and (Path(repo_path) / "Cargo.toml").is_file() else None

    def test_skip_reason(self, repo_path: str) -> str:
        return "cargo not installed" if not external.which("cargo") else "no Cargo.toml at the top of the repo"

    def check_build(self, repo_path: str, path: str) -> Optional[tuple[bool, str]]:
        if not external.which("cargo") or not (Path(repo_path) / "Cargo.toml").is_file():
            return None
        return run_build([_cargo(), "check", "--quiet"], repo_path, self.name, env=target_env(repo_path))

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        support = super().gate_support(repo_path)
        ok = external.which("cargo") and (Path(repo_path) / "Cargo.toml").is_file()
        support["build"] = "cargo check" if ok else None
        return support
