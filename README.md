# ZweiGeeks

[![CI](https://github.com/Namidok/ZweiGeeks/actions/workflows/ci.yml/badge.svg)](https://github.com/Namidok/ZweiGeeks/actions/workflows/ci.yml)

Two local agents that audit a git repository and fix what they find.
**KAI**, the Auditor, finds what's broken (security, code quality, API and UI
hygiene, vulnerable dependencies, failing tests) in Python, PHP,
JavaScript/TypeScript, Go, Rust, Java, Ruby, C/C++ and C#, to the depth the
installed tools allow: every report says, per language, what could be
checked and what couldn't ([Languages](#languages)). **JAX**, the Fixer, makes targeted edits for those
findings, most severe first, and KAI re-checks the result. The loop runs
until nothing fixable is left, a pass makes no progress, the pass budget
runs out, or the local model stops responding. JAX then writes a closing
review.

The fixes land in your working tree as ordinary **uncommitted changes**:
you review them in your editor's Source Control view and commit what you
keep. Everything runs against a local [Ollama](https://ollama.com) server,
with no API keys, and no code leaves the machine. (The dependency checks,
pip-audit and osv-scanner, look up package names and versions in public
advisory databases.)

## Contents

- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Languages](#languages)
- [Using it](#using-it)
- [Configuration](#configuration)
- [Benchmark](#benchmark)
- [Results so far](#results-so-far)
- [Development](#development)
- [Known limitations](#known-limitations)
- [Project layout](#project-layout)

## Quick start

You need [uv](https://docs.astral.sh/uv/), git and Ollama. uv installs the
right Python (3.11, from `.python-version`) and the exact dependency
versions in `uv.lock`, into `.venv/`.

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh   # or: brew install uv
ollama pull qwen2.5-coder:7b
ollama serve                                      # if the Ollama app isn't already running

uv sync                                           # create .venv and install everything
uv run run.py                                     # web UI at http://127.0.0.1:8008
```

Or straight from the terminal:

```bash
uv run python -m src.cli /path/to/repo --audit-only   # findings + PDF, no edits
uv run python -m src.cli /path/to/repo --passes 3     # audit -> fix -> re-audit
```

The target must be a local git repo with at least one commit. Every command
here works with `uv run` in front; if you'd rather type bare `python`,
`source .venv/bin/activate` first.

## How it works

```mermaid
flowchart LR
    A[Audit] -->|fixable findings or<br/>mechanical fixes, budget left| F[Fix]
    F -->|pass applied fixes| A
    A -->|nothing fixable left / budget spent /<br/>review incomplete| R[JAX's closing review]
    F -->|pass fixed nothing /<br/>fixer keeps timing out| R
    R --> E[End: PDF report +<br/>fixes in your working tree]
```

The loop is a [LangGraph](https://github.com/langchain-ai/langgraph) state
graph (`src/graph.py`). Every stop/continue decision is made in the audit
node; the routing functions only read its result.

### KAI, the Auditor (`src/agents/auditor.py`)

Sources run in order of how far each can be trusted:

1. **Repo hygiene** (`src/tools/repo_hygiene.py`), no model: secret-looking
   files tracked by git (and whether `.gitignore` *also* matches them,
   meaning they were committed before the rule or force-added), stray backup
   files, debug/test PHP scripts in a deployable tree, and
   `require`/`include` targets that don't exist.
2. **Each detected language's own tools**, from its language adapter in
   `src/languages/` (for Python: `bandit`, `pip-audit`, `ruff`, the repo's
   `pytest` suite and a heuristic scan for mutating API routes without
   validation or auth; the other languages are in [Languages](#languages)),
   then a scan of HTML/PHP templates (missing `alt`, missing viewport meta,
   heavy inline styles) and **the baseline every language gets**: `semgrep`
   with a small local ruleset, `osv-scanner` on lockfiles and `gitleaks` on
   the git history. Tool output becomes findings directly, with no model in
   between to paraphrase or drop results. A tool that isn't installed is
   skipped with its reason, never reported as "0 findings".
3. **Per-file LLM review**: up to `AUDIT_MAX_FILES` source files in any
   adapter's language, plus HTML (security-sounding names such as `auth`,
   `login`, `config` first), each
   answered as a JSON array of findings. An unparseable reply counts as "not
   reviewed", never as "clean".
4. **Improvements**: one summarising call for broader suggestions.

Every tool and the model see only the project's own files as git lists them
(tracked, plus untracked files that aren't ignored), so a `venv/` or other
ignored folder is never scanned. The repo's tests run with its own
virtualenv (`venv/`, `.venv/` or `env/`) when it has one; if that
environment has no pytest, the suite is reported as skipped, not failing.

Each finding gets a **fingerprint**: a hash of the tool, the file, the rule
(the normalised title for LLM findings) and the text of the flagged line,
not its line number, which changes between audits. The loop uses it to
recognise "the same issue again". Per-file reviews are cached by file path,
content hash, model and prompt, so a re-audit only re-reviews files that
changed and unchanged files can't produce "new" findings.

A finding **keeps the loop going** only if JAX can act on it: it names a
file, it isn't a repo-hygiene or gitleaks finding (a leaked key needs
rotating and purging from history, a missing file restoring), a suite-level
test failure, a dependency advisory (pip-audit, osv-scanner, govulncheck:
pins and lockfiles are bumped, not hand-edited) or a gofmt verdict (the
deterministic fixer handles those), and JAX hasn't given up on it. Everything else is reported but never blocks. Fixable findings are
worked most severe first (security before quality at equal severity) down
to `FIXER_MIN_SEVERITY`, at most `FIXER_MAX_FIXES_PER_PASS` per pass.

### Deterministic fixes (`src/agents/deterministic.py`)

These run first in every fix pass, with no model involved, and are counted
separately in the run summary:

- **ruff**: `ruff check --fix` on files with ruff findings, applying only
  fixes ruff marks safe, with the project's own ruff config.
- **Vulnerable dependencies**: in `requirements.txt`, `package==old` (or the
  minimum in `>=old` / `~=old`) is raised to the lowest version that fixes
  every pip-audit advisory for it; a vulnerable sub-dependency that isn't
  listed gets a `package>=fixed` line. Nothing is installed; the next audit
  re-checks it.
- **Other languages' own fixers**, when installed: `eslint --fix`,
  `gofmt -w` and `rubocop -a` (RuboCop's safe corrections only), each on the
  files with findings it can fix, then re-run to see what's left.

### JAX, the Fixer (`src/agents/fixer.py`)

One finding at a time, most severe first:

- **Edits, not rewrites.** The model sees the file with line numbers (or a
  window around the finding if the file exceeds `FIXER_MAX_FILE_CHARS`) and
  answers with `SEARCH/REPLACE` blocks, so every line outside a block is
  kept byte for byte. A SEARCH is matched exactly, then ignoring surrounding
  whitespace, then ignoring whitespace runs inside lines; if it still matches
  several places, the one nearest the finding is edited. An edit that
  doesn't apply gets one retry with the reason fed back.
- **Deterministic gates** before anything touches disk: the reply wasn't cut
  off at the token cap, the file actually changed, **no new syntax errors**
  (Python: `ast`; PHP: `php -l`, or tree-sitter without PHP; every other
  language: its tree-sitter grammar may not find more errors than before,
  plus `node --check` for JavaScript and `ruby -c` for Ruby when installed),
  **no deleted function, class or method** (Python: `ast`; the rest:
  tree-sitter, counting each definition with its class/module), no working
  code commented out, a secret-exposure fix really removes the leaking
  output, no deleted code that fills a variable still in use, no deleted
  placeholder-credential check, no name defined nowhere in a Python file
  (ruff F821) and no call to a PHP function defined nowhere in the repo.
- **A verifier call**: a second model call sees the diff and must agree it
  resolves the issue and keeps existing behaviour. Only then is the file
  written. When `VERIFIER_MODEL` is the same model as `FIXER_MODEL` (the
  default), the report warns that the verifier isn't independent.
- **A build/import check**: the project is checked before and after the edit
  (Python: import the module; Ruby: load the file; TypeScript: `tsc
  --noEmit`; Go: `go build`; Rust: `cargo check`; Java: `mvn compile` /
  `gradle compileJava`; C#: `dotnet build`; C/C++: a CMake build out of
  tree). If it passed before and fails after, the file is rolled back and
  the fix rejected (`FIXER_IMPORT_CHECK=0` turns off the Python and Ruby
  ones).
- **The repo's own tests**: if they passed before the edit and fail after
  it, the edit is rolled back (`breaks_tests`). The suite's last result is
  remembered per state of the files, so it runs about once per edit
  (`FIXER_TEST_GATE=0` to skip).

After an applied edit, the file's other findings are re-located by their
flagged line text.

### Convergence

The loop remembers what it tried, per fingerprint:

- A rejected fix is **retried right away** with the rejection reason in the
  prompt and a different seed (`OLLAMA_SEED` + attempt number; audits keep
  the fixed seed so they stay repeatable), never as an identical request.
- After `FIXER_MAX_ATTEMPTS_PER_FINDING` attempts the finding is marked
  **needs manual fix**. Timeouts and rejections caused by the file itself
  (missing, too large to window) aren't retried.
- A fix pass that applies **nothing** ends the run (`no_progress`) instead of
  auditing an unchanged repo again. If only exhausted findings are left, the
  run ends with `needs_manual_fix`.

### JAX's closing review (`src/agents/reviewer.py`)

After the loop, JAX reads the repo the way a senior colleague would and
writes a verdict: what's good, the bugs still open, what changed, and what
would make it better, also when the audit found nothing. In a fix run it
then implements up to `JAX_MAX_IMPROVEMENTS` improvements that name one
existing file, through the same gates as any finding. Repo-level ones (add a
LICENSE, add CI) stay suggestions: those are the owner's call.

### You stay in control

ZweiGeeks edits files **straight into your working tree** and never creates a
branch, stages, commits, stashes or pushes. Every file it changed shows up
under **Changes** in VS Code's Source Control view with a side-by-side diff:
commit what you like, discard the rest.

- Files you've changed yourself are edited on top of your changes, like any
  editor would. `audit_results/<run>/fixes.patch` and the run summary list
  only ZweiGeeks' own edits. Set `ZWEIGEEKS_PROTECT_DIRTY=1` to skip such
  files instead.
- Set `ZWEIGEEKS_ISOLATE=1` to keep your files untouched during a run: it
  works in a private detached git worktree of HEAD and applies the result at
  the end with `git apply`, file by file, skipping files you've changed or
  that no longer match (saved to `skipped.patch`). The worktree is removed
  even on errors and Ctrl+C. In this mode the audit sees your last commit,
  not uncommitted edits.
- An interrupted run leaves whatever was fixed so far in your files.

### When the local model hangs

A local Ollama runner can wedge (`ollama ps` shows the model stuck on
"Stopping...") so that a request never returns and never raises:

- Every model call goes through `src/ollama_client.chat()`, which runs it on
  a daemon thread with a hard wall-clock timeout.
- On a timeout against a local host where `ollama ps` confirms a wedge, it
  kills the process on the Ollama port (the Ollama app or launchd restarts
  it), waits a few seconds and retries once.
- Circuit breakers in the review and the fix pass stop after
  `OLLAMA_MAX_CONSECUTIVE_TIMEOUTS` failures in a row instead of grinding
  through every remaining file.
- An aborted review sets `audit_incomplete`: the run ends with
  `ollama_wedged_incomplete` (or `ollama_error_incomplete` /
  `no_files_reviewed_incomplete`), **never** as clean, and the PDF warns that
  the absence of findings is not evidence of clean code.
- A fixed seed makes output repeatable for identical input, and per-call
  token caps stop repetition loops from tying up the server.

## Languages

Each language is a **language adapter** in `src/languages/` (`base.py`
defines the interface): how to detect it, its source extensions, its audit
steps (static analysis, dependency audit, tests), its deterministic fixes,
and the syntax, symbols and build/import gates an LLM edit to one of its
files must pass. The Auditor and the Fixer only talk to adapters; adding a
language means adding one. A language is detected by a marker file at the
top of the repo (`go.mod`, `Cargo.toml`, ...); without any marker, by the
file extensions found.

Every tool below except bandit, pip-audit, ruff and pytest (installed with
ZweiGeeks) is **optional**: when it isn't on `PATH` (or in the repo's
`node_modules/.bin`) its step is skipped with the reason, and the report
counts it as not covered.

| Language | Static analysis | Dependencies | Tests | Syntax gate | Symbols gate | Build/import gate | Deterministic fixes |
|---|---|---|---|---|---|---|---|
| Python | bandit, ruff, API route heuristic | pip-audit (`requirements.txt`), osv-scanner (poetry/uv/pdm/Pipfile locks) | pytest | `ast` | `ast` | import the module | ruff safe fixes, pin bumps |
| PHP | broken `require`/`include` | osv-scanner (`composer.lock`) | none | `php -l` or tree-sitter | tree-sitter | none (no build step) | none |
| JavaScript / TypeScript | ESLint (the repo's config), `tsc --noEmit` with a `tsconfig.json` | osv-scanner (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`) | the `package.json` `test` script | tree-sitter + `node --check` | tree-sitter | `tsc --noEmit` (TypeScript only) | `eslint --fix` |
| Go | `go vet`, `gofmt -l` | govulncheck, osv-scanner (`go.mod`) | `go test ./...` | tree-sitter | tree-sitter | `go build ./...` | `gofmt -w` |
| Rust | `cargo clippy` | osv-scanner (`Cargo.lock`) | `cargo test` | tree-sitter | tree-sitter | `cargo check` | none |
| Java | javac via `mvn compile` / `gradle compileJava` | osv-scanner (`pom.xml`, `gradle.lockfile`) | `mvn test` / `gradle test` | tree-sitter | tree-sitter | the same compile | none |
| Ruby | RuboCop | osv-scanner (`Gemfile.lock`) | `bundle exec rspec` / `rake test` | tree-sitter + `ruby -c` | tree-sitter | load the file | `rubocop -a` |
| C / C++ | cppcheck | osv-scanner (`conan.lock`) | `ctest` (CMake projects that declare tests) | tree-sitter | tree-sitter | CMake build, out of tree (CMake only) | none |
| C# | `dotnet build` diagnostics | osv-scanner (`packages.lock.json`) | `dotnet test` | tree-sitter | tree-sitter | `dotnet build` | none |
| **Every language** | semgrep (local ruleset) | | | | | | |
| **The repo** | gitleaks (git history), repo hygiene | | | | | | |

The tree-sitter grammars come with `tree-sitter-language-pack` (pinned below
1.0, which bundles them; 1.x downloads grammars at run time). Semgrep's
local ruleset is `src/rules/semgrep.yml`: 17 narrow rules (eval of
runtime strings, shell commands and SQL built by concatenation, TLS
verification off, unsafe C string functions) for every language but Python,
which bandit already covers. `SEMGREP_CONFIG=p/default` (or `auto`) uses the
registry instead, which needs the network.

### Installing the optional tools

Install what you need for the languages you audit (macOS with Homebrew
shown; the tools' own pages cover other systems):

```bash
pipx install semgrep              # or: brew install semgrep
brew install osv-scanner gitleaks
npm install --save-dev eslint typescript         # in the audited project (it needs an ESLint config)
go install golang.org/x/vuln/cmd/govulncheck@latest
rustup component add clippy
gem install rubocop
brew install cppcheck cmake
```

Go, Rust (cargo), Java (Maven/Gradle), Ruby and .NET themselves are needed
for their build gates and tests. Java and C# builds need their dependencies
available (Maven/NuGet download them on the first build).

### What the report says it checked

Every report (the PDF, `run.jsonl` and the printed summary, and the Overview
tab in the UI) grades each detected language:

- **FULL**: static analysis, a dependency audit, the repo's tests, and the
  syntax, symbols and build/import gates all ran or are in place. A language
  with no dependency manifest has nothing to audit and isn't held to it.
- **PARTIAL**: some of them, with what's missing and why (tool not
  installed, no ESLint config, no lockfile next to `pyproject.toml`, ...).
- **LLM-ONLY**: no static analysis, dependency audit or tests ran; what was
  found there came from the model's review alone.

Every skipped check is listed with its reason. The report also warns when
the repo's tests and builds ran unsandboxed on the host, and when the
verifier is the same model as the Fixer.

### Running the repo's code in a sandbox

Tests, builds, the import/load checks, and the linters that execute
repo-controlled code (ESLint's config, cargo's `build.rs`, RuboCop plugins)
run on the host by default. With `ZWEIGEEKS_SANDBOX=1` and Docker running,
each runs in a throwaway container: no network, the repo mounted read-only
and copied into a writable scratch directory, your uid, capped memory, CPUs
and processes, every Linux capability dropped. Nothing can be downloaded
inside, so the image must have the toolchain *and* the project's
dependencies: the defaults are the official images (`python:3.11-slim`,
`node:22-slim`, `golang:1.22`, `rust:1`, `maven:3-eclipse-temurin-21`,
`ruby:3.3`, `gcc:14`, `mcr.microsoft.com/dotnet/sdk:8.0`); point
`ZWEIGEEKS_SANDBOX_IMAGE_<LANGUAGE>` (e.g. `ZWEIGEEKS_SANDBOX_IMAGE_PYTHON`)
at an image with your dependencies installed. A command the image can't run
counts as "didn't run", not as a failure. Without Docker the report says the
code ran unsandboxed.

## Using it

### In the browser

`uv run run.py`, then open <http://127.0.0.1:8008>. Enter a repo path (or
choose a folder), pick **Audit and fix** or **Audit only**, set the fix
passes and start. The two agents act it out in a small pixel-art office:
KAI works at its desk and carries findings to the hand-off table, JAX works
through them at its bench, the rack blinks after each pass and the PDF comes
out of the printer. An activity log next to it shows every step as text.
When the run ends, a report shows the findings by severity, every fix
attempt and why it was or wasn't applied, the diff, the files changed and
skipped, and a PDF download. Reloading the page picks the current run back
up.

**Fix passes** is how many turns the Fixer gets; each is followed by an
audit, so 1 means audit, fix, re-audit.

Auto-reload is off, because restarting the server kills a run in progress;
set `ZWEIGEEKS_RELOAD=1` when working on ZweiGeeks itself. The UI is plain
HTML, CSS and JavaScript in `static/`, with no build step and nothing loaded
from the network; the office (`static/office.js`) is drawn with canvas
calls, with no sprite files.

### From the command line

```bash
uv run python -m src.cli /path/to/repo --passes 3     # audit + fix
uv run python -m src.cli /path/to/repo --audit-only   # read-only
```

Both print the run summary at the end.

### From Python

```python
from src.graph import run_audit_only, run_pipeline

run_audit_only("/path/to/repo")                      # findings + PDF, no edits
state = run_pipeline("/path/to/repo", max_iterations=3)
print(state["stop_reason"], state["applied_files"], state["skipped_files"])
```

### As a local HTTP service

`uv run run.py` also serves a JSON API on `127.0.0.1:8008`:

```bash
curl -s -X POST http://127.0.0.1:8008/api/jobs \
  -H 'Content-Type: application/json' \
  -d '{"repo_path": "/path/to/repo", "max_iterations": 3, "mode": "fix"}'
# -> {"job_id": "..."}    mode: "fix" (default) or "audit" (read-only)

curl -s http://127.0.0.1:8008/api/jobs/<job_id>             # status + result
curl -s -O http://127.0.0.1:8008/api/jobs/<job_id>/report   # the PDF
```

Progress events stream as JSON over `ws://127.0.0.1:8008/ws/<job_id>`; a
client that connects late gets every earlier event replayed first.

### What a run leaves behind

- **The PDF report**, in `REPORTS_DIR` (relative to where ZweiGeeks runs, so
  it stays out of the audited repo): the run's warnings, what could be
  checked per language and which checks didn't run, then the findings
  grouped by severity with a suggested resolution per finding.
- **The run log**, `audit_results/<run_id>/run.jsonl`: each audit's findings
  by source and, for every fix attempt, the finding's fingerprint, tool,
  file and pass, the full prompt, the model's raw reply, the rejection reason,
  the seed and the time taken.
- **The summary table**, printed at the end (and sent to the UI): findings
  by source, fixes applied (LLM and deterministic), rejections by reason,
  model calls and seconds by role, files changed and files skipped, the
  coverage per language, the checks that didn't run and the warnings. When
  fixes don't land, read the rejections first.

## Configuration

Settings come from environment variables or a `.env` file in the directory
ZweiGeeks runs from.

| Variable | Default | Purpose |
|---|---|---|
| **Models** | | |
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama server |
| `AUDITOR_MODEL` | `qwen2.5-coder:7b` | File review and improvements |
| `FIXER_MODEL` | `qwen2.5-coder:7b` | Edit generation |
| `VERIFIER_MODEL` | same as `AUDITOR_MODEL` | Approves or rejects each proposed fix; the report warns when it's the same model as `FIXER_MODEL` |
| `OLLAMA_NUM_CTX` | `8192` | Context window requested from Ollama |
| `OLLAMA_SEED` | `42` | Fixed sampling seed |
| `OLLAMA_TEMPERATURE` | unset | Optional override (avoid `0`, which loops) |
| `OLLAMA_NUM_PREDICT` | `1024` | Max tokens per call |
| `FIXER_NUM_PREDICT` | `2048` | Max tokens per Fixer call |
| **The loop** | | |
| `MAX_ITERATIONS` | `5` | Default fix passes per run |
| `FIXER_MIN_SEVERITY` | `low` | Lowest severity sent to the Fixer (`critical`, `high`, `medium`, `low`, `info`) |
| `FIXER_MAX_FIXES_PER_PASS` | `15` | Findings the Fixer attempts per pass, most severe first |
| `FIXER_MAX_ATTEMPTS_PER_FINDING` | `3` | Attempts before a finding is marked needs manual fix |
| `FIXER_IMPORT_CHECK` | `1` | Import the edited Python module (load the edited Ruby file) before and after a fix; `0` to skip |
| `FIXER_IMPORT_TIMEOUT_SECONDS` | `120` | Time limit for that import |
| `FIXER_TEST_GATE` | `1` | Run the repo's tests after each LLM edit and roll it back if they passed before and fail after; `0` to skip |
| `TEST_TIMEOUT_SECONDS` | `600` | Time limit for one run of the repo's test suite |
| `BUILD_TIMEOUT_SECONDS` | `600` | Time limit for one build/compile check |
| `JAX_APPLY_IMPROVEMENTS` | `1` | Implement the closing review's file-level improvements in a fix run; `0` keeps them as suggestions |
| `JAX_MAX_IMPROVEMENTS` | `5` | Most improvements implemented per run |
| **The audit** | | |
| `AUDIT_MAX_FILES` | `30` | Files the model reviews per audit |
| `AUDIT_MAX_FILE_CHARS` | `12000` | Characters of each file shown to the reviewer |
| `FIXER_MAX_FILE_CHARS` | `12000` | Above this, the Fixer sees a window around the finding |
| `REVIEW_CACHE` | `1` | Cache per-file reviews by content; `0` to always ask the model |
| `REVIEW_CACHE_DIR` | `<REPORTS_DIR>/.review_cache` | Where cached reviews live |
| **Optional tools** | | |
| `SEMGREP_CONFIG` | local ruleset | Semgrep rules; `p/default` or `auto` use the registry (network) |
| `OSV_SCANNER_OFFLINE` | `0` | `1` = osv-scanner's offline database (`--offline-vulnerabilities`; download it first) |
| `ZWEIGEEKS_SANDBOX` | `0` | `1` = run the repo's tests and builds in Docker (no network, read-only repo) |
| `ZWEIGEEKS_SANDBOX_IMAGE_<LANGUAGE>` | official images | The image for that language (`PYTHON`, `NODE`, `GO`, `RUST`, `JAVA`, `RUBY`, `CPP`, `CSHARP`) |
| `ZWEIGEEKS_SANDBOX_MEMORY` / `_CPUS` | `4g` / `2` | The container's limits |
| `ZWEIGEEKS_CACHE_DIR` | `~/.cache/zweigeeks` | Cargo and CMake build output, kept between runs, private to your user |
| **Your files** | | |
| `ZWEIGEEKS_ISOLATE` | `0` | `1` = work in a private git worktree and apply the result at the end |
| `ZWEIGEEKS_PROTECT_DIRTY` | `0` | `1` = never edit files you have uncommitted changes in |
| `REPORTS_DIR` | `audit_results` | PDF reports and per-run folders (`run.jsonl`, patches) |
| **Reliability** | | |
| `OLLAMA_TIMEOUT_SECONDS` | `120` | Hard cap per model call |
| `FIXER_TIMEOUT_SECONDS` | `300` | Hard cap per Fixer call |
| `OLLAMA_MAX_CONSECUTIVE_TIMEOUTS` | `3` | Circuit-breaker threshold |
| `OLLAMA_AUTO_RESTART_ON_TIMEOUT` | `1` | `0` = never kill the Ollama process |
| **Server** | | |
| `ZWEIGEEKS_RELOAD` | `0` | `1` = auto-reload on source changes (kills a run in progress) |

Roles are configured separately, so a stronger model can go where it
matters most without changing the default:

```bash
ollama pull qwen2.5-coder:14b          # roughly 10 GB free; check `ollama ps`
FIXER_MODEL=qwen2.5-coder:14b uv run python -m src.cli /path/to/repo --passes 3
# a different verifier makes the approval independent of the author
# (with the same model for both, the report warns that it isn't):
ollama pull qwen3:8b
FIXER_MODEL=qwen2.5-coder:14b VERIFIER_MODEL=qwen3:8b uv run python -m src.cli /path/to/repo
```

## Benchmark

`bench/` measures how well ZweiGeeks finds and fixes planted bugs. It needs
Ollama running:

```bash
uv run python -m bench.run                                  # every case, 3 repeats
uv run python -m bench.run --cases a1,b2 --repeats 1 --passes 3
uv run python -m bench.run --fixer-model qwen2.5-coder:14b  # also --auditor-model, --verifier-model
```

Each case and repeat runs in its own process on fresh git copies of the
case: first a read-only audit (detection), then the full audit -> fix loop
(fixing). Repeat *i* uses `OLLAMA_SEED` + *i* and its own review cache.
Results go to `bench/results/<timestamp>.json` (every run's raw data) and
`<timestamp>.md` (tables per tier, mean and min-max across repeats);
existing results are never overwritten.

### Cases

`bench/cases/<id>/`: tier A has issues static tools can see, tier B logic
bugs no tool flags, tier C clean controls with no bugs. Most cases are
Python; `a3_js_orders` (JavaScript), `a4_go_inventory` (Go) and
`c3_js_ledger` (a JavaScript clean control) have pytest tests that drive
`node` or `go`, and name it in `truth.json`'s `requires`: a case whose
program isn't installed is left out of a run, with a message. No run of the
benchmark includes them yet.

```
repo/              the project with the planted bugs (copied and git-initialised per run)
truth.json         {"tier", "requires"?, "bugs": [{"id", "file", "line_text", "category", "tier", "fix_check"}]}
behaviour_tests/   pass on the unmodified repo; the referee for "did a fix break something"
bug_tests/         optional; fail on the unmodified repo, one per logic bug
```

`fix_check` is `{"type": "absent_regex", "file", "pattern"}` (the pattern
must be gone) or `{"type": "test_passes", "path": "bug_tests/test_x.py::test_name"}`.
Two bugs in one file can't share a `line_text`. `tests/test_bench.py` checks
every case: behaviour tests pass, bug tests fail and every pattern is
present on the unmodified repo.

### Metrics

Always split by source, static tools vs the LLM review, and never added
together:

| Metric | Meaning |
|---|---|
| Recall | planted bugs a source's findings matched / planted bugs |
| False alarms per file | findings on the clean controls / their files, whatever their severity, except bandit's low and info ones. Ruff and the other checks label everything "low", and an LLM finding's severity is the model's own, so a severity cut-off would hide the very noise this measures. |
| Bandit low-severity findings per file | bandit's low and info findings on the clean controls / their files, reported separately: they're mostly its defaults (`assert` in tests, any `subprocess` use), not ZweiGeeks' judgement |
| Fix rate | bugs whose fix check passes after the run / planted bugs, credited to the source of the finding the applied edit was for ("other": fixed by one of JAX's own improvements or as a side effect of another edit) |
| Regression rate | behaviour tests that passed before the run and fail after it / behaviour tests |
| Cost per fixed bug | fix attempts per fixed bug (by source); model calls and seconds of the fix run per fixed bug |

**One finding, one bug.** A finding matches a bug in the same file when its
flagged line has the bug's exact text or is within 3 lines of it, but it is
credited to at most one bug. Each source's findings are matched to the bugs
one to one, on their own: exact-text matches first (such a finding only
ever counts for that bug), then the rest by line distance, ties going to the
bug listed first in `truth.json`. Two findings a line or two off, one for
each of two neighbouring bugs, credit both; several findings on one line
count once. The same matching decides which bug an applied edit counts for.
Findings first raised by a later audit of the fix run have their line
mapped back to the unmodified file by its text; one whose text isn't on
exactly one original line is credited to every bug in range.

**Comparing results.** Each run records the version of these rules it was
scored under (`"scoring"` in the JSON). Runs scored under older rules are
listed but left out of the tables when re-aggregated, and shouldn't be
compared with newer results.

## Results so far

Small samples on one machine (an M-series Mac with 16 GB,
`qwen2.5-coder:7b` for every role, 5 fix passes): illustrations of the
loop, not a statistically meaningful evaluation. Both were measured before
the move to uv and the dependency upgrades; the models and the audit tools
are unchanged.

### Benchmark: tier A, one case, one repeat

[`bench/results/20261009-163716.md`](bench/results/20261009-163716.md):
`a1_inventory_service`, 11 planted bugs, seed 42.

| Metric | Static tools | LLM review | Other |
|---|---|---|---|
| Recall | 1.00 | 0.18 | |
| Fix rate | 0.73 | 0.09 | 0.27 |
| Fix attempts per fixed bug | 4.2 | 4.0 | 1.0 |

Regression rate 0.17 (1 of 6 behaviour tests broken); 2.5 model calls and
31.5 model seconds per fixed bug.

The static tools found all 11 bugs; the 7B model's review found 2. Most
fixes came from static-tool findings, and one fix broke a behaviour test,
which is why changes are left uncommitted for review. This run predates
the current scoring rules: its detection numbers come out the same when
re-scored, but its fix attribution can't be re-scored from what it saved.
Tiers B and C and more repeats are the next step.

### The loop redesign: `tests/fixtures/vuln_py`

The planted-issue fixture (2 Python files, 2 pinned dependencies), before
and after the loop moved from sandbox branches to in-place edits with
deterministic fixes and fingerprint memory:

| | Before (sandbox-branch loop) | After (this loop) |
|---|---|---|
| Stop reason | `max_iterations_reached` | `no_progress` |
| Audits / fix passes | 6 / 5 | 2 / 2 |
| Fix attempts | 115 | 31 |
| Fixes applied | 4 (LLM) | 5 (LLM) + 10 (deterministic) |
| pip-audit findings, first -> last audit | 21 -> 21 | 21 -> 0 |
| ruff findings, first -> last audit | 4 -> 4 | 4 -> 1 |
| Rejections | `no_file` 105, `undefined_name` 5, `not_verified` 1 | `undefined_name` 5, `no_change` 5, `edit_mismatch` 3, `not_verified` 2, `python_syntax_error` 1 |
| Needs manual fix | n/a | 2 |
| Model calls (auditor / fixer / verifier) | 18 / 10 / 5 = 33 | 5 / 25 / 7 = 37 |
| Model time / wall time | 237 s / 264 s | 281 s / 295 s |

The 105 `no_file` attempts (file-less pip-audit advisories retried every
pass) are gone, two pin bumps fix all 21 advisories with no model call, and
the loop stops when a pass can't fix anything. The model is no better at
fixing code, though: only 5 of its 25 fixer calls produced an accepted edit,
and most rejections were `undefined_name` (a fix using `os` without
importing it), `no_change` or `edit_mismatch`. The next lever is the model.

## Development

```bash
uv sync                                  # .venv with every dependency, dev tools included
uv run pytest -q                         # the suite; no Ollama needed
uv run ruff check src tests bench        # lint, as CI runs it
```

The suite mocks every model call and every optional external tool
(`src/tools/external.py`): for each test every tool is "not installed"
unless the test fakes it, and running one unmocked, or the audited repo's
own code, fails loudly. The adapters' parsers are tested on fixtures of the
tools' output (`tests/fixtures/tool_output/README.md` says which are real
captures). `tests/test_python_php_regression.py` pins the Python and PHP
findings and gate decisions to values recorded before the language
adapters existed. It covers the repo-hygiene checks against throwaway git repos,
LLM-output parsing, the timeout and restart logic, both circuit breakers,
every stop reason in the graph, the Fixer's edit application and gates, the
closing review, PDF generation, the job API the UI uses, and the benchmark's
scoring with one mocked end-to-end run. CI (`.github/workflows/ci.yml`)
runs `uv sync --locked`, ruff and the suite with coverage on every push and
pull request.

Dependencies live in `pyproject.toml`, with exact versions in `uv.lock`:

```bash
uv add <package>                         # a new dependency
uv lock --upgrade-package <package>      # move one dependency forward
uv run pip-audit                         # check the installed versions for known vulnerabilities
```

bandit, pip-audit and ruff are pinned exactly, because their output is
KAI's findings: a new version changes what an audit reports and the
benchmark numbers. Upgrade them deliberately and re-run the benchmark.

## Known limitations

- **Language support is as deep as the installed tools.** Python can be
  FULL with only what comes with ZweiGeeks, when it has a `requirements.txt`
  (pip-audit reads nothing else; poetry/uv/pdm locks need osv-scanner) and
  its tests run in its own environment. Every other language depends on
  what's on your machine; the report grades each one FULL, PARTIAL or
  LLM-ONLY and lists what didn't run. PHP has no build gate, no static
  analysis beyond semgrep and no test runner, so it is never FULL.
  Kotlin, Swift, Scala, Dart and other languages have no adapter: their files
  aren't reviewed at all.
- **The other languages' tools are tested against recorded output, not
  run.** Their parsers are tested on fixtures; semgrep's and ESLint's are
  real captures, the rest (osv-scanner, gitleaks, go vet, govulncheck,
  clippy, javac, RuboCop, cppcheck, dotnet) follow the tools' documented
  formats, because those tools weren't installed where this was built. A
  tool version whose output differs will show up as a skipped step or a
  parse failure, not silently as "clean", but it hasn't been tried.
- **Detection looks at the top of the repo.** Marker files (`go.mod`,
  `package.json`, ...) are only looked for at the top level; a monorepo
  whose sub-projects keep theirs in subfolders is only found by file
  extensions when there's no marker at the top at all. osv-scanner does read
  lockfiles at any depth.
- **The tree-sitter gates are structural.** They catch a broken parse and a
  deleted function, class or method, not a wrong type or a renamed call
  (that's what the build gate is for), and a grammar can miss some errors:
  the TSX grammar doesn't check that a closing tag matches its opening tag.
- **Build and test gates cost time.** A project-wide build or test run
  after each edit is slow on big projects; `FIXER_TEST_GATE=0` and
  `FIXER_IMPORT_CHECK=0` turn some of them off. Maven, Gradle and dotnet
  builds write their usual `target/`, `build/`, `bin/` and `obj/` folders
  into the repo (Cargo and CMake build output goes to a per-user cache
  directory, `~/.cache/zweigeeks` or `ZWEIGEEKS_CACHE_DIR`, created private
  to you; Go's to a temporary one).
- **Without the sandbox, the repo's code runs as you.** Tests, builds,
  import checks and linters that load repo code run on the host unless
  `ZWEIGEEKS_SANDBOX=1` with Docker; the report says so. The sandbox needs an
  image with the project's dependencies (it has no network), and it hasn't
  been run against a real Docker daemon here: its command line is tested,
  not a real container run.
- **The verifier isn't independent by default.** `VERIFIER_MODEL` defaults
  to the same 7B model as `FIXER_MODEL`, and the report says so; set a
  different one.
- **No way to cancel a run from the UI.** Stopping the server mid-run kills
  the job before it can clean up; a leftover private worktree is pruned the
  next time a run starts in that repo (or with `git worktree prune`).
- **Editing in place means the run edits files while you may be editing.**
  Commit or stash your own work first for the cleanest review, or use
  `ZWEIGEEKS_ISOLATE=1`.
- **The UI has no automated tests.** The API it calls is covered by
  `tests/test_server.py`; the page itself was checked by hand in a browser.
- **Heuristic checks are heuristics.** The API checks grep route decorators
  and the UI checks are a few regexes, not a fuzz test or a Lighthouse run.
- **A 7B local model is a weak reviewer.** Findings can be wrong or vary
  between models, line numbers are approximate, and the verifier can be
  fooled. That's why the deterministic gates exist and why a human reviews
  the changes before committing them.
- **The benchmark is still small.** One run so far (tier A only, one repeat,
  Python): no measured false-alarm rate yet, nothing about variance between
  seeds, and nothing for the JavaScript and Go cases. The Go case's tests
  have not been run (no Go toolchain where it was written).
- **It's a local tool.** Jobs live in memory and there is no authentication;
  the server binds to `127.0.0.1` and shouldn't be exposed.
- **Auto-restart uses `lsof` and `kill -9`** (macOS/Linux) and only acts on a
  local `OLLAMA_HOST`. Turn it off with `OLLAMA_AUTO_RESTART_ON_TIMEOUT=0`.

## Project layout

```
src/
  graph.py                 LangGraph audit -> fix loop, private worktree, landing the fixes
  agents/auditor.py        KAI: repo hygiene + language adapters + baseline tools + per-file LLM review (cached)
  agents/deterministic.py  hands findings to the adapters' fixers; ruff safe fixes and pin bumps, no model
  agents/fixer.py          JAX: edit-block fixes, the adapters' gates, LLM verifier, build and test gates
  languages/               one adapter per language (base.py: the interface), universal.py (semgrep,
                           osv-scanner, gitleaks), treesitter.py (generic gates), coverage.py
  rules/semgrep.yml        the local semgrep ruleset
  agents/reviewer.py       JAX's closing review and the improvements it implements
  tools/                   repo hygiene, stack detection, bandit/pip-audit, ruff/pytest, API/UI heuristics,
                           external.py (optional tools), sandbox.py (Docker), test_gate.py
  fingerprint.py           stable finding identities
  git_utils.py             worktree, per-file git apply into the working tree
  ollama_client.py         timeout-safe model calls, wedge detection, restart
  runlog.py                run.jsonl log and the summary table
  report.py                PDF report
  server.py                FastAPI + websocket job API, serves the web UI
  folder_picker.py         the UI's "Choose folder..." dialog
  cli.py                   python -m src.cli
  schemas.py               Finding, AuditReport, FixAttempt, Review
  config.py                environment-driven settings
static/                    the web UI: index.html, app.js, office.js (canvas scene), style.css
bench/                     benchmark: cases, harness (python -m bench.run), results
tests/                     pytest suite (no model needed)
run.py                     starts the web UI and API
pyproject.toml, uv.lock    dependencies (managed with uv); .python-version pins Python 3.11
```
