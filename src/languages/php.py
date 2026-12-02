"""PHP: broken require/include targets (with the repo-hygiene checks);
`php -l` (or tree-sitter's PHP grammar without PHP installed) as the syntax
gate, the generic tree-sitter gate against deleted functions/classes/methods,
and a gate against calls to functions that exist nowhere in the repo or in
PHP itself.

Moved unchanged from agents/auditor.py and agents/fixer.py (see
tests/test_python_php_regression.py).
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from ..schemas import Category, Finding, Severity
from ..tools import repo_hygiene
from .base import STRING_LITERAL, LanguageAdapter, new_finding


def php_lint_error(content: str) -> Optional[str]:
    """`php -l` on content; None if it passes."""
    result = subprocess.run(
        ["php", "-l"], input=content, capture_output=True, text=True, timeout=30,
    )
    if result.returncode == 0:
        return None
    return (result.stdout + result.stderr).strip() or "php -l failed"


def tree_sitter_php_errors(content: str) -> Optional[int]:
    """Count of syntax error nodes per tree-sitter's PHP grammar, or None if
    tree-sitter isn't installed.
    """
    try:
        import tree_sitter_php
        from tree_sitter import Language, Parser
    except ImportError:
        return None
    parser = Parser(Language(tree_sitter_php.language_php()))
    count, stack = 0, [parser.parse(content.encode("utf-8")).root_node]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            count += 1
        stack.extend(node.children)
    return count


def php_syntax_regression(file_name: str, original: str, new_content: str) -> Optional[str]:
    """Deterministic syntax gate for PHP rewrites: rejects a rewrite that
    breaks syntax the original didn't. Uses `php -l` when PHP is installed,
    otherwise tree-sitter's PHP grammar. None means OK (or can't check).
    """
    if not file_name.endswith(".php"):
        return None
    if shutil.which("php"):
        try:
            new_error = php_lint_error(new_content)
            if new_error and not php_lint_error(original):
                return f"`php -l` fails: {new_error}"
        except (OSError, subprocess.SubprocessError):
            pass
        return None
    new_errors = tree_sitter_php_errors(new_content)
    if new_errors is None:
        return None
    original_errors = tree_sitter_php_errors(original) or 0
    if new_errors > original_errors:
        return f"PHP parser finds {new_errors} syntax error(s), the original had {original_errors}"
    return None


# Common PHP built-ins, used to recognise legitimate new calls when no `php`
# binary is installed to ask for the exact list.
_COMMON_PHP_BUILTINS = frozenset("""
htmlspecialchars htmlentities html_entity_decode strip_tags nl2br filter_var filter_input
hash_equals hash hash_hmac password_hash password_verify password_needs_rehash random_bytes
random_int bin2hex hex2bin intval floatval boolval strval settype gettype is_int is_numeric
is_string is_array is_bool is_null is_object is_callable ctype_digit ctype_alnum ctype_alpha
trim ltrim rtrim strlen substr str_replace str_ireplace strpos stripos strrpos str_contains
str_starts_with str_ends_with strtolower strtoupper ucfirst ucwords lcfirst sprintf printf
vsprintf number_format explode implode str_split str_pad str_repeat wordwrap mb_strlen
mb_substr mb_strtolower mb_strtoupper preg_match preg_match_all preg_replace preg_quote
preg_split preg_replace_callback in_array array_key_exists array_keys array_values array_map
array_filter array_merge array_slice array_search array_unique array_diff array_intersect
array_push array_pop array_shift array_column array_combine array_fill array_flip
array_reverse count sort ksort usort json_encode json_decode serialize unserialize
urlencode urldecode rawurlencode rawurldecode http_build_query parse_url parse_str basename
dirname pathinfo realpath file_exists is_file is_dir is_readable is_writable
file_get_contents file_put_contents fopen fclose fwrite fread unlink mkdir
error_log trigger_error header headers_sent http_response_code setcookie session_start
session_regenerate_id session_destroy session_id session_status date time strtotime mktime
microtime uniqid md5 sha1 crc32 base64_encode base64_decode openssl_random_pseudo_bytes
addslashes stripslashes escapeshellarg escapeshellcmd mysqli_real_escape_string getenv
putenv ini_get ini_set function_exists method_exists class_exists defined constant
max min abs round floor ceil
""".split())
_PHP_CALL_KEYWORDS = frozenset("""
if elseif while for foreach switch match array list isset empty unset echo print return
function fn include include_once require require_once die exit new catch declare use and
or not clone yield static self parent eval
""".split())
_FUNCTION_CALL = re.compile(r"(?<![\w$>:\\])([A-Za-z_]\w*)\s*\(")
_php_internal_functions: Optional[frozenset[str]] = None


def php_builtins() -> frozenset[str]:
    """Exact built-in function list from `php` when installed, else the
    common-functions fallback. Cached per process.
    """
    global _php_internal_functions
    if _php_internal_functions is None:
        names = _COMMON_PHP_BUILTINS
        if shutil.which("php"):
            try:
                out = subprocess.run(
                    ["php", "-r", 'echo implode("\\n", get_defined_functions()["internal"]);'],
                    capture_output=True, text=True, timeout=30,
                ).stdout
                if out.strip():
                    names = frozenset(out.lower().split())
            except (OSError, subprocess.SubprocessError):
                pass
        _php_internal_functions = names
    return _php_internal_functions


def called_functions(code: str) -> set[str]:
    names = set()
    for line in code.split("\n"):
        code_only = STRING_LITERAL.sub("''", line)
        for m in _FUNCTION_CALL.finditer(code_only):
            if re.search(r"\bnew\s+$", code_only[: m.start()]):
                continue  # `new Foo(` is a class, not a function
            names.add(m.group(1).lower())
    return names - _PHP_CALL_KEYWORDS


def undefined_functions(
    repo_path: str, file_name: str, original: str, new_content: str, builtins: Optional[frozenset[str]] = None,
) -> list[str]:
    """New function calls an edit introduces that exist nowhere: not a PHP
    built-in, not defined in the repo, and not already called anywhere in
    it. Small models invent helpers (`validate_api_key(...)`) that make
    every request fatal-error with "Call to undefined function".
    """
    if not file_name.endswith(".php"):
        return []
    candidates = called_functions(new_content) - called_functions(original) - (
        php_builtins() if builtins is None else builtins
    )
    if not candidates:
        return []
    known: set[str] = set()
    for php_file in Path(repo_path).rglob("*.php"):
        if ".git" in php_file.parts:
            continue
        try:
            text = php_file.read_text(errors="ignore")
        except OSError:
            continue
        if php_file == Path(repo_path) / file_name:
            text = original  # judge against the file as it was, not the edit
        known |= {n.lower() for n in re.findall(r"\bfunction\s+&?\s*(\w+)\s*\(", text)}
        known |= called_functions(text)
    return sorted(candidates - known)


class PhpAdapter(LanguageAdapter):
    name = "php"
    display_name = "PHP"
    markers = ("composer.json", "composer.lock")
    source_extensions = frozenset({".php"})
    syntax_reason = "php_syntax_error"

    def hygiene_checks(self, repo_path: str) -> list[Finding]:
        return [
            new_finding(
                Category.QUALITY, Severity.CRITICAL, h["detail"],
                file=h["file"], line=h.get("line"), source_tool="repo-hygiene",
                title="Broken require/include target",
                resolution=(
                    "Commit the missing file/directory, or fix the require/include path "
                    "if it was renamed or moved. Until then every request that reaches "
                    "this line fatal-errors."
                ),
            )
            for h in repo_hygiene.find_broken_php_includes(repo_path)
        ]

    def syntax_gate(self, path: str, old: str, new: str) -> Optional[str]:
        return php_syntax_regression(path, old, new)

    def calls_gate(self, repo_path: str, path: str, old: str, new: str) -> list[str]:
        return undefined_functions(repo_path, path, old, new)

    def gate_support(self, repo_path: str) -> dict[str, Optional[str]]:
        ts = "tree-sitter" if self._has_grammar() else None
        return {"syntax": "php -l" if shutil.which("php") else ts, "symbols": ts, "build": None}
