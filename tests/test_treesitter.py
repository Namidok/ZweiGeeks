"""The generic tree-sitter gates (src/languages/treesitter.py) for every
language with a grammar, and the Fixer using them."""

from __future__ import annotations

from unittest import mock

import pytest
from conftest import ollama_reply, write

from src.agents import fixer
from src.languages import treesitter
from src.schemas import Category, Finding, Severity

# language: (file, valid source, the same with a syntax error)
SYNTAX = {
    "js": ("a.js", "function f(x) { return x + 1; }\n", "function f(x) { return x + ; }\n"),
    "ts": ("a.ts", "function f(x: number): number { return x; }\n", "function f(x: number: number { return x; }\n"),
    # (the tsx grammar doesn't check that a closing tag matches its opening tag)
    "tsx": ("a.tsx", "export const A = () => <div>hi</div>;\n", "export const A = () => <div>hi</div;\n"),
    "go": ("a.go", "package m\nfunc f() int { return 1 }\n", "package m\nfunc f() int { return 1\n"),
    "rust": ("a.rs", "fn f() -> i32 { 1 }\n", "fn f() -> i32 { 1 \n"),
    "java": ("A.java", "class A { int f() { return 1; } }\n", "class A { int f() { return 1 } }\n"),
    "ruby": ("a.rb", "def f(x)\n  x + 1\nend\n", "def f(x)\n  x +\n"),
    "c": ("a.c", "int f(int x) { return x; }\n", "int f(int x) { return x; \n"),
    "cpp": ("a.cpp", "class K { public: int f() { return 1; } };\n", "class K { public: int f() { return 1; } \n"),
    "csharp": ("A.cs", "class A { int F() { return 1; } }\n", "class A { int F() { return 1 } }\n"),
}


@pytest.mark.parametrize("lang", sorted(SYNTAX))
def test_syntax_gate_rejects_new_errors(lang):
    path, good, bad = SYNTAX[lang]
    assert treesitter.syntax_regression(path, good, good) is None
    assert "syntax error" in treesitter.syntax_regression(path, good, bad)


@pytest.mark.parametrize("lang", sorted(SYNTAX))
def test_a_file_that_was_already_broken_is_not_held_to_zero_errors(lang):
    path, _, bad = SYNTAX[lang]
    assert treesitter.syntax_regression(path, bad, bad) is None


# language: (file, source, the same with one definition removed, the removed name)
SYMBOLS = {
    "js-method": ("a.js", "class Cart { total() { return 1; } add() {} }\n", "class Cart { add() {} }\n", "Cart.total"),
    "js-arrow": ("a.js", "const f = () => 1;\nconst g = 2;\n", "const g = 2;\n", "f"),
    "ts-interface": ("a.ts", "interface I { x: number }\nfunction f() {}\n", "function f() {}\n", "I"),
    "go-method": ("a.go", "package m\ntype T struct{}\nfunc (t *T) Save() {}\nfunc Load() {}\n",
                  "package m\ntype T struct{}\nfunc Load() {}\n", "T.Save"),
    "rust-impl": ("a.rs", "struct S;\nimpl S { fn a(&self) {} fn b(&self) {} }\n",
                  "struct S;\nimpl S { fn b(&self) {} }\n", "S.a"),
    "java-overload": ("A.java", "class A { void f() {} void f(int x) {} }\n", "class A { void f() {} }\n", "A.f"),
    "ruby-method": ("a.rb", "class A\n  def x; end\n  def y; end\nend\n", "class A\n  def y; end\nend\n", "A.x"),
    "c-function": ("a.c", "static int *alloc(int n) { return 0; }\nint main(void) { return 0; }\n",
                   "int main(void) { return 0; }\n", "alloc"),
    "cpp-member": ("a.cpp", "namespace N { class K { public: void m() {} void n() {} }; }\n",
                   "namespace N { class K { public: void n() {} }; }\n", "N.K.m"),
    "csharp-method": ("A.cs", "namespace N { class A { void M() {} void Q() {} } }\n",
                      "namespace N { class A { void Q() {} } }\n", "N.A.M"),
    "php-function": ("a.php", "<?php\nfunction a() {}\nfunction b() {}\n", "<?php\nfunction b() {}\n", "a"),
}


@pytest.mark.parametrize("case", sorted(SYMBOLS))
def test_symbols_gate_names_what_was_deleted(case):
    path, before, after, removed = SYMBOLS[case]
    assert treesitter.removed_symbols(path, before, before) == []
    assert treesitter.removed_symbols(path, before, after) == [removed]


def test_changing_a_body_or_adding_a_function_is_not_a_removal():
    before = "function f(x) { return x; }\n"
    after = "function f(x) { return x + 1; }\nfunction g() {}\n"
    assert treesitter.removed_symbols("a.js", before, after) == []


def test_files_without_a_grammar_are_not_gated():
    assert treesitter.syntax_regression("notes.md", "a", "(((") is None
    assert treesitter.removed_symbols("data.json", "{}", "") == []


# --- the Fixer applies them ---------------------------------------------------------------------

APPROVE = '{"resolved": true, "preserves_behavior": true, "reason": "ok"}'


def _fix(tmp_path, monkeypatch, rel, content, line, search, replace):
    write(tmp_path, rel, content)
    edit = f"<<<<<<< SEARCH\n{search}\n=======\n{replace}\n>>>>>>> REPLACE"

    def _chat(model, messages, options=None, timeout=None):
        if messages[0]["content"] == fixer.VERIFY_SYSTEM_PROMPT:
            return ollama_reply(APPROVE)
        return ollama_reply(edit)

    monkeypatch.setattr(fixer, "chat", mock.Mock(side_effect=_chat))
    finding = Finding(id="SEC-001", category=Category.SECURITY, severity=Severity.HIGH, file=rel, line=line,
                      title="eval of user input", detail="d", source_tool="llm-review")
    return fixer.apply_fix(str(tmp_path), finding)


JS = "function calc(expr) {\n  return eval(expr);\n}\n\nfunction keep() {\n  return 1;\n}\n"


def test_fixer_rejects_a_js_edit_that_breaks_syntax(tmp_path, monkeypatch):
    attempt = _fix(tmp_path, monkeypatch, "calc.js", JS, 2, "  return eval(expr);", "  return Number(expr;")
    assert (attempt.patch_applied, attempt.reason) == (False, "syntax_error")
    assert "JavaScript/TypeScript syntax" in attempt.notes
    assert (tmp_path / "calc.js").read_text() == JS


def test_fixer_rejects_a_js_edit_that_deletes_a_function(tmp_path, monkeypatch):
    attempt = _fix(tmp_path, monkeypatch, "calc.js", JS, 2,
                   "  return eval(expr);\n}\n\nfunction keep() {\n  return 1;\n}",
                   "  return Number(expr);\n}")
    assert (attempt.patch_applied, attempt.reason) == (False, "removed_definition")
    assert "(keep)" in attempt.notes


def test_fixer_applies_a_clean_js_edit(tmp_path, monkeypatch):
    attempt = _fix(tmp_path, monkeypatch, "calc.js", JS, 2, "  return eval(expr);", "  return Number(expr);")
    assert attempt.patch_applied is True


def test_php_edits_now_may_not_delete_a_function_either(tmp_path, monkeypatch):
    # New with the generic gate: before it, PHP had no definition check.
    php = "<?php\nfunction render($x) {\n    echo $x;\n}\nfunction helper() { return 1; }\n"
    attempt = _fix(tmp_path, monkeypatch, "index.php", php, 3,
                   "    echo $x;\n}\nfunction helper() { return 1; }", "    echo htmlspecialchars($x);\n}")
    assert (attempt.patch_applied, attempt.reason) == (False, "removed_definition")
    assert "(helper)" in attempt.notes
