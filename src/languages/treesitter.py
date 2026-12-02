"""Generic syntax and symbol gates from tree-sitter grammars
(tree-sitter-language-pack, which bundles them: no download at run time).

- syntax: an edit may not increase the number of ERROR/MISSING nodes the
  grammar finds (a file that already had some isn't held to zero).
- symbols: an edit may not remove a function, class or method that existed.
  Definitions are counted with their enclosing class/module/impl, so
  deleting one of two overloads, or `A.save` while `B.save` stays, counts.

They apply to every language that has a grammar here; Python keeps its own
ast-based gates, PHP its `php -l` syntax gate.
"""

from __future__ import annotations

import functools
import re
from collections import Counter
from pathlib import Path
from typing import Optional

GRAMMAR_BY_EXTENSION = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".c": "c",
    ".h": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hh": "cpp", ".hpp": "cpp", ".hxx": "cpp",
    ".cs": "csharp",
    ".php": "php",
}

# Per grammar: node type -> "scope" (a container whose name prefixes what's
# inside it) or "def" (a definition). Both are counted as definitions.
_JS = {
    "function_declaration": "def", "generator_function_declaration": "def", "method_definition": "def",
    "class_declaration": "scope", "abstract_class_declaration": "scope", "interface_declaration": "def",
    "variable_declarator": "def",  # only when its value is a function, see _is_definition
}
DEFINITIONS: dict[str, dict[str, str]] = {
    "javascript": _JS, "typescript": _JS, "tsx": _JS,
    "go": {"function_declaration": "def", "method_declaration": "def", "type_spec": "def"},
    "rust": {
        "function_item": "def", "struct_item": "def", "enum_item": "def",
        "trait_item": "scope", "mod_item": "scope", "impl_item": "scope",
    },
    "java": {
        "class_declaration": "scope", "interface_declaration": "scope", "enum_declaration": "scope",
        "record_declaration": "scope", "method_declaration": "def", "constructor_declaration": "def",
    },
    "csharp": {
        "namespace_declaration": "scope", "class_declaration": "scope", "struct_declaration": "scope",
        "interface_declaration": "scope", "record_declaration": "scope", "enum_declaration": "def",
        "method_declaration": "def", "constructor_declaration": "def",
    },
    "ruby": {"class": "scope", "module": "scope", "method": "def", "singleton_method": "def"},
    "c": {"function_definition": "def", "struct_specifier": "scope"},
    "cpp": {
        "function_definition": "def", "class_specifier": "scope", "struct_specifier": "scope",
        "namespace_definition": "scope",
    },
    "php": {
        "function_definition": "def", "method_declaration": "def", "class_declaration": "scope",
        "interface_declaration": "scope", "trait_declaration": "scope", "enum_declaration": "scope",
    },
}
_FUNCTION_VALUES = {"arrow_function", "function_expression", "function", "generator_function"}
_NAME_LEAVES = {
    "identifier", "field_identifier", "qualified_identifier", "destructor_name", "operator_name",
    "type_identifier", "namespace_identifier",
}


def grammar_for(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    return GRAMMAR_BY_EXTENSION.get(Path(path).suffix.lower())


@functools.lru_cache(maxsize=None)
def _parser(grammar: str):
    try:
        from tree_sitter_language_pack import get_parser
    except ImportError:
        return None
    try:
        return get_parser(grammar)
    except Exception:  # noqa: BLE001 - an unknown grammar means "can't check", never a crash
        return None


def available(grammar: Optional[str]) -> bool:
    return bool(grammar) and _parser(grammar) is not None


def _tree(grammar: str, source: str):
    parser = _parser(grammar)
    return parser.parse(source.encode("utf-8")) if parser else None


def syntax_errors(grammar: str, source: str) -> Optional[int]:
    """ERROR and MISSING nodes in the parse, or None without the grammar."""
    tree = _tree(grammar, source)
    if tree is None:
        return None
    count, stack = 0, [tree.root_node]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            count += 1
        stack.extend(node.children)
    return count


def _text(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _c_declarator_name(node) -> str:
    """int *K::run(int) -> "K::run": follow the declarator chain to the name."""
    d = node.child_by_field_name("declarator")
    while d is not None and d.type not in _NAME_LEAVES:
        inner = d.child_by_field_name("declarator")
        if inner is None:
            break
        d = inner
    return _text(d)


def _name(grammar: str, node) -> str:
    if grammar in ("c", "cpp") and node.type == "function_definition":
        return _c_declarator_name(node)
    if grammar == "rust" and node.type == "impl_item":
        trait = node.child_by_field_name("trait")
        typ = _text(node.child_by_field_name("type"))
        return f"{typ} as {_text(trait)}" if trait is not None else typ
    if grammar == "go" and node.type == "method_declaration":
        receiver = _text(node.child_by_field_name("receiver"))
        m = re.search(r"(\w+)\s*(?:\[[^\]]*\])?\s*\)\s*$", receiver)
        name = _text(node.child_by_field_name("name"))
        return f"{m.group(1)}.{name}" if m else name
    return _text(node.child_by_field_name("name"))


def _is_definition(grammar: str, node) -> bool:
    if node.type == "variable_declarator":
        value = node.child_by_field_name("value")
        return value is not None and value.type in _FUNCTION_VALUES
    if grammar in ("c", "cpp") and node.type in ("struct_specifier", "class_specifier"):
        return node.child_by_field_name("body") is not None  # `struct S;` declares, doesn't define
    return True


def definitions(grammar: str, source: str) -> Optional[Counter]:
    """Qualified names of every function/class/method defined in source
    ("Cart.total", "util.parse"), counted; None without the grammar."""
    tree = _tree(grammar, source)
    if tree is None:
        return None
    kinds = DEFINITIONS.get(grammar, {})
    found: Counter = Counter()
    stack = [(tree.root_node, ())]
    while stack:
        node, scope = stack.pop()
        kind = kinds.get(node.type)
        inner = scope
        if kind and _is_definition(grammar, node):
            name = _name(grammar, node)
            if name:
                found[".".join((*scope, name))] += 1
                if kind == "scope":
                    inner = (*scope, name)
        stack.extend((child, inner) for child in node.children)
    return found


def syntax_regression(path: str, old: str, new: str) -> Optional[str]:
    grammar = grammar_for(path)
    if not grammar:
        return None
    after = syntax_errors(grammar, new)
    if after is None:
        return None
    before = syntax_errors(grammar, old) or 0
    if after > before:
        return f"the {grammar} parser finds {after} syntax error(s), the original had {before}"
    return None


def removed_symbols(path: str, old: str, new: str) -> list[str]:
    grammar = grammar_for(path)
    if not grammar:
        return []
    before, after = definitions(grammar, old), definitions(grammar, new)
    if before is None or after is None:
        return []
    return sorted(before - after)
