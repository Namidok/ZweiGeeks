"""JavaScript / TypeScript (stack id "node", as before the adapters)."""

from __future__ import annotations

from .base import LanguageAdapter


class JavaScriptAdapter(LanguageAdapter):
    name = "node"
    display_name = "JavaScript/TypeScript"
    markers = ("package.json",)
    source_extensions = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
