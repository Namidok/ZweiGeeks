"""Go."""

from __future__ import annotations

from .base import LanguageAdapter


class GoAdapter(LanguageAdapter):
    name = "go"
    display_name = "Go"
    markers = ("go.mod",)
    source_extensions = frozenset({".go"})
