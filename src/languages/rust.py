"""Rust."""

from __future__ import annotations

from .base import LanguageAdapter


class RustAdapter(LanguageAdapter):
    name = "rust"
    display_name = "Rust"
    markers = ("Cargo.toml",)
    source_extensions = frozenset({".rs"})
