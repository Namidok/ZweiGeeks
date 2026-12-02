"""Ruby."""

from __future__ import annotations

from .base import LanguageAdapter


class RubyAdapter(LanguageAdapter):
    name = "ruby"
    display_name = "Ruby"
    markers = ("Gemfile", "*.gemspec")
    source_extensions = frozenset({".rb"})
