"""C# (.NET)."""

from __future__ import annotations

from .base import LanguageAdapter


class CSharpAdapter(LanguageAdapter):
    name = "csharp"
    display_name = "C#"
    markers = ("*.csproj", "*.sln", "*.slnx")
    source_extensions = frozenset({".cs"})
