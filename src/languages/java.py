"""Java (Maven or Gradle)."""

from __future__ import annotations

from .base import LanguageAdapter


class JavaAdapter(LanguageAdapter):
    name = "java"
    display_name = "Java"
    markers = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts")
    source_extensions = frozenset({".java"})
