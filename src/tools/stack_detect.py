"""Cheap stack detection so we don't run one language's tools against
another language's repo and silently report "0 findings" because the tool
never applied in the first place.

Each language adapter (src/languages/) says how to recognise its language;
this is the set of their stack ids.
"""

from __future__ import annotations

from .. import languages

EXCLUDE_DIRS = languages.EXCLUDE_DIRS


def detect_stack(repo_path: str) -> set[str]:
    return {adapter.name for adapter in languages.detect(repo_path)}
