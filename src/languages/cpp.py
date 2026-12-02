"""C and C++."""

from __future__ import annotations

from .base import LanguageAdapter


class CppAdapter(LanguageAdapter):
    name = "cpp"
    display_name = "C/C++"
    markers = ("CMakeLists.txt", "meson.build", "configure.ac")
    source_extensions = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"})
