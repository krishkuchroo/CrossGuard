"""Static analysis helpers shared by the scan stage and triage.

``pysource`` says which files are Python and which scope holds a line;
``linediff`` says which head lines a pull request added or changed;
``imports`` says which files a production module reaches by import.
"""

from .imports import ImportGraph, build_import_graph, module_parts, package_of, relative_base
from .linediff import DEFAULT_MAX_LINES, DEFAULT_MAX_PAIRS, LineChanges, line_changes
from .pysource import (
    PYTHON_SHEBANG,
    PYTHON_SUFFIXES,
    Scope,
    ScopeKind,
    ScopeRef,
    enclosing_function,
    enclosing_scope,
    in_scope,
    is_python_file,
    parse_module,
    safe_qualname,
    scope_spans,
    split_lines,
)

__all__ = [
    "DEFAULT_MAX_LINES",
    "DEFAULT_MAX_PAIRS",
    "PYTHON_SHEBANG",
    "PYTHON_SUFFIXES",
    "ImportGraph",
    "LineChanges",
    "Scope",
    "ScopeKind",
    "ScopeRef",
    "build_import_graph",
    "enclosing_function",
    "enclosing_scope",
    "in_scope",
    "is_python_file",
    "line_changes",
    "module_parts",
    "package_of",
    "parse_module",
    "relative_base",
    "safe_qualname",
    "scope_spans",
    "split_lines",
]
