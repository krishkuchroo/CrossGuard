"""Whether a pull request's changed lines touch serialization code (D-23).

A changed line counts when it holds an import of a module from
``SERIALIZATION_MODULES``, or when the scope it sits in (``enclosing_scope``:
the innermost function, else class, else module level, which is every line
outside all definitions) loads a name bound to such a module, or calls
``__import__`` / ``import_module`` with such a module as a string literal.
Changed lines come from ``line_changes`` over the merge-base and head bytes;
an added file counts as changed throughout.

A head that does not parse counts when any listed module name appears as a
word in its bytes, so unreadable code fails toward escalation. Bindings are
read from ``import`` statements anywhere in the file; a name rebound to
something else still counts (over-reporting, toward escalation).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from typing import Final

from ..analysis.linediff import line_changes
from ..analysis.pysource import (
    ScopeKind,
    ScopeRef,
    enclosing_scope,
    in_scope,
    parse_module,
    scope_spans,
    split_lines,
)

SERIALIZATION_MODULES: Final = frozenset(
    {
        "pickle",
        "cPickle",
        "_pickle",
        "marshal",
        "shelve",
        "dill",
        "cloudpickle",
        "jsonpickle",
        "yaml",
        "ruamel.yaml",
        "xml",
        "lxml",
        "plistlib",
        "msgpack",
        "joblib",
    }
)
"""The one list of serialization modules; a submodule of an entry matches too."""

_DYNAMIC_IMPORTS: Final = frozenset({"__import__", "import_module"})
_WORDS: Final = re.compile(
    rb"(?<![\w.])(?:"
    + b"|".join(re.escape(m.encode()) for m in sorted(SERIALIZATION_MODULES, key=len, reverse=True))
    + rb")(?![\w])"
)


def is_serialization_module(module: str) -> bool:
    """``module`` is an entry of ``SERIALIZATION_MODULES`` or a submodule of one."""
    return any(module == m or module.startswith(m + ".") for m in SERIALIZATION_MODULES)


def _imported(node: ast.Import | ast.ImportFrom) -> Iterable[tuple[str, str]]:
    """``(module, bound name)`` for each serialization module the statement imports."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            if is_serialization_module(alias.name):
                yield alias.name, alias.asname or alias.name.split(".")[0]
        return
    if node.level or node.module is None:
        return
    for alias in node.names:
        full = f"{node.module}.{alias.name}"
        if is_serialization_module(node.module) or is_serialization_module(full):
            yield full, alias.asname or alias.name


def _dynamic_import(node: ast.Call) -> bool:
    func = node.func
    name = (
        func.id
        if isinstance(func, ast.Name)
        else func.attr
        if isinstance(func, ast.Attribute)
        else None
    )
    if name not in _DYNAMIC_IMPORTS or not node.args:
        return False
    first = node.args[0]
    return (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and is_serialization_module(first.value)
    )


def serialization_touched(base: bytes | None, head: bytes) -> bool:
    """Whether the lines that differ between ``base`` and ``head`` touch
    serialization code; ``base`` None is an added file."""
    module = parse_module(head)
    if module is None:
        return _WORDS.search(head) is not None
    bound: set[str] = set()
    import_lines: set[int] = set()
    imports: list[ast.Import | ast.ImportFrom] = []
    calls: list[ast.Call] = []
    names: list[ast.Name] = []
    for node in ast.walk(module):
        if isinstance(node, ast.Import | ast.ImportFrom):
            imports.append(node)
        elif isinstance(node, ast.Call):
            calls.append(node)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            names.append(node)
    for node in imports:
        found = list(_imported(node))
        if found:
            bound.update(name for _, name in found)
            end = node.end_lineno if node.end_lineno is not None else node.lineno
            import_lines.update(range(node.lineno, end + 1))
    use_lines = {n.lineno for n in names if n.id in bound}
    use_lines.update(c.lineno for c in calls if _dynamic_import(c))
    if not import_lines and not use_lines:
        return False
    changes = line_changes(base, head, python=True)
    if changes.whole_file:
        lines: Iterable[int] = range(1, len(split_lines(head, python=True)) + 1)
    else:
        lines = sorted(changes.changed | changes.deletions)
    spans = scope_spans(module)
    verdicts: dict[tuple[ScopeKind, str | None, int, int], bool] = {}
    for line in lines:
        if line in import_lines:
            return True
        ref: ScopeRef = enclosing_scope(spans, line)
        key = (ref.kind, ref.qualname, ref.start, ref.end)
        if key not in verdicts:
            verdicts[key] = any(in_scope(spans, ref, use) for use in use_lines)
        if verdicts[key]:
            return True
    return False
