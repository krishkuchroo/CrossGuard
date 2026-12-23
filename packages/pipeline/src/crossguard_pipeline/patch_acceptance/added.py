"""``check_added_lines``: what the lines a patch adds may hold (D-14)."""

from __future__ import annotations

import ast
from collections import Counter

from ..analysis.pysource import is_python_file, parse_module
from .outcome import Outcome, PatchDetail

_PASSED = Outcome(True)


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _imports(module: ast.Module) -> Counter[tuple[str, int, str, str | None]]:
    """Every import statement of the file, at any depth, by module, name and
    alias."""
    found: Counter[tuple[str, int, str, str | None]] = Counter()
    stack: list[ast.AST] = [module]
    while stack:
        node = stack.pop()
        stack.extend(ast.iter_child_nodes(node))
        if isinstance(node, ast.Import):
            for alias in node.names:
                found["", 0, alias.name, alias.asname] += 1
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                found[node.module or "", node.level, alias.name, alias.asname] += 1
    return found


def check_added_lines(path: str, head: bytes, patched: bytes) -> Outcome:
    """Whether the patched file adds nothing the head file did not have of
    what D-14 lists. It compares the two files by ``ast`` and can only refuse.

    A file that is not Python is ``not-python``; a head file that does not
    parse ``head-not-parsed``; a patched file that does not parse
    ``patched-not-parsed``. An import statement the patched file has more
    often than the head file is ``adds-import``.

    Anchors: the head file's bytes as code read them from the head checkout,
    the bytes ``git apply`` left in a workspace only this process writes, and
    the tables of this package.
    """
    if not is_python_file(path, head[:256]):
        return _refused(PatchDetail.NOT_PYTHON)
    before = parse_module(head)
    if before is None:
        return _refused(PatchDetail.HEAD_NOT_PARSED)
    after = parse_module(patched)
    if after is None:
        return _refused(PatchDetail.PATCHED_NOT_PARSED)
    if _imports(after) - _imports(before):
        return _refused(PatchDetail.ADDS_IMPORT)
    return _PASSED
