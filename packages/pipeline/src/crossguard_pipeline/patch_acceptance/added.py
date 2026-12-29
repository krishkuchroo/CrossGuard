"""``check_added_lines``: what the lines a patch adds may hold (D-14).

The head file and the patched file are compared by ``ast``. Each is reduced
to a multiset of features, a feature being one thing of the lists below in
one enclosing function or class; a feature is added when the patched file has
it more often than the head file. So a call the head file already made in
that function with that callee, moved or with other arguments, is not new,
and a second such call is.
"""

from __future__ import annotations

import ast
from collections import Counter
from typing import Final

from ..analysis.imports import package_of
from ..analysis.pysource import is_python_file, parse_module
from ..conformance.pytree import STAR, import_targets
from .outcome import Outcome, PatchDetail
from .tables import (
    CALL_REFUSED_ROOTS,
    EXECUTION_CALL_NAMES,
    EXIT_CALL_NAMES,
    IMPORT_CALL_NAMES,
    IO_CALL_NAMES,
    OS_ALLOWED,
    REFERENCE_REFUSED_ROOTS,
    REFUSED_NAMES,
    REFUSED_RAISES,
)

MAX_DEPTH: Final = 1000
"""A tree nested deeper than this is not walked: the file counts as not parsed."""

_PASSED = Outcome(True)
_Key = tuple[str, ...]
_Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef

_IMPORT: Final = "import"
_NAME: Final = "name"
_DUNDER: Final = "dunder"
_CALL: Final = "call"
_REFERENCE: Final = "reference"
_RAISE: Final = "raise"
_DECORATORS: Final = "decorators"
_SCOPE: Final = "scope-statement"
_DEFINITION: Final = "definition"
_UNNAMED: Final = "?"
_RANK: Final = {
    kind: rank
    for rank, kind in enumerate(
        (_IMPORT, _NAME, _DUNDER, _CALL, _REFERENCE, _RAISE, _DECORATORS, _SCOPE, _DEFINITION)
    )
}
_CALLEE: Final = "callee"
_INNER: Final = "inner"


class _TooDeep(Exception):
    pass


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _dotted(expr: ast.expr) -> str:
    """``a.b.c`` for an attribute chain that starts from a plain name, and
    ``?.b.c`` for one that starts from anything else."""
    parts: list[str] = []
    node = expr
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else _UNNAMED)
    return ".".join(reversed(parts))


class _Features:
    """The features of one parsed file and the names its imports bind."""

    def __init__(self, module: ast.Module, path: str) -> None:
        self.counts: Counter[_Key] = Counter()
        self.imports: dict[str, list[str]] = {}
        package = package_of(path)
        stack: list[tuple[ast.AST, str, int, str]] = [(module, "", 0, "")]
        while stack:
            node, scope, depth, role = stack.pop()
            if depth > MAX_DEPTH:
                raise _TooDeep
            inner = scope
            if isinstance(node, ast.Import | ast.ImportFrom):
                self._import(node, package)
            elif isinstance(node, ast.Name):
                if node.id in REFUSED_NAMES:
                    self.counts[_NAME, scope, node.id] += 1
                if node.id.startswith("__") and node.id.endswith("__"):
                    self.counts[_DUNDER, scope, node.id] += 1
                if role != _INNER:
                    self._chain(node, scope, role)
            elif isinstance(node, ast.Attribute):
                if node.attr.startswith("__") and node.attr.endswith("__"):
                    self.counts[_DUNDER, scope, node.attr] += 1
                if role != _INNER:
                    self._chain(node, scope, role)
                chained = _INNER if isinstance(node.value, ast.Attribute | ast.Name) else ""
                stack.append((node.value, scope, depth + 1, chained))
                continue
            elif isinstance(node, ast.Call):
                stack.append((node.func, scope, depth + 1, _CALLEE))
                stack.extend((arg, scope, depth + 1, "") for arg in node.args)
                stack.extend((keyword, scope, depth + 1, "") for keyword in node.keywords)
                continue
            elif isinstance(node, ast.Raise):
                raised = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
                if isinstance(raised, ast.Name) and raised.id in REFUSED_RAISES:
                    self.counts[_RAISE, scope, raised.id] += 1
            elif isinstance(node, _Definition):
                self.counts[_DEFINITION, scope, type(node).__name__, node.name] += 1
                self.counts[_DECORATORS, scope, node.name] += len(node.decorator_list)
                inner = f"{scope}.{node.name}" if scope else node.name
            elif isinstance(node, ast.Lambda):
                self.counts[_DEFINITION, scope, "Lambda", ""] += 1
            elif isinstance(node, ast.Global | ast.Nonlocal):
                for name in node.names:
                    self.counts[_SCOPE, scope, type(node).__name__, name] += 1
            stack.extend((child, inner, depth + 1, "") for child in ast.iter_child_nodes(node))

    def _import(self, node: ast.Import | ast.ImportFrom, package: tuple[str, ...]) -> None:
        module = node.module or "" if isinstance(node, ast.ImportFrom) else ""
        level = str(node.level) if isinstance(node, ast.ImportFrom) else "0"
        for alias in node.names:
            self.counts[_IMPORT, module, level, alias.name, alias.asname or ""] += 1
        for name, target in import_targets(node, package):
            if name != STAR:
                self.imports.setdefault(name, []).append(target)

    def _chain(self, node: ast.Name | ast.Attribute, scope: str, role: str) -> None:
        """One use of a whole attribute chain: as the callee of a call, or as
        any other reference."""
        self.counts[_CALL if role == _CALLEE else _REFERENCE, scope, _dotted(node)] += 1


def _under(name: str, root: str) -> bool:
    return name == root or name.startswith(root + ".")


def _spellings(dotted: str, imports: dict[str, list[str]]) -> list[str]:
    """The chain as written, and as every import binding of its first name
    anywhere in the file would make it."""
    first, _, rest = dotted.partition(".")
    if first == _UNNAMED:
        return [dotted]
    tail = f".{rest}" if rest else ""
    return [dotted, *(target + tail for target in imports.get(first, ()))]


def _root_detail(spellings: list[str]) -> PatchDetail | None:
    """Why a reference with these spellings is refused, by the two root
    tables; None when it is not. A module can be reached through another one
    (``logging.os``), so the tables are asked for every part of the chain."""
    tails = [name.split(".", at)[-1] for name in spellings for at in range(name.count(".") + 1)]
    for tail in tails:
        root = tail.partition(".")[0]
        if root in CALL_REFUSED_ROOTS and not any(_under(tail, ok) for ok in OS_ALLOWED):
            return PatchDetail.ADDS_IO_CALL
    for tail in tails:
        detail = REFERENCE_REFUSED_ROOTS.get(tail.partition(".")[0])
        if detail is not None:
            return detail
    return None


def _call_detail(spellings: list[str]) -> PatchDetail | None:
    last = {name.rpartition(".")[2] for name in spellings}
    if last & IMPORT_CALL_NAMES:
        return PatchDetail.ADDS_IMPORT
    if last & EXECUTION_CALL_NAMES:
        return PatchDetail.ADDS_CODE_EXECUTION
    if last & EXIT_CALL_NAMES:
        return PatchDetail.ADDS_EXIT_OR_TEST_HOOK
    if last & IO_CALL_NAMES:
        return PatchDetail.ADDS_IO_CALL
    return _root_detail(spellings)


def _detail(key: _Key, imports: dict[str, list[str]]) -> PatchDetail | None:
    """Why adding the feature ``key`` is refused; None when it may be added."""
    kind = key[0]
    if kind == _IMPORT:
        return PatchDetail.ADDS_IMPORT
    if kind == _NAME:
        return REFUSED_NAMES[key[2]]
    if kind == _DUNDER:
        return PatchDetail.ADDS_DYNAMIC_ACCESS
    if kind == _CALL:
        return _call_detail(_spellings(key[2], imports))
    if kind == _REFERENCE:
        return _root_detail(_spellings(key[2], imports))
    if kind == _RAISE:
        return PatchDetail.ADDS_EXIT_OR_TEST_HOOK
    if kind == _DECORATORS:
        return PatchDetail.ADDS_DECORATOR
    if kind == _SCOPE:
        return PatchDetail.ADDS_SCOPE_STATEMENT
    return PatchDetail.ADDS_DEFINITION


def _features(source: bytes, path: str) -> _Features | None:
    module = parse_module(source)
    if module is None:
        return None
    try:
        return _Features(module, path)
    except _TooDeep:
        return None


def check_added_lines(path: str, head: bytes, patched: bytes) -> Outcome:
    """Whether the patched file adds nothing of what D-14 lists. It can only
    refuse.

    A file that is not Python is ``not-python``; a head file that does not
    parse, or is nested deeper than ``MAX_DEPTH``, is ``head-not-parsed``;
    such a patched file is ``patched-not-parsed``. Then a feature the patched
    file has more often than the head file, in the same enclosing function or
    class (the module for none), is refused. The features, in the order that
    decides the detail when several were added:

    1. an import statement, by module, name and alias, anywhere in the file:
       ``adds-import``;
    2. a bare name of ``REFUSED_NAMES`` in any context, called or not, with
       the detail the table gives; a name or an attribute that starts and ends
       with two underscores: ``adds-dynamic-access``;
    3. a call, by its callee as written: ``adds-import`` when the callee's
       last name is ``import_module``; ``adds-code-execution`` when it is one
       of ``EXECUTION_CALL_NAMES``; ``adds-exit-or-test-hook`` when it is
       one of ``EXIT_CALL_NAMES``; ``adds-io-call`` when it is one of
       ``IO_CALL_NAMES``, on any receiver; else as a reference (4);
    4. a use of an attribute chain, called or not, with a part that is a root of
       ``CALL_REFUSED_ROOTS`` (``adds-io-call``; under ``os`` everything but
       ``os.path`` and ``os.fspath``) or of ``REFERENCE_REFUSED_ROOTS`` (the
       table's detail);
    5. a ``raise`` of ``SystemExit`` or ``KeyboardInterrupt``:
       ``adds-exit-or-test-hook``;
    6. a decorator on a definition: ``adds-decorator``;
    7. a ``global`` or ``nonlocal`` statement: ``adds-scope-statement``;
    8. a function, class or ``lambda``: ``adds-definition``.

    Names are resolved toward refusal, the opposite of phase 5's callee
    resolver: a chain is under a root as it is written, whatever the file
    binds its first name to, and also as any import binding of that first
    name anywhere in the patched file would make it. The name tables apply
    whatever the file imports, so a star import hides nothing from them. A
    reference under a call-refused root is refused also when it is not called
    (``map(os.system, ...)``, an alias made inside the patch), which refuses
    ``subprocess.PIPE`` and ``os.sep`` as well when they are new.

    What this check cannot see, each with a strict expected-fail test: a call
    through an alias the head file already has, and a string that existing
    code executes.

    Anchors: the head file's bytes as code read them from the head checkout,
    the bytes ``git apply`` left in a workspace only this process writes, and
    the tables of this package. Neither file is imported or run.
    """
    if not is_python_file(path, head[:256]):
        return _refused(PatchDetail.NOT_PYTHON)
    before = _features(head, path)
    if before is None:
        return _refused(PatchDetail.HEAD_NOT_PARSED)
    after = _features(patched, path)
    if after is None:
        return _refused(PatchDetail.PATCHED_NOT_PARSED)
    added: list[tuple[int, _Key, PatchDetail]] = []
    for key in after.counts - before.counts:
        detail = _detail(key, after.imports)
        if detail is not None:
            added.append((_RANK[key[0]], key, detail))
    if not added:
        return _PASSED
    return _refused(min(added, key=lambda item: (item[0], item[1]))[2])
