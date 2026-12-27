"""Python source helpers: which files are Python, and which scope holds a line.

Every input here is pull-request content. Parsing never raises: a source that
CPython rejects, or that exhausts the parser, gives ``None``. Scope spans are
collected with an explicit stack, so a deeply nested source does not reach
Python's recursion limit.
"""

from __future__ import annotations

import ast
import hashlib
import re
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

PYTHON_SUFFIXES: Final = (".py", ".pyi", ".pyw")
PYTHON_SHEBANG: Final[re.Pattern[bytes]] = re.compile(rb"^#![^\r\n]*(?:python|pypy)")
"""Deliberately wide: a file treated as Python must then show evidence from
both Python tools, so a false match costs a coverage finding, not a gap."""


def is_python_file(path: str, head: bytes) -> bool:
    """Whether ``path`` is a Python source (spec 5.2 step 2).

    True for a ``.py``, ``.pyi`` or ``.pyw`` suffix (any case), or for a file
    with no suffix whose first bytes ``head`` start with a Python shebang.
    """
    name = path.rsplit("/", 1)[-1]
    lowered = name.lower()
    if lowered.endswith(PYTHON_SUFFIXES):
        return True
    stem = name.lstrip(".")
    if "." in stem:
        return False
    return PYTHON_SHEBANG.match(head) is not None


def split_lines(data: bytes, *, python: bool = True) -> list[bytes]:
    """Lines as the tools count them.

    Python sources use ``bytes.splitlines()``; other files split on ``\\n``
    only, without the empty element after a final newline.
    """
    if python:
        return data.splitlines()
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def parse_module(data: bytes) -> ast.Module | None:
    """The module's tree, or None when CPython cannot parse it here."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return ast.parse(data)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


class ScopeKind(StrEnum):
    FUNCTION = "function"
    CLASS = "class"
    MODULE = "module"


@dataclass(frozen=True)
class Scope:
    """A function or class definition: its qualified name and line span.

    ``start`` includes the decorators, so a change to a decorator touches the
    definition. Lines are 1-based and inclusive.
    """

    qualname: str
    kind: ScopeKind
    start: int
    end: int
    name: str = ""
    """The definition's own name, the last part of the whole qualified name."""


_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


MAX_SCOPE_NAME: Final = 400
"""The most characters of a ``Scope.qualname``. A longer one is held as a hash."""


def _qualified(prefix: str, name: str) -> str:
    """``prefix.name``, or a hash of it when it is over ``MAX_SCOPE_NAME``.

    A source of 1 MB can nest names so that the full qualified names take
    gigabytes. The hash still tells two scopes apart, and it starts with a
    character no name has, so ``safe_qualname`` refuses it and what is in it.
    """
    full = f"{prefix}.{name}" if prefix else name
    if len(full) <= MAX_SCOPE_NAME:
        return full
    return "#" + hashlib.sha256(full.encode("utf-8", "surrogatepass")).hexdigest()


def scope_spans(tree: ast.Module) -> tuple[Scope, ...]:
    """Every function, method and class at any depth, in visiting order."""
    spans: list[Scope] = []
    stack: list[tuple[ast.AST, str]] = [(tree, "")]
    while stack:
        node, prefix = stack.pop()
        child_prefix = prefix
        if isinstance(node, _DEFS):
            qualname = _qualified(prefix, node.name)
            kind = ScopeKind.CLASS if isinstance(node, ast.ClassDef) else ScopeKind.FUNCTION
            start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
            end = node.end_lineno if node.end_lineno is not None else node.lineno
            spans.append(Scope(qualname, kind, start, end, name=node.name))
            child_prefix = qualname
        children = list(ast.iter_child_nodes(node))
        stack.extend((child, child_prefix) for child in reversed(children))
    return tuple(spans)


def _innermost(spans: Sequence[Scope], kind: ScopeKind, line: int) -> Scope | None:
    best: Scope | None = None
    for span in spans:
        if span.kind is not kind or not span.start <= line <= span.end:
            continue
        if best is None or (span.start, -span.end) > (best.start, -best.end):
            best = span
    return best


def enclosing_definition(spans: Sequence[Scope], start: int, end: int) -> Scope | None:
    """The innermost definition, of a function, a method or a class, whose own
    lines hold every line from ``start`` to ``end``; None when none does."""
    best: Scope | None = None
    for span in spans:
        if not (span.start <= start and end <= span.end):
            continue
        if best is None or (span.start, -span.end) > (best.start, -best.end):
            best = span
    return best


MAX_QUALNAME: Final = 200
_QUALNAME_PART: Final[re.Pattern[str]] = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)


def safe_qualname(name: str | None) -> str | None:
    """``name`` when it may reach a ``Finding`` as checkout text: every dotted
    part ASCII ``[A-Za-z_][A-Za-z0-9_]*`` and the whole at most
    ``MAX_QUALNAME`` characters; else None. Unicode look-alikes and very long
    names never leave the pipeline."""
    if not name or len(name) > MAX_QUALNAME:
        return None
    if not all(_QUALNAME_PART.fullmatch(part) for part in name.split(".")):
        return None
    return name


def enclosing_function(spans: Sequence[Scope], line: int) -> str | None:
    """The innermost function or method holding ``line``; None at module level,
    in a class body outside every method, and when the qualified name does not
    pass ``safe_qualname``."""
    span = _innermost(spans, ScopeKind.FUNCTION, line)
    return None if span is None else safe_qualname(span.qualname)


@dataclass(frozen=True)
class ScopeRef:
    """The scope a line belongs to. For MODULE, ``qualname`` is None and the
    scope is every line outside all spans; ``start`` and ``end`` are unused."""

    kind: ScopeKind
    qualname: str | None
    start: int
    end: int


def enclosing_scope(spans: Sequence[Scope], line: int) -> ScopeRef:
    """The innermost function; else the innermost class; else module level."""
    for kind in (ScopeKind.FUNCTION, ScopeKind.CLASS):
        span = _innermost(spans, kind, line)
        if span is not None:
            return ScopeRef(kind=kind, qualname=span.qualname, start=span.start, end=span.end)
    return ScopeRef(kind=ScopeKind.MODULE, qualname=None, start=1, end=0)


def in_scope(spans: Sequence[Scope], ref: ScopeRef, line: int) -> bool:
    """Whether ``line`` lies in the scope ``ref`` names."""
    if ref.kind is ScopeKind.MODULE:
        return not any(span.start <= line <= span.end for span in spans)
    return ref.start <= line <= ref.end
