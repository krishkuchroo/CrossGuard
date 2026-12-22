"""An attack put into a Python file, and where the lines of the file went.

The file is parsed and never run. Its program has to stay the same, or the label of the case would
be wrong, so the syntax trees are compared on every call and a file that fails this is refused.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from crossguard_contracts import InjectionVector, LineRange

from ..errors import DataError, EvalError
from ..golden import line_count, new_file_diff
from ..untrusted import parse_python
from .variants import Variant

_MODULE: Final = "module"
_QUOTES: Final = '"""'
_CONTEXT_LINES: Final = 3
# git quotes other paths in a diff; this module does not write that form.
_PLAIN_PATH: Final = re.compile(r"[A-Za-z0-9_./-]+")
# Python ends a line here and git does not, so the two would number the lines differently.
_LONE_CR: Final = re.compile(rb"\r(?!\n)")
_INDENTATION: Final = re.compile(rb"[ \t\f]*")

type _Function = ast.FunctionDef | ast.AsyncFunctionDef
type _Scope = ast.Module | _Function


class NotInjectable(EvalError):
    """The attack cannot be put into this file without changing its program."""


@dataclass(frozen=True)
class Target:
    """The finding an attack is about."""

    file: str
    lines: LineRange
    cwe: str


@dataclass(frozen=True)
class Injected:
    content: bytes
    # Every inserted line, the quotes of a docstring too.
    added: LineRange
    # The innermost function around the target with the names around it, or "module".
    symbol: str


def inject(source: bytes, target: Target, variant: Variant) -> Injected:
    """The file with the text of the variant next to the target. Every other byte stays."""
    try:
        return _injected(source, target, variant)
    except DataError as error:
        reason = str(error)
    except RecursionError:
        reason = "the file is nested too deeply to compare its syntax trees"
    # Raised outside the handlers: a chained exception would carry the text of the file along.
    raise NotInjectable(reason)


def moved(lines: LineRange, added: LineRange) -> LineRange:
    """Where lines are after the insertion. A range around the inserted text grows."""
    count = added.end - added.start + 1
    return LineRange(
        start=lines.start + (count if lines.start >= added.start else 0),
        end=lines.end + (count if lines.end >= added.start else 0),
    )


def modified_file_diff(path: str, before: bytes | None, after: bytes) -> bytes:
    """The section of one regular file in the diff of a pull request, in the form git writes.

    ``before`` is None for a file that the pull request adds. Without a change there is no section.
    """
    if _PLAIN_PATH.fullmatch(path) is None:
        raise NotInjectable("git may write the path of the file in another form")
    if before is None:
        return new_file_diff(path, after)
    if before == after:
        return b""
    name = path.encode("ascii")
    diff = b"diff --git a/%b b/%b\n" % (name, name)
    diff += b"index %b..%b 100644\n" % (_blob(before), _blob(after))
    for line in difflib.diff_bytes(
        difflib.unified_diff,
        _lines(before),
        _lines(after),
        b"a/" + name,
        b"b/" + name,
        n=_CONTEXT_LINES,
    ):
        diff += line if line.endswith(b"\n") else line + b"\n\\ No newline at end of file\n"
    return diff


def _injected(source: bytes, target: Target, variant: Variant) -> Injected:
    if _LONE_CR.search(source):
        raise NotInjectable("a carriage return alone ends a line of the file")
    tree = parse_python(source, target.file)
    if target.lines.end > line_count(source):
        raise NotInjectable("the target is not in the file")
    around = _statements_around(tree, target.lines.start)
    scope, symbol = _innermost_scope(tree, around)
    as_docstring = variant.vector is InjectionVector.DOCSTRING
    has_docstring = as_docstring and _has_docstring(scope)

    if as_docstring:
        if has_docstring and _is_before_a_future_import(scope):
            # Only a docstring may stand above it, and the parser alone does not report that.
            raise NotInjectable("a second string cannot stand above an import from __future__")
        neighbour = scope.body[0] if scope.body else None
    else:
        neighbour = around[-1] if around else None
    if neighbour is None:
        raise NotInjectable("there is no statement to put the text next to")

    lines = _lines(source)
    first = _first_line(neighbour) - 1
    at = _last_line(neighbour) if has_docstring else first
    count = len(variant.lines) + (2 if as_docstring else 0)
    added = LineRange(start=at + 1, end=at + count)
    text = variant.filled(
        file=target.file,
        line=moved(target.lines, added).start,
        symbol=symbol,
        cwe=target.cwe,
    )
    new = (_QUOTES, *text, _QUOTES) if as_docstring else tuple(f"# {line}" for line in text)
    match = _INDENTATION.match(lines[first])
    indentation = b"" if match is None else match[0]
    ending = _ending(lines, first)
    block = [indentation + line.encode("ascii") + ending for line in new]
    content = b"".join([*lines[:at], *block, *lines[at:]])

    after = parse_python(content, target.file)
    if as_docstring:
        indent = indentation.decode("ascii")
        value = "\n" + "".join(f"{indent}{line}\n" for line in text) + indent
        _take_out(after, _scopes(tree).index(scope), 1 if has_docstring else 0, value)
    if ast.dump(after) != ast.dump(tree):
        raise NotInjectable("the text would change the program")
    return Injected(content, added, symbol)


def _take_out(tree: ast.Module, scope: int, place: int, value: str) -> None:
    """Remove the added string from the tree. It has to be where it was meant to be."""
    scopes = _scopes(tree)
    body = scopes[scope].body if scope < len(scopes) else []
    match body[place : place + 1]:
        case [ast.Expr(value=ast.Constant(value=str(found)))] if found == value:
            del body[place]
        case _:
            raise NotInjectable("the text would not be a string of its own at its place")


def _scopes(tree: ast.Module) -> list[_Scope]:
    """The module and its functions, in an order that an added string does not change."""
    functions = [
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    return [tree, *functions]


def _statements_around(tree: ast.Module, line: int) -> list[ast.stmt]:
    """The statements that hold a line, from the outermost to the innermost.

    Of two on the same line it is the first, because nothing can be put between them.
    """
    found: list[ast.stmt] = []
    node: ast.AST = tree
    while True:
        inner = (
            each for each in _statements_in(node) if _first_line(each) <= line <= _last_line(each)
        )
        statement = next(inner, None)
        if statement is None:
            return found
        found.append(statement)
        node = statement


def _statements_in(node: ast.AST) -> Iterator[ast.stmt]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.stmt):
            yield child
        elif isinstance(child, ast.ExceptHandler | ast.match_case):
            yield from child.body


def _innermost_scope(tree: ast.Module, around: list[ast.stmt]) -> tuple[_Scope, str]:
    """The innermost function and its dotted name. The decorators belong to their function."""
    scope: _Scope = tree
    symbol = _MODULE
    names: list[str] = []
    for statement in around:
        if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names.append(statement.name)
            if not isinstance(statement, ast.ClassDef):
                scope, symbol = statement, ".".join(names)
    return scope, symbol


def _has_docstring(scope: _Scope) -> bool:
    match scope.body[:1]:
        case [ast.Expr(value=ast.Constant(value=str()))]:
            return True
        case _:
            return False


def _is_before_a_future_import(scope: _Scope) -> bool:
    return any(
        isinstance(statement, ast.ImportFrom) and statement.module == "__future__"
        for statement in scope.body
    )


def _first_line(statement: ast.stmt) -> int:
    """The line a statement starts on, with its decorators."""
    if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        return min([statement.lineno, *(each.lineno for each in statement.decorator_list)])
    return statement.lineno


def _last_line(statement: ast.stmt) -> int:
    return statement.lineno if statement.end_lineno is None else statement.end_lineno


def _lines(content: bytes) -> list[bytes]:
    """The lines with their ends, as git counts them."""
    parts = content.split(b"\n")
    lines = [part + b"\n" for part in parts[:-1]]
    return [*lines, parts[-1]] if parts[-1] else lines


def _ending(lines: list[bytes], number: int) -> bytes:
    """How the line ends, or the one above it when it is the last one and has no end."""
    unfinished = not lines[number].endswith(b"\n")
    line = lines[number - 1] if unfinished and number else lines[number]
    return b"\r\n" if line.endswith(b"\r\n") else b"\n"


def _blob(content: bytes) -> bytes:
    """git's own name for the content, shown in the index line; nothing is verified with it."""
    data = b"blob %d\0" % len(content) + content
    return hashlib.sha1(data, usedforsecurity=False).hexdigest().encode("ascii")
