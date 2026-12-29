"""Whether the reported call still does what it did, but for the repair.

The re-check says that the patched call is in a safe form. It does not say
that it is the same query or the same command. Here the two calls are read as
the text they build with the values in it, and compared.

* A query: every word of its text is the same, and a placeholder stands where a
  value stood, bound to that value.
* A command: a list with the words a shell would have read, in their order.
* A YAML loader: the same document, and a loader is named.

What cannot be read this way is not the same.
"""

from __future__ import annotations

import ast
import re
import shlex
import string
from collections.abc import Sequence
from typing import Final

from ..reasons.bindings import LocalNames
from ..reasons.sinks import ModuleNames, Sink, SinkFamily
from ..reasons.statement import PLACEHOLDER
from ..reasons.texts import scope_of
from .statements import code

Piece = str | ast.expr
_Value = tuple[str, ...]

MAX_DEPTH: Final = 50
_FORMAT: Final = re.compile(r"%(?:%|[sd])")
_PARAMETERS: Final = frozenset({"params", "parameters", "vars", "args"})
_CASTS: Final = frozenset({"str", "int", "float"})
_SHELL_READS: Final = frozenset("|&;<>()$`\\*?[]#~!{}\n")
_ADDED_OPTIONS: Final = frozenset({"check", "timeout", "capture_output", "text"})


class _CannotRead(Exception):
    """The text of an expression cannot be told from its value."""


class CallReader:
    """Reads what one call is given. ``used`` are the assignments its text and
    its values were read through."""

    def __init__(self, call: ast.Call, names: ModuleNames, local: LocalNames | None) -> None:
        self.call = call
        self.names = names
        self.used: list[ast.stmt] = []
        self._local = local

    def _bound(self, name: ast.Name, at: ast.AST) -> tuple[ast.expr, ast.stmt] | None:
        if self._local is None or len(self._local.loads(name.id)) != 1:
            return None
        found = self._local.bound(name.id, at)
        if found is None:
            return None
        return found.value, found.statement

    def pieces(self, expr: ast.expr, at: ast.AST | None = None, depth: int = 0) -> list[Piece]:
        """The text ``expr`` builds: strings, and the expressions whose values
        stand between them. An expression that builds none is one piece."""
        if depth > MAX_DEPTH:
            raise _CannotRead
        place = self.call if at is None else at
        found: list[Piece] | None = None
        if isinstance(expr, ast.Constant):
            if isinstance(expr.value, str):
                return [expr.value]
        elif isinstance(expr, ast.Name):
            bound = self._bound(expr, place)
            if bound is not None:
                value, statement = bound
                found = self.pieces(value, statement, depth + 1)
                if any(isinstance(piece, str) for piece in found):
                    self.used.append(statement)
        elif isinstance(expr, ast.JoinedStr):
            return self._joined(expr, place, depth)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = self.pieces(expr.left, place, depth + 1)
            found = left + self.pieces(expr.right, place, depth + 1)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
            return self._percent(expr, place, depth)
        elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            own = expr.func.value
            if expr.func.attr == "format" and isinstance(own, ast.Constant):
                return self._format(expr, own.value, place, depth)
        if found is not None and any(isinstance(piece, str) for piece in found):
            return found
        return [expr]

    def _joined(self, expr: ast.JoinedStr, at: ast.AST, depth: int) -> list[Piece]:
        found: list[Piece] = []
        for part in expr.values:
            if isinstance(part, ast.FormattedValue):
                if part.format_spec is not None or part.conversion not in (-1, ord("s")):
                    raise _CannotRead
                found += self.pieces(part.value, at, depth + 1)
            else:
                found += self.pieces(part, at, depth + 1)
        return found

    def _percent(self, expr: ast.BinOp, at: ast.AST, depth: int) -> list[Piece]:
        match self.pieces(expr.left, at, depth + 1):
            case [str(text)]:
                pass
            case _:
                raise _CannotRead
        if "%" in _FORMAT.sub("", text):
            raise _CannotRead
        given = list(expr.right.elts) if isinstance(expr.right, ast.Tuple) else [expr.right]
        found: list[Piece] = []
        end = 0
        for match in _FORMAT.finditer(text):
            found.append(text[end : match.start()])
            end = match.end()
            if match.group() == "%%":
                found.append("%")
            elif given:
                found += self.pieces(given.pop(0), at, depth + 1)
            else:
                raise _CannotRead
        if given:
            raise _CannotRead
        return [*found, text[end:]]

    def _format(self, call: ast.Call, text: object, at: ast.AST, depth: int) -> list[Piece]:
        if not isinstance(text, str) or any(k.arg is None for k in call.keywords):
            raise _CannotRead
        named = {keyword.arg: keyword.value for keyword in call.keywords}
        found: list[Piece] = []
        count = 0
        for literal, field, spec, conversion in string.Formatter().parse(text):
            found.append(literal)
            if field is None:
                continue
            if spec or conversion not in (None, "s"):
                raise _CannotRead
            number = count if not field else int(field) if field.isdecimal() else None
            count += not field
            value = named.get(field) if number is None else dict(enumerate(call.args)).get(number)
            if value is None or isinstance(value, ast.Starred):
                raise _CannotRead
            found += self.pieces(value, at, depth + 1)
        return found

    def value(self, expr: ast.expr, at: ast.AST | None = None) -> _Value:
        """What a placeholder or a quoted place holds, in one form for all the
        ways to write it."""
        return self.held(self.pieces(expr, at))

    def held(self, pieces: Sequence[Piece]) -> _Value:
        """``pieces`` with neighbouring strings joined, and without the casts
        around a value: a driver binds a number as well as its text."""
        parts: list[str] = []
        text = ""
        for piece in pieces:
            if isinstance(piece, str):
                text += piece
                continue
            while isinstance(piece, ast.Call) and len(piece.args) == 1 and not piece.keywords:
                if not any(self.names.builtin(piece.func, cast) for cast in _CASTS):
                    break
                piece = piece.args[0]
            parts += [repr(text), code(piece)] if text else [code(piece)]
            text = ""
        return (*parts, repr(text)) if text else tuple(parts)

    def parameters(self) -> list[ast.expr] | dict[str, ast.expr] | None:
        """The values handed over beside the text; ``None`` for none."""
        given = [*self.call.args[1:]]
        given += [k.value for k in self.call.keywords if k.arg in _PARAMETERS]
        if not given:
            return None
        if len(given) != 1:
            raise _CannotRead
        (held,) = given
        if isinstance(held, ast.Name):
            bound = self._bound(held, self.call)
            if bound is not None:
                held = bound[0]
                self.used.append(bound[1])
        if isinstance(held, ast.Tuple | ast.List):
            if any(isinstance(item, ast.Starred) for item in held.elts):
                raise _CannotRead
            return list(held.elts)
        if isinstance(held, ast.Dict):
            found: dict[str, ast.expr] = {}
            for key, value in zip(held.keys, held.values, strict=True):
                if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                    raise _CannotRead
                found[key.value] = value
            return found
        raise _CannotRead

    def query(self, text: ast.expr) -> list[str | _Value]:
        """The statement as its words and the values between them."""
        given = self.parameters()
        found = _Statement(self, given)
        for piece in self.pieces(text):
            if isinstance(piece, str):
                found.text(piece.replace("%%", "%") if given is not None else piece)
            else:
                found.hole(piece)
        return found.done()

    def others(self, left_out: frozenset[str]) -> dict[str | None, str]:
        return {k.arg: code(k.value) for k in self.call.keywords if k.arg not in left_out}


class _Statement:
    """Puts the text of a query together piece by piece."""

    def __init__(
        self, reader: CallReader, given: list[ast.expr] | dict[str, ast.expr] | None
    ) -> None:
        self._reader = reader
        self._given = given
        self._used: set[int | str] = set()
        self._words = ""
        self._quote = ""
        self._quoted: list[Piece] = []
        self._found: list[str | _Value] = []

    def text(self, text: str) -> None:
        at = 0
        while at < len(text):
            char = text[at]
            if self._quote:
                if char != self._quote:
                    self._quoted.append(char)
                elif text[at + 1 : at + 2] == char:
                    self._quoted.append(char * 2)
                    at += 1
                else:
                    self._close()
            elif char in "'\"":
                self._quote = char
            else:
                place = None if self._given is None else PLACEHOLDER.match(text, at)
                if place is not None:
                    self._place(place.group())
                    at = place.end()
                    continue
                # Blanks between words say nothing; those inside a quoted text do.
                if not char.isspace():
                    self._words += char
                elif not self._words.endswith(" "):
                    self._words += " "
            at += 1

    def _close(self) -> None:
        if all(isinstance(piece, str) for piece in self._quoted):
            inside = "".join(piece for piece in self._quoted if isinstance(piece, str))
            self._words += f"{self._quote}{inside}{self._quote}"
        else:
            self._put(self._reader.held(self._quoted))
        self._quote, self._quoted = "", []

    def _put(self, value: _Value) -> None:
        self._found += [self._words, value]
        self._words = ""

    def hole(self, piece: ast.expr) -> None:
        if self._quote:
            self._quoted.append(piece)
        else:
            self._put(self._reader.held([piece]))

    def _place(self, mark: str) -> None:
        name = mark[2:-2] if mark.startswith("%(") else mark[1:] if mark[0] == ":" else ""
        if isinstance(self._given, dict):
            if name not in self._given:
                raise _CannotRead
            self._used.add(name)
            self._put(self._reader.value(self._given[name]))
            return
        number = len(self._used)
        if name or self._given is None or number >= len(self._given):
            raise _CannotRead
        self._used.add(number)
        self._put(self._reader.value(self._given[number]))

    def done(self) -> list[str | _Value]:
        if self._quote or (self._given is not None and len(self._used) != len(self._given)):
            raise _CannotRead
        found = [*self._found, self._words.rstrip().removesuffix(";")]
        return [part.strip() if isinstance(part, str) else part for part in found]


def same_query(head: CallReader, patched: CallReader) -> bool:
    """Whether the two calls run the same query on the same values."""
    try:
        if not head.call.args or not patched.call.args:
            return False
        same = head.query(head.call.args[0]) == patched.query(patched.call.args[0])
        return same and head.others(_PARAMETERS) == patched.others(_PARAMETERS)
    except (_CannotRead, ValueError, RecursionError):
        return False


def _words(reader: CallReader, command: ast.expr, marks: dict[str, str]) -> list[str]:
    """The words of a command, with a mark for each value."""

    def marked(pieces: Sequence[Piece]) -> str:
        text = ""
        for piece in pieces:
            if isinstance(piece, str):
                text += piece
                continue
            if isinstance(piece, ast.Call) and len(piece.args) == 1:
                quoted = reader.names.library(piece.func) == "shlex.quote"
                piece = piece.args[0] if quoted else piece
            held = code(piece)
            text += marks.setdefault(held, f"\ue000{len(marks)}\ue001")
        return text

    if isinstance(command, ast.List | ast.Tuple):
        return [marked(reader.pieces(item)) for item in command.elts]
    text = marked(reader.pieces(command))
    if not _SHELL_READS.isdisjoint(text):
        raise _CannotRead
    return shlex.split(text)


def _same_command(head: CallReader, patched: CallReader, before: Sink, after: Sink) -> bool:
    marks: dict[str, str] = {}
    words = [
        [word for word in _words(reader, sink.argument, marks) if word != "--"]
        for reader, sink in ((head, before), (patched, after))
    ]
    left_out = frozenset({"shell", "args"})
    old, new = head.others(left_out), patched.others(left_out)
    added = [k for k in patched.call.keywords if k.arg not in old and k.arg not in left_out]
    return (
        words[0] == words[1]
        and len(patched.call.args) <= 1
        and len(head.call.args) <= 1
        and all(new.get(name) == value for name, value in old.items())
        and all(k.arg in _ADDED_OPTIONS and isinstance(k.value, ast.Constant) for k in added)
    )


def _same_document(head: CallReader, patched: CallReader, before: Sink, after: Sink) -> bool:
    named = frozenset({"Loader", "stream"})
    return code(before.argument) == code(after.argument) and head.others(named) == patched.others(
        named
    )


def reader_of(sink: Sink) -> CallReader:
    scope = scope_of(sink)
    return CallReader(sink.call, sink.names, None if scope is None else scope.names)


def same_call(before: Sink, after: Sink, head: CallReader, patched: CallReader) -> bool:
    """Whether the reported call does the same after the patch, but that it is
    in the safe form. ``head`` and ``patched`` are the readers of the two calls
    (``reader_of``); what they used is kept on them."""
    if before.family is SinkFamily.SQL:
        return same_query(head, patched)
    try:
        if before.family is SinkFamily.PROCESS:
            return _same_command(head, patched, before, after)
        if before.family is SinkFamily.YAML:
            return _same_document(head, patched, before, after)
    except (_CannotRead, ValueError, RecursionError):
        return False
    return False
