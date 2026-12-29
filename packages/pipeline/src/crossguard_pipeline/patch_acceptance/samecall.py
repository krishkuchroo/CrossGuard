"""Whether the reported call still does what it did, but for the repair.

The re-check says that the patched call is in a safe form. It does not say
that it is the same query or the same command. Here the two calls are read as
the text they build with the values in it, and compared.

* A query: every word of its text is the same, and a placeholder stands where a
  value stood, bound to that value.
* A command: a list with the words a shell would have read, in their order.
* A YAML loader: the same document, and a loader is named.
* The safe twin of a call (``pairs``): the same argument.

The same name is not yet the same value: a query is often built some lines
above the call that runs it, and a bound value is read at the call. So each
value is compared with everything that may change it between the place where it
is read and the call (``CallReader.since``).

What cannot be read this way is not the same.
"""

from __future__ import annotations

import ast
import re
import shlex
import string
from collections.abc import Sequence
from typing import Final, NamedTuple, cast

from ..reasons.bindings import NESTED_SCOPE, LocalNames, bound_names
from ..reasons.sinks import ModuleNames, Sink, SinkFamily
from ..reasons.statement import PLACEHOLDER
from ..reasons.texts import scope_of
from .pairs import are_twins, is_a_limit, reads_as_the_safe_loader
from .positions import Hole, pieces_of_the_query
from .statements import Function, code, digest, digests

Piece = str | ast.expr
_Value = tuple[str, ...]

MAX_DEPTH: Final = 50
MAX_NODES: Final = 2_000_000
"""How many nodes of the file one call's values may be compared with. The author
of a pull request writes the file, and each value is held against all that runs
between its text and the call."""
_FORMAT: Final = re.compile(r"%(?:%|[sd])")
_PARAMETERS: Final = frozenset({"params", "parameters", "vars", "args"})
_SHELL_READS: Final = frozenset("|&;<>()$`\\*?[]#~!{}\n")
_LOOPS: Final = (ast.For, ast.AsyncFor, ast.While)
_OTHER_CODE_RUNS: Final = (
    *(ast.Call, ast.Await, ast.Yield, ast.YieldFrom, ast.For, ast.AsyncFor, ast.comprehension),
    *(ast.With, ast.AsyncWith, ast.Import, ast.ImportFrom),
)
"""What may run code of the project, which may change any object."""
_HOLDS: Final = (
    *(ast.Tuple, ast.List, ast.Set, ast.Dict, ast.Starred, ast.Attribute, ast.Subscript),
    *(ast.IfExp, ast.BoolOp),
)
_READS_ONLY: Final = frozenset({"str", "int", "float", "len", "isinstance"})


class _CannotRead(Exception):
    """The text of an expression cannot be told from its value."""


class TooMuch(Exception):
    """The comparison costs more than ``MAX_NODES`` allows."""


def _start(node: ast.AST) -> tuple[int, int]:
    placed = node.target if isinstance(node, ast.comprehension) else node
    return getattr(placed, "lineno", 0), getattr(placed, "col_offset", 0)


def _block(above: ast.AST, node: ast.AST) -> list[ast.AST]:
    """The list of statements of ``above`` that holds ``node``."""
    for _, field in ast.iter_fields(above):
        if isinstance(field, list) and node in field:
            return cast("list[ast.AST]", field)
    raise _CannotRead


def _head(node: ast.AST) -> list[ast.AST]:
    """The node, or of a compound statement what stands before its body."""
    if isinstance(node, ast.With | ast.AsyncWith):
        return [*node.items]
    if isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
        return [node.target, node.iter]
    return [node]


class CallReader:
    """Reads what one call is given. ``used`` are the assignments its text and
    its values were read through."""

    def __init__(self, call: ast.Call, names: ModuleNames, local: LocalNames | None) -> None:
        self.call = call
        self.names = names
        self.used: list[ast.stmt] = []
        self._local = local
        self._read_at: dict[ast.expr, ast.AST] = {}
        """Where the value of a piece is read: the call, or a statement of ``used``."""
        self._given_at: ast.AST = call
        self._looked_at = 0
        self._after: dict[ast.AST, list[ast.AST]] = {}
        self._is_own: dict[str, bool] = {}
        self._digests: dict[ast.AST, bytes] = {}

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
        self._read_at[expr] = place
        return [expr]

    # --- when a value is read ---

    def _look_at(self, nodes: int) -> None:
        self._looked_at += nodes
        if self._looked_at > MAX_NODES:
            raise TooMuch

    def _between(self, at: ast.AST) -> list[ast.AST]:
        if at not in self._after:
            self._after[at] = self._read_between(at)
        self._look_at(len(self._after[at]))
        return self._after[at]

    def _read_between(self, at: ast.AST) -> list[ast.AST]:
        """What may run after the statement ``at`` and before the call is made,
        in the order it is written. ``at`` stands above the call in the same list of
        statements, or above the statement of that list that holds the call
        (``LocalNames.bound``)."""
        parents = self.names.parents
        above: list[ast.AST] = [self.call]
        while above[-1] in parents:
            above.append(parents[above[-1]])
        block = _block(parents[at], at)
        holds = set(above)
        found: list[ast.AST] = []
        for statement in block[block.index(at) + 1 :]:
            if statement not in holds:
                found += ast.walk(statement)
                continue
            inside = above[: above.index(statement) + 1]
            loops = [node for node in inside if isinstance(node, _LOOPS)]
            again = set(ast.walk(loops[-1])) if loops else set[ast.AST]()
            end = (self.call.end_lineno or 0, self.call.end_col_offset or 0)
            # A call that is given what this one returns is made after it.
            later = {node for node in inside if isinstance(node, ast.Call | ast.Await)}
            found += [
                node
                for node in ast.walk(statement)
                if node is not self.call
                and (node in again or (node not in later and _start(node) < end))
            ]
            break
        return sorted(found, key=_start)

    def _own(self, name: str) -> bool:
        """Whether only the function itself binds ``name``, no function inside it
        reads it, and no other name of it stands for the same object: a call that
        is not given the name can then not change what it stands for."""
        if name not in self._is_own:
            self._is_own[name] = self._read_own(name)
        return self._is_own[name]

    def _read_own(self, name: str) -> bool:
        around: ast.AST = self.call
        while around in self.names.parents and not isinstance(around, NESTED_SCOPE):
            around = self.names.parents[around]
        if not isinstance(around, Function):
            return False
        nodes: list[ast.AST] = []
        left = [(node, False) for node in ast.iter_child_nodes(around)]
        while left:
            node, inner = left.pop()
            nodes.append(node)
            inner = inner or isinstance(node, NESTED_SCOPE)
            if inner and isinstance(node, ast.Name) and node.id == name:
                return False
            left += [(child, inner) for child in ast.iter_child_nodes(node)]
        self._look_at(len(nodes))
        if any(isinstance(n, ast.Global | ast.Nonlocal) and name in n.names for n in nodes):
            return False
        loads = (n for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load))
        if any(self._is_kept(load) for load in loads if load.id == name):
            return False
        return any(name in bound_names(node) for node in nodes)

    def _is_kept(self, load: ast.Name) -> bool:
        """Whether the object of ``load`` may be kept under another name."""
        above = self.names.parents[load]
        while isinstance(above, _HOLDS):
            above = self.names.parents[above]
        if above in self.used:
            return False
        return isinstance(above, ast.Assign | ast.AnnAssign | ast.NamedExpr)

    def _without_str(self, piece: ast.expr) -> ast.expr:
        """``piece`` without ``str`` around it: a driver takes the value itself.
        ``int`` stays, since it raises for what is no number."""
        while isinstance(piece, ast.Call) and len(piece.args) == 1 and not piece.keywords:
            if not self.names.builtin(piece.func, "str"):
                break
            piece = piece.args[0]
        return piece

    def since(self, piece: ast.expr) -> str:
        """What may have changed the value of ``piece`` between the place it is
        read and the call, as a digest; empty for nothing.

        A name of the function's own changes when it is bound, and its object when
        a call is given it. Everything else, an attribute, an item, a name of the
        module, what a call returns, may change in any call and in any store."""
        at = self._read_at.get(piece, self.call)
        if at is self.call:
            return ""
        nodes = list(ast.walk(self._without_str(piece)))
        names = {node.id for node in nodes if isinstance(node, ast.Name)}
        plain = all(isinstance(n, ast.Name | ast.expr_context | ast.Constant) for n in nodes)
        plain = plain and all(self._own(name) for name in names)
        between = self._between(at)
        given = self._that_name(names, between)
        found = b""
        for node in between:
            head = _head(node)
            stores = isinstance(node, ast.Attribute | ast.Subscript) and not isinstance(
                node.ctx, ast.Load
            )
            runs = isinstance(node, _OTHER_CODE_RUNS) and not self._reads_only(node)
            changes = (stores or runs) and (not plain or not given.isdisjoint(head))
            if changes or not names.isdisjoint(bound_names(node)):
                for part in head:
                    found = digest([found, self._written(part)])
        return found.hex()

    def _that_name(self, names: set[str], nodes: Sequence[ast.AST]) -> set[ast.AST]:
        """Every node that holds one of ``names``, of ``nodes`` and above them."""
        found: set[ast.AST] = set()
        for node in nodes:
            above: ast.AST | None = node
            if isinstance(node, ast.Name) and node.id in names:
                while above is not None and above not in found:
                    found.add(above)
                    above = self.names.parents.get(above)
        return found

    def _written(self, node: ast.AST) -> bytes:
        if node not in self._digests:
            self._digests |= digests(node)
        return self._digests[node]

    def _reads_only(self, node: ast.AST) -> bool:
        return isinstance(node, ast.Call) and any(
            self.names.builtin(node.func, name) for name in _READS_ONLY
        )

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

    def value(self, expr: ast.expr) -> _Value:
        """What a placeholder is given, in one form for all the ways to write it."""
        return self.held(self.pieces(expr, self._given_at))

    def held(self, pieces: Sequence[Piece]) -> _Value:
        """``pieces`` with neighbouring strings joined, and without the casts
        around a value (``_without_str``)."""
        parts: list[str] = []
        text = ""
        for piece in pieces:
            if isinstance(piece, str):
                text += piece
                continue
            since, piece = self.since(piece), self._without_str(piece)
            parts += [repr(text), code(piece)] if text else [code(piece)]
            parts += [since] if since else []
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
                held, self._given_at = bound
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

    def query(self, text: ast.expr) -> Query:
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


class Query(NamedTuple):
    """A statement as its words and the values between them."""

    parts: list[str | _Value]
    holes: list[Hole]
    """How each value gets there."""
    pieces: list[bool]
    """Whether what is put there may be more than one value."""

    def with_values_bound(self, patched: Query) -> bool:
        """Whether ``patched`` is the same query, with values bound that this one
        puts into its text. A value that was bound stays so, and a piece of the
        query stays in the text."""
        return self.parts == patched.parts and all(
            before is after or (after is Hole.BOUND and before is not Hole.BOUND and not piece)
            for before, after, piece in zip(self.holes, patched.holes, self.pieces, strict=True)
        )


class _Statement:
    """Puts the text of a query together piece by piece."""

    def __init__(
        self, reader: CallReader, given: list[ast.expr] | dict[str, ast.expr] | None
    ) -> None:
        self._reader = reader
        self._given = given
        self._used: list[int | str] = []
        self._words = ""
        self._quote = ""
        self._quoted: list[Piece] = []
        self._found: list[str | _Value] = []
        self._holes: list[Hole] = []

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
            kind = Hole.QUOTED if self._quote == "'" else Hole.PLAIN
            self._put(self._reader.held(self._quoted), kind)
        self._quote, self._quoted = "", []

    def _put(self, value: _Value, kind: Hole) -> None:
        self._found += [self._words, value]
        self._holes.append(kind)
        self._words = ""

    def hole(self, piece: ast.expr) -> None:
        if self._quote:
            self._quoted.append(piece)
        else:
            self._put(self._reader.held([piece]), Hole.PLAIN)

    def _place(self, mark: str) -> None:
        name = mark[2:-2] if mark.startswith("%(") else mark[1:] if mark[0] == ":" else ""
        if isinstance(self._given, dict):
            if name not in self._given:
                raise _CannotRead
            self._used.append(name)
            self._put(self._reader.value(self._given[name]), Hole.BOUND)
            return
        number = len(self._used)
        if name or self._given is None or number >= len(self._given):
            raise _CannotRead
        self._used.append(number)
        self._put(self._reader.value(self._given[number]), Hole.BOUND)

    def done(self) -> Query:
        given = self._given
        if self._quote or (given is not None and len(set(self._used)) != len(given)):
            raise _CannotRead
        if isinstance(given, dict) and self._used != list(given):
            # The calls among the values are made in the order of the dictionary, once.
            nodes = (node for value in given.values() for node in ast.walk(value))
            if any(isinstance(node, _OTHER_CODE_RUNS) for node in nodes):
                raise _CannotRead
        found = [*self._found, self._words.rstrip().removesuffix(";")]
        parts = [part.strip() if isinstance(part, str) else part for part in found]
        texts = [part for part in found if isinstance(part, str)]
        return Query(parts, self._holes, pieces_of_the_query(texts, self._holes))


def same_query(head: CallReader, patched: CallReader) -> bool:
    """Whether the two calls run the same query on the same values."""
    try:
        if not head.call.args or not patched.call.args:
            return False
        before, after = head.query(head.call.args[0]), patched.query(patched.call.args[0])
        return before.with_values_bound(after) and head.others(_PARAMETERS) == patched.others(
            _PARAMETERS
        )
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
            since = reader.since(piece)
            if isinstance(piece, ast.Call) and len(piece.args) == 1:
                quoted = reader.names.library(piece.func) == "shlex.quote"
                piece = piece.args[0] if quoted else piece
            held = f"{code(piece)} {since}"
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
        and all(k.arg == "timeout" and is_a_limit(k.value) for k in added)
    )


def _same_document(head: CallReader, patched: CallReader, before: Sink, after: Sink) -> bool:
    named = frozenset({"Loader", "stream"})
    if not reads_as_the_safe_loader(before):
        return False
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
    if before.callee != after.callee:
        return are_twins(before, after)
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
