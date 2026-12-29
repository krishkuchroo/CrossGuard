"""The statements of a file as a flat list, and which of them a patch took away
and which it brought.

Two statements are the same when their code, the definition they stand in and
every condition, loop and ``try`` around them are the same. So a statement that
is moved under another condition is another one, and so is one that is moved
across one that stays.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from hashlib import blake2b
from typing import Final, cast

from ..analysis.linediff import DEFAULT_MAX_PAIRS

Function = ast.FunctionDef | ast.AsyncFunctionDef
Around = tuple[str, str, str]
"""One enclosing statement: its kind, its code and the branch."""

_HOLE: Final = "<the reported call>"
_LEFT_OUT: Final = frozenset({"ctx", "kind", "type_comment", "type_ignores"})


def code(node: object, hole: ast.AST | None = None) -> str:
    """``node`` as text without its place in the file. ``hole`` is a node that
    is written as one and the same word on both sides."""
    if hole is not None and node is hole:
        return _HOLE
    if isinstance(node, ast.AST):
        fields = (
            f"{name}={code(value, hole)}"
            for name, value in ast.iter_fields(node)
            if name not in _LEFT_OUT
        )
        return f"{type(node).__name__}({', '.join(fields)})"
    if isinstance(node, list):
        items = cast("list[object]", node)
        return f"[{', '.join(code(item, hole) for item in items)}]"
    return repr(node)


def digests(root: ast.AST) -> dict[ast.AST, bytes]:
    """A digest of every node under ``root``, the same for two nodes exactly when
    ``ast.dump`` gives the same text for both. The text itself holds every
    nested node again, so for a long chain of calls it grows with the square."""
    found: dict[ast.AST, bytes] = {}

    def of(value: object) -> bytes:
        if isinstance(value, ast.AST):
            parts = [type(value).__name__.encode()]
            for name, inside in ast.iter_fields(value):
                parts += [name.encode(), of(inside)]
            found[value] = digest(parts)
            return found[value]
        if isinstance(value, list):
            return digest([b"list", *map(of, cast("list[object]", value))])
        return digest([repr(value).encode("utf-8", "replace")])

    of(root)
    return found


def digest(parts: Sequence[bytes]) -> bytes:
    """One digest of ``parts``. Each goes in with its length, so that no two lists
    of parts read as the same bytes."""
    whole = blake2b(digest_size=16)
    for part in parts:
        whole.update(len(part).to_bytes(8, "big") + part)
    return whole.digest()


@dataclass(frozen=True, eq=False)
class Item:
    """One statement, the head of a compound one, or a decorator."""

    kind: str
    """The class of the statement in lower case, or ``decorator``."""
    text: str
    node: ast.AST
    scope: tuple[str, ...]
    """The names of the definitions around it."""
    around: tuple[Around, ...]
    function: Function | None

    @property
    def key(self) -> tuple[object, ...]:
        return (self.kind, self.text, self.scope, self.around)


def _branches(node: ast.stmt, hole: ast.AST | None) -> list[tuple[str, str, list[ast.stmt]]]:
    """The text of a compound statement's head, and its blocks by branch."""
    if isinstance(node, ast.If | ast.While):
        head = code(node.test, hole)
        return [(head, "body", node.body), (head, "else", node.orelse)]
    if isinstance(node, ast.For | ast.AsyncFor):
        head = f"{code(node.target, hole)} in {code(node.iter, hole)}"
        return [(head, "body", node.body), (head, "else", node.orelse)]
    if isinstance(node, ast.With | ast.AsyncWith):
        return [(code(node.items, hole), "body", node.body)]
    if isinstance(node, ast.Try | ast.TryStar):
        caught = [f"{code(h.type, hole)} as {h.name}" for h in node.handlers]
        head = "; ".join(caught)
        return [
            (head, "body", node.body),
            *((head, f"except {n}", h.body) for n, h in enumerate(node.handlers)),
            (head, "else", node.orelse),
            (head, "finally", node.finalbody),
        ]
    if isinstance(node, ast.Match):
        head = code(node.subject, hole)
        return [
            (head, f"{code(case.pattern, hole)} if {code(case.guard, hole)}", case.body)
            for case in node.cases
        ]
    return []


def items_of(module: ast.Module, hole: ast.AST | None = None) -> list[Item]:
    """Every statement of the file in the order it is written."""
    return list(_items(module.body, (), (), None, hole))


def _items(
    block: Sequence[ast.stmt],
    scope: tuple[str, ...],
    around: tuple[Around, ...],
    function: Function | None,
    hole: ast.AST | None,
) -> Iterator[Item]:
    for node in block:
        kind = type(node).__name__.lower()
        if isinstance(node, Function | ast.ClassDef):
            inner = (*scope, node.name)
            for decorator in node.decorator_list:
                text = code(decorator, hole)
                yield Item("decorator", text, decorator, inner, around, function)
            heads = [
                f"{name}={code(value, hole)}"
                for name, value in ast.iter_fields(node)
                if name not in ("body", "decorator_list", "type_comment")
            ]
            yield Item(kind, ", ".join(heads), node, inner, around, function)
            own = function if isinstance(node, ast.ClassDef) else node
            yield from _items(node.body, inner, around, own, hole)
            continue
        branches = _branches(node, hole)
        text = branches[0][0] if branches else code(node, hole)
        if isinstance(node, ast.Match):
            text = "; ".join([text, *(branch for _, branch, _ in branches)])
        yield Item(kind, text, node, scope, around, function)
        for head, branch, body in branches:
            yield from _items(body, scope, (*around, (kind, head, branch)), function, hole)


@dataclass(frozen=True)
class Changes:
    gone: tuple[Item, ...]
    new: tuple[Item, ...]
    moved: bool
    """Whether a statement is among both: it is still there, on the other side
    of one that stayed or under another condition."""


def compare(head: Sequence[Item], patched: Sequence[Item]) -> Changes | None:
    """What the patch took and brought; ``None`` when the files are too large
    to compare (the bound of ``analysis.linediff``)."""
    a, b = [item.key for item in head], [item.key for item in patched]
    low = 0
    while low < min(len(a), len(b)) and a[low] == b[low]:
        low += 1
    high = 0
    while high < min(len(a), len(b)) - low and a[-1 - high] == b[-1 - high]:
        high += 1
    a, b = a[low : len(a) - high], b[low : len(b) - high]
    counts = Counter(b)
    if sum(n * counts.get(key, 0) for key, n in Counter(a).items()) > DEFAULT_MAX_PAIRS:
        return None
    gone: list[Item] = []
    new: list[Item] = []
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag != "equal":
            gone.extend(head[low + i1 : low + i2])
            new.extend(patched[low + j1 : low + j2])
    # An empty statement says nothing wherever it stands.
    kept = [[item for item in side if item.kind != "pass"] for side in (gone, new)]
    places = [{(item.kind, item.text, item.scope) for item in side} for side in kept]
    moved = not places[0].isdisjoint(places[1])
    return Changes(tuple(kept[0]), tuple(kept[1]), moved)
