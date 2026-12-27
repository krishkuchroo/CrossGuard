"""The bindings of a file's names, and what a function's own names stand for.

Read from the head file's ``ast`` alone. The pull request writes that file, so
it decides what can be shown here. What is shown holds for every run of the
function: a name of its own scope that is bound at one place only has the value
of that place wherever it can be read.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Final, NamedTuple

from ..conformance.pytree import STAR

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

NESTED_SCOPE: Final = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
    ast.ClassDef,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)
"""The nodes whose inside is not the scope they stand in."""


def root_name(node: ast.expr) -> str | None:
    while isinstance(node, ast.Attribute | ast.Subscript):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def bound_names(node: ast.AST) -> Iterator[str]:
    """The names this one node binds, in any scope: a name that is stored or
    deleted, a parameter, a definition, an import alias, ``except ... as``, a
    ``match`` capture, a type parameter, and a ``global`` or ``nonlocal``
    declaration. Storing or deleting an attribute or an item of a name
    (``lib.f = g``, ``xs[0] = v``) counts as a binding of that name: what the
    name stands for is no longer what its one binding gave it."""
    if isinstance(node, ast.Name):
        if not isinstance(node.ctx, ast.Load):
            yield node.id
    elif isinstance(node, ast.Attribute | ast.Subscript):
        root = None if isinstance(node.ctx, ast.Load) else root_name(node)
        if root is not None:
            yield root
    elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        yield node.name
    elif isinstance(node, ast.arg):
        yield node.arg
    elif isinstance(node, ast.Import):
        for alias in node.names:
            yield alias.asname or alias.name.split(".")[0]
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            if alias.name != STAR:
                yield alias.asname or alias.name
    elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar):
        if node.name:
            yield node.name
    elif isinstance(node, ast.MatchMapping):
        if node.rest:
            yield node.rest
    elif isinstance(node, ast.Global | ast.Nonlocal):
        yield from node.names
    elif isinstance(node, ast.TypeVar | ast.ParamSpec | ast.TypeVarTuple):
        yield node.name


def renamed_in_a_class(name: str) -> bool:
    """Whether Python may read ``name`` as another name: ``__x`` written in the
    body of a class ``C`` is ``_C__x``. Every name with two underscores in a row
    is treated so, and no rule of this package reads such a name."""
    return "__" in name


def assigned(node: ast.AST) -> tuple[str, ast.expr] | None:
    """The one plain name that ``name = value`` or ``name: T = value`` binds,
    and the value; None for any other node."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target, value = node.targets[0], node.value
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        target, value = node.target, node.value
    else:
        return None
    return (target.id, value) if isinstance(target, ast.Name) else None


class Bound(NamedTuple):
    """The one binding of a name: its value and the statement that binds it."""

    value: ast.expr
    statement: ast.stmt


class LocalNames:
    """What the names of one function's own scope are bound to.

    ``parents`` maps every node of the file to the node that holds it.
    """

    def __init__(self, function: FunctionNode, parents: Mapping[ast.AST, ast.AST]) -> None:
        self._function = function
        self._parents = parents
        self._counts: Counter[str] = Counter()
        self._assigned: dict[str, Bound] = {}
        self._loads: dict[str, list[ast.Name]] = {}
        self._inner: set[str] = set()
        """The names a nested scope reads. It can keep the variable, and change it
        through the function object without a binding statement."""
        self._place: dict[ast.AST, tuple[int, int]] = {}
        """For each statement, the statement list it is in and its index there."""
        self._list_places(function)
        stack: list[tuple[ast.AST, bool]] = [(n, False) for n in ast.iter_child_nodes(function)]
        while stack:
            node, nested = stack.pop()
            nested = nested or isinstance(node, NESTED_SCOPE)
            self._counts.update(bound_names(node))
            found = assigned(node)
            if found is not None and isinstance(node, ast.stmt):
                self._assigned[found[0]] = Bound(found[1], node)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self._loads.setdefault(node.id, []).append(node)
                if nested:
                    self._inner.add(node.id)
            self._list_places(node)
            stack.extend((child, nested) for child in ast.iter_child_nodes(node))

    def _list_places(self, node: ast.AST) -> None:
        for _, field in ast.iter_fields(node):
            if isinstance(field, list):
                for index, child in enumerate(field):  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
                    if isinstance(child, ast.stmt):
                        self._place[child] = (id(field), index)  # pyright: ignore[reportUnknownArgumentType]

    def loads(self, name: str) -> tuple[ast.Name, ...]:
        """Every place the function reads ``name``, in any scope inside it."""
        return tuple(self._loads.get(name, ()))

    def bound(self, name: str, at: ast.AST) -> Bound | None:
        """The binding ``name`` has at the node ``at``, when that can be read
        off the function; None otherwise.

        The whole function binds the name exactly once, by ``name = value`` or
        ``name: T = value``, and that statement comes before ``at`` in the same
        list of statements, or before the statement of that list that holds
        ``at``. So whenever ``at`` is reached, the binding was carried out. A
        binding in another branch, in a ``try`` seen from its handler, or later
        in a loop is none.

        Every binding in the function counts, whatever scope it is in: a
        parameter, a second assignment, ``+=``, a loop, comprehension, ``with``,
        ``except`` or ``match`` target, a walrus, an import, a nested
        definition, a ``del``, a store into an attribute or item of the name,
        and a ``global`` or ``nonlocal`` declaration, nested functions
        included. That is stricter than Python's scoping and errs toward None.
        A name Python may rename in a class body is never read, and neither is
        a name of the module, which any other module can set, nor one that a
        nested function, class or comprehension reads.

        The caller sees to it that ``at`` sits in the function's own scope;
        between ``at`` and the function no other scope is crossed.
        """
        if renamed_in_a_class(name) or self._counts[name] != 1 or name in self._inner:
            return None
        found = self._assigned.get(name)
        if found is None:
            return None
        block, index = self._place[found.statement]
        node = at
        while node is not self._function:
            here = self._place.get(node)
            if here is not None and here[0] == block:
                return found if index < here[1] else None
            if isinstance(node, NESTED_SCOPE) or node not in self._parents:
                return None
            node = self._parents[node]
        return None
