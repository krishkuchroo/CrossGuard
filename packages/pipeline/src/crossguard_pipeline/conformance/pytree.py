"""A checkout's Python files, and the qualified-name resolver (D-15).

``resolve_qualified_name`` turns a manifest name such as
``app.auth.deps.require_admin`` into one file and one symbol of a tree, or into
a closed reason it could not. Source roots are unknown, so the module part of
the name is matched as a suffix of every file's module path:
``app/auth/deps.py`` and ``src/app/auth/deps.py`` both match ``app.auth.deps``.
When two files match and both bind the name, the answer is ``AMBIGUOUS``: a
pull request that adds a shadowing module makes the name unresolvable, and the
resolver never chooses one of the candidates.

A name is resolved by reading the module's ``ast``. No module is imported or
executed. Bytes are read with ``read_regular`` (no symlink, regular file only,
capped at ``max_bytes``).

Binding rules. A name in a module or class body must be bound by exactly one
statement, and that statement must be a ``def``, ``async def`` or ``class``
directly in the body. Every other way of binding the name counts as one more
binding: an assignment, augmented assignment, ``for`` or ``with`` target,
walrus (also in the header of a definition, an annotation or the default of a
``lambda``), ``except ... as``, ``match`` capture, ``del``, an import, a
definition nested in an ``if`` / ``try`` / loop / ``with`` / ``match`` block, a
``global`` declaration in any function of the module, and a star import (which
may bind any name). So a second binding makes the name ``AMBIGUOUS``, and a
single binding that is not a direct definition is ``NOT_A_DEFINITION``.

Private names. ``__x`` in the body of a class ``C`` is read as ``_C__x``, the
name it has when the code runs, so that both spellings are one name
(``_read_private_names``).

Stated gaps (each makes a name unresolvable, never resolved to the wrong
thing): a re-export by import is not followed; a definition that exists only
inside an ``if`` or ``try`` block is not seen as a definition; a name bound by
``setattr``, ``globals()`` or ``sys.modules`` manipulation is not seen at all.
``.pyi`` stubs define nothing at run time and are not candidates.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from ..analysis.imports import (
    ImportGraph,
    build_import_graph,
    module_parts,
    package_of,
    relative_base,
)
from ..analysis.pysource import parse_module
from ..scanning.fs import read_regular

Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef

STAR = "*"
"""The binding key of a star import: it may bind any name."""


class Unresolved(StrEnum):
    """Why a qualified name did not resolve to exactly one definition."""

    NO_TREE = "no-tree"
    INVALID_NAME = "invalid-name"
    NOT_FOUND = "not-found"
    AMBIGUOUS = "ambiguous"
    UNPARSABLE = "unparsable"
    NOT_A_DEFINITION = "not-a-definition"


@dataclass(frozen=True, order=True)
class Symbol:
    """A definition in a tree: the repository-relative file and the dotted path
    inside the module (``require_admin``, ``Guard.check``)."""

    file: str
    name: str


class BindingKind(StrEnum):
    DEFINITION = "definition"
    """A ``def``, ``async def`` or ``class`` directly in the body."""
    IMPORT = "import"
    """An import alias directly in the body; ``Binding.target`` is the dotted
    name it stands for."""
    ASSIGNMENT = "assignment"
    """``name = value`` or ``name: T = value`` directly in the body, with a
    single plain-name target."""
    OTHER = "other"
    """Any other binding, including every binding nested in a compound
    statement."""


@dataclass(frozen=True)
class Binding:
    """One statement binding one name in a module or class body."""

    kind: BindingKind
    node: ast.stmt
    target: str | None = None


PRIVATE_OWNER_LIMIT: Final = 255
"""The longest class name whose private names are read: each grows by it."""


def _private(name: str, owner: str) -> str:
    """The name Python gives ``name`` written in the body of a class: ``__x`` in
    class ``C`` is ``_C__x``. ``owner`` is the class name without its leading
    underscores."""
    if not name.startswith("__") or name.endswith("__") or "." in name:
        return name
    return f"_{owner}{name}"


def _private_import(alias: ast.alias, owner: str) -> list[ast.alias]:
    """One name of an ``import`` in a class. The module that is looked up has a
    private name too, but only without a dot: ``import __p`` is ``import _C__p``.
    ``import __p.q`` binds ``_C__p`` to ``__p``, which no one alias says without
    losing ``q``, so it becomes two."""
    first = alias.name.split(".")[0]
    bound = _private(first, owner)
    if alias.asname is None and first != alias.name and bound != first:
        both = (ast.alias(name=first, asname=bound), ast.alias(name=alias.name, asname=bound))
        return [ast.copy_location(new, alias) for new in both]
    alias.name = _private(alias.name, owner)
    alias.asname = alias.asname and _private(alias.asname, owner)
    return [alias]


def _read_private_names(module: ast.Module, written: dict[int, str]) -> bool:
    """Rename every private name of ``module`` in place to the name it has when
    the code runs, so that ``__x`` in a class and ``_C__x`` outside it are one
    name to every rule that follows bindings. The header of a class (decorators,
    bases, keywords, type parameters) belongs to what is around it, except that
    with type parameters all of it but the decorators keeps its names as written:
    CPython 3.12 and 3.13 evaluate it in a scope that belongs to no class.

    ``written`` gets the name each renamed definition has in the file, by ``id``.
    False when a class name is longer than ``PRIVATE_OWNER_LIMIT``; the names in
    its body are left as they are."""
    complete = True
    stack: list[tuple[ast.AST, str]] = [(module, "")]
    while stack:
        node, owner = stack.pop()
        if isinstance(node, ast.ClassDef):
            inner = node.name.lstrip("_")
            if len(inner) > PRIVATE_OWNER_LIMIT:
                inner, complete = "", False
            stack.extend((child, inner) for child in node.body)
            stack.extend((child, owner) for child in node.decorator_list)
            if not node.type_params:
                stack.extend((child, owner) for child in (*node.bases, *node.keywords))
        else:
            for child in ast.iter_child_nodes(node):
                # Outside a class only a statement can lead to one.
                if owner or isinstance(child, ast.stmt | ast.excepthandler | ast.match_case):
                    stack.append((child, owner))
        if not owner:
            continue
        if isinstance(node, ast.Name):
            node.id = _private(node.id, owner)
        elif isinstance(node, ast.Attribute):
            node.attr = _private(node.attr, owner)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            name = _private(node.name, owner)
            if name != node.name:
                written[id(node)], node.name = node.name, name
        elif isinstance(node, ast.arg):
            node.arg = _private(node.arg, owner)
        elif isinstance(node, ast.Import):
            node.names = [new for alias in node.names for new in _private_import(alias, owner)]
        elif isinstance(node, ast.ImportFrom):
            # What is looked up is private too: the module, if it has no dot, and
            # the name in it.
            node.module = node.module and _private(node.module, owner)
            for alias in node.names:
                alias.name = _private(alias.name, owner)
                alias.asname = alias.asname and _private(alias.asname, owner)
        elif isinstance(node, ast.Global | ast.Nonlocal):
            node.names = [_private(name, owner) for name in node.names]
        elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar):
            node.name = node.name and _private(node.name, owner)
        elif isinstance(node, ast.MatchMapping):
            node.rest = node.rest and _private(node.rest, owner)
    return complete


def _import_target(base: tuple[str, ...], name: str) -> str:
    return ".".join((*base, name)) if base else name


def import_targets(
    node: ast.Import | ast.ImportFrom, package: tuple[str, ...]
) -> Iterable[tuple[str, str]]:
    """Every name an import statement binds and the dotted name it stands for.
    ``import a.b`` binds ``a``. A star import gives ``STAR`` and its module.
    ``package`` is the file's package (``package_of``)."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            root = alias.name.split(".")[0]
            yield (alias.asname, alias.name) if alias.asname else (root, root)
        return
    module = tuple(part for part in (node.module or "").split(".") if part)
    base = relative_base(package, node.level) + module if node.level else module
    for alias in node.names:
        if alias.name == STAR:
            yield STAR, ".".join(base)
        else:
            yield alias.asname or alias.name, _import_target(base, alias.name)


def parameters(args: ast.arguments) -> list[ast.arg]:
    params = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    params.extend(a for a in (args.vararg, args.kwarg) if a is not None)
    return params


def _defaults(args: ast.arguments) -> list[ast.expr]:
    return [*args.defaults, *(default for default in args.kw_defaults if default is not None)]


def around(node: Definition | ast.Lambda) -> list[ast.AST]:
    """The parts of a definition or ``lambda`` that are evaluated in the scope
    around it, or may be: decorators, defaults, annotations, bases, keywords,
    type parameters."""
    if isinstance(node, ast.Lambda):
        return [*_defaults(node.args)]
    if isinstance(node, ast.ClassDef):
        return [*node.decorator_list, *node.bases, *node.keywords, *node.type_params]
    parts: list[ast.AST] = [*node.decorator_list, *_defaults(node.args), *node.type_params]
    parts.extend(p.annotation for p in parameters(node.args) if p.annotation is not None)
    if node.returns is not None:
        parts.append(node.returns)
    return parts


def _global_names(node: ast.AST) -> Iterable[str]:
    for inner in ast.walk(node):
        if isinstance(inner, ast.Global):
            yield from inner.names


def _nested_bindings(*parts: ast.AST) -> Iterable[str]:
    """Every name the parts of a statement bind in the scope it sits in. The body
    of a nested function, class or ``lambda`` is left out, what is evaluated
    around it (``around``) is not."""
    stack: list[ast.AST] = list(parts)
    while stack:
        node = stack.pop()
        if isinstance(node, Definition | ast.Lambda):
            if not isinstance(node, ast.Lambda):
                yield node.name
                yield from _global_names(node)
            stack.extend(around(node))
            continue
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            yield node.id
        elif isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.asname or alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                yield STAR if alias.name == "*" else (alias.asname or alias.name)
        elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar) and node.name:
            yield node.name
        elif isinstance(node, ast.MatchMapping) and node.rest:
            yield node.rest
        stack.extend(ast.iter_child_nodes(node))


def _statement_bindings(stmt: ast.stmt, package: tuple[str, ...]) -> Iterable[tuple[str, Binding]]:
    if isinstance(stmt, Definition):
        yield stmt.name, Binding(BindingKind.DEFINITION, stmt)
        for name in (*_global_names(stmt), *_nested_bindings(*around(stmt))):
            yield name, Binding(BindingKind.OTHER, stmt)
        return
    if isinstance(stmt, ast.Import | ast.ImportFrom):
        for name, target in import_targets(stmt, package):
            if name == STAR:
                yield STAR, Binding(BindingKind.OTHER, stmt)
            else:
                yield name, Binding(BindingKind.IMPORT, stmt, target)
        return
    if (
        isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
    ):
        yield stmt.targets[0].id, Binding(BindingKind.ASSIGNMENT, stmt)
        for name in _nested_bindings(stmt.value):  # a walrus in the value
            yield name, Binding(BindingKind.OTHER, stmt)
        return
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        parts = [stmt.annotation]
        if stmt.value is not None:  # without a value the name itself is not bound
            yield stmt.target.id, Binding(BindingKind.ASSIGNMENT, stmt)
            parts.append(stmt.value)
        for name in _nested_bindings(*parts):
            yield name, Binding(BindingKind.OTHER, stmt)
        return
    for name in _nested_bindings(stmt):
        yield name, Binding(BindingKind.OTHER, stmt)


def scope_bindings(
    body: Sequence[ast.stmt], *, package: tuple[str, ...]
) -> dict[str, tuple[Binding, ...]]:
    """Every name the statements of a module or class body bind, with one
    ``Binding`` per binding statement. ``package`` is the file's package
    (``package_of``), for relative import targets. A star import is keyed
    ``STAR``."""
    found: dict[str, list[Binding]] = {}
    for stmt in body:
        for name, binding in _statement_bindings(stmt, package):
            found.setdefault(name, []).append(binding)
    return {name: tuple(bindings) for name, bindings in found.items()}


def bindings_of(bindings: dict[str, tuple[Binding, ...]], name: str) -> tuple[Binding, ...]:
    """The bindings of ``name``, a star import counted as one more."""
    return bindings.get(name, ()) + bindings.get(STAR, ())


COMPILED: Final = (".so", ".pyd")
"""The last ending of a compiled module."""


class PythonTree:
    """The ``.py`` files of one checkout, read and parsed on demand.

    ``files`` is the file list of ``graph`` (``build_import_graph``), the only
    enumeration of the tree, restricted to ``.py``. Sources are read with
    ``read_regular`` capped at ``max_bytes``; a file that cannot be read gives
    ``None``, and so does one CPython cannot parse.
    """

    def __init__(self, root: Path, graph: ImportGraph, *, max_bytes: int) -> None:
        self.root = root
        self.graph = graph
        self.max_bytes = max_bytes
        self.files: tuple[str, ...] = tuple(sorted(f for f in graph.files if f.endswith(".py")))
        index: dict[tuple[str, ...], list[str]] = {}
        for rel in self.files:
            parts = module_parts(rel)
            for start in range(len(parts)):
                index.setdefault(parts[start:], []).append(rel)
        self._index = {parts: tuple(rels) for parts, rels in index.items()}
        self.depth = max(map(len, index), default=0)
        """The number of parts of the longest module path."""
        self._sources: dict[str, bytes | None] = {}
        self._modules: dict[str, ast.Module | None] = {}
        self._written: dict[int, str] = {}
        self.unread_names: set[str] = set()
        """Files with private names that were not read."""
        self._bindings: dict[str, dict[str, tuple[Binding, ...]] | None] = {}

    @classmethod
    def load(cls, root: Path, *, max_bytes: int) -> PythonTree:
        return cls(root, build_import_graph(root, max_bytes=max_bytes), max_bytes=max_bytes)

    def source(self, rel: str) -> bytes | None:
        if rel not in self._sources:
            try:
                self._sources[rel] = read_regular(self.root, rel, max_bytes=self.max_bytes)
            except OSError:  # UnsafePathError is an OSError
                self._sources[rel] = None
        return self._sources[rel]

    def written_name(self, node: Definition) -> str:
        """The name of a definition as the file has it (``_read_private_names``)."""
        return self._written.get(id(node), node.name)

    def module(self, rel: str) -> ast.Module | None:
        if rel not in self._modules:
            data = self.source(rel)
            module = None if data is None else parse_module(data)
            if module is not None and not _read_private_names(module, self._written):
                self.unread_names.add(rel)
            self._modules[rel] = module
        return self._modules[rel]

    def module_bindings(self, rel: str) -> dict[str, tuple[Binding, ...]] | None:
        """``scope_bindings`` of the module body; None when it does not parse."""
        if rel not in self._bindings:
            module = self.module(rel)
            self._bindings[rel] = (
                None if module is None else scope_bindings(module.body, package=package_of(rel))
            )
        return self._bindings[rel]

    def stands_in(self, folder: str, name: str) -> bool:
        """Whether ``folder`` holds something this tree does not list and that
        Python loads under ``name`` before a ``.py`` file or a library: a
        symbolic link, which may be a package, or a compiled module. A folder
        that cannot be read counts as one that does."""
        try:
            return any(
                (entry.name == name and entry.is_symlink())
                or (entry.name.startswith(name + ".") and entry.name.endswith(COMPILED))
                for entry in (self.root / folder).iterdir()
            )
        except OSError:
            return True

    def modules_for(self, parts: Sequence[str]) -> tuple[str, ...]:
        """Files whose module path ends with ``parts``."""
        return self._index.get(tuple(parts), ())


_DEFINITION_ONLY = frozenset({BindingKind.DEFINITION})
_DEFINITION_OR_VALUE = frozenset({BindingKind.DEFINITION, BindingKind.ASSIGNMENT})


def _find(
    tree: PythonTree, rel: str, path: Sequence[str], accept: frozenset[BindingKind]
) -> Binding | Unresolved | None:
    """The binding ``path`` names inside one parsed module; None when its first
    segment is not bound at all."""
    bindings = tree.module_bindings(rel)
    if bindings is None:
        return Unresolved.UNPARSABLE
    package = package_of(rel)
    for depth, segment in enumerate(path):
        found = bindings_of(bindings, segment)
        if not found:
            return None if depth == 0 else Unresolved.NOT_FOUND
        if len(found) > 1:
            return Unresolved.AMBIGUOUS
        binding = next(iter(found))
        last = depth == len(path) - 1
        if last:
            return binding if binding.kind in accept else Unresolved.NOT_A_DEFINITION
        if binding.kind is not BindingKind.DEFINITION:
            return Unresolved.NOT_A_DEFINITION
        if not isinstance(binding.node, ast.ClassDef):
            return Unresolved.NOT_FOUND
        bindings = scope_bindings(binding.node.body, package=package)
    return Unresolved.NOT_FOUND


def definition_node(tree: PythonTree, symbol: Symbol) -> Definition | None:
    """The ``def`` or ``class`` node ``symbol`` names, found again by the same
    rules as the resolver; None when it is not exactly one definition."""
    found = _find(tree, symbol.file, symbol.name.split("."), _DEFINITION_ONLY)
    if isinstance(found, Binding) and isinstance(found.node, Definition):
        return found.node
    return None


def resolve_in_module(tree: PythonTree, rel: str, path: Sequence[str]) -> Symbol | Unresolved:
    """``path`` (``("Guard", "check")``) inside the one file ``rel``, by the
    same binding rules as ``resolve_qualified_name``."""
    if not path or not all(part.isidentifier() for part in path):
        return Unresolved.INVALID_NAME
    found = _find(tree, rel, path, _DEFINITION_ONLY)
    if found is None:
        return Unresolved.NOT_FOUND
    if isinstance(found, Unresolved):
        return found
    return Symbol(rel, ".".join(path))


def _resolve(
    tree: PythonTree | None, qualname: str, *, accept: frozenset[BindingKind], value: bool
) -> Symbol | Unresolved:
    if tree is None:
        return Unresolved.NO_TREE
    parts = tuple(qualname.split("."))
    if len(parts) < 2 or not all(part.isidentifier() for part in parts):
        return Unresolved.INVALID_NAME
    splits = (len(parts) - 1,) if value else tuple(range(1, len(parts)))
    unparsable = False
    ambiguous = False
    definitions: list[Symbol] = []
    failures: set[Unresolved] = set()
    for k in splits:
        hits: list[Symbol | Unresolved] = []
        for rel in tree.modules_for(parts[:k]):
            found = _find(tree, rel, parts[k:], accept)
            if found is None:
                continue
            if found is Unresolved.UNPARSABLE:
                unparsable = True
                continue
            hits.append(Symbol(rel, ".".join(parts[k:])) if isinstance(found, Binding) else found)
        if len(hits) > 1:
            ambiguous = True
        elif hits:
            (hit,) = hits
            if isinstance(hit, Symbol):
                definitions.append(hit)
            else:
                failures.add(hit)
    if unparsable:
        return Unresolved.UNPARSABLE
    if ambiguous or len(definitions) > 1 or Unresolved.AMBIGUOUS in failures:
        return Unresolved.AMBIGUOUS
    if definitions:
        return definitions[0]
    if Unresolved.NOT_A_DEFINITION in failures:
        return Unresolved.NOT_A_DEFINITION
    return Unresolved.NOT_FOUND


def resolve_qualified_name(tree: PythonTree | None, qualname: str) -> Symbol | Unresolved:
    """The one definition ``qualname`` names in ``tree``, or why there is none.

    Every split of the name into a module part and a symbol path is tried
    against every file whose module path ends with the module part. An
    unparsable or unreadable candidate makes the answer ``UNPARSABLE``. Two
    candidate files of the same module part that both bind the name, or two
    definitions found under different splits, make it ``AMBIGUOUS``. Exactly
    one definition is the answer. With none, the most specific failure seen is
    returned (``NOT_A_DEFINITION`` before ``NOT_FOUND``).

    Gaps: re-exports are unresolvable; definitions inside ``if`` or ``try``
    blocks are not seen (see the module docstring).
    """
    return _resolve(tree, qualname, accept=_DEFINITION_ONLY, value=False)


def resolve_module_value(tree: PythonTree | None, qualname: str) -> Symbol | Unresolved:
    """Like ``resolve_qualified_name`` for a module-level name only (the last
    segment is the name, the rest the module), also accepting a single plain
    assignment (``router = APIRouter()``) as the binding."""
    return _resolve(tree, qualname, accept=_DEFINITION_OR_VALUE, value=True)
