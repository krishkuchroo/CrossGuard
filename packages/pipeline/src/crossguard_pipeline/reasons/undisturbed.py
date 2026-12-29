"""``disturbed``: whether a pull request may change what a trusted sanitizer
does without a change to the file that defines it.

The hash of a trust anchor is over its own module. That says that the text of
the sanitizer is the default branch's. What it does also depends on the
modules it imports, on what other code sets in them, and on what is loaded
under their names. A pull request writes every other file, so each of these is
looked at here, on the head tree beside the reference tree.

Everything is read from ``ast`` and from names of files. Nothing is imported
or run. A file that is the same in both trees is the default branch's own, and
nothing is asked of it.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from ..analysis.imports import module_parts, package_of
from ..conformance.pytree import (
    STAR,
    PythonTree,
    Symbol,
    import_targets,
    resolve_module_value,
    resolve_qualified_name,
)
from .bindings import FunctionNode, root_name
from .sinks import ENDING_WORDS

_INIT: Final = "__init__.py"
_READS_ENVIRONMENT: Final = frozenset({"environ", "environb", "getenv", "getenvb"})
_SETS_ENVIRONMENT: Final = frozenset({"environ", "environb", "putenv"})
_READS_FILES: Final = frozenset({"open", "read_text", "read_bytes", "get_data", "files"})
_BY_NAME: Final = frozenset(
    {"setattr", "delattr", "globals", "vars", "__dict__", "__setattr__", "exec", "eval"}
)
_SETS_BY_NAME: Final = frozenset({"setattr", "delattr", "patch", "object", "vars"})
_FIXED_VALUES: Final = frozenset(
    {"compile", "frozenset", "tuple", "str", "int", "float", "bool", "bytes", "getLogger"}
)
"""What makes a value that cannot be added to."""
_ONLY_READS: Final = frozenset(
    {
        *("len", "any", "all", "sorted", "min", "max", "sum", "set", "frozenset", "list"),
        *("tuple", "dict", "str", "bool", "enumerate", "isinstance"),
    }
)
MAX_TEXT: Final = 100_000
"""A longer string of a changed file is not read, and counts as one that names
the module."""

_ASKS_ONLY: Final = frozenset(
    {
        *("match", "fullmatch", "search", "sub", "split", "findall", "finditer", "translate"),
        *("get", "items", "keys", "values", "index", "count", "format", "join", "copy"),
        *("lower", "upper", "strip", "startswith", "endswith", "encode", "decode"),
        *("issubset", "issuperset", "isdisjoint", "union", "intersection", "difference"),
        *("debug", "info", "warning", "error", "exception", "critical", "log"),
    }
)
"""Methods that leave the object they are called on as it is. Any other one
may change it."""


@dataclass(frozen=True)
class _Guarded:
    """What must stay as it is, by file."""

    modules: frozenset[str]
    """The anchor's own file and every file it imports, at any distance."""
    packages: frozenset[str]
    """The ``__init__.py`` files above the anchor's file. They run before it,
    and an attribute of theirs is what ``from package import module`` gives."""
    libraries: frozenset[str]
    """The first names of what these modules import from outside the tree."""


def _packages_above(tree: PythonTree, file: str) -> set[str]:
    parts = file.split("/")[:-1]
    above = {"/".join([*parts[:n], _INIT]) for n in range(1, len(parts) + 1)}
    return {rel for rel in above if rel in tree.graph.files and rel != file}


def _targets(module: ast.Module, file: str) -> Iterator[tuple[str, str]]:
    """Each import of the file: the name it binds and what that stands for."""
    package = package_of(file)
    for node in ast.walk(module):
        if isinstance(node, ast.Import | ast.ImportFrom):
            yield from import_targets(node, package)


def _guarded(tree: PythonTree, file: str) -> _Guarded | None:
    """``None`` when a file of them cannot be parsed.

    A package above the anchor is not followed further: its ``__init__.py``
    often imports the whole project, the changed files included. It is followed
    when one of the modules takes a name from it that is no module, since that
    name can come from anywhere the package imports.
    """
    above = _packages_above(tree, file)
    found: set[str] = set()
    libraries = {"builtins"}
    stack = [file]
    while stack:
        rel = stack.pop()
        if rel in found:
            continue
        found.add(rel)
        module = tree.module(rel)
        if module is None:
            return None
        stack.extend(tree.graph.edges.get(rel, frozenset()) - above)
        for _, target in _targets(module, rel):
            parent, _, name = target.rpartition(".")
            first = target.split(".")[0]
            if not tree.modules_for([first]):
                libraries.add(first)
            holders = set(tree.modules_for(parent.split("."))) & above if parent else set[str]()
            if name != STAR and holders and not tree.modules_for(target.split(".")):
                stack.extend(holders)
    return _Guarded(frozenset(found), frozenset(above - found), frozenset(libraries))


def _same(head: PythonTree, reference: PythonTree, file: str) -> bool:
    """Whether the file has the same code in both trees, by ``ast``, so that a
    comment or a blank line changes nothing."""
    one, two = head.source(file), reference.source(file)
    if one is None or two is None:
        return False
    if one == two:
        return True
    modules = head.module(file), reference.module(file)
    one_module, two_module = modules
    if one_module is None or two_module is None:
        return False
    return ast.dump(one_module) == ast.dump(two_module)


def _loaded_first(head: PythonTree, reference: PythonTree, guarded: _Guarded, anchor: str) -> bool:
    """Whether the head tree has a link or a compiled module under the name of
    a guarded module or of a library they use, and the reference tree has not.
    A library is looked for at the root and beside the anchor's top package."""
    places: set[tuple[str, str]] = set()
    for file in guarded.modules:
        folder, _, name = file.rpartition("/")
        places.add((folder, name.removesuffix(".py")))
    top = anchor.split("/")[:-1]
    while top and "/".join([*top, _INIT]) in head.graph.files:
        top.pop()
    places |= {(root, name) for root in ("", "/".join(top)) for name in guarded.libraries}
    return any(
        head.stands_in(*place) and not reference.stands_in(*place) for place in sorted(places)
    )


def _words(module: ast.Module) -> set[str]:
    names = {node.id for node in ast.walk(module) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(module) if isinstance(node, ast.Attribute)}
    return names | {node.name for node in ast.walk(module) if isinstance(node, ast.alias)}


def _parents(module: ast.Module) -> dict[ast.AST, ast.AST]:
    return {child: node for node in ast.walk(module) for child in ast.iter_child_nodes(node)}


def _held(tree: PythonTree, file: str, module: ast.Module) -> tuple[set[str], set[str]]:
    """The names of a module a function of it could change something of: those
    bound to a value or a class, and of these the ones bound to something that
    can be added to. A value of another module of the tree counts as well."""
    held: set[str] = {"cls"}
    open_to_change: set[str] = set()
    for node in module.body:
        if isinstance(node, ast.ClassDef):
            held.add(node.name)
        elif isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            stored = [n.id for n in ast.walk(node) if isinstance(n, ast.Name) and _is_stored(n)]
            held.update(stored)
            value = node.value
            fixed = isinstance(value, ast.Call) and _last(value.func) in _FIXED_VALUES
            if not (fixed or isinstance(value, ast.Constant)):
                open_to_change.update(stored)
    for name, target in _targets(module, file):
        value_of = resolve_module_value(tree, target)
        if isinstance(value_of, Symbol) and value_of != resolve_qualified_name(tree, target):
            held.add(name)
            open_to_change.add(name)
    return held, open_to_change


def _is_stored(node: ast.expr) -> bool:
    if not isinstance(node, ast.Name | ast.Attribute | ast.Subscript):
        return False
    return not isinstance(node.ctx, ast.Load)


def _last(expr: ast.expr) -> str:
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return expr.id if isinstance(expr, ast.Name) else ""


def _keeps_state(tree: PythonTree, file: str, module: ast.Module) -> bool:
    """Whether a function of the module may change what a module holds: it
    declares a ``global``, stores into something of a module, calls a method on
    it that is not known to leave it as it is, hands on something that can be
    added to, or looks names up in another way."""
    if _words(module) & _BY_NAME:
        return True
    held, open_to_change = _held(tree, file, module)
    imported = {name for name, _ in _targets(module, file)}
    parents = _parents(module)
    functions = [n for n in ast.walk(module) if isinstance(n, FunctionNode)]
    for node in (inner for function in functions for inner in ast.walk(function)):
        if isinstance(node, ast.Global):
            return True
        if isinstance(node, ast.Attribute | ast.Subscript) and _is_stored(node):
            if root_name(node) in held | imported:
                return True
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if root_name(node.func) in held and node.func.attr not in _ASKS_ONLY:
                return True
        elif isinstance(node, ast.Name) and node.id in open_to_change:
            parent = parents[node]
            looked_at = isinstance(parent, ast.Attribute | ast.Subscript | ast.Compare | ast.For)
            looked_at = looked_at or isinstance(parent, ast.comprehension | ast.BoolOp | ast.If)
            measured = isinstance(parent, ast.Call) and _last(parent.func) in _ONLY_READS
            if not looked_at and not measured:
                return True
    return False


class _Changed:
    """One file the pull request brings or changes, read for what it does with
    the guarded modules and the libraries they use."""

    def __init__(
        self,
        tree: PythonTree,
        guarded: _Guarded,
        anchor: Symbol,
        file: str,
        module: ast.Module,
    ) -> None:
        self._tree = tree
        self._guarded = guarded
        self._anchor = anchor
        self._module = module
        self._parents = _parents(module)
        self._by_name = bool(_words(module) & ENDING_WORDS)
        self._imports: dict[str, set[str]] = {}
        self._star = False
        for name, target in _targets(module, file):
            if name != STAR:
                self._imports.setdefault(name, set()).add(target)
            elif self._named(target.removesuffix(f".{STAR}"))[0] in guarded.modules:
                self._star = True

    def _named(self, dotted: str) -> tuple[str | None, tuple[str, ...]]:
        """The guarded file the longest module part of ``dotted`` names, and
        what is left; no file when that module is not a guarded one."""
        parts = tuple(dotted.split("."))
        for end in range(len(parts), 0, -1):
            files = set(self._tree.modules_for(parts[:end]))
            if files:
                ours = files & (self._guarded.modules | self._guarded.packages)
                return (min(ours) if ours else None), parts[end:]
        return None, ()

    def disturbs(self, *, anchor_only: bool) -> bool:
        """Whether the file does anything with a guarded module but to import
        it and to call its functions; with ``anchor_only``, but to call the
        anchor. Of a package above the anchor only a store counts and a use of
        the package itself, and of a library only a store."""
        return self._star or any(
            self._uses(node, anchor_only) if isinstance(node, ast.Name) else self._spells(node)
            for node in ast.walk(self._module)
            if isinstance(node, ast.Name | ast.Constant)
        )

    def _uses(self, name: ast.Name, anchor_only: bool) -> bool:
        # A store into the name itself only binds another thing in this file.
        targets = () if _is_stored(name) else self._imports.get(name.id, ())
        return any(self._changes(name, target, anchor_only) for target in targets)

    def _changes(self, name: ast.Name, target: str, anchor_only: bool) -> bool:
        top: ast.expr = name
        attributes: list[str] = []
        while isinstance(above := self._parents[top], ast.Attribute):
            attributes.append(above.attr)
            top = above
        parent = self._parents[top]
        file, rest = self._named(".".join([target, *attributes]))
        stored = _is_stored(top) or (isinstance(parent, ast.Subscript) and _is_stored(parent))
        if file is None:
            library = target.split(".")[0] in self._guarded.libraries
            handed = isinstance(parent, ast.Call) and _last(parent.func) in _SETS_BY_NAME
            return library and (stored or handed)
        if stored or not rest:
            return True
        if file in self._guarded.packages:
            return False
        called = isinstance(parent, ast.Call) and parent.func is top and len(rest) == 1
        its_own = (file, ".".join(rest)) == (self._anchor.file, self._anchor.name)
        return not called or (anchor_only and not its_own)

    def _spells(self, node: ast.Constant) -> bool:
        """Whether a string names a guarded module, for a lookup by its name. A
        single word counts only in a file that looks things up in such a way."""
        text = node.value
        if not isinstance(text, str) or isinstance(self._parents[node], ast.Expr):
            return False
        for found in re.findall(r"[A-Za-z_]\w*(?:\.\w+)*", text[:MAX_TEXT]):
            whole = "." in found or (found == text and self._by_name)
            if whole and self._named(found)[0] in self._guarded.modules:
                return True
        return len(text) > MAX_TEXT


def disturbed(anchor: Symbol, head: PythonTree, reference: PythonTree) -> bool:
    """Whether something in the head tree may make the unchanged ``anchor`` do
    something else than in the reference tree. It answers yes when

    * a module the anchor's file imports, at any distance, or a package above it
      is not the same in both trees, is new, or cannot be parsed;
    * a link or a compiled module, which Python loads first, stands under the
      name of one of these modules or of a library they use;
    * a file that is not the same in both trees does more with one of these
      modules than import it and call its functions: it stores into it, hands it
      on, keeps it, reads a value of it, imports everything from it or names it
      in a string. When a function of these modules can change what they hold,
      it may call the anchor alone;
    * a changed file stores into a library one of the modules uses, or into
      ``builtins``;
    * one of the modules reads the environment, and a changed file may set it;
    * one of the modules reads a file, since the trees hold only Python;
    * a changed file that mentions one of these modules cannot be parsed.

    Anchors: the reference tree is the default branch's, or the merge base's
    without one, and the pull request can write neither. The head tree decides
    only which files are different, and each difference can only take a
    confirmation away.

    Gaps: a file that reaches the module without naming it in one piece
    (``sys.modules["app.secu" + "rity"]``, ``gc``, an object it is given), a
    setting that a library reads for the sanitizer, and a library that is not in
    the tree and is another version than on the default branch.
    """
    guarded = _guarded(head, anchor.file)
    if guarded is None:
        return True
    files = guarded.modules | guarded.packages
    if any(not _same(head, reference, file) for file in files):
        return True
    if _loaded_first(head, reference, guarded, anchor.file):
        return True
    modules = {file: head.module(file) for file in guarded.modules}
    read = {file: module for file, module in modules.items() if module is not None}
    words = set[str]().union(*(_words(module) for module in read.values()))
    if words & _READS_FILES:
        return True
    anchor_only = any(_keeps_state(head, file, module) for file, module in read.items())
    environment = bool(words & _READS_ENVIRONMENT)
    names = {module_parts(file)[-1] for file in files if module_parts(file)} | guarded.libraries
    spelled = [name.encode("utf-8") for name in names]
    for file in head.files:
        source = head.source(file)
        if source is not None and source == reference.source(file):
            continue
        # A file that does not hold one of the words cannot name the module.
        named = source is None or any(name in source for name in spelled)
        if not named and not environment:
            continue
        module = head.module(file)
        if module is None:
            return True
        if environment and _words(module) & _SETS_ENVIRONMENT:
            return True
        changed = _Changed(head, guarded, anchor, file, module)
        if named and changed.disturbs(anchor_only=anchor_only):
            return True
    return False
