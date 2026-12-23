"""What makes a model-written proof usable, as code (spec 5.1 ``ProofTest``).

A proof is one new test file. ``proof_refusal`` says whether one may be
handed on, by rules that can only refuse: where the file may be, and what
its source may define. A proof that fails a rule is dropped and counted; it
is never repaired.

The rules are for a test that uses only the fixtures the manifest names, in
a new file on a test surface, and that changes nothing about how tests are
found or run. They are not an isolation: nothing here runs the test or keeps
it from doing harm when it runs. The patch sandbox runs it, without network.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from enum import StrEnum
from pathlib import Path
from typing import Final

from crossguard_contracts import ProofTest, SurfaceClass, match_any

from ..analysis.pysource import parse_module
from ..patch_acceptance import tables
from ..scanning.fs import PathKind, classify_path, validate_repo_path
from ..types import ReviewContext
from .validate import MAX_PROOF_SOURCE_BYTES

_PATH: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\.py", re.ASCII)
_MAX_PATH_CHARS: Final = 255

_INIT: Final = "__init__.py"

STARTUP_NAMES: Final = frozenset(
    {name for name in tables.STARTUP_FILE_NAMES if name.endswith(".py")} | {_INIT}
)
"""Base names, case-folded, that a proof may not have: a file of that name is
read when tests are collected, when the interpreter starts or when a package
is imported. There is one table: these are the names of the start-up and
configuration list for patches (``patch_acceptance.tables.STARTUP_FILE_NAMES``)
that end in ``.py``, which is all a proof's path can be, and ``__init__.py``,
which that package refuses for a patch by a rule of its own."""

RUNNER_SHADOW_NAMES: Final = tables.RUNNER_SHADOW_NAMES
"""First path segments, case-folded and without ``.py``, that would stand in
front of the test runner or one of its own imports. The same object as the
patch tables' list."""

_FIXTURE_NAMES: Final = frozenset({"fixture", "yield_fixture", "usefixtures"})
_PLUGINS_NAME: Final = "pytest_plugins"
_HOOK_PREFIX: Final = "pytest_"
_CONFTEST: Final = "conftest"
_FUNCTIONS: Final = (ast.FunctionDef, ast.AsyncFunctionDef)


class ProofDrop(StrEnum):
    """Why a proof is not handed on. Code writes every value; none holds text of a proof."""

    EXISTS_AT_HEAD = "exists-at-head"
    """Something is at the path in the head checkout, or there is no head checkout."""
    EXISTS_ON_DEFAULT_BRANCH = "exists-on-default-branch"
    NOT_TEST_SURFACE = "not-test-surface"
    """Not on a ``test`` surface, no manifest, or a path code cannot place."""
    PROTECTED_PATH = "protected-path"
    SECRET_PATH = "secret-path"
    APPROVAL_PATH = "approval-path"
    STARTUP_FILE = "startup-file"
    TOO_LARGE = "too-large"
    NOT_PYTHON = "not-python"
    """Not UTF-8, not parsed, or a source code could not walk."""
    NO_TEST_FUNCTION = "no-test-function"
    PARAMETER_NOT_A_FIXTURE = "parameter-not-a-fixture"
    DEFINES_FIXTURE = "defines-fixture"
    DEFINES_HOOK = "defines-hook"
    DECLARES_PLUGINS = "declares-plugins"


_SOURCE_ORDER: Final = (
    ProofDrop.PARAMETER_NOT_A_FIXTURE,
    ProofDrop.DEFINES_FIXTURE,
    ProofDrop.DEFINES_HOOK,
    ProofDrop.DECLARES_PLUGINS,
)


def _exists(root: Path, path: str) -> bool:
    """Whether anything is at ``path``: a file, a directory, a symlink, or a
    parent that is not a directory. The walk follows no symlink."""
    return classify_path(root, path) is not PathKind.MISSING


def _path_refusal(path: str, ctx: ReviewContext) -> ProofDrop | None:
    if len(path) > _MAX_PATH_CHARS or not _PATH.fullmatch(path) or not validate_repo_path(path):
        return ProofDrop.NOT_TEST_SURFACE
    if ctx.head_dir is None or _exists(ctx.head_dir, path):
        return ProofDrop.EXISTS_AT_HEAD
    if ctx.default_branch_dir is not None and _exists(ctx.default_branch_dir, path):
        return ProofDrop.EXISTS_ON_DEFAULT_BRANCH
    manifest = ctx.manifest
    if manifest is None or manifest.surface_for(path) is not SurfaceClass.TEST:
        return ProofDrop.NOT_TEST_SURFACE
    if manifest.is_protected(path):
        return ProofDrop.PROTECTED_PATH
    if match_any(manifest.secret_paths, path):
        return ProofDrop.SECRET_PATH
    if match_any(manifest.human_approval_paths, path):
        return ProofDrop.APPROVAL_PATH
    segments = path.split("/")
    if segments[-1].casefold() in STARTUP_NAMES:
        return ProofDrop.STARTUP_FILE
    if segments[0].casefold().removesuffix(".py") in RUNNER_SHADOW_NAMES:
        return ProofDrop.STARTUP_FILE
    return None


def _has_test(tree: ast.Module) -> bool:
    """A function ``test_*`` at module level, or a method ``test_*`` directly
    in a module-level class ``Test*``."""
    for node in tree.body:
        if isinstance(node, _FUNCTIONS) and node.name.startswith("test_"):
            return True
        if isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for member in node.body:
                if isinstance(member, _FUNCTIONS) and member.name.startswith("test_"):
                    return True
    return False


def _parameters(arguments: ast.arguments, *, method: bool) -> list[str]:
    """Every parameter name, ``*args`` and ``**kwargs`` included; for a method
    without ``self`` when that is its first parameter."""
    positional = [arg.arg for arg in (*arguments.posonlyargs, *arguments.args)]
    if method and positional[:1] == ["self"]:
        positional = positional[1:]
    rest = [arg.arg for arg in arguments.kwonlyargs]
    rest.extend(arg.arg for arg in (arguments.vararg, arguments.kwarg) if arg is not None)
    return positional + rest


def _bound(node: ast.AST) -> Iterator[str]:
    """The names ``node`` itself binds in its scope."""
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        yield node.name
    elif isinstance(node, ast.Name):
        if not isinstance(node.ctx, ast.Load):
            yield node.id
    elif isinstance(node, ast.Import):
        for alias in node.names:
            yield alias.asname or alias.name.split(".")[0]
    elif isinstance(node, ast.ImportFrom):
        for alias in node.names:
            yield alias.asname or alias.name
    elif isinstance(node, ast.Global | ast.Nonlocal):
        yield from node.names
    elif isinstance(node, ast.ExceptHandler | ast.MatchAs | ast.MatchStar):
        if node.name is not None:
            yield node.name
    elif isinstance(node, ast.MatchMapping) and node.rest is not None:
        yield node.rest


def _used(node: ast.AST) -> Iterator[str]:
    """The names ``node`` itself spells, bound or read: a name, the last part
    of an attribute, every part of an import."""
    yield from _bound(node)
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, ast.Attribute):
        yield node.attr
    elif isinstance(node, ast.Import | ast.ImportFrom):
        for alias in node.names:
            yield from alias.name.split(".")
        if isinstance(node, ast.ImportFrom) and node.module:
            yield from node.module.split(".")
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value


def _imports_conftest(node: ast.AST) -> bool:
    """An import of a module whose last part is ``conftest``."""
    if isinstance(node, ast.Import):
        return any(alias.name.split(".")[-1] == _CONFTEST for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        module = (node.module or "").split(".")[-1]
        return module == _CONFTEST or any(alias.name == _CONFTEST for alias in node.names)
    return False


def _found(tree: ast.Module, fixtures: frozenset[str]) -> set[ProofDrop]:
    """Every source rule but the first three that the tree breaks.

    The tree is walked with an explicit stack, at any depth, so a deeply
    nested source does not reach the interpreter's recursion limit.
    """
    found: set[ProofDrop] = set()
    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    while stack:
        node, in_class = stack.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            method = in_class and not isinstance(node, ast.Lambda)
            if any(name not in fixtures for name in _parameters(node.args, method=method)):
                found.add(ProofDrop.PARAMETER_NOT_A_FIXTURE)
        if _imports_conftest(node):
            found.add(ProofDrop.DECLARES_PLUGINS)
        for name in _used(node):
            if name == _PLUGINS_NAME:
                found.add(ProofDrop.DECLARES_PLUGINS)
            elif name in _FIXTURE_NAMES and not isinstance(node, ast.Constant):
                found.add(ProofDrop.DEFINES_FIXTURE)
        for name in _bound(node):
            if name.startswith(_HOOK_PREFIX) and name != _PLUGINS_NAME:
                found.add(ProofDrop.DEFINES_HOOK)
        members = {id(member) for member in node.body} if isinstance(node, ast.ClassDef) else ()
        stack.extend((child, id(child) in members) for child in ast.iter_child_nodes(node))
    return found


def _source_refusal(source: str, fixtures: frozenset[str]) -> ProofDrop | None:
    data = source.encode("utf-8")
    if len(data) > MAX_PROOF_SOURCE_BYTES:
        return ProofDrop.TOO_LARGE
    tree = parse_module(data)
    if tree is None:
        return ProofDrop.NOT_PYTHON
    if not _has_test(tree):
        return ProofDrop.NO_TEST_FUNCTION
    found = _found(tree, fixtures)
    return next((drop for drop in _SOURCE_ORDER if drop in found), None)


def proof_refusal(proof: ProofTest, ctx: ReviewContext) -> ProofDrop | None:
    """Why ``proof`` may not be handed on; ``None`` when it may.

    The path rules come first, then the source rules; the first that applies,
    in the order of ``ProofDrop``, is returned.

    The path: it has the contract's shape; nothing is at it in the head
    checkout (a file, a directory, a symlink, or a parent that is no
    directory), and there is a head checkout; nothing is at it in the default
    branch's checkout, when there is one (the patch sandbox puts the default
    branch's tests back before it runs and refuses a proof file that is then
    present); it is on a ``test`` surface; it matches no protected file, no
    ``secret_paths`` and no ``human_approval_paths`` pattern; its base name is
    not in ``STARTUP_NAMES`` and its first segment not in
    ``RUNNER_SHADOW_NAMES``.

    The source: at most ``MAX_PROOF_SOURCE_BYTES`` of UTF-8; parsed from those
    bytes as the interpreter would read the file; at least one function
    ``test_*`` at module level or method ``test_*`` in a module-level class
    ``Test*``; every parameter of every function, method and lambda at any
    depth, ``*args`` and ``**kwargs`` included, is a fixture the manifest
    names, with ``self`` as the first parameter of a method the one
    exception (so with no fixture named, no parameter at all); no use of the
    names ``fixture``, ``yield_fixture`` or ``usefixtures``, as a name, an
    attribute or in an import; no binding of a name that starts with
    ``pytest_``; no use of the name ``pytest_plugins``, also as a string, and
    no import of a module whose last part is ``conftest``.

    Each of the two parts runs inside a guard that turns any exception into a
    refusal (``not-test-surface`` for the path, ``not-python`` for the
    source). The guard can only refuse, and this function never raises.

    Anchors: the surfaces, the protected, secret and approval patterns and the
    fixture names are those of the default branch's manifest, which the pull
    request cannot write; the two name lists are constants of this module;
    whether the path exists is read from the head and default-branch checkouts
    as the driver made them. The pull request can put a file at the path,
    which only makes the proof refused. Of the proof, the path and the source
    are read here to hold them to these rules; no text of either is returned.

    What the rules are not: they do not isolate the test, and they do not see
    a name that is built when the test runs. A proof that passes is still
    untrusted code that the patch sandbox runs. A proof is dropped, never
    repaired.
    """
    try:
        refusal = _path_refusal(proof.test_file, ctx)
    except Exception:
        return ProofDrop.NOT_TEST_SURFACE
    if refusal is not None:
        return refusal
    try:
        fixtures = frozenset(ctx.manifest.gate.proof.fixtures) if ctx.manifest else frozenset[str]()
        return _source_refusal(proof.test_source, fixtures)
    except Exception:
        return ProofDrop.NOT_PYTHON
