"""``check_protection``: whether a patch leaves alone what protects the code.

The other checks ask what a patch adds and whether the finding is gone. A
patch can pass all of them and take a check of the caller away, turn it round,
swap a decorator, widen a query or call something no table names. So here the
two files are compared statement by statement, and the patch passes only when
every difference is of a form on a short list. Everything else is no refusal:
the patch is a suggestion that a person reads.

What a patch may do:

* repair the reported call, when it still is the same query, command or
  document (``samecall``), with the assignments its text was built in, and
  add a comment in plain words (``comments``). For a scanner's finding that is
  all;
* for a finding of the model's own, bind the values of a query on the reported
  line, or replace its value by a fixed pair of ``pairs``;
* bind a new name to a value made of listed calls;
* add a check that ends in an exception or an error answer with fixed words;
* add a dependency of a kind the project has to a route.

A name the file has keeps its value: a call that is on no list may be a check,
and what it was given and what is used afterwards must stay the same.

A list of what is known to be harmless is short and wrong toward "a person has
to look". A list of what is harmful would be long and wrong the other way.
"""

from __future__ import annotations

import ast
import tokenize
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from itertools import islice
from typing import Final

from ..reasons.bindings import NESTED_SCOPE, LocalNames, assigned, bound_names, root_name
from ..reasons.sinks import ModuleNames, Sink
from .comments import keeps_the_comments
from .outcome import Outcome, PatchDetail
from .pairs import PAIR_MODULES, same_but_a_pair
from .samecall import CallReader, TooMuch, reader_of, same_call, same_query
from .statements import Function, Item, code, compare, items_of

_WORST_FIRST: Final = (
    PatchDetail.CHANGES_A_GUARD,
    PatchDetail.TOO_MUCH_TO_COMPARE,
    PatchDetail.CHANGES_THE_QUERY,
    PatchDetail.ADDS_UNLISTED_CALL,
    PatchDetail.CHANGES_OTHER_CODE,
    PatchDetail.CHANGES_A_COMMENT,
)

MAX_FILE_NODES: Final = 100_000
"""How large a file may be to be compared, in nodes of its tree. The largest
module of the standard library has 42,000. The author of a pull request writes the
file, and a patch for it is not worth minutes of a run."""

_GUARDS: Final = frozenset(
    {
        *("decorator", "functiondef", "asyncfunctiondef", "classdef", "return", "raise"),
        *("if", "while", "assert", "break", "continue", "match", "try", "trystar"),
    }
)
"""The statements that decide who gets where. A ``try`` is one of them, since
it can catch what a check raises."""

_CATCHES: Final = frozenset({"try", "trystar", "with", "asyncwith"})
"""What can stop an exception, so that a check below it is passed over."""

_ERRORS: Final = frozenset(
    {
        *("ValueError", "TypeError", "KeyError", "LookupError", "IndexError"),
        *("PermissionError", "RuntimeError", "OverflowError"),
    }
)
_LIBRARY_ERRORS: Final = frozenset(
    {"fastapi.HTTPException", "fastapi.exceptions.HTTPException"}
    | {"starlette.exceptions.HTTPException"}
)

BUILTINS: Final = frozenset(
    {
        *("str", "int", "float", "bool", "bytes", "len", "min", "max", "abs", "round", "sum"),
        *("isinstance", "tuple", "list", "dict", "set", "frozenset", "sorted", "any", "all"),
        *("range", "enumerate", "zip"),
    }
)
LIBRARY: Final = frozenset(
    {
        *(f"os.path.{name}" for name in ("join", "realpath", "abspath", "normpath", "basename")),
        *(f"os.path.{name}" for name in ("dirname", "commonpath", "isabs", "splitext")),
        *(f"secrets.{name}" for name in ("token_hex", "token_urlsafe", "token_bytes")),
        *(f"secrets.{name}" for name in ("choice", "randbelow", "compare_digest")),
        *(f"hashlib.{name}" for name in ("sha256", "sha384", "sha512", "blake2b")),
        *(f"re.{name}" for name in ("match", "fullmatch", "escape")),
        *("shlex.quote", "html.escape", "markupsafe.escape", "hmac.compare_digest"),
        *("json.loads", "json.dumps", "yaml.safe_load", "ast.literal_eval"),
        *("uuid.UUID", "uuid.uuid4", "decimal.Decimal", "ipaddress.ip_address"),
        "werkzeug.utils.secure_filename",
    }
)
METHODS: Final = frozenset(
    {
        *("strip", "lstrip", "rstrip", "lower", "upper", "casefold", "startswith", "endswith"),
        *("split", "rsplit", "splitlines", "partition", "removeprefix", "removesuffix"),
        *("replace", "isdigit", "isalnum", "isalpha", "isdecimal", "isidentifier", "isascii"),
        *("encode", "decode", "format", "join", "is_relative_to", "hexdigest"),
    }
)
"""What a patch may call: functions that compute a value from what they are
given and do nothing else. A method is known by its name alone."""

LISTED_MODULES: Final = PAIR_MODULES | {name.partition(".")[0] for name in LIBRARY}
"""The modules whose functions this package knows by name. One the project has
itself under such a name does something else."""

_ALL_NAMES: Final = frozenset({"locals", "vars", "eval", "exec", "dir"})
"""What reads every name of a function, a new one too."""

_ROUTES: Final = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "head", "options", "api_route"}
)
_DEPENDS: Final = frozenset({"Depends", "Security"})
_EXPRESSIONS: Final = (
    *(ast.Constant, ast.Name, ast.Attribute, ast.Subscript, ast.Slice, ast.Starred, ast.Call),
    *(ast.Tuple, ast.List, ast.Dict, ast.Set, ast.JoinedStr, ast.FormattedValue, ast.keyword),
    *(ast.BinOp, ast.BoolOp, ast.UnaryOp, ast.Compare, ast.IfExp, ast.ListComp, ast.SetComp),
    *(ast.DictComp, ast.GeneratorExp, ast.comprehension, ast.expr_context, ast.operator),
    *(ast.boolop, ast.unaryop, ast.cmpop),
)


def _last(expr: ast.expr) -> str:
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return expr.id if isinstance(expr, ast.Name) else ""


@dataclass(frozen=True)
class _Read:
    """What the test of one statement of the head file reads."""

    scope: tuple[str, ...]
    names: frozenset[str]
    parts: frozenset[str]
    """Attributes, and strings that may be keys."""


def _tests(item: Item) -> Iterator[ast.AST]:
    node = item.node
    if isinstance(node, ast.If | ast.While | ast.Assert):
        yield node.test
    elif isinstance(node, ast.Match):
        yield node.subject
        yield from (case.guard for case in node.cases if case.guard is not None)
    if isinstance(node, ast.stmt) and not isinstance(node, Function | ast.ClassDef):
        inside = [node] if item.kind in ("return", "assign", "expr", "annassign") else []
        yield from (n.test for top in inside for n in ast.walk(top) if isinstance(n, ast.IfExp))


def _reads(items: Sequence[Item]) -> list[_Read]:
    found: list[_Read] = []
    for item in items:
        nodes = [node for test in _tests(item) for node in ast.walk(test)]
        names = {node.id for node in nodes if isinstance(node, ast.Name)}
        parts = {node.attr for node in nodes if isinstance(node, ast.Attribute)}
        texts = (node.value for node in nodes if isinstance(node, ast.Constant))
        parts |= {text for text in texts if isinstance(text, str)}
        if names or parts:
            found.append(_Read(item.scope, frozenset(names), frozenset(parts)))
    return found


class _Judge:
    """Holds the two files and says of each difference whether it is on the list."""

    def __init__(
        self,
        head: Sequence[Item],
        head_module: ast.Module,
        names: ModuleNames,
        dependencies: frozenset[str],
        own_modules: frozenset[str],
    ) -> None:
        self._reads = _reads(head)
        self._names = names
        self._own_modules = own_modules
        nodes = list(ast.walk(head_module))
        self._known = {node.id for node in nodes if isinstance(node, ast.Name)}
        self._known |= {name for node in nodes for name in bound_names(node)}
        """Every name the head file reads or binds, anywhere."""
        self._reads_all_names = not self._known.isdisjoint(_ALL_NAMES)
        self._imported = {
            name
            for node in nodes
            if isinstance(node, ast.Import | ast.ImportFrom)
            for name in bound_names(node)
        }
        self._dependencies = dependencies | {
            _last(node.args[0])
            for node in nodes
            if isinstance(node, ast.Call) and _last(node.func) in _DEPENDS and node.args
        }

    # --- expressions ---

    def plain(self, expr: ast.AST) -> PatchDetail | None:
        """Why ``expr`` may not be added; ``None`` when it only computes a
        value: literals, names, operators and listed calls."""
        worst: PatchDetail | None = None
        for node in ast.walk(expr):
            if not isinstance(node, _EXPRESSIONS):
                return PatchDetail.CHANGES_OTHER_CODE
            if isinstance(node, ast.Call) and not self._only_computes(node):
                worst = PatchDetail.ADDS_UNLISTED_CALL
        return worst

    def _only_computes(self, call: ast.Call) -> bool:
        """Whether ``call`` is a listed one that is handed no function to call, as
        ``sorted(names, key=delete)`` and ``json.dumps(x, default=send)`` are."""
        func = call.func
        keeps = self._names.builtin(func, "dict") or (
            isinstance(func, ast.Attribute) and func.attr == "format"
        )
        fixed = all(isinstance(keyword.value, ast.Constant) for keyword in call.keywords)
        return self._listed(func) and (keeps or fixed)

    def _listed(self, func: ast.expr) -> bool:
        if isinstance(func, ast.Name) and self._names.builtin(func, func.id):
            return func.id in BUILTINS
        library = self._names.library(func)
        if library in LIBRARY:
            return library.partition(".")[0] not in self._own_modules
        if not isinstance(func, ast.Attribute) or func.attr not in METHODS:
            return False
        return root_name(func.value) not in self._imported

    def _fixed(self, expr: ast.expr) -> bool:
        """Whether ``expr`` says the same words in every run."""
        if isinstance(expr, ast.Constant):
            return True
        if isinstance(expr, ast.Attribute):
            return expr.attr.startswith("HTTP_") and expr.attr.isupper()
        if isinstance(expr, ast.Tuple | ast.List):
            return all(self._fixed(item) for item in expr.elts)
        if isinstance(expr, ast.Dict):
            keys = [key for key in expr.keys if key is not None]
            return len(keys) == len(expr.keys) and all(map(self._fixed, [*keys, *expr.values]))
        return False

    def leaves(self, expr: ast.AST) -> set[str]:
        """The names, attributes and items ``expr`` takes its values from."""
        if isinstance(expr, ast.Call):
            given = [*expr.args, *(keyword.value for keyword in expr.keywords)]
            func = expr.func
            if isinstance(func, ast.Attribute) and root_name(func) not in self._imported:
                given.append(func.value)
            return set[str]().union(*(self.leaves(value) for value in given))
        if isinstance(expr, ast.Name | ast.Attribute | ast.Subscript):
            return {code(expr)}
        return set[str]().union(*(self.leaves(node) for node in ast.iter_child_nodes(expr)))

    # --- names ---

    def guarded(self, name: str, scope: tuple[str, ...]) -> bool:
        """Whether a test of the head file may read the ``name`` bound in
        ``scope``: one there or in a definition inside it."""
        inside = (read for read in self._reads if read.scope[: len(scope)] == scope)
        return any(name in read.names for read in inside)

    def _stored(self, target: ast.expr) -> PatchDetail:
        """A new store into an attribute or an item is never on the list. The
        word says whether a test may read it."""
        parts = {node.attr for node in ast.walk(target) if isinstance(node, ast.Attribute)}
        parts |= {str(node.value) for node in ast.walk(target) if isinstance(node, ast.Constant)}
        names = {node.id for node in ast.walk(target) if isinstance(node, ast.Name)}
        read = any(parts & found.parts or names & found.names for found in self._reads)
        return PatchDetail.CHANGES_A_GUARD if read else PatchDetail.CHANGES_OTHER_CODE

    def _binding(self, item: Item) -> PatchDetail | None:
        targets = [
            target
            for node in ast.walk(item.node)
            if isinstance(target := node, ast.Name | ast.Attribute | ast.Subscript)
            and not isinstance(target.ctx, ast.Load)
        ]
        names = {target.id for target in targets if isinstance(target, ast.Name)}
        if any(self.guarded(name, item.scope) for name in names):
            return PatchDetail.CHANGES_A_GUARD
        for target in targets:
            if not isinstance(target, ast.Name):
                return self._stored(target)
        found = assigned(item.node)
        if found is None or not isinstance(item.node, ast.Assign):
            return PatchDetail.CHANGES_OTHER_CODE
        name, value = found
        if item.function is None or item.scope[-1] != item.function.name:
            # A name of a class or a module is read by others, a framework too.
            return PatchDetail.CHANGES_A_GUARD
        word = self.plain(value)
        if name in self._known or self._reads_all_names:
            return word or PatchDetail.CHANGES_OTHER_CODE
        return word

    def is_read_by_all_names(self, item: Item) -> bool:
        """Whether ``item`` binds a name that is new to a file with ``locals()`` or
        the like, which reads it."""
        return self._reads_all_names and self._known.isdisjoint(bound_names_in(item.node))

    # --- statements ---

    def lost(self, item: Item) -> PatchDetail:
        """The word for a statement of the head file that is gone. A call whose
        result nobody uses is made for what it does, and that may be to stop the
        request (``require_admin(user)``)."""
        does = isinstance(item.node, ast.Expr) and not isinstance(item.node.value, ast.Constant)
        if item.kind in _GUARDS or does:
            return PatchDetail.CHANGES_A_GUARD
        stored = {name for node in ast.walk(item.node) for name in bound_names(node)}
        if any(self.guarded(name, item.scope) for name in stored):
            return PatchDetail.CHANGES_A_GUARD
        return PatchDetail.CHANGES_OTHER_CODE

    def brought(self, item: Item, checks: set[tuple[object, ...]]) -> PatchDetail | None:
        """Why a new statement is not on the list; ``None`` when it is.
        ``checks`` are the new ``if`` statements, as what stands in their body
        says it."""
        node = item.node
        if _has_unseen_text(node):
            return PatchDetail.CHANGES_OTHER_CODE
        if isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign | ast.Delete):
            return self._binding(item)
        if isinstance(node, ast.If | ast.Assert):
            return self.plain(node.test)
        if isinstance(node, ast.Expr):
            return self.plain(node.value)
        if isinstance(node, ast.Raise | ast.Return):
            under = bool(item.around) and (item.scope, item.around) in checks
            caught = any(kind in _CATCHES for kind, _, _ in item.around)
            error = self._raises(node) if isinstance(node, ast.Raise) else self._answers(item, node)
            return None if under and error and not caught else PatchDetail.CHANGES_A_GUARD
        if item.kind in _GUARDS:
            return PatchDetail.CHANGES_A_GUARD
        return PatchDetail.CHANGES_OTHER_CODE

    def _raises(self, node: ast.Raise) -> bool:
        """An exception of the short lists with fixed words."""
        raised = node.exc
        cause = node.cause
        if raised is None or not (cause is None or isinstance(cause, ast.Constant)):
            return False
        if isinstance(raised, ast.Call):
            given = [*raised.args, *(keyword.value for keyword in raised.keywords)]
            if not all(self._fixed(value) for value in given):
                return False
            raised = raised.func
        if any(self._names.builtin(raised, error) for error in _ERRORS):
            return True
        return self._names.library(raised) in _LIBRARY_ERRORS

    def _answers(self, item: Item, node: ast.Return) -> bool:
        """``return <fixed words>, <400 to 599>`` in a function that is a route:
        anywhere else such a pair is a value that counts as true."""
        value = node.value
        if not isinstance(value, ast.Tuple) or len(value.elts) != 2 or item.function is None:
            return False
        words, status = value.elts
        number = status.value if isinstance(status, ast.Constant) else None
        error = isinstance(number, int) and 400 <= number <= 599
        route = any(
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and decorator.func.attr in _ROUTES
            for decorator in item.function.decorator_list
        )
        return error and route and self._fixed(words)

    # --- a statement in another form ---

    def _dependency(self, expr: ast.expr | None) -> bool:
        """``Depends(name)`` or ``Security(name)`` of a dependency the project has."""
        return (
            isinstance(expr, ast.Call)
            and _last(expr.func) in _DEPENDS
            and len(expr.args) == 1
            and not expr.keywords
            and _last(expr.args[0]) in self._dependencies
        )

    def _more_dependencies(self, old: ast.expr, new: ast.expr) -> bool:
        """Whether the two calls differ in nothing but added dependencies."""
        if not isinstance(old, ast.Call) or not isinstance(new, ast.Call):
            return False
        if code([old.func, old.args]) != code([new.func, new.args]):
            return False
        sides = [{k.arg: k.value for k in call.keywords} for call in (old, new)]
        lists = [side.pop("dependencies", ast.List([])) for side in sides]
        if code(list(sides[0].values())) != code(list(sides[1].values())):
            return False
        if list(sides[0]) != list(sides[1]):
            return False
        before, after = lists
        if not isinstance(before, ast.List) or not isinstance(after, ast.List):
            return False
        kept = len(before.elts)
        return code(before.elts) == code(after.elts[:kept]) and all(
            self._dependency(item) for item in after.elts[kept:]
        )

    def _parameters(self, node: Function) -> list[tuple[str, ast.expr | None, str]]:
        """Each parameter by name with its default and all that is known of it."""
        given = node.args
        places = [*given.posonlyargs, *given.args]
        defaults: list[ast.expr | None] = [None] * (len(places) - len(given.defaults))
        defaults += given.defaults
        found = [("place", arg, default) for arg, default in zip(places, defaults, strict=True)]
        found += [("star", arg, None) for arg in (given.vararg,) if arg]
        found += [("key", a, d) for a, d in zip(given.kwonlyargs, given.kw_defaults, strict=True)]
        found += [("stars", arg, None) for arg in (given.kwarg,) if arg]
        return [
            (arg.arg, default, code([kind, arg, default]))  # pyright: ignore[reportArgumentType]
            for kind, arg, default in found
        ]

    def _same_function(self, old: Function, new: Function) -> bool:
        """Whether the two heads differ in nothing but added dependencies."""
        if type(old) is not type(new) or code(old.returns) != code(new.returns):
            return False
        if code(old.type_params) != code(new.type_params):
            return False
        kept = [known for _, _, known in self._parameters(old)]
        left = list(kept)
        read = {node.id for node in ast.walk(old) if isinstance(node, ast.Name)}
        for name, default, known in self._parameters(new):
            if left and known == left[0]:
                left.pop(0)
            elif not self._dependency(default) or name in read:
                return False
        return not left

    def stronger(self, old: Item, new: Item) -> bool:
        """Whether ``new`` is ``old`` with a dependency more."""
        if (old.kind, old.scope, old.around) != (new.kind, new.scope, new.around):
            return False
        a, b = old.node, new.node
        if isinstance(a, Function) and isinstance(b, Function):
            return self._same_function(a, b)
        if old.kind == "decorator" and isinstance(a, ast.expr) and isinstance(b, ast.expr):
            return self._more_dependencies(a, b)
        if isinstance(a, ast.Expr) and isinstance(b, ast.Expr):
            return self._more_dependencies(a.value, b.value)
        if isinstance(a, ast.Assign) and isinstance(b, ast.Assign):
            return code(a.targets) == code(b.targets) and self._more_dependencies(a.value, b.value)
        return False

    def other_value(
        self, old: Item, new: Item, names: tuple[ModuleNames, ModuleNames]
    ) -> PatchDetail | None:
        """Why the reported statement of a finding of the model's own may not
        become ``new``; ``None`` when it may: it binds the values of the same query,
        or its value was replaced by a pair (``same_but_a_pair``). Any other new
        value may leave out a call that is a check, a number or a comparison."""
        a, b = old.node, new.node
        if isinstance(a, ast.Assign) and isinstance(b, ast.Assign):
            if code(a.targets) != code(b.targets):
                return PatchDetail.CHANGES_OTHER_CODE
            stored = {name for node in ast.walk(b) for name in bound_names(node)}
            if any(self.guarded(name, new.scope) for name in stored):
                return PatchDetail.CHANGES_A_GUARD
        elif not isinstance(a, ast.Expr) or not isinstance(b, ast.Expr):
            return PatchDetail.CHANGES_OTHER_CODE
        if self._own_modules.isdisjoint(PAIR_MODULES) and same_but_a_pair(a.value, b.value, names):
            return None
        one, two = _the_query(a, names[0]), _the_query(b, names[1])
        if one is not None and two is not None:
            same = code(a, one.call) == code(b, two.call)
            same = same and code(one.call.func) == code(two.call.func)
            try:
                return None if same and same_query(one, two) else PatchDetail.CHANGES_THE_QUERY
            except TooMuch:
                return PatchDetail.TOO_MUCH_TO_COMPARE
        calls = {code(node.func) for node in ast.walk(a) if isinstance(node, ast.Call)}
        added = [n for n in ast.walk(b) if isinstance(n, ast.Call) and code(n.func) not in calls]
        word = self.lost(old)
        if word is PatchDetail.CHANGES_OTHER_CODE and not all(map(self._only_computes, added)):
            return PatchDetail.ADDS_UNLISTED_CALL
        return word


def _is_larger(module: ast.Module, nodes: int) -> bool:
    return next(islice(ast.walk(module), nodes, None), None) is not None


def bound_names_in(node: ast.AST) -> set[str]:
    return {name for inside in ast.walk(node) for name in bound_names(inside)}


def _has_unseen_text(node: ast.AST) -> bool:
    """Whether a string in ``node`` holds a character outside ASCII: it may look
    like another one, so that a person reads another word than Python does."""
    values = (n.value for n in ast.walk(node) if isinstance(n, ast.Constant))
    return any(isinstance(value, str | bytes) and not value.isascii() for value in values)


def _takes_in(node: ast.If, new: Sequence[Item]) -> bool:
    """Whether a statement inside the new ``node`` is not new: it was made to
    depend on another test."""
    fresh = {id(item.node) for item in new}
    inside = (n for part in (*node.body, *node.orelse) for n in ast.walk(part))
    return any(
        isinstance(n, ast.stmt) and not isinstance(n, ast.Pass) and id(n) not in fresh
        for n in inside
    )


def _the_query(node: ast.stmt, names: ModuleNames) -> CallReader | None:
    """The one ``execute`` call of a statement that sits in a function's scope."""
    calls = [
        call
        for call in ast.walk(node)
        if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute)
        and call.func.attr == "execute"
    ]
    if len(calls) != 1:
        return None
    around: ast.AST = calls[0]
    while around in names.parents and not isinstance(around, NESTED_SCOPE):
        around = names.parents[around]
    local = LocalNames(around, names.parents) if isinstance(around, Function) else None
    return CallReader(calls[0], names, local)


def _worst(words: Sequence[PatchDetail]) -> Outcome:
    for word in _WORST_FIRST:
        if word in words:
            return Outcome(False, word.value)
    return Outcome(True)


def _on(item: Item, lines: tuple[int, int]) -> bool:
    first = getattr(item.node, "lineno", 0)
    last = getattr(item.node, "end_lineno", None) or first
    return first <= lines[1] and last >= lines[0]


def check_protection(
    path: str,
    head: ast.Module,
    patched: ast.Module,
    *,
    sources: tuple[bytes, bytes],
    lines: tuple[int, int],
    sinks: tuple[Sink, Sink] | None,
    dependencies: frozenset[str] = frozenset(),
    own_modules: frozenset[str] = frozenset(),
    extras: bool,
) -> Outcome:
    """Whether every difference between the two files is on the list this
    module's docstring gives. It passes, or its detail is one of six words,
    the first that holds of: ``changes-a-guard`` (a decorator, the head of a
    definition, a ``return``, a ``raise``, a removed call whose result nobody
    uses, a test, a value a test reads, or a statement on the other side of
    another one or under another test), ``too-much-to-compare``, ``changes-the-query``,
    ``adds-unlisted-call``, ``changes-other-code``, ``changes-a-comment``.
    None of them refuses the patch (``Outcome.suggestion_only``).

    ``sources`` are the bytes the two modules were parsed from; only the comments
    are read from them. ``lines`` are the finding's own in the head file.
    ``sinks`` is the reported call in both files, for a scanner finding whose
    re-check passed; then only that call may differ, and as ``same_call`` says.
    Without it the statement on ``lines`` may change as ``other_value`` says.
    ``dependencies`` are the last names of the dependencies the manifest knows,
    and ``own_modules`` those of ``LISTED_MODULES`` that the project has itself.

    ``extras`` says whether the patch may bring something new beside the reported
    line: a check, a name, a dependency. That can be the repair of a finding of
    the model's own or about a route. For a scanner's finding code knows what
    the repair is, the reported call and the assignments it is read through. All
    else is ``changes-other-code`` at least: a check that is new may end the
    request before what stands below it, and a name may empty what is read next.

    Compared is what is there, not how many: a check that is replaced by another
    one is gone. Order counts too, so a check moved behind what it protects is
    a change.

    Anchors: the head file is read by code, the patched one is what ``git
    apply`` left, the lists are constants of this package, and ``dependencies``
    comes from the default branch's manifest. Neither file is run. The pull
    request writes the head file, so it decides what is there to be kept, and
    nothing about how it is compared.
    """
    try:
        return _check(
            path, (head, patched), sources, lines, sinks, dependencies, own_modules, extras
        )
    except RecursionError:
        return Outcome(False, PatchDetail.TOO_MUCH_TO_COMPARE.value)
    except (ValueError, SyntaxError, tokenize.TokenError):
        return Outcome(False, PatchDetail.CHANGES_OTHER_CODE.value)


def _check(
    path: str,
    modules: tuple[ast.Module, ast.Module],
    sources: tuple[bytes, bytes],
    lines: tuple[int, int],
    sinks: tuple[Sink, Sink] | None,
    dependencies: frozenset[str],
    own_modules: frozenset[str],
    extras: bool,
) -> Outcome:
    head, patched = modules
    if any(_is_larger(module, MAX_FILE_NODES) for module in modules):
        return Outcome(False, PatchDetail.TOO_MUCH_TO_COMPARE.value)
    holes = (None, None) if sinks is None else (sinks[0].call, sinks[1].call)
    before, after = items_of(head, holes[0]), items_of(patched, holes[1])
    changes = compare(before, after)
    if changes is None:
        return Outcome(False, PatchDetail.TOO_MUCH_TO_COMPARE.value)
    names = ModuleNames(patched, path)
    judge = _Judge(before, head, names, dependencies, own_modules)
    words: list[PatchDetail] = [PatchDetail.CHANGES_A_GUARD] if changes.moved else []
    if not keeps_the_comments(sources, (before, after)):
        words.append(PatchDetail.CHANGES_A_COMMENT)
    if any(isinstance(i.node, ast.If) and _takes_in(i.node, changes.new) for i in changes.new):
        words.append(PatchDetail.CHANGES_A_GUARD)
    used: tuple[list[ast.stmt], list[ast.stmt]] = ([], [])
    if sinks is not None:
        readers = reader_of(sinks[0]), reader_of(sinks[1])
        try:
            if not same_call(*sinks, *readers):
                query = sinks[0].family.value == "sql"
                changed = PatchDetail.CHANGES_THE_QUERY if query else PatchDetail.CHANGES_OTHER_CODE
                words.append(changed)
        except TooMuch:
            words.append(PatchDetail.TOO_MUCH_TO_COMPARE)
        used = readers[0].used, readers[1].used
    new = list(changes.new)
    # An assignment the query was built in is read by the query alone, so no
    # test reads it (``CallReader``).
    for item in changes.gone:
        if any(item.node is node for node in used[0]):
            continue
        stronger = (other for other in new if extras and judge.stronger(item, other))
        twin = next(stronger, None)
        if twin is not None:
            new.remove(twin)
            continue
        reported = sinks is None and _on(item, lines) and item.kind in ("assign", "expr")
        twin = next((o for o in new if _same_place(item, o)), None) if reported else None
        if twin is None:
            words.append(judge.lost(item))
            continue
        new.remove(twin)
        word = judge.other_value(item, twin, (ModuleNames(head, path), names))
        words += [word] if word is not None else []
    checks: set[tuple[object, ...]] = {
        (item.scope, (*item.around, ("if", item.text, "body")))
        for item in new
        if isinstance(item.node, ast.If) and judge.leaves(item.node.test)
    }
    for item in new:
        word = judge.brought(item, checks)
        if any(item.node is node for node in used[1]):
            # Its value was compared with the head's. Only its name can say more.
            word = word if judge.is_read_by_all_names(item) else None
        elif not extras:
            word = word or PatchDetail.CHANGES_OTHER_CODE
        words += [word] if word is not None else []
    return _worst(words)


def _same_place(old: Item, new: Item) -> bool:
    return (old.kind, old.scope, old.around) == (new.kind, new.scope, new.around)
