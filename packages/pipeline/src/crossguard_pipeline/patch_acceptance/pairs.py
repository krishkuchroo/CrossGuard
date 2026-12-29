"""The calls that may be replaced by another one: fixed pairs, each with the
reason why nothing else changes.

A call that is gone was perhaps a check, and code cannot tell. So a call may
only become another one when the two are a pair of this module, and the rest of
the statement is as it was. The tables are constants of this package.

For the reported call of a scanner finding (``twin_of``, the safe twin):

* ``yaml.load(x)`` to ``yaml.safe_load(x)``: by PyYAML's documentation the same
  as ``yaml.load(x, Loader=yaml.SafeLoader)``. The loader before was none or
  one of ``_FULL_LOADERS``, which read every plain document as the safe one
  does;
* ``eval(x)`` to ``ast.literal_eval(x)``: a literal has the same value, and
  anything else raises. ``eval`` was given nothing but ``x``.

For the reported line of the model's own findings (``same_but_a_pair``):

* a request over the network that gets a time limit a person would wait for: the
  call is the same, and when the limit is reached it raises;
* a text made of one weak random number that becomes a random text of the
  library for secrets, with at least 16 bytes. Both are arbitrary text. A number
  from a range (``randint``) or a choice has a meaning, so it is no pair.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from ..conformance.pytree import PythonTree
from ..reasons.safe_api import registers_a_constructor
from ..reasons.sinks import (
    ENDING_WORDS,
    Callee,
    CalleeKind,
    ModuleNames,
    RowSource,
    Sink,
    SinkFamily,
    SinkRow,
    find_sink,
)
from .statements import code

MAX_SECONDS: Final = 300
"""The longest time limit that still is one."""
MIN_BYTES: Final = 16
MAX_BYTES: Final = 64

SAFE_LOAD: Final = "yaml.safe_load"
LITERAL_EVAL: Final = "ast.literal_eval"
_FULL_LOADERS: Final = frozenset(
    f"yaml.{name}"
    for name in ("Loader", "FullLoader", "UnsafeLoader", "CLoader", "CFullLoader", "CUnsafeLoader")
)


def _to(name: str, family: SinkFamily, keyword: str | None = None) -> SinkRow:
    callee = Callee(CalleeKind.LIBRARY, name, 0, keyword)
    return SinkRow(family, frozenset(), (callee,), RowSource.RULE_FILE)


_TWINS: Final[Mapping[tuple[CalleeKind, str], SinkRow]] = MappingProxyType(
    {
        (CalleeKind.LIBRARY, "yaml.load"): _to(SAFE_LOAD, SinkFamily.YAML, "stream"),
        (CalleeKind.BUILTIN, "eval"): _to(LITERAL_EVAL, SinkFamily.CODE_EVAL),
    }
)
"""For the callee of a reported call, the row that finds its safe twin."""

_LIMITED: Final = frozenset(
    {
        *(f"requests.{verb}" for verb in ("get", "post", "put", "patch", "delete", "head")),
        *("requests.options", "requests.request", "urllib.request.urlopen"),
    }
)
_WEAK: Final = frozenset({"random.random", "random.getrandbits"})
_STRONG: Final = frozenset({"secrets.token_hex", "secrets.token_urlsafe"})
PAIR_MODULES: Final = frozenset({"requests", "urllib", "random", "secrets"})


def _alone(call: ast.Call, argument: ast.expr) -> bool:
    """Whether ``argument`` is all the call is given."""
    given = [*call.args, *(keyword.value for keyword in call.keywords)]
    return len(given) == 1 and given[0] is argument


def reads_as_the_safe_loader(sink: Sink) -> bool:
    """Whether the loader of a ``yaml.load`` is one that a safe loader can stand
    in for: none, or one of the library's own that read a plain document alike.
    ``BaseLoader`` makes a text of every value, and a class of the project may do
    anything."""
    call = sink.call
    loaders = [*call.args[1:], *(k.value for k in call.keywords if k.arg == "Loader")]
    others = [k for k in call.keywords if k.arg not in ("Loader", "stream")]
    if others or len(loaders) > 1:
        return False
    return all(sink.names.library(loader) in _FULL_LOADERS for loader in loaders)


def are_twins(before: Sink, after: Sink) -> bool:
    """Whether ``after`` is the safe twin of ``before``, given the same."""
    row = _TWINS.get((before.callee.kind, before.callee.name))
    if row is None or after.callee not in row.callees:
        return False
    if before.family is SinkFamily.YAML:
        kept = reads_as_the_safe_loader(before)
    else:
        kept = _alone(before.call, before.argument)
    same = code(before.argument) == code(after.argument)
    starred = isinstance(before.argument, ast.Starred)
    return kept and same and not starred and _alone(after.call, after.argument)


def twin_of(before: Sink, module: ast.Module, path: str, mapped: tuple[int, int]) -> Sink | None:
    """The safe twin that stands in the patched ``module`` where the reported
    call ``before`` was: the one call of the twin's callee on the lines
    ``mapped``."""
    row = _TWINS.get((before.callee.kind, before.callee.name))
    if row is None:
        return None
    after = find_sink(module, path, mapped, row)
    return after if isinstance(after, Sink) and are_twins(before, after) else None


def ships_as_documented(twin: Sink, tree: PythonTree) -> bool:
    """Whether no module of ``tree`` stands in for the library of ``twin`` or
    adds a constructor to YAML's safe loader (as ``safe_api_variant``), and the
    file itself names nothing through which it could change the library
    (``ENDING_WORDS``)."""
    if twin.names.words & ENDING_WORDS:
        return False
    library = twin.callee.name.partition(".")[0]
    if tree.modules_for((library,)):
        return False
    return library != "yaml" or not registers_a_constructor(tree)


def is_a_limit(value: ast.expr) -> bool:
    """A number of seconds above 0 and at most ``MAX_SECONDS``."""
    if not isinstance(value, ast.Constant) or type(value.value) not in (int, float):
        return False
    return isinstance(value.value, int | float) and 0 < value.value <= MAX_SECONDS


def _limited(old: ast.Call, new: ast.Call, names: tuple[ModuleNames, ModuleNames]) -> bool:
    """Whether ``new`` is the request ``old`` with a time limit added."""
    if names[0].library(old.func) not in _LIMITED or names[1].library(new.func) not in _LIMITED:
        return False
    limits = [k for k in new.keywords if k.arg == "timeout"]
    if len(limits) != 1 or any(k.arg in ("timeout", None) for k in old.keywords):
        return False
    others = [k for k in new.keywords if k is not limits[0]]
    same = code([old.func, old.args, old.keywords]) == code([new.func, new.args, others])
    return same and is_a_limit(limits[0].value)


def _strong(old: ast.Call, new: ast.Call, names: tuple[ModuleNames, ModuleNames]) -> bool:
    """Whether ``str(<weak random number>)`` became a text of ``secrets``."""
    if not names[0].builtin(old.func, "str") or len(old.args) != 1 or old.keywords:
        return False
    drawn = old.args[0]
    if not isinstance(drawn, ast.Call):
        return False
    # ``library`` never names ``random.random``: the package's own name is looked up in it.
    source = names[0].imported(drawn.func)
    if source is None or source.relative or source.name not in _WEAK:
        return False
    if drawn.keywords or not all(isinstance(arg, ast.Constant) for arg in drawn.args):
        return False
    if names[1].library(new.func) not in _STRONG or new.keywords or len(new.args) > 1:
        return False
    sizes = [arg.value if isinstance(arg, ast.Constant) else None for arg in new.args]
    return all(type(size) is int and MIN_BYTES <= size <= MAX_BYTES for size in sizes)


def same_but_a_pair(old: ast.expr, new: ast.expr, names: tuple[ModuleNames, ModuleNames]) -> bool:
    """Whether the whole value ``old`` became ``new`` by a pair of the model's
    own findings."""
    if not isinstance(old, ast.Call) or not isinstance(new, ast.Call):
        return False
    if any(side.words & ENDING_WORDS for side in names):
        return False
    return _limited(old, new, names) or _strong(old, new, names)
