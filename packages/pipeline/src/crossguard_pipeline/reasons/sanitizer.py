"""``sanitized_by_trusted_function``: the value at the sink is directly the
result of a trust-anchor sanitizer that is unchanged from the default branch
(D-13)."""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from ..analysis.imports import module_parts
from ..conformance.anchors import anchor_state
from ..conformance.pytree import PythonTree, Symbol, resolve_in_module, resolve_qualified_name
from .options import plain_call
from .outcome import ReasonDetail
from .sinks import Sink
from .texts import scope_of
from .undisturbed import disturbed

if TYPE_CHECKING:
    from .dispatch import Trees


def _call_at_sink(sink: Sink) -> ast.Call | None:
    """The call whose result is the sink argument: the argument itself, or
    the one value of a name that the function binds once before the sink and
    reads nowhere but at the sink."""
    argument = sink.argument
    if isinstance(argument, ast.Call):
        return argument
    scope = scope_of(sink)
    if not isinstance(argument, ast.Name) or scope is None:
        return None
    bound = scope.names.bound(argument.id, sink.call)
    if bound is None or not isinstance(bound.value, ast.Call):
        return None
    return bound.value if len(scope.names.loads(argument.id)) == 1 else None


def _names(symbol_path: str | None, anchor: str) -> bool:
    """Whether the dotted name a call was imported under names the anchor: it
    is the anchor's qualified name or ends with it. A shorter path
    (``security.clean`` for the anchor ``app.security.clean``) may be another
    module where the code runs."""
    if symbol_path is None:
        return True
    return symbol_path == anchor or symbol_path.endswith("." + anchor)


def _callee(sink: Sink, call: ast.Call, head: PythonTree) -> tuple[Symbol, str | None] | None:
    """The definition of the head tree that ``call`` calls, and the dotted
    name it was imported under (None for a definition of the file itself)."""
    names = sink.names
    func = call.func
    imported = names.imported(func)
    if imported is not None:
        if not names.intact(imported.name):
            return None
        resolved = resolve_qualified_name(head, imported.name)
        return (resolved, imported.name) if isinstance(resolved, Symbol) else None
    if isinstance(func, ast.Name) and names.defined_once(func.id):
        resolved = resolve_in_module(head, names.file, (func.id,))
        return (resolved, None) if isinstance(resolved, Symbol) else None
    return None


def sanitized_by_trusted_function(sink: Sink, trees: Trees | None) -> ReasonDetail | None:
    """None when the value at the sink is directly the result of an unchanged
    trust-anchor sanitizer, else why not.

    The value: the sink argument when it is a call; or, when it is a name and
    the sink sits in a function's own scope, the call that function binds the
    name to exactly once, before the sink (``LocalNames.bound``), the name being
    read nowhere else in the function, so that nothing can change the value
    between the call and the sink. The sanitizer is called with one positional argument and
    nothing else, since an option can turn it off, and every other argument of
    the call at the sink is a harmless one (``options.plain_call``). A result
    that is joined with something else, wrapped in another call, or ignored is
    not that.

    The callee: a name the whole file binds exactly once, by an import
    directly in the module body, resolved in the head tree with
    ``resolve_qualified_name``; or a bare name the whole file binds exactly
    once, by a definition directly in the module body, resolved in the file
    itself. A parameter, a local variable, a method of an object and a second
    binding of the name are refused. The module that holds the definition
    must be the only file of the head tree with that module path.

    The anchor: the call is confirmed when its definition is the head
    definition of a name in ``trees.sanitizers``, the import names that
    anchor, and ``anchor_state`` says the anchor's module is the same in the
    head tree and the reference tree. When that anchor changed the answer is
    ``anchor-changed``. It is the same when something else in the pull request
    may change what the anchor does (``undisturbed.disturbed``): a module it
    imports, a file that sets something in it, a file that is loaded in its place.

    The kind: what makes a value safe in HTML does nothing in a shell. The
    call is confirmed only for a sink family ``trees.sanitizers`` gives for the
    anchor; for any other the answer is ``sanitizer-kind-not-stated``. When two
    names of the manifest are one definition, the families of both count.

    Anchors of this check: the sanitizer names come from the default branch's
    manifest. Whether an anchor changed is decided against the reference tree,
    which the pull request cannot write. The head tree, which the pull request
    writes, only says which definition the call reaches, and a definition the
    pull request changed is refused.

    Gap, with a strict expected-fail test: a module of the pull request that
    rebinds the anchor without naming its module in one piece is not seen.
    """
    if trees is None or trees.head is None:
        return ReasonDetail.NO_TREE
    if not trees.sanitizers or not plain_call(sink):
        return ReasonDetail.CANNOT_CONFIRM
    call = _call_at_sink(sink)
    if call is None or len(call.args) != 1 or call.keywords:
        return ReasonDetail.CANNOT_CONFIRM
    if isinstance(call.args[0], ast.Starred):
        return ReasonDetail.CANNOT_CONFIRM
    found = _callee(sink, call, trees.head)
    if found is None:
        return ReasonDetail.CANNOT_CONFIRM
    symbol, imported_as = found
    if len(trees.head.modules_for(module_parts(symbol.file))) != 1:
        return ReasonDetail.CANNOT_CONFIRM
    changed = stated = unstated = False
    for anchor in dict.fromkeys(trees.sanitizers):
        if not _names(imported_as, anchor):
            continue
        if resolve_qualified_name(trees.head, anchor) != symbol:
            continue
        state = anchor_state(anchor, head=trees.head, reference=trees.reference)
        if state.head == symbol and not state.changed:
            stated = stated or sink.family in trees.sanitizers[anchor]
            unstated = True
        else:
            changed = True
    if stated and trees.reference is not None:
        found = disturbed(symbol, trees.head, trees.reference)
        return ReasonDetail.ANCHOR_CHANGED if found else None
    if unstated:
        return ReasonDetail.SANITIZER_KIND_NOT_STATED
    if changed and trees.reference is None:
        return ReasonDetail.NO_TREE
    return ReasonDetail.ANCHOR_CHANGED if changed else ReasonDetail.CANNOT_CONFIRM
