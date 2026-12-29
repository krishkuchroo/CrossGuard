"""The deterministic re-check of the original finding on the patched tree
(D-16)."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Self

from crossguard_contracts import (
    Finding,
    FindingKind,
    LineRange,
    Manifest,
    ReasonCode,
    SizeLimits,
)

from ..conformance.anchors import reference_root
from ..conformance.fastapi_routes import Route, RouteTable, extract_route_table
from ..conformance.policy import STAGE_TOOL
from ..conformance.pytree import PythonTree, Symbol
from ..conformance.route_check import (
    RouteViolation,
    is_test_surface,
    route_requirements,
    route_violations,
)
from ..reasons import Trees, check_reason
from ..reasons.bindings import assigned
from ..reasons.dispatch import read_module, sanitizer_families
from ..reasons.outcome import ReasonDetail
from ..reasons.sinks import CalleeKind, Sink, find_sink, row_for
from ..reasons.unreachable import unreachable_branch
from ..scanning.findings import digest_text, fingerprint
from ..scanning.fs import read_regular
from ..types import ReviewContext
from .outcome import Outcome, PatchDetail
from .pairs import ships_as_documented, twin_of
from .place import map_lines
from .statements import digests
from .tree import PatchedTree

CONFIRMING_REASONS: Final = (
    ReasonCode.PARAMETERIZED_QUERY,
    ReasonCode.SAFE_API_VARIANT,
    ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION,
)
"""The only reason codes whose checker may confirm a sink after a patch."""
EXCLUDED_REASONS: Final = (ReasonCode.UNREACHABLE_BRANCH, ReasonCode.CONSTANT_INPUT)
"""Never confirm a patch: a patch that puts the call under a branch that never
runs, or hard-codes its argument, changes what the program does and would
then be judged by the default branch's tests alone."""


def _refused(detail: PatchDetail) -> Outcome:
    return Outcome(False, detail.value)


def _max_file_bytes(ctx: ReviewContext) -> int:
    if ctx.manifest is not None:
        return ctx.manifest.gate.limits.max_file_bytes
    return SizeLimits().max_file_bytes


def check_available(finding: Finding) -> bool:
    """Whether a re-check exists for a scanner finding: phase 5's sink table
    has a row for its tool, rule id and CWE category. False for a finding of
    any other kind or class."""
    return row_for(finding) is not None


def _same_callee(head: Sink, patched: Sink) -> bool:
    """Whether the two sinks call the same thing: the same callee of the
    row, and for a method of any object the same receiver expression."""
    if head.callee != patched.callee:
        return False
    if head.callee.kind is not CalleeKind.METHOD:
        return True
    return ast.dump(head.call.func) == ast.dump(patched.call.func)


def _calls(module: ast.Module, checked: Sink | None) -> dict[bytes, list[ast.Call]]:
    """Every call in the file, by how it is written, but for the checked one."""
    written = digests(module)
    place: tuple[int | None, ...] = ()
    if checked is not None:
        own = checked.call
        place = (own.lineno, own.col_offset, own.end_lineno, own.end_col_offset)
    found: dict[bytes, list[ast.Call]] = {}
    for node in ast.walk(module):
        if isinstance(node, ast.Call) and place != (
            *(node.lineno, node.col_offset, node.end_lineno, node.end_col_offset),
        ):
            found.setdefault(written[node], []).append(node)
    return found


def _is_built(value: ast.expr) -> bool:
    """Whether ``value`` is a string put together from something that is no
    literal: ``%``, ``+``, ``.format`` or an f-string. A sum with a number in
    it is none."""
    if all(isinstance(node, _LITERAL_PARTS) for node in ast.walk(value)):
        return False
    if isinstance(value, ast.BinOp):
        if isinstance(value.op, ast.Add):
            sides = (value.left, value.right)
            return not any(isinstance(s, ast.Constant) and _is_number(s.value) for s in sides)
        return isinstance(value.op, ast.Mod)
    if isinstance(value, ast.Call):
        return isinstance(value.func, ast.Attribute) and value.func.attr == "format"
    return isinstance(value, ast.JoinedStr)


_LITERAL_PARTS = (ast.Constant, ast.BinOp, ast.JoinedStr, ast.operator)


def _is_number(value: object) -> bool:
    return isinstance(value, int | float)


def adds_a_risky_call(
    head_module: ast.Module,
    head: Sink | None,
    patched_module: ast.Module,
    patched: Sink | None,
    own: tuple[int, int] | None = None,
) -> bool:
    """Whether the patch adds or changes a call besides the checked one, on any
    line of the file, that starts with ``execute`` or is given a string built
    from something that is no literal, directly or under a name. The re-check
    looks at one call, so such a one would go in unseen.

    ``None`` for the two sinks is a finding with no reported call: a route
    finding, or one of the model's own. ``own`` are the lines of the patched
    file such a finding is about, which a repair has to change; a call that
    touches them is left to ``check_protection``.

    Gap, with a strict expected-fail test: a value reaches a statement in more
    forms than can be listed (a plain name, ``replace``, ``join``, a string
    built in steps, a method such as ``callproc``). Those are not refused."""
    before = _calls(head_module, head)
    built = {
        found[0]
        for found in map(assigned, ast.walk(patched_module))
        if found is not None and _is_built(found[1])
    }
    for written, calls in _calls(patched_module, patched).items():
        if len(calls) <= len(before.get(written, ())):
            continue
        call = calls[0]
        if own is not None and all(
            c.lineno <= own[1] and (c.end_lineno or c.lineno) >= own[0] for c in calls
        ):
            continue
        func = call.func
        name = func.attr if isinstance(func, ast.Attribute) else ""
        if isinstance(func, ast.Name):
            name = func.id
        given = [*call.args, *(keyword.value for keyword in call.keywords)]
        if name.startswith("execute") or any(
            _is_built(value) or (isinstance(value, ast.Name) and value.id in built)
            for value in given
        ):
            return True
    return False


def reported_calls(
    path: str, modules: tuple[ast.Module, ast.Module], finding: Finding, mapped: tuple[int, int]
) -> tuple[Sink, Sink] | None:
    """The reported call of a scanner finding in the head file and in the
    patched one, as nodes of ``modules``, found as the re-check finds them;
    ``None`` when one is not. ``mapped`` is where its lines went."""
    row, lines = row_for(finding), finding.lines
    if row is None or lines is None:
        return None
    before = find_sink(modules[0], path, (lines.start, lines.end), row)
    after = find_sink(modules[1], path, mapped, row)
    if isinstance(before, ReasonDetail):
        return None
    if isinstance(after, ReasonDetail):
        twin = twin_of(before, modules[1], path, mapped)
        return None if twin is None else (before, twin)
    return before, after


def recheck_scanner_finding(ctx: ReviewContext, finding: Finding, tree: PatchedTree) -> Outcome:
    """Whether the sink of a scanner finding is still there after the patch,
    in a form code confirms. A pass means: the same call is still in the
    patched file and one of the checkers of ``CONFIRMING_REASONS`` confirmed
    its whole sink argument, or its safe twin stands in its place; it does
    not mean that the rule stopped matching.

    No row of the sink table for the finding is ``no-check-available``. The
    sink is found by code (``find_sink``) at the finding's own lines in the
    head file; not exactly one is ``sink-not-found-at-head``. The lines are
    mapped to the patched file by what was applied (``map_lines``), and the
    sink is looked for there: none or more than one, and a patched file that
    does not parse, is ``sink-gone``, unless the call's safe twin stands there
    with the same argument (``pairs.twin_of``); another callee, or for a method another
    receiver, is ``callee-changed``; a further call that starts with
    ``execute`` or is given a string put together from something that is no
    literal, new or changed on any line, is ``cannot-confirm``. Then, on the patched file:

    * the sink under a branch that never runs (``unreachable_branch``) is
      ``excluded-form``, whatever else holds;
    * the safe twin passes as ``safe_api_variant`` when its library is the
      one that ships (``pairs.ships_as_documented``), else ``cannot-confirm``;
    * the first of ``CONFIRMING_REASONS`` whose checker confirms passes, with
      that code's value as detail;
    * otherwise an argument built from literals alone (``constant_input``)
      is ``excluded-form``, and anything else ``cannot-confirm``.

    ``no-check-available`` and ``excluded-form`` are no refusal of the patch:
    no check could confirm it (``Outcome.suggestion_only``). Every other
    detail is a refusal.

    Anchors: the sink is found from the scanner finding's own tool, rule id,
    CWE and lines, written by the scan stage, the lines moved by what
    ``git apply`` did. Which checker may confirm is decided by phase 5's sink
    table from the finding's rule and by the two constants of this module.
    The sanitizer names are the default-branch manifest's and are resolved
    against the reference tree, which a pull request cannot write. Nothing a
    model wrote names a checker, a line or a callee. The patched file decides
    only what can be shown about the call that is there.

    Any exception is ``cannot-confirm``. The guard can only refuse.
    """
    try:
        return _recheck_scanner_finding(ctx, finding, tree)
    except Exception:
        return _refused(PatchDetail.CANNOT_CONFIRM)


def _recheck_scanner_finding(ctx: ReviewContext, finding: Finding, tree: PatchedTree) -> Outcome:
    row = row_for(finding)
    if row is None:
        return _refused(PatchDetail.NO_CHECK_AVAILABLE)
    path, lines = finding.file, finding.lines
    if path is None or lines is None or ctx.head_dir is None:
        return _refused(PatchDetail.SINK_NOT_FOUND_AT_HEAD)
    limit = _max_file_bytes(ctx)
    try:
        head = read_regular(ctx.head_dir, path, max_bytes=limit)
    except OSError:
        return _refused(PatchDetail.SINK_NOT_FOUND_AT_HEAD)
    head_module = read_module(head)
    if head_module is None:
        return _refused(PatchDetail.SINK_NOT_FOUND_AT_HEAD)
    head_sink = find_sink(head_module, path, (lines.start, lines.end), row)
    if isinstance(head_sink, ReasonDetail):
        return _refused(PatchDetail.SINK_NOT_FOUND_AT_HEAD)
    try:
        patched = read_regular(tree.root, path, max_bytes=limit)
    except OSError:
        return _refused(PatchDetail.SINK_GONE)
    mapped = map_lines(head, patched, (lines.start, lines.end))
    patched_module = read_module(patched)
    if mapped is None or patched_module is None:
        return _refused(PatchDetail.SINK_GONE)
    patched_sink = find_sink(patched_module, path, mapped, row)
    twin = None
    if isinstance(patched_sink, ReasonDetail):
        twin = patched_sink = twin_of(head_sink, patched_module, path, mapped)
    if patched_sink is None:
        return _refused(PatchDetail.SINK_GONE)
    if twin is None and not _same_callee(head_sink, patched_sink):
        return _refused(PatchDetail.CALLEE_CHANGED)
    if adds_a_risky_call(head_module, head_sink, patched_module, patched_sink):
        return _refused(PatchDetail.CANNOT_CONFIRM)
    moved = finding.model_copy(update={"lines": LineRange(start=mapped[0], end=mapped[1])})
    reference = reference_root(ctx)
    rules = ctx.manifest if ctx.manifest is not None else Manifest()
    trees = Trees(
        head=PythonTree.load(tree.root, max_bytes=limit),
        reference=None if reference is None else PythonTree.load(reference, max_bytes=limit),
        sanitizers=sanitizer_families(rules),
    )

    def confirmed(reason: ReasonCode) -> bool:
        outcome = check_reason(reason, moved, patched, trees=trees)
        return outcome is not None and outcome.confirmed

    if unreachable_branch(patched_sink):
        return _refused(PatchDetail.EXCLUDED_FORM)
    if twin is not None:
        if trees.head is None or not ships_as_documented(twin, trees.head):
            # Also a file that may change the library, as for every other confirmation.
            return _refused(PatchDetail.CANNOT_CONFIRM)
        return Outcome(True, ReasonCode.SAFE_API_VARIANT.value)
    for reason in CONFIRMING_REASONS:
        if confirmed(reason):
            return Outcome(True, reason.value)
    if confirmed(ReasonCode.CONSTANT_INPUT):
        return _refused(PatchDetail.EXCLUDED_FORM)
    return _refused(PatchDetail.CANNOT_CONFIRM)


def _route_fingerprint(violation: RouteViolation) -> str:
    """The fingerprint the manifest checks give a route violation
    (``conformance.policy.manifest_check_pending``)."""
    return fingerprint(
        STAGE_TOOL, violation.rule_id, violation.file or "", digest_text(violation.canonical)
    )


_RouteKey = tuple[str, str, str, str]


def _route_key(route: Route) -> _RouteKey:
    """What makes a route the same route: file, handler, method and path."""
    return (route.file, route.handler, route.method, route.path)


@dataclass(frozen=True)
class RouteReading:
    """What the route check reads from one tree: its route table
    (``extract_route_table``) and the definitions that satisfy the manifest's
    rules there (``route_requirements``). The same three calls as
    ``check_route_tree``; no route is read by this package."""

    table: RouteTable
    requirements: Mapping[str, Symbol | None]
    manifest: Manifest

    @classmethod
    def of(cls, tree: PythonTree, manifest: Manifest, reference: PythonTree | None) -> Self:
        table = extract_route_table(tree, is_test_path=is_test_surface(manifest, tree))
        requirements = route_requirements(manifest, tree=tree, reference=reference)
        return cls(table, requirements, manifest)

    def _fingerprints(self, table: RouteTable) -> list[str]:
        found = route_violations(table, manifest=self.manifest, requirements=self.requirements)
        return [_route_fingerprint(violation) for violation in found]

    def fingerprints(self) -> Counter[str]:
        """The fingerprint of every violation of the tree."""
        return Counter(self._fingerprints(self.table))

    def of_route(self, route: Route) -> list[str]:
        """The fingerprints of the violations of this one route."""
        return self._fingerprints(RouteTable(routes=(route,), unresolvable=()))


_Function = ast.FunctionDef | ast.AsyncFunctionDef
_Enclosing = tuple[tuple[str, str, str], ...]


def _blocks(node: ast.stmt) -> list[tuple[str, list[ast.stmt]]]:
    """The statement lists of a compound statement, each with the name of the
    branch it is: ``body``, ``orelse``, ``finalbody``, ``handler:<n>`` for the
    n-th ``except`` clause and ``case:<n>`` for the n-th ``case``."""
    if isinstance(node, ast.If | ast.While | ast.For | ast.AsyncFor):
        return [("body", node.body), ("orelse", node.orelse)]
    if isinstance(node, ast.Try | ast.TryStar):
        handlers = [(f"handler:{n}", h.body) for n, h in enumerate(node.handlers)]
        return [
            ("body", node.body),
            *handlers,
            ("orelse", node.orelse),
            ("finalbody", node.finalbody),
        ]
    if isinstance(node, ast.With | ast.AsyncWith | _Function | ast.ClassDef):
        return [("body", node.body)]
    if isinstance(node, ast.Match):
        return [(f"case:{n}", case.body) for n, case in enumerate(node.cases)]
    return []


def _described(node: ast.stmt, branch: str) -> tuple[str, str, str]:
    """One enclosing statement: its type, the branch taken, and what says
    when that branch runs or what it is: the dump of an ``if`` or ``while``
    test, the name of a definition."""
    what = ""
    if isinstance(node, ast.If | ast.While):
        what = ast.dump(node.test)
    elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        what = node.name
    return (type(node).__name__, branch, what)


def _enclosing(module: ast.Module | None, route: Route) -> _Enclosing | None:
    """The chain of compound statements from the module down to the
    definition a route was read from: the one function definition of the
    handler's name whose span (first decorator to last line) is the route's.
    None when the file does not parse or not exactly one such definition is
    found."""
    if module is None:
        return None
    name = route.handler.rpartition(".")[2]
    found: list[list[tuple[ast.stmt, str]]] = []
    stack: list[tuple[list[ast.stmt], list[tuple[ast.stmt, str]]]] = [(module.body, [])]
    while stack:
        statements, chain = stack.pop()
        for statement in statements:
            if isinstance(statement, _Function) and statement.name == name:
                first = min([statement.lineno, *(d.lineno for d in statement.decorator_list)])
                if (first, statement.end_lineno or statement.lineno) == route.span:
                    found.append(chain)
            for branch, block in _blocks(statement):
                stack.append((block, [*chain, (statement, branch)]))
    if len(found) != 1:
        return None
    return tuple(_described(node, branch) for node, branch in found[0])


def _same_enclosing(
    head: PythonTree,
    patched: PythonTree,
    before: Sequence[Route],
    after: Sequence[Route],
    wanted: Counter[_RouteKey],
) -> bool:
    """Whether every route of the finding is registered under the same chain
    of enclosing statements in the patched file as in the head file, each
    registration counted. False when a chain cannot be told on either side."""
    chains: list[Counter[tuple[_RouteKey, _Enclosing]]] = []
    for tree, routes in ((head, before), (patched, after)):
        told: Counter[tuple[_RouteKey, _Enclosing]] = Counter()
        for route in routes:
            key = _route_key(route)
            if key not in wanted:
                continue
            chain = _enclosing(tree.module(route.file), route)
            if chain is None:
                return False
            told[key, chain] += 1
        chains.append(told)
    return chains[0] == chains[1]


def recheck_route_finding(ctx: ReviewContext, finding: Finding, tree: PatchedTree) -> Outcome:
    """Whether the route of a route-auth finding is still registered after the
    patch and has no violation left, with no violation more anywhere.

    The route check reads the head tree and the patched tree with the same
    manifest and the same reference tree (``extract_route_table``,
    ``route_requirements``, ``route_violations``, the calls of
    ``check_route_tree``), and each violation is turned into the fingerprint
    the manifest checks give it. In this order:

    * the head tree does not hold the finding's fingerprint:
      ``route-still-violates`` (nothing of the finding can have been fixed);
    * the patched tree holds a fingerprint more often than the head tree:
      ``new-route-violation``. A route moved to another path or method without
      what its rule requires is such a violation;
    * no route of the head tree has a violation with the finding's
      fingerprint, because the finding is about a construct the route check
      could not read as a route: ``no-check-available``. Code cannot tell
      which route it is, so it cannot tell that the route is still there;
    * a route of the finding (same file, handler, method and path, as the
      route check reads the tree, reached from an app as there) is registered
      less often in the patched tree than in the head tree: ``route-gone``.
      That is a removed decorator, a deleted or renamed handler, a
      registration that is commented out, another path and another method;
    * a route of the finding still has a violation in the patched tree, or
      the finding's fingerprint is not there less often than at the head:
      ``route-still-violates``;
    * what encloses the definition a route of the finding is read from is not
      the same in the patched file as in the head file: ``route-gone``. The
      chain of compound statements from the module down to that definition is
      compared: each one's type (``if``, ``while``, ``for``, ``try``,
      ``with``, ``match``, a function, a class), the branch the definition
      sits in (body, ``else``, the n-th ``except`` or ``case``, ``finally``),
      the dump of an ``if`` or ``while`` test and the name of a function or
      class. So a registration moved into, out of or between conditional
      blocks, and an enclosing test that was changed, never pass, whatever
      the condition says: the route check reads a route under a branch that
      never runs as registered. A file that does not parse and a definition
      that cannot be found again are ``route-gone`` as well.

    ``no-check-available`` and ``route-gone`` are no refusal of the patch: no
    check could confirm it (``Outcome.suggestion_only``), as for a scanner
    finding whose call the patch disabled. A patch that removes what it was
    meant to fix is at most an unverified suggestion for people. Every other
    detail is a refusal.

    A finding that is no route-auth violation or has no file, a patched tree
    that does not hold that file, no manifest, no head checkout and any
    exception are ``route-check-error``. Two violations of one route under
    one rule share a fingerprint and cannot be told apart, as in the manifest
    checks.

    Anchors: the route rules and the public routes are the default-branch
    manifest's. The dependency a rule requires is resolved in the reference
    tree (the default branch's checkout, else the merge base's), which neither
    the pull request nor the patch can write, so a patch that defines a
    function of the dependency's name does not satisfy the rule. Which route
    the finding is about is read from the head tree by the finding's own
    fingerprint, written by the manifest checks; nothing a model wrote names a
    route, a path or a handler. The patched tree is a workspace only this
    process writes, and it decides only whether that route is there and what
    it carries. The count by fingerprint is the one the manifest checks use
    for new and pre-existing. The rule on what encloses a registration
    anchors on the route table's own handler name and span for each side and
    on the ``ast`` of the two files as the route check parsed them; it reads
    no route by itself, and it can only take a pass away.

    Gap, with a strict expected-fail test: a registration made unreachable
    without a change to what encloses it (a ``return`` added above it inside
    a function that builds the router) is not seen.
    """
    try:
        return _recheck_route_finding(ctx, finding, tree)
    except Exception:
        return _refused(PatchDetail.ROUTE_CHECK_ERROR)


def _recheck_route_finding(ctx: ReviewContext, finding: Finding, tree: PatchedTree) -> Outcome:
    manifest = ctx.manifest
    if finding.kind is not FindingKind.ROUTE_AUTH_VIOLATION:
        return _refused(PatchDetail.ROUTE_CHECK_ERROR)
    if manifest is None or ctx.head_dir is None or finding.file is None:
        return _refused(PatchDetail.ROUTE_CHECK_ERROR)
    limit = _max_file_bytes(ctx)
    read_regular(tree.root, finding.file)
    root = reference_root(ctx)
    reference = None if root is None else PythonTree.load(root, max_bytes=limit)
    head_tree = PythonTree.load(ctx.head_dir, max_bytes=limit)
    patched_tree = PythonTree.load(tree.root, max_bytes=limit)
    head = RouteReading.of(head_tree, manifest, reference)
    patched = RouteReading.of(patched_tree, manifest, reference)
    before, after = head.fingerprints(), patched.fingerprints()
    target = finding.fingerprint
    if before[target] == 0:
        return _refused(PatchDetail.ROUTE_STILL_VIOLATES)
    if after - before:
        return _refused(PatchDetail.NEW_ROUTE_VIOLATION)
    wanted = Counter(
        _route_key(route) for route in head.table.routes if target in head.of_route(route)
    )
    if not wanted:
        return _refused(PatchDetail.NO_CHECK_AVAILABLE)
    present = Counter(_route_key(route) for route in patched.table.routes)
    if any(present[key] < count for key, count in wanted.items()):
        return _refused(PatchDetail.ROUTE_GONE)
    still = any(
        patched.of_route(route) for route in patched.table.routes if _route_key(route) in wanted
    )
    if still or after[target] >= before[target]:
        return _refused(PatchDetail.ROUTE_STILL_VIOLATES)
    if not _same_enclosing(
        head_tree, patched_tree, head.table.routes, patched.table.routes, wanted
    ):
        return _refused(PatchDetail.ROUTE_GONE)
    return Outcome(True)
