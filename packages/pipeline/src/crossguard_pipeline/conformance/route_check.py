"""The route-auth check: default deny, identity attachment, differential
(D-17..D-21).

Every route of a ``RouteTable`` is matched against every rule of
``manifest.routes.rules`` (the default-branch manifest). A route matching no
rule is a violation (``route-auth.no-matching-rule``). For each matching rule,
the rule's ``requires`` must be attached to the route; if not, the route is a
violation (``route-auth.missing-dependency``, ``manifest_rule`` = the rule id).
Each construct the extractor could not read is a violation
(``route-auth.unresolvable.<reason>``). Nothing unresolvable is ever treated as
satisfied.

Path matching (D-18): the root path ``/`` matches only a pattern that is
exactly ``/``, and a pattern that is exactly ``/`` matches only the root path.
Otherwise one leading ``/`` is removed from the path and from the pattern, and
``crossguard_contracts.match_path`` decides. A path ``match_path`` refuses (a
trailing ``/``, an empty or ``.``/``..`` segment, an empty path) is a
``route-auth.unresolvable.unmatchable-path`` violation. A pattern it refuses
counts as matching, so the rule's requirement is demanded (fail closed).

Attachment (D-19) compares identities, never names. A rule's ``requires`` is
resolved in the trusted reference tree (the default branch's checkout, else the
merge base's) to one file and symbol, and it counts only when the anchor is
not changed on the side being checked (``anchor_state``). The route's own
dependencies are resolved by the extractor through the head module's imports.
The two must be the same file and symbol. With no reference tree no
requirement can be met. A pull request cannot satisfy a rule with an anchor it
changed.

Anchors: the requirements are read from the default-branch manifest and
resolved in the default-branch (or merge-base) tree. The pull request can
change neither, and a change it makes to the anchor's definition on its own
side makes the requirement unmet there.

Novelty (D-17) mirrors ``scanning.differential.mark_novelty``. The check runs
over the whole head tree and the whole merge-base tree with the same manifest.
Per fingerprint, the head occurrences above the base count are new, taking
first those whose span the diff touches, then the highest start line. Any
violation whose span the diff touches, or whose file was added, is new. With
no merge-base checkout every violation is new.

Nothing read from a checkout reaches a ``Finding`` except a validated path in
``file`` and a handler's qualified name in ``enclosing_function`` (only when
every dotted part is a Python identifier). Route paths and handler names
otherwise reach only ``canonical``, which is hashed into the fingerprint.
Rule ids are code-written; ``manifest_rule`` comes from the default-branch
manifest.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Final

from crossguard_contracts import (
    FindingKind,
    Manifest,
    Novelty,
    RouteRule,
    SurfaceClass,
    match_path,
)

from ..analysis.linediff import line_changes
from ..scanning.findings import PendingFinding
from ..scanning.fs import validate_repo_path
from ..types import ChangedFile, ReviewContext
from .anchors import anchor_state, reference_root
from .fastapi_routes import Route, RouteTable, UnresolvableRoute, extract_route_table
from .policy import manifest_check_pending
from .pytree import PythonTree, Symbol, resolve_qualified_name

ROUTE_AUTH_CWE: Final = "CWE-862"
NO_MATCHING_RULE: Final = "route-auth.no-matching-rule"
MISSING_DEPENDENCY: Final = "route-auth.missing-dependency"
UNRESOLVABLE_PREFIX: Final = "route-auth.unresolvable."
"""Followed by an ``UnresolvableRoute`` value or ``unmatchable-path``."""
UNMATCHABLE_PATH: Final = UNRESOLVABLE_PREFIX + "unmatchable-path"
NO_HEAD_CHECKOUT: Final = UNRESOLVABLE_PREFIX + UnresolvableRoute.NO_HEAD_CHECKOUT.value


@dataclass(frozen=True)
class RouteViolation:
    """One route-auth violation on one side.

    ``lines`` is the finding's line range (decorator through ``def`` line for
    a route, the construct's own lines otherwise); ``span`` is what the diff
    must touch for the violation to count as new (the handler's whole
    definition for a route). ``canonical`` holds no line numbers, so moving a
    route keeps its fingerprint. ``file``, ``lines`` and ``span`` are absent
    only for constructs that have no location.
    """

    rule_id: str
    file: str | None
    lines: tuple[int, int] | None
    span: tuple[int, int] | None
    handler: str | None
    manifest_rule: str | None
    canonical: str


@dataclass(frozen=True)
class RouteTables:
    """The route tables of the head and merge-base trees, with the trees they
    were read from and the trusted reference tree. A field is ``None`` when its
    checkout is absent."""

    head: RouteTable | None
    base: RouteTable | None
    head_tree: PythonTree | None
    base_tree: PythonTree | None
    reference_tree: PythonTree | None


class _NotGiven(Enum):
    TOKEN = "not-given"


_NOT_GIVEN: Final = _NotGiven.TOKEN


def _load(root: Path | None, max_bytes: int) -> PythonTree | None:
    return None if root is None else PythonTree.load(root, max_bytes=max_bytes)


def is_test_surface(manifest: Manifest) -> Callable[[str], bool]:
    """Which files may use ``dependency_overrides``: the manifest's ``test`` surface."""

    def check(path: str) -> bool:
        return validate_repo_path(path) and manifest.surface_for(path) is SurfaceClass.TEST

    return check


def route_tables(
    ctx: ReviewContext,
    manifest: Manifest,
    *,
    head_tree: PythonTree | _NotGiven | None = _NOT_GIVEN,
    base_tree: PythonTree | _NotGiven | None = _NOT_GIVEN,
    reference_tree: PythonTree | _NotGiven | None = _NOT_GIVEN,
) -> RouteTables:
    """Read the route tables of ``ctx.head_dir`` and ``ctx.merge_base_dir``.

    Trees are loaded with ``manifest.gate.limits.max_file_bytes`` unless the
    caller passes ones it already loaded. The reference tree is
    ``reference_root(ctx)`` (D-14); when that is the merge-base checkout, the
    merge-base tree is reused.
    """
    limit = manifest.gate.limits.max_file_bytes
    head = _load(ctx.head_dir, limit) if isinstance(head_tree, _NotGiven) else head_tree
    base = _load(ctx.merge_base_dir, limit) if isinstance(base_tree, _NotGiven) else base_tree
    if isinstance(reference_tree, _NotGiven):
        root = reference_root(ctx)
        reuse = root is not None and root == ctx.merge_base_dir
        reference = base if reuse else _load(root, limit)
    else:
        reference = reference_tree
    is_test = is_test_surface(manifest)
    return RouteTables(
        head=None if head is None else extract_route_table(head, is_test_path=is_test),
        base=None if base is None else extract_route_table(base, is_test_path=is_test),
        head_tree=head,
        base_tree=base,
        reference_tree=reference,
    )


def route_requirements(
    manifest: Manifest, *, tree: PythonTree | None, reference: PythonTree | None
) -> dict[str, Symbol | None]:
    """Each route rule's ``requires`` as the one reference-tree definition a
    route on ``tree`` must carry, or ``None`` when no route can satisfy it.

    ``None`` when there is no reference tree, the name does not resolve there
    to exactly one definition, or the anchor is changed on ``tree``'s side.
    """
    found: dict[str, Symbol | None] = {}
    for rule in manifest.routes.rules:
        name = rule.requires
        if name in found:
            continue
        resolved = resolve_qualified_name(reference, name)
        if (
            reference is None
            or not isinstance(resolved, Symbol)
            or anchor_state(name, head=tree, reference=reference).changed
        ):
            found[name] = None
        else:
            found[name] = resolved
    return found


def _strip(value: str) -> str:
    return value[1:] if value.startswith("/") else value


def _path_is_matchable(path: str) -> bool:
    if path == "/":
        return True
    try:
        match_path("*", _strip(path))  # "*" is a valid pattern: any error is the path's
    except ValueError:
        return False
    return True


def _rule_matches(rule: RouteRule, path: str) -> bool:
    if path == "/" or rule.pattern == "/":
        return path == rule.pattern
    try:
        return match_path(_strip(rule.pattern), _strip(path))
    except ValueError:
        return True  # an unusable pattern counts as matching (fail closed)


def _handler_name(handler: str | None) -> str | None:
    """``handler`` when every dotted part is a Python identifier, else None."""
    if not handler or not all(part.isidentifier() for part in handler.split(".")):
        return None
    return handler


def _route_violation(route: Route, rule_id: str, manifest_rule: str | None) -> RouteViolation:
    located = validate_repo_path(route.file)
    return RouteViolation(
        rule_id=rule_id,
        file=route.file if located else None,
        lines=route.lines if located else None,
        span=route.span if located else None,
        handler=_handler_name(route.handler),
        manifest_rule=manifest_rule,
        canonical=f"{rule_id}|{manifest_rule or ''}|{route.handler}|{route.method}|{route.path}",
    )


def route_violations(
    table: RouteTable,
    *,
    manifest: Manifest,
    requirements: Mapping[str, Symbol | None],
) -> list[RouteViolation]:
    """Every violation of ``table`` under ``manifest`` (D-18, D-20, D-21).

    ``requirements`` maps each rule's ``requires`` to the definition that
    satisfies it (``route_requirements``); a missing or ``None`` entry is
    never satisfied.
    """
    rules = manifest.routes.rules
    out: list[RouteViolation] = []
    for route in table.routes:
        if not _path_is_matchable(route.path):
            out.append(_route_violation(route, UNMATCHABLE_PATH, None))
            continue
        matching = [rule for rule in rules if _rule_matches(rule, route.path)]
        if not matching:
            out.append(_route_violation(route, NO_MATCHING_RULE, None))
            continue
        for rule in matching:
            required = requirements.get(rule.requires)
            if required is None or required not in route.dependencies:
                out.append(_route_violation(route, MISSING_DEPENDENCY, rule.id))
    for construct in table.unresolvable:
        rule_id = UNRESOLVABLE_PREFIX + construct.reason.value
        file = construct.file if construct.file and validate_repo_path(construct.file) else None
        out.append(
            RouteViolation(
                rule_id=rule_id,
                file=file,
                lines=construct.lines if file is not None else None,
                span=construct.lines if file is not None else None,
                handler=_handler_name(construct.scope),
                manifest_rule=None,
                canonical=f"{rule_id}|{construct.scope or ''}",
            )
        )
    return out


def check_route_tree(
    tree: PythonTree,
    manifest: Manifest,
    *,
    reference: PythonTree | None,
) -> list[RouteViolation]:
    """``route_violations`` over one whole tree: extract its route table and
    resolve the requirements against ``reference``. Phase 6 runs this on a
    patched tree."""
    table = extract_route_table(tree, is_test_path=is_test_surface(manifest))
    requirements = route_requirements(manifest, tree=tree, reference=reference)
    return route_violations(table, manifest=manifest, requirements=requirements)


def _pending(v: RouteViolation, novelty: Novelty) -> PendingFinding:
    return manifest_check_pending(
        FindingKind.ROUTE_AUTH_VIOLATION,
        v.rule_id,
        v.canonical,
        file=v.file,
        lines=v.lines,
        enclosing_function=v.handler,
        cwe=ROUTE_AUTH_CWE,
        manifest_rule=v.manifest_rule,
        novelty=novelty,
    )


def span_touched(
    changed: Sequence[ChangedFile], tables: RouteTables
) -> Callable[[str, tuple[int, int]], bool]:
    """Whether the diff touches ``span`` of the head file ``path``.

    Changed lines come from ``line_changes`` over the merge-base bytes (at the
    previous path for a rename) and the head bytes. An added file is touched
    throughout, and so is a changed file whose head bytes cannot be read, or
    any changed file when there is no head tree (toward new). A file that is
    not among ``changed`` is never touched.
    """
    by_path = {cf.path: cf for cf in changed if validate_repo_path(cf.path)}
    cache: dict[str, Callable[[int, int], bool]] = {}

    def _never(start: int, end: int) -> bool:
        del start, end
        return False

    def _always(start: int, end: int) -> bool:
        del start, end
        return True

    def for_file(path: str) -> Callable[[int, int], bool]:
        if path in cache:
            return cache[path]
        cf = by_path.get(path)
        result: Callable[[int, int], bool]
        if cf is None:
            result = _never
        elif cf.status == "added" or tables.head_tree is None:
            result = _always
        else:
            head = tables.head_tree.source(path)
            previous = cf.previous_path or path
            base = (
                tables.base_tree.source(previous)
                if tables.base_tree is not None and validate_repo_path(previous)
                else None
            )
            result = (
                _always if head is None else line_changes(base, head, python=True).touches_range
            )
        cache[path] = result
        return result

    def touched(path: str, span: tuple[int, int]) -> bool:
        return for_file(path)(*span)

    return touched


def _novelty(
    head: Sequence[PendingFinding],
    base: Sequence[PendingFinding] | None,
    touched: Sequence[bool],
) -> list[Novelty]:
    """``mark_novelty``'s rule over pending findings."""
    if base is None:
        return [Novelty.NEW] * len(head)
    base_counts = Counter(p.fingerprint for p in base)
    by_fp: dict[str, list[int]] = {}
    for index, p in enumerate(head):
        by_fp.setdefault(p.fingerprint, []).append(index)
    new: set[int] = set()
    for fp, indices in by_fp.items():
        extra = len(indices) - base_counts.get(fp, 0)
        if extra <= 0:
            continue

        def rank(i: int) -> tuple[bool, int]:
            lines = head[i].lines
            return (touched[i], lines.start if lines is not None else 0)

        new.update(sorted(indices, key=rank, reverse=True)[:extra])
    return [
        Novelty.NEW if i in new or touched[i] else Novelty.PRE_EXISTING for i in range(len(head))
    ]


def route_auth_pending(
    ctx: ReviewContext, manifest: Manifest, tables: RouteTables
) -> list[PendingFinding]:
    """Route-auth findings for the pull request, marked new or pre-existing.

    ``manifest`` is the judging manifest (``ctx.manifest`` or the contract
    defaults); both sides are checked under it. With no head checkout, changed
    files give one ``route-auth.unresolvable.no-head-checkout`` finding and
    nothing else; no changed files give nothing.
    """
    if ctx.head_dir is None or tables.head is None or tables.head_tree is None:
        if not ctx.changed_files:
            return []
        return [
            manifest_check_pending(
                FindingKind.ROUTE_AUTH_VIOLATION,
                NO_HEAD_CHECKOUT,
                NO_HEAD_CHECKOUT,
                cwe=ROUTE_AUTH_CWE,
            )
        ]
    try:
        return _route_auth_pending(ctx, manifest, tables.head, tables.head_tree, tables)
    except Exception:  # backstop: the stage must not raise on any tree
        return [_pending(_ANALYSIS_ERROR_VIOLATION, Novelty.NEW)]


_ANALYSIS_ERROR: Final = UNRESOLVABLE_PREFIX + UnresolvableRoute.ANALYSIS_ERROR.value
_ANALYSIS_ERROR_VIOLATION: Final = RouteViolation(
    rule_id=_ANALYSIS_ERROR,
    file=None,
    lines=None,
    span=None,
    handler=None,
    manifest_rule=None,
    canonical=f"{_ANALYSIS_ERROR}|",
)
"""The one violation reported when the route check itself raises on a tree."""


def _route_auth_pending(
    ctx: ReviewContext,
    manifest: Manifest,
    head: RouteTable,
    head_tree: PythonTree,
    tables: RouteTables,
) -> list[PendingFinding]:
    head_violations = route_violations(
        head,
        manifest=manifest,
        requirements=route_requirements(manifest, tree=head_tree, reference=tables.reference_tree),
    )
    base_pending: list[PendingFinding] | None = None
    if tables.base is not None and tables.base_tree is not None:
        base_violations = route_violations(
            tables.base,
            manifest=manifest,
            requirements=route_requirements(
                manifest, tree=tables.base_tree, reference=tables.reference_tree
            ),
        )
        base_pending = [_pending(v, Novelty.PRE_EXISTING) for v in base_violations]
    diff_touches = span_touched(ctx.changed_files, tables)
    touched = [
        v.file is not None and v.span is not None and diff_touches(v.file, v.span)
        for v in head_violations
    ]
    provisional = [_pending(v, Novelty.NEW) for v in head_violations]
    novelties = _novelty(provisional, base_pending, touched)
    return [_pending(v, novelty) for v, novelty in zip(head_violations, novelties, strict=True)]
