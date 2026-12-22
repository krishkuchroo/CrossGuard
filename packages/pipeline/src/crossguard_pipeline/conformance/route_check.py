"""The route-auth check: default deny, identity attachment, differential
(D-17..D-21).

Every route of a ``RouteTable`` is matched against every rule of
``manifest.routes.rules`` (the default-branch manifest). A route matching no
rule is a violation (``route-auth.no-matching-rule``) unless the same manifest
lists it as public (below). For each matching rule,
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

Templated paths. A route path segment holding a path parameter (``{v}``,
``{v:int}``, ``item-{v}``) stands for any one segment, and one holding a
``{name:path}`` parameter for one or more segments (``/{p:path}`` also for the
root). A rule applies to such a route when its pattern could match some
concrete path the route serves (an over-approximation: every applicable rule's
requirement is demanded). A route no rule could apply to is
``no-matching-rule``; so is a templated route that some concrete path it serves
escapes, that is, when no single rule surely matches every path it serves
(default deny for the rest). A pattern segment written exactly as the route's
template segment (``{v}``) surely matches it.

Public routes. ``routes.public`` lists the route patterns that need no
dependency. A route no rule covers is not ``no-matching-rule`` when a public
pattern covers it. That is all a public entry does: a route that a rule
matches, or for a templated path could apply to, gets that rule's dependency
check whether or not it is also public (a rule always wins). A literal path is
matched as for a rule. For a templated path the public pattern must surely
match every concrete path the route serves, and a route that also serves ``/``
is public only when ``/`` is listed as well. A public pattern ``match_path``
refuses covers nothing, the reverse of a rule's pattern: a rule demands
something, a public entry takes a finding away, and each fails closed. The
list is read from the judging manifest, the default branch's.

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
violation whose span the diff touches, or whose file was added, is new. For a
span that is a whole definition or ``for``, its text decides whether a line was
removed from it: it is touched when the merge-base file does not hold that text,
and a neighbour that is removed does not touch it. With no merge-base checkout
every violation is new. ``include-limit`` says that the head table is not
complete, so it is new whenever a Python file changed: what the pull request took
from the missing part would show nowhere else. A route's violation is also new
when the route had, at the merge base, a dependency that is written but not read
(a name with two bindings) and no longer has it: the check cannot say that the
dependency was not the guard.

Nothing read from a checkout reaches a ``Finding`` except a validated path in
``file`` and a handler's qualified name in ``enclosing_function`` (only when
every dotted part is an ASCII identifier and the name is at most 200
characters, ``safe_qualname``). Route paths and handler names
otherwise reach only ``canonical``, which is hashed into the fingerprint.
Rule ids are code-written; ``manifest_rule`` comes from the default-branch
manifest.
"""

from __future__ import annotations

import re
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

from ..analysis.linediff import LineChanges, line_changes
from ..analysis.pysource import safe_qualname, split_lines
from ..scanning.findings import PendingFinding
from ..scanning.fs import validate_repo_path
from ..types import ChangedFile, ReviewContext
from .anchors import anchor_state, reference_root
from .fastapi_routes import (
    UNREAD,
    Route,
    RouteTable,
    UnresolvableRoute,
    block_spans,
    extract_route_table,
)
from .policy import manifest_check_pending
from .pytree import PythonTree, Symbol, resolve_qualified_name

ROUTE_AUTH_CWE: Final = "CWE-862"
NO_MATCHING_RULE: Final = "route-auth.no-matching-rule"
MISSING_DEPENDENCY: Final = "route-auth.missing-dependency"
UNRESOLVABLE_PREFIX: Final = "route-auth.unresolvable."
"""Followed by an ``UnresolvableRoute`` value or ``unmatchable-path``."""
UNMATCHABLE_PATH: Final = UNRESOLVABLE_PREFIX + "unmatchable-path"
NO_HEAD_CHECKOUT: Final = UNRESOLVABLE_PREFIX + UnresolvableRoute.NO_HEAD_CHECKOUT.value
INCLUDE_LIMIT: Final = UNRESOLVABLE_PREFIX + UnresolvableRoute.INCLUDE_LIMIT.value


@dataclass(frozen=True)
class RouteViolation:
    """One route-auth violation on one side.

    ``lines`` is the finding's line range (decorator through ``def`` line for
    a route, the construct's own lines otherwise); ``span`` is what the diff
    must touch for the violation to count as new (the handler's whole
    definition for a route, and for a construct that stands for one handler;
    ``RouteConstruct.span``). ``canonical`` holds no line numbers, so moving a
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
    unread: frozenset[Symbol] = frozenset()
    """The dependencies of the route that are written but not read."""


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


def is_test_surface(manifest: Manifest, tree: PythonTree | None = None) -> Callable[[str], bool]:
    """Which files get the test-surface exemptions (``dependency_overrides``,
    a router passed to a call): files on the manifest's ``test`` surface that
    no production module of ``tree`` reaches by import.

    A test-surface file inside the production import closure of ``tree``
    (``ImportGraph.production_closure``, as triage computes it) is judged as
    production: whatever production imports runs in production. The anchor is
    the default-branch manifest's surfaces and the imports the tree's own
    production files make; adding an import of a test file to production code
    removes the exemption, it cannot add one. With no ``tree`` only the surface
    is used.
    """
    closure: frozenset[str] = frozenset()
    if tree is not None:

        def is_production(path: str) -> bool:
            return (
                validate_repo_path(path) and manifest.surface_for(path) is SurfaceClass.PRODUCTION
            )

        closure = tree.graph.production_closure(is_production)

    def check(path: str) -> bool:
        return (
            validate_repo_path(path)
            and manifest.surface_for(path) is SurfaceClass.TEST
            and path not in closure
        )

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
    return RouteTables(
        head=None
        if head is None
        else extract_route_table(head, is_test_path=is_test_surface(manifest, head)),
        base=None
        if base is None
        else extract_route_table(base, is_test_path=is_test_surface(manifest, base)),
        head_tree=head,
        base_tree=base,
        reference_tree=reference,
    )


FRAMEWORK_WORDS: Final = (b"fastapi", b"starlette")


def names_the_framework(tree: PythonTree | None) -> bool:
    """Whether a ``.py`` file of ``tree`` holds the word ``fastapi`` or
    ``starlette``, in any case. A file that cannot be read counts as holding it,
    and so does a tree that is not there."""
    if tree is None:
        return True
    for rel in tree.files:
        data = tree.source(rel)
        if data is None:
            return True
        lowered = data.lower()
        if any(word in lowered for word in FRAMEWORK_WORDS):
            return True
    return False


def route_check_applies(
    manifest: Manifest, *, head: PythonTree | None, base: PythonTree | None
) -> bool:
    """Whether the route check has anything to judge in this project.

    The adapter reads FastAPI only. A project of another framework (Flask's
    ``@app.route``, a blueprint) would get a finding for every route it adds,
    for the wrong reason. So the check is left out when the judging manifest
    has no ``routes.rules`` and no ``routes.public``, and no ``.py`` file of the
    head tree or the merge-base tree, test files included, names ``fastapi`` or
    ``starlette``.

    This is decided for the whole project, never for one file or one object: in
    a FastAPI project a file that imports only another framework can still
    reach the app of another module. The anchors are the judging manifest,
    which comes from the default branch, and the merge-base tree, neither of
    which the pull request can change; a pull request that removes every
    mention at the head is still judged, and so is one that adds the first.
    """
    if manifest.routes.rules or manifest.routes.public:
        return True
    return names_the_framework(head) or names_the_framework(base)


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


def _public_literal_match(pattern: str, path: str) -> bool:
    """``_rule_matches`` for a public pattern, except that a pattern which
    cannot be used matches nothing: it would take a finding away, where a rule
    adds one (fail closed on both)."""
    if path == "/" or pattern == "/":
        return path == pattern
    try:
        return match_path(_strip(pattern), _strip(path))
    except ValueError:
        return False


# Templated routes. A route path becomes a list of tokens: a literal segment,
# ONE (any single segment) or STAR (any number of segments, zero included). A
# ``{name:path}`` segment is ONE followed by STAR. A pattern becomes a list of
# glob segments and None for ANY (``**``, zero or more segments); a trailing ``**``
# (one or more) is ``*`` followed by ANY.

_PARAMETER = re.compile(r"\{[^{}]*\}")
_PATH_PARAMETER = re.compile(r"\{[^{}:]*:\s*path\s*\}")
_LIT, _ONE, _STAR = "lit", "one", "star"


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    """The route segment as written (for a STAR, the segment its ONE came from)."""
    path_head: bool = False
    """A ONE that a STAR of the same ``{name:path}`` segment follows."""


def is_templated(path: str) -> bool:
    return _PARAMETER.search(path) is not None


def _route_tokens(path: str) -> list[_Token]:
    tokens: list[_Token] = []
    for segment in _strip(path).split("/"):
        if _PATH_PARAMETER.search(segment):
            tokens.append(_Token(_ONE, segment, path_head=True))
            tokens.append(_Token(_STAR, segment))
        elif _PARAMETER.search(segment):
            tokens.append(_Token(_ONE, segment))
        else:
            tokens.append(_Token(_LIT, segment))
    return tokens


def _pattern_segments(pattern: str) -> list[str | None]:
    segments = _strip(pattern).split("/")
    out: list[str | None] = [None if s == "**" else s for s in segments]
    if out and out[-1] is None:
        out[-1:] = ["*", None]
    return out


def _glob_matches(glob: str, text: str) -> bool | None:
    """Whether the pattern segment matches the literal segment; None when
    ``match_path`` refuses either."""
    try:
        return match_path(glob, text)
    except ValueError:
        return None


def _could_match(pattern: list[str | None], tokens: list[_Token]) -> bool:
    """Whether some concrete path the tokens stand for matches the pattern."""
    goal = (len(pattern), len(tokens))
    seen: set[tuple[int, int]] = set()
    stack = [(0, 0)]
    while stack:
        state = stack.pop()
        if state in seen:
            continue
        seen.add(state)
        if state == goal:
            return True
        i, j = state
        segment = pattern[i] if i < len(pattern) else ""
        token = tokens[j] if j < len(tokens) else None
        if i < len(pattern) and segment is None:
            stack.append((i + 1, j))
            if token is not None:
                stack.append((i, j + 1))
        if token is None or segment is None or i >= len(pattern):
            if token is not None and token.kind == _STAR:
                stack.append((i, j + 1))
            continue
        if token.kind == _STAR:
            stack.append((i, j + 1))  # empty
            stack.append((i + 1, j))  # one more segment, matched by this glob
        elif token.kind == _ONE or _glob_matches(segment, token.text) is not False:
            stack.append((i + 1, j + 1))
    return False


def _surely_matches(pattern: list[str | None], tokens: list[_Token]) -> bool:
    """Whether every concrete path the tokens stand for matches the pattern (a
    sufficient condition: False when in doubt)."""
    seen: set[tuple[int, int]] = set()
    stack = [(0, 0)]
    while stack:
        state = stack.pop()
        if state in seen:
            continue
        seen.add(state)
        i, j = state
        if j == len(tokens):
            if all(segment is None for segment in pattern[i:]):
                return True
            continue
        if i == len(pattern):
            continue
        segment, token = pattern[i], tokens[j]
        if segment is None:
            stack.append((i + 1, j))
            stack.append((i, j + 1))  # ANY takes the whole token
            continue
        if segment == token.text and token.kind != _STAR:
            stack.append((i + 1, j + (2 if token.path_head else 1)))
        elif token.kind == _LIT:
            if _glob_matches(segment, token.text):
                stack.append((i + 1, j + 1))
        elif token.kind == _ONE and set(segment) == {"*"}:
            stack.append((i + 1, j + 1))
    return False


def _could_be_root(path: str) -> bool:
    segments = _strip(path).split("/")
    return all(_PATH_PARAMETER.fullmatch(segment) for segment in segments)


def _templated_rules(rules: Sequence[RouteRule], path: str) -> tuple[list[RouteRule], bool]:
    """The rules that could apply to the templated ``path``, and whether one
    of them surely matches every concrete path it serves."""
    tokens = _route_tokens(path)
    applicable: list[RouteRule] = []
    covered = False
    for rule in rules:
        if rule.pattern == "/":
            if _could_be_root(path):
                applicable.append(rule)
            continue
        try:
            match_path(_strip(rule.pattern), "x")
        except ValueError:
            applicable.append(rule)  # an unusable pattern counts as matching (fail closed)
            covered = True
            continue
        pattern = _pattern_segments(rule.pattern)
        if _could_match(pattern, tokens):
            applicable.append(rule)
            covered = covered or _surely_matches(pattern, tokens)
    return applicable, covered


def _public_templated_match(pattern: str, path: str) -> bool:
    """Whether a public pattern covers every concrete path ``path`` stands for,
    the root left out (``public_excuses`` asks for it by itself)."""
    if pattern == "/":
        return False
    try:
        match_path(_strip(pattern), "x")
    except ValueError:
        return False
    return _surely_matches(_pattern_segments(pattern), _route_tokens(path))


def public_excuses(manifest: Manifest, path: str) -> bool:
    """Whether ``manifest.routes.public`` covers the route path ``path``.

    A templated path is covered only by one pattern that surely matches every
    concrete path it serves, and when it also serves ``/``, only if ``/`` is
    an entry too. A pattern that cannot be used covers nothing.

    Anchor: the list is read from the judging manifest the caller passes, which
    ``manifest_checks`` takes from ``ctx.manifest``, the default branch. The
    head tree's own ``security-arch.yaml`` is never read here, so a pull
    request cannot make its own routes public.
    """
    public = manifest.routes.public
    if not is_templated(path):
        return any(_public_literal_match(pattern, path) for pattern in public)
    if _could_be_root(path) and "/" not in public:
        return False
    return any(_public_templated_match(pattern, path) for pattern in public)


def _handler_name(handler: str | None) -> str | None:
    """``handler`` when it passes ``safe_qualname`` (ASCII identifier parts, at
    most 200 characters), else None."""
    return safe_qualname(handler)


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
        unread=frozenset(d for d in route.dependencies if d.name.startswith(UNREAD)),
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
        if is_templated(route.path):
            matching, covered = _templated_rules(rules, route.path)
        else:
            matching = [rule for rule in rules if _rule_matches(rule, route.path)]
            covered = bool(matching)
        if not covered and not public_excuses(manifest, route.path):
            out.append(_route_violation(route, NO_MATCHING_RULE, None))
        if not matching:
            continue
        for rule in matching:
            required = requirements.get(rule.requires)
            if required is None or required not in route.dependencies:
                out.append(_route_violation(route, MISSING_DEPENDENCY, rule.id))
    for construct in table.unresolvable:
        rule_id = UNRESOLVABLE_PREFIX + construct.reason.value
        file = construct.file if construct.file and validate_repo_path(construct.file) else None
        span = construct.lines if construct.span is None else construct.span
        out.append(
            RouteViolation(
                rule_id=rule_id,
                file=file,
                lines=construct.lines if file is not None else None,
                span=span if file is not None else None,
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
    table = extract_route_table(tree, is_test_path=is_test_surface(manifest, tree))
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


def _changed_blocks(
    head_tree: PythonTree, path: str, base_tree: PythonTree, previous: str
) -> dict[tuple[int, int], bool]:
    """The spans of the head file's blocks (``block_spans``), and for each whether
    the base file does not hold its text as a block, or holds it fewer times."""

    def blocks(tree: PythonTree, rel: str) -> dict[tuple[int, int], tuple[bytes, ...]]:
        module, source = tree.module(rel), tree.source(rel)
        if module is None or source is None:
            return {}
        lines = split_lines(source, python=True)
        return {(a, b): tuple(lines[a - 1 : b]) for a, b in block_spans(module)}

    before = Counter(blocks(base_tree, previous).values())
    after = blocks(head_tree, path)
    counts = Counter(after.values())
    return {span: counts[text] > before[text] for span, text in after.items()}


def _touching(
    changes: LineChanges, blocks: Mapping[tuple[int, int], bool]
) -> Callable[[int, int], bool]:
    """Whether the diff touches a span, for a block by its text as well.

    ``line_changes`` puts a deletion at the next line that is left. For the last
    lines of a block that is a line behind it, and for a neighbour in front it is
    the block's own first line. So for a block a deletion point says nothing, and
    its text does."""
    added = LineChanges(changes.changed, frozenset(), changes.whole_file)

    def touches(start: int, end: int) -> bool:
        block = blocks.get((start, end))
        if block is None:
            return changes.touches_range(start, end)
        return block or added.touches_range(start, end)

    return touches


def span_touched(
    changed: Sequence[ChangedFile], tables: RouteTables
) -> Callable[[str, tuple[int, int]], bool]:
    """Whether the diff touches ``span`` of the head file ``path``.

    Changed lines come from ``line_changes`` over the merge-base bytes (at the
    previous path for a rename) and the head bytes, changed definitions and
    loops from ``_changed_blocks``. An added file is touched throughout, and so
    is a changed file when either side cannot be read, or any changed file when
    there is no head tree (toward new). A file that is not among ``changed`` is
    never touched.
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
            if head is None or base is None or tables.base_tree is None:
                result = _always
            else:
                changes = line_changes(base, head, python=True)
                if changes.whole_file:  # over the line guard: no block is read
                    result = _always
                else:
                    blocks = _changed_blocks(tables.head_tree, path, tables.base_tree, previous)
                    result = _touching(changes, blocks)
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
    base_unread: dict[str, frozenset[Symbol]] = {}
    if tables.base is not None and tables.base_tree is not None:
        base_violations = route_violations(
            tables.base,
            manifest=manifest,
            requirements=route_requirements(
                manifest, tree=tables.base_tree, reference=tables.reference_tree
            ),
        )
        base_pending = [_pending(v, Novelty.PRE_EXISTING) for v in base_violations]
        for v in base_violations:
            base_unread[v.canonical] = base_unread.get(v.canonical, frozenset()) | v.unread
    diff_touches = span_touched(ctx.changed_files, tables)
    python_changed = any(
        name.endswith(".py")
        for changed in ctx.changed_files
        for name in (changed.path, changed.previous_path or "")
    )
    touched = [
        (v.rule_id == INCLUDE_LIMIT and python_changed)
        or not base_unread.get(v.canonical, frozenset()) <= v.unread
        or (v.file is not None and v.span is not None and diff_touches(v.file, v.span))
        for v in head_violations
    ]
    provisional = [_pending(v, Novelty.NEW) for v in head_violations]
    novelties = _novelty(provisional, base_pending, touched)
    return [_pending(v, novelty) for v, novelty in zip(head_violations, novelties, strict=True)]
