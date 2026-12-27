"""A grounded net-new claim as a ``Finding`` that code wrote (spec 5.2 step 6).

Of a claim this module reads the CWE, the file and the lines it cites, and
the rule id it cites. The CWE becomes a number, and the finding's CWE and rule
id are written from that number. The file on the finding is the path code
wrote into the envelope. The lines are copied as numbers. The rule id is kept
only when it equals an id of the default branch's manifest, and what is kept
is the manifest's string. The severity comes from the severity map, the
enclosing function from the head file. A claim's quote, its symbol and its
prose are read by ``grounding`` alone, to compare them, and by nothing here.

A claim that fails ``c1`` becomes no finding and is counted by its reason.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import Final, NamedTuple

from crossguard_contracts import (
    Enforce,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Manifest,
    NetNewFinding,
    Novelty,
    Severity,
    SurfaceClass,
)

from ..analysis.imports import build_import_graph
from ..analysis.pysource import (
    Scope,
    enclosing_function,
    enclosing_scope,
    parse_module,
    scope_spans,
)
from ..scanning.findings import (
    PendingFinding,
    build_findings,
    digest_text,
    fingerprint,
    severity_for,
)
from ..scanning.fs import validate_repo_path
from ..types import DroppedCount, ReviewContext, VerifyResult
from .details import GroundingDetail
from .grounding import ChangedWindows, lines_overlap, place_claim
from .head import HeadFiles

TOOL: Final = "crossguard"
"""The tool name on a net-new finding: this pipeline wrote it, no scanner did."""

RULE_PREFIX: Final = "llm.net-new.cwe-"
"""A net-new finding's rule id is this and the number of its CWE."""


class OnProduction:
    """Whether a file counts as production when a severity is chosen.

    The rule is the scan stage's (``_on_production`` and ``_Production`` in
    ``stages.scan``, which are private there, so it is repeated): the file is
    on a production surface of the default branch's manifest, or it is
    reached by import from a production module of the head checkout. Whenever
    that cannot be told, the file counts as production, which gives the
    higher severity: no manifest, a path that cannot be classified, no
    checkout, an import graph that cannot be built. The import closure is
    built at most once, and only when a file sits on another surface. Today
    that does not happen in this stage: a claim is grounded only inside the
    changed lines of a file on a production surface (``ChangedWindows``).

    Anchor: the surfaces are the default branch manifest's. The pull request
    writes the imports, and an import can only add a file to production.
    """

    def __init__(self, ctx: ReviewContext) -> None:
        self._ctx = ctx
        self._closure: frozenset[str] | None = None
        self._failed = False

    def _on_surface(self, path: str) -> bool:
        manifest = self._ctx.manifest
        if manifest is None or not validate_repo_path(path):
            return True
        try:
            return manifest.surface_for(path) is SurfaceClass.PRODUCTION
        except ValueError:
            return True

    def _build(self) -> frozenset[str] | None:
        root = self._ctx.head_dir
        if root is None:
            return None
        max_bytes = (self._ctx.manifest or Manifest()).gate.limits.max_file_bytes
        graph = build_import_graph(root, max_bytes=max_bytes)
        return graph.production_closure(self._on_surface)

    def __call__(self, path: str) -> bool:
        if self._on_surface(path):
            return True
        if self._closure is None and not self._failed:
            try:
                self._closure = self._build()
            except Exception:
                self._closure = None
            self._failed = self._closure is None
        return self._closure is None or path in self._closure


def severity_of(cwe: str, *, on_production: bool) -> Severity:
    """The severity of a net-new finding, from the severity map and nothing else.

    It is chosen by the CWE and by whether the file counts as production. No
    tool rated the finding, so a CWE the map has no rule for, and a mapped
    one off production, get the map's fallback for a missing rating.
    """
    severity, _ = severity_for(FindingClass.SAST, (cwe,), None, on_production=on_production)
    return severity


def cited_rule(manifest: Manifest | None, cited: str | None) -> str | None:
    """The manifest's own id of the rule a claim cites, or ``None``.

    Anchor: ``manifest`` is the default branch's, which the pull request
    cannot write. The cited text is only compared, by equality, with the ids
    of its ``rules``; the id of a route rule and any other text is left out,
    and what is kept is the manifest's string. The gate looks the id up again
    and reads the rule's ``enforce`` itself, so an id kept here blocks nothing
    on its own.
    """
    if manifest is None or cited is None:
        return None
    return next((rule.id for rule in manifest.rules if rule.id == cited), None)


def blocking_rules(manifest: Manifest | None) -> frozenset[str]:
    """The ids of the default branch manifest's rules with ``enforce: block``."""
    if manifest is None:
        return frozenset()
    return frozenset(rule.id for rule in manifest.rules if rule.enforce is Enforce.BLOCK)


class _Scopes:
    """The definitions of each head file that is Python, parsed at most once.

    A file that does not parse has no definition: every line of it is at
    module level.
    """

    def __init__(self, head: HeadFiles) -> None:
        self._head = head
        self._spans: dict[str, tuple[Scope, ...]] = {}

    def of(self, path: str) -> tuple[Scope, ...]:
        if path not in self._spans:
            data = self._head.data(path)
            python = data is not None and self._head.python(path)
            tree = parse_module(data) if data is not None and python else None
            self._spans[path] = () if tree is None else scope_spans(tree)
        return self._spans[path]


class KeptClaim(NamedTuple):
    """One net-new finding: the first claim that made it, and what code wrote from it."""

    claim: NetNewFinding
    finding: Finding
    manifest_rule: str | None
    """The cited rule's id as the manifest writes it. Equal to ``finding.manifest_rule``."""
    envelope_index: int
    places: tuple[LineRange, ...]
    """The lines of this claim and of every claim merged into it."""


@dataclass(frozen=True)
class NetNewOutcome:
    """The net-new findings of a run and the counts of what became none."""

    kept: tuple[KeptClaim, ...]
    """In the order of ``CorroborationResult.net_new``: by file and first line."""
    dropped: tuple[DroppedCount, ...]
    """The claims that failed ``c1``, by reason, sorted by reason."""
    merged: int
    """Claims that repeated an earlier one of the run."""


class _Writer:
    """Writes the pending finding of a grounded claim."""

    def __init__(self, ctx: ReviewContext, head: HeadFiles) -> None:
        self._manifest = ctx.manifest
        self._scopes = _Scopes(head)
        self._on_production = OnProduction(ctx)

    def pending(self, claim: NetNewFinding, file: str, number: int) -> PendingFinding:
        """Every field but the id. ``file`` is the envelope's path and
        ``number`` the CWE's number, as ``place_claim`` gave them.

        The fingerprint is over the tool, the rule id, the file and a digest
        of the CWE and the enclosing scope (function, else class, else the
        module). No line number is in it, so the finding keeps its id when
        its lines move inside the scope, from one attempt to the next.
        """
        cwe = f"CWE-{number}"
        rule_id = f"{RULE_PREFIX}{number}"
        start, end = claim.cited_lines.start, claim.cited_lines.end
        spans = self._scopes.of(file)
        scope = enclosing_scope(spans, start)
        content = json.dumps([cwe, scope.kind.value, scope.qualname])
        return PendingFinding(
            fingerprint=fingerprint(TOOL, rule_id, file, digest_text(content)),
            source=FindingSource.LLM,
            finding_class=FindingClass.SAST,
            kind=FindingKind.LLM_NET_NEW,
            tool=TOOL,
            rule_id=rule_id,
            severity=severity_of(cwe, on_production=self._on_production(file)),
            novelty=Novelty.NEW,
            cwe=cwe,
            file=file,
            lines=LineRange(start=start, end=end),
            enclosing_function=enclosing_function(spans, start),
            manifest_rule=cited_rule(self._manifest, claim.manifest_rule),
        )


def _place(fingerprint_: str, lines: LineRange | None) -> tuple[str, int, int]:
    """What tells two kept claims apart: no two share a fingerprint and overlap."""
    return (fingerprint_, 0, 0) if lines is None else (fingerprint_, lines.start, lines.end)


def _repeats(pending: PendingFinding, earlier: PendingFinding) -> bool:
    """The same claim again: one fingerprint, so one file, CWE and scope, and
    lines that overlap."""
    if pending.fingerprint != earlier.fingerprint or pending.file != earlier.file:
        return False
    if pending.lines is None or earlier.lines is None:
        return False
    return lines_overlap(pending.lines, earlier.lines)


def net_new_findings(ctx: ReviewContext, verified: VerifyResult, head: HeadFiles) -> NetNewOutcome:
    """The model's own findings of a run, as findings that code wrote.

    The claims that cite a rule which blocks are walked first and then the
    others, each group in call order: the envelopes in order, and in each the
    claims in order. A claim that fails ``place_claim`` becomes nothing and is
    counted under its reason. A claim that repeats a kept one is merged into it
    and counted: the kept claim's lines, rule and envelope stay, and the lines
    of the other are kept beside them for the stability check. So a claim
    that could block is never merged into one that could not. A claim at the
    place of a scanner finding is a finding of its own.
    ``build_findings`` then gives the ids and the order: two findings with one
    fingerprint get occurrence indexes in the order of their lines.
    """
    changed = ChangedWindows(ctx, head)
    writer = _Writer(ctx, head)
    drops: Counter[str] = Counter()
    merged = 0
    kept: list[tuple[PendingFinding, NetNewFinding, int]] = []
    by_fingerprint: dict[str, list[PendingFinding]] = {}
    places: dict[tuple[str, int, int], list[LineRange]] = {}
    blocking = blocking_rules(ctx.manifest)
    claims = [
        (claim, envelope, index)
        for index, envelope in enumerate(verified.envelopes)
        for claim in envelope.verdict.net_new_findings
    ]
    claims.sort(key=lambda entry: entry[0].manifest_rule not in blocking)
    for claim, envelope, envelope_index in claims:
        placed = place_claim(claim, envelope, head, changed)
        if isinstance(placed, GroundingDetail):
            drops[placed.value] += 1
            continue
        pending = writer.pending(claim, placed.file, placed.number)
        earlier = by_fingerprint.setdefault(pending.fingerprint, [])
        same = next((other for other in earlier if _repeats(pending, other)), None)
        if same is not None:
            places[_place(same.fingerprint, same.lines)].append(claim.cited_lines)
            merged += 1
            continue
        earlier.append(pending)
        places[_place(pending.fingerprint, pending.lines)] = [claim.cited_lines]
        kept.append((pending, claim, envelope_index))

    made = {
        _place(pending.fingerprint, pending.lines): (claim, pending.manifest_rule, index)
        for pending, claim, index in kept
    }
    ordered: list[KeptClaim] = []
    for finding in build_findings([pending for pending, _, _ in kept]):
        place = _place(finding.fingerprint, finding.lines)
        claim, rule, index = made[place]
        ordered.append(KeptClaim(claim, finding, rule, index, tuple(places[place])))
    return NetNewOutcome(
        kept=tuple(ordered),
        dropped=tuple(DroppedCount(reason, count) for reason, count in sorted(drops.items())),
        merged=merged,
    )
