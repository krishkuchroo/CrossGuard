"""Trust-anchor hashing and the "changed" predicate (D-14).

A trust anchor is a qualified name from ``manifest.effective_trust_anchors()``
(trusted sanitizers, then auth dependencies, route rules' ``requires``
included). Its definition is the ``ast`` of its ``def`` or ``class``, plus the
same-module top-level statements that bind a name the definition loads,
transitively. The digest is taken over ``ast.dump`` without positions, so
reformatting or moving the definition keeps it, and any edit to the anchor or
to a constant, helper or import it references changes it.

The trusted reference tree is the default branch's checkout, else the merge
base's. An anchor is changed when it does not resolve to exactly one
definition on either side, when either digest cannot be taken, or when the
digests differ. A pull request cannot rely on an anchor it changed.

Stated gaps (deferred, CONTEXT): callees in other modules and attribute calls
such as ``self.x()`` or ``helpers.clean()`` are outside the hash, so an edit to
an imported helper's body does not change the anchor's digest (the import
statement itself is in the hash, so changing what is imported does).
"""

from __future__ import annotations

import ast
import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from crossguard_contracts import FindingKind, Manifest

from ..analysis.imports import package_of
from ..scanning.findings import PendingFinding
from ..scanning.fs import validate_repo_path
from ..types import ReviewContext
from .policy import manifest_check_pending
from .pytree import (
    PythonTree,
    Symbol,
    Unresolved,
    definition_node,
    resolve_qualified_name,
    scope_bindings,
)

TRUST_ANCHOR_RULE_PREFIX = "trust-anchor."
"""Followed by the default-branch manifest's qualified name."""


def reference_root(ctx: ReviewContext) -> Path | None:
    """The trusted tree anchors are compared against: the default branch's
    checkout, else the merge base's; None when neither is checked out."""
    return ctx.default_branch_dir if ctx.default_branch_dir is not None else ctx.merge_base_dir


def _loaded_names(node: ast.AST) -> set[str]:
    return {
        inner.id
        for inner in ast.walk(node)
        if isinstance(inner, ast.Name) and isinstance(inner.ctx, ast.Load)
    }


def definition_digest(tree: PythonTree, symbol: Symbol) -> str | None:
    """SHA-256 over the anchor's definition and the same-module top-level
    statements it references, transitively, without positions or formatting.

    None when the definition cannot be found again as exactly one ``def`` or
    ``class``.
    """
    anchor = definition_node(tree, symbol)
    module = tree.module(symbol.file)
    if anchor is None or module is None:
        return None
    package = package_of(symbol.file)
    binders: list[tuple[ast.stmt, frozenset[str]]] = [
        (stmt, frozenset(scope_bindings([stmt], package=package)))
        for stmt in module.body
        if stmt is not anchor
    ]
    added: list[ast.stmt] = []
    added_ids: set[int] = set()
    wanted = _loaded_names(anchor)
    seen_names: set[str] = set()
    while wanted - seen_names:
        fresh = wanted - seen_names
        seen_names |= fresh
        for stmt, names in binders:
            if id(stmt) in added_ids or not (names & fresh):
                continue
            added_ids.add(id(stmt))
            added.append(stmt)
            wanted |= _loaded_names(stmt)
    dumps = [ast.dump(anchor, include_attributes=False)]
    dumps.extend(sorted(ast.dump(stmt, include_attributes=False) for stmt in added))
    return hashlib.sha256(json.dumps(dumps).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AnchorState:
    """One trust anchor at the head and in the reference tree."""

    qualname: str
    head: Symbol | Unresolved
    reference: Symbol | Unresolved
    changed: bool


def _digest(tree: PythonTree | None, resolved: Symbol | Unresolved) -> str | None:
    if tree is None or isinstance(resolved, Unresolved):
        return None
    return definition_digest(tree, resolved)


def anchor_state(
    qualname: str, *, head: PythonTree | None, reference: PythonTree | None
) -> AnchorState:
    """Resolve ``qualname`` on both sides and say whether it changed.

    Changed when either side is unresolved (no tree included), either digest
    is None, or the digests differ.
    """
    at_head = resolve_qualified_name(head, qualname)
    at_reference = resolve_qualified_name(reference, qualname)
    head_digest = _digest(head, at_head)
    reference_digest = _digest(reference, at_reference)
    changed = head_digest is None or reference_digest is None or head_digest != reference_digest
    return AnchorState(qualname=qualname, head=at_head, reference=at_reference, changed=changed)


def anchor_states(
    ctx: ReviewContext,
    manifest: Manifest,
    *,
    head: PythonTree | None,
    reference: PythonTree | None,
) -> dict[str, AnchorState]:
    """Every effective trust anchor of ``manifest``, sanitizers then auth
    dependencies, deduplicated in that order. ``ctx`` is accepted so callers
    pass one review's inputs together; the trees are loaded by the caller."""
    del ctx
    anchors = manifest.effective_trust_anchors()
    names = dict.fromkeys([*anchors.trusted_sanitizers, *anchors.auth_dependencies])
    return {name: anchor_state(name, head=head, reference=reference) for name in names}


def definition_lines(tree: PythonTree | None, symbol: Symbol) -> tuple[int, int] | None:
    """First decorator (or ``def``/``class``) line through the last line."""
    if tree is None:
        return None
    node = definition_node(tree, symbol)
    if node is None:
        return None
    start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    end = node.end_lineno if node.end_lineno is not None else node.lineno
    return start, end


def trust_anchor_pending(
    states: dict[str, AnchorState],
    changed: Sequence[str],
    spans_for: Callable[[Symbol], tuple[int, int] | None],
) -> list[PendingFinding]:
    """One ``trust_anchor_changed`` finding per changed anchor the pull
    request touched: unresolvable at the head, or with its head or reference
    definition file among ``changed``.

    An anchor that differs only because the default branch moved on, in a file
    the pull request did not change, is changed but gives no finding.
    ``rule_id`` is ``trust-anchor.<qualified name>``; the name comes from the
    default-branch manifest. ``file`` and ``lines`` are the head definition's
    when it resolves (``spans_for`` gives the lines), else absent.
    """
    touched = set(changed)
    pending: list[PendingFinding] = []
    for qualname, state in states.items():
        if not state.changed:
            continue
        head = state.head
        reference = state.reference
        files = {s.file for s in (head, reference) if isinstance(s, Symbol)}
        if isinstance(head, Symbol) and not (files & touched):
            continue
        file: str | None = None
        lines: tuple[int, int] | None = None
        if isinstance(head, Symbol) and validate_repo_path(head.file):
            file = head.file
            lines = spans_for(head)
        kind = FindingKind.TRUST_ANCHOR_CHANGED
        pending.append(
            manifest_check_pending(
                kind,
                TRUST_ANCHOR_RULE_PREFIX + qualname,
                f"{kind.value}:{qualname}",
                file=file,
                lines=lines,
            )
        )
    return pending
