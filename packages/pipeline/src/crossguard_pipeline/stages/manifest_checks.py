"""manifest_checks: conformance against the default-branch manifest (spec 5.2 step 3)."""

from __future__ import annotations

from pathlib import Path

from crossguard_contracts import Finding, FindingKind, Manifest

from ..conformance.anchors import (
    anchor_states,
    definition_lines,
    reference_root,
    trust_anchor_pending,
)
from ..conformance.manifest_diff import (
    DOCUMENT,
    ManifestChange,
    ManifestDirection,
    compare_manifest_sources,
)
from ..conformance.policy import manifest_check_pending
from ..conformance.protected import (
    MANIFEST_PATH,
    changed_paths,
    manifest_status_pending,
    protected_file_pending,
)
from ..conformance.pytree import PythonTree
from ..conformance.route_check import route_auth_pending, route_check_applies, route_tables
from ..scanning.binding import bind_to_head
from ..scanning.findings import PendingFinding, build_findings
from ..scanning.fs import PathKind, classify_path, read_regular
from ..types import ReviewContext

MANIFEST_RULE_PREFIX = "manifest."
"""Followed by the changed field path, for example ``manifest.gate.mode``."""


class _Unreadable(Exception):
    """A checkout is absent or its manifest cannot be read as a regular file."""


def _read_manifest(root: Path | None, max_bytes: int) -> bytes | None:
    """The bytes of ``security-arch.yaml`` under ``root``; ``None`` when absent."""
    if root is None:
        raise _Unreadable
    try:
        if classify_path(root, MANIFEST_PATH) is PathKind.MISSING:
            return None
        return read_regular(root, MANIFEST_PATH, max_bytes=max_bytes)
    except OSError as exc:  # UnsafePathError is an OSError
        raise _Unreadable from exc


def _manifest_changes(ctx: ReviewContext, manifest: Manifest) -> tuple[ManifestChange, ...]:
    limit = manifest.gate.limits.max_file_bytes
    try:
        base = _read_manifest(ctx.merge_base_dir, limit)
        head = _read_manifest(ctx.head_dir, limit)
    except _Unreadable:
        return (ManifestChange(DOCUMENT, ManifestDirection.LOOSENED),)
    if base is None and ctx.manifest is not None:
        # The default branch has one now, so there is something to lose: when both sides gave an
        # older file this name, git merges the two without a conflict.
        return (ManifestChange(DOCUMENT, ManifestDirection.LOOSENED),)
    return compare_manifest_sources(base, head)


def manifest_change_pending(ctx: ReviewContext, manifest: Manifest) -> list[PendingFinding]:
    """One ``manifest_tightened`` or ``manifest_loosened`` finding per changed
    field path when the pull request changes ``security-arch.yaml``.

    The merge-base and head files are compared as data; neither judges. A
    missing checkout, or a file that cannot be read as a regular file within
    ``manifest.gate.limits.max_file_bytes``, is one loosening at ``document``.
    So is a merge base without the file when the default branch has a valid one.
    Raw keys from either file reach only the fingerprint.
    """
    if MANIFEST_PATH not in changed_paths(ctx.changed_files):
        return []
    pending: list[PendingFinding] = []
    for change in _manifest_changes(ctx, manifest):
        kind = (
            FindingKind.MANIFEST_TIGHTENED
            if change.direction is ManifestDirection.TIGHTENED
            else FindingKind.MANIFEST_LOOSENED
        )
        pending.append(
            manifest_check_pending(
                kind,
                MANIFEST_RULE_PREFIX + change.field_path,
                f"{kind.value}:{change.field_path}:{change.key}",
                file=MANIFEST_PATH,
            )
        )
    return pending


def _load_tree(root: Path | None, max_bytes: int) -> PythonTree | None:
    return None if root is None else PythonTree.load(root, max_bytes=max_bytes)


def _built(ctx: ReviewContext, pending: list[PendingFinding]) -> tuple[Finding, ...]:
    """The stage's findings, with the ids of the bound kinds tied to the head.

    ``scanning.binding.bind_to_head`` puts the head content a finding is about
    into its fingerprint, so an approval of one edit to a protected file, a
    manifest field or a trust anchor's file stops counting when another edit is
    pushed. Route violations keep their fingerprints: the differential compares
    them with the merge base's.
    """
    bound = bind_to_head(pending, head_dir=ctx.head_dir, head_sha=ctx.pr.head_sha)
    return build_findings(bound)


def manifest_checks(ctx: ReviewContext) -> tuple[Finding, ...]:
    """Policy findings from the manifest checks.

    The judging manifest is always ``ctx.manifest``, read from the default
    branch; with none, one ``manifest_missing`` or ``manifest_invalid`` finding
    is reported and the remaining checks run against ``Manifest()`` (contract
    defaults: default protected files, every path production, no route rules).
    The pull request's own ``security-arch.yaml`` is never used to judge.

    Checks: the manifest status, changed protected files, the field-by-field
    comparison of a changed ``security-arch.yaml``, changed trust anchors
    (D-14), and FastAPI route auth with default deny over the head and
    merge-base trees, marked new or pre-existing (D-17..D-21). Which routes need
    no dependency is ``routes.public`` of the judging manifest, so a pull request
    cannot make its own routes public; its change to that list is a finding of
    the comparison. A project that has no route rule and no public route in the
    judging manifest, and names ``fastapi`` or ``starlette`` in no ``.py`` file
    of the head or the merge-base tree, gets no route finding
    (``route_check_applies``): the adapter reads FastAPI only.

    All pending findings go through one ``build_findings`` call, so finding ids
    are assigned over the whole stage.

    Stated gaps (each fails toward a finding or a missed change, never a
    false pass of route auth): callees in other modules, and attribute calls,
    are outside an anchor's hash, so an edit to an imported helper's body does
    not change the anchor; a dependency re-exported through a package
    ``__init__`` is unresolvable; a conditional ``include_router`` adds no
    edge, so its routes are unreachable constructs; a decorated handler is a
    construct as well as a route, so its dependency is still checked; a tree
    that could shadow ``fastapi``, ``starlette``, ``uvicorn`` or ``typing`` is
    one construct and no route, while a module of such a name inside a regular
    package is a violation of its own and the routes are still read.

    Known bypasses (each has a strict expected-fail test; the stage reports
    nothing, or nothing new, for them):

    * route auth, a project without route rules that gets its FastAPI app only
      through another package and names ``fastapi`` or ``starlette`` in no file
      of its own;

    * route auth, a router the adapter does not track, used in call form or
      through ``.router.routes``, and in a file that imports neither
      ``fastapi`` nor ``starlette`` also through ``add_*``, ``mount`` or a hook
      decorator: re-exported through a package ``__init__`` or any other module
      (a decorator on it is a construct, the call form is not), returned by a
      function (``get_app().get(...)``, or passed on to a helper), made from an
      aliased base class, with ``FastAPI.__new__`` or ``type(...)``, from a
      factory that another module re-exports, reached through a non-literal
      ``import_module`` or a module kept under another name, or a parameter of
      a helper a test file calls with the router;
    * route auth, a router reached without naming it: ``request.app``,
      ``getattr`` on its module, ``sys.modules[...]``, ``gc``, ``globals()``,
      ``importlib.import_module('m').app``, ``__import__``, ``exec`` and
      ``eval`` of a string, or a route read back through a closure cell in a
      loop over ``app.routes`` that is accepted;
    * route auth, a framework module imported with a non-literal name;
    * route auth, library code replaced through another name of a framework
      class, ``__dict__`` or ``mock.patch.object``, or
      ``contextlib.asynccontextmanager``, the function's ``__code__`` or the
      attribute of its module replaced around an accepted lifespan function;
    * route auth, the same uses added through a place that is not followed (the
      parameter of a helper that is given the router, an attribute, a container
      item, a name bound together with others or by a walrus, a kept
      ``app.routes``, a refused alias), of a router whose own finding is
      pre-existing;
    * route auth, a guard taken elsewhere from the routes of an app made in one
      of these ways: its routes are not in the table;
    * route auth, a use in a file that has a module of the router's module path
      in its own source root as well;
    * route auth, a change in another place to what a finding is about (the
      definition of a decorator, the class given to ``add_middleware``, the
      function given to ``add_exception_handler``): the finding stays
      pre-existing;
    * trust anchors, another module mutating or rebinding an anchor or a
      global it reads (``deps.ROLES.add(...)``, ``deps.require_admin = ...``),
      which is outside the anchor's digest;
    * triage, a test helper that production loads by path
      (``runpy.run_path``, ``exec(open(...).read())``,
      ``importlib.util.spec_from_file_location``) is suppressed by path.

    Every other use of a known router outside the forms
    ``conformance.fastapi_routes`` reads is a violation.
    """
    manifest = ctx.manifest or Manifest()
    pending: list[PendingFinding] = []
    status = manifest_status_pending(ctx)
    if status is not None:
        pending.append(status)
    pending.extend(protected_file_pending(manifest, ctx.changed_files))
    pending.extend(manifest_change_pending(ctx, manifest))
    if not ctx.changed_files and ctx.head_dir is None:
        return _built(ctx, pending)
    limit = manifest.gate.limits.max_file_bytes
    head_tree = _load_tree(ctx.head_dir, limit)
    reference_dir = reference_root(ctx)
    base_tree = _load_tree(ctx.merge_base_dir, limit)
    reference_tree = (
        base_tree if reference_dir == ctx.merge_base_dir else _load_tree(reference_dir, limit)
    )
    if ctx.changed_files:
        # With no head checkout every anchor is unresolvable at the head, so
        # every anchor is a finding (fail closed).
        states = anchor_states(ctx, manifest, head=head_tree, reference=reference_tree)
        pending.extend(
            trust_anchor_pending(
                states,
                changed_paths(ctx.changed_files),
                lambda symbol: definition_lines(head_tree, symbol),
            )
        )
    # Route auth runs whenever there is a head checkout, so pre-existing
    # violations are reported as pre_existing; with no head checkout and
    # changed files it is one no-head-checkout finding.
    if route_check_applies(manifest, head=head_tree, base=base_tree):
        tables = route_tables(
            ctx, manifest, head_tree=head_tree, base_tree=base_tree, reference_tree=reference_tree
        )
        pending.extend(route_auth_pending(ctx, manifest, tables))
    return _built(ctx, pending)
