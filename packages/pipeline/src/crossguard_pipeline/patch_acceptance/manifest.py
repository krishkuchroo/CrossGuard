"""``check_manifest``: whether a patch breaks a rule the manifest checks hold a
pull request to.

A patch is made for one finding, and only that finding is looked at again
afterwards. The patch may still take a dependency from a route the manifest
protects, change a function the manifest trusts, or hide a line from the
scanners. When it is committed the manifest checks would report that, so it is
refused before.
"""

from __future__ import annotations

from collections import Counter

from crossguard_contracts import Manifest

from ..conformance.anchors import definition_digest, reference_root
from ..conformance.pytree import PythonTree, Symbol, resolve_qualified_name
from ..conformance.route_check import route_check_applies
from ..scanning.fs import read_regular
from ..scanning.suppressions import INLINE_MARKERS
from ..types import ReviewContext
from .outcome import Outcome, PatchDetail
from .recheck import RouteReading
from .tree import PatchedTree


def _digests(manifest: Manifest, tree: PythonTree) -> dict[str, str | None]:
    """The digest of every trust anchor of ``manifest`` that ``tree`` defines."""
    anchors = manifest.effective_trust_anchors()
    names = dict.fromkeys([*anchors.trusted_sanitizers, *anchors.auth_dependencies])
    found = {name: resolve_qualified_name(tree, name) for name in names}
    return {
        name: definition_digest(tree, symbol) if isinstance(symbol, Symbol) else None
        for name, symbol in found.items()
    }


def _markers(source: bytes) -> Counter[str]:
    """How many lines hold each mark that asks a scanner to pass over a line."""
    lines = source.splitlines()
    return Counter(
        name for name, mark in INLINE_MARKERS.items() for line in lines if mark.search(line)
    )


def check_manifest(ctx: ReviewContext, path: str, tree: PatchedTree) -> Outcome:
    """Whether the patched tree breaks no rule more than the head tree. It can
    only refuse, for a finding of every kind, in this order:

    * the changed file has more lines with a scanner's suppression mark:
      ``adds-suppression``;
    * a trust anchor of the manifest is not defined as it was in the head tree,
      with everything in its module (``conformance.anchors``):
      ``changes-trust-anchor``;
    * a route violation the head tree does not have, or not as often:
      ``new-route-violation``. Left out for a project the route check does not
      apply to (``route_check_applies``), as in the manifest checks.

    No other manifest check can answer differently: ``check_shape`` refuses the
    protected files, and the manifest is one of them.

    Anchors: the rules, the public routes and the names of the trust anchors
    are the default-branch manifest's, the contract's defaults without one. A
    dependency a rule requires is resolved in the reference tree. The head tree
    is read by code from the head checkout and the patched one from a workspace
    only this process writes; both are read in the same way.
    """
    if ctx.head_dir is None:
        return Outcome(False, PatchDetail.NO_HEAD_CHECKOUT.value)
    if _markers(read_regular(tree.root, path)) - _markers(read_regular(ctx.head_dir, path)):
        return Outcome(False, PatchDetail.ADDS_SUPPRESSION.value)
    manifest = ctx.manifest if ctx.manifest is not None else Manifest()
    limit = manifest.gate.limits.max_file_bytes
    head = PythonTree.load(ctx.head_dir, max_bytes=limit)
    patched = PythonTree.load(tree.root, max_bytes=limit)
    if _digests(manifest, head) != _digests(manifest, patched):
        return Outcome(False, PatchDetail.CHANGES_TRUST_ANCHOR.value)
    base = ctx.merge_base_dir
    base_tree = None if base is None else PythonTree.load(base, max_bytes=limit)
    if not route_check_applies(manifest, head=head, base=base_tree):
        return Outcome(True)
    root = reference_root(ctx)
    reference = None if root is None else PythonTree.load(root, max_bytes=limit)
    before = RouteReading.of(head, manifest, reference).fingerprints()
    after = RouteReading.of(patched, manifest, reference).fingerprints()
    if after - before:
        return Outcome(False, PatchDetail.NEW_ROUTE_VIOLATION.value)
    return Outcome(True)
