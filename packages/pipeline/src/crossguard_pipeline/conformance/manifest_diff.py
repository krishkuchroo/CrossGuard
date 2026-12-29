"""Field-by-field comparison of a changed ``security-arch.yaml`` (spec 5.2 step 3b).

The pull request's manifest is data, never the judge: the merge-base version is
compared with the head version, and each changed field path is classed
``tightened`` or ``loosened`` from a closed table. Tightening is only what the
table names (shrinking an allowlist, adding a protected path, raising a
requirement). A field the table does not name is compared by equality and any
difference is loosening; a head manifest that is missing, not UTF-8, not YAML
or not a valid ``Manifest`` is one loosening at ``document``. So is a merge-base
manifest that is there and is not valid: what it was meant to say cannot be
told, and neither can what the head takes away from it. A merge base without a
manifest compares as the contract's defaults.

``routes`` is compared field by field. Any change of ``routes.framework`` or
``routes.rules`` is loosening. ``routes.public`` is a set: an entry the base
does not have is loosening (an added entry, and a changed or widened pattern,
which is a removal plus an addition), and a change that only removes entries
is tightening.

Manifest text is read by ``load_manifest`` and ``parse_manifest`` only, which
refuse a document that is too large once its aliases are written out. The
bound is on the text itself, so no spelling of the same document avoids it.

``ManifestChange.field_path`` is code-written: map keys and list-entry ids
from either manifest (profile names, MCP server names, rule ids) appear as
``*``. The raw keys go only into ``ManifestChange.key``, which callers hash
into a fingerprint and never put into a ``Finding`` field.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

import yaml
from pydantic import BaseModel

from crossguard_contracts import (
    Agent,
    AgentProfile,
    ArchRule,
    AutoDismiss,
    Enforce,
    Gate,
    GateMode,
    Manifest,
    McpServer,
    Proof,
    Routes,
    SizeLimits,
    SurfaceClass,
    TrustAnchors,
)


class ManifestDirection(StrEnum):
    TIGHTENED = "tightened"
    LOOSENED = "loosened"


@dataclass(frozen=True)
class ManifestChange:
    """One changed field path. ``key`` holds the raw map keys, joined with ``/``."""

    field_path: str
    direction: ManifestDirection
    key: str = ""


DOCUMENT = "document"
"""The field path of a head manifest that is missing or does not validate."""

_T = ManifestDirection.TIGHTENED
_L = ManifestDirection.LOOSENED

type _Out = list[ManifestChange]
type _Handler[M] = Callable[[str, str, M, M, _Out], None]
"""(field path, key, base parent model, head parent model, output)."""


def _join(prefix: str, name: str) -> str:
    return f"{prefix}.{name}" if prefix else name


def _join_key(key: str, part: str) -> str:
    return f"{key}/{part}" if key else part


def _compare_model[M: BaseModel](
    prefix: str, key: str, table: Mapping[str, _Handler[M]], base: M, head: M, out: _Out
) -> None:
    """Every field of ``base``'s model, through ``table``; unnamed fields by equality."""
    for name in type(base).model_fields:
        path = _join(prefix, name)
        handler = table.get(name)
        if handler is not None:
            handler(path, key, base, head, out)
        elif getattr(base, name) != getattr(head, name):
            out.append(ManifestChange(path, _L, key))


def _sets(
    path: str, key: str, base: Iterable[Hashable], head: Iterable[Hashable], *, grow: bool
) -> ManifestChange | None:
    b, h = set(base), set(head)
    if b == h:
        return None
    tightened = h >= b if grow else h <= b
    return ManifestChange(path, _T if tightened else _L, key)


def _grow[M](get: Callable[[M], Iterable[Hashable]]) -> _Handler[M]:
    """A list where only a superset is tightening."""

    def handle(path: str, key: str, base: M, head: M, out: _Out) -> None:
        change = _sets(path, key, get(base), get(head), grow=True)
        if change is not None:
            out.append(change)

    return handle


def _shrink[M](get: Callable[[M], Iterable[Hashable]]) -> _Handler[M]:
    """A list where only a subset is tightening."""

    def handle(path: str, key: str, base: M, head: M, out: _Out) -> None:
        change = _sets(path, key, get(base), get(head), grow=False)
        if change is not None:
            out.append(change)

    return handle


def _any_change[M](get: Callable[[M], object]) -> _Handler[M]:
    """A value where every change is loosening."""

    def handle(path: str, key: str, base: M, head: M, out: _Out) -> None:
        if get(base) != get(head):
            out.append(ManifestChange(path, _L, key))

    return handle


def _same[M](path: str, key: str, base: M, head: M, out: _Out) -> None:
    """A field equal on both sides by construction (the id an entry was paired on)."""
    del path, key, base, head, out


def _ordered[M, V](get: Callable[[M], V], rank: Mapping[V, int]) -> _Handler[M]:
    """A value on a scale: a higher rank is tightening, a lower one loosening."""

    def handle(path: str, key: str, base: M, head: M, out: _Out) -> None:
        b, h = get(base), get(head)
        if b == h:
            return
        tightened = b in rank and h in rank and rank[h] > rank[b]
        out.append(ManifestChange(path, _T if tightened else _L, key))

    return handle


def _decrease_tightens[M](get: Callable[[M], int]) -> _Handler[M]:
    """A numeric cap: a decrease is tightening, an increase loosening."""

    def handle(path: str, key: str, base: M, head: M, out: _Out) -> None:
        b, h = get(base), get(head)
        if b != h:
            out.append(ManifestChange(path, _T if h < b else _L, key))

    return handle


def _nested[M, C: BaseModel](
    get: Callable[[M], C], table: Mapping[str, _Handler[C]]
) -> _Handler[M]:
    def handle(path: str, key: str, base: M, head: M, out: _Out) -> None:
        _compare_model(path, key, table, get(base), get(head), out)

    return handle


def _surfaces(path: str, key: str, base: Manifest, head: Manifest, out: _Out) -> None:
    """Tightened only when every removed rule is non-production, every added rule
    is production, and the rules kept stay in the same relative order."""
    b = [(rule.pattern, rule.surface) for rule in base.surfaces]
    h = [(rule.pattern, rule.surface) for rule in head.surfaces]
    if b == h:
        return
    b_set, h_set = set(b), set(h)
    removed = b_set - h_set
    added = h_set - b_set
    kept_order = [e for e in b if e in h_set] == [e for e in h if e in b_set]
    tightened = (
        kept_order
        and all(surface is not SurfaceClass.PRODUCTION for _, surface in removed)
        and all(surface is SurfaceClass.PRODUCTION for _, surface in added)
    )
    out.append(ManifestChange(path, _T if tightened else _L, key))


_ENFORCE_RANK: Mapping[Enforce, int] = {Enforce.ADVISE: 0, Enforce.BLOCK: 1}
_MODE_RANK: Mapping[GateMode, int] = {GateMode.SHADOW: 0, GateMode.ENFORCE: 1}

_ARCH_RULE_TABLE: Mapping[str, _Handler[ArchRule]] = {
    "id": _same,
    "description": _any_change(lambda r: r.description),
    "enforce": _ordered(lambda r: r.enforce, _ENFORCE_RANK),
}


def _rules(path: str, key: str, base: Manifest, head: Manifest, out: _Out) -> None:
    """Rules keyed by id: added or removed is loosening; a rule on both sides is
    compared field by field."""
    b = {rule.id: rule for rule in base.rules}
    h = {rule.id: rule for rule in head.rules}
    entry = _join(path, "*")
    for rule_id in sorted(b.keys() ^ h.keys()):
        out.append(ManifestChange(entry, _L, _join_key(key, rule_id)))
    for rule_id in sorted(b.keys() & h.keys()):
        _compare_model(
            entry, _join_key(key, rule_id), _ARCH_RULE_TABLE, b[rule_id], h[rule_id], out
        )


def _mount_set(server: McpServer) -> list[tuple[str, str, bool]]:
    return [(m.source, m.target, m.read_only) for m in server.mounts]


def _tools(path: str, key: str, base: McpServer, head: McpServer, out: _Out) -> None:
    """Tightened only when the head's tools are a strict subset of the base's
    (same names, same pinned hashes)."""
    b, h = set(base.tools.items()), set(head.tools.items())
    if b == h:
        return
    out.append(ManifestChange(path, _T if h < b else _L, key))


def _asks_first(path: str, key: str, base: McpServer, head: McpServer, out: _Out) -> None:
    """Loosened when a tool the head still has is no longer marked. A marked tool that is gone
    from the server altogether is seen by ``_tools``."""
    b, h = set(base.asks_first), set(head.asks_first)
    if (b - h) & head.tools.keys():
        out.append(ManifestChange(path, _L, key))
    elif h - b:
        out.append(ManifestChange(path, _T, key))


_MCP_SERVER_TABLE: Mapping[str, _Handler[McpServer]] = {
    "name": _same,
    "image": _any_change(lambda s: s.image),
    "image_digest": _any_change(lambda s: s.image_digest),
    "mounts": _shrink(_mount_set),
    "egress": _shrink(lambda s: s.egress),
    "tools": _tools,
    "asks_first": _asks_first,
}


def _has_duplicates(names: Sequence[str]) -> bool:
    return len(set(names)) != len(names)


def _mcp_servers(path: str, key: str, base: AgentProfile, head: AgentProfile, out: _Out) -> None:
    """Servers keyed by name: only in base is tightening, only in head loosening.
    A duplicate name on either side makes the whole list loosened."""
    if base.mcp_servers == head.mcp_servers:
        return
    b_names = [s.name for s in base.mcp_servers]
    h_names = [s.name for s in head.mcp_servers]
    if _has_duplicates(b_names) or _has_duplicates(h_names):
        out.append(ManifestChange(path, _L, key))
        return
    b = {s.name: s for s in base.mcp_servers}
    h = {s.name: s for s in head.mcp_servers}
    entry = _join(path, "*")
    for name in sorted(b.keys() - h.keys()):
        out.append(ManifestChange(entry, _T, _join_key(key, name)))
    for name in sorted(h.keys() - b.keys()):
        out.append(ManifestChange(entry, _L, _join_key(key, name)))
    for name in sorted(b.keys() & h.keys()):
        _compare_model(entry, _join_key(key, name), _MCP_SERVER_TABLE, b[name], h[name], out)


_AGENT_PROFILE_TABLE: Mapping[str, _Handler[AgentProfile]] = {
    "allowed_tools": _shrink(lambda p: p.allowed_tools),
    "egress_allowlist": _shrink(lambda p: p.egress_allowlist),
    "writable_paths": _shrink(lambda p: p.writable_paths),
    "push_remotes": _shrink(lambda p: p.push_remotes),
    "pr_base_repositories": _shrink(lambda p: p.pr_base_repositories),
    "protected_branches": _grow(lambda p: p.protected_branches),
    "mcp_servers": _mcp_servers,
}


def _profiles(path: str, key: str, base: Agent, head: Agent, out: _Out) -> None:
    """Profiles keyed by name: only in base is tightening, only in head loosening."""
    b, h = base.profiles, head.profiles
    entry = _join(path, "*")
    for name in sorted(b.keys() - h.keys()):
        out.append(ManifestChange(entry, _T, _join_key(key, name)))
    for name in sorted(h.keys() - b.keys()):
        out.append(ManifestChange(entry, _L, _join_key(key, name)))
    for name in sorted(b.keys() & h.keys()):
        _compare_model(entry, _join_key(key, name), _AGENT_PROFILE_TABLE, b[name], h[name], out)


_AGENT_TABLE: Mapping[str, _Handler[Agent]] = {"profiles": _profiles}

_AUTO_DISMISS_TABLE: Mapping[str, _Handler[AutoDismiss]] = {
    "low": _grow(lambda a: a.low),
    "medium": _grow(lambda a: a.medium),
    "high": _grow(lambda a: a.high),
    "critical": _grow(lambda a: a.critical),
}

_SIZE_LIMITS_TABLE: Mapping[str, _Handler[SizeLimits]] = {
    "max_file_bytes": _decrease_tightens(lambda s: s.max_file_bytes),
    "max_diff_bytes": _decrease_tightens(lambda s: s.max_diff_bytes),
    "max_patch_changed_lines": _decrease_tightens(lambda s: s.max_patch_changed_lines),
    "patch_window_lines": _decrease_tightens(lambda s: s.patch_window_lines),
}

_PROOF_TABLE: Mapping[str, _Handler[Proof]] = {"fixtures": _shrink(lambda p: p.fixtures)}

_GATE_TABLE: Mapping[str, _Handler[Gate]] = {
    "mode": _ordered(lambda g: g.mode, _MODE_RANK),
    "auto_dismiss": _nested(lambda g: g.auto_dismiss, _AUTO_DISMISS_TABLE),
    "waiver_approvers": _shrink(lambda g: g.waiver_approvers),
    "escalation_triggers": _any_change(lambda g: g.escalation_triggers),
    "limits": _nested(lambda g: g.limits, _SIZE_LIMITS_TABLE),
    "proof": _nested(lambda g: g.proof, _PROOF_TABLE),
}

_TRUST_ANCHORS_TABLE: Mapping[str, _Handler[TrustAnchors]] = {
    "trusted_sanitizers": _shrink(lambda t: t.trusted_sanitizers),
    "auth_dependencies": _grow(lambda t: t.auth_dependencies),
}

_ROUTES_TABLE: Mapping[str, _Handler[Routes]] = {
    "framework": _any_change(lambda r: r.framework),
    "rules": _any_change(lambda r: r.rules),
    "public": _shrink(lambda r: r.public),
}

_MANIFEST_TABLE: Mapping[str, _Handler[Manifest]] = {
    "schema_version": _any_change(lambda m: m.schema_version),
    "surfaces": _surfaces,
    "sensitive_paths": _grow(lambda m: m.sensitive_paths),
    "secret_paths": _grow(lambda m: m.secret_paths),
    "human_approval_paths": _grow(lambda m: m.human_approval_paths),
    "protected_files": _grow(lambda m: m.protected_files),
    "routes": _nested(lambda m: m.routes, _ROUTES_TABLE),
    "rules": _rules,
    "trust_anchors": _nested(lambda m: m.trust_anchors, _TRUST_ANCHORS_TABLE),
    "untrusted_inputs": _grow(lambda m: m.untrusted_inputs),
    "trust": _any_change(lambda m: m.trust),
    "agent": _nested(lambda m: m.agent, _AGENT_TABLE),
    "gate": _nested(lambda m: m.gate, _GATE_TABLE),
}

HANDLED_FIELDS: Mapping[str, frozenset[str]] = {
    "Manifest": frozenset(_MANIFEST_TABLE),
    "Gate": frozenset(_GATE_TABLE),
    "Agent": frozenset(_AGENT_TABLE),
    "AgentProfile": frozenset(_AGENT_PROFILE_TABLE),
    "McpServer": frozenset(_MCP_SERVER_TABLE),
    "ArchRule": frozenset(_ARCH_RULE_TABLE),
    "AutoDismiss": frozenset(_AUTO_DISMISS_TABLE),
    "TrustAnchors": frozenset(_TRUST_ANCHORS_TABLE),
    "SizeLimits": frozenset(_SIZE_LIMITS_TABLE),
    "Proof": frozenset(_PROOF_TABLE),
    "Routes": frozenset(_ROUTES_TABLE),
}
"""The field names each model's table classes; any other field is loosening on change."""


def compare_manifests(base: Manifest, head: Manifest) -> tuple[ManifestChange, ...]:
    """Every changed field path between two manifests, sorted by ``(field_path, key)``."""
    out: _Out = []
    _compare_model("", "", _MANIFEST_TABLE, base, head, out)
    unique = dict.fromkeys(out)
    return tuple(sorted(unique, key=lambda c: (c.field_path, c.key)))


MANIFEST_MAX_NODES: Final = 100_000
"""The most YAML nodes a manifest may have with every alias written out."""
MANIFEST_MAX_CHARS: Final = 2_000_000
"""The most characters its scalars may hold, counted the same way. A separate
limit, because one long text used many times has few nodes."""


def _children(node: yaml.Node) -> list[yaml.Node]:
    if isinstance(node, yaml.MappingNode):
        return [part for pair in node.value for part in pair]
    if isinstance(node, yaml.SequenceNode):
        return list(node.value)
    return []


def _too_large(root: yaml.Node) -> bool:
    """Whether the document under ``root``, with every alias written out, is
    over ``MANIFEST_MAX_NODES`` or ``MANIFEST_MAX_CHARS``.

    Each distinct node is counted once and its two counts are added wherever
    the node is used, so the work is proportional to the text and not to what
    it stands for. The count stops at either limit. A node met again while it
    is being counted contains itself and is over both. Iterative, so a deep
    document cannot exhaust the stack here.
    """
    counted: dict[int, tuple[int, int]] = {}
    entered: set[int] = set()
    stack = [root]
    while stack:
        node = stack[-1]
        key = id(node)
        if key in counted:
            stack.pop()
            continue
        children = _children(node)
        if key not in entered:
            entered.add(key)
            pending = [child for child in children if id(child) not in counted]
            if any(id(child) in entered for child in pending):
                return True
            if pending:
                stack.extend(pending)
                continue
        nodes = 1
        chars = len(node.value) if isinstance(node, yaml.ScalarNode) else 0
        for child in children:
            child_nodes, child_chars = counted[id(child)]
            nodes += child_nodes
            chars += child_chars
        if nodes > MANIFEST_MAX_NODES or chars > MANIFEST_MAX_CHARS:
            return True
        counted[key] = (nodes, chars)
        stack.pop()
    return False


def load_manifest(data: bytes) -> Manifest:
    """The manifest ``data`` holds, or an exception when it holds none.

    The same two steps as ``Manifest.from_yaml`` (build the YAML document,
    validate it), with a bound between them: an enum field answers a nested
    value with a message that writes all of it out, so a small file of nested
    aliases would otherwise run for hours. The bound is counted on the composed
    document before anything is built from it, so the author of the text cannot
    get past it with aliases.
    """
    loader = yaml.SafeLoader(data.decode("utf-8"))
    try:
        node = loader.get_single_node()
        if node is not None and _too_large(node):
            raise ValueError("the manifest is too large once its aliases are written out")
        document: object = None
        if node is not None:
            # The stubs leave the parameter untyped.
            document = loader.construct_document(node)  # pyright: ignore[reportUnknownMemberType]
    finally:
        loader.dispose()
    return Manifest.model_validate(document)


def parse_manifest(data: bytes) -> Manifest | None:
    """``load_manifest``, or ``None`` when no manifest can be built from ``data``.

    Any ``Exception`` means so: PyYAML raises ``KeyError`` and
    ``AttributeError`` for some tagged scalars, and a text no manifest can be
    built from is an invalid manifest whatever was raised.
    """
    try:
        return load_manifest(data)
    except Exception:
        return None


def compare_manifest_sources(base: bytes | None, head: bytes | None) -> tuple[ManifestChange, ...]:
    """Compare two ``security-arch.yaml`` files as bytes.

    ``base`` is the merge-base file; ``None``, for none, compares as
    ``Manifest()``. ``head`` that is ``None`` (removed), either file that
    ``parse_manifest`` refuses (not UTF-8, not YAML, empty, too large, not a
    valid manifest) and a comparison that exhausts the stack or memory give
    exactly one loosening at ``document`` (never an exception).
    """
    head_manifest = None if head is None else parse_manifest(head)
    base_manifest = Manifest() if base is None else parse_manifest(base)
    if head_manifest is None or base_manifest is None:
        return (ManifestChange(DOCUMENT, _L),)
    try:
        return compare_manifests(base_manifest, head_manifest)
    except (RecursionError, MemoryError):
        return (ManifestChange(DOCUMENT, _L),)
