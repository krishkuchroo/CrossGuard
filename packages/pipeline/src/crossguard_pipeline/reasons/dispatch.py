"""``check_reason``: from a reason code and a scanner finding to the answer of
the one checker that code names (D-11)."""

from __future__ import annotations

import ast
import io
import tokenize
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from crossguard_contracts import Finding, Manifest, ReasonCode

from ..analysis.pysource import is_python_file, parse_module
from ..conformance.pytree import PythonTree
from .constant import constant_input
from .outcome import ReasonDetail, ReasonOutcome
from .query import parameterized_query
from .safe_api import safe_api_variant
from .sanitizer import sanitized_by_trusted_function
from .sinks import (
    ENDING_WORDS,
    ENVIRONMENT_FAMILIES,
    ENVIRONMENT_WORDS,
    SinkFamily,
    find_sink,
    row_for,
)
from .unreachable import unreachable_branch


@dataclass(frozen=True)
class Trees:
    """The trees a checker may read besides the finding's own file.

    ``head`` is the head checkout's tree and ``reference`` the default
    branch's, else the merge base's. ``sanitizers`` holds the qualified names
    of the default-branch manifest's trusted sanitizers, each with the sink
    families it is for (``sanitizer_families``)."""

    head: PythonTree | None
    reference: PythonTree | None
    sanitizers: Mapping[str, frozenset[SinkFamily]] = MappingProxyType({})


def sanitizer_families(manifest: Manifest | None) -> Mapping[str, frozenset[SinkFamily]]:
    """The trusted sanitizers of the default-branch manifest, each with the
    sink families it makes a value safe for.

    The families are the kinds ``trust_anchors.sanitizer_kinds`` states for the
    name; ``SinkKind`` and ``SinkFamily`` are the same words. A name is no proof
    of what a function is for, so one without an entry has no family and
    confirms nothing.

    Anchor: ``manifest`` is the default branch's. A kind the pull request adds
    to its own manifest is a finding of the comparison and counts here only
    once it is merged.
    """
    if manifest is None:
        return MappingProxyType({})
    anchors = manifest.effective_trust_anchors()
    stated = anchors.sanitizer_kinds
    return MappingProxyType(
        {
            name: frozenset(SinkFamily(kind.value) for kind in stated.get(name, ()))
            for name in anchors.trusted_sanitizers
        }
    )


_EVERY_FAMILY: Final = frozenset(SinkFamily)
REASON_FAMILIES: Final = {
    ReasonCode.CONSTANT_INPUT: _EVERY_FAMILY,
    ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION: _EVERY_FAMILY,
    ReasonCode.UNREACHABLE_BRANCH: _EVERY_FAMILY,
    ReasonCode.PARAMETERIZED_QUERY: frozenset({SinkFamily.SQL}),
    ReasonCode.SAFE_API_VARIANT: frozenset({SinkFamily.PROCESS, SinkFamily.YAML}),
}
"""The sink families at which a reason may be confirmed."""

_UTF8: Final = frozenset({"utf-8", "utf-8-sig"})
_RAISED: Final = ReasonOutcome(False, ReasonDetail.CHECK_ERROR)


def read_module(source: bytes | None) -> ast.Module | None:
    """The tree of ``source`` as CPython reads the file, or None.

    None for no source, bytes that are not UTF-8, a declared encoding other
    than UTF-8, a carriage return that is not part of a CRLF line end, and a
    source CPython refuses or that exhausts its parser. The first three are
    refused so that this module, the scanners and CPython read the same text on
    the same lines: another encoding can turn one string literal into code, and
    CPython ends a line at a lone carriage return where a scanner may not."""
    if source is None:
        return None
    try:
        source.decode("utf-8")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    except (UnicodeDecodeError, SyntaxError):
        return None
    if encoding not in _UTF8 or b"\r" in source.replace(b"\r\n", b"\n"):
        return None
    return parse_module(source)


def _check(
    reason: ReasonCode, finding: Finding, source: bytes | None, trees: Trees | None
) -> ReasonDetail | None:
    """None when the reason is confirmed, else why it is not."""
    row = row_for(finding)
    if row is None:
        return ReasonDetail.RULE_NOT_IN_TABLE
    if finding.file is None or finding.lines is None:
        return ReasonDetail.SINK_NOT_FOUND
    if not is_python_file(finding.file, source or b""):
        return ReasonDetail.NOT_PYTHON
    module = read_module(source)
    if module is None:
        return ReasonDetail.FILE_NOT_PARSED
    sink = find_sink(module, finding.file, (finding.lines.start, finding.lines.end), row)
    if isinstance(sink, ReasonDetail):
        return sink
    words = sink.names.words
    if words & ENDING_WORDS or (sink.family in ENVIRONMENT_FAMILIES and words & ENVIRONMENT_WORDS):
        return ReasonDetail.CANNOT_CONFIRM
    families = REASON_FAMILIES.get(reason)
    if families is None:
        return ReasonDetail.CANNOT_CONFIRM
    if sink.family not in families:
        return ReasonDetail.REASON_NOT_FOR_THIS_SINK
    if reason is ReasonCode.SAFE_API_VARIANT:
        return safe_api_variant(sink, None if trees is None else trees.head)
    if reason is ReasonCode.SANITIZED_BY_TRUSTED_FUNCTION:
        return sanitized_by_trusted_function(sink, trees)
    if reason is ReasonCode.CONSTANT_INPUT:
        confirmed = constant_input(sink)
    elif reason is ReasonCode.PARAMETERIZED_QUERY:
        confirmed = parameterized_query(sink)
    elif reason is ReasonCode.UNREACHABLE_BRANCH:
        # A followed string was built before the call and may be used up by then.
        confirmed = not sink.followed and unreachable_branch(sink)
    else:
        confirmed = False
    return None if confirmed else ReasonDetail.CANNOT_CONFIRM


def check_reason(
    reason: ReasonCode,
    finding: Finding,
    source: bytes | None,
    *,
    trees: Trees | None = None,
) -> ReasonOutcome | None:
    """Whether code confirms the claim ``reason`` names, at the sink of the
    scanner finding. None only for ``ReasonCode.OTHER``: it has no checker, so
    no check is run. It never raises.

    ``source`` is the bytes of the finding's file at the head commit and
    ``trees`` what the sanitizer and the API checkers read besides. Of a
    verdict this function is handed the reason code and nothing else: it has
    no parameter for a cited place, a quote or a rationale, and the code
    selects which checker runs.

    Anchors: the finding's tool, rule id, CWE and lines (written by the scan
    stage), the sink table (a constant of this package), and for the
    sanitizer the default branch's manifest and tree. The head file's bytes
    are the pull request's: a checker shows a property of what is there, so the
    pull request can change what can be shown and nothing else.

    One file is read, with the head tree for a sanitizer and for the name of a
    library. A file that mentions a way to change what its names stand for
    (``ENDING_WORDS``) gets no confirmation. What another module does to a
    variable, an object or a library of this file is not seen.

    The whole body runs inside one guard that turns any exception into
    ``check-error``, which tells a checker that gave no answer from one that
    looked and could not confirm. The guard can only fail the check.
    """
    try:
        if reason == ReasonCode.OTHER:
            return None
        detail = _check(reason, finding, source, trees)
        return ReasonOutcome(confirmed=detail is None, detail=detail)
    except Exception:
        return _RAISED
