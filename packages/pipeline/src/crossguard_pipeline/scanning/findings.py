"""Fingerprints, finding ids, severities and ``Finding`` construction.

Fingerprint: SHA-256 over tool, rule id, repository-relative file and the hash
of the finding's normalised lines (each line stripped, inner whitespace runs
collapsed), so re-indenting or moving a line keeps it. Finding id: the first 32
hex characters of the fingerprint, ``-``, and the occurrence index of that
fingerprint in the run. Severity: ``DEFAULT_SEVERITY_MAP`` and nothing else.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

from crossguard_contracts import (
    DEFAULT_SEVERITY_MAP,
    Finding,
    FindingClass,
    FindingKind,
    FindingSource,
    LineRange,
    Novelty,
    ScaAdvisory,
    Severity,
    SeverityMap,
)

_ID_PREFIX = 32


def snippet_digest(lines: Sequence[bytes]) -> str:
    normalised = b"\n".join(b" ".join(line.split()) for line in lines)
    return hashlib.sha256(normalised).hexdigest()


def digest_bytes(data: bytes) -> str:
    """The snippet digest of a block of bytes, split on newlines."""
    return snippet_digest(data.split(b"\n"))


def digest_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint(tool: str, rule_id: str, file: str, snippet_hash: str) -> str:
    payload = json.dumps([tool, rule_id, file, snippet_hash])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def normalise_rating(tool_rating: str | None) -> str:
    """A tool's rating as a ``tool_rating_fallback`` key.

    Missing is SARIF's default ``warning``; a numeric score is banded like CVSS.
    """
    if tool_rating is None or not tool_rating.strip():
        return "warning"
    text = tool_rating.strip()
    try:
        score = float(text)
    except ValueError:
        return text.lower()
    if score != score:  # NaN
        return text.lower()
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def severity_for(
    finding_class: FindingClass,
    cwes: Sequence[str],
    tool_rating: str | None,
    *,
    on_production: bool,
    tool_rule: tuple[str, str] | None = None,
    severity_map: SeverityMap = DEFAULT_SEVERITY_MAP,
) -> tuple[Severity, str | None]:
    """The normalised severity and the CWE it was chosen for.

    ``tool_rule`` is the scanner and its rule. When the map lists it as
    ``tool_rated``, the tool's rating counts and the row of the CWE does not.
    """
    rules = {(rule.cwe, rule.finding_class): rule for rule in severity_map.rules}
    chosen = next((c for c in cwes if (c, finding_class) in rules), None)
    if chosen is None and cwes:
        chosen = cwes[0]
    rule = rules.get((chosen, finding_class)) if chosen is not None else None
    severity: Severity | None = None
    keeps_rating = tool_rule in {(each.tool, each.rule_id) for each in severity_map.tool_rated}
    if rule is not None and not keeps_rating:
        severity = rule.severity_on_production if on_production else rule.severity_elsewhere
    if severity is None:
        key = normalise_rating(tool_rating)
        severity = severity_map.tool_rating_fallback.get(key, Severity.HIGH)
    return severity, chosen


@dataclass(frozen=True)
class PendingFinding:
    """Every ``Finding`` field except ``finding_id``, which needs the whole run."""

    fingerprint: str
    source: FindingSource
    finding_class: FindingClass
    kind: FindingKind
    tool: str
    rule_id: str
    severity: Severity
    novelty: Novelty
    cwe: str | None = None
    tool_severity: str | None = None
    file: str | None = None
    lines: LineRange | None = None
    column: int = 0
    enclosing_function: str | None = None
    sca: ScaAdvisory | None = None
    manifest_rule: str | None = None
    sarif_ref: str | None = None


def assign_finding_ids(fingerprints: Sequence[str]) -> list[str]:
    """One id per fingerprint, in order: prefix plus occurrence index.

    When two different fingerprints share the 32-hex prefix, both use the full
    fingerprint so ids stay unique.
    """
    owners: dict[str, set[str]] = {}
    for fp in fingerprints:
        owners.setdefault(fp[:_ID_PREFIX], set()).add(fp)
    seen: Counter[str] = Counter()
    ids: list[str] = []
    for fp in fingerprints:
        stem = fp if len(owners[fp[:_ID_PREFIX]]) > 1 else fp[:_ID_PREFIX]
        ids.append(f"{stem}-{seen[fp]}")
        seen[fp] += 1
    return ids


def _sort_key(p: PendingFinding) -> tuple[str, int, int, str, str, str]:
    start = p.lines.start if p.lines is not None else 0
    return (p.file or "", start, p.column, p.rule_id, p.kind.value, p.fingerprint)


def build_findings(pending: Sequence[PendingFinding]) -> tuple[Finding, ...]:
    """``Finding`` objects in a stable order, with ids assigned in that order."""
    ordered = sorted(pending, key=_sort_key)
    ids = assign_finding_ids([p.fingerprint for p in ordered])
    return tuple(
        Finding(
            fingerprint=p.fingerprint,
            finding_id=finding_id,
            source=p.source,
            finding_class=p.finding_class,
            kind=p.kind,
            tool=p.tool,
            rule_id=p.rule_id,
            cwe=p.cwe,
            severity=p.severity,
            tool_severity=p.tool_severity,
            file=p.file,
            lines=p.lines,
            enclosing_function=p.enclosing_function,
            sca=p.sca,
            manifest_rule=p.manifest_rule,
            novelty=p.novelty,
            sarif_ref=p.sarif_ref,
        )
        for p, finding_id in zip(ordered, ids, strict=True)
    )


def policy_pending(
    kind: FindingKind,
    *,
    tool: str,
    rule_id: str,
    file: str | None = None,
    lines: tuple[int, int] | None = None,
) -> PendingFinding:
    """A coverage finding (tool_error, tool_timeout, file_not_analysed, ...)."""
    severity, _ = severity_for(FindingClass.POLICY, (), "error", on_production=True)
    return PendingFinding(
        fingerprint=fingerprint(tool, rule_id, file or "", digest_text(kind.value)),
        source=FindingSource.COVERAGE,
        finding_class=FindingClass.POLICY,
        kind=kind,
        tool=tool,
        rule_id=rule_id,
        severity=severity,
        novelty=Novelty.NEW,
        tool_severity="error",
        file=file,
        lines=None if lines is None else LineRange(start=lines[0], end=lines[1]),
    )
