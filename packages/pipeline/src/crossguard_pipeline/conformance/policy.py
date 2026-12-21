"""The one constructor for policy findings with source ``manifest_check``.

Every finding the manifest checks create is ``class=policy``,
``source=manifest_check``, ``tool="crossguard"``, with a code-chosen
``rule_id`` that states the reason. A ``Finding`` has no free-text field, and
none is needed: nothing read from a checkout goes into a finding. Text taken
from the pull request may reach only ``canonical``, which is hashed into the
fingerprint and never stored.
"""

from __future__ import annotations

from crossguard_contracts import FindingClass, FindingKind, FindingSource, LineRange, Novelty

from ..scanning.findings import PendingFinding, digest_text, fingerprint, severity_for

STAGE_TOOL = "crossguard"
"""The ``tool`` of every manifest-check finding."""


def manifest_check_pending(
    kind: FindingKind,
    rule_id: str,
    canonical: str,
    *,
    file: str | None = None,
    lines: tuple[int, int] | None = None,
    enclosing_function: str | None = None,
    cwe: str | None = None,
    manifest_rule: str | None = None,
    novelty: Novelty = Novelty.NEW,
) -> PendingFinding:
    """A policy finding from the manifest checks.

    ``rule_id``, ``file``, ``enclosing_function``, ``cwe`` and ``manifest_rule``
    must be code-written or trusted (default-branch manifest, contract
    defaults, a path already validated). ``canonical`` is a code-written string
    that distinguishes findings sharing a rule id and file; it may carry
    untrusted keys because it only reaches the fingerprint hash.
    """
    severity, _ = severity_for(FindingClass.POLICY, (), "error", on_production=True)
    return PendingFinding(
        fingerprint=fingerprint(STAGE_TOOL, rule_id, file or "", digest_text(canonical)),
        source=FindingSource.MANIFEST_CHECK,
        finding_class=FindingClass.POLICY,
        kind=kind,
        tool=STAGE_TOOL,
        rule_id=rule_id,
        severity=severity,
        novelty=novelty,
        cwe=cwe,
        tool_severity="error",
        file=file,
        lines=None if lines is None else LineRange(start=lines[0], end=lines[1]),
        enclosing_function=enclosing_function,
        manifest_rule=manifest_rule,
    )
