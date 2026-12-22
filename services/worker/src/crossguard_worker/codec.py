"""Serialise stage values for the content store: one pydantic ``TypeAdapter`` per kind.

``dump(kind, value)`` takes the kind because a tuple does not carry its element type. Failures
name the kind only: pydantic's text can echo the input, and the input may be untrusted.
"""

from __future__ import annotations

from typing import Any, Final

from pydantic import TypeAdapter

from crossguard_contracts import (
    Eligibility,
    Finding,
    PatchProposal,
    ProofTest,
    RunRecord,
)
from crossguard_pipeline import (
    CorroborationResult,
    GateResult,
    PatchVerification,
    PullRequestRef,
    ScanResult,
    TriageResult,
    VerifyResult,
)

from .context import ContextDescriptor, RefusedReview


class CodecError(ValueError):
    """A value could not be written or read as its kind. The message names the kind only."""


ADAPTERS: Final[dict[str, TypeAdapter[Any]]] = {
    "pr": TypeAdapter(PullRequestRef),
    "context": TypeAdapter(ContextDescriptor),
    "eligibility": TypeAdapter(Eligibility),
    "scan": TypeAdapter(ScanResult),
    "policy": TypeAdapter(tuple[Finding, ...]),
    "triage": TypeAdapter(TriageResult),
    "verify": TypeAdapter(VerifyResult),
    "corroborate": TypeAdapter(CorroborationResult),
    "proofs": TypeAdapter(tuple[ProofTest, ...]),
    "proposals": TypeAdapter(tuple[PatchProposal, ...]),
    "patches": TypeAdapter(tuple[PatchVerification, ...]),
    "gate": TypeAdapter(GateResult),
    "record": TypeAdapter(RunRecord),
    "refusal": TypeAdapter(RefusedReview),
}
"""Kind to adapter: the ref keys of ``messages.REF_KEYS`` (``trigger`` is ``pr``), ``record`` and
``refusal``."""


def _adapter(kind: str) -> TypeAdapter[Any]:
    found = ADAPTERS.get(kind)
    if found is None:
        raise CodecError("unknown content kind")
    return found


def dump(kind: str, value: object) -> str:
    adapter = _adapter(kind)
    try:
        return adapter.dump_json(value).decode()
    except Exception:
        raise CodecError(f"cannot write a value of kind {kind}") from None


def load(kind: str, text: str) -> Any:
    adapter = _adapter(kind)
    try:
        return adapter.validate_json(text)
    except Exception:
        raise CodecError(f"cannot read a value of kind {kind}") from None
