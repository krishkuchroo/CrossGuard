"""Reading a model's answer: a strict ``Verdict`` or nothing (spec 5.1, 5.2 step 5)."""

from __future__ import annotations

from crossguard_contracts import Verdict


def parse_verdict(raw: str) -> Verdict | None:
    """The answer as a ``Verdict``, or ``None`` when it is not exactly one.

    The text is validated as JSON in strict mode: no coercion, no unknown
    field, nothing after the document.
    """
    try:
        return Verdict.model_validate_json(raw, strict=True)
    except (ValueError, RecursionError):
        return None
