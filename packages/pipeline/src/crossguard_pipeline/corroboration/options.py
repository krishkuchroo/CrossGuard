"""What a driver may set for one call of the corroborate stage."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from ..verifier.options import VerifyOptions

MAX_STABILITY_CALLS: Final = 16
"""The most model calls the stability step makes in one run."""


@dataclass(frozen=True)
class CorroborationOptions:
    """Everything a driver may set for one call of ``stages.corroborate``.

    A driver hands in ``verify``, the verify stage's options with the run's
    deadline, clock and sleep, which the stability runs then use. A driver may
    lower ``max_stability_calls``. Only the evaluation turns
    ``stability_when_c2_failed`` on. None of the three changes a gate result:
    the gate's table reads the checks, and which checks a dismissal needs is
    not set here.
    """

    verify: VerifyOptions | None = None
    """The options of the stability runs' model calls. ``None`` means ``VerifyOptions()``."""
    max_stability_calls: int = MAX_STABILITY_CALLS
    stability_when_c2_failed: bool = False
    """Also run the stability check for a dismissal whose reason check failed,
    so that grounding with stability alone can be measured."""
