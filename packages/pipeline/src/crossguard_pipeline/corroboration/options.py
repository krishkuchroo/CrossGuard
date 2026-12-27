"""What a driver may set for one call of the corroborate stage."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from ..verifier.options import VerifyOptions

MAX_STABILITY_CALLS: Final = 16
"""The most model calls the stability step makes in one run."""


def _order_key() -> str:
    return secrets.token_hex(16)


@dataclass(frozen=True)
class CorroborationOptions:
    """Everything a driver may set for one call of ``stages.corroborate``.

    A driver hands in ``verify``, the verify stage's options with the run's
    deadline, clock and sleep, which the stability runs then use. A driver may
    lower ``max_stability_calls`` and set ``order_source``. Only the evaluation turns
    ``stability_when_c2_failed`` or ``stability_for_every_dismissal`` on. None
    of the five changes which checks a dismissal needs: the gate's table reads
    the checks its severity requires, and that list is not set here.
    """

    verify: VerifyOptions | None = None
    """The options of the stability runs' model calls. ``None`` means ``VerifyOptions()``."""
    max_stability_calls: int = MAX_STABILITY_CALLS
    order_source: Callable[[], str] = _order_key
    """Called once a run for the key of the order in which equal candidates are
    asked about. The default draws it at random, so the author of a pull
    request, who can choose what a finding id becomes, cannot choose which
    candidates the cap leaves out."""
    stability_when_c2_failed: bool = False
    """Also run the stability check for a dismissal whose reason check failed,
    so that grounding with stability alone can be measured. At high the step does
    so without it, since ``c3`` then decides whether a person is asked."""
    stability_for_every_dismissal: bool = False
    """Also run the stability check for every grounded dismissal: every
    ``false_positive`` verdict for a scanner finding the run holds whose
    ``c1`` passed, at every severity, for every reason code (``other`` too)
    and whatever ``c2`` gave or whether it was run. It is there so that
    grounding with stability can be measured for every dismissal of a
    benchmark run.

    Only the evaluation sets it. It changes no gate result: the table reads
    only the checks a severity requires, so a ``c3`` written for a severity
    that does not require it, or next to a reason code or another required
    check the table refuses, is shown on the record and decides nothing. The
    dismissals the gate needs ``c3`` for, and the findings of the model's own
    that it needs ``c3`` for, are asked about first, so a dismissal asked
    about only for this option, or with it only for
    ``stability_when_c2_failed``, takes no call of the cap from them. A
    dismissal the cap left out gets no ``c3`` and is counted in
    ``stability_skipped_by_cap``; one with a ``c3`` check was decided.

    Anchor: a dismissal is asked about for this option on the ``c1`` check
    code wrote, the scanner finding triage holds and the verdict's
    ``disposition`` and ``reason_code`` enums. It is asked about first on
    what a run without the option reads: the checks code wrote, the severity
    the scan wrote and the default branch's manifest. A model's verdict
    decides whether a dismissal is asked about; the option gives it no way
    ahead of a dismissal the gate needs ``c3`` for, and being asked about
    changes no row.
    """
