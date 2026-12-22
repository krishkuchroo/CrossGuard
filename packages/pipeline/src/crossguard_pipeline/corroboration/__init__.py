"""Corroboration: how far code can back a model's verdict (spec 5.2 step 6).

``stages.corroborate`` calls ``run``. ``options`` holds what a driver may set
for the stage; ``details`` is the closed list of words a grounding check may
carry; ``head`` reads each file of the head commit at most once; ``grounding``
is C1, the comparison of a citation with material that code holds; ``run``
puts a run together and names the two steps it leaves open, the reason check
(C2) and the stability runs (C3).
"""

from .details import GroundingDetail
from .grounding import C1, MAX_QUOTE_CHARS, MAX_SYMBOL_CHARS, ground_verdict
from .head import HeadFiles
from .options import MAX_STABILITY_CALLS, CorroborationOptions
from .run import (
    C2,
    C3,
    NetNewEntry,
    ReasonAsk,
    ReasonStep,
    StabilityAsk,
    StabilityOutcome,
    StabilityStep,
    Steps,
    VerdictEntry,
    no_reason_check,
    no_stability,
    run_corroboration,
)

__all__ = [
    "C1",
    "C2",
    "C3",
    "MAX_QUOTE_CHARS",
    "MAX_STABILITY_CALLS",
    "MAX_SYMBOL_CHARS",
    "CorroborationOptions",
    "GroundingDetail",
    "HeadFiles",
    "NetNewEntry",
    "ReasonAsk",
    "ReasonStep",
    "StabilityAsk",
    "StabilityOutcome",
    "StabilityStep",
    "Steps",
    "VerdictEntry",
    "ground_verdict",
    "no_reason_check",
    "no_stability",
    "run_corroboration",
]
