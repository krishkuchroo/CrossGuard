"""Corroboration: how far code can back a model's verdict (spec 5.2 step 6).

``stages.corroborate`` calls ``run`` with the two steps of this package.
``options`` holds what a driver may set for the stage; ``details`` is the
closed list of words a grounding check may carry; ``head`` reads each file of
the head commit at most once; ``grounding`` is C1, the comparison of a
citation with material that code holds, for a verdict and for a model's own
finding; ``netnew`` writes such a finding as a ``Finding`` once it is
grounded; ``run`` puts a run together and calls the two steps. ``reason_step``
is C2: the checker of a dismissal's reason code, at the scanner finding's own
sink, with no model call. ``stability`` is C3: two further runs for a verdict
that would change the gate, through the verify stage's own request path,
and for more dismissals when the evaluation's options ask for them; ``prose``
takes comments and docstrings out of a file for the second of them.
"""

from .details import GroundingDetail
from .grounding import (
    C1,
    MAX_QUOTE_CHARS,
    MAX_SYMBOL_CHARS,
    ChangedWindows,
    cwe_number,
    ground_claim,
    ground_verdict,
)
from .head import HeadFiles
from .netnew import RULE_PREFIX, TOOL, NetNewOutcome, cited_rule, net_new_findings, severity_of
from .options import MAX_STABILITY_CALLS, CorroborationOptions
from .prose import blank_prose
from .reason_step import reason_step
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
from .stability import (
    DEFAULT_STABILITY_BUDGET_S,
    NoStability,
    StabilityDetail,
    further_seeds,
    stability_step,
)

__all__ = [
    "C1",
    "C2",
    "C3",
    "DEFAULT_STABILITY_BUDGET_S",
    "MAX_QUOTE_CHARS",
    "MAX_STABILITY_CALLS",
    "MAX_SYMBOL_CHARS",
    "RULE_PREFIX",
    "TOOL",
    "ChangedWindows",
    "CorroborationOptions",
    "GroundingDetail",
    "HeadFiles",
    "NetNewEntry",
    "NetNewOutcome",
    "NoStability",
    "ReasonAsk",
    "ReasonStep",
    "StabilityAsk",
    "StabilityDetail",
    "StabilityOutcome",
    "StabilityStep",
    "Steps",
    "VerdictEntry",
    "blank_prose",
    "cited_rule",
    "cwe_number",
    "further_seeds",
    "ground_claim",
    "ground_verdict",
    "net_new_findings",
    "no_reason_check",
    "no_stability",
    "reason_step",
    "run_corroboration",
    "severity_of",
    "stability_step",
]
