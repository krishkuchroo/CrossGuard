"""Corroboration: how far code can back a model's verdict (spec 5.2 step 6).

``stages.corroborate`` calls ``run``. ``options`` holds what a driver may set
for the stage; ``details`` is the closed list of words a grounding check may
carry; ``head`` reads each file of the head commit at most once; ``grounding``
is C1, the comparison of a citation with material that code holds, for a
verdict and for a model's own finding; ``netnew`` writes such a finding as a
``Finding`` once it is grounded; ``run`` puts a run together and names the two
steps it leaves open, the reason check (C2) and the stability runs (C3).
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
    "RULE_PREFIX",
    "TOOL",
    "ChangedWindows",
    "CorroborationOptions",
    "GroundingDetail",
    "HeadFiles",
    "NetNewEntry",
    "NetNewOutcome",
    "ReasonAsk",
    "ReasonStep",
    "StabilityAsk",
    "StabilityOutcome",
    "StabilityStep",
    "Steps",
    "VerdictEntry",
    "cited_rule",
    "cwe_number",
    "ground_claim",
    "ground_verdict",
    "net_new_findings",
    "no_reason_check",
    "no_stability",
    "run_corroboration",
    "severity_of",
]
