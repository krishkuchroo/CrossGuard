"""The two model calls of the patch stages: a proof test and a patch proposal.

A proof and a patch are data a model wrote after reading untrusted code. This
package fixes by code which findings a model is asked about (``select``),
what each call is shown (``material``), how the request is made (``call``,
``prompts``, ``options``), what is kept of an answer (``validate``) and
which proofs may be handed on (``proof_rules``). ``run`` puts them together
and counts what was left out.

Nothing here decides whether a patch is accepted, applies one or runs a test.
The two system prompts are not exported from here: other packages may record
a prompt's version name and nothing of its text.
"""

from .material import NotAsked, finding_input, proof_paths, proof_slice
from .options import (
    DEFAULT_PATCH_BUDGET_S,
    DEFAULT_PROOF_BUDGET_S,
    MAX_PATCH_CALLS,
    MAX_PROOF_CALLS,
    MAX_SANDBOX_RUNS,
    PatchOptions,
)
from .prompts import PATCH_PROMPT_VERSION, PROOF_PROMPT_VERSION
from .proof_rules import ProofDrop, proof_refusal
from .run import ProofRequests, ReasonCount, request_proofs
from .select import proof_candidates
from .validate import (
    MAX_ANSWER_BYTES,
    MAX_DIFF_BYTES,
    MAX_PROOF_SOURCE_BYTES,
    parse_patch,
    parse_proof,
)

__all__ = [
    "DEFAULT_PATCH_BUDGET_S",
    "DEFAULT_PROOF_BUDGET_S",
    "MAX_ANSWER_BYTES",
    "MAX_DIFF_BYTES",
    "MAX_PATCH_CALLS",
    "MAX_PROOF_CALLS",
    "MAX_PROOF_SOURCE_BYTES",
    "MAX_SANDBOX_RUNS",
    "PATCH_PROMPT_VERSION",
    "PROOF_PROMPT_VERSION",
    "NotAsked",
    "PatchOptions",
    "ProofDrop",
    "ProofRequests",
    "ReasonCount",
    "finding_input",
    "parse_patch",
    "parse_proof",
    "proof_candidates",
    "proof_paths",
    "proof_refusal",
    "proof_slice",
    "request_proofs",
]
