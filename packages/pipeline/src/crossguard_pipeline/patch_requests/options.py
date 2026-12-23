"""What a driver may set for the three patch stages, and their caps.

One options type for ``request_proof``, ``propose_patch`` and ``verify_patch``,
so a driver builds one object for all three. ``verify`` is what the two model
calls use (the model id, the seed, the deadline, the clock and the sleep, the
waiting schedule, an optional fallback and the completer seam of the verify
stage); ``None`` means ``VerifyOptions()``. ``max_sandbox_runs`` and ``scan``
are read by ``verify_patch`` only.

The budgets. When the options name no deadline each of the two model stages
gives itself a small one of its own, taken when the stage starts:
``DEFAULT_PROOF_BUDGET_S`` and ``DEFAULT_PATCH_BUDGET_S``. With the verify
stage's 600 seconds and the corroborate stage's 240, the stages' own defaults
add up to 600 + 240 + 25 + 25 = 890 seconds, inside the 900 a whole review
has. 25 seconds is seldom enough for eight calls: a driver passes the
deadline that is really left, as it does for the verify stage.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from ..scanning.model import ScanConfig
from ..verifier.options import VerifyOptions

MAX_PROOF_CALLS: Final = 8
"""The most findings ``request_proof`` asks a model about in one run."""

MAX_PATCH_CALLS: Final = 8
"""The most findings ``propose_patch`` asks a model about in one run."""

MAX_SANDBOX_RUNS: Final = 8
"""The most sandbox runs ``verify_patch`` starts in one run."""

DEFAULT_PROOF_BUDGET_S: Final = 25.0
"""Seconds all waiting of one ``request_proof`` call may take with no deadline."""

DEFAULT_PATCH_BUDGET_S: Final = 25.0
"""Seconds all waiting of one ``propose_patch`` call may take with no deadline."""


@dataclass(frozen=True)
class PatchOptions:
    """Everything a driver may set for the three patch stages.

    A cap in the options can only lower a cap of this module: a value over it
    counts as the module's value, and zero or less means no call at all.
    """

    verify: VerifyOptions | None = None
    """The options of the two model calls. ``None`` means ``VerifyOptions()``."""
    max_proof_calls: int = MAX_PROOF_CALLS
    max_patch_calls: int = MAX_PATCH_CALLS
    max_sandbox_runs: int = MAX_SANDBOX_RUNS
    scan: ScanConfig | None = None
    """For the re-scan of a patched tree in ``verify_patch``."""
