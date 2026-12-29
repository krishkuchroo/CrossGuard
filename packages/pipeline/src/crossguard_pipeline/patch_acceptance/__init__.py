"""The acceptance checks of a patch proposal (spec 5.1 ``PatchProposal``, 5.2
step 7), as functions over a diff, a finding, trees and a scan runner.

Every check here can only refuse: none of them makes a patch count by
itself, and the patch sandbox's answer is asked for only after all of them
passed. No model and no provider is called from this package.
``verify_proposals`` (``verification``) puts the checks in order, asks the
sandbox port last, and is the one place that says "accepted".

The order in which the checks can run, and why:

1. ``check_shape``: the diff's text. Nothing is applied before it passed.
2. ``apply_patch``: ``git apply`` in a private workspace. The next two checks
   compare the patched file, so the patch has to be applied before them.
3. ``check_place``: what was really changed, and where.
4. ``check_added_lines``: what the changed file now holds that it did not.
5. ``check_manifest``: the rules of the manifest checks on the patched tree.
6. ``rescan``: the scanners on the patched tree.
7. ``recheck_scanner_finding`` or ``recheck_route_finding``: the original
   finding on the patched tree.
8. ``check_protection``: whether what the patch changed besides is on a short
   list. It refuses nothing; a patch that does not pass it is a suggestion.

A check that did not run, a tool error and a timeout mean not passed.
"""

from .added import check_added_lines
from .diffread import DiffFile, read_plain_diff
from .keeps import check_protection
from .manifest import check_manifest
from .outcome import NO_CONFIRMING_CHECK, Outcome, PatchCheck, PatchDetail
from .place import check_place, map_lines
from .recheck import (
    CONFIRMING_REASONS,
    EXCLUDED_REASONS,
    check_available,
    recheck_route_finding,
    recheck_scanner_finding,
)
from .rescan import RESCAN_SCANNERS, rescan
from .shape import check_shape
from .tables import (
    MAX_PATCH_BYTES,
    RUNNER_SHADOW_NAMES,
    STARTUP_FILE_NAMES,
    is_dependency_file,
    is_startup_file,
)
from .tree import (
    GIT_APPLY_ARGV,
    GIT_APPLY_TIMEOUT_S,
    GitRun,
    PatchedTree,
    apply_patch,
    git_env,
    start_git,
)
from .verification import (
    CHECK_ORDER,
    NO_FAILED_CHECK,
    NO_KNOWN_CHECK,
    NO_KNOWN_DETAIL,
    PatchCounts,
    patch_counts,
    verify_proposals,
)

__all__ = [
    "CHECK_ORDER",
    "CONFIRMING_REASONS",
    "EXCLUDED_REASONS",
    "GIT_APPLY_ARGV",
    "GIT_APPLY_TIMEOUT_S",
    "MAX_PATCH_BYTES",
    "NO_CONFIRMING_CHECK",
    "NO_FAILED_CHECK",
    "NO_KNOWN_CHECK",
    "NO_KNOWN_DETAIL",
    "RESCAN_SCANNERS",
    "RUNNER_SHADOW_NAMES",
    "STARTUP_FILE_NAMES",
    "DiffFile",
    "GitRun",
    "Outcome",
    "PatchCheck",
    "PatchCounts",
    "PatchDetail",
    "PatchedTree",
    "apply_patch",
    "check_added_lines",
    "check_available",
    "check_manifest",
    "check_place",
    "check_protection",
    "check_shape",
    "git_env",
    "is_dependency_file",
    "is_startup_file",
    "map_lines",
    "patch_counts",
    "read_plain_diff",
    "recheck_route_finding",
    "recheck_scanner_finding",
    "rescan",
    "start_git",
    "verify_proposals",
]
