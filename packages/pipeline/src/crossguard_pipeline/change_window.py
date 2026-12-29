"""Which head lines a patch may change, in one place.

``patch_acceptance.place`` holds an applied patch to these lines, and
``patch_requests.material`` tells them to the model. Both ask this function,
so what is told is what is checked.
"""

from __future__ import annotations

from crossguard_contracts import LineRange, Manifest


def change_window(lines: LineRange, manifest: Manifest | None) -> tuple[int, int]:
    """The first and the last line a patch for a finding on ``lines`` may change:
    ``gate.limits.patch_window_lines`` before its first line and as many after
    its last. The first can be under 1 and the last past the end of the file.

    Anchor: the window is the default-branch manifest's, or the contract's
    default without one; ``lines`` are the finding's, written by code.
    """
    rules = manifest if manifest is not None else Manifest()
    window = rules.gate.limits.patch_window_lines
    return lines.start - window, lines.end + window
