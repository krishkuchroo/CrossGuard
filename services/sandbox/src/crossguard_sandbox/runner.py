"""Placeholder for the in-container runner; the real runner replaces this file.

The launcher copies this module into the image as ``/opt/crossguard/runner.py`` and the
container runs it with ``python -I``. Until the runner exists it reports that it was not built
and exits 2, so a run can never be mistaken for a pass.
"""

from __future__ import annotations

import json
import sys

_RESULT: dict[str, object] = {
    "patch_applied": False,
    "default_branch_tests_passed": False,
    "proof_failed_before": None,
    "proof_passed_after": None,
    "exit_code": 2,
    "log_tail": "runner not built",
}


def main() -> int:
    print("CROSSGUARD_RESULT " + json.dumps(_RESULT, separators=(",", ":")))
    return 2


if __name__ == "__main__":
    sys.exit(main())
