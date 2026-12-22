"""Binds the id of a policy finding to the head content the finding is about.

An approval or a waiver names a finding by its id alone (``gating.commands``):
the command carries no commit. So the id has to change when the content a
person looked at changes, or an approval of one edit to a protected file would
still count after another edit to the same file was pushed. The id comes from
the fingerprint, and the contract defines the fingerprint as a hash of tool,
rule id, file and a content hash; for the kinds in ``BOUND_KINDS`` that content
hash is made here from the finding's present fingerprint and the head content.

The findings of these kinds are always new, so the differential, which compares
fingerprints of the head with those of the merge base, never compares them.

What a pull request can do to its own ids: it can change one only by changing
the file's content or by pushing a commit. Either makes an approval already
given stop counting. Neither makes an approval: that still takes a comment by
an approver the default-branch manifest names.

Left out on purpose:

* ``route_auth_violation``. Its differential compares head and merge-base
  fingerprints, so the fingerprint cannot hold content of the head alone. A
  waived route violation therefore stays waived when a later push changes the
  handler's body (a strict expected-fail test in ``tests/gate/test_binding.py``).
* ``scanner_finding``. Its fingerprint already holds the flagged lines, but not
  the function they are in, so a waiver stays when the same line moves to
  another function of the file (a strict expected-fail test, same file).
* ``manifest_missing`` and ``manifest_invalid``, which no command resolves into
  a pass of the manifest, and ``analysis_not_obtained``, whose fingerprint the
  gate already makes from the head commit.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from crossguard_contracts import FindingKind

from .findings import PendingFinding, digest_text, fingerprint
from .fs import digest_regular

BOUND_KINDS: frozenset[FindingKind] = frozenset(
    {
        FindingKind.MANIFEST_LOOSENED,
        FindingKind.MANIFEST_TIGHTENED,
        FindingKind.TRUST_ANCHOR_CHANGED,
        FindingKind.PROTECTED_FILE_CHANGED,
        FindingKind.SUPPRESSION_ADDED,
        FindingKind.FILE_NOT_ANALYSED,
        FindingKind.TOOL_ERROR,
        FindingKind.TOOL_TIMEOUT,
        FindingKind.UNSCANNABLE_CONTENT,
    }
)
"""The kinds whose fingerprint ``bind_to_head`` replaces."""

_Binding = tuple[str, str] | tuple[str, str, bool]


def _binding(file: str | None, head_dir: Path | None, head_sha: str) -> _Binding:
    """The file's bytes and executable bit, or the head commit when there are none to read.

    A path that is not a regular file at the head (removed, a symlink, a
    submodule, the old name of a rename), one that cannot be opened at all, a
    finding without a file and a run without a head checkout all take the head
    commit. That is the stricter of the two: every push changes the id.
    """
    if head_dir is not None and file:
        try:
            digest, executable = digest_regular(head_dir, file)
        except (OSError, ValueError):
            # UnsafePathError is an OSError; a name the file system cannot
            # encode is a ValueError.
            pass
        else:
            return ("file", digest, executable)
    return ("head", head_sha)


def bind_to_head(
    pending: Sequence[PendingFinding], *, head_dir: Path | None, head_sha: str
) -> list[PendingFinding]:
    """``pending`` with the fingerprint of every finding of a bound kind replaced.

    The new fingerprint is ``fingerprint(tool, rule_id, file or "", h)``, where
    ``h`` is the SHA-256 of a JSON list of the present fingerprint and the
    binding: ``["file", sha256 of the bytes, executable bit]`` when the finding
    names a regular file of the head checkout, else ``["head", head_sha]``.
    Every other field stays, and a finding of another kind is returned as it
    is. Two runs on one head commit give equal fingerprints.

    Anchor: the bytes are read from ``head_dir`` through the ``O_NOFOLLOW``
    walk of ``scanning.fs``, and ``head_sha`` is the commit GitHub named for
    the run. The pull request chooses both, and only in the direction said in
    the module docstring: changing them lapses an approval and never gives one.
    """
    bindings: dict[str | None, _Binding] = {}
    bound: list[PendingFinding] = []
    for finding in pending:
        if finding.kind not in BOUND_KINDS:
            bound.append(finding)
            continue
        if finding.file not in bindings:
            bindings[finding.file] = _binding(finding.file, head_dir, head_sha)
        content = json.dumps([finding.fingerprint, list(bindings[finding.file])])
        bound.append(
            replace(
                finding,
                fingerprint=fingerprint(
                    finding.tool, finding.rule_id, finding.file or "", digest_text(content)
                ),
            )
        )
    return bound
