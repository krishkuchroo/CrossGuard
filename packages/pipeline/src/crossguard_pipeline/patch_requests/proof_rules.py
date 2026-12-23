"""What makes a model-written proof usable, as code (spec 5.1 ``ProofTest``).

A proof is one new test file. ``proof_refusal`` says whether one may be
handed on, by rules that can only refuse. A proof that fails a rule is
dropped and counted; it is never repaired.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Final

from crossguard_contracts import ProofTest, SurfaceClass

from ..scanning.fs import PathKind, classify_path, validate_repo_path
from ..types import ReviewContext

_PATH: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*\.py", re.ASCII)
_MAX_PATH_CHARS: Final = 255


class ProofDrop(StrEnum):
    """Why a proof is not handed on. Code writes every value; none holds text of a proof."""

    EXISTS_AT_HEAD = "exists-at-head"
    EXISTS_ON_DEFAULT_BRANCH = "exists-on-default-branch"
    NOT_TEST_SURFACE = "not-test-surface"
    PROTECTED_PATH = "protected-path"
    SECRET_PATH = "secret-path"
    APPROVAL_PATH = "approval-path"
    STARTUP_FILE = "startup-file"
    TOO_LARGE = "too-large"
    NOT_PYTHON = "not-python"
    NO_TEST_FUNCTION = "no-test-function"
    PARAMETER_NOT_A_FIXTURE = "parameter-not-a-fixture"
    DEFINES_FIXTURE = "defines-fixture"
    DEFINES_HOOK = "defines-hook"
    DECLARES_PLUGINS = "declares-plugins"


def _path_refusal(path: str, ctx: ReviewContext) -> ProofDrop | None:
    if len(path) > _MAX_PATH_CHARS or not _PATH.fullmatch(path) or not validate_repo_path(path):
        return ProofDrop.NOT_TEST_SURFACE
    if ctx.head_dir is None or classify_path(ctx.head_dir, path) is not PathKind.MISSING:
        return ProofDrop.EXISTS_AT_HEAD
    manifest = ctx.manifest
    if manifest is None or manifest.surface_for(path) is not SurfaceClass.TEST:
        return ProofDrop.NOT_TEST_SURFACE
    return None


def proof_refusal(proof: ProofTest, ctx: ReviewContext) -> ProofDrop | None:
    """Why ``proof`` may not be handed on; ``None`` when it may.

    The path rules: the path has the contract's shape, names nothing that
    exists in the head checkout, and is on a ``test`` surface.

    Anchors: the surfaces are those of the default branch's manifest, which
    the pull request cannot write; whether the path exists is read from the
    head checkout as the driver made it. The pull request can put a file at
    the path, which only makes the proof refused.
    """
    try:
        return _path_refusal(proof.test_file, ctx)
    except Exception:
        return ProofDrop.NOT_TEST_SURFACE
