"""Every refusal the command reports, as one family of exceptions."""

from __future__ import annotations

from enum import StrEnum


class EvalError(Exception):
    """Base of every refusal; the command line turns it into one line and exit status 1."""


class DataError(EvalError):
    """Downloaded or cached material is not what is expected."""


class CacheError(EvalError):
    """The cache directory cannot be used."""


class PinError(EvalError):
    """A pin file is missing or does not have the expected form."""


class PinNotMeasured(PinError):
    """The pin names a commit, but nothing was measured for it yet."""


class ContractGap(EvalError):
    """``GoldenCase`` cannot hold a case of this suite, so none is written."""


class NotBuilt(EvalError):
    """This part of the evaluation does not exist yet."""


class Mismatch(StrEnum):
    """What differs between a download and its pin."""

    REPOSITORY = "repository"
    COMMIT = "commit"
    TREE = "tree digest"
    FILES = "file count"
    BYTES = "total bytes"
    SKIPPED = "skipped entries"
    LICENCE = "licence digest"
    COUNTS = "counts"
    ADVISORY = "advisory digest"
    PARENT = "parent commit"
    CHANGE = "change digest"


class VerificationError(EvalError):
    """A download does not match what the pin says."""

    def __init__(self, kind: Mismatch, expected: str, actual: str) -> None:
        super().__init__(f"{kind.value} does not match: expected {expected}, got {actual}")
        self.kind = kind
