"""The CVE lock: by which rules the cases were chosen, how many were looked at, and which they are.

It holds identifiers, dates, digests and counts. Advisory text, project file names and changes
stay in the cache. Like a pin, it is read from the installed package and never from a download.
"""

from __future__ import annotations

import re
from collections import Counter
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from ..cache import write_atomic
from ..errors import DataError, PinError
from ..export import Count, Sha256
from ..git import split_repo
from ..pinfile import CommitId, LicenceRef, default_pins_dir
from ..untrusted import parse_json

LOCK_FILE: Final = "cve.json"

# The scan reads identifiers by the same patterns, so what it accepts also fits the lock. They are
# strict and of limited length, because these strings later reach paths, case ids and remotes.
GHSA_ID: Final = r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$"
CVE_ID: Final = r"^CVE-[0-9]{4}-[0-9]{4,19}$"
CWE_ID: Final = r"^CWE-[0-9]{1,9}$"


def _lower_case_repo(repo: str) -> str:
    """GitHub ignores letter case, so one repository must not have two spellings here."""
    try:
        split_repo(repo)
    except DataError as error:
        raise ValueError(str(error)) from None
    if repo != repo.lower():
        raise ValueError("the repository name is not in lower case")
    return repo


GhsaId = Annotated[str, StringConstraints(pattern=GHSA_ID)]
CveId = Annotated[str, StringConstraints(pattern=CVE_ID)]
CweId = Annotated[str, StringConstraints(pattern=CWE_ID)]
PackageName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]
LowerCaseRepo = Annotated[str, AfterValidator(_lower_case_repo)]
Severity = Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]


class _Model(BaseModel):
    """Our own files hold exactly the known fields, with exactly the known types."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class SelectionCriteria(_Model):
    """Every rule of the selection. The texts say what the code does where a rule has no number."""

    advisory_directory: str = "advisories/github-reviewed"
    advisory_rule: str = "not withdrawn; at least one CWE id; the first CVE alias in sorted order"
    ecosystem: str = "PyPI"
    packages: tuple[str, ...] = (
        "aiohttp",
        "bottle",
        "cherrypy",
        "django",
        "djangorestframework",
        "falcon",
        "fastapi",
        "flask",
        "jinja2",
        "litestar",
        "pyramid",
        "quart",
        "sanic",
        "starlette",
        "tornado",
        "werkzeug",
    )
    package_prefixes: tuple[str, ...] = (
        "django-",
        "flask-",
        "fastapi-",
        "starlette-",
        "aiohttp-",
        "sanic-",
        "pyramid-",
    )
    package_rule: str = "names normalised as in PEP 503; the first matching name in sorted order"
    # A name that is "." or ".." or starts with "-" is not one of a repository.
    reference_pattern: str = (
        r"^https://github\.com/(?P<repo>(?!-|\.\.?/)[A-Za-z0-9_.-]+/(?!-|\.\.?/)[A-Za-z0-9_.-]+)"
        r"/(?:pull/[0-9]+/)?commits?/(?P<commit>[0-9a-f]{40})$"
    )
    reference_rule: str = "exactly one distinct commit; owner and name compared in lower case"
    order_rule: str = "newest publication instant first, equal instants by GHSA id"
    max_accepted_per_package: int = 3
    max_accepted: int = 30
    parent_rule: str = "the fix commit has exactly one parent"
    max_changed_files: int = 20
    min_python_files: int = 1
    max_python_files: int = 5
    max_python_changed_lines: int = 300
    python_file_suffix: str = ".py"
    excluded_directories: tuple[str, ...] = (
        "tests",
        "test",
        "testing",
        "docs",
        "doc",
        "examples",
        "example",
    )
    excluded_file_names: tuple[str, ...] = ("test_*.py", "*_test.py", "conftest.py")
    modification_rule: str = (
        "at least one Python source file has status M and two different blobs; "
        "a change of the file mode alone is not a modification"
    )
    duplicate_rule: str = (
        "a CVE id or a fix commit that was accepted before; the commit id alone decides, "
        "whatever the repository is called"
    )
    storage_rule: str = (
        "a change with a refused path (absolute, '..', '.git', control character, backslash, "
        "not UTF-8) or with blobs over the size limits is not stored and rejects the candidate"
    )
    max_blob_bytes: int = 64 * 2**20
    max_change_bytes: int = 512 * 2**20
    failure_rule: str = (
        "a repository or commit that the server does not give, or objects that git's own check "
        "refuses, reject the candidate; any other failure stops the selection"
    )


CRITERIA: Final = SelectionCriteria()


class RejectionReason(StrEnum):
    """Why a candidate is not a case, in the order of the checks."""

    PACKAGE_CAP = "package_cap"
    DUPLICATE_CVE = "duplicate_cve"
    DUPLICATE_FIX_COMMIT = "duplicate_fix_commit"
    REPOSITORY_UNAVAILABLE = "repository_unavailable"
    COMMIT_UNAVAILABLE = "commit_unavailable"
    OBJECTS_REFUSED = "objects_refused"
    NOT_SINGLE_PARENT = "not_single_parent"
    TOO_MANY_FILES = "too_many_files"
    CHANGE_NOT_STORED = "change_not_stored"
    PYTHON_FILE_COUNT = "python_file_count"
    NO_PYTHON_MODIFICATION = "no_python_modification"
    TOO_MANY_PYTHON_LINES = "too_many_python_lines"


# These are decided without looking at the fix commit.
_BEFORE_PROBE: Final = (
    RejectionReason.PACKAGE_CAP,
    RejectionReason.DUPLICATE_CVE,
    RejectionReason.DUPLICATE_FIX_COMMIT,
)


class SelectionCounts(_Model):
    reviewed_scanned: Count = Field(description="Every file below the advisory directory.")
    unreadable: Count = Field(description="Of those, records that could not be read.")
    pypi: Count = Field(description="Read, not withdrawn, with at least one PyPI package.")
    package_match: Count = Field(description="Of those, with a package of the list.")
    candidates: Count = Field(description="Of those, with a CVE id, a CWE id and one commit.")
    considered: Count = Field(description="Candidates decided before the selection was full.")
    probed: Count = Field(description="Of those, whose fix commit was asked for.")
    accepted: Count
    rejected: dict[RejectionReason, Count]

    @model_validator(mode="after")
    def _adds_up(self) -> Self:
        rejected = sum(self.rejected.values())
        before_probe = sum(self.rejected.get(reason, 0) for reason in _BEFORE_PROBE)
        if (
            self.considered != self.accepted + rejected
            or self.probed != self.considered - before_probe
            or not self.considered <= self.candidates <= self.package_match <= self.pypi
            or self.pypi + self.unreadable > self.reviewed_scanned
        ):
            raise ValueError("the counts do not add up")
        return self


class CveEntry(_Model):
    """One accepted advisory: identifiers and digests only."""

    ghsa_id: GhsaId
    cve_id: CveId
    package: PackageName
    repo: LowerCaseRepo
    fix_sha: CommitId
    parent_sha: CommitId
    published: date
    cwe_ids: list[CweId] = Field(min_length=1)
    severity: Severity | None = Field(description="The advisory's own rating.")
    advisory_path: str
    advisory_sha256: Sha256
    change_sha256: Sha256

    @model_validator(mode="after")
    def _path_is_its_own(self) -> Self:
        if not is_advisory_path(self.advisory_path, self.ghsa_id):
            raise ValueError("the advisory path is not the one of this advisory")
        return self


def is_advisory_path(path: str, ghsa_id: str) -> bool:
    """``advisories/github-reviewed/<YYYY>/<MM>/<id>/<id>.json`` with this id."""
    folder, name = re.escape(CRITERIA.advisory_directory), re.escape(ghsa_id)
    return re.fullmatch(rf"{folder}/[0-9]{{4}}/[0-9]{{2}}/{name}/{name}\.json", path) is not None


class CveSelection(_Model):
    commit_date: date
    licence_sha256: dict[str, Sha256]
    counts: SelectionCounts
    cases: list[CveEntry] = Field(description="In the order in which they were accepted.")


class CveLock(_Model):
    suite: Literal["cve"]
    repo: Literal["github/advisory-database"]
    commit: CommitId
    licences: list[LicenceRef] = Field(min_length=1)
    criteria: SelectionCriteria
    selection: CveSelection | None = Field(description="Null until the selection was run.")

    @model_validator(mode="after")
    def _selection_fits(self) -> Self:
        if self.selection is None:
            return self
        cases = self.selection.cases
        if set(self.selection.licence_sha256) != {licence.path for licence in self.licences}:
            raise ValueError("the licence digests are not those of the licence files")
        if self.selection.counts.accepted != len(cases):
            raise ValueError("the number of cases is not the number of accepted advisories")
        if len(cases) > self.criteria.max_accepted:
            raise ValueError("more cases than the criteria allow")
        per_package = Counter(case.package for case in cases)
        if any(count > self.criteria.max_accepted_per_package for count in per_package.values()):
            raise ValueError("more cases of one package than the criteria allow")
        if len({case.cve_id for case in cases}) != len(cases):
            raise ValueError("a CVE id is listed twice")
        # Without the repository name: a fork has the same commits under another name.
        if len({case.fix_sha for case in cases}) != len(cases):
            raise ValueError("a fix commit is listed twice")
        return self


_LOCK: Final = TypeAdapter(CveLock)


def load_lock(pins_dir: Path | None = None) -> CveLock:
    """Read and validate the lock."""
    path = (default_pins_dir() if pins_dir is None else pins_dir) / LOCK_FILE
    try:
        return parse_json(_LOCK, path.read_bytes(), "CVE lock")
    except FileNotFoundError:
        raise PinError("there is no CVE lock") from None
    except DataError as error:
        raise PinError(str(error)) from None


def write_lock(lock: CveLock, pins_dir: Path | None = None) -> Path:
    """Write the lock, whole or not at all."""
    path = (default_pins_dir() if pins_dir is None else pins_dir) / LOCK_FILE
    write_atomic(path, lock.model_dump_json(indent=2).encode() + b"\n")
    return path
