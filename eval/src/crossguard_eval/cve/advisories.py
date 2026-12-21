"""Read the advisory records and keep the candidates. Uses no network and no clock.

Anyone can submit an advisory. A record is parsed into the few fields that are used, and each of
those has to match a strict form before it goes any further.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final

from pydantic import BaseModel, ConfigDict, TypeAdapter

from ..errors import DataError
from ..untrusted import parse_json
from .lock import CVE_ID, CWE_ID, GHSA_ID, SelectionCriteria, Severity, is_advisory_path

MAX_ADVISORY_BYTES: Final = 2 * 2**20

_GHSA_ID: Final = re.compile(GHSA_ID)
_CVE_ID: Final = re.compile(CVE_ID)
_CWE_ID: Final = re.compile(CWE_ID)
_PYPI_NAME: Final = re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?")
# A date without a time or a time without a zone is not an instant.
_INSTANT: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})"
)


class _Record(BaseModel):
    """The advisory format has more fields than are used here, and may gain others."""

    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)


class _Package(_Record):
    ecosystem: str
    name: str


class _Affected(_Record):
    package: _Package | None = None


class _Reference(_Record):
    url: str


class _DatabaseSpecific(_Record):
    cwe_ids: list[str] = []
    severity: Severity | None = None


class _Advisory(_Record):
    id: str | None = None
    aliases: list[str] = []
    published: str | None = None
    withdrawn: str | None = None
    affected: list[_Affected] = []
    references: list[_Reference] = []
    database_specific: _DatabaseSpecific = _DatabaseSpecific()


_ADVISORY: Final = TypeAdapter(_Advisory)


@dataclass(frozen=True)
class Candidate:
    """An advisory that meets every rule that can be checked without its fix commit."""

    ghsa_id: str
    cve_id: str
    package: str
    repo: str
    fix_sha: str
    published: datetime
    cwe_ids: tuple[str, ...]
    severity: Severity | None
    advisory_path: str
    advisory_sha256: str


class UnreadableReason(StrEnum):
    RECORD = "record"
    IDENTIFIER = "identifier"
    PUBLISHED = "published"
    CWE_ID = "cwe_id"
    PACKAGE_NAME = "package_name"


@dataclass(frozen=True)
class ScanResult:
    """The counts in the order in which they are taken, each from what the ones before left.

    ``withdrawn_pypi`` is the exception: it is a side count, for comparison with other tools.
    """

    reviewed_scanned: int
    unreadable: Mapping[UnreadableReason, int]
    withdrawn_pypi: int
    pypi: int
    package_match: int
    candidates: tuple[Candidate, ...]


class _Unreadable(Exception):
    def __init__(self, reason: UnreadableReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def normalise_package(name: str) -> str:
    """The one spelling that PEP 503 gives to all spellings of a package name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _instant(text: str | None) -> datetime:
    if text is None or _INSTANT.fullmatch(text) is None:
        raise _Unreadable(UnreadableReason.PUBLISHED)
    try:
        return datetime.fromisoformat(text).astimezone(UTC)
    except (ValueError, OverflowError):
        raise _Unreadable(UnreadableReason.PUBLISHED) from None


def _fix_commits(
    references: Sequence[_Reference], pattern: re.Pattern[str]
) -> set[tuple[str, str]]:
    """The distinct commits, each as repository name in lower case and commit id."""
    matches = (pattern.fullmatch(reference.url) for reference in references)
    return {(match["repo"].lower(), match["commit"]) for match in matches if match is not None}


class _Scan:
    """The counters of one scan."""

    def __init__(self, criteria: SelectionCriteria) -> None:
        self._criteria = criteria
        self._reference = re.compile(criteria.reference_pattern)
        self.reviewed_scanned = 0
        self.unreadable = dict.fromkeys(UnreadableReason, 0)
        self.withdrawn_pypi = 0
        self.pypi = 0
        self.package_match = 0
        self.candidates: list[Candidate] = []

    def add(self, path: str, data: bytes) -> None:
        self.reviewed_scanned += 1
        try:
            self._read(path, data)
        except _Unreadable as error:
            self.unreadable[error.reason] += 1

    def _read(self, path: str, data: bytes) -> None:
        try:
            advisory = parse_json(_ADVISORY, data, "advisory", MAX_ADVISORY_BYTES)
        except DataError:
            raise _Unreadable(UnreadableReason.RECORD) from None
        ghsa_id = advisory.id
        if (
            ghsa_id is None
            or _GHSA_ID.fullmatch(ghsa_id) is None
            or not is_advisory_path(path, ghsa_id)
        ):
            raise _Unreadable(UnreadableReason.IDENTIFIER)
        published = _instant(advisory.published)

        # Names of other ecosystems have other forms (@scope/name, group:artifact) and are not used.
        named = [affected.package for affected in advisory.affected if affected.package is not None]
        names = [package.name for package in named if package.ecosystem == self._criteria.ecosystem]
        if not names:
            return
        cwe_ids = tuple(dict.fromkeys(advisory.database_specific.cwe_ids))
        if any(_CWE_ID.fullmatch(cwe_id) is None for cwe_id in cwe_ids):
            raise _Unreadable(UnreadableReason.CWE_ID)
        if any(_PYPI_NAME.fullmatch(name) is None for name in names):
            raise _Unreadable(UnreadableReason.PACKAGE_NAME)
        if advisory.withdrawn is not None:
            self.withdrawn_pypi += 1
            return
        self.pypi += 1

        matching = [name for name in map(normalise_package, names) if self._is_wanted(name)]
        if not matching:
            return
        self.package_match += 1

        cve_ids = [alias for alias in advisory.aliases if _CVE_ID.fullmatch(alias) is not None]
        commits = _fix_commits(advisory.references, self._reference)
        if not cve_ids or not cwe_ids or len(commits) != 1:
            return
        [(repo, fix_sha)] = commits
        self.candidates.append(
            Candidate(
                ghsa_id=ghsa_id,
                cve_id=min(cve_ids),
                package=min(matching),
                repo=repo,
                fix_sha=fix_sha,
                published=published,
                cwe_ids=cwe_ids,
                severity=advisory.database_specific.severity,
                advisory_path=path,
                advisory_sha256=hashlib.sha256(data).hexdigest(),
            )
        )

    def _is_wanted(self, name: str) -> bool:
        return name in self._criteria.packages or name.startswith(self._criteria.package_prefixes)


def scan_advisories(
    records: Iterable[tuple[str, bytes]], criteria: SelectionCriteria
) -> ScanResult:
    """Read every record, given as path and content, and order the candidates.

    A record that cannot be read is counted under its reason, and the scan goes on.
    """
    scan = _Scan(criteria)
    for path, data in records:
        scan.add(path, data)
    # Two stable sorts: newest first, and among equal instants by id.
    scan.candidates.sort(key=lambda candidate: (candidate.ghsa_id, candidate.advisory_path))
    scan.candidates.sort(key=lambda candidate: candidate.published, reverse=True)
    return ScanResult(
        reviewed_scanned=scan.reviewed_scanned,
        unreadable=scan.unreadable,
        withdrawn_pypi=scan.withdrawn_pypi,
        pypi=scan.pypi,
        package_match=scan.package_match,
        candidates=tuple(scan.candidates),
    )
