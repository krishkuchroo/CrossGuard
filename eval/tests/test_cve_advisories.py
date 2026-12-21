"""The scan of the advisory records: what is read, what is a candidate, and in which order.

Every record here is invented. None is a copy of an advisory.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import pytest

from crossguard_eval.cve.advisories import (
    ScanResult,
    UnreadableReason,
    normalise_package,
    scan_advisories,
)
from crossguard_eval.cve.lock import CRITERIA

GHSA = "GHSA-2222-3333-4444"
OTHER_GHSA = "GHSA-2222-3333-5555"
SHA = "a" * 40
OTHER_SHA = "b" * 40
HOST = "https://github.com"
COMMIT_URL = f"{HOST}/acme/flask-thing/commit/{SHA}"


def packages(*names: tuple[str, str]) -> list[dict[str, Any]]:
    return [{"package": {"ecosystem": ecosystem, "name": name}} for ecosystem, name in names]


def references(*urls: str) -> list[dict[str, str]]:
    return [{"type": "WEB", "url": url} for url in urls]


def advisory(**changes: Any) -> dict[str, Any]:
    """An advisory that is a candidate, with the given fields changed. None takes a field away."""
    record: dict[str, Any] = {
        "schema_version": "1.4.0",
        "id": GHSA,
        "aliases": ["CVE-2026-1001"],
        "published": "2026-01-02T03:04:05Z",
        "affected": packages(("PyPI", "flask-thing")),
        "references": references(f"{HOST}/acme/flask-thing", COMMIT_URL),
        "database_specific": {"cwe_ids": ["CWE-79"], "severity": "HIGH"},
        **changes,
    }
    return {key: value for key, value in record.items() if value is not None}


def path_of(ghsa_id: str) -> str:
    return f"advisories/github-reviewed/2026/01/{ghsa_id}/{ghsa_id}.json"


def scan(*records: Mapping[str, Any]) -> ScanResult:
    pairs = [(path_of(record.get("id", GHSA)), json.dumps(record).encode()) for record in records]
    return scan_advisories(pairs, CRITERIA)


# --- one accepted record, and one variant per rule -----------------------------------------------


def test_an_advisory_that_meets_every_rule_is_a_candidate() -> None:
    record = advisory()
    result = scan(record)
    assert (result.reviewed_scanned, result.pypi, result.package_match) == (1, 1, 1)
    assert sum(result.unreadable.values()) == 0
    [candidate] = result.candidates
    assert candidate.ghsa_id == GHSA
    assert candidate.cve_id == "CVE-2026-1001"
    assert candidate.package == "flask-thing"
    assert candidate.repo == "acme/flask-thing"
    assert candidate.fix_sha == SHA
    assert candidate.published == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert candidate.cwe_ids == ("CWE-79",)
    assert candidate.severity == "HIGH"
    assert candidate.advisory_path == path_of(GHSA)
    assert candidate.advisory_sha256 == hashlib.sha256(json.dumps(record).encode()).hexdigest()


@pytest.mark.parametrize(
    ("changes", "pypi", "package_match"),
    [
        pytest.param({"withdrawn": "2026-01-05T00:00:00Z"}, 0, 0, id="item 1, withdrawn"),
        pytest.param({"affected": packages(("npm", "flask-thing"))}, 0, 0, id="item 2, ecosystem"),
        pytest.param({"affected": packages(("PyPI", "requests"))}, 1, 0, id="item 2, package"),
        pytest.param({"aliases": ["PYSEC-2026-1"]}, 1, 1, id="item 3, no CVE alias"),
        pytest.param({"aliases": None}, 1, 1, id="item 3, no alias"),
        pytest.param({"aliases": ["CVE-2026-" + "1" * 20]}, 1, 1, id="item 3, too many digits"),
        pytest.param(
            {"database_specific": {"cwe_ids": [], "severity": "HIGH"}}, 1, 1, id="item 4, no CWE"
        ),
        pytest.param(
            {"references": references(f"{HOST}/acme/flask-thing")}, 1, 1, id="item 5, no commit"
        ),
        pytest.param(
            {"references": references(COMMIT_URL, COMMIT_URL.replace(SHA, OTHER_SHA))},
            *(1, 1),
            id="item 5, two commits",
        ),
        pytest.param(
            {"references": references(COMMIT_URL[:-1])}, 1, 1, id="item 5, abbreviated hash"
        ),
        pytest.param(
            {"references": references(COMMIT_URL + ".patch")}, 1, 1, id="item 5, patch file"
        ),
        pytest.param(
            {"references": references(COMMIT_URL.replace("github.com", "gitlab.com"))},
            *(1, 1),
            id="item 5, another host",
        ),
        pytest.param(
            {"references": references(COMMIT_URL.replace("flask-thing", ".."))},
            *(1, 1),
            id="item 5, not a repository name",
        ),
    ],
)
def test_one_rule_alone_decides(changes: dict[str, Any], pypi: int, package_match: int) -> None:
    result = scan(advisory(**changes))
    assert result.candidates == ()
    assert sum(result.unreadable.values()) == 0
    assert (result.reviewed_scanned, result.pypi, result.package_match) == (1, pypi, package_match)


def test_withdrawn_advisories_with_a_pypi_package_are_counted_apart() -> None:
    withdrawn = "2026-01-05T00:00:00Z"
    result = scan(
        advisory(),
        advisory(id=OTHER_GHSA, withdrawn=withdrawn),
        advisory(
            id="GHSA-2222-3333-6666",
            withdrawn=withdrawn,
            affected=packages(("npm", "flask-thing")),
        ),
    )
    assert (result.reviewed_scanned, result.withdrawn_pypi, result.pypi) == (3, 1, 1)


# --- package names -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["Flask_Login", "flask.login", "flask-login", "FLASK-_.login"])
def test_spellings_of_one_package_are_one_name(name: str) -> None:
    assert normalise_package(name) == "flask-login"
    [candidate] = scan(advisory(affected=packages(("PyPI", name)))).candidates
    assert candidate.package == "flask-login"


@pytest.mark.parametrize(
    ("name", "matches"),
    [("Django", True), ("flask", True), ("flasky", False), ("djangocms", False), ("dj", False)],
)
def test_a_package_matches_by_whole_name_or_prefix(name: str, matches: bool) -> None:
    result = scan(advisory(affected=packages(("PyPI", name))))
    assert (result.pypi, result.package_match) == (1, int(matches))


def test_the_first_matching_package_in_sorted_order_is_used() -> None:
    affected = packages(("PyPI", "Flask"), ("PyPI", "aaa"), ("PyPI", "Django_Thing"))
    [candidate] = scan(advisory(affected=affected)).candidates
    assert candidate.package == "django-thing"


# --- references and aliases ----------------------------------------------------------------------


def test_one_commit_in_several_spellings_counts_once() -> None:
    urls = [
        COMMIT_URL,
        f"{HOST}/acme/flask-thing/commits/{SHA}",
        f"{HOST}/acme/flask-thing/pull/12/commits/{SHA}",
        f"{HOST}/Acme/Flask-Thing/commit/{SHA}",
    ]
    [candidate] = scan(advisory(references=references(*urls))).candidates
    assert (candidate.repo, candidate.fix_sha) == ("acme/flask-thing", SHA)


def test_two_spellings_of_a_repository_give_one_name() -> None:
    result = scan(
        advisory(references=references(f"{HOST}/Acme/Flask-Thing/commit/{SHA}")),
        advisory(id=OTHER_GHSA, references=references(COMMIT_URL.replace(SHA, OTHER_SHA))),
    )
    assert [candidate.repo for candidate in result.candidates] == ["acme/flask-thing"] * 2


def test_the_first_cve_alias_in_sorted_order_is_used() -> None:
    aliases = ["CVE-2026-2000", "CVE-2026-1999", "PYSEC-2026-1"]
    [candidate] = scan(advisory(aliases=aliases)).candidates
    assert candidate.cve_id == "CVE-2026-1999"


# --- order ---------------------------------------------------------------------------------------


def test_the_newest_comes_first_and_equal_instants_go_by_id() -> None:
    # The second and third are the same instant in two time zones.
    published = {
        "GHSA-2222-3333-7777": "2026-01-01T00:00:00Z",
        "GHSA-2222-3333-6666": "2026-01-01T00:30:00+01:00",
        "GHSA-2222-3333-5555": "2025-12-31T23:30:00Z",
        "GHSA-2222-3333-4444": "2025-12-31T23:29:59.999999Z",
    }
    result = scan(*(advisory(id=ghsa, published=time) for ghsa, time in published.items()))
    assert [candidate.ghsa_id for candidate in result.candidates] == [
        "GHSA-2222-3333-7777",
        "GHSA-2222-3333-5555",
        "GHSA-2222-3333-6666",
        "GHSA-2222-3333-4444",
    ]
    assert [candidate.published.date().isoformat() for candidate in result.candidates] == [
        *("2026-01-01", "2025-12-31", "2025-12-31", "2025-12-31"),
    ]


# --- records that cannot be read -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"not json", UnreadableReason.RECORD),
        (b"[]", UnreadableReason.RECORD),
        (b"[" * 100_000, UnreadableReason.RECORD),
        (b" " * (2 * 2**20) + b"{}", UnreadableReason.RECORD),
        (advisory(references="text"), UnreadableReason.RECORD),
        (advisory(aliases=[1]), UnreadableReason.RECORD),
        (advisory(database_specific={"cwe_ids": [], "severity": "x"}), UnreadableReason.RECORD),
        (advisory(id=None), UnreadableReason.IDENTIFIER),
        (advisory(id=OTHER_GHSA), UnreadableReason.IDENTIFIER),
        (advisory(id="../x"), UnreadableReason.IDENTIFIER),
        (advisory(published=None), UnreadableReason.PUBLISHED),
        (advisory(published="2026-01-02T03:04:05"), UnreadableReason.PUBLISHED),
        (advisory(published="2026-01-02"), UnreadableReason.PUBLISHED),
        (advisory(published="2026-02-30T03:04:05Z"), UnreadableReason.PUBLISHED),
        (advisory(published="0001-01-01T00:00:00+01:00"), UnreadableReason.PUBLISHED),
        (advisory(published="1767323045"), UnreadableReason.PUBLISHED),
        (advisory(database_specific={"cwe_ids": ["79"]}), UnreadableReason.CWE_ID),
        (advisory(affected=packages(("PyPI", "@acme/x"))), UnreadableReason.PACKAGE_NAME),
        (
            advisory(affected=packages(("PyPI", "flask"), ("PyPI", "flask thing"))),
            UnreadableReason.PACKAGE_NAME,
        ),
        (advisory(affected=packages(("PyPI", ""))), UnreadableReason.PACKAGE_NAME),
    ],
)
def test_a_record_that_cannot_be_read_is_counted_and_the_scan_goes_on(
    data: bytes | dict[str, Any], reason: UnreadableReason
) -> None:
    raw = data if isinstance(data, bytes) else json.dumps(data).encode()
    good = json.dumps(advisory(id=OTHER_GHSA)).encode()
    result = scan_advisories([(path_of(GHSA), raw), (path_of(OTHER_GHSA), good)], CRITERIA)
    assert {key: count for key, count in result.unreadable.items() if count} == {reason: 1}
    assert result.reviewed_scanned == 2
    assert result.pypi == 1
    assert [candidate.ghsa_id for candidate in result.candidates] == [OTHER_GHSA]


@pytest.mark.parametrize(
    "path",
    [
        f"advisories/github-reviewed/2026/01/{GHSA}/{OTHER_GHSA}.json",
        f"advisories/github-reviewed/2026/01/{OTHER_GHSA}/{GHSA}.json",
        f"advisories/github-reviewed/2026/1/{GHSA}/{GHSA}.json",
        f"advisories/github-reviewed/{GHSA}.json",
    ],
)
def test_a_record_at_another_path_is_not_read(path: str) -> None:
    result = scan_advisories([(path, json.dumps(advisory()).encode())], CRITERIA)
    assert result.unreadable[UnreadableReason.IDENTIFIER] == 1
    assert result.candidates == ()


# --- several ecosystems in one advisory ----------------------------------------------------------

NPM = ("npm", "@acme/flask-thing")
MAVEN = ("Maven", "com.acme:flask-thing")


def test_names_of_other_ecosystems_are_not_judged() -> None:
    result = scan(advisory(affected=packages(NPM, ("PyPI", "flask-thing"), MAVEN)))
    assert sum(result.unreadable.values()) == 0
    [candidate] = result.candidates
    assert candidate.package == "flask-thing"


def test_an_advisory_without_a_pypi_package_is_read_and_not_counted() -> None:
    # An odd CWE id does not matter either: nothing of this advisory is used.
    result = scan(advisory(affected=packages(NPM, MAVEN), database_specific={"cwe_ids": ["79"]}))
    assert sum(result.unreadable.values()) == 0
    assert (result.reviewed_scanned, result.pypi, result.candidates) == (1, 0, ())
