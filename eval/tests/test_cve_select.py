"""The selection loop, and ``cve-select`` on an invented advisory database.

Nothing here is a copy of an advisory or of project code.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.cve import select as select_module
from crossguard_eval.cve.advisories import Candidate
from crossguard_eval.cve.lock import (
    CRITERIA,
    LATE_CRITERIA,
    RejectionReason,
    load_lock,
    write_lock,
)
from crossguard_eval.cve.probe import Accepted, SelectionStopped
from crossguard_eval.cve.select import SelectionOutcome, select_cases
from crossguard_eval.git import BareRepository, GitClient

type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type Select = Callable[[str], int]

DATABASE = "github/advisory-database"
HOST = "https://github.com"
LICENCE = b"Terms of the fixture.\n"
CHARACTERS = "23456789cfghjmpqrvwx"


def ghsa_id(number: int) -> str:
    high, low = divmod(number, len(CHARACTERS))
    return f"GHSA-2222-3333-44{CHARACTERS[high]}{CHARACTERS[low]}"


def path_of(ghsa: str) -> str:
    return f"advisories/github-reviewed/2026/01/{ghsa}/{ghsa}.json"


# --- the loop, with a probe that only answers ----------------------------------------------------


def candidate(number: int, **changes: Any) -> Candidate:
    ghsa = ghsa_id(number)
    fields: dict[str, Any] = {
        "ghsa_id": ghsa,
        "cve_id": f"CVE-2026-{1000 + number}",
        "package": f"flask-thing-{number}",
        "repo": "acme/flask-thing",
        "fix_sha": f"{number:040x}",
        "published": datetime(2026, 1, 2, tzinfo=UTC) - timedelta(days=number),
        "cwe_ids": ("CWE-79",),
        "severity": "HIGH",
        "advisory_path": path_of(ghsa),
        "advisory_sha256": "b" * 64,
        **changes,
    }
    return Candidate(**fields)


class FakeProbe:
    """Accepts everything but the given candidates, and remembers what it was asked."""

    def __init__(self, rejected: Mapping[str, RejectionReason] | None = None) -> None:
        self.rejected = dict(rejected or {})
        self.asked: list[str] = []

    def __call__(self, candidate: Candidate) -> Accepted | RejectionReason:
        self.asked.append(candidate.ghsa_id)
        return self.rejected.get(candidate.ghsa_id, Accepted("a" * 40, "c" * 64))


def reasons(outcome: SelectionOutcome) -> dict[RejectionReason, int]:
    return {reason: count for reason, count in outcome.rejected.items() if count}


def test_an_accepted_candidate_becomes_an_entry() -> None:
    published = datetime(2025, 12, 31, 23, 30, tzinfo=UTC)
    [entry] = select_cases([candidate(1, published=published)], FakeProbe(), CRITERIA).entries
    assert entry.model_dump() == {
        "ghsa_id": ghsa_id(1),
        "cve_id": "CVE-2026-1001",
        "package": "flask-thing-1",
        "repo": "acme/flask-thing",
        "fix_sha": f"{1:040x}",
        "parent_sha": "a" * 40,
        "published": date(2025, 12, 31),
        "cwe_ids": ["CWE-79"],
        "severity": "HIGH",
        "advisory_path": path_of(ghsa_id(1)),
        "advisory_sha256": "b" * 64,
        "change_sha256": "c" * 64,
    }


@pytest.mark.parametrize(("offered", "accepted"), [(29, 29), (30, 30), (31, 30)])
def test_the_selection_stops_when_it_is_full(offered: int, accepted: int) -> None:
    probe = FakeProbe()
    outcome = select_cases([candidate(number) for number in range(offered)], probe, CRITERIA)
    assert [entry.ghsa_id for entry in outcome.entries] == [ghsa_id(n) for n in range(accepted)]
    # The thirty-first is not looked at, so it is not a rejection either.
    assert (outcome.considered, outcome.probed, len(probe.asked)) == (accepted,) * 3
    assert reasons(outcome) == {}


def test_a_fourth_case_of_a_package_is_not_probed() -> None:
    probe = FakeProbe()
    candidates = [*(candidate(number, package="flask") for number in range(4)), candidate(4)]
    outcome = select_cases(candidates, probe, CRITERIA)
    assert [entry.ghsa_id for entry in outcome.entries] == [ghsa_id(n) for n in (0, 1, 2, 4)]
    assert ghsa_id(3) not in probe.asked
    assert reasons(outcome) == {RejectionReason.PACKAGE_CAP: 1}
    assert (outcome.considered, outcome.probed) == (5, 4)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"cve_id": "CVE-2026-1000"}, RejectionReason.DUPLICATE_CVE),
        ({"fix_sha": f"{0:040x}"}, RejectionReason.DUPLICATE_FIX_COMMIT),
        ({"fix_sha": f"{0:040x}", "repo": "someone/a-fork"}, RejectionReason.DUPLICATE_FIX_COMMIT),
    ],
)
def test_a_second_advisory_for_an_accepted_change_is_not_probed(
    changes: dict[str, Any], reason: RejectionReason
) -> None:
    probe = FakeProbe()
    outcome = select_cases([candidate(0), candidate(1, **changes)], probe, CRITERIA)
    assert [entry.ghsa_id for entry in outcome.entries] == [ghsa_id(0)]
    assert probe.asked == [ghsa_id(0)]
    assert reasons(outcome) == {reason: 1}


def test_a_rejected_candidate_takes_no_place() -> None:
    # The first four share package, CVE id and commit with the fifth. None of them was accepted.
    same = {"package": "flask", "cve_id": "CVE-2026-1999", "fix_sha": "f" * 40}
    probe = FakeProbe({ghsa_id(number): RejectionReason.TOO_MANY_FILES for number in range(4)})
    outcome = select_cases([candidate(number, **same) for number in range(5)], probe, CRITERIA)
    assert [entry.ghsa_id for entry in outcome.entries] == [ghsa_id(4)]
    assert reasons(outcome) == {RejectionReason.TOO_MANY_FILES: 4}


def test_an_advisory_up_to_the_cutoff_is_counted_and_not_probed() -> None:
    """The day itself belongs to the training data."""
    probe = FakeProbe()
    days = [datetime(2026, 11, 1, tzinfo=UTC), datetime(2026, 10, 31, 23, 59, tzinfo=UTC)]
    candidates = [candidate(number, published=day) for number, day in enumerate(days)]
    outcome = select_cases(candidates, probe, LATE_CRITERIA)
    assert [entry.published for entry in outcome.entries] == [date(2026, 11, 1)]
    assert probe.asked == [ghsa_id(0)]
    assert reasons(outcome) == {RejectionReason.PUBLISHED_UP_TO_CUTOFF: 1}
    # Without the day of the other set nothing changes.
    assert len(select_cases(candidates, FakeProbe(), CRITERIA).entries) == 2


def test_every_considered_candidate_is_counted_once() -> None:
    probe = FakeProbe(
        {
            ghsa_id(1): RejectionReason.COMMIT_UNAVAILABLE,
            ghsa_id(2): RejectionReason.CHANGE_NOT_STORED,
        }
    )
    candidates = [candidate(n, package="flask" if n < 7 else "django") for n in range(9)]
    outcome = select_cases(candidates, probe, CRITERIA)
    assert set(outcome.rejected) == set(RejectionReason)
    assert reasons(outcome) == {
        RejectionReason.COMMIT_UNAVAILABLE: 1,
        RejectionReason.CHANGE_NOT_STORED: 1,
        RejectionReason.PACKAGE_CAP: 2,
    }
    assert outcome.considered == len(outcome.entries) + sum(outcome.rejected.values()) == 9
    assert outcome.probed == len(probe.asked) == 7


# --- the command, on fixture repositories --------------------------------------------------------


def advisory(number: int, url: str, *, package: str = "flask-thing", **changes: Any) -> bytes:
    """An invented record. A higher number is an older advisory."""
    record: dict[str, Any] = {
        "id": ghsa_id(number),
        "aliases": [f"CVE-2026-{1000 + number}"],
        "published": f"2026-01-{28 - number:02}T03:04:05Z",
        "affected": [{"package": {"ecosystem": "PyPI", "name": package}}],
        "references": [{"type": "WEB", "url": url}],
        "database_specific": {"cwe_ids": ["CWE-79"], "severity": "HIGH"},
        "details": "Words that must not reach the lock.",
        **changes,
    }
    return json.dumps(record).encode()


@pytest.fixture
def pins_dir(tmp_path: Path) -> Path:
    """The shipped lock without its selection."""
    directory = tmp_path / "pins"
    write_lock(load_lock().model_copy(update={"commit": "0" * 40, "selection": None}), directory)
    return directory


@pytest.fixture
def select(layout: CacheLayout, git_client: GitClient, pins_dir: Path) -> Select:
    def select(commit: str) -> int:
        arguments = ["cve-select", "--advisory-db-commit", commit, "--cache-dir", str(layout.root)]
        return main(arguments, git=git_client, pins_dir=pins_dir)

    return select


@pytest.fixture
def make_database(
    make_remote: MakeRemote, fixture_git: FixtureGit, remotes: Path
) -> Callable[[Mapping[str, bytes]], str]:
    def make(records: Mapping[str, bytes]) -> str:
        other = {"advisories/unreviewed/2026/01/x.json": b"{}", "README.md": b"Not read.\n"}
        [commit] = make_remote(DATABASE, [{"LICENSE.md": LICENCE, **other, **records}])
        fixture_git(remotes / DATABASE, "symbolic-ref", "HEAD", "refs/heads/main")
        return commit

    return make


type MakeDatabase = Callable[[Mapping[str, bytes]], str]


def test_the_command_writes_the_lock_and_writes_it_again_byte_for_byte(
    make_remote: MakeRemote,
    make_database: MakeDatabase,
    select: Select,
    pins_dir: Path,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flask = make_remote(
        "acme/flask-thing", [{"app.py": b"one\n"}, {"app.py": b"two\n"}, {"app.py": b"three\n"}]
    )
    django = make_remote(
        "acme/django-thing",
        [{"app.py": b"one\n"}, {"app.py": b"two\n", "a\\b": b"x\n"}, {"app.py": b"three\n"}],
    )
    records = {
        # Two spellings of one repository, and two different fixes.
        0: advisory(0, f"{HOST}/Acme/Flask-Thing/commit/{flask[1]}"),
        1: advisory(1, f"{HOST}/acme/flask-thing/commit/{flask[2]}"),
        # The first fix again, under the name of a fork that does not even exist.
        2: advisory(2, f"{HOST}/someone/a-fork/commit/{flask[1]}"),
        # A path that is refused; the run goes on.
        3: advisory(3, f"{HOST}/acme/django-thing/commit/{django[1]}", package="Django_Thing"),
        4: advisory(4, f"{HOST}/acme/django-thing/commit/{django[2]}", package="Django_Thing"),
        5: advisory(5, f"{HOST}/acme/x/commit/{'1' * 40}", withdrawn="2026-02-01T00:00:00Z"),
        6: b"not a record",
    }
    commit = make_database({path_of(ghsa_id(number)): data for number, data in records.items()})

    assert select(commit) == 0
    lock = load_lock(pins_dir)
    assert (lock.repo, lock.commit, lock.criteria) == (DATABASE, commit, CRITERIA)
    assert lock.selection is not None
    assert lock.selection.commit_date == date(2026, 1, 2)
    assert lock.selection.licence_sha256 == {"LICENSE.md": hashlib.sha256(LICENCE).hexdigest()}
    counts = lock.selection.counts.model_dump()
    assert {reason: n for reason, n in counts.pop("rejected").items() if n} == {
        RejectionReason.DUPLICATE_FIX_COMMIT: 1,
        RejectionReason.CHANGE_NOT_STORED: 1,
    }
    assert counts == {
        "reviewed_scanned": 7,
        "unreadable": 1,
        "pypi": 5,
        "package_match": 5,
        "candidates": 5,
        "considered": 5,
        "probed": 4,
        "accepted": 3,
    }
    cases = [(c.ghsa_id, c.package, c.repo, c.fix_sha, c.parent_sha) for c in lock.selection.cases]
    assert cases == [
        (ghsa_id(0), "flask-thing", "acme/flask-thing", flask[1], flask[0]),
        (ghsa_id(1), "flask-thing", "acme/flask-thing", flask[2], flask[1]),
        (ghsa_id(4), "django-thing", "acme/django-thing", django[2], django[1]),
    ]
    assert lock.selection.cases[0].advisory_sha256 == hashlib.sha256(records[0]).hexdigest()

    written = (pins_dir / "cve.json").read_bytes()
    for text in (b"Words", b"app.py", b"a\\\\b"):
        assert text not in written
    captured = capsys.readouterr()
    assert captured.out == f"cve  {DATABASE}@{commit}  CC-BY-4.0  3 accepted advisories\n"
    assert captured.err.splitlines() == [
        "reviewed_scanned: 7",
        "unreadable.record: 1",
        "unreadable.identifier: 0",
        "unreadable.published: 0",
        "unreadable.cwe_id: 0",
        "unreadable.package_name: 0",
        "withdrawn_pypi: 1",
        "pypi: 5",
        "package_match: 5",
        "candidates: 5",
        f"{ghsa_id(0)} accepted, 1 so far",
        f"{ghsa_id(1)} accepted, 2 so far",
        f"{ghsa_id(3)} change_not_stored, 2 so far",
        f"{ghsa_id(4)} accepted, 3 so far",
    ]
    # Nothing of the scan or of a project stays in the cache.
    assert list((layout.root / "cve").iterdir()) == []

    assert select(commit) == 0
    assert (pins_dir / "cve.json").read_bytes() == written


def test_a_stop_leaves_the_lock_as_it_was(
    make_database: MakeDatabase,
    select: Select,
    pins_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class StoppingProbe(FakeProbe):
        def __init__(self, *_: object) -> None:
            super().__init__()

        def __call__(self, candidate: Candidate) -> Accepted | RejectionReason:
            if len(self.asked) == 9:
                raise SelectionStopped(f"{candidate.ghsa_id}: no answer")
            return super().__call__(candidate)

    monkeypatch.setattr(select_module, "CandidateProbe", StoppingProbe)
    urls = [f"{HOST}/acme/flask-thing/commit/{number:040x}" for number in range(12)]
    records = [advisory(n, url, package=f"flask-thing-{n}") for n, url in enumerate(urls)]
    commit = make_database({path_of(ghsa_id(n)): data for n, data in enumerate(records)})
    before = (pins_dir / "cve.json").read_bytes()

    assert select(commit) == 1
    assert (pins_dir / "cve.json").read_bytes() == before
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.splitlines()[-2:] == [
        f"{ghsa_id(8)} accepted, 9 so far",
        f"crossguard-eval: {ghsa_id(9)}: no answer",
    ]


@pytest.mark.parametrize("records", [{}, {path_of(ghsa_id(0)): b"not a record"}])
def test_a_selection_without_a_case_is_not_written(
    make_database: MakeDatabase,
    select: Select,
    pins_dir: Path,
    capsys: pytest.CaptureFixture[str],
    records: dict[str, bytes],
) -> None:
    before = (pins_dir / "cve.json").read_bytes()
    assert select(make_database(records)) == 1
    assert (pins_dir / "cve.json").read_bytes() == before
    assert "no advisory was accepted" in capsys.readouterr().err


def test_a_database_without_its_licence_file_is_refused(
    make_remote: MakeRemote, select: Select, pins_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    url = f"{HOST}/acme/flask-thing/commit/{'1' * 40}"
    [commit] = make_remote(DATABASE, [{path_of(ghsa_id(0)): advisory(0, url)}])
    before = (pins_dir / "cve.json").read_bytes()
    assert select(commit) == 1
    assert (pins_dir / "cve.json").read_bytes() == before
    assert "LICENSE.md" in capsys.readouterr().err


def test_a_bad_commit_is_refused(select: Select, capsys: pytest.CaptureFixture[str]) -> None:
    assert select("HEAD") == 1
    assert "commit id" in capsys.readouterr().err


def test_an_advisory_over_the_limit_is_counted_and_not_read(
    make_database: Callable[[Mapping[str, bytes]], str],
    make_remote: MakeRemote,
    select: Select,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fix = make_remote("acme/thing", [{"app.py": b"old\n"}, {"app.py": b"new\n"}])[1]
    good = advisory(1, f"https://github.com/acme/thing/commit/{fix}")
    large = advisory(2, "https://example.invalid", details="x" * len(good))
    commit = make_database({path_of(ghsa_id(1)): good, path_of(ghsa_id(2)): large})
    monkeypatch.setattr(select_module, "MAX_ADVISORY_BYTES", len(good))
    read: list[bytes] = []
    read_blobs = BareRepository.read_blobs

    def noted(self: BareRepository, oids: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        for oid, data in read_blobs(self, oids):
            read.append(data)
            yield oid, data

    monkeypatch.setattr(BareRepository, "read_blobs", noted)
    assert select(commit) == 0
    assert good in read
    assert large not in read
    err = capsys.readouterr().err
    assert "reviewed_scanned: 2\n" in err
    assert "unreadable.record: 1\n" in err
