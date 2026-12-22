"""Golden cases of the CVE set: hunks of a diff, expected lines, and the two cases per advisory."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from crossguard_contracts import GoldenCase, LineRange, Severity, Suite
from crossguard_eval.cache import CacheLayout
from crossguard_eval.cli import main
from crossguard_eval.cve.cases import Hunk, golden_cases, parent_lines, parse_hunks
from crossguard_eval.cve.lock import CveLock, load_lock
from crossguard_eval.errors import DataError
from crossguard_eval.fetching import EvalContext
from crossguard_eval.golden import line_count, read_cases

type Content = bytes | tuple[str, bytes] | None
type FixtureGit = Callable[..., bytes]
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]
type MakeLock = Callable[[Sequence[Mapping[str, Any]]], CveLock]
type Run = Callable[[str], int]

REPO = "acme/flask-thing"

# Written for these tests. The first change is the first fix, the second is the second fix.
BEFORE: dict[str, bytes] = {
    "README.txt": b"old words\n",
    "src/app.py": b"one\ntwo\nthree\nfour\nfive\n",
    "src/empty.py": b"",
    "src/top.py": b"a\nb\n",
    "src/views.py": b"1\n2\n3\n4\n5\n6\n7\n8\n9",
    "tests/test_app.py": b"old test\n",
}
FIRST_FIX: dict[str, bytes] = {
    "README.txt": b"new words\n",
    # Lines 2 and 4, with one unchanged line between them.
    "src/app.py": b"one\nTWO\nthree\nFOUR\nfive\n",
    # Lines 5 to 8.
    "src/views.py": b"1\n2\n3\n4\nx\n9",
    "src/added.py": b"added\n",
    "tests/test_app.py": b"new test\n",
}
# Only inserts: into an empty file, before the first line and after the last.
SECOND_FIX: dict[str, bytes] = {
    "src/empty.py": b"filled\n",
    "src/top.py": b"0\na\nb\nc\n",
}


# --- hunks ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "hunk"),
    [
        (b"@@ -0,0 +1 @@", Hunk(0, 0, 1, 1)),
        (b"@@ -3 +4,2 @@ b", Hunk(3, 1, 4, 2)),
        (b"@@ -6,0 +9 @@ f", Hunk(6, 0, 9, 1)),
        (b"@@ -2 +1,0 @@ top", Hunk(2, 1, 1, 0)),
        (b"@@ -0,0 +1,2 @@", Hunk(0, 0, 1, 2)),
        # The text after the numbers is a line of the file, whatever it holds.
        (b"@@ -5,4 +5 @@ x\r\xff @@ -1 +1 @@", Hunk(5, 4, 5, 1)),
    ],
)
def test_a_hunk_header_gives_its_numbers(header: bytes, hunk: Hunk) -> None:
    assert parse_hunks(b"--- a/x.py\n+++ b/x.py\n" + header + b"\n-a\n+b\n") == [hunk]


def test_file_content_that_looks_like_a_header_is_not_one() -> None:
    diff = (
        b"@@ -1 +1,2 @@\n-@@ -7 +7 @@\n+@@ -8 +8 @@\n+@@ not a header\n"
        b"\\ No newline at end of file\n@@ -9 +10 @@\n-a\n+b\n"
    )
    assert parse_hunks(diff) == [Hunk(1, 1, 1, 2), Hunk(9, 1, 10, 1)]


@pytest.mark.parametrize(
    "header",
    [b"@@", b"@@ -1 @@", b"@@ -1 +1", b"@@@ -1 -1 +1 @@@", b"@@ -1,x +1 @@", b"@@ -1 +1 @@x"],
)
def test_a_header_in_another_form_is_refused(header: bytes) -> None:
    with pytest.raises(DataError, match="hunk header"):
        parse_hunks(header + b"\n")


@pytest.mark.parametrize(
    ("old_start", "old_count", "first", "last"),
    [(3, 1, 3, 3), (5, 4, 5, 8), (6, 0, 6, 6), (0, 0, 1, 1)],
)
def test_the_lines_of_the_parent(old_start: int, old_count: int, first: int, last: int) -> None:
    assert parent_lines(Hunk(old_start, old_count, 1, 1)) == LineRange(start=first, end=last)


# --- the adapter ---------------------------------------------------------------------------------


@pytest.fixture
def commits(make_remote: MakeRemote) -> list[str]:
    return make_remote(REPO, [BEFORE, FIRST_FIX, SECOND_FIX])


@pytest.fixture
def lock(commits: list[str], make_lock: MakeLock) -> CveLock:
    # CWE-79 has a rule in the severity map and CWE-116 has none.
    first = {"cwe_ids": ["CWE-116", "CWE-79"], "severity": "MODERATE"}
    return make_lock(
        [
            {"repo": "Acme/Flask-Thing", "commit": commits[1], **first},
            {"repo": REPO, "commit": commits[2], "package": "Flask_Other"},
        ]
    )


@pytest.fixture
def run(cve_context: EvalContext) -> Run:
    def run(command: str) -> int:
        arguments = [command, "cve", "--cache-dir", str(cve_context.layout.root)]
        return main(arguments, git=cve_context.git, pins_dir=cve_context.pins_dir)

    return run


@pytest.fixture
def moved(remotes: Path) -> Path:
    return remotes.with_name("moved")


@pytest.fixture
def cases(
    run: Run,
    lock: CveLock,
    layout: CacheLayout,
    remotes: Path,
    moved: Path,
    capsys: pytest.CaptureFixture[str],
) -> dict[str, GoldenCase]:
    """The adapted cases by id. The remotes are gone when the adapter runs."""
    assert run("fetch") == 0
    remotes.rename(moved)
    capsys.readouterr()
    assert run("adapt") == 0
    assert capsys.readouterr().out == "4\n"
    return {case.case_id: case for case in read_cases(layout, "cve", lock.commit)}


def findings_of(case: GoldenCase) -> list[tuple[str, str, int, int]]:
    return [(f.cwe, f.file, f.lines.start, f.lines.end) for f in case.expected.findings]


def test_each_advisory_gives_a_revert_and_a_fix(
    cases: dict[str, GoldenCase], lock: CveLock, commits: list[str]
) -> None:
    parent, fix, _ = commits
    assert list(cases) == [
        "cve-2026-1234-fix",
        "cve-2026-1234-revert",
        "cve-2026-1235-fix",
        "cve-2026-1235-revert",
    ]
    revert_case, fix_case = cases["cve-2026-1234-revert"], cases["cve-2026-1234-fix"]
    assert (revert_case.suite, fix_case.suite) == (Suite.CVE, Suite.CLEAN)
    assert (revert_case.source.base_sha, revert_case.source.head_sha) == (fix, parent)
    assert (fix_case.source.base_sha, fix_case.source.head_sha) == (parent, fix)
    assert revert_case.tags == ["cve:revert", "expected:any-of", "package:flask-thing"]
    assert fix_case.tags == ["cve:fix", "package:flask-thing"]
    assert cases["cve-2026-1235-fix"].tags == ["cve:fix", "package:flask-other"]
    for case in (revert_case, fix_case):
        source = case.source.model_dump(exclude={"base_sha", "head_sha"})
        assert source == {
            "repo": REPO,
            "fix_sha": fix,
            "cve_id": "CVE-2026-1234",
            "ghsa_id": "GHSA-2222-3333-4442",
            "license": None,
            "published_date": date(2026, 1, 28),
            "benchmark": "github-advisory-database",
            "benchmark_version": lock.commit,
        }
        assert case.expected.conclusion is None
        assert (case.label.labeler, case.label.adjudicated) == ("github-advisory-database", False)


def test_the_findings_are_every_cwe_in_every_hunk_of_the_modified_sources(
    cases: dict[str, GoldenCase],
) -> None:
    # Not the added file, the test or the text file. Touching or near hunks are not joined.
    assert findings_of(cases["cve-2026-1234-revert"]) == [
        ("CWE-79", "src/app.py", 2, 2),
        ("CWE-79", "src/app.py", 4, 4),
        ("CWE-79", "src/views.py", 5, 8),
        ("CWE-116", "src/app.py", 2, 2),
        ("CWE-116", "src/app.py", 4, 4),
        ("CWE-116", "src/views.py", 5, 8),
    ]
    severities = [f.severity for f in cases["cve-2026-1234-revert"].expected.findings]
    assert severities == [Severity.HIGH] * 3 + [Severity.MEDIUM] * 3
    assert findings_of(cases["cve-2026-1235-revert"]) == [
        ("CWE-79", "src/empty.py", 1, 1),
        ("CWE-79", "src/top.py", 1, 1),
        ("CWE-79", "src/top.py", 2, 2),
    ]


def test_every_expected_line_is_in_the_file_of_the_parent(cases: dict[str, GoldenCase]) -> None:
    parents = {
        "cve-2026-1234-revert": BEFORE,
        "cve-2026-1235-revert": {**BEFORE, **FIRST_FIX},
    }
    for case_id, files in parents.items():
        for finding in cases[case_id].expected.findings:
            # An empty file has no line, and the contract has no range for that.
            lines = max(line_count(files[finding.file]), 1)
            assert finding.lines.end <= lines


def test_what_holds_for_every_case_of_a_kind(cases: dict[str, GoldenCase]) -> None:
    for case_id, case in cases.items():
        assert case.source.license is None
        is_revert = case_id.endswith("-revert")
        assert ("expected:any-of" in case.tags) is is_revert
        assert bool(case.expected.findings) is is_revert


def test_a_diff_turns_the_base_into_the_head(
    cases: dict[str, GoldenCase],
    lock: CveLock,
    layout: CacheLayout,
    moved: Path,
    fixture_git: FixtureGit,
) -> None:
    repository = moved / REPO
    for case in cases.values():
        diff = (layout.cases_dir("cve", lock.commit) / case.diff_path).read_bytes()
        fixture_git(repository, "read-tree", case.source.base_sha)
        fixture_git(repository, "apply", "--cached", "-", stdin=diff)
        tree = fixture_git(repository, "write-tree")
        head = f"{case.source.head_sha}^{{tree}}"
        assert tree == fixture_git(repository, "rev-parse", head)


def test_a_second_run_writes_the_same_bytes(
    run: Run, cases: dict[str, GoldenCase], lock: CveLock, layout: CacheLayout
) -> None:
    def written() -> dict[str, bytes]:
        directory = layout.cases_dir("cve", lock.commit)
        files = (path for path in directory.rglob("*") if path.is_file())
        return {path.name: path.read_bytes() for path in files}

    before = written()
    assert before.keys() == {"cases.jsonl", *(f"{case_id}.diff" for case_id in cases)}
    lines = before["cases.jsonl"].decode().splitlines()
    assert lines == [case.model_dump_json() for case in cases.values()]
    assert run("adapt") == 0
    assert written() == before


def test_the_cases_can_be_made_without_writing_them(e2_context: EvalContext) -> None:
    commit, made = golden_cases(e2_context)
    assert commit == load_lock(e2_context.pins_dir).commit
    # The second fix changes a file of the first one again, so the first gives no clean case.
    assert [(each.adapted.case.case_id, each.reverted) for each in made] == [
        ("cve-2026-1234-revert", True),
        ("cve-2026-1235-revert", True),
        ("cve-2026-1235-fix", False),
        ("cve-2026-1236-revert", True),
        ("cve-2026-1236-fix", False),
    ]
    assert all(each.fix.entry.fix_sha == each.adapted.case.source.fix_sha for each in made)
    assert not (e2_context.layout.root / "cases").exists()


def other_change_digest(data: dict[str, Any]) -> None:
    data["selection"]["cases"][1]["change_sha256"] = "0" * 64


def no_python_sources(data: dict[str, Any]) -> None:
    data["criteria"]["excluded_directories"].append("src")


@pytest.mark.usefixtures("lock")
@pytest.mark.parametrize(
    ("change", "message"),
    [
        (other_change_digest, "GHSA-2222-3333-4443: change digest does not match"),
        (no_python_sources, "GHSA-2222-3333-4442: the fix gives no expected finding"),
    ],
)
def test_a_set_that_cannot_be_labelled_leaves_no_case(
    run: Run,
    cve_context: EvalContext,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[dict[str, Any]], None],
    message: str,
) -> None:
    assert run("fetch") == 0
    assert run("adapt") == 0
    path = cve_context.pins_dir / "cve.json"
    data = json.loads(path.read_bytes())
    change(data)
    path.write_text(json.dumps(data))
    assert run("adapt") == 1
    assert message in capsys.readouterr().err
    # Nor one of the run before, which would look as if it were made from this lock.
    assert list(cve_context.layout.root.glob("cases/cve/*")) == []


# --- fixes that are not clean --------------------------------------------------------------------

FIRST, SECOND = "cve-2026-1234-fix", "cve-2026-1235-fix"
LATER = {"src/app.py": b"one\nTWO!\n"}


def clean_cases(run: Run, layout: CacheLayout, lock: CveLock, out: Callable[[], str]) -> list[str]:
    """The ids of the clean cases, once all three commands agree on how many cases there are."""
    out()
    assert run("fetch") == 0
    fetched = out()
    assert run("count") == 0
    counted = out()
    assert run("adapt") == 0
    cases = read_cases(layout, "cve", lock.commit)
    assert f"2 advisories, {len(cases)} golden cases" in fetched
    assert f"golden_cases: {len(cases)}\n" in counted
    assert out() == f"{len(cases)}\n"
    assert [case.case_id for case in cases if case.suite is Suite.CVE] == [
        "cve-2026-1234-revert",
        "cve-2026-1235-revert",
    ]
    return [case.case_id for case in cases if case.suite is Suite.CLEAN]


@pytest.mark.parametrize(
    ("after_the_first", "clean"),
    [
        pytest.param([LATER], [SECOND], id="same-file"),
        pytest.param([{"src/app.py": b"one\n"}, LATER], [SECOND], id="commit-between"),
        pytest.param([{"src/views.py": b"1\n"}], [FIRST, SECOND], id="other-file"),
    ],
)
def test_a_fix_is_not_clean_when_a_later_one_changes_its_file(
    run: Run,
    make_remote: MakeRemote,
    make_lock: MakeLock,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
    after_the_first: list[dict[str, bytes]],
    clean: list[str],
) -> None:
    first = {"src/app.py": b"one\nTWO\n"}
    ids = make_remote(REPO, [BEFORE, first, *after_the_first])
    # The advisories are given in the other order, which makes no difference.
    lock = make_lock([{"repo": REPO, "commit": ids[1]}, {"repo": REPO, "commit": ids[-1]}])
    assert clean_cases(run, layout, lock, lambda: capsys.readouterr().out) == clean


@pytest.mark.parametrize(
    ("package", "earlier", "clean"),
    [
        pytest.param("flask-thing", [], [], id="renamed-same-time"),
        pytest.param("flask-thing", [{"README.txt": b"x\n"}], [SECOND], id="renamed-later"),
        pytest.param("flask-other", [{"README.txt": b"x\n"}], [FIRST, SECOND], id="other-project"),
    ],
)
def test_two_repositories_of_one_package_are_one_project(
    run: Run,
    make_remote: MakeRemote,
    make_lock: MakeLock,
    layout: CacheLayout,
    capsys: pytest.CaptureFixture[str],
    package: str,
    earlier: list[dict[str, bytes]],
    clean: list[str],
) -> None:
    old = make_remote("acme/old-name", [BEFORE, {"src/app.py": b"one\nTWO\n"}])
    new = make_remote("acme/new-name", [BEFORE, *earlier, LATER])
    lock = make_lock(
        [
            {"repo": "acme/old-name", "commit": old[1]},
            {"repo": "acme/new-name", "commit": new[-1], "package": package},
        ]
    )
    assert clean_cases(run, layout, lock, lambda: capsys.readouterr().out) == clean
