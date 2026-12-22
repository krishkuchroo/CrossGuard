"""The parts every adapter shares: diffs, line counts, severities and the case files."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path

import pytest

from crossguard_contracts import CaseSource, Expected, GoldenCase, Label, Severity, Suite
from crossguard_eval.cache import CacheLayout
from crossguard_eval.errors import CacheError, DataError
from crossguard_eval.git import GitClient
from crossguard_eval.golden import (
    AdaptedCase,
    expected_severity,
    line_count,
    new_file_diff,
    read_cases,
    write_cases,
)

type Content = bytes | tuple[str, bytes] | None
type MakeRemote = Callable[[str, Sequence[Mapping[str, Content]]], list[str]]

SUITE = "some-suite"
COMMIT = "a" * 40
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(b"one\ntwo\nthree\nfour\nfive\n", id="final-newline"),
        pytest.param(b"one\ntwo", id="no-final-newline"),
        pytest.param(b"one\n", id="one-line"),
        pytest.param(b"one", id="one-line-no-final-newline"),
        pytest.param(b"one\r\ntwo\rthree\x0cfour\x0b\n\n\r\n", id="other-line-breaks"),
        pytest.param(b"", id="empty"),
        pytest.param(b"\n", id="only-a-newline"),
        pytest.param(b"\xff\xfe\ncaf\xe9\n", id="not-utf-8"),
        pytest.param(b"-- a\n++ b\n@@ -1 +1 @@\n\\ No newline at end of file", id="like-a-diff"),
    ],
)
def test_the_diff_is_the_one_git_writes(
    content: bytes, make_remote: MakeRemote, git_client: GitClient, remotes: Path
) -> None:
    path = "testcode/some_file.py"
    [commit] = make_remote("some-owner/some-name", [{path: content}])
    from_git = git_client.run(
        ["diff", "--full-index", "-U3", EMPTY_TREE, commit],
        git_dir=remotes / "some-owner/some-name",
    )
    assert new_file_diff(path, content) == from_git
    assert from_git.startswith(b"diff --git a/testcode/some_file.py b/testcode/some_file.py\n")
    assert (b"@@" in from_git) == bool(content)


@pytest.mark.parametrize("path", ["", "a b.py", 'a".py', "a\n.py", "caf\u00e9.py"])
def test_a_path_that_git_may_quote_is_refused(path: str) -> None:
    with pytest.raises(DataError, match="path"):
        new_file_diff(path, b"x\n")


@pytest.mark.parametrize(
    ("content", "lines"),
    [(b"", 0), (b"a", 1), (b"a\n", 1), (b"a\nb", 2), (b"a\r\rb\n", 1), (b"\n\n", 2)],
)
def test_line_count(content: bytes, lines: int) -> None:
    assert line_count(content) == lines


@pytest.mark.parametrize(
    ("cwe", "rating", "severity"),
    [
        ("CWE-89", None, Severity.HIGH),
        ("CWE-89", "LOW", Severity.HIGH),
        ("CWE-328", None, Severity.MEDIUM),
        ("CWE-328", "LOW", Severity.LOW),
        ("CWE-328", "MODERATE", Severity.MEDIUM),
        ("CWE-328", "HIGH", Severity.HIGH),
        ("CWE-328", "CRITICAL", Severity.CRITICAL),
        ("CWE-328", "unheard of", Severity.MEDIUM),
    ],
)
def test_the_map_decides_the_severity_then_the_rating(
    cwe: str, rating: str | None, severity: Severity
) -> None:
    assert expected_severity(cwe, rating) is severity


def adapted(case_id: str, *, diff_path: str | None = None, tag: str = "tag") -> AdaptedCase:
    case = GoldenCase(
        case_id=case_id,
        suite=Suite.CLEAN,
        source=CaseSource(repo="some-owner/some-name", base_sha="a" * 40, head_sha="b" * 40),
        diff_path=f"diffs/{case_id}.diff" if diff_path is None else diff_path,
        expected=Expected(),
        label=Label(labeler="a test", adjudicated=False),
        tags=[tag],
    )
    return AdaptedCase(case, f"diff of {case_id}\n".encode())


def files_below(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def stops_after_one() -> Iterator[AdaptedCase]:
    yield adapted("a")
    raise DataError("the second one is broken")


def test_cases_and_diffs_are_written_together(layout: CacheLayout) -> None:
    assert write_cases(layout, SUITE, COMMIT, [adapted("b"), adapted("a")]) == 2
    assert write_cases(layout, SUITE, COMMIT, [adapted("c"), adapted("a.1")]) == 2
    files = files_below(layout.cases_dir(SUITE, COMMIT))
    # Nothing of the first run is left.
    assert files.keys() == {"cases.jsonl", "diffs/a.1.diff", "diffs/c.diff"}
    assert files["diffs/c.diff"] == b"diff of c\n"
    assert read_cases(layout, SUITE, COMMIT) == [adapted("a.1").case, adapted("c").case]


@pytest.mark.parametrize(
    ("cases", "named"),
    [
        pytest.param([], "no case was made", id="nothing"),
        pytest.param([adapted("a"), adapted("a")], "used twice: a", id="duplicate"),
        pytest.param([adapted("a/b")], "case id", id="slash"),
        pytest.param([adapted("../a")], "case id", id="parent"),
        pytest.param([adapted("A")], "case id", id="upper-case"),
        pytest.param([adapted("a", diff_path="diffs/b.diff")], "diff path of a", id="foreign"),
        pytest.param([adapted("a", diff_path="/tmp/a.diff")], "diff path of a", id="absolute"),
        pytest.param(stops_after_one(), "second one is broken", id="adapter-stops"),
    ],
)
def test_a_refused_set_of_cases_leaves_the_earlier_one(
    cases: Iterable[AdaptedCase], named: str, layout: CacheLayout
) -> None:
    write_cases(layout, SUITE, COMMIT, [adapted("earlier")])
    before = files_below(layout.root)
    with pytest.raises(DataError, match=named):
        write_cases(layout, SUITE, COMMIT, cases)
    assert files_below(layout.root) == before
    assert [path.name for path in layout.cases_dir(SUITE, COMMIT).parent.iterdir()] == [COMMIT]


def test_nothing_is_written_when_no_case_was_made(layout: CacheLayout) -> None:
    with pytest.raises(DataError, match="some-suite: no case was made"):
        write_cases(layout, SUITE, COMMIT, [])
    assert not layout.cases_dir(SUITE, COMMIT).exists()


def test_a_broken_line_is_named(layout: CacheLayout) -> None:
    write_cases(layout, SUITE, COMMIT, [adapted("a"), adapted("b"), adapted("c")])
    path = layout.cases_path(SUITE, COMMIT)
    first, _, third = path.read_bytes().splitlines()
    path.write_bytes(b"\n".join((first, b'{"case_id": "b"}', third, b"")))
    with pytest.raises(DataError, match=r"cases\.jsonl line 2: "):
        read_cases(layout, SUITE, COMMIT)


def test_only_a_line_feed_ends_a_record(layout: CacheLayout) -> None:
    case = adapted("a", tag="one\u2028two\u2029three\x85four")
    write_cases(layout, SUITE, COMMIT, [case, adapted("b")])
    # The separator is in the file as it is, not as an escape.
    assert "\u2028".encode() in layout.cases_path(SUITE, COMMIT).read_bytes()
    assert read_cases(layout, SUITE, COMMIT) == [case.case, adapted("b").case]


def test_an_empty_case_file_is_refused(layout: CacheLayout) -> None:
    write_cases(layout, SUITE, COMMIT, [adapted("a")])
    layout.cases_path(SUITE, COMMIT).write_bytes(b"")
    with pytest.raises(DataError, match="line 1"):
        read_cases(layout, SUITE, COMMIT)


def test_cases_that_were_not_made_are_named_with_the_command(layout: CacheLayout) -> None:
    write_cases(layout, SUITE, COMMIT, [adapted("a")])
    with pytest.raises(CacheError, match="run crossguard-eval adapt some-suite"):
        read_cases(layout, SUITE, "b" * 40)
